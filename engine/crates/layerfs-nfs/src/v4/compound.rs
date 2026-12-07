//! NFSv4.0 (RFC 7530) COMPOUND execution over `Kernel` and `V4State`.
use crate::{
    kernel::{mutation::Tickets, Kernel},
    procedures::program::Policy,
    protocol::{
        attributes::access,
        handle::{HandleError, VERSION_ATTR_DIR, VERSION_NAMED_ATTR},
        rpc::{Accept, Credentials},
        xdr::{Garbage, Reader, Writer},
    },
    v4::{
        attrs::{encode_fattr4, read_bitmap, status_code, AttrSubject, FATTR4_FILEHANDLE},
        ops::{
            op_create, op_link, op_open, op_read, op_readdir, op_readlink, op_remove, op_rename,
            op_setattr, op_write,
        },
        state::{Fh, V4State},
    },
};
use layerfs_vfs::ViewStat;

pub(super) const NFS4_OK: u32 = 0;
pub(super) const NFS4ERR_NOENT: u32 = 2;
pub(super) const NFS4ERR_NOTDIR: u32 = 20;
pub(super) const NFS4ERR_ISDIR: u32 = 21;
pub(super) const NFS4ERR_INVAL: u32 = 22;
pub(super) const NFS4ERR_ROFS: u32 = 30;
pub(super) const NFS4ERR_STALE: u32 = 70;
pub(super) const NFS4ERR_BADHANDLE: u32 = 10001;
pub(super) const NFS4ERR_BAD_COOKIE: u32 = 10003;
pub(super) const NFS4ERR_NOTSUPP: u32 = 10004;
pub(super) const NFS4ERR_TOOSMALL: u32 = 10005;
pub(super) const NFS4ERR_BADTYPE: u32 = 10007;
pub(super) const NFS4ERR_NOFILEHANDLE: u32 = 10020;
pub(super) const NFS4ERR_MINOR_VERS_MISMATCH: u32 = 10021;
pub(super) const NFS4ERR_STALE_CLIENTID: u32 = 10022;
pub(super) const NFS4ERR_NOT_SAME: u32 = 10027;
pub(super) const NFS4ERR_SAME: u32 = 10028;
pub(super) const NFS4ERR_OP_ILLEGAL: u32 = 10044;

const OP_ACCESS: u32 = 3;
const OP_CLOSE: u32 = 4;
const OP_COMMIT: u32 = 5;
const OP_CREATE: u32 = 6;
const OP_DELEGPURGE: u32 = 7;
const OP_DELEGRETURN: u32 = 8;
const OP_GETATTR: u32 = 9;
const OP_GETFH: u32 = 10;
const OP_LINK: u32 = 11;
const OP_LOCK: u32 = 12;
const OP_LOCKT: u32 = 13;
const OP_LOCKU: u32 = 14;
const OP_LOOKUP: u32 = 15;
const OP_LOOKUPP: u32 = 16;
const OP_NVERIFY: u32 = 17;
const OP_OPEN: u32 = 18;
const OP_OPENATTR: u32 = 19;
const OP_OPEN_CONFIRM: u32 = 20;
const OP_OPEN_DOWNGRADE: u32 = 21;
const OP_PUTFH: u32 = 22;
const OP_PUTPUBFH: u32 = 23;
const OP_PUTROOTFH: u32 = 24;
const OP_READ: u32 = 25;
const OP_READDIR: u32 = 26;
const OP_READLINK: u32 = 27;
const OP_REMOVE: u32 = 28;
const OP_RENAME: u32 = 29;
const OP_RENEW: u32 = 30;
const OP_RESTOREFH: u32 = 31;
const OP_SAVEFH: u32 = 32;
const OP_SECINFO: u32 = 33;
const OP_SETATTR: u32 = 34;
const OP_SETCLIENTID: u32 = 35;
const OP_SETCLIENTID_CONFIRM: u32 = 36;
const OP_VERIFY: u32 = 37;
const OP_WRITE: u32 = 38;
const OP_RELEASE_LOCKOWNER: u32 = 39;

pub(super) const OPEN4_NOCREATE: u32 = 0;
pub(super) const OPEN4_CREATE: u32 = 1;
pub(super) const UNCHECKED4: u32 = 0;
pub(super) const GUARDED4: u32 = 1;
pub(super) const EXCLUSIVE4: u32 = 2;
pub(super) const CLAIM_NULL: u32 = 0;
pub(super) const CLAIM_PREVIOUS: u32 = 1;
pub(super) const CLAIM_DELEGATE_CUR: u32 = 2;
pub(super) const CLAIM_DELEGATE_PREV: u32 = 3;
pub(super) const OPEN4_RESULT_LOCKTYPE_POSIX: u32 = 4;
pub(super) const OPEN_DELEGATE_NONE: u32 = 0;
pub(super) const FILE_SYNC4: u32 = 2;
pub(super) const WRITE_LIMIT: usize = 1 << 20;
pub(super) const NAME_LIMIT: usize = 4096;
pub(super) const PATH_LIMIT: usize = 64 * 1024;
const FH_LIMIT: usize = 128;

pub(super) fn read_stateid(r: &mut Reader<'_>) -> Result<(u32, [u8; 12]), Garbage> {
    let seqid = r.u32()?;
    let raw = r.fixed(12)?;
    let mut other = [0u8; 12];
    other.copy_from_slice(raw);
    Ok((seqid, other))
}

pub(super) fn write_stateid(out: &mut Writer, seqid: u32, other: &[u8; 12]) {
    out.u32(seqid).fixed(other);
}

pub(super) fn write_cinfo(out: &mut Writer, before: u64, after: u64) {
    out.bool(true).u64(before).u64(after);
}

/// Fast-path inspection of an ONC RPC record to determine whether an NFSv4.0
/// COMPOUND contains only read-only operations safe for concurrent worker execution,
/// and whether it includes data/directory reads that benefit from immediate offload.
pub(crate) fn peek_read_only(record: &[u8]) -> Option<bool> {
    let (_, mut r) = crate::protocol::rpc::peek_call_body(record)?;
    let Ok(_) = r.opaque(4096) else { return None }; // tag
    let Ok(minor) = r.u32() else { return None };
    if minor != 0 {
        return None;
    }
    let Ok(count) = r.u32() else { return None };
    if count == 0 || count > 64 {
        return None;
    }
    let mut has_heavy_read = false;
    for _ in 0..count {
        let Ok(op) = r.u32() else { return None };
        let ok = match op {
            OP_PUTROOTFH | OP_PUTPUBFH | OP_GETFH | OP_LOOKUPP | OP_READLINK | OP_SAVEFH
            | OP_RESTOREFH => true,
            OP_PUTFH => r.opaque(FH_LIMIT).is_ok(),
            OP_LOOKUP | OP_SECINFO => r.opaque(NAME_LIMIT).is_ok(),
            OP_ACCESS => r.u32().is_ok(),
            OP_GETATTR => read_bitmap(&mut r).is_ok(),
            OP_VERIFY | OP_NVERIFY => read_bitmap(&mut r).is_ok() && r.opaque(64 * 1024).is_ok(),
            OP_RENEW => r.u64().is_ok(),
            OP_OPENATTR => matches!(r.bool(), Ok(false)),
            OP_READ => {
                has_heavy_read = true;
                read_stateid(&mut r).is_ok() && r.u64().is_ok() && r.u32().is_ok()
            }
            OP_READDIR => {
                has_heavy_read = true;
                r.u64().is_ok()
                    && r.fixed(8).is_ok()
                    && r.u32().is_ok()
                    && r.u32().is_ok()
                    && read_bitmap(&mut r).is_ok()
            }
            _ => return None,
        };
        if !ok {
            return None;
        }
    }
    Some(has_heavy_read)
}

pub(super) struct Context<'a> {
    pub(super) kernel: &'a Kernel,
    pub(super) v4: &'a V4State,
    pub(super) policy: Policy,
    pub(super) credentials: &'a Credentials,
    pub(super) tickets: &'a mut Tickets,
    pub(super) verifier: [u8; 8],
    pub(super) current_fh: Option<Fh>,
    pub(super) saved_fh: Option<Fh>,
    /// Last fetched stat for `current_fh` inside this compound so `PUTFH+OPEN+GETFH+GETATTR`
    /// and `PUTFH+LOOKUP+GETFH+GETATTR` avoid redundant Overlay SQLite round-trips.
    pub(super) cached_stat: Option<(u64, ViewStat)>,
}

impl Context<'_> {
    pub(super) fn set_current(&mut self, fh: Fh, stat: Option<ViewStat>) {
        self.current_fh = Some(fh);
        self.cached_stat = match (fh, stat) {
            (Fh::Inode(s), Some(st)) if st.serial == s => Some((s, st)),
            _ => None,
        };
    }

    pub(super) fn current_stat(&mut self, serial: u64) -> Result<ViewStat, u32> {
        if let Some((s, st)) = &self.cached_stat {
            if *s == serial {
                return Ok(st.clone());
            }
        }
        let st = self.kernel.getattr(serial).map_err(status_code)?;
        self.cached_stat = Some((serial, st.clone()));
        Ok(st)
    }

    pub(super) fn encode_fh(&self, fh: Fh) -> Vec<u8> {
        match fh {
            Fh::Inode(s) => self.kernel.encode(s),
            Fh::AttrDir(s) => self.kernel.encode_kind(VERSION_ATTR_DIR, s),
            Fh::NamedAttr(id) => self.kernel.encode_kind(VERSION_NAMED_ATTR, id),
        }
    }

    fn decode_fh(&self, bytes: &[u8]) -> Result<Fh, u32> {
        let (version, id) = self.kernel.decode_any(bytes).map_err(|e| match e {
            HandleError::Bad => NFS4ERR_BADHANDLE,
            HandleError::Stale => NFS4ERR_STALE,
        })?;
        match version {
            1 => {
                self.kernel.held_reference(id).map_err(status_code)?;
                Ok(Fh::Inode(id))
            }
            VERSION_ATTR_DIR => {
                self.kernel.held_reference(id).map_err(status_code)?;
                Ok(Fh::AttrDir(id))
            }
            VERSION_NAMED_ATTR => {
                if self.v4.get_attr(id).is_some() {
                    Ok(Fh::NamedAttr(id))
                } else {
                    Err(NFS4ERR_STALE)
                }
            }
            _ => Err(NFS4ERR_BADHANDLE),
        }
    }
}

/// Executes one NFSv4.0 `COMPOUND` call.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute(
    kernel: &Kernel,
    v4: &V4State,
    profile: &crate::profile::Profile,
    policy: Policy,
    credentials: &Credentials,
    r: &mut Reader<'_>,
    out: &mut Writer,
    tickets: &mut Tickets,
    verifier: [u8; 8],
) -> Result<(), Accept> {
    let garbage = |_: Garbage| Accept::GarbageArguments;
    let tag = r.opaque(4096).map_err(garbage)?;
    let minor = r.u32().map_err(garbage)?;
    let argcount = r.u32().map_err(garbage)?;
    if argcount > 256 {
        return Err(Accept::GarbageArguments);
    }
    if minor != 0 {
        out.u32(NFS4ERR_MINOR_VERS_MISMATCH).opaque(tag).u32(0);
        return Ok(());
    }

    let status_pos = out.len();
    out.u32(NFS4_OK);
    out.opaque(tag);
    let count_pos = out.len();
    out.u32(0);

    let mut ctx = Context {
        kernel,
        v4,
        policy,
        credentials,
        tickets,
        verifier,
        current_fh: None,
        saved_fh: None,
        cached_stat: None,
    };

    let mut final_status = NFS4_OK;
    let mut done_ops: u32 = 0;

    for _ in 0..argcount {
        let op = r.u32().map_err(garbage)?;
        profile.record_v4_op(op);
        done_ops += 1;
        out.u32(op);
        let status = dispatch_op(&mut ctx, op, r, out).map_err(garbage)?;
        if status != NFS4_OK {
            final_status = status;
            break;
        }
    }

    out.patch_u32(status_pos, final_status);
    out.patch_u32(count_pos, done_ops);
    Ok(())
}

fn dispatch_op(
    ctx: &mut Context<'_>,
    op: u32,
    r: &mut Reader<'_>,
    out: &mut Writer,
) -> Result<u32, Garbage> {
    match op {
        OP_PUTROOTFH | OP_PUTPUBFH => {
            ctx.set_current(Fh::Inode(ctx.kernel.root()), None);
            out.u32(NFS4_OK);
            Ok(NFS4_OK)
        }
        OP_PUTFH => {
            let bytes = r.opaque(FH_LIMIT)?;
            match ctx.decode_fh(bytes) {
                Ok(fh) => {
                    ctx.set_current(fh, None);
                    out.u32(NFS4_OK);
                    Ok(NFS4_OK)
                }
                Err(code) => {
                    out.u32(code);
                    Ok(code)
                }
            }
        }
        OP_GETFH => match ctx.current_fh {
            Some(fh) => {
                let bytes = ctx.encode_fh(fh);
                out.u32(NFS4_OK).opaque(&bytes);
                Ok(NFS4_OK)
            }
            None => {
                out.u32(NFS4ERR_NOFILEHANDLE);
                Ok(NFS4ERR_NOFILEHANDLE)
            }
        },
        OP_SAVEFH => match ctx.current_fh {
            Some(fh) => {
                ctx.saved_fh = Some(fh);
                out.u32(NFS4_OK);
                Ok(NFS4_OK)
            }
            None => {
                out.u32(NFS4ERR_NOFILEHANDLE);
                Ok(NFS4ERR_NOFILEHANDLE)
            }
        },
        OP_RESTOREFH => match ctx.saved_fh {
            Some(fh) => {
                ctx.set_current(fh, None);
                out.u32(NFS4_OK);
                Ok(NFS4_OK)
            }
            None => {
                out.u32(NFS4ERR_NOFILEHANDLE);
                Ok(NFS4ERR_NOFILEHANDLE)
            }
        },
        OP_GETATTR => op_getattr(ctx, r, out),
        OP_ACCESS => op_access(ctx, r, out),
        OP_LOOKUP => op_lookup(ctx, r, out),
        OP_LOOKUPP => op_lookupp(ctx, out),
        OP_OPENATTR => op_openattr(ctx, r, out),
        OP_OPEN => op_open(ctx, r, out),
        OP_OPEN_CONFIRM => {
            let (_, other) = read_stateid(r)?;
            let _seqid = r.u32()?;
            let (seq, id) = ctx.v4.confirm_open(other);
            out.u32(NFS4_OK);
            write_stateid(out, seq, &id);
            Ok(NFS4_OK)
        }
        OP_OPEN_DOWNGRADE => {
            let (seq, other) = read_stateid(r)?;
            let _open_seqid = r.u32()?;
            let _share_access = r.u32()?;
            let _share_deny = r.u32()?;
            out.u32(NFS4_OK);
            write_stateid(out, seq.wrapping_add(1).max(1), &other);
            Ok(NFS4_OK)
        }
        OP_CLOSE => {
            let _seqid = r.u32()?;
            let (_, other) = read_stateid(r)?;
            let (seq, id) = ctx.v4.close_state(other);
            out.u32(NFS4_OK);
            write_stateid(out, seq, &id);
            Ok(NFS4_OK)
        }
        OP_READ => op_read(ctx, r, out),
        OP_WRITE => op_write(ctx, r, out),
        OP_COMMIT => {
            let _offset = r.u64()?;
            let _count = r.u32()?;
            match ctx.current_fh {
                Some(_) => {
                    out.u32(NFS4_OK).fixed(&ctx.verifier);
                    Ok(NFS4_OK)
                }
                None => {
                    out.u32(NFS4ERR_NOFILEHANDLE);
                    Ok(NFS4ERR_NOFILEHANDLE)
                }
            }
        }
        OP_SETATTR => op_setattr(ctx, r, out),
        OP_CREATE => op_create(ctx, r, out),
        OP_REMOVE => op_remove(ctx, r, out),
        OP_RENAME => op_rename(ctx, r, out),
        OP_LINK => op_link(ctx, r, out),
        OP_READLINK => op_readlink(ctx, out),
        OP_READDIR => op_readdir(ctx, r, out),
        OP_SETCLIENTID => {
            let verf_slice = r.fixed(8)?;
            let mut verifier = [0u8; 8];
            verifier.copy_from_slice(verf_slice);
            let id = r.opaque(1024)?;
            let _cb_prog = r.u32()?;
            let _netid = r.opaque(256)?;
            let _addr = r.opaque(256)?;
            let _cb_ident = r.u32()?;
            let (clientid, confirm) = ctx.v4.set_client_id(verifier, id);
            out.u32(NFS4_OK).u64(clientid).fixed(&confirm);
            Ok(NFS4_OK)
        }
        OP_SETCLIENTID_CONFIRM => {
            let clientid = r.u64()?;
            let conf_slice = r.fixed(8)?;
            let mut confirm = [0u8; 8];
            confirm.copy_from_slice(conf_slice);
            let status = if ctx.v4.confirm_client_id(clientid, confirm) {
                NFS4_OK
            } else {
                NFS4ERR_STALE_CLIENTID
            };
            out.u32(status);
            Ok(status)
        }
        OP_RENEW => {
            let clientid = r.u64()?;
            let status = if ctx.v4.renew(clientid) {
                NFS4_OK
            } else {
                NFS4ERR_STALE_CLIENTID
            };
            out.u32(status);
            Ok(status)
        }
        OP_SECINFO => {
            let _name = r.opaque(NAME_LIMIT)?;
            out.u32(NFS4_OK).u32(2).u32(1).u32(0); // AUTH_SYS, AUTH_NONE
            Ok(NFS4_OK)
        }
        OP_DELEGPURGE => {
            let _clientid = r.u64()?;
            out.u32(NFS4_OK);
            Ok(NFS4_OK)
        }
        OP_DELEGRETURN => {
            let _ = read_stateid(r)?;
            out.u32(NFS4_OK);
            Ok(NFS4_OK)
        }
        OP_RELEASE_LOCKOWNER => {
            let _clientid = r.u64()?;
            let _owner = r.opaque(1024)?;
            out.u32(NFS4_OK);
            Ok(NFS4_OK)
        }
        OP_VERIFY => op_verify(ctx, r, out, false),
        OP_NVERIFY => op_verify(ctx, r, out, true),
        OP_LOCK | OP_LOCKT | OP_LOCKU => {
            out.u32(NFS4ERR_NOTSUPP);
            Ok(NFS4ERR_NOTSUPP)
        }
        _ => {
            out.u32(NFS4ERR_OP_ILLEGAL);
            Ok(NFS4ERR_OP_ILLEGAL)
        }
    }
}

fn op_verify(
    ctx: &mut Context<'_>,
    r: &mut Reader<'_>,
    out: &mut Writer,
    negated: bool,
) -> Result<u32, Garbage> {
    let req = read_bitmap(r)?;
    let expected = r.opaque(64 * 1024)?;
    let Some(fh) = ctx.current_fh else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };
    let fh_bytes = req.has(FATTR4_FILEHANDLE).then(|| ctx.encode_fh(fh));
    let mut actual_buf = Writer::with_capacity(expected.len() + 32);
    match fh {
        Fh::Inode(serial) => match ctx.current_stat(serial) {
            Ok(stat) => {
                let subject = AttrSubject::from_stat(
                    ctx.kernel.identity(),
                    &stat,
                    ctx.v4,
                    fh_bytes.as_deref(),
                );
                encode_fattr4(ctx.kernel, req, &subject, &mut actual_buf);
            }
            Err(code) => {
                out.u32(code);
                return Ok(code);
            }
        },
        Fh::AttrDir(parent) => {
            let subject = AttrSubject::from_attr_dir(parent, ctx.v4, fh_bytes.as_deref());
            encode_fattr4(ctx.kernel, req, &subject, &mut actual_buf);
        }
        Fh::NamedAttr(id) => match ctx.v4.get_attr(id) {
            Some(attr) => {
                let subject = AttrSubject::from_named_attr(&attr, fh_bytes.as_deref());
                encode_fattr4(ctx.kernel, req, &subject, &mut actual_buf);
            }
            None => {
                out.u32(NFS4ERR_STALE);
                return Ok(NFS4ERR_STALE);
            }
        },
    }
    // Parse our own encoded fattr4 (bitmap + opaque attrlist) to compare directly.
    let mut ar = Reader::new(actual_buf.as_bytes());
    let actual_mask = read_bitmap(&mut ar)?;
    let actual_vals = ar.opaque(64 * 1024)?;
    let same = actual_mask == req && actual_vals == expected;
    let status = if negated {
        if same {
            NFS4ERR_SAME
        } else {
            NFS4_OK
        }
    } else if same {
        NFS4_OK
    } else {
        NFS4ERR_NOT_SAME
    };
    out.u32(status);
    Ok(status)
}

fn op_getattr(ctx: &mut Context<'_>, r: &mut Reader<'_>, out: &mut Writer) -> Result<u32, Garbage> {
    let req = read_bitmap(r)?;
    let Some(fh) = ctx.current_fh else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };
    let fh_bytes = req.has(FATTR4_FILEHANDLE).then(|| ctx.encode_fh(fh));
    match fh {
        Fh::Inode(serial) => match ctx.current_stat(serial) {
            Ok(stat) => {
                out.u32(NFS4_OK);
                let subject = AttrSubject::from_stat(
                    ctx.kernel.identity(),
                    &stat,
                    ctx.v4,
                    fh_bytes.as_deref(),
                );
                encode_fattr4(ctx.kernel, req, &subject, out);
                Ok(NFS4_OK)
            }
            Err(code) => {
                out.u32(code);
                Ok(code)
            }
        },
        Fh::AttrDir(parent) => {
            out.u32(NFS4_OK);
            let subject = AttrSubject::from_attr_dir(parent, ctx.v4, fh_bytes.as_deref());
            encode_fattr4(ctx.kernel, req, &subject, out);
            Ok(NFS4_OK)
        }
        Fh::NamedAttr(id) => match ctx.v4.get_attr(id) {
            Some(attr) => {
                out.u32(NFS4_OK);
                let subject = AttrSubject::from_named_attr(&attr, fh_bytes.as_deref());
                encode_fattr4(ctx.kernel, req, &subject, out);
                Ok(NFS4_OK)
            }
            None => {
                out.u32(NFS4ERR_STALE);
                Ok(NFS4ERR_STALE)
            }
        },
    }
}

fn op_access(ctx: &mut Context<'_>, r: &mut Reader<'_>, out: &mut Writer) -> Result<u32, Garbage> {
    let requested = r.u32()?;
    let supported = requested & 0x3f;
    let Some(fh) = ctx.current_fh else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };
    match fh {
        Fh::Inode(serial) => match ctx.current_stat(serial) {
            Ok(stat) => {
                let caller = ctx
                    .credentials
                    .unix
                    .as_ref()
                    .map(|unix| (unix.uid, unix.gid, unix.groups.as_slice()));
                let granted = access(
                    ctx.kernel.identity(),
                    &stat,
                    caller,
                    supported,
                    ctx.policy.read_only,
                );
                out.u32(NFS4_OK).u32(supported).u32(granted);
                Ok(NFS4_OK)
            }
            Err(code) => {
                out.u32(code);
                Ok(code)
            }
        },
        Fh::AttrDir(_) | Fh::NamedAttr(_) => {
            let granted = if ctx.policy.read_only {
                supported & 0x03
            } else {
                supported
            };
            out.u32(NFS4_OK).u32(supported).u32(granted);
            Ok(NFS4_OK)
        }
    }
}

fn op_lookup(ctx: &mut Context<'_>, r: &mut Reader<'_>, out: &mut Writer) -> Result<u32, Garbage> {
    let name = r.opaque(NAME_LIMIT)?;
    let Some(fh) = ctx.current_fh else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };
    match fh {
        Fh::Inode(parent) => match ctx.kernel.lookup(parent, name) {
            Ok((stat, _)) => {
                ctx.set_current(Fh::Inode(stat.serial), Some(stat));
                out.u32(NFS4_OK);
                Ok(NFS4_OK)
            }
            Err(refused) => {
                let code = status_code(refused.status);
                out.u32(code);
                Ok(code)
            }
        },
        Fh::AttrDir(parent) => match ctx.v4.lookup_attr(parent, name) {
            Some(attr) => {
                ctx.set_current(Fh::NamedAttr(attr.id), None);
                out.u32(NFS4_OK);
                Ok(NFS4_OK)
            }
            None => {
                out.u32(NFS4ERR_NOENT);
                Ok(NFS4ERR_NOENT)
            }
        },
        Fh::NamedAttr(_) => {
            out.u32(NFS4ERR_NOTDIR);
            Ok(NFS4ERR_NOTDIR)
        }
    }
}

fn op_lookupp(ctx: &mut Context<'_>, out: &mut Writer) -> Result<u32, Garbage> {
    let Some(fh) = ctx.current_fh else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };
    match fh {
        Fh::Inode(serial) => {
            if serial == ctx.kernel.root() {
                out.u32(NFS4ERR_NOENT);
                return Ok(NFS4ERR_NOENT);
            }
            match ctx.kernel.lookup(serial, b"..") {
                Ok((stat, _)) => {
                    ctx.set_current(Fh::Inode(stat.serial), Some(stat));
                    out.u32(NFS4_OK);
                    Ok(NFS4_OK)
                }
                Err(refused) => {
                    let code = status_code(refused.status);
                    out.u32(code);
                    Ok(code)
                }
            }
        }
        Fh::AttrDir(parent) => {
            ctx.set_current(Fh::Inode(parent), None);
            out.u32(NFS4_OK);
            Ok(NFS4_OK)
        }
        Fh::NamedAttr(id) => match ctx.v4.get_attr(id) {
            Some(attr) => {
                ctx.set_current(Fh::AttrDir(attr.parent_serial), None);
                out.u32(NFS4_OK);
                Ok(NFS4_OK)
            }
            None => {
                out.u32(NFS4ERR_STALE);
                Ok(NFS4ERR_STALE)
            }
        },
    }
}

fn op_openattr(
    ctx: &mut Context<'_>,
    r: &mut Reader<'_>,
    out: &mut Writer,
) -> Result<u32, Garbage> {
    let createdir = r.bool()?;
    let Some(fh) = ctx.current_fh else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };
    let Fh::Inode(serial) = fh else {
        out.u32(NFS4ERR_INVAL);
        return Ok(NFS4ERR_INVAL);
    };
    if createdir && ctx.policy.read_only {
        out.u32(NFS4ERR_ROFS);
        return Ok(NFS4ERR_ROFS);
    }
    if !createdir && !ctx.v4.has_named_attrs(serial) {
        out.u32(NFS4ERR_NOENT);
        return Ok(NFS4ERR_NOENT);
    }
    ctx.set_current(Fh::AttrDir(serial), None);
    out.u32(NFS4_OK);
    Ok(NFS4_OK)
}
