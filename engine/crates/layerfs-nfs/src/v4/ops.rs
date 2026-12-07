//! NFSv4.0 file, directory and mutation operations invoked from `COMPOUND`.
use crate::{
    kernel::{
        mutation::{How, Sattr},
        read::failure,
        wait::wait,
    },
    procedures::program::TRANSFER_WINDOW,
    protocol::{
        attributes::Status,
        handle::HANDLE_BYTES,
        xdr::{opaque_size, Garbage, Reader, Writer},
    },
    v4::{
        attrs::{
            decode_fattr4, encode_fattr4, read_bitmap, status_code, write_bitmap, AttrSubject,
            Bitmap, FATTR4_FILEHANDLE, FATTR4_FILEID, FATTR4_TYPE, NF4DIR, NF4LNK, NF4REG,
        },
        compound::{
            read_stateid, write_cinfo, write_stateid, Context, CLAIM_DELEGATE_CUR,
            CLAIM_DELEGATE_PREV, CLAIM_NULL, CLAIM_PREVIOUS, EXCLUSIVE4, FILE_SYNC4, GUARDED4,
            NAME_LIMIT, NFS4ERR_BADTYPE, NFS4ERR_BAD_COOKIE, NFS4ERR_INVAL, NFS4ERR_ISDIR,
            NFS4ERR_NOFILEHANDLE, NFS4ERR_NOTDIR, NFS4ERR_ROFS, NFS4ERR_STALE, NFS4ERR_TOOSMALL,
            NFS4_OK, OPEN4_CREATE, OPEN4_NOCREATE, OPEN4_RESULT_LOCKTYPE_POSIX, OPEN_DELEGATE_NONE,
            PATH_LIMIT, UNCHECKED4, WRITE_LIMIT,
        },
        state::Fh,
    },
};
use layerfs_content::object::inode_leaf::InodeKind;
use layerfs_overlay::READ_WINDOW;
use layerfs_vfs::requests::{DirectoryFailure, DirectoryStep, DirectoryStream};
use layerfs_vfs::ViewStat;

pub(super) fn op_open(
    ctx: &mut Context<'_>,
    r: &mut Reader<'_>,
    out: &mut Writer,
) -> Result<u32, Garbage> {
    let _seqid = r.u32()?;
    let _share_access = r.u32()?;
    let _share_deny = r.u32()?;
    let _clientid = r.u64()?;
    let _owner = r.opaque(1024)?;

    let opentype = r.u32()?;
    let identity = (ctx.kernel.identity().uid, ctx.kernel.identity().gid);
    let create_mode = match opentype {
        OPEN4_NOCREATE => None,
        OPEN4_CREATE => match r.u32()? {
            UNCHECKED4 => {
                let decoded = decode_fattr4(r, identity)?;
                Some((UNCHECKED4, decoded, None))
            }
            GUARDED4 => {
                let decoded = decode_fattr4(r, identity)?;
                Some((GUARDED4, decoded, None))
            }
            EXCLUSIVE4 => {
                let verf_slice = r.fixed(8)?;
                let mut verf = [0u8; 8];
                verf.copy_from_slice(verf_slice);
                Some((EXCLUSIVE4, Ok(Default::default()), Some(verf)))
            }
            _ => return Err(Garbage),
        },
        _ => return Err(Garbage),
    };

    let claim_type = r.u32()?;
    let name: Option<&[u8]> = match claim_type {
        CLAIM_NULL => Some(r.opaque(NAME_LIMIT)?),
        CLAIM_PREVIOUS => {
            let _delegate_type = r.u32()?;
            None
        }
        CLAIM_DELEGATE_CUR => {
            let _ = read_stateid(r)?;
            Some(r.opaque(NAME_LIMIT)?)
        }
        CLAIM_DELEGATE_PREV => Some(r.opaque(NAME_LIMIT)?),
        _ => return Err(Garbage),
    };

    let Some(fh) = ctx.current_fh else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };

    if create_mode.is_some() && ctx.policy.read_only {
        out.u32(NFS4ERR_ROFS);
        return Ok(NFS4ERR_ROFS);
    }

    match (fh, name) {
        (Fh::Inode(parent), Some(name)) => {
            let (stat, attrset, before, after) = match create_mode {
                Some((mode, decoded, verf)) => {
                    let decoded = match decoded {
                        Ok(d) => d,
                        Err(code) => {
                            out.u32(code);
                            return Ok(code);
                        }
                    };
                    let how = match mode {
                        UNCHECKED4 => How::Unchecked(decoded.sattr),
                        GUARDED4 => How::Guarded(decoded.sattr),
                        EXCLUSIVE4 => How::Exclusive(verf.unwrap_or([0; 8])),
                        _ => unreachable!(),
                    };
                    match ctx.kernel.create(parent, name, how, ctx.tickets) {
                        Ok((stat, _)) => {
                            if let Some(bt) = decoded.birthtime {
                                ctx.v4.set_birthtime(stat.serial, bt);
                            }
                            let (b, a) = ctx.v4.bump_change(parent);
                            ctx.v4.bump_change(stat.serial);
                            (stat, decoded.applied, b, a)
                        }
                        Err(status) => {
                            let code = status_code(status);
                            out.u32(code);
                            return Ok(code);
                        }
                    }
                }
                None => match ctx.kernel.lookup(parent, name) {
                    Ok((stat, _)) => {
                        if stat.kind == InodeKind::Directory {
                            out.u32(NFS4ERR_ISDIR);
                            return Ok(NFS4ERR_ISDIR);
                        }
                        let c = ctx.v4.change_of(
                            parent,
                            stat.metadata.mtime_seconds,
                            stat.metadata.mtime_nanoseconds,
                        );
                        (stat, Bitmap::default(), c, c)
                    }
                    Err(refused) => {
                        let code = status_code(refused.status);
                        out.u32(code);
                        return Ok(code);
                    }
                },
            };
            let new_fh = Fh::Inode(stat.serial);
            let (sid_seq, sid_other) = ctx.v4.open_state(new_fh);
            ctx.set_current(new_fh, Some(stat));
            out.u32(NFS4_OK);
            write_stateid(out, sid_seq, &sid_other);
            write_cinfo(out, before, after);
            out.u32(OPEN4_RESULT_LOCKTYPE_POSIX);
            write_bitmap(out, attrset);
            out.u32(OPEN_DELEGATE_NONE);
            Ok(NFS4_OK)
        }
        (Fh::AttrDir(parent), Some(name)) => {
            let (create, exclusive, truncate, attrset) = match create_mode {
                Some((mode, decoded, _)) => {
                    let decoded = match decoded {
                        Ok(d) => d,
                        Err(code) => {
                            out.u32(code);
                            return Ok(code);
                        }
                    };
                    (
                        true,
                        mode != UNCHECKED4,
                        decoded.sattr.size,
                        decoded.applied,
                    )
                }
                None => (false, false, None, Bitmap::default()),
            };
            match ctx
                .v4
                .create_or_open_attr(parent, name, create, exclusive, truncate)
            {
                Ok((attr, before, after)) => {
                    let new_fh = Fh::NamedAttr(attr.id);
                    let (sid_seq, sid_other) = ctx.v4.open_state(new_fh);
                    ctx.set_current(new_fh, None);
                    out.u32(NFS4_OK);
                    write_stateid(out, sid_seq, &sid_other);
                    write_cinfo(out, before, after);
                    out.u32(OPEN4_RESULT_LOCKTYPE_POSIX);
                    write_bitmap(out, attrset);
                    out.u32(OPEN_DELEGATE_NONE);
                    Ok(NFS4_OK)
                }
                Err(code) => {
                    out.u32(code);
                    Ok(code)
                }
            }
        }
        (Fh::Inode(serial), None) => {
            let (sid_seq, sid_other) = ctx.v4.open_state(Fh::Inode(serial));
            let c = ctx.v4.change_of(serial, 0, 0);
            out.u32(NFS4_OK);
            write_stateid(out, sid_seq, &sid_other);
            write_cinfo(out, c, c);
            out.u32(OPEN4_RESULT_LOCKTYPE_POSIX);
            write_bitmap(out, Bitmap::default());
            out.u32(OPEN_DELEGATE_NONE);
            Ok(NFS4_OK)
        }
        _ => {
            out.u32(NFS4ERR_INVAL);
            Ok(NFS4ERR_INVAL)
        }
    }
}

pub(super) fn op_read(
    ctx: &mut Context<'_>,
    r: &mut Reader<'_>,
    out: &mut Writer,
) -> Result<u32, Garbage> {
    let _ = read_stateid(r)?;
    let offset = r.u64()?;
    let count = r.u32()?;
    let Some(fh) = ctx.current_fh else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };
    match fh {
        Fh::Inode(serial) => {
            let capped = count.min(TRANSFER_WINDOW) as usize;
            let start_pos = out.len();
            out.reserve(capped + 16);
            out.u32(NFS4_OK);
            let eof_pos = out.len();
            out.bool(false);
            let len_pos = out.len();
            out.u32(0);
            let body_start = out.len();
            let mut at = offset;
            let mut remaining = capped;
            let result: Result<bool, Status> = loop {
                let want = remaining.min(READ_WINDOW) as u32;
                let before = out.len();
                let res = ctx.kernel.read_into(serial, at, want, out.raw_mut());
                match res {
                    Ok(window_eof) => {
                        let got = out.len() - before;
                        at = at.saturating_add(got as u64);
                        remaining -= got;
                        if window_eof || remaining == 0 || got < want as usize {
                            break Ok(window_eof);
                        }
                    }
                    Err(status) => {
                        if out.len() > body_start {
                            break Ok(false);
                        }
                        break Err(status);
                    }
                }
            };
            match result {
                Ok(eof) => {
                    let read_len = out.len() - body_start;
                    out.patch_u32(eof_pos, u32::from(eof));
                    out.patch_u32(len_pos, read_len as u32);
                    out.finish_pad(read_len);
                    Ok(NFS4_OK)
                }
                Err(status) => {
                    out.truncate(start_pos);
                    let code = status_code(status);
                    out.u32(code);
                    Ok(code)
                }
            }
        }
        Fh::NamedAttr(id) => match ctx.v4.get_attr(id) {
            Some(attr) => {
                let total = attr.data.len();
                let start = (offset as usize).min(total);
                let end = start.saturating_add(count as usize).min(total);
                let eof = end >= total;
                out.u32(NFS4_OK).bool(eof).opaque(&attr.data[start..end]);
                Ok(NFS4_OK)
            }
            None => {
                out.u32(NFS4ERR_STALE);
                Ok(NFS4ERR_STALE)
            }
        },
        Fh::AttrDir(_) => {
            out.u32(NFS4ERR_ISDIR);
            Ok(NFS4ERR_ISDIR)
        }
    }
}

pub(super) fn op_write(
    ctx: &mut Context<'_>,
    r: &mut Reader<'_>,
    out: &mut Writer,
) -> Result<u32, Garbage> {
    let _ = read_stateid(r)?;
    let offset = r.u64()?;
    let _stable = r.u32()?;
    let data = r.opaque(WRITE_LIMIT)?;
    if ctx.policy.read_only {
        out.u32(NFS4ERR_ROFS);
        return Ok(NFS4ERR_ROFS);
    }
    let Some(fh) = ctx.current_fh else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };
    match fh {
        Fh::Inode(serial) => match ctx.kernel.write(serial, offset, data, ctx.tickets) {
            Ok((written, (_, after))) => {
                if let Some(st) = after {
                    ctx.cached_stat = Some((serial, st));
                }
                ctx.v4.bump_change(serial);
                out.u32(NFS4_OK)
                    .u32(written)
                    .u32(FILE_SYNC4)
                    .fixed(&ctx.verifier);
                Ok(NFS4_OK)
            }
            Err(status) => {
                let code = status_code(status);
                out.u32(code);
                Ok(code)
            }
        },
        Fh::NamedAttr(id) => match ctx.v4.write_attr(id, offset, data) {
            Ok(written) => {
                out.u32(NFS4_OK)
                    .u32(written)
                    .u32(FILE_SYNC4)
                    .fixed(&ctx.verifier);
                Ok(NFS4_OK)
            }
            Err(code) => {
                out.u32(code);
                Ok(code)
            }
        },
        Fh::AttrDir(_) => {
            out.u32(NFS4ERR_ISDIR);
            Ok(NFS4ERR_ISDIR)
        }
    }
}

pub(super) fn op_setattr(
    ctx: &mut Context<'_>,
    r: &mut Reader<'_>,
    out: &mut Writer,
) -> Result<u32, Garbage> {
    let _ = read_stateid(r)?;
    let identity = (ctx.kernel.identity().uid, ctx.kernel.identity().gid);
    let decoded = decode_fattr4(r, identity)?;
    if ctx.policy.read_only {
        out.u32(NFS4ERR_ROFS);
        write_bitmap(out, Bitmap::default());
        return Ok(NFS4ERR_ROFS);
    }
    let Some(fh) = ctx.current_fh else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        write_bitmap(out, Bitmap::default());
        return Ok(NFS4ERR_NOFILEHANDLE);
    };
    let decoded = match decoded {
        Ok(d) => d,
        Err(code) => {
            out.u32(code);
            write_bitmap(out, Bitmap::default());
            return Ok(code);
        }
    };
    match fh {
        Fh::Inode(serial) => {
            if let Some(bt) = decoded.birthtime {
                ctx.v4.set_birthtime(serial, bt);
            }
            if decoded.sattr == Sattr::default() {
                if decoded.birthtime.is_some() {
                    ctx.v4.bump_change(serial);
                }
                out.u32(NFS4_OK);
                write_bitmap(out, decoded.applied);
                return Ok(NFS4_OK);
            }
            match ctx.kernel.setattr(serial, decoded.sattr, None, ctx.tickets) {
                Ok((stat, _)) => {
                    ctx.cached_stat = Some((serial, stat));
                    ctx.v4.bump_change(serial);
                    out.u32(NFS4_OK);
                    write_bitmap(out, decoded.applied);
                    Ok(NFS4_OK)
                }
                Err(status) => {
                    let code = status_code(status);
                    out.u32(code);
                    write_bitmap(out, Bitmap::default());
                    Ok(code)
                }
            }
        }
        Fh::NamedAttr(id) => {
            let mtime = decoded.sattr.mtime.map(|s| match s {
                layerfs_vfs::requests::write::Stamp::At(t) => t,
                layerfs_vfs::requests::write::Stamp::Processing => crate::v4::state::now_time(),
            });
            match ctx.v4.setattr_attr(id, decoded.sattr.size, mtime) {
                Ok(_) => {
                    out.u32(NFS4_OK);
                    write_bitmap(out, decoded.applied);
                    Ok(NFS4_OK)
                }
                Err(code) => {
                    out.u32(code);
                    write_bitmap(out, Bitmap::default());
                    Ok(code)
                }
            }
        }
        Fh::AttrDir(_) => {
            out.u32(NFS4ERR_INVAL);
            write_bitmap(out, Bitmap::default());
            Ok(NFS4ERR_INVAL)
        }
    }
}

pub(super) fn op_create(
    ctx: &mut Context<'_>,
    r: &mut Reader<'_>,
    out: &mut Writer,
) -> Result<u32, Garbage> {
    let ftype = r.u32()?;
    let link_target = match ftype {
        NF4LNK => Some(r.opaque(PATH_LIMIT)?),
        3 | 4 => {
            let _ = r.u32()?;
            let _ = r.u32()?;
            None
        }
        _ => None,
    };
    let name = r.opaque(NAME_LIMIT)?;
    let identity = (ctx.kernel.identity().uid, ctx.kernel.identity().gid);
    let decoded = decode_fattr4(r, identity)?;
    if ctx.policy.read_only {
        out.u32(NFS4ERR_ROFS);
        return Ok(NFS4ERR_ROFS);
    }
    let Some(Fh::Inode(parent)) = ctx.current_fh else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };
    let decoded = match decoded {
        Ok(d) => d,
        Err(code) => {
            out.u32(code);
            return Ok(code);
        }
    };
    let res = match ftype {
        NF4DIR => ctx.kernel.mkdir(parent, name, decoded.sattr, ctx.tickets),
        NF4LNK => ctx
            .kernel
            .symlink(parent, name, link_target.unwrap_or(b""), ctx.tickets),
        _ => {
            out.u32(NFS4ERR_BADTYPE);
            return Ok(NFS4ERR_BADTYPE);
        }
    };
    match res {
        Ok((stat, _)) => {
            if let Some(bt) = decoded.birthtime {
                ctx.v4.set_birthtime(stat.serial, bt);
            }
            let (before, after) = ctx.v4.bump_change(parent);
            ctx.v4.bump_change(stat.serial);
            ctx.set_current(Fh::Inode(stat.serial), Some(stat));
            out.u32(NFS4_OK);
            write_cinfo(out, before, after);
            write_bitmap(out, decoded.applied);
            Ok(NFS4_OK)
        }
        Err(status) => {
            let code = status_code(status);
            out.u32(code);
            Ok(code)
        }
    }
}

pub(super) fn op_remove(
    ctx: &mut Context<'_>,
    r: &mut Reader<'_>,
    out: &mut Writer,
) -> Result<u32, Garbage> {
    let name = r.opaque(NAME_LIMIT)?;
    if ctx.policy.read_only {
        out.u32(NFS4ERR_ROFS);
        return Ok(NFS4ERR_ROFS);
    }
    let Some(fh) = ctx.current_fh else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };
    match fh {
        Fh::Inode(parent) => {
            let res = match ctx.kernel.remove(parent, name, ctx.tickets) {
                Err(Status::IsDir) => ctx.kernel.rmdir(parent, name, ctx.tickets),
                other => other,
            };
            match res {
                Ok((_, after)) => {
                    if let Some(st) = after {
                        ctx.cached_stat = Some((parent, st));
                    }
                    let (before, after) = ctx.v4.bump_change(parent);
                    out.u32(NFS4_OK);
                    write_cinfo(out, before, after);
                    Ok(NFS4_OK)
                }
                Err(status) => {
                    let code = status_code(status);
                    out.u32(code);
                    Ok(code)
                }
            }
        }
        Fh::AttrDir(parent) => match ctx.v4.remove_attr(parent, name) {
            Ok((before, after)) => {
                out.u32(NFS4_OK);
                write_cinfo(out, before, after);
                Ok(NFS4_OK)
            }
            Err(code) => {
                out.u32(code);
                Ok(code)
            }
        },
        Fh::NamedAttr(_) => {
            out.u32(NFS4ERR_NOTDIR);
            Ok(NFS4ERR_NOTDIR)
        }
    }
}

pub(super) fn op_rename(
    ctx: &mut Context<'_>,
    r: &mut Reader<'_>,
    out: &mut Writer,
) -> Result<u32, Garbage> {
    let oldname = r.opaque(NAME_LIMIT)?;
    let newname = r.opaque(NAME_LIMIT)?;
    if ctx.policy.read_only {
        out.u32(NFS4ERR_ROFS);
        return Ok(NFS4ERR_ROFS);
    }
    let (Some(Fh::Inode(from)), Some(Fh::Inode(to))) = (ctx.saved_fh, ctx.current_fh) else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };
    match ctx.kernel.rename(from, oldname, to, newname, ctx.tickets) {
        Ok([_, (_, to_after)]) => {
            if let Some(st) = to_after {
                ctx.cached_stat = Some((to, st));
            }
            let (sb, sa) = ctx.v4.bump_change(from);
            let (tb, ta) = if to == from {
                (sb, sa)
            } else {
                ctx.v4.bump_change(to)
            };
            out.u32(NFS4_OK);
            write_cinfo(out, sb, sa);
            write_cinfo(out, tb, ta);
            Ok(NFS4_OK)
        }
        Err(status) => {
            let code = status_code(status);
            out.u32(code);
            Ok(code)
        }
    }
}

pub(super) fn op_link(
    ctx: &mut Context<'_>,
    r: &mut Reader<'_>,
    out: &mut Writer,
) -> Result<u32, Garbage> {
    let newname = r.opaque(NAME_LIMIT)?;
    if ctx.policy.read_only {
        out.u32(NFS4ERR_ROFS);
        return Ok(NFS4ERR_ROFS);
    }
    let (Some(Fh::Inode(serial)), Some(Fh::Inode(parent))) = (ctx.saved_fh, ctx.current_fh) else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };
    match ctx.kernel.link(serial, parent, newname, ctx.tickets) {
        Ok((_, (_, after))) => {
            if let Some(st) = after {
                ctx.cached_stat = Some((parent, st));
            }
            let (before, after) = ctx.v4.bump_change(parent);
            ctx.v4.bump_change(serial);
            out.u32(NFS4_OK);
            write_cinfo(out, before, after);
            Ok(NFS4_OK)
        }
        Err(status) => {
            let code = status_code(status);
            out.u32(code);
            Ok(code)
        }
    }
}

pub(super) fn op_readlink(ctx: &mut Context<'_>, out: &mut Writer) -> Result<u32, Garbage> {
    let Some(Fh::Inode(serial)) = ctx.current_fh else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };
    match ctx.kernel.readlink(serial) {
        Ok(target) => {
            out.u32(NFS4_OK).opaque(&target);
            Ok(NFS4_OK)
        }
        Err(status) => {
            let code = status_code(status);
            out.u32(code);
            Ok(code)
        }
    }
}

pub(super) fn op_readdir(
    ctx: &mut Context<'_>,
    r: &mut Reader<'_>,
    out: &mut Writer,
) -> Result<u32, Garbage> {
    let cookie = r.u64()?;
    let verf_slice = r.fixed(8)?;
    let mut verf_bytes = [0u8; 8];
    verf_bytes.copy_from_slice(verf_slice);
    let verifier = u64::from_be_bytes(verf_bytes);
    let _dircount = r.u32()?;
    let maxcount = r.u32()? as usize;
    let attr_req = read_bitmap(r)?;

    let Some(fh) = ctx.current_fh else {
        out.u32(NFS4ERR_NOFILEHANDLE);
        return Ok(NFS4ERR_NOFILEHANDLE);
    };

    match fh {
        Fh::AttrDir(parent) => {
            let attrs = ctx.v4.list_attrs(parent);
            let mut body = Writer::with_capacity(maxcount.min(16 * 1024));
            let mut used = 48usize;
            let mut count = 0usize;
            let mut eof = true;
            for (idx, attr) in attrs.iter().enumerate() {
                let entry_cookie = (idx as u64) + 3;
                if entry_cookie <= cookie {
                    continue;
                }
                let mut item = Writer::with_capacity(256);
                item.bool(true).u64(entry_cookie).opaque(&attr.name);
                let fh_bytes = attr_req
                    .has(FATTR4_FILEHANDLE)
                    .then(|| ctx.encode_fh(Fh::NamedAttr(attr.id)));
                let subject = AttrSubject::from_named_attr(attr, fh_bytes.as_deref());
                encode_fattr4(ctx.kernel, attr_req, &subject, &mut item);
                if used + item.len() > maxcount {
                    eof = false;
                    break;
                }
                used += item.len();
                count += 1;
                body.raw_mut().extend_from_slice(item.as_bytes());
            }
            if count == 0 && !eof {
                out.u32(NFS4ERR_TOOSMALL);
                return Ok(NFS4ERR_TOOSMALL);
            }
            out.u32(NFS4_OK);
            out.u64(1);
            out.raw_mut().extend_from_slice(body.as_bytes());
            out.bool(false).bool(eof);
            Ok(NFS4_OK)
        }
        Fh::Inode(serial) => {
            let plus = !attr_req.is_empty();
            let wants_handle = attr_req.has(FATTR4_FILEHANDLE);
            let handle = if cookie == 0 {
                match ctx.kernel.open_directory(serial) {
                    Ok(h) => h,
                    Err(status) => {
                        let code = status_code(status);
                        out.u32(code);
                        return Ok(code);
                    }
                }
            } else {
                match ctx.kernel.directory(serial, verifier) {
                    Some(h) => h,
                    None => {
                        out.u32(NFS4ERR_BAD_COOKIE);
                        return Ok(NFS4ERR_BAD_COOKIE);
                    }
                }
            };
            let (services, id) = match ctx.kernel.request() {
                Ok(v) => v,
                Err(status) => {
                    let code = status_code(status);
                    out.u32(code);
                    return Ok(code);
                }
            };
            let stream = match wait(DirectoryStream::prepare(
                services,
                ctx.kernel.mount(),
                id,
                serial,
                handle,
                cookie,
                plus,
            )) {
                Ok(s) => s,
                Err(err) => {
                    let code = dir_fail_code(err);
                    out.u32(code);
                    return Ok(code);
                }
            };
            // Record `..` parent mapping if present in dots, but do NOT emit `.` or `..` (RFC 7530 §16.24.3).
            for (name, dot_serial, _) in stream.dots() {
                if name == ".." && dot_serial != serial {
                    ctx.kernel.saw_directory(serial, dot_serial);
                }
            }
            let mut body = Writer::with_capacity(maxcount.min(64 * 1024));
            let mut used = 48usize;
            let mut count = 0usize;
            let eof = match wait(stream.next()) {
                Ok(DirectoryStep::End(_)) => true,
                Ok(DirectoryStep::Batch(mut batch)) => {
                    let handed_out = wants_handle && batch.publishes();
                    let prefix = if batch.needs_attributes() {
                        let mut est = used;
                        let est_attr = 192
                            + if handed_out {
                                opaque_size(HANDLE_BYTES)
                            } else {
                                0
                            };
                        let prefix = batch
                            .entries()
                            .take_while(|(entry, _)| {
                                est += 12 + opaque_size(entry.name.len()) + est_attr;
                                est <= maxcount
                            })
                            .count();
                        if let Err(err) = wait(batch.refresh_attributes(prefix)) {
                            let code = status_code(failure(err));
                            out.u32(code);
                            return Ok(code);
                        }
                        prefix
                    } else {
                        usize::MAX
                    };
                    let mut accepted = 0usize;
                    let mut handed: Vec<(ViewStat, Vec<u8>)> = Vec::new();
                    let mut listed_dirs = Vec::new();
                    for (entry, entry_cookie) in batch.entries().take(prefix) {
                        let mut item = Writer::with_capacity(256);
                        item.bool(true).u64(entry_cookie).opaque(&entry.name);
                        let mut entry_req = attr_req;
                        let hand_out = handed_out && entry.stat.is_some();
                        if !hand_out {
                            entry_req.0[0] &= !(1u32 << FATTR4_FILEHANDLE);
                        }
                        if let Some(stat) = entry.stat.as_ref() {
                            let fh_bytes = hand_out.then(|| ctx.kernel.encode(entry.serial));
                            let subject = AttrSubject::from_stat(
                                ctx.kernel.identity(),
                                stat,
                                ctx.v4,
                                fh_bytes.as_deref(),
                            );
                            encode_fattr4(ctx.kernel, entry_req, &subject, &mut item);
                        } else {
                            let min_req = Bitmap::bit(FATTR4_FILEID);
                            let mut masked = Bitmap([
                                entry_req.0[0] & min_req.0[0],
                                entry_req.0[1] & min_req.0[1],
                            ]);
                            if entry_req.has(FATTR4_TYPE) {
                                masked.set(FATTR4_TYPE);
                            }
                            write_bitmap(&mut item, masked);
                            let lp = item.len();
                            item.u32(0);
                            let bs = item.len();
                            if masked.has(FATTR4_TYPE) {
                                let ft = match entry.kind {
                                    InodeKind::RegularFile => NF4REG,
                                    InodeKind::Directory => NF4DIR,
                                    InodeKind::Symlink => NF4LNK,
                                };
                                item.u32(ft);
                            }
                            if masked.has(FATTR4_FILEID) {
                                item.u64(entry.serial);
                            }
                            let pl = item.len() - bs;
                            item.patch_u32(lp, pl as u32);
                            item.finish_pad(pl);
                        }
                        if used + item.len() > maxcount {
                            break;
                        }
                        used += item.len();
                        count += 1;
                        body.raw_mut().extend_from_slice(item.as_bytes());
                        if let Some(stat) = entry.stat.as_ref().filter(|_| hand_out) {
                            handed.push((stat.clone(), entry.name.clone()));
                        } else if entry.kind == InodeKind::Directory
                            && (!plus || entry.stat.is_some())
                        {
                            listed_dirs.push(entry.serial);
                        }
                        accepted += 1;
                    }
                    let at_end = batch.at_end(accepted);
                    if handed_out {
                        batch.adopt(accepted);
                    }
                    if let Err(err) = wait(batch.accept(accepted)) {
                        let code = dir_fail_code(err);
                        out.u32(code);
                        return Ok(code);
                    }
                    ctx.kernel.refresh_listed_parents(serial, &listed_dirs);
                    for (stat, name) in &handed {
                        ctx.kernel.entry_taken(stat, serial, name);
                    }
                    at_end
                }
                Err(err) => {
                    let code = dir_fail_code(err);
                    out.u32(code);
                    return Ok(code);
                }
            };
            if count == 0 && !eof {
                out.u32(NFS4ERR_TOOSMALL);
                return Ok(NFS4ERR_TOOSMALL);
            }
            out.u32(NFS4_OK);
            out.u64(handle);
            out.raw_mut().extend_from_slice(body.as_bytes());
            out.bool(false).bool(eof);
            Ok(NFS4_OK)
        }
        Fh::NamedAttr(_) => {
            out.u32(NFS4ERR_NOTDIR);
            Ok(NFS4ERR_NOTDIR)
        }
    }
}

fn dir_fail_code(err: DirectoryFailure) -> u32 {
    if err.rewound() {
        NFS4ERR_BAD_COOKIE
    } else {
        status_code(failure(err.reason))
    }
}
