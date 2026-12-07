//! NFSv4.0 (RFC 7530) attribute bitmaps, `fattr4` encoding/decoding, and status mapping.
use crate::{
    kernel::{mutation::Sattr, Kernel},
    procedures::program::TRANSFER_WINDOW,
    protocol::{
        attributes::Status,
        handle::{VERSION_ATTR_DIR, VERSION_NAMED_ATTR},
        xdr::{Garbage, Reader, Writer},
    },
    v4::state::{Fh, NamedAttr, V4State},
};
use layerfs_content::object::inode_leaf::InodeKind;
use layerfs_vfs::{requests::write::Stamp, Time, ViewStat};

// Word 0 attribute bits (0..=31)
pub const FATTR4_SUPPORTED_ATTRS: u32 = 0;
pub const FATTR4_TYPE: u32 = 1;
pub const FATTR4_FH_EXPIRE_TYPE: u32 = 2;
pub const FATTR4_CHANGE: u32 = 3;
pub const FATTR4_SIZE: u32 = 4;
pub const FATTR4_LINK_SUPPORT: u32 = 5;
pub const FATTR4_SYMLINK_SUPPORT: u32 = 6;
pub const FATTR4_NAMED_ATTR: u32 = 7;
pub const FATTR4_FSID: u32 = 8;
pub const FATTR4_UNIQUE_HANDLES: u32 = 9;
pub const FATTR4_LEASE_TIME: u32 = 10;
pub const FATTR4_RDATTR_ERROR: u32 = 11;
pub const FATTR4_CANSETTIME: u32 = 15;
pub const FATTR4_CASE_INSENSITIVE: u32 = 16;
pub const FATTR4_CASE_PRESERVING: u32 = 17;
pub const FATTR4_CHOWN_RESTRICTED: u32 = 18;
pub const FATTR4_FILEHANDLE: u32 = 19;
pub const FATTR4_FILEID: u32 = 20;
pub const FATTR4_FILES_AVAIL: u32 = 21;
pub const FATTR4_FILES_FREE: u32 = 22;
pub const FATTR4_FILES_TOTAL: u32 = 23;
pub const FATTR4_HOMOGENEOUS: u32 = 26;
pub const FATTR4_MAXFILESIZE: u32 = 27;
pub const FATTR4_MAXLINK: u32 = 28;
pub const FATTR4_MAXNAME: u32 = 29;
pub const FATTR4_MAXREAD: u32 = 30;
pub const FATTR4_MAXWRITE: u32 = 31;

// Word 1 attribute bits (32..=63)
pub const FATTR4_MODE: u32 = 33;
pub const FATTR4_NO_TRUNC: u32 = 34;
pub const FATTR4_NUMLINKS: u32 = 35;
pub const FATTR4_OWNER: u32 = 36;
pub const FATTR4_OWNER_GROUP: u32 = 37;
pub const FATTR4_RAWDEV: u32 = 41;
pub const FATTR4_SPACE_AVAIL: u32 = 42;
pub const FATTR4_SPACE_FREE: u32 = 43;
pub const FATTR4_SPACE_TOTAL: u32 = 44;
pub const FATTR4_SPACE_USED: u32 = 45;
pub const FATTR4_TIME_ACCESS: u32 = 47;
pub const FATTR4_TIME_ACCESS_SET: u32 = 48;
pub const FATTR4_TIME_CREATE: u32 = 50;
pub const FATTR4_TIME_DELTA: u32 = 51;
pub const FATTR4_TIME_METADATA: u32 = 52;
pub const FATTR4_TIME_MODIFY: u32 = 53;
pub const FATTR4_TIME_MODIFY_SET: u32 = 54;
pub const FATTR4_MOUNTED_ON_FILEID: u32 = 55;

pub const NF4REG: u32 = 1;
pub const NF4DIR: u32 = 2;
pub const NF4LNK: u32 = 5;
pub const NF4ATTRDIR: u32 = 8;
pub const NF4NAMEDATTR: u32 = 9;

const DECLARED_BYTES: u64 = (1u64 << 30) * 4096;
const DECLARED_FILES: u64 = 1u64 << 30;
const LEASE_SECONDS: u32 = 90;

/// Two-word NFSv4.0 attribute bitmap (covers attributes 0..=63).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Bitmap(pub [u32; 2]);

impl Bitmap {
    pub const fn bit(attr: u32) -> Self {
        let mut w = [0u32; 2];
        if attr < 32 {
            w[0] = 1u32 << attr;
        } else if attr < 64 {
            w[1] = 1u32 << (attr - 32);
        }
        Self(w)
    }
    pub const fn set(&mut self, attr: u32) {
        if attr < 32 {
            self.0[0] |= 1u32 << attr;
        } else if attr < 64 {
            self.0[1] |= 1u32 << (attr - 32);
        }
    }
    pub const fn has(&self, attr: u32) -> bool {
        if attr < 32 {
            (self.0[0] & (1u32 << attr)) != 0
        } else if attr < 64 {
            (self.0[1] & (1u32 << (attr - 32))) != 0
        } else {
            false
        }
    }
    pub const fn is_empty(&self) -> bool {
        self.0[0] == 0 && self.0[1] == 0
    }
}

pub(crate) const fn supported_bitmap() -> Bitmap {
    let mut b = Bitmap([0, 0]);
    b.set(FATTR4_SUPPORTED_ATTRS);
    b.set(FATTR4_TYPE);
    b.set(FATTR4_FH_EXPIRE_TYPE);
    b.set(FATTR4_CHANGE);
    b.set(FATTR4_SIZE);
    b.set(FATTR4_LINK_SUPPORT);
    b.set(FATTR4_SYMLINK_SUPPORT);
    b.set(FATTR4_NAMED_ATTR);
    b.set(FATTR4_FSID);
    b.set(FATTR4_UNIQUE_HANDLES);
    b.set(FATTR4_LEASE_TIME);
    b.set(FATTR4_RDATTR_ERROR);
    b.set(FATTR4_CANSETTIME);
    b.set(FATTR4_CASE_INSENSITIVE);
    b.set(FATTR4_CASE_PRESERVING);
    b.set(FATTR4_CHOWN_RESTRICTED);
    b.set(FATTR4_FILEHANDLE);
    b.set(FATTR4_FILEID);
    b.set(FATTR4_FILES_AVAIL);
    b.set(FATTR4_FILES_FREE);
    b.set(FATTR4_FILES_TOTAL);
    b.set(FATTR4_HOMOGENEOUS);
    b.set(FATTR4_MAXFILESIZE);
    b.set(FATTR4_MAXLINK);
    b.set(FATTR4_MAXNAME);
    b.set(FATTR4_MAXREAD);
    b.set(FATTR4_MAXWRITE);
    b.set(FATTR4_MODE);
    b.set(FATTR4_NO_TRUNC);
    b.set(FATTR4_NUMLINKS);
    b.set(FATTR4_OWNER);
    b.set(FATTR4_OWNER_GROUP);
    b.set(FATTR4_RAWDEV);
    b.set(FATTR4_SPACE_AVAIL);
    b.set(FATTR4_SPACE_FREE);
    b.set(FATTR4_SPACE_TOTAL);
    b.set(FATTR4_SPACE_USED);
    b.set(FATTR4_TIME_ACCESS);
    b.set(FATTR4_TIME_ACCESS_SET);
    b.set(FATTR4_TIME_CREATE);
    b.set(FATTR4_TIME_DELTA);
    b.set(FATTR4_TIME_METADATA);
    b.set(FATTR4_TIME_MODIFY);
    b.set(FATTR4_TIME_MODIFY_SET);
    b.set(FATTR4_MOUNTED_ON_FILEID);
    b
}

pub(crate) fn read_bitmap(r: &mut Reader<'_>) -> Result<Bitmap, Garbage> {
    let count = r.u32()? as usize;
    if count > 16 {
        return Err(Garbage);
    }
    let mut w = [0u32; 2];
    for i in 0..count {
        let word = r.u32()?;
        if let Some(slot) = w.get_mut(i) {
            *slot = word;
        }
    }
    Ok(Bitmap(w))
}

pub(crate) fn write_bitmap(out: &mut Writer, b: Bitmap) {
    if b.0[1] != 0 {
        out.u32(2).u32(b.0[0]).u32(b.0[1]);
    } else if b.0[0] != 0 {
        out.u32(1).u32(b.0[0]);
    } else {
        out.u32(0);
    }
}

pub(crate) fn status_code(status: Status) -> u32 {
    status.code()
}

/// Logical object snapshot for encoding `fattr4`.
pub(crate) struct AttrSubject<'a> {
    pub fh: Fh,
    pub ftype: u32,
    pub fileid: u64,
    pub size: u64,
    pub mode: u32,
    pub nlink: u32,
    pub mtime: Time,
    pub birthtime: Time,
    pub change: u64,
    pub has_named_attr: bool,
    pub handle_bytes: Option<&'a [u8]>,
}

impl<'a> AttrSubject<'a> {
    pub fn from_stat(
        identity: crate::protocol::attributes::Identity,
        stat: &ViewStat,
        v4: &V4State,
        handle_bytes: Option<&'a [u8]>,
    ) -> Self {
        let ftype = match stat.kind {
            InodeKind::RegularFile => NF4REG,
            InodeKind::Directory => NF4DIR,
            InodeKind::Symlink => NF4LNK,
        };
        let mtime = Time {
            seconds: stat.metadata.mtime_seconds,
            nanoseconds: stat.metadata.mtime_nanoseconds.min(999_999_999),
        };
        let birthtime = v4.birthtime(stat.serial).unwrap_or(mtime);
        let change = v4.change_of(stat.serial, mtime.seconds, mtime.nanoseconds);
        Self {
            fh: Fh::Inode(stat.serial),
            ftype,
            fileid: stat.serial,
            size: stat.logical_len,
            mode: stat.metadata.mode & 0o7777,
            nlink: identity.nlink(stat),
            mtime,
            birthtime,
            change,
            has_named_attr: v4.has_named_attrs(stat.serial),
            handle_bytes,
        }
    }

    pub fn from_attr_dir(parent_serial: u64, v4: &V4State, handle_bytes: Option<&'a [u8]>) -> Self {
        let now = crate::v4::state::now_time();
        let count = v4.attr_dir_count(parent_serial);
        let change = v4.change_of(parent_serial, now.seconds, now.nanoseconds);
        Self {
            fh: Fh::AttrDir(parent_serial),
            ftype: NF4ATTRDIR,
            fileid: (1u64 << 62) | parent_serial,
            size: (count as u64) * 64,
            mode: 0o755,
            nlink: 2,
            mtime: now,
            birthtime: now,
            change,
            has_named_attr: false,
            handle_bytes,
        }
    }

    pub fn from_named_attr(attr: &NamedAttr, handle_bytes: Option<&'a [u8]>) -> Self {
        Self {
            fh: Fh::NamedAttr(attr.id),
            ftype: NF4NAMEDATTR,
            fileid: (1u64 << 63) | attr.id,
            size: attr.data.len() as u64,
            mode: 0o644,
            nlink: 1,
            mtime: attr.mtime,
            birthtime: attr.mtime,
            change: attr.change,
            has_named_attr: false,
            handle_bytes,
        }
    }
}

fn fmt_u32(mut n: u32, buf: &mut [u8; 16]) -> &[u8] {
    if n == 0 {
        buf[15] = b'0';
        return &buf[15..];
    }
    let mut pos = buf.len();
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &buf[pos..]
}

fn write_nfstime(out: &mut Writer, t: Time) {
    out.u64(t.seconds as u64)
        .u32(t.nanoseconds.min(999_999_999));
}

/// Encodes `fattr4` (mask + opaque attrlist) for `subject` honoring `req`.
pub(crate) fn encode_fattr4(
    kernel: &Kernel,
    req: Bitmap,
    subject: &AttrSubject<'_>,
    out: &mut Writer,
) {
    let sup = supported_bitmap();
    // Filter to readable supported attributes (exclude write-only *_SET bits).
    let mut mask = Bitmap([req.0[0] & sup.0[0], req.0[1] & sup.0[1]]);
    mask.0[1] &= !(1u32 << (FATTR4_TIME_ACCESS_SET - 32));
    mask.0[1] &= !(1u32 << (FATTR4_TIME_MODIFY_SET - 32));
    if subject.handle_bytes.is_none() && mask.has(FATTR4_FILEHANDLE) {
        // Compute handle on demand if caller didn't pre-supply one.
    }
    write_bitmap(out, mask);

    let len_pos = out.len();
    out.u32(0); // placeholder for attr_vals opaque length
    let body_start = out.len();

    let fsid_minor = kernel.identity().fsid;

    // Word 0 in strictly ascending bit order (RFC 7530 §5.1).
    if mask.has(FATTR4_SUPPORTED_ATTRS) {
        write_bitmap(out, sup);
    }
    if mask.has(FATTR4_TYPE) {
        out.u32(subject.ftype);
    }
    if mask.has(FATTR4_FH_EXPIRE_TYPE) {
        out.u32(0); // FH4_PERSISTENT
    }
    if mask.has(FATTR4_CHANGE) {
        out.u64(subject.change);
    }
    if mask.has(FATTR4_SIZE) {
        out.u64(subject.size);
    }
    if mask.has(FATTR4_LINK_SUPPORT) {
        out.bool(true);
    }
    if mask.has(FATTR4_SYMLINK_SUPPORT) {
        out.bool(true);
    }
    if mask.has(FATTR4_NAMED_ATTR) {
        out.bool(subject.has_named_attr);
    }
    if mask.has(FATTR4_FSID) {
        out.u64(1).u64(fsid_minor);
    }
    if mask.has(FATTR4_UNIQUE_HANDLES) {
        out.bool(true);
    }
    if mask.has(FATTR4_LEASE_TIME) {
        out.u32(LEASE_SECONDS);
    }
    if mask.has(FATTR4_RDATTR_ERROR) {
        out.u32(0);
    }
    if mask.has(FATTR4_CANSETTIME) {
        out.bool(true);
    }
    if mask.has(FATTR4_CASE_INSENSITIVE) {
        out.bool(false);
    }
    if mask.has(FATTR4_CASE_PRESERVING) {
        out.bool(true);
    }
    if mask.has(FATTR4_CHOWN_RESTRICTED) {
        out.bool(true);
    }
    if mask.has(FATTR4_FILEHANDLE) {
        if let Some(bytes) = subject.handle_bytes {
            out.opaque(bytes);
        } else {
            let encoded = match subject.fh {
                Fh::Inode(s) => kernel.encode(s),
                Fh::AttrDir(s) => kernel.encode_kind(VERSION_ATTR_DIR, s),
                Fh::NamedAttr(id) => kernel.encode_kind(VERSION_NAMED_ATTR, id),
            };
            out.opaque(&encoded);
        }
    }
    if mask.has(FATTR4_FILEID) {
        out.u64(subject.fileid);
    }
    if mask.has(FATTR4_FILES_AVAIL) {
        out.u64(DECLARED_FILES);
    }
    if mask.has(FATTR4_FILES_FREE) {
        out.u64(DECLARED_FILES);
    }
    if mask.has(FATTR4_FILES_TOTAL) {
        out.u64(DECLARED_FILES);
    }
    if mask.has(FATTR4_HOMOGENEOUS) {
        out.bool(true);
    }
    if mask.has(FATTR4_MAXFILESIZE) {
        out.u64(i64::MAX as u64);
    }
    if mask.has(FATTR4_MAXLINK) {
        out.u32(32_767);
    }
    if mask.has(FATTR4_MAXNAME) {
        out.u32(255);
    }
    if mask.has(FATTR4_MAXREAD) {
        out.u64(u64::from(TRANSFER_WINDOW));
    }
    if mask.has(FATTR4_MAXWRITE) {
        out.u64(u64::from(TRANSFER_WINDOW));
    }

    // Word 1 in strictly ascending bit order.
    if mask.has(FATTR4_MODE) {
        out.u32(subject.mode);
    }
    if mask.has(FATTR4_NO_TRUNC) {
        out.bool(true);
    }
    if mask.has(FATTR4_NUMLINKS) {
        out.u32(subject.nlink);
    }
    if mask.has(FATTR4_OWNER) {
        let mut buf = [0u8; 16];
        out.opaque(fmt_u32(kernel.identity().uid, &mut buf));
    }
    if mask.has(FATTR4_OWNER_GROUP) {
        let mut buf = [0u8; 16];
        out.opaque(fmt_u32(kernel.identity().gid, &mut buf));
    }
    if mask.has(FATTR4_RAWDEV) {
        out.u32(0).u32(0);
    }
    if mask.has(FATTR4_SPACE_AVAIL) {
        out.u64(DECLARED_BYTES);
    }
    if mask.has(FATTR4_SPACE_FREE) {
        out.u64(DECLARED_BYTES);
    }
    if mask.has(FATTR4_SPACE_TOTAL) {
        out.u64(DECLARED_BYTES);
    }
    if mask.has(FATTR4_SPACE_USED) {
        out.u64(subject.size.div_ceil(4096).saturating_mul(4096));
    }
    if mask.has(FATTR4_TIME_ACCESS) {
        write_nfstime(out, subject.mtime);
    }
    if mask.has(FATTR4_TIME_CREATE) {
        write_nfstime(out, subject.birthtime);
    }
    if mask.has(FATTR4_TIME_DELTA) {
        out.u64(0).u32(1);
    }
    if mask.has(FATTR4_TIME_METADATA) {
        write_nfstime(out, subject.mtime);
    }
    if mask.has(FATTR4_TIME_MODIFY) {
        write_nfstime(out, subject.mtime);
    }
    if mask.has(FATTR4_MOUNTED_ON_FILEID) {
        out.u64(subject.fileid);
    }

    let payload_len = out.len() - body_start;
    out.patch_u32(len_pos, payload_len as u32);
    out.finish_pad(payload_len);
}

/// Decoded `fattr4` values for `SETATTR` / `OPEN` / `CREATE`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DecodedSetAttr {
    pub sattr: Sattr,
    pub birthtime: Option<Time>,
    pub applied: Bitmap,
}

fn parse_id_str(bytes: &[u8]) -> Option<u32> {
    let s = std::str::from_utf8(bytes).ok()?;
    let head = s.split('@').next().unwrap_or(s);
    head.parse::<u32>().ok()
}

/// Decodes `fattr4` in a SETATTR / OPEN / CREATE request.
pub(crate) fn decode_fattr4(
    r: &mut Reader<'_>,
    identity: (u32, u32),
) -> Result<Result<DecodedSetAttr, u32>, Garbage> {
    let mask = read_bitmap(r)?;
    let raw = r.opaque(64 * 1024)?;
    let mut vals = Reader::new(raw);
    let mut out = DecodedSetAttr::default();

    for bit in 0..64u32 {
        if !mask.has(bit) {
            continue;
        }
        match bit {
            FATTR4_SIZE => {
                out.sattr.size = Some(vals.u64()?);
                out.applied.set(bit);
            }
            FATTR4_MODE => {
                out.sattr.mode = Some(vals.u32()? & 0o7777);
                out.applied.set(bit);
            }
            FATTR4_OWNER => {
                let bytes = vals.opaque(1024)?;
                if let Some(uid) = parse_id_str(bytes) {
                    if uid != identity.0 {
                        out.sattr.uid = Some(uid);
                    }
                }
                out.applied.set(bit);
            }
            FATTR4_OWNER_GROUP => {
                let bytes = vals.opaque(1024)?;
                if let Some(gid) = parse_id_str(bytes) {
                    if gid != identity.1 {
                        out.sattr.gid = Some(gid);
                    }
                }
                out.applied.set(bit);
            }
            FATTR4_TIME_ACCESS_SET => {
                match vals.u32()? {
                    0 => {}
                    1 => {
                        let _ = vals.u64()?;
                        let _ = vals.u32()?;
                    }
                    _ => return Err(Garbage),
                }
                out.applied.set(bit);
            }
            FATTR4_TIME_CREATE => {
                let sec = vals.u64()? as i64;
                let nsec = vals.u32()?.min(999_999_999);
                out.birthtime = Some(Time {
                    seconds: sec,
                    nanoseconds: nsec,
                });
                out.applied.set(bit);
            }
            FATTR4_TIME_MODIFY_SET => {
                match vals.u32()? {
                    0 => out.sattr.mtime = Some(Stamp::Processing),
                    1 => {
                        let sec = vals.u64()? as i64;
                        let nsec = vals.u32()?.min(999_999_999);
                        out.sattr.mtime = Some(Stamp::At(Time {
                            seconds: sec,
                            nanoseconds: nsec,
                        }));
                    }
                    _ => return Err(Garbage),
                }
                out.applied.set(bit);
            }
            // Reject unsupported writable attributes cleanly with NFS4ERR_ATTRNOTSUPP (10032)
            _ => return Ok(Err(10032)),
        }
    }
    Ok(Ok(out))
}
