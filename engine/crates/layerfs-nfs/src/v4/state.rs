//! Per-export NFSv4.0 client, stateid, birthtime and bounded named-attribute state.
use layerfs_vfs::Time;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};

/// Bounded resident budget for NFSv4 named attributes (xattrs / resource forks).
const NAMED_ATTR_BYTES_LIMIT: usize = 64 * 1024 * 1024;
/// Maximum distinct named attributes kept in export memory.
const NAMED_ATTR_COUNT_LIMIT: usize = 65_536;
/// Maximum per-inode birthtimes remembered for the export.
const BIRTHTIME_LIMIT: usize = 65_536;
/// Maximum open stateids retained before evicting oldest unused entries.
const OPEN_STATE_LIMIT: usize = 16_384;

/// A decoded NFSv4 current/saved filehandle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Fh {
    /// Workspace inode (version 1).
    Inode(u64),
    /// Named-attribute directory of Workspace inode `serial` (version 2).
    AttrDir(u64),
    /// Named-attribute file `attr_id` (version 3).
    NamedAttr(u64),
}

/// One named attribute (extended attribute) held in export memory.
#[derive(Clone, Debug)]
pub(crate) struct NamedAttr {
    pub id: u64,
    pub parent_serial: u64,
    pub name: Vec<u8>,
    pub data: Vec<u8>,
    pub mtime: Time,
    pub change: u64,
}

/// Minimal open stateid tracking for RFC 7530 OPEN / CLOSE / READ / WRITE.
#[derive(Clone, Debug)]
pub(crate) struct OpenState {
    pub seqid: u32,
}

#[derive(Default)]
struct Inner {
    next_clientid: u64,
    next_state_other: u64,
    next_attr_id: u64,
    change_seq: u64,
    clients: HashMap<u64, ([u8; 8], bool)>,
    open_states: HashMap<[u8; 12], OpenState>,
    /// parent_serial -> (attr_name -> attr_id)
    by_parent: HashMap<u64, BTreeMap<Vec<u8>, u64>>,
    /// attr_id -> NamedAttr
    attrs: HashMap<u64, NamedAttr>,
    attr_bytes: usize,
    birthtimes: HashMap<u64, Time>,
    /// Per-serial monotonic change counter for directories/files.
    changes: HashMap<u64, u64>,
}

/// Export-wide NFSv4.0 state shared across connections and worker threads.
#[derive(Default)]
pub struct V4State {
    inner: Mutex<Inner>,
    has_attrs: AtomicBool,
    has_birthtimes: AtomicBool,
    has_changes: AtomicBool,
}

pub(crate) fn now_time() -> Time {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => Time {
            seconds: d.as_secs() as i64,
            nanoseconds: d.subsec_nanos(),
        },
        Err(_) => Time {
            seconds: 0,
            nanoseconds: 0,
        },
    }
}

impl V4State {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    pub(crate) fn set_client_id(&self, _verifier: [u8; 8], _id: &[u8]) -> (u64, [u8; 8]) {
        let mut s = self.lock();
        s.next_clientid = s.next_clientid.wrapping_add(1).max(1);
        let clientid = s.next_clientid;
        let confirm = clientid.to_be_bytes();
        s.clients.insert(clientid, (confirm, false));
        (clientid, confirm)
    }

    pub(crate) fn confirm_client_id(&self, clientid: u64, confirm: [u8; 8]) -> bool {
        let mut s = self.lock();
        if let Some((expected, confirmed)) = s.clients.get_mut(&clientid) {
            if *expected == confirm {
                *confirmed = true;
                return true;
            }
        }
        false
    }

    pub(crate) fn renew(&self, clientid: u64) -> bool {
        self.lock().clients.contains_key(&clientid)
    }

    pub(crate) fn open_state(&self, _fh: Fh) -> (u32, [u8; 12]) {
        let mut s = self.lock();
        if s.open_states.len() >= OPEN_STATE_LIMIT {
            s.open_states.clear();
        }
        s.next_state_other = s.next_state_other.wrapping_add(1).max(1);
        let mut other = [0u8; 12];
        other[4..12].copy_from_slice(&s.next_state_other.to_be_bytes());
        s.open_states.insert(other, OpenState { seqid: 1 });
        (1, other)
    }

    pub(crate) fn confirm_open(&self, other: [u8; 12]) -> (u32, [u8; 12]) {
        let mut s = self.lock();
        if let Some(st) = s.open_states.get_mut(&other) {
            st.seqid = st.seqid.wrapping_add(1).max(1);
            return (st.seqid, other);
        }
        (2, other)
    }

    pub(crate) fn close_state(&self, other: [u8; 12]) -> (u32, [u8; 12]) {
        let mut s = self.lock();
        let seq = s
            .open_states
            .remove(&other)
            .map_or(1, |st| st.seqid.wrapping_add(1).max(1));
        (seq, [0u8; 12])
    }

    pub(crate) fn change_of(&self, serial: u64, fallback_sec: i64, fallback_nsec: u32) -> u64 {
        if self.has_changes.load(Ordering::Relaxed) {
            if let Some(&c) = self.lock().changes.get(&serial) {
                return c;
            }
        }
        ((fallback_sec as u64) << 30) ^ u64::from(fallback_nsec)
    }

    pub(crate) fn bump_change(&self, serial: u64) -> (u64, u64) {
        let mut s = self.lock();
        let before = s.changes.get(&serial).copied().unwrap_or(1);
        s.change_seq = s.change_seq.wrapping_add(1).max(2);
        let after = s.change_seq.max(before.wrapping_add(1));
        if s.changes.len() >= 131_072 && !s.changes.contains_key(&serial) {
            s.changes.clear();
        }
        s.changes.insert(serial, after);
        self.has_changes.store(true, Ordering::Relaxed);
        (before, after)
    }

    pub(crate) fn birthtime(&self, serial: u64) -> Option<Time> {
        if !self.has_birthtimes.load(Ordering::Relaxed) {
            return None;
        }
        self.lock().birthtimes.get(&serial).copied()
    }

    pub(crate) fn set_birthtime(&self, serial: u64, time: Time) {
        let mut s = self.lock();
        if s.birthtimes.len() >= BIRTHTIME_LIMIT && !s.birthtimes.contains_key(&serial) {
            s.birthtimes.clear();
        }
        s.birthtimes.insert(serial, time);
        self.has_birthtimes.store(true, Ordering::Relaxed);
    }

    pub(crate) fn has_named_attrs(&self, serial: u64) -> bool {
        if !self.has_attrs.load(Ordering::Relaxed) {
            return false;
        }
        self.lock()
            .by_parent
            .get(&serial)
            .is_some_and(|map| !map.is_empty())
    }

    pub(crate) fn attr_dir_count(&self, serial: u64) -> usize {
        self.lock().by_parent.get(&serial).map_or(0, BTreeMap::len)
    }

    pub(crate) fn lookup_attr(&self, parent: u64, name: &[u8]) -> Option<NamedAttr> {
        let s = self.lock();
        let id = *s.by_parent.get(&parent)?.get(name)?;
        s.attrs.get(&id).cloned()
    }

    pub(crate) fn get_attr(&self, attr_id: u64) -> Option<NamedAttr> {
        self.lock().attrs.get(&attr_id).cloned()
    }

    pub(crate) fn list_attrs(&self, parent: u64) -> Vec<NamedAttr> {
        let s = self.lock();
        let Some(map) = s.by_parent.get(&parent) else {
            return Vec::new();
        };
        map.values()
            .filter_map(|id| s.attrs.get(id).cloned())
            .collect()
    }

    pub(crate) fn create_or_open_attr(
        &self,
        parent: u64,
        name: &[u8],
        create: bool,
        exclusive: bool,
        truncate: Option<u64>,
    ) -> Result<(NamedAttr, u64, u64), u32> {
        let mut s = self.lock();
        let existing_id = s.by_parent.get(&parent).and_then(|m| m.get(name).copied());
        if let Some(id) = existing_id {
            if create && exclusive {
                return Err(17); // NFS4ERR_EXIST
            }
            let (before, after, cloned) = {
                let mut byte_delta: Option<(usize, usize)> = None;
                let mut bumped = false;
                let next_change = s.change_seq.wrapping_add(1).max(2);
                let attr = s.attrs.get_mut(&id).ok_or(2u32)?;
                let before = attr.change;
                if let Some(new_size) = truncate {
                    let target = usize::try_from(new_size).unwrap_or(usize::MAX);
                    if target <= NAMED_ATTR_BYTES_LIMIT {
                        let old_len = attr.data.len();
                        attr.data.resize(target, 0);
                        attr.mtime = now_time();
                        attr.change = next_change;
                        byte_delta = Some((old_len, target));
                        bumped = true;
                    }
                }
                let after = attr.change;
                let cloned = attr.clone();
                if let Some((old_len, target)) = byte_delta {
                    s.attr_bytes = s.attr_bytes.saturating_sub(old_len).saturating_add(target);
                }
                if bumped {
                    s.change_seq = next_change;
                }
                (before, after, cloned)
            };
            return Ok((cloned, before, after));
        }
        if !create {
            return Err(2); // NFS4ERR_NOENT
        }
        if s.attrs.len() >= NAMED_ATTR_COUNT_LIMIT {
            return Err(28); // NFS4ERR_NOSPC
        }
        s.next_attr_id = s.next_attr_id.wrapping_add(1).max(1);
        let id = s.next_attr_id;
        s.change_seq = s.change_seq.wrapping_add(1).max(2);
        let change = s.change_seq;
        let attr = NamedAttr {
            id,
            parent_serial: parent,
            name: name.to_vec(),
            data: Vec::new(),
            mtime: now_time(),
            change,
        };
        s.attrs.insert(id, attr.clone());
        s.by_parent
            .entry(parent)
            .or_default()
            .insert(name.to_vec(), id);
        let before = s.changes.get(&parent).copied().unwrap_or(1);
        s.changes.insert(parent, change);
        self.has_attrs.store(true, Ordering::Relaxed);
        self.has_changes.store(true, Ordering::Relaxed);
        Ok((attr, before, change))
    }

    pub(crate) fn write_attr(&self, attr_id: u64, offset: u64, data: &[u8]) -> Result<u32, u32> {
        let mut s = self.lock();
        let start = usize::try_from(offset).map_err(|_| 27u32)?;
        let end = start.checked_add(data.len()).ok_or(27u32)?;
        let old_len = s.attrs.get(&attr_id).ok_or(70u32)?.data.len();
        let growth = end.saturating_sub(old_len);
        if s.attr_bytes.saturating_add(growth) > NAMED_ATTR_BYTES_LIMIT {
            return Err(28); // NFS4ERR_NOSPC
        }
        s.change_seq = s.change_seq.wrapping_add(1).max(2);
        let change = s.change_seq;
        let attr = s.attrs.get_mut(&attr_id).ok_or(70u32)?;
        if end > attr.data.len() {
            attr.data.resize(end, 0);
        }
        attr.data[start..end].copy_from_slice(data);
        attr.mtime = now_time();
        attr.change = change;
        s.attr_bytes = s.attr_bytes.saturating_add(growth);
        Ok(data.len() as u32)
    }

    pub(crate) fn setattr_attr(
        &self,
        attr_id: u64,
        size: Option<u64>,
        mtime: Option<Time>,
    ) -> Result<NamedAttr, u32> {
        let mut s = self.lock();
        let old_len = s.attrs.get(&attr_id).ok_or(70u32)?.data.len();
        if let Some(new_size) = size {
            let target = usize::try_from(new_size).map_err(|_| 27u32)?;
            let growth = target.saturating_sub(old_len);
            if s.attr_bytes.saturating_add(growth) > NAMED_ATTR_BYTES_LIMIT {
                return Err(28);
            }
        }
        s.change_seq = s.change_seq.wrapping_add(1).max(2);
        let change = s.change_seq;
        let new_target = size.map(|v| v as usize);
        let cloned = {
            let attr = s.attrs.get_mut(&attr_id).ok_or(70u32)?;
            if let Some(target) = new_target {
                attr.data.resize(target, 0);
            }
            if let Some(t) = mtime {
                attr.mtime = t;
            }
            attr.change = change;
            attr.clone()
        };
        if let Some(target) = new_target {
            s.attr_bytes = s.attr_bytes.saturating_sub(old_len).saturating_add(target);
        }
        Ok(cloned)
    }

    pub(crate) fn remove_attr(&self, parent: u64, name: &[u8]) -> Result<(u64, u64), u32> {
        let mut s = self.lock();
        let removed_id = s
            .by_parent
            .get_mut(&parent)
            .and_then(|map| map.remove(name));
        let Some(id) = removed_id else {
            return Err(2); // NFS4ERR_NOENT
        };
        if s.by_parent.get(&parent).is_some_and(BTreeMap::is_empty) {
            s.by_parent.remove(&parent);
        }
        if let Some(attr) = s.attrs.remove(&id) {
            s.attr_bytes = s.attr_bytes.saturating_sub(attr.data.len());
        }
        let before = s.changes.get(&parent).copied().unwrap_or(1);
        s.change_seq = s.change_seq.wrapping_add(1).max(2);
        let after = s.change_seq;
        s.changes.insert(parent, after);
        Ok((before, after))
    }
}
