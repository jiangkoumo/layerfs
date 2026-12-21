//! Child-directory counts of immutable base directories.
//!
//! The canonical format stores no such count: a directory row is a name and a
//! serial, and an inode's reference count is not a POSIX link count. The
//! number of a base directory's bindings that are directories is therefore
//! derived, by listing it in bounded windows and reading the kinds of the
//! listed serials. A serial's kind never changes, so the answer is a pure
//! function of the directory's content root and is remembered under it.
use crate::BaseView;
use layerfs_content::filesystem::tree::directory::root_shapes;
use layerfs_content::filesystem::tree::directory::{
    list_after, read_checked_pages, DirectoryReadWork,
};
use layerfs_content::filesystem::tree::inode::{lookup_many, InodeReadWork};
use layerfs_content::filesystem::{DirectoryRoot, FilesystemRead, FilesystemRootId, PathName};
use layerfs_content::object::inode_leaf::{InodeKind, InodeValue};
use layerfs_content::AuthenticatedObjects;
use layerfs_content::{ContentError, ContentResult, ObjectId};
use std::collections::BTreeMap;

/// Remembered counts. A fixed number of entries for the whole daemon, shared
/// by every Workspace through the canonical cache owner: it does not grow
/// with directories, files or mutations. One entry is 88 logical bytes: the
/// 32-byte content root, the count and its age in one map, the age and the
/// content root in the other; 1,441,792 bytes at capacity. This is
/// accounting of the stored values, not a measured allocation.
pub const DIRECTORY_COUNT_CAPACITY: usize = 16_384;
/// Changed directories one Commit remembers counts for, one inode demand.
pub(crate) const REMEMBERED_DIRECTORIES: usize = 256;
/// Bindings listed, and kinds resolved, per window of one derivation.
const WINDOW_ENTRIES: usize = 256;
/// Encoded row bytes per listing window. One row is at most 265 bytes.
const WINDOW_BYTES: usize = 64 * 1024;
/// Maximum child serials resolved in one `lookup_many` wave of
/// [`BaseView::subdirs_batch`].
const SERIAL_BATCH_LIMIT: usize = 131_072;

#[cfg(test)]
std::thread_local! {
    static SUBDIRS_AMONG_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

const NOT_REMEMBERED: ContentError = ContentError::ProviderFailure {
    what: "base directory count not resident",
};

/// Least-recently-used counts by content root. Eviction loses a remembered
/// answer and nothing else: the next demand derives it again.
#[derive(Default)]
pub(crate) struct DirectoryCounts {
    counts: BTreeMap<ObjectId, (u64, u64)>,
    ages: BTreeMap<(u64, ObjectId), ()>,
    epoch: u64,
}
impl DirectoryCounts {
    pub(crate) fn get(&mut self, root: ObjectId) -> Option<u64> {
        let (count, age) = self.counts.get_mut(&root)?;
        // A saturated epoch only stops reordering; keys stay unique.
        self.epoch = self.epoch.saturating_add(1);
        self.ages.remove(&(*age, root));
        *age = self.epoch;
        self.ages.insert((*age, root), ());
        Some(*count)
    }
    pub(crate) fn insert(&mut self, root: ObjectId, count: u64) {
        if let Some((_, age)) = self.counts.remove(&root) {
            self.ages.remove(&(age, root));
        }
        while self.counts.len() >= DIRECTORY_COUNT_CAPACITY {
            let Some(((_, oldest), ())) = self.ages.pop_first() else {
                break;
            };
            self.counts.remove(&oldest);
        }
        self.epoch = self.epoch.saturating_add(1);
        self.counts.insert(root, (count, self.epoch));
        self.ages.insert((self.epoch, root), ());
    }
    pub(crate) fn len(&self) -> usize {
        self.counts.len()
    }
}
impl BaseView {
    /// The number of this base directory's bindings that are directories.
    /// Reads the directory root page for its entry count; see
    /// [`BaseView::subdirs_among`].
    pub fn subdirs(&self, value: InodeValue) -> ContentResult<u64> {
        self.subdirs_among(value, self.entries(value)?)
    }
    /// The child-directory count of a base directory with `entries` bindings.
    ///
    /// An empty directory answers without a read, a remembered root without a
    /// listing. Otherwise the directory is listed in windows of at most
    /// [`WINDOW_ENTRIES`] rows and [`WINDOW_BYTES`] bytes, each resolved with
    /// one batch inode demand, so nothing held grows with the directory. That
    /// derivation is provider work: a memory-only client never performs it
    /// and reports the count as not resident instead, which leaves an owner
    /// visit undecided exactly like any other base fact it does not hold.
    pub(crate) fn subdirs_among(&self, value: InodeValue, entries: u64) -> ContentResult<u64> {
        if value.kind != InodeKind::Directory {
            return Err(ContentError::WrongLogicalRole);
        }
        if entries == 0 {
            return Ok(0);
        }
        let client = self.client();
        if let Some(count) = client.directory_count(value.content_root)? {
            return Ok(count);
        }
        if client.is_resident() {
            return Err(NOT_REMEMBERED);
        }
        #[cfg(test)]
        SUBDIRS_AMONG_CALLS.with(|calls| calls.set(calls.get() + 1));
        let mut work = DirectoryReadWork::default();
        let mut after: Option<PathName> = None;
        let (mut listed, mut count) = (0_u64, 0_u64);
        loop {
            let page = list_after(
                client.as_ref(),
                DirectoryRoot(value.content_root),
                after.as_ref(),
                WINDOW_ENTRIES,
                WINDOW_BYTES,
                &mut work,
            )?;
            let serials: Vec<u64> = page.entries.iter().map(|(_, serial)| *serial).collect();
            let kinds = &mut InodeReadWork::default();
            for bound in lookup_many(client.as_ref(), self.table(), &serials, kinds)? {
                let bound = bound.ok_or(ContentError::InvalidRecord("bound inode is absent"))?;
                count += u64::from(bound.kind == InodeKind::Directory);
            }
            listed += serials.len() as u64;
            match page.continuation {
                Some(name) => after = Some(name),
                None => break,
            }
        }
        if listed != entries {
            return Err(ContentError::InvalidRecord("directory entry count"));
        }
        client.remember_directory_count(value.content_root, count)?;
        Ok(count)
    }

    /// Child-directory counts of `directories`, keyed by `content_root`.
    ///
    /// Reads uncached directory root pages in one grouped demand, descends
    /// multi-level subdirectories level by level across the group, and resolves
    /// child inode kinds in bounded `lookup_many` waves. Any oversized
    /// directory above `SERIAL_BATCH_LIMIT` falls back to streaming
    /// [`BaseView::subdirs_among`].
    pub(crate) fn subdirs_batch(
        &self,
        directories: &[InodeValue],
    ) -> ContentResult<BTreeMap<ObjectId, u64>> {
        self.subdirs_batch_with_limit(directories, SERIAL_BATCH_LIMIT)
    }

    fn subdirs_batch_with_limit(
        &self,
        directories: &[InodeValue],
        serial_limit: usize,
    ) -> ContentResult<BTreeMap<ObjectId, u64>> {
        let mut counts = BTreeMap::new();
        if directories.is_empty() {
            return Ok(counts);
        }
        let mut unique = BTreeMap::new();
        for &value in directories {
            if value.kind != InodeKind::Directory {
                return Err(ContentError::WrongLogicalRole);
            }
            unique.entry(value.content_root).or_insert(value);
        }
        let client = self.client();
        let roots: Vec<ObjectId> = unique.keys().copied().collect();
        let cached = client.directory_counts(&roots)?;
        let mut uncached = Vec::new();
        for (root, count) in roots.into_iter().zip(cached) {
            match count {
                Some(count) => {
                    counts.insert(root, count);
                }
                None => uncached.push((root, unique[&root])),
            }
        }
        if uncached.is_empty() {
            return Ok(counts);
        }
        if client.is_resident() {
            return Err(NOT_REMEMBERED);
        }

        struct PendingDir {
            root: ObjectId,
            expected: u64,
            serials: Vec<u64>,
        }
        let root_demands: Vec<_> = uncached
            .iter()
            .map(|&(root, _)| (root, true, None))
            .collect();
        let root_pages = read_checked_pages(client.as_ref(), &root_demands)?;
        let mut ready: Vec<(ObjectId, Vec<u64>)> = Vec::new();
        let mut multi: Vec<PendingDir> = Vec::new();
        let mut frontier: Vec<(usize, ObjectId, u8, PathName)> = Vec::new();
        let mut large: Vec<(InodeValue, u64)> = Vec::new();
        for ((root, value), page) in uncached.into_iter().zip(root_pages) {
            if page.count == 0 {
                counts.insert(root, 0);
            } else if page.level == 0 {
                if page.serials.len() as u64 != page.count {
                    return Err(ContentError::InvalidRecord("directory entry count"));
                }
                ready.push((root, page.serials));
            } else if page.count <= serial_limit as u64 {
                let dir_idx = multi.len();
                multi.push(PendingDir {
                    root,
                    expected: page.count,
                    serials: Vec::with_capacity(page.count as usize),
                });
                for (child, level, max) in page.children {
                    frontier.push((dir_idx, child, level, max));
                }
            } else {
                large.push((value, page.count));
            }
        }

        while !frontier.is_empty() {
            let demands: Vec<_> = frontier
                .iter()
                .map(|(_, id, level, max)| (*id, false, Some((*level, max.clone()))))
                .collect();
            let pages = read_checked_pages(client.as_ref(), &demands)?;
            let mut next = Vec::new();
            for ((dir_idx, ..), page) in frontier.into_iter().zip(pages) {
                if page.level == 0 {
                    multi[dir_idx].serials.extend_from_slice(&page.serials);
                } else {
                    for (child, level, max) in page.children {
                        next.push((dir_idx, child, level, max));
                    }
                }
            }
            frontier = next;
        }
        for dir in multi {
            if dir.serials.len() as u64 != dir.expected {
                return Err(ContentError::InvalidRecord("directory entry count"));
            }
            ready.push((dir.root, dir.serials));
        }

        let table = self.table();
        let mut work = InodeReadWork::default();
        let mut index = 0;
        while index < ready.len() {
            let mut wave_serials = Vec::new();
            let mut spans = Vec::new();
            while index < ready.len() {
                let len = ready[index].1.len();
                if !spans.is_empty() && wave_serials.len() + len > serial_limit {
                    break;
                }
                let start = wave_serials.len();
                wave_serials.extend_from_slice(&ready[index].1);
                spans.push((ready[index].0, start, len));
                index += 1;
            }
            let values = lookup_many(client.as_ref(), table, &wave_serials, &mut work)?;
            let mut remembered = Vec::with_capacity(spans.len());
            for (root, start, len) in spans {
                let mut count = 0_u64;
                for bound in &values[start..start + len] {
                    let bound =
                        bound.ok_or(ContentError::InvalidRecord("bound inode is absent"))?;
                    count += u64::from(bound.kind == InodeKind::Directory);
                }
                remembered.push((root, count));
                counts.insert(root, count);
            }
            client.remember_directory_counts(&remembered)?;
        }

        for (value, entries) in large {
            let count = self.subdirs_among(value, entries)?;
            counts.insert(value.content_root, count);
        }
        Ok(counts)
    }

    /// Remembers each changed directory's count under its content root in
    /// the just-built `root` (#367). A Commit gives every changed directory
    /// a new root, and without this the next change there lists the whole
    /// directory again in `subdirs_among`. `rows` are the Workspace's
    /// (serial, entries, subdirs): exact counts of what was constructed. A
    /// row whose new root page holds another entry count is not remembered.
    pub(crate) fn remember_constructed_counts(
        &self,
        objects: &dyn AuthenticatedObjects,
        root: FilesystemRootId,
        rows: &[(u64, u64, u64)],
    ) -> ContentResult<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let serials: Vec<u64> = rows.iter().map(|(serial, ..)| *serial).collect();
        let values = FilesystemRead::new(objects, root)?.lookup_inodes(&serials)?;
        let mut kept = Vec::with_capacity(rows.len());
        for (&(_, entries, subdirs), value) in rows.iter().zip(values) {
            let Some(value) = value.filter(|v| v.kind == InodeKind::Directory) else {
                continue;
            };
            if subdirs <= entries {
                kept.push((DirectoryRoot(value.content_root), entries, subdirs));
            }
        }
        // Every kept root page in one grouped demand (#810 F3): at most
        // REMEMBERED_DIRECTORIES pages, not one read per directory.
        let roots: Vec<DirectoryRoot> = kept.iter().map(|(root, ..)| *root).collect();
        let shapes = root_shapes(objects, &roots)?;
        let client = self.client();
        for ((root, entries, subdirs), (_, count)) in kept.into_iter().zip(shapes) {
            if count == entries {
                client.remember_constructed_count(root.0, subdirs)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CanonicalCache, CanonicalClient, ViewStat};
    use layerfs_content::filesystem::tree::attribute::PortableMetadata;
    use layerfs_content::filesystem::tree::directory::root_shape;
    use layerfs_content::filesystem::{
        build_filesystem, scope_for_seed, DirectoryUpdate, FilesystemInput, FilesystemObjects,
        FilesystemResources, InodeScope, InodeUpdate,
    };
    use layerfs_content::object::inode_leaf::InodeMetadata;
    use layerfs_content::{FinalizedConsumer, FinalizedObject};
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    };

    #[derive(Clone, Default)]
    struct MemStore {
        objects: Arc<Mutex<BTreeMap<ObjectId, Vec<u8>>>>,
        batches: Arc<AtomicU64>,
    }
    impl AuthenticatedObjects for MemStore {
        fn read_canonical_batch(&self, ids: &[ObjectId]) -> ContentResult<Vec<Vec<u8>>> {
            self.batches.fetch_add(1, Ordering::Relaxed);
            let objects = self.objects.lock().unwrap();
            ids.iter()
                .map(|id| objects.get(id).cloned().ok_or(ContentError::MissingObject))
                .collect()
        }
    }
    impl FinalizedConsumer for MemStore {
        fn accept(&mut self, object: FinalizedObject) -> ContentResult<()> {
            self.objects
                .lock()
                .unwrap()
                .insert(object.id(), object.canonical().to_vec());
            Ok(())
        }
    }

    struct Fixture {
        store: MemStore,
        root: FilesystemRootId,
        scope: InodeScope,
        large_serial: u64,
        small_serial: u64,
    }

    impl Fixture {
        fn view(&self) -> BaseView {
            let client = Arc::new(CanonicalClient::with_cache(
                Arc::new(self.store.clone()),
                None,
                Arc::new(CanonicalCache::new(16 << 20)),
            ));
            BaseView::open(client, self.root, self.scope).unwrap()
        }
    }

    fn build_limit_fixture() -> Fixture {
        let store = MemStore::default();
        let scope = scope_for_seed([91; 32]);
        let dir_meta = InodeMetadata::Inline(PortableMetadata {
            mode: 0o755,
            mtime_seconds: 1,
            mtime_nanoseconds: 0,
        });
        let file_meta = InodeMetadata::Inline(PortableMetadata {
            mode: 0o644,
            mtime_seconds: 1,
            mtime_nanoseconds: 0,
        });
        let shared_file = ObjectId::for_bytes(b"limit-test-file");
        let mut next_serial = 4_u64;
        let mut inodes = vec![
            InodeUpdate {
                serial: 1,
                value: InodeValue {
                    kind: InodeKind::Directory,
                    content_root: ObjectId::for_bytes(b"root"),
                    metadata_root: dir_meta,
                    namespace_ref_count: 0,
                },
            },
            InodeUpdate {
                serial: 2,
                value: InodeValue {
                    kind: InodeKind::Directory,
                    content_root: ObjectId::for_bytes(b"large"),
                    metadata_root: dir_meta,
                    namespace_ref_count: 0,
                },
            },
            InodeUpdate {
                serial: 3,
                value: InodeValue {
                    kind: InodeKind::Directory,
                    content_root: ObjectId::for_bytes(b"small"),
                    metadata_root: dir_meta,
                    namespace_ref_count: 0,
                },
            },
        ];
        let mut dir_updates = Vec::new();
        let mut add_children =
            |parent: u64, files: usize, sub_names: &[&str]| -> Vec<(PathName, Option<u64>)> {
                let mut changes = Vec::with_capacity(files + sub_names.len());
                for j in 0..files {
                    let s = next_serial;
                    next_serial += 1;
                    inodes.push(InodeUpdate {
                        serial: s,
                        value: InodeValue {
                            kind: InodeKind::RegularFile,
                            content_root: shared_file,
                            metadata_root: file_meta,
                            namespace_ref_count: 0,
                        },
                    });
                    changes.push((PathName::new(&format!("f{j:03}")).unwrap(), Some(s)));
                }
                for name in sub_names {
                    let s = next_serial;
                    next_serial += 1;
                    inodes.push(InodeUpdate {
                        serial: s,
                        value: InodeValue {
                            kind: InodeKind::Directory,
                            content_root: ObjectId::for_bytes(&s.to_le_bytes()),
                            metadata_root: dir_meta,
                            namespace_ref_count: 0,
                        },
                    });
                    changes.push((PathName::new(name).unwrap(), Some(s)));
                    dir_updates.push(DirectoryUpdate {
                        parent: s,
                        changes: Vec::new(),
                    });
                }
                let _ = parent;
                changes.sort_by(|a, b| a.0.cmp(&b.0));
                changes
            };

        // 1,000 entries total: 997 files + 3 subdirs spread across leaf pages.
        let large_changes = add_children(2, 997, &["a0", "f500_s", "z0"]);
        // 200 entries total: 198 files + 2 subdirs.
        let small_changes = add_children(3, 198, &["s0", "s1"]);
        dir_updates.push(DirectoryUpdate {
            parent: 1,
            changes: vec![
                (PathName::new("large").unwrap(), Some(2)),
                (PathName::new("small").unwrap(), Some(3)),
            ],
        });
        dir_updates.push(DirectoryUpdate {
            parent: 2,
            changes: large_changes,
        });
        dir_updates.push(DirectoryUpdate {
            parent: 3,
            changes: small_changes,
        });
        dir_updates.sort_by_key(|update| update.parent);
        let new: Vec<u64> = (1..next_serial).collect();
        let mut sink = store.clone();
        let mut objects = FilesystemObjects::new(&store, &mut sink);
        let root = build_filesystem(
            &mut objects,
            &FilesystemInput {
                base: None,
                scope,
                root_serial: 1,
                directories: &dir_updates,
                inodes: &inodes,
                new_inodes: &new,
                resources: FilesystemResources::default(),
            },
            None,
        )
        .unwrap()
        .root;
        Fixture {
            store,
            root,
            scope,
            large_serial: 2,
            small_serial: 3,
        }
    }

    #[test]
    fn production_serial_batch_limit_is_131072() {
        assert_eq!(SERIAL_BATCH_LIMIT, 131_072);
    }

    #[test]
    fn subdirs_batch_limit_boundary_batches_at_limit_and_falls_back_above() {
        let fixture = build_limit_fixture();
        let baseline = fixture.view();
        let large_val = baseline.inode(fixture.large_serial).unwrap().value;
        let small_val = baseline.inode(fixture.small_serial).unwrap().value;
        let (large_level, large_count) =
            root_shape(&fixture.store, DirectoryRoot(large_val.content_root)).unwrap();
        assert!(
            large_level > 0,
            "expected multi-level root page for large dir, got level={large_level}, count={large_count}"
        );
        assert_eq!(large_count, 1_000);
        let (small_level, small_count) =
            root_shape(&fixture.store, DirectoryRoot(small_val.content_root)).unwrap();
        assert_eq!((small_level, small_count), (0, 200));

        let expected_large = baseline.subdirs(large_val).unwrap();
        let expected_small = baseline.subdirs(small_val).unwrap();
        assert_eq!((expected_large, expected_small), (3, 2));

        // Side 1: count == limit (1,000 == 1,000) takes the batch path, never `subdirs_among`.
        let at_limit = fixture.view();
        SUBDIRS_AMONG_CALLS.with(|calls| calls.set(0));
        let before_batch = fixture.store.batches.load(Ordering::Relaxed);
        let batched = at_limit
            .subdirs_batch_with_limit(&[large_val, small_val], 1_000)
            .unwrap();
        let batch_batches = fixture.store.batches.load(Ordering::Relaxed) - before_batch;
        let batch_fallbacks = SUBDIRS_AMONG_CALLS.with(|calls| calls.get());
        assert_eq!(
            batch_fallbacks, 0,
            "count == limit must stay on batch path, not call subdirs_among"
        );
        assert_eq!(batched[&large_val.content_root], expected_large);
        assert_eq!(batched[&small_val.content_root], expected_small);

        // Side 2: count == limit + 1 (1,000 > 999) falls back to `subdirs_among` for `large`
        // while keeping `small` (200 <= 999) on the batch path.
        let above_limit = fixture.view();
        SUBDIRS_AMONG_CALLS.with(|calls| calls.set(0));
        let before_fallback = fixture.store.batches.load(Ordering::Relaxed);
        let fallen_back = above_limit
            .subdirs_batch_with_limit(&[large_val, small_val], 999)
            .unwrap();
        let fallback_batches = fixture.store.batches.load(Ordering::Relaxed) - before_fallback;
        let fallback_calls = SUBDIRS_AMONG_CALLS.with(|calls| calls.get());
        assert_eq!(
            fallback_calls, 1,
            "expected exactly one subdirs_among fallback (for large only), got {fallback_calls}"
        );
        assert!(
            fallback_batches > batch_batches,
            "expected fallback windowed listing to issue more batches ({fallback_batches}) than batch path ({batch_batches})"
        );
        assert_eq!(fallen_back[&large_val.content_root], expected_large);
        assert_eq!(fallen_back[&small_val.content_root], expected_small);

        // Verify ViewStat projection (`subdirs` and POSIX directory `st_nlink = 2 + subdirs`).
        let large_stat = ViewStat::of_base(
            crate::BaseStat {
                serial: fixture.large_serial,
                value: large_val,
                metadata: PortableMetadata {
                    mode: 0o755,
                    mtime_seconds: 1,
                    mtime_nanoseconds: 0,
                },
                logical_len: 0,
            },
            fallen_back[&large_val.content_root],
        );
        assert_eq!(large_stat.subdirs, 3);
        assert_eq!(large_stat.subdirs.saturating_add(2), 5);

        // Warm re-read after fallback hits remembered counts with 0 batches and 0 fallbacks.
        SUBDIRS_AMONG_CALLS.with(|calls| calls.set(0));
        let before_warm = fixture.store.batches.load(Ordering::Relaxed);
        let warm = above_limit
            .subdirs_batch_with_limit(&[large_val, small_val], 999)
            .unwrap();
        assert_eq!(warm, fallen_back);
        assert_eq!(
            fixture.store.batches.load(Ordering::Relaxed) - before_warm,
            0
        );
        assert_eq!(SUBDIRS_AMONG_CALLS.with(|calls| calls.get()), 0);
    }
}
