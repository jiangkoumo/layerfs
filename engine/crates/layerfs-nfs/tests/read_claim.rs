//! NFS cache retirement must preserve in-flight data visits, while
//! stateless READ without an open descriptor skips implicit OpenFile.
#[allow(dead_code)]
#[path = "support/client.rs"]
mod client;
#[allow(dead_code)]
#[path = "support/rig.rs"]
mod rig;
#[allow(dead_code)]
#[path = "support/spy.rs"]
mod spy;

use client::{Client, STALE};
use std::{
    fs,
    net::TcpListener,
    sync::{atomic::Ordering, mpsc, Arc},
    thread,
    time::{Duration, Instant},
};

const UID: u32 = 501;
const GID: u32 = 20;
const DEADLINE: Duration = Duration::from_secs(5);

struct Fixture {
    path: std::path::PathBuf,
    rig: rig::Rig,
    watch: Arc<spy::Watch>,
    server: layerfs_nfs::Server,
    writer: Client,
    root: Vec<u8>,
    handle: Vec<u8>,
}

impl Fixture {
    fn new(case: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "layerfs-nfs-read-claim-{}-{case}",
            std::process::id()
        ));
        drop(fs::remove_dir_all(&path));
        let source = path.join("source");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("file"), b"abc").unwrap();
        let rig = rig::Rig::new(&source, &path.join("work"), Duration::from_secs(30));
        let watch = Arc::new(spy::Watch::default());
        let services = Arc::new(spy::Spy {
            inner: Arc::new(layerfs_daemon::Mounted(rig.bound.clone())),
            watch: watch.clone(),
        });
        let server = rig.export_services(
            TcpListener::bind("127.0.0.1:0").unwrap(),
            services,
            UID,
            GID,
            false,
        );
        let mut writer = Client::connect(server.local_addr(), UID, GID);
        writer.wire = Some(watch.wire.clone());
        let root = writer.mnt("/");
        let (handle, _) = writer.lookup(&root, b"file").unwrap();
        Self {
            path,
            rig,
            watch,
            server,
            writer,
            root,
            handle,
        }
    }
    fn finish(self) {
        drop(self.writer);
        let (_, held) = self.rig.stop(self.server.stop());
        assert_eq!(held, 0);
        fs::remove_dir_all(self.path).unwrap();
    }
}

#[test]
fn commit_drain_retires_a_descriptor_then_waits_for_its_read_visit() {
    let mut fixture = Fixture::new("drain");
    assert_eq!(
        fixture.writer.write(&fixture.handle, 0, b"Abc").unwrap().0,
        3
    );
    assert_eq!(fixture.server.held().files, 1);

    let Fixture {
        watch,
        server,
        handle,
        ..
    } = &mut fixture;
    let address = server.local_addr();
    let (entered, selected) = mpsc::channel();
    let (resume, proceed) = mpsc::channel();
    *watch.pause_read.lock().unwrap() = Some(spy::PauseRead { entered, proceed });
    let reader = thread::spawn({
        let handle = handle.to_vec();
        move || Client::connect(address, UID, GID).read(&handle, 0, 3)
    });
    let descriptor = selected
        .recv_timeout(DEADLINE)
        .unwrap()
        .expect("READ of a written file borrows its open descriptor");
    let answer = thread::scope(|scope| {
        let drain = scope.spawn(|| server.close_files());
        let until = Instant::now() + DEADLINE;
        while server.held().files != 0 && Instant::now() < until {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            server.held().files,
            0,
            "retire stopped offering the descriptor"
        );
        assert!(
            !watch.file_closes.lock().unwrap().contains(&descriptor),
            "Commit closed the descriptor while READ was paused"
        );
        resume.send(()).unwrap();
        let answer = reader.join().unwrap().unwrap();
        assert_eq!(drain.join().unwrap().unwrap(), 1);
        answer
    });
    assert_eq!(answer, (b"Abc".to_vec(), true));
    assert_eq!(
        watch
            .file_closes
            .lock()
            .unwrap()
            .iter()
            .filter(|id| **id == descriptor)
            .count(),
        1,
        "the descriptor was closed once after the read visit"
    );

    fixture.finish();
}

#[test]
fn commit_drain_skips_a_file_becoming_silly_named() {
    let mut fixture = Fixture::new("silly");
    let name = b".nfs000000000000000000000001";
    let (entered, selected) = mpsc::channel();
    let (resume, proceed) = mpsc::channel();
    *fixture.watch.pause_mutation.lock().unwrap() = Some(spy::PauseMutation { entered, proceed });
    let address = fixture.server.local_addr();
    let root = fixture.root.clone();
    let mover = thread::spawn(move || {
        Client::connect(address, UID, GID).rename(&root, b"file", &root, name)
    });
    selected.recv_timeout(DEADLINE).unwrap();
    thread::scope(|scope| {
        let (done, drained) = mpsc::channel();
        let server = &fixture.server;
        let drain = scope.spawn(move || done.send(server.close_files()).unwrap());
        let outcome = drained.recv_timeout(Duration::from_secs(2));
        resume.send(()).unwrap();
        mover.join().unwrap().unwrap();
        drain.join().unwrap();
        assert_eq!(outcome.unwrap().unwrap(), 0);
    });
    let (handle, _) = fixture.writer.lookup(&fixture.root, name).unwrap();
    assert_eq!(handle, fixture.handle);
    assert_eq!(
        fixture.writer.read(&handle, 0, 3).unwrap(),
        (b"abc".to_vec(), true)
    );
    fixture.finish();
}

#[test]
fn commit_drain_reports_an_uncertain_close_without_attempting_it_again() {
    let mut fixture = Fixture::new("uncertain");
    assert_eq!(
        fixture.writer.write(&fixture.handle, 0, b"abc").unwrap().0,
        3
    );
    fixture
        .watch
        .obscure_file_close
        .store(true, Ordering::Relaxed);
    let first = fixture.server.close_files().unwrap_err();
    let second = fixture.server.close_files().unwrap_err();
    assert_eq!(first.to_string(), second.to_string());
    assert!(first.to_string().contains("injected uncertain close"));
    assert_eq!(fixture.watch.file_closes.lock().unwrap().len(), 1);
    fixture.finish();
}

#[test]
fn worker_panic_returns_system_err_without_deadlocking_shutdown() {
    use layerfs_nfs::protocol::xdr::Writer;

    let fixture = Fixture::new("worker-panic");
    let address = fixture.server.local_addr();
    let handle = fixture.handle.clone();
    fixture
        .watch
        .panic_next_read
        .store(true, std::sync::atomic::Ordering::Release);

    // Send NFSv3 READ (proc 6, always dispatched to worker_loop) on a dedicated
    // client with a bounded timeout so an unguarded worker panic fails cleanly
    // instead of hanging the test runner.
    let (tx, rx) = mpsc::channel();
    let h = handle.clone();
    let caller = thread::spawn(move || {
        let mut c = Client::connect(address, UID, GID);
        let mut args = Writer::new();
        args.opaque(&h).u64(0).u32(3);
        let (accept, _) = c.call(client::NFS, 6, args.as_bytes());
        let follow_up = c.read(&h, 0, 3);
        let _ = tx.send((accept, follow_up));
    });

    let outcome = rx.recv_timeout(Duration::from_secs(3));
    if let Ok((accept, follow_up)) = outcome {
        assert_eq!(accept, 5, "expected RPC SYSTEM_ERR (5) on worker panic");
        assert_eq!(
            follow_up.unwrap(),
            (b"abc".to_vec(), true),
            "connection and worker pool must keep serving after a worker panic"
        );
        caller.join().unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let server = fixture.server;
        drop(fixture.writer);
        let stopper = thread::spawn(move || {
            let released = server.stop();
            let _ = done_tx.send(released);
        });
        let released = done_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("Server::stop() deadlocked in drain_inflight after worker panic");
        stopper.join().unwrap();
        let (_, held) = fixture.rig.stop(released);
        assert_eq!(held, 0);
        fs::remove_dir_all(fixture.path).unwrap();
    } else {
        // Parent bug reproduced: worker panicked without replying or decrementing inflight.
        // Do NOT block in Server::stop() on the buggy parent (it deadlocks forever);
        // clean up temp dir and fail with diagnostic.
        let _ = fs::remove_dir_all(&fixture.path);
        std::mem::forget(fixture.server);
        panic!("worker panic produced no SYSTEM_ERR reply within 3s (inflight leaked / shutdown would deadlock)");
    }
}

#[test]
fn stateless_read_avoids_implicit_open_and_eviction_jobs() {
    const COUNT: usize = layerfs_nfs::kernel::FILES_HELD + 76;
    let path =
        std::env::temp_dir().join(format!("layerfs-nfs-stateless-read-{}", std::process::id()));
    drop(fs::remove_dir_all(&path));
    let source = path.join("source");
    fs::create_dir_all(&source).unwrap();
    for i in 0..COUNT {
        fs::write(source.join(format!("f{i:04}")), format!("payload-{i:04}")).unwrap();
    }
    let rig = rig::Rig::new(&source, &path.join("work"), Duration::from_secs(30));
    let watch = Arc::new(spy::Watch::default());
    let services = Arc::new(spy::Spy {
        inner: Arc::new(layerfs_daemon::Mounted(rig.bound.clone())),
        watch: watch.clone(),
    });
    let server = rig.export_services(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        services,
        UID,
        GID,
        true,
    );
    let mut client = Client::connect(server.local_addr(), UID, GID);
    let root = client.mnt("/");
    let handles: Vec<(usize, Vec<u8>)> = (0..COUNT)
        .map(|i| {
            let (handle, _) = client.lookup(&root, format!("f{i:04}").as_bytes()).unwrap();
            (i, handle)
        })
        .collect();

    let visits_before = watch.visits.load(Ordering::Acquire);
    let reads_before = watch.reads.lock().unwrap().len();
    let closes_before = watch.file_closes.lock().unwrap().len();
    for (i, handle) in &handles {
        let (bytes, eof) = client.read(handle, 0, 64).unwrap();
        assert!(eof);
        assert_eq!(bytes, format!("payload-{i:04}").into_bytes());
    }
    assert_eq!(
        watch.visits.load(Ordering::Acquire) - visits_before,
        0,
        "stateless READ must issue 0 Open observe_visit owner jobs"
    );
    assert_eq!(
        watch.file_closes.lock().unwrap().len() - closes_before,
        0,
        "stateless READ past FILES_HELD must trigger 0 LRU close_file jobs"
    );
    assert_eq!(
        watch.reads.lock().unwrap().len() - reads_before,
        COUNT,
        "exactly 1 read_visit owner job per file"
    );
    assert_eq!(server.held().files, 0);
    assert_eq!(server.close_files().unwrap(), 0);

    drop(client);
    let released = server.stop();
    assert_eq!(released.files, 0);
    let (_, held) = rig.stop(released);
    assert_eq!(held, 0);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn concurrent_read_and_remove_preserve_lookup_and_stale_semantics() {
    let mut fixture = Fixture::new("remove-race");
    let address = fixture.server.local_addr();
    let (entered, paused) = mpsc::channel();
    let (resume, proceed) = mpsc::channel();
    *fixture.watch.pause_read.lock().unwrap() = Some(spy::PauseRead { entered, proceed });

    let reader = thread::spawn({
        let handle = fixture.handle.clone();
        move || Client::connect(address, UID, GID).read(&handle, 0, 3)
    });
    let used_handle = paused.recv_timeout(DEADLINE).unwrap();
    assert_eq!(
        used_handle, None,
        "unopened file READ uses Held::Lookup rather than an implicit OpenFile"
    );

    // Unlink while the read request is paused before entering the owner:
    // REMOVE retires the lookup reference in the overlay, so the read visit
    // sees Stale rather than Io or fabricating an orphan.
    fixture.writer.remove(&fixture.root, b"file").unwrap();
    resume.send(()).unwrap();
    assert_eq!(
        reader.join().unwrap(),
        Err(STALE),
        "READ whose visit runs after REMOVE must return NFS3ERR_STALE"
    );
    assert_eq!(
        fixture.writer.read(&fixture.handle, 0, 3),
        Err(STALE),
        "subsequent READ after REMOVE must return NFS3ERR_STALE"
    );
    let resources = fixture
        .rig
        .bound
        .operation()
        .unwrap()
        .overlay()
        .resources()
        .unwrap();
    assert_eq!(resources.open.orphan_files, 0);

    // Concurrent multi-file READ + REMOVE: every read returns either the bytes
    // or NFS3ERR_STALE, never EIO or another error, and leaves 0 descriptors/orphans.
    let mut targets = Vec::new();
    for i in 0..32 {
        let name = format!("race-{i}");
        let made = fixture
            .writer
            .touch(&fixture.root, name.as_bytes(), 0o644)
            .unwrap();
        fixture
            .writer
            .write(&made.handle, 0, b"race-bytes")
            .unwrap();
        targets.push((name, made.handle));
    }
    assert_eq!(fixture.server.close_files().unwrap(), 32);
    assert_eq!(fixture.server.held().files, 0);

    thread::scope(|scope| {
        let remover = scope.spawn(|| {
            let mut client = Client::connect(address, UID, GID);
            for (name, _) in &targets {
                client.remove(&fixture.root, name.as_bytes()).unwrap();
            }
        });
        for (_, handle) in &targets {
            let res = fixture.writer.read(handle, 0, 64);
            assert!(
                res == Ok((b"race-bytes".to_vec(), true)) || res == Err(STALE),
                "unexpected READ outcome during concurrent REMOVE: {res:?}"
            );
        }
        remover.join().unwrap();
    });
    assert_eq!(fixture.server.held().files, 0);
    let resources = fixture
        .rig
        .bound
        .operation()
        .unwrap()
        .overlay()
        .resources()
        .unwrap();
    assert_eq!(resources.open.orphan_files, 0);

    fixture.finish();
}

#[test]
fn descriptor_eviction_follows_lru_and_skips_pinned_silly_files() {
    let path = std::env::temp_dir().join(format!("layerfs-nfs-lru-evict-{}", std::process::id()));
    drop(fs::remove_dir_all(&path));
    let source = path.join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("pinned"), b"pinned-data").unwrap();
    let mut rig = rig::Rig::new(&source, &path.join("work"), Duration::from_secs(30));
    rig.lookups_held = 32; // cache_file limit = 16
    let watch = Arc::new(spy::Watch::default());
    let services = Arc::new(spy::Spy {
        inner: Arc::new(layerfs_daemon::Mounted(rig.bound.clone())),
        watch: watch.clone(),
    });
    let server = rig.export_services(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        services,
        UID,
        GID,
        false,
    );
    let mut client = Client::connect(server.local_addr(), UID, GID);
    let root = client.mnt("/");

    // Pin one file at the oldest position via silly-rename.
    let (pinned, _) = client.lookup(&root, b"pinned").unwrap();
    client
        .rename(&root, b"pinned", &root, b".nfs000000000000000000000002")
        .unwrap();
    assert_eq!(server.held().files, 1);

    // Fill the remaining 15 slots with created files (limit = 16).
    let mut created = Vec::new();
    for i in 0..15 {
        let made = client
            .touch(&root, format!("w{i:02}").as_bytes(), 0o644)
            .unwrap();
        client.write(&made.handle, 0, b"x").unwrap();
        created.push(made.handle);
    }
    assert_eq!(server.held().files, 16);
    assert_eq!(watch.file_closes.lock().unwrap().len(), 0);

    // Touch the oldest unpinned file (w00) via READ so w01 becomes LRU.
    assert_eq!(
        client.read(&created[0], 0, 1).unwrap(),
        (b"x".to_vec(), true)
    );

    // Creating w15 must evict w01 (not pinned, and not the recently read w00).
    let w15 = client.touch(&root, b"w15", 0o644).unwrap();
    client.write(&w15.handle, 0, b"x").unwrap();
    assert_eq!(server.held().files, 16);
    assert_eq!(watch.file_closes.lock().unwrap().len(), 1);

    // Verify w01 was the victim: re-writing w01 opens a new descriptor and evicts w02.
    client.write(&created[1], 0, b"y").unwrap();
    assert_eq!(watch.file_closes.lock().unwrap().len(), 2);

    // Pinned silly-renamed file was never evicted and remains readable, and
    // close_files drains only the 15 unpinned descriptors.
    assert_eq!(
        client.read(&pinned, 0, 64).unwrap(),
        (b"pinned-data".to_vec(), true)
    );
    assert_eq!(server.close_files().unwrap(), 15);
    assert_eq!(server.held().files, 1);
    assert_eq!(
        client.read(&pinned, 0, 64).unwrap(),
        (b"pinned-data".to_vec(), true)
    );

    drop(client);
    let (_, held) = rig.stop(server.stop());
    assert_eq!(held, 0);
    fs::remove_dir_all(path).unwrap();
}
