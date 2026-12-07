//! Direct NFSv4.0 (RFC 7530) protocol tests over the loopback Server.
#[allow(dead_code)]
#[path = "support/rig.rs"]
mod rig;

use layerfs_nfs::protocol::{
    rpc::{self, Records},
    xdr::{Reader, Writer},
};
use std::{
    fs,
    net::{SocketAddr, TcpListener, TcpStream},
    time::Duration,
};

const NFS_PROGRAM: u32 = 100_003;
const NFS_V4: u32 = 4;
const PROC_NULL: u32 = 0;
const PROC_COMPOUND: u32 = 1;

const OP_ACCESS: u32 = 3;
const OP_CLOSE: u32 = 4;
const OP_CREATE: u32 = 6;
const OP_GETATTR: u32 = 9;
const OP_GETFH: u32 = 10;
const OP_LINK: u32 = 11;
const OP_LOOKUP: u32 = 15;
const OP_NVERIFY: u32 = 17;
const OP_OPEN: u32 = 18;
const OP_OPENATTR: u32 = 19;
const OP_PUTFH: u32 = 22;
const OP_PUTROOTFH: u32 = 24;
const OP_READ: u32 = 25;
const OP_READDIR: u32 = 26;
const OP_READLINK: u32 = 27;
const OP_REMOVE: u32 = 28;
const OP_RENAME: u32 = 29;
const OP_SAVEFH: u32 = 32;
const OP_SETATTR: u32 = 34;
const OP_SETCLIENTID: u32 = 35;
const OP_SETCLIENTID_CONFIRM: u32 = 36;
const OP_VERIFY: u32 = 37;
const OP_WRITE: u32 = 38;

struct V4Client {
    stream: TcpStream,
    records: Records,
    xid: u32,
}

impl V4Client {
    fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        Self {
            stream,
            records: Records::new(),
            xid: 1,
        }
    }

    fn call(&mut self, proc_id: u32, args: &Writer) -> Vec<u8> {
        let xid = self.xid;
        self.xid += 1;
        let mut msg = Writer::new();
        msg.u32(xid)
            .u32(0) // CALL
            .u32(2) // RPC v2
            .u32(NFS_PROGRAM)
            .u32(NFS_V4)
            .u32(proc_id);
        // AUTH_UNIX cred (uid=501, gid=20)
        let mut auth = Writer::new();
        auth.u32(0).opaque(b"host").u32(501).u32(20).u32(0);
        msg.u32(1).opaque(auth.as_bytes());
        // AUTH_NONE verf
        msg.u32(0).opaque(&[]);
        msg.raw_mut().extend_from_slice(args.as_bytes());
        rpc::write_record(&mut self.stream, msg.as_bytes()).unwrap();
        let reply = self.records.read(&mut self.stream).unwrap().unwrap();
        let mut r = Reader::new(&reply);
        assert_eq!(r.u32().unwrap(), xid);
        assert_eq!(r.u32().unwrap(), 1); // REPLY
        assert_eq!(r.u32().unwrap(), 0); // MSG_ACCEPTED
        let _verf_flavor = r.u32().unwrap();
        let _verf_body = r.opaque(400).unwrap();
        assert_eq!(r.u32().unwrap(), 0); // ACCEPT_SUCCESS
        reply[reply.len() - r.remaining()..].to_vec()
    }

    fn compound(&mut self, ops: &[u32], build: impl FnOnce(&mut Writer)) -> (u32, u32, Vec<u8>) {
        let mut args = Writer::new();
        args.opaque(b"").u32(0).u32(ops.len() as u32);
        build(&mut args);
        let body = self.call(PROC_COMPOUND, &args);
        let mut r = Reader::new(&body);
        let status = r.u32().unwrap();
        let _tag = r.opaque(4096).unwrap();
        let count = r.u32().unwrap();
        (status, count, body[body.len() - r.remaining()..].to_vec())
    }
}

#[test]
fn v4_compound_files_named_attrs_and_read_only() {
    let path = std::env::temp_dir().join(format!("layerfs-nfs-v4-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    let source = path.join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("hello.txt"), b"initial-content").unwrap();

    let rig = rig::Rig::new(&source, &path.join("work"), Duration::from_secs(30));
    let server = rig.export(TcpListener::bind("127.0.0.1:0").unwrap(), 501, 20, false);
    let mut client = V4Client::connect(server.local_addr());

    // NULL
    assert!(client.call(PROC_NULL, &Writer::new()).is_empty());

    // SETCLIENTID + SETCLIENTID_CONFIRM
    let (st, cnt, body) = client.compound(&[OP_SETCLIENTID], |w| {
        w.u32(OP_SETCLIENTID)
            .fixed(&[1u8; 8])
            .opaque(b"test-client")
            .u32(0)
            .opaque(b"tcp")
            .opaque(b"127.0.0.1.0.0")
            .u32(0);
    });
    assert_eq!((st, cnt), (0, 1));
    let mut r = Reader::new(&body);
    assert_eq!(r.u32().unwrap(), OP_SETCLIENTID);
    assert_eq!(r.u32().unwrap(), 0);
    let clientid = r.u64().unwrap();
    let confirm: [u8; 8] = r.fixed(8).unwrap().try_into().unwrap();

    let (st, cnt, _) = client.compound(&[OP_SETCLIENTID_CONFIRM], |w| {
        w.u32(OP_SETCLIENTID_CONFIRM).u64(clientid).fixed(&confirm);
    });
    assert_eq!((st, cnt), (0, 1));

    // PUTROOTFH + GETFH + ACCESS + LOOKUP("hello.txt") + READ + GETATTR
    let (st, cnt, body) = client.compound(
        &[
            OP_PUTROOTFH,
            OP_GETFH,
            OP_ACCESS,
            OP_LOOKUP,
            OP_READ,
            OP_GETATTR,
        ],
        |w| {
            w.u32(OP_PUTROOTFH);
            w.u32(OP_GETFH);
            w.u32(OP_ACCESS).u32(0x3f);
            w.u32(OP_LOOKUP).opaque(b"hello.txt");
            w.u32(OP_READ).u32(0).fixed(&[0u8; 12]).u64(0).u32(4096);
            // Request TYPE (bit 1), SIZE (bit 4), FILEHANDLE (bit 19)
            w.u32(OP_GETATTR)
                .u32(1)
                .u32((1 << 1) | (1 << 4) | (1 << 19));
        },
    );
    assert_eq!((st, cnt), (0, 6));
    let mut r = Reader::new(&body);
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_PUTROOTFH, 0));
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_GETFH, 0));
    let root_fh = r.opaque(128).unwrap().to_vec();
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_ACCESS, 0));
    let (_sup, granted) = (r.u32().unwrap(), r.u32().unwrap());
    assert_ne!(granted & 0x01, 0);
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_LOOKUP, 0));
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_READ, 0));
    let eof = r.bool().unwrap();
    let data = r.opaque(4096).unwrap();
    assert!(eof);
    assert_eq!(data, b"initial-content");
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_GETATTR, 0));
    let bm_len = r.u32().unwrap();
    assert_eq!(bm_len, 1);
    let _bm0 = r.u32().unwrap();
    let raw_attrs = r.opaque(4096).unwrap();
    let mut ar = Reader::new(raw_attrs);
    assert_eq!(ar.u32().unwrap(), 1); // NF4REG
    assert_eq!(ar.u64().unwrap(), 15); // size
    let hello_fh = ar.opaque(128).unwrap().to_vec();

    // VERIFY(size=15) -> OK; NVERIFY(size=15) -> NFS4ERR_SAME (10028)
    let mut size_val = Writer::new();
    size_val.u64(15);
    let (st, _, _) = client.compound(&[OP_PUTFH, OP_VERIFY], |w| {
        w.u32(OP_PUTFH).opaque(&hello_fh);
        w.u32(OP_VERIFY)
            .u32(1)
            .u32(1 << 4)
            .opaque(size_val.as_bytes());
    });
    assert_eq!(st, 0);
    let (st, _, _) = client.compound(&[OP_PUTFH, OP_NVERIFY], |w| {
        w.u32(OP_PUTFH).opaque(&hello_fh);
        w.u32(OP_NVERIFY)
            .u32(1)
            .u32(1 << 4)
            .opaque(size_val.as_bytes());
    });
    assert_eq!(st, 10028);

    // OPEN(CREATE "new.txt") + GETFH + WRITE + READ + SETATTR(mode=0751) + CLOSE
    let mut create_attrs = Writer::new();
    create_attrs.u32(0o644);
    let (st, cnt, body) = client.compound(
        &[OP_PUTFH, OP_OPEN, OP_GETFH, OP_WRITE, OP_READ, OP_SETATTR],
        |w| {
            w.u32(OP_PUTFH).opaque(&root_fh);
            w.u32(OP_OPEN)
                .u32(1) // seqid
                .u32(3) // READ|WRITE
                .u32(0) // DENY_NONE
                .u64(clientid)
                .opaque(b"owner1")
                .u32(1) // OPEN4_CREATE
                .u32(0) // UNCHECKED4
                .u32(2) // bitmap len 2
                .u32(0)
                .u32(1 << (33 - 32)) // FATTR4_MODE
                .opaque(create_attrs.as_bytes())
                .u32(0) // CLAIM_NULL
                .opaque(b"new.txt");
            w.u32(OP_GETFH);
            w.u32(OP_WRITE)
                .u32(0)
                .fixed(&[0u8; 12])
                .u64(0)
                .u32(2)
                .opaque(b"v4-payload");
            w.u32(OP_READ).u32(0).fixed(&[0u8; 12]).u64(0).u32(64);
            let mut mode_val = Writer::new();
            mode_val.u32(0o751);
            w.u32(OP_SETATTR)
                .u32(0)
                .fixed(&[0u8; 12])
                .u32(2)
                .u32(0)
                .u32(1 << (33 - 32))
                .opaque(mode_val.as_bytes());
        },
    );
    assert_eq!((st, cnt), (0, 6));
    let mut r = Reader::new(&body);
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_PUTFH, 0));
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_OPEN, 0));
    let open_seq = r.u32().unwrap();
    let open_other: [u8; 12] = r.fixed(12).unwrap().try_into().unwrap();
    let _atomic = r.bool().unwrap();
    let (_before, _after) = (r.u64().unwrap(), r.u64().unwrap());
    let _rflags = r.u32().unwrap();
    let bm_n = r.u32().unwrap();
    for _ in 0..bm_n {
        let _ = r.u32().unwrap();
    }
    assert_eq!(r.u32().unwrap(), 0); // OPEN_DELEGATE_NONE
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_GETFH, 0));
    let new_fh = r.opaque(128).unwrap().to_vec();
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_WRITE, 0));
    assert_eq!(r.u32().unwrap(), 10);
    assert_eq!(r.u32().unwrap(), 2); // FILE_SYNC4
    let _verf = r.fixed(8).unwrap();
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_READ, 0));
    assert!(r.bool().unwrap());
    assert_eq!(r.opaque(64).unwrap(), b"v4-payload");

    // CLOSE
    let (st, _, _) = client.compound(&[OP_PUTFH, OP_CLOSE], |w| {
        w.u32(OP_PUTFH).opaque(&new_fh);
        w.u32(OP_CLOSE)
            .u32(open_seq + 1)
            .u32(open_seq)
            .fixed(&open_other);
    });
    assert_eq!(st, 0);

    // OPENATTR(createdir=true) + OPEN(CREATE "user.k") + WRITE + READ + REMOVE
    let (st, cnt, body) = client.compound(
        &[OP_PUTFH, OP_OPENATTR, OP_GETFH, OP_OPEN, OP_WRITE, OP_READ],
        |w| {
            w.u32(OP_PUTFH).opaque(&new_fh);
            w.u32(OP_OPENATTR).bool(true);
            w.u32(OP_GETFH);
            w.u32(OP_OPEN)
                .u32(1)
                .u32(3)
                .u32(0)
                .u64(clientid)
                .opaque(b"attr-owner")
                .u32(1)
                .u32(0)
                .u32(0)
                .opaque(&[])
                .u32(0)
                .opaque(b"user.k");
            w.u32(OP_WRITE)
                .u32(0)
                .fixed(&[0u8; 12])
                .u64(0)
                .u32(2)
                .opaque(b"attr-val");
            w.u32(OP_READ).u32(0).fixed(&[0u8; 12]).u64(0).u32(64);
        },
    );
    assert_eq!((st, cnt), (0, 6));
    let mut r = Reader::new(&body);
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_PUTFH, 0));
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_OPENATTR, 0));
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_GETFH, 0));
    let attrdir_fh = r.opaque(128).unwrap().to_vec();
    // Skip OPEN + WRITE, check READ
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_OPEN, 0));
    let _ = (
        r.u32().unwrap(),
        r.fixed(12).unwrap(),
        r.bool().unwrap(),
        r.u64().unwrap(),
        r.u64().unwrap(),
        r.u32().unwrap(),
    );
    let bm_n = r.u32().unwrap();
    for _ in 0..bm_n {
        let _ = r.u32().unwrap();
    }
    assert_eq!(r.u32().unwrap(), 0);
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_WRITE, 0));
    let _ = (r.u32().unwrap(), r.u32().unwrap(), r.fixed(8).unwrap());
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_READ, 0));
    assert!(r.bool().unwrap());
    assert_eq!(r.opaque(64).unwrap(), b"attr-val");

    // READDIR on attrdir + REMOVE named attr
    let (st, cnt, _) = client.compound(&[OP_PUTFH, OP_READDIR, OP_REMOVE], |w| {
        w.u32(OP_PUTFH).opaque(&attrdir_fh);
        w.u32(OP_READDIR)
            .u64(0)
            .fixed(&[0u8; 8])
            .u32(4096)
            .u32(16384)
            .u32(0);
        w.u32(OP_REMOVE).opaque(b"user.k");
    });
    assert_eq!((st, cnt), (0, 3));

    // CREATE(DIR), CREATE(SYMLINK) + READLINK, LINK, RENAME, REMOVE, READDIR
    let (st, cnt, body) = client.compound(
        &[OP_PUTFH, OP_CREATE, OP_PUTFH, OP_CREATE, OP_READLINK],
        |w| {
            w.u32(OP_PUTFH).opaque(&root_fh);
            w.u32(OP_CREATE).u32(2).opaque(b"subdir").u32(0).opaque(&[]);
            w.u32(OP_PUTFH).opaque(&root_fh);
            w.u32(OP_CREATE)
                .u32(5)
                .opaque(b"new.txt")
                .opaque(b"sym")
                .u32(0)
                .opaque(&[]);
            w.u32(OP_READLINK);
        },
    );
    assert_eq!((st, cnt), (0, 5));
    let mut r = Reader::new(&body);
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_PUTFH, 0));
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_CREATE, 0));
    let _ = (r.bool().unwrap(), r.u64().unwrap(), r.u64().unwrap());
    let bm_n = r.u32().unwrap();
    for _ in 0..bm_n {
        let _ = r.u32().unwrap();
    }
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_PUTFH, 0));
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_CREATE, 0));
    let _ = (r.bool().unwrap(), r.u64().unwrap(), r.u64().unwrap());
    let bm_n = r.u32().unwrap();
    for _ in 0..bm_n {
        let _ = r.u32().unwrap();
    }
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (OP_READLINK, 0));
    assert_eq!(r.opaque(1024).unwrap(), b"new.txt");

    // LINK + RENAME + REMOVE + READDIR
    let (st, cnt, _) = client.compound(
        &[
            OP_PUTFH, OP_SAVEFH, OP_PUTFH, OP_LINK, OP_PUTFH, OP_SAVEFH, OP_RENAME, OP_REMOVE,
            OP_REMOVE, OP_READDIR,
        ],
        |w| {
            w.u32(OP_PUTFH).opaque(&new_fh);
            w.u32(OP_SAVEFH);
            w.u32(OP_PUTFH).opaque(&root_fh);
            w.u32(OP_LINK).opaque(b"linked.txt");
            w.u32(OP_PUTFH).opaque(&root_fh);
            w.u32(OP_SAVEFH);
            w.u32(OP_RENAME)
                .opaque(b"linked.txt")
                .opaque(b"renamed.txt");
            w.u32(OP_REMOVE).opaque(b"renamed.txt");
            w.u32(OP_REMOVE).opaque(b"subdir");
            w.u32(OP_READDIR)
                .u64(0)
                .fixed(&[0u8; 8])
                .u32(4096)
                .u32(16384)
                .u32(1)
                .u32((1 << 1) | (1 << 20));
        },
    );
    assert_eq!((st, cnt), (0, 10));

    let released = server.stop();
    assert_eq!(released.retained, 0);
    let _ = fs::remove_dir_all(&path);
}
