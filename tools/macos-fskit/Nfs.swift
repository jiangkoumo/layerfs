// NFSv3 backend: the FSKit volume is a client of the LayerFS daemon's loopback NFSv3 export
// (`backend=nfs`, source path `.../<port>`). The export keeps every LayerFS semantic (status,
// Commit, unmount); FSKit replaces only the kernel NFS client.
import Foundation
import FSKit
import os

// MARK: - XDR

struct XW {
    var b = [UInt8](); init() { b.reserveCapacity(512) }
    mutating func u32(_ v: UInt32) { b.append(UInt8(v >> 24)); b.append(UInt8((v >> 16) & 0xff)); b.append(UInt8((v >> 8) & 0xff)); b.append(UInt8(v & 0xff)) }
    mutating func u64(_ v: UInt64) { u32(UInt32(v >> 32)); u32(UInt32(v & 0xffff_ffff)) }
    mutating func bool(_ v: Bool) { u32(v ? 1 : 0) }
    mutating func opaque<C: Collection>(_ d: C) where C.Element == UInt8 { u32(UInt32(d.count)); b.append(contentsOf: d); pad(d.count) }
    mutating func fixed(_ d: [UInt8]) { b.append(contentsOf: d) }
    mutating func str(_ s: String) { opaque(Array(s.utf8)) }
    mutating func pad(_ n: Int) { let p = (4 - n % 4) % 4; for _ in 0..<p { b.append(0) } }
}
struct XR {
    let b: [UInt8]; var i: Int
    init(_ b: [UInt8], _ i: Int = 0) { self.b = b; self.i = i }
    mutating func u32() throws -> UInt32 {
        guard i + 4 <= b.count else { throw perr(EIO) }
        let v = UInt32(b[i]) << 24 | UInt32(b[i + 1]) << 16 | UInt32(b[i + 2]) << 8 | UInt32(b[i + 3]); i += 4; return v
    }
    mutating func u64() throws -> UInt64 { let h = try u32(); return UInt64(h) << 32 | UInt64(try u32()) }
    mutating func bool() throws -> Bool { try u32() != 0 }
    mutating func opaque() throws -> ArraySlice<UInt8> {
        let n = Int(try u32()); guard n >= 0, i + n <= b.count else { throw perr(EIO) }
        let s = b[i..<(i + n)]; i += n + (4 - n % 4) % 4; return s
    }
    mutating func fixed(_ n: Int) throws -> [UInt8] { guard i + n <= b.count else { throw perr(EIO) }; let s = Array(b[i..<(i + n)]); i += n; return s }
    mutating func skip(_ n: Int) { i += n }
}

// MARK: - attributes

struct Fattr {
    var type: UInt32 = 1, mode: UInt32 = 0, nlink: UInt32 = 1, uid: UInt32 = 0, gid: UInt32 = 0
    var size: UInt64 = 0, used: UInt64 = 0, fileid: UInt64 = 0
    var atime = timespec(), mtime = timespec(), ctime = timespec()
    static func read(_ r: inout XR) throws -> Fattr {
        var a = Fattr()
        a.type = try r.u32(); a.mode = try r.u32(); a.nlink = try r.u32(); a.uid = try r.u32(); a.gid = try r.u32()
        a.size = try r.u64(); a.used = try r.u64(); r.skip(8); _ = try r.u64(); a.fileid = try r.u64()
        a.atime = timespec(tv_sec: Int(try r.u32()), tv_nsec: Int(try r.u32()))
        a.mtime = timespec(tv_sec: Int(try r.u32()), tv_nsec: Int(try r.u32()))
        a.ctime = timespec(tv_sec: Int(try r.u32()), tv_nsec: Int(try r.u32()))
        return a
    }
    static func postOp(_ r: inout XR) throws -> Fattr? { try r.bool() ? try read(&r) : nil }
    var itemType: FSItem.ItemType {
        switch type { case 2: return .directory; case 5: return .symlink; case 3: return .blockDevice; case 4: return .charDevice
        case 6: return .socket; case 7: return .fifo; default: return .file }
    }
    var ifmt: UInt32 {
        switch type { case 2: return UInt32(S_IFDIR); case 5: return UInt32(S_IFLNK); case 3: return UInt32(S_IFBLK); case 4: return UInt32(S_IFCHR)
        case 6: return UInt32(S_IFSOCK); case 7: return UInt32(S_IFIFO); default: return UInt32(S_IFREG) }
    }
}
func skipWcc(_ r: inout XR) throws -> Fattr? { if try r.bool() { r.skip(24) }; return try Fattr.postOp(&r) }

func nfsErr(_ s: UInt32) -> NSError {
    switch s {
    case 10001: return perr(ESTALE)
    case 10003: return fs_errorForPOSIXError(EINVAL) as NSError
    case 10004, 10005: return perr(ENOTSUP)
    case 10006, 10007: return perr(EIO)
    case 10008: return perr(EAGAIN)
    case 1...100: return perr(Int32(s))
    default: return perr(EIO)
    }
}

// MARK: - RPC connection pool

final class Conn {
    let fd: Int32
    var xid: UInt32 = UInt32.random(in: 1...0x7fff_ffff)
    init(port: UInt16) throws {
        fd = socket(AF_INET, SOCK_STREAM, 0); if fd < 0 { throw perr(errno) }
        var one: Int32 = 1
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
        var big: Int32 = 4 << 20
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, socklen_t(MemoryLayout<Int32>.size))
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = port.bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        let r = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        if r != 0 { let e = errno; Darwin.close(fd); throw perr(e) }
    }
    deinit { Darwin.close(fd) }
    func sendAll(_ p: UnsafeRawPointer, _ n: Int) throws {
        var o = 0
        while o < n { let w = Darwin.write(fd, p + o, n - o); if w < 0 { if errno == EINTR { continue }; throw perr(EIO) }; o += w }
    }
    func recvAll(_ p: UnsafeMutableRawPointer, _ n: Int) throws {
        var o = 0
        while o < n { let r = Darwin.read(fd, p + o, n - o); if r <= 0 { if r < 0 && errno == EINTR { continue }; throw perr(EIO) }; o += r }
    }
    /// One call: header + args (+ trailing payload, sent without copying); returns the reply body after accept_stat.
    func call(prog: UInt32, vers: UInt32, proc: UInt32, cred: [UInt8], args: [UInt8], payload: Data? = nil) throws -> XR {
        xid &+= 1
        var h = XW(); h.u32(0); h.u32(xid); h.u32(0); h.u32(2); h.u32(prog); h.u32(vers); h.u32(proc)
        h.fixed(cred); h.u32(0); h.u32(0)
        let plen = payload?.count ?? 0
        let total = h.b.count - 4 + args.count + plen + (plen > 0 ? (4 - plen % 4) % 4 : 0)
        let mark = UInt32(total) | 0x8000_0000
        h.b[0] = UInt8(mark >> 24); h.b[1] = UInt8((mark >> 16) & 0xff); h.b[2] = UInt8((mark >> 8) & 0xff); h.b[3] = UInt8(mark & 0xff)
        h.b.append(contentsOf: args)
        try h.b.withUnsafeBytes { try sendAll($0.baseAddress!, $0.count) }
        if let p = payload, plen > 0 {
            try p.withUnsafeBytes { try sendAll($0.baseAddress!, plen) }
            let pad = (4 - plen % 4) % 4
            if pad > 0 { var z: UInt32 = 0; try sendAll(&z, pad) }
        }
        var body = [UInt8]()
        while true {
            var m: UInt32 = 0; try recvAll(&m, 4); m = UInt32(bigEndian: m)
            let n = Int(m & 0x7fff_ffff); let at = body.count
            body.append(contentsOf: repeatElement(0, count: n))
            try body.withUnsafeMutableBytes { try recvAll($0.baseAddress! + at, n) }
            if m & 0x8000_0000 != 0 { break }
        }
        var r = XR(body)
        guard try r.u32() == xid, try r.u32() == 1, try r.u32() == 0 else { throw perr(EIO) }
        _ = try r.u32(); _ = try r.opaque()
        guard try r.u32() == 0 else { throw perr(EIO) }
        return r
    }
}

final class Pool {
    let port: UInt16; var lock = os_unfair_lock(); var free: [Conn] = []
    let cred: [UInt8]
    init(port: UInt16, uid: UInt32, gid: UInt32) {
        self.port = port
        var c = XW(); var body = XW(); body.u32(0); body.str("lfskit"); body.u32(uid); body.u32(gid); body.u32(1); body.u32(gid)
        c.u32(1); c.opaque(body.b); cred = c.b
    }
    func call(_ proc: UInt32, _ args: XW, payload: Data? = nil, prog: UInt32 = 100003, vers: UInt32 = 3) throws -> XR {
        os_unfair_lock_lock(&lock); var c = free.popLast(); os_unfair_lock_unlock(&lock)
        if c == nil { c = try Conn(port: port) }
        do {
            let r = try c!.call(prog: prog, vers: vers, proc: proc, cred: cred, args: args.b, payload: payload)
            os_unfair_lock_lock(&lock); free.append(c!); os_unfair_lock_unlock(&lock)
            return r
        } catch { throw error }   // a broken connection is dropped, never reused or resent
    }
}

// MARK: - volume

class NNode: FSItem {
    let fh: [UInt8]; let fileid: UInt64
    var a: Fattr; var parent: UInt64
    init(fh: [UInt8], a: Fattr, parent: UInt64) { self.fh = fh; self.fileid = a.fileid; self.a = a; self.parent = parent; super.init() }
}
/// Synthetic `.lfsstats-*` file: the counters at lookup time.
final class SNode: NNode { var data = Data() }

let nfsQ = DispatchQueue(label: "lfskit.nfs", qos: .userInitiated, attributes: .concurrent)

final class NfsVolume: FSVolume, FSVolume.Handler, FSVolume.ReadWriteHandler, FSVolume.XattrHandler,
                       FSVolume.DataCacheHandler, FSVolume.ItemDeactivationHandler {
    let pool: Pool; let cfg: Config
    var lock = os_unfair_lock()
    var nodes: [UInt64: NNode] = [:]
    var xattrStore: [UInt64: [String: Data]] = [:]   // export-lifetime, never committed (as NFS companions)
    var root: NNode!
    let coherency: FSVolume.KernelCacheCoherencyType
    static let rootID = FSItem.Identifier.rootDirectory.rawValue

    init(port: UInt16, cfg: Config) throws {
        self.cfg = cfg
        pool = Pool(port: port, uid: getuid(), gid: getgid())
        switch cfg.cache { case "wt": coherency = .writeThrough; case "rc": coherency = .readCache; case "none": coherency = .noCache; default: coherency = .writeBack }
        super.init(volumeID: FSVolume.Identifier(uuid: UUID()), volumeName: FSFileName(string: "LayerFS"))
        var m = XW(); m.str("/")
        var r = try pool.call(1, m, prog: 100005, vers: 3)
        guard try r.u32() == 0 else { throw perr(ENOENT) }
        let fh = Array(try r.opaque())
        var g = XW(); g.opaque(fh)
        var ga = try pool.call(1, g)
        let st = try ga.u32(); if st != 0 { throw nfsErr(st) }
        let a = try Fattr.read(&ga)
        root = NNode(fh: fh, a: a, parent: FSItem.Identifier.parentOfRoot.rawValue)
    }

    // ids: root is FSKit's root identifier; everything else uses the export fileid, except that
    // fileids 1 and 2 (FSKit's parent-of-root and root identifiers, which the export hands to the
    // first entries below its root) move to the otherwise unused 1<<61 range.
    func fid(_ n: NNode) -> UInt64 { n === root ? NfsVolume.rootID : (n.fileid <= 2 ? n.fileid | (1 << 61) : n.fileid) }
    func fsAttrs(_ n: NNode) -> FSItem.Attributes {
        let x = FSItem.Attributes(), a = n.a
        x.type = a.itemType; x.mode = a.ifmt | (a.mode & 0o7777); x.linkCount = a.nlink; x.uid = a.uid; x.gid = a.gid
        x.size = a.size; x.allocSize = max(a.used, (a.size + 4095) / 4096 * 4096); x.flags = 0
        x.fileID = FSItem.Identifier(rawValue: fid(n)) ?? .invalid
        x.parentID = FSItem.Identifier(rawValue: n.parent) ?? .invalid
        x.modifyTime = a.mtime; x.changeTime = a.ctime; x.accessTime = a.atime; x.birthTime = a.mtime
        return x
    }
    func node(_ i: FSItem) throws -> NNode { guard let n = i as? NNode else { throw perr(EINVAL) }; return n }
    /// One node per fileid while FSKit holds it; attributes refreshed from every reply.
    func intern(fh: [UInt8], a: Fattr, parent: UInt64) -> NNode {
        os_unfair_lock_lock(&lock); defer { os_unfair_lock_unlock(&lock) }
        if a.fileid == root.fileid { root.a = a; return root }
        if let n = nodes[a.fileid], n.fh == fh { n.a = a; n.parent = parent; return n }
        let n = NNode(fh: fh, a: a, parent: parent); nodes[a.fileid] = n; return n
    }
    func upd(_ n: NNode, _ a: Fattr?) { if let a = a { os_unfair_lock_lock(&lock); n.a = a; os_unfair_lock_unlock(&lock) } }
    func snap(_ n: NNode) -> FSItem.Attributes { os_unfair_lock_lock(&lock); defer { os_unfair_lock_unlock(&lock) }; return fsAttrs(n) }
    func name(_ f: FSFileName) throws -> String { guard let s = f.string else { throw perr(EILSEQ) }; return s }
    func run<T>(_ k: OpK, _ reply: @escaping (T?, (any Error)?) -> Void, _ body: @escaping () throws -> T) {
        nfsQ.async {
            let t = Stats.shared.begin()
            do { let v = try body(); Stats.shared.end(k, t); reply(v, nil) } catch { Stats.shared.end(k, t); reply(nil, error) }
        }
    }
    func sattr(_ w: inout XW, _ r: FSItem.SetAttributesRequest?) {
        guard let r = r else { for _ in 0..<6 { w.u32(0) }; return }
        if r.isValid(.mode) { w.bool(true); w.u32(r.mode & 0o7777) } else { w.bool(false) }
        if r.isValid(.uid) { w.bool(true); w.u32(r.uid) } else { w.bool(false) }
        if r.isValid(.gid) { w.bool(true); w.u32(r.gid) } else { w.bool(false) }
        if r.isValid(.size) { w.bool(true); w.u64(r.size) } else { w.bool(false) }
        for (v, t) in [(r.isValid(.accessTime), r.accessTime), (r.isValid(.modifyTime), r.modifyTime)] {
            if v { w.u32(2); w.u32(UInt32(truncatingIfNeeded: t.tv_sec)); w.u32(UInt32(t.tv_nsec)) } else { w.u32(0) }
        }
    }

    // PathConf
    var maximumLinkCount: Int { 32767 }
    var maximumNameLength: Int { 255 }
    var restrictsOwnershipChanges: Bool { false }
    var truncatesLongNames: Bool { false }
    var maximumXattrSize: Int { 65536 }
    var maximumFileSize: UInt64 { 1 << 46 }
    var supportedVolumeCapabilities: FSVolume.SupportedCapabilities {
        let c = FSVolume.SupportedCapabilities()
        c.supportsHardLinks = true; c.supportsSymbolicLinks = true; c.supportsPersistentObjectIDs = true
        c.doesNotSupportVolumeSizes = true; c.supports64BitObjectIDs = true; c.supportsHiddenFiles = true
        c.supportsSparseFiles = true; c.supportsFastStatFS = true; c.supports2TBFiles = true; c.caseFormat = .sensitive
        return c
    }
    var volumeStatistics: FSStatFSResult {
        let s = FSStatFSResult(fileSystemTypeName: "lfskit")
        s.blockSize = 4096; s.ioSize = 1 << 20; s.totalBlocks = 1 << 30; s.availableBlocks = 1 << 29; s.freeBlocks = 1 << 29
        s.usedBlocks = 1 << 29; s.totalFiles = 1 << 30; s.freeFiles = 1 << 29
        return s
    }
    var itemDeactivationPolicy: FSVolume.ItemDeactivationOptions { [] }
    var isDataCacheInhibited: Bool { cfg.cache == "off" }
    var xattrOperationsInhibited: Bool { cfg.xattr == "off" }

    func activateVolume(options: FSTaskOptions, replyHandler reply: @escaping (FSActivateResult?, (any Error)?) -> Void) { reply(FSActivateResult(rootItem: root), nil) }
    func deactivateVolume(options: FSDeactivateOptions, replyHandler reply: @escaping ((any Error)?) -> Void) { reply(nil) }
    func mount(options: FSTaskOptions, replyHandler reply: @escaping ((any Error)?) -> Void) { reply(nil) }
    func unmount(replyHandler reply: @escaping () -> Void) { reply() }
    func synchronize(flags: FSSyncFlags, replyHandler reply: @escaping ((any Error)?) -> Void) { Stats.shared.count(.sync); reply(nil) }
    func reclaimItem(_ item: FSItem, replyHandler reply: @escaping ((any Error)?) -> Void) {
        let t = Stats.shared.begin()
        if let n = item as? NNode, n !== root { os_unfair_lock_lock(&lock); if nodes[n.fileid] === n { nodes[n.fileid] = nil }; os_unfair_lock_unlock(&lock) }
        Stats.shared.end(.reclaim, t); reply(nil)
    }
    func deactivateItem(_ item: FSItem, context: FSContext, replyHandler reply: @escaping (FSDeactivateItemResult?, (any Error)?) -> Void) {
        reply(FSDeactivateItemResult(freeSpace: nil), nil)
    }

    func lookupItem(named nm: FSFileName, in directory: FSItem, context: FSContext,
                    replyHandler reply: @escaping (FSLookupItemResult?, (any Error)?) -> Void) {
        guard let d = directory as? NNode, let k = nm.string else { reply(nil, perr(EINVAL)); return }
        if k.hasPrefix(".lfsstats") {
            var a = Fattr(); a.type = 1; a.mode = 0o444; a.uid = getuid(); a.gid = getgid(); a.fileid = (1 << 62) | UInt64.random(in: 1...(1 << 40))
            let data = Data(Stats.shared.dump().utf8); a.size = UInt64(data.count)
            let n = SNode(fh: [], a: a, parent: fid(d)); n.data = data
            reply(FSLookupItemResult(foundItem: n, itemName: nm, itemAttributes: snap(n)), nil); return
        }
        nfsQ.async {
            let t = Stats.shared.begin()
            do {
                var w = XW(); w.opaque(d.fh); w.str(k)
                var r = try self.pool.call(3, w)
                let st = try r.u32()
                if st != 0 { _ = try? Fattr.postOp(&r); throw nfsErr(st) }
                let fh = Array(try r.opaque())
                guard let a = try Fattr.postOp(&r) else { throw perr(EIO) }
                self.upd(d, try Fattr.postOp(&r))
                let n = self.intern(fh: fh, a: a, parent: self.fid(d))
                Stats.shared.end(.lookup, t)
                reply(FSLookupItemResult(foundItem: n, itemName: nm, itemAttributes: self.snap(n)), nil)
            } catch { Stats.shared.end(.lookupNeg, t); Stats.shared.neg(k); reply(nil, error) }
        }
    }

    func getAttributes(_ desired: FSItem.GetAttributesRequest, of item: FSItem, context: FSContext,
                       replyHandler reply: @escaping (FSGetAttributesResult?, (any Error)?) -> Void) {
        guard let n = item as? NNode else { reply(nil, perr(EINVAL)); return }
        run(.getattr, reply) {
            var w = XW(); w.opaque(n.fh); var r = try self.pool.call(1, w)
            let st = try r.u32(); if st != 0 { throw nfsErr(st) }
            self.upd(n, try Fattr.read(&r)); return FSGetAttributesResult(attributes: self.snap(n))!
        }
    }

    func setAttributes(_ q: FSItem.SetAttributesRequest, on item: FSItem, context: FSContext,
                       replyHandler reply: @escaping (FSSetAttributesResult?, (any Error)?) -> Void) {
        guard let n = item as? NNode else { reply(nil, perr(EINVAL)); return }
        run(.setattr, reply) {
            var used: FSItem.Attribute = []
            for a in [FSItem.Attribute.mode, .uid, .gid, .size, .accessTime, .modifyTime] where q.isValid(a) { used.insert(a) }
            if q.isValid(.size) && n.a.type != 1 { used.remove(.size) }
            // flags, birth and change time have no NFSv3 field: accepted without effect, as the kernel NFS client does
            for a in [FSItem.Attribute.flags, .birthTime, .changeTime] where q.isValid(a) { used.insert(a) }
            let wire: [FSItem.Attribute] = [.mode, .uid, .gid, .size, .accessTime, .modifyTime]
            if wire.contains(where: { q.isValid($0) && !(($0 == .size) && n.a.type != 1) }) {
                var w = XW(); w.opaque(n.fh)
                var s = XW()
                if q.isValid(.mode) { s.bool(true); s.u32(q.mode & 0o7777) } else { s.bool(false) }
                if q.isValid(.uid) { s.bool(true); s.u32(q.uid) } else { s.bool(false) }
                if q.isValid(.gid) { s.bool(true); s.u32(q.gid) } else { s.bool(false) }
                if q.isValid(.size) && n.a.type == 1 { s.bool(true); s.u64(q.size) } else { s.bool(false) }
                for (v, t) in [(q.isValid(.accessTime), q.accessTime), (q.isValid(.modifyTime), q.modifyTime)] {
                    if v { s.u32(2); s.u32(UInt32(truncatingIfNeeded: t.tv_sec)); s.u32(UInt32(t.tv_nsec)) } else { s.u32(0) }
                }
                w.fixed(s.b); w.bool(false)
                var r = try self.pool.call(2, w)
                let st = try r.u32(); let post = try skipWcc(&r); if st != 0 { throw nfsErr(st) }
                self.upd(n, post)
            }
            q.consumedAttributes = used
            return FSSetAttributesResult(attributes: self.snap(n), freeSpace: nil)!
        }
    }

    /// CREATE / MKDIR / SYMLINK reply: post_op_fh3, post_op_attr, wcc_data(dir)
    func made(_ r: inout XR, _ d: NNode) throws -> NNode {
        let st = try r.u32()
        if st != 0 { _ = try? skipWcc(&r); throw nfsErr(st) }
        guard try r.bool() else { throw perr(EIO) }
        let fh = Array(try r.opaque())
        guard let a = try Fattr.postOp(&r) else { throw perr(EIO) }
        upd(d, try skipWcc(&r))
        return intern(fh: fh, a: a, parent: fid(d))
    }

    func createItem(named nm: FSFileName, type: FSItem.ItemType, in directory: FSItem, attributes q: FSItem.SetAttributesRequest,
                    context: FSContext, replyHandler reply: @escaping (FSCreateItemResult?, (any Error)?) -> Void) {
        guard let d = directory as? NNode else { reply(nil, perr(EINVAL)); return }
        run(type == .directory ? .mkdir : .create, reply) {
            let k = try self.name(nm)
            // fseventsd's per-volume log would otherwise become a Workspace change (the kernel
            // NFS route is never logged): the root `.fseventsd` cannot be made on this volume.
            if d === self.root && k == ".fseventsd" { throw perr(EPERM) }
            var w = XW(); w.opaque(d.fh); w.str(k)
            if type == .file { w.u32(1); self.sattr(&w, q) }
            else if type == .directory { self.sattr(&w, q) }
            else { throw perr(ENOTSUP) }
            var r = try self.pool.call(type == .directory ? 9 : 8, w)
            let n = try self.made(&r, d)
            return FSCreateItemResult(newItem: n, newItemName: nm, newItemAttributes: self.snap(n), directoryAttributes: self.snap(d), freeSpace: nil)!
        }
    }

    func createSymbolicLink(named nm: FSFileName, in directory: FSItem, attributes q: FSItem.SetAttributesRequest, linkContents contents: FSFileName,
                            context: FSContext, replyHandler reply: @escaping (FSCreateSymlinkResult?, (any Error)?) -> Void) {
        guard let d = directory as? NNode else { reply(nil, perr(EINVAL)); return }
        run(.symlink, reply) {
            var w = XW(); w.opaque(d.fh); w.str(try self.name(nm)); self.sattr(&w, nil); w.str(contents.string ?? "")
            var r = try self.pool.call(10, w)
            let n = try self.made(&r, d)
            return FSCreateSymlinkResult(newItem: n, newItemName: nm, newItemAttributes: self.snap(n), directoryAttributes: self.snap(d), freeSpace: nil)!
        }
    }

    func createLink(to item: FSItem, named nm: FSFileName, in directory: FSItem, context: FSContext,
                    replyHandler reply: @escaping (FSCreateLinkResult?, (any Error)?) -> Void) {
        guard let d = directory as? NNode, let n = item as? NNode else { reply(nil, perr(EINVAL)); return }
        run(.link, reply) {
            var w = XW(); w.opaque(n.fh); w.opaque(d.fh); w.str(try self.name(nm))
            var r = try self.pool.call(15, w)
            let st = try r.u32(); self.upd(n, try Fattr.postOp(&r)); self.upd(d, try skipWcc(&r))
            if st != 0 { throw nfsErr(st) }
            return FSCreateLinkResult(linkName: nm, linkAttributes: self.snap(n), directoryAttributes: self.snap(d), freeSpace: nil)!
        }
    }

    func removeItem(_ item: FSItem, named nm: FSFileName, from directory: FSItem, context: FSContext,
                    replyHandler reply: @escaping (FSRemoveItemResult?, (any Error)?) -> Void) {
        guard let d = directory as? NNode, let n = item as? NNode else { reply(nil, perr(EINVAL)); return }
        run(.remove, reply) {
            var w = XW(); w.opaque(d.fh); w.str(try self.name(nm))
            var r = try self.pool.call(n.a.type == 2 ? 13 : 12, w)
            let st = try r.u32(); self.upd(d, try skipWcc(&r))
            if st != 0 { throw nfsErr(st) }
            os_unfair_lock_lock(&self.lock); if n.a.type == 2 { n.a.nlink = 0 } else if n.a.nlink > 0 { n.a.nlink -= 1 }; os_unfair_lock_unlock(&self.lock)
            return FSRemoveItemResult(itemAttributes: self.snap(n), directoryAttributes: self.snap(d), freeSpace: nil)!
        }
    }

    func renameItem(_ item: FSItem, inDirectory src: FSItem, named sn: FSFileName, to dn: FSFileName, inDirectory dst: FSItem,
                    overItem: FSItem?, context: FSContext, replyHandler reply: @escaping (FSRenameItemResult?, (any Error)?) -> Void) {
        guard let s = src as? NNode, let d = dst as? NNode, let n = item as? NNode else { reply(nil, perr(EINVAL)); return }
        run(.rename, reply) {
            var w = XW(); w.opaque(s.fh); w.str(try self.name(sn)); w.opaque(d.fh); w.str(try self.name(dn))
            var r = try self.pool.call(14, w)
            let st = try r.u32(); self.upd(s, try skipWcc(&r)); self.upd(d, try skipWcc(&r))
            if st != 0 { throw nfsErr(st) }
            os_unfair_lock_lock(&self.lock); n.parent = self.fid(d)
            let o = overItem as? NNode; if let o = o, o !== n { if o.a.type == 2 { o.a.nlink = 0 } else if o.a.nlink > 0 { o.a.nlink -= 1 } }
            os_unfair_lock_unlock(&self.lock)
            return FSRenameItemResult(newName: dn, renamedItemAttributes: self.snap(n), sourceDirectoryAttributes: self.snap(s),
                                      destinationDirectoryAttributes: self.snap(d), overItemAttributes: o.map { self.snap($0) }, freeSpace: nil)!
        }
    }

    func enumerateDirectory(_ directory: FSItem, startingAt cookie: FSDirectoryCookie, verifier: FSDirectoryVerifier,
                            attributes: FSItem.GetAttributesRequest?, packer: FSDirectoryEntryPacker, context: FSContext,
                            replyHandler reply: @escaping (FSEnumerateDirectoryResult?, (any Error)?) -> Void) {
        guard let d = directory as? NNode else { reply(nil, perr(EINVAL)); return }
        run(.enumerate, reply) {
            var ck = cookie.rawValue
            var verf: UInt64 = (cookie.rawValue == 0) ? 0 : verifier.rawValue
            var packed: UInt64 = 0
            outer: while true {
                var w = XW(); w.opaque(d.fh); w.u64(ck); w.u64(verf); w.u32(32768); w.u32(256 * 1024)
                var r = try self.pool.call(17, w)
                let st = try r.u32(); self.upd(d, try Fattr.postOp(&r))
                if st != 0 { throw nfsErr(st) }
                verf = try r.u64()
                while try r.bool() {
                    _ = try r.u64(); let nm = String(decoding: try r.opaque(), as: UTF8.self); let c = try r.u64()
                    let a = try Fattr.postOp(&r)
                    let fh: [UInt8]? = try r.bool() ? Array(try r.opaque()) : nil
                    if nm == "." || nm == ".." { ck = c; continue }
                    guard let a = a else { ck = c; continue }
                    var fa: FSItem.Attributes? = nil
                    var id = a.fileid <= 2 ? a.fileid | (1 << 61) : a.fileid
                    if let fh = fh {
                        let n = self.intern(fh: fh, a: a, parent: self.fid(d)); id = self.fid(n)
                        if attributes != nil { fa = self.snap(n) }
                    }
                    if !packer.packEntry(name: FSFileName(string: nm), itemType: a.itemType, itemID: FSItem.Identifier(rawValue: id) ?? .invalid,
                                         nextCookie: FSDirectoryCookie(rawValue: c), attributes: fa) { break outer }
                    ck = c; packed += 1
                }
                if try r.bool() { break }
            }
            Stats.shared.count(.enumEntries, packed)
            return FSEnumerateDirectoryResult(verifier: verf == 0 ? 1 : verf)!
        }
    }

    func readSymbolicLink(_ item: FSItem, context: FSContext, replyHandler reply: @escaping (FSReadSymlinkResult?, (any Error)?) -> Void) {
        guard let n = item as? NNode else { reply(nil, perr(EINVAL)); return }
        run(.readlink, reply) {
            var w = XW(); w.opaque(n.fh); var r = try self.pool.call(5, w)
            let st = try r.u32(); self.upd(n, try Fattr.postOp(&r)); if st != 0 { throw nfsErr(st) }
            let s = String(decoding: try r.opaque(), as: UTF8.self)
            return FSReadSymlinkResult(contents: FSFileName(string: s), symlinkAttributes: self.snap(n))!
        }
    }

    func open(_ item: FSItem, modes: FSVolume.OpenModes, cacheMode: FSVolume.DataCacheMode, context: FSContext,
              replyHandler reply: @escaping (FSOpenItemResult?, (any Error)?) -> Void) {
        Stats.shared.count(.open)
        var g = coherency
        if item is SNode { g = .noCache }
        switch cacheMode { case .none: g = .noCache; case .readWithCache: if g != .noCache { g = .readCache }; default: break }
        reply(FSOpenItemResult(grantedCoherency: g), nil)
    }
    func close(_ item: FSItem, context: FSContext, replyHandler reply: @escaping () -> Void) { Stats.shared.count(.close); reply() }
    func upgrade(_ item: FSItem, cacheMode: FSVolume.DataCacheMode, context: FSContext,
                 replyHandler reply: @escaping (FSUpgradeItemResult?, (any Error)?) -> Void) {
        reply(FSUpgradeItemResult(grantedCoherency: cacheMode == .readWithCache ? .readCache : coherency), nil)
    }

    static let window = 256 * 1024
    func read(from item: FSItem, at offset: off_t, length: Int, into buffer: FSMutableFileDataBuffer,
              replyHandler reply: @escaping (FSReadFileResult?, (any Error)?) -> Void) {
        guard let n = item as? NNode else { reply(nil, perr(EINVAL)); return }
        if let sn = n as? SNode {
            let st = Int(offset), c = st < sn.data.count ? min(length, buffer.length, sn.data.count - st) : 0
            if c > 0 { buffer.withUnsafeMutableBytes { dst in sn.data.withUnsafeBytes { dst.baseAddress!.copyMemory(from: $0.baseAddress! + st, byteCount: c) } } }
            reply(FSReadFileResult(bytesRead: c, itemAttributes: snap(n)), nil); return
        }
        nfsQ.async {
            let t = Stats.shared.begin()
            let want = min(length, buffer.length)
            let parts = max(1, (want + NfsVolume.window - 1) / NfsVolume.window)
            var got = [Int](repeating: 0, count: parts); var eof = [Bool](repeating: false, count: parts)
            var datas = [ArraySlice<UInt8>](repeating: [], count: parts); var fail: Error? = nil
            let gl = NSLock()
            // windows of one read go out concurrently over separate connections
            DispatchQueue.concurrentPerform(iterations: parts) { i in
                let off = i * NfsVolume.window, cnt = min(NfsVolume.window, want - off)
                do {
                    var w = XW(); w.opaque(n.fh); w.u64(UInt64(offset) + UInt64(off)); w.u32(UInt32(cnt))
                    var r = try self.pool.call(6, w)
                    let st = try r.u32(); let a = try Fattr.postOp(&r); if st != 0 { throw nfsErr(st) }
                    let c = Int(try r.u32()); let e = try r.bool(); let d = try r.opaque()
                    gl.lock(); got[i] = c; eof[i] = e; datas[i] = d.prefix(c); if i == parts - 1 { self.upd(n, a) }; gl.unlock()
                } catch { gl.lock(); fail = error; gl.unlock() }
            }
            if let f = fail { Stats.shared.end(.read, t); reply(nil, f); return }
            var total = 0
            buffer.withUnsafeMutableBytes { dst in
                for i in 0..<parts {
                    let d = datas[i]
                    d.withUnsafeBytes { src in if src.count > 0 { (dst.baseAddress! + i * NfsVolume.window).copyMemory(from: src.baseAddress!, byteCount: src.count) } }
                    total = i * NfsVolume.window + got[i]
                    if got[i] < min(NfsVolume.window, want - i * NfsVolume.window) || eof[i] { break }
                }
            }
            Stats.shared.end(.read, t, add: UInt64(total))
            reply(FSReadFileResult(bytesRead: total, itemAttributes: self.snap(n)), nil)
        }
    }

    func write(contents: Data, to item: FSItem, at offset: off_t, replyHandler reply: @escaping (FSWriteFileResult?, (any Error)?) -> Void) {
        guard let n = item as? NNode else { reply(nil, perr(EINVAL)); return }
        nfsQ.async {
            let t = Stats.shared.begin()
            let parts = max(1, (contents.count + NfsVolume.window - 1) / NfsVolume.window)
            var fail: Error? = nil; var post: Fattr? = nil; let gl = NSLock()
            DispatchQueue.concurrentPerform(iterations: parts) { i in
                let off = i * NfsVolume.window, cnt = min(NfsVolume.window, contents.count - off)
                do {
                    var w = XW(); w.opaque(n.fh); w.u64(UInt64(offset) + UInt64(off)); w.u32(UInt32(cnt)); w.u32(2); w.u32(UInt32(cnt))
                    var r = try self.pool.call(7, w, payload: contents.subdata(in: off..<(off + cnt)))
                    let st = try r.u32(); let a = try skipWcc(&r); if st != 0 { throw nfsErr(st) }
                    let c = Int(try r.u32()); if c != cnt { throw perr(EIO) }
                    gl.lock(); if let a = a, post == nil || a.size >= post!.size { post = a }; gl.unlock()
                } catch { gl.lock(); fail = error; gl.unlock() }
            }
            if let f = fail { Stats.shared.end(.write, t); reply(nil, f); return }
            self.upd(n, post)
            Stats.shared.end(.write, t, add: UInt64(contents.count))
            reply(FSWriteFileResult(bytesWritten: contents.count, itemAttributes: self.snap(n), freeSpace: nil), nil)
        }
    }

    // Extended attributes live in the extension for the export's lifetime and are never committed,
    // as the NFS route's AppleDouble companions live in the export only.
    func getXattr(named nm: FSFileName, of item: FSItem, context: FSContext, replyHandler reply: @escaping (FSGetXattrResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); defer { Stats.shared.end(.getxattr, t) }
        guard let n = item as? NNode, let k = nm.string else { reply(nil, perr(EINVAL)); return }
        os_unfair_lock_lock(&lock); let v = xattrStore[n.fileid]?[k]; os_unfair_lock_unlock(&lock)
        if let v = v { reply(FSGetXattrResult(xattrValue: v), nil) } else { reply(nil, perr(ENOATTR)) }
    }
    func setXattr(named nm: FSFileName, to value: Data?, on item: FSItem, policy: FSVolume.SetXattrPolicy, context: FSContext,
                  replyHandler reply: @escaping (FSSetXattrResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); defer { Stats.shared.end(.setxattr, t) }
        guard let n = item as? NNode, let k = nm.string else { reply(nil, perr(EINVAL)); return }
        os_unfair_lock_lock(&lock); defer { os_unfair_lock_unlock(&lock) }
        var m = xattrStore[n.fileid] ?? [:]
        switch policy {
        case .mustCreate: if m[k] != nil { reply(nil, perr(EEXIST)); return }; m[k] = value ?? Data()
        case .mustReplace: if m[k] == nil { reply(nil, perr(ENOATTR)); return }; m[k] = value ?? Data()
        case .delete: if m.removeValue(forKey: k) == nil { reply(nil, perr(ENOATTR)); return }
        default: m[k] = value ?? Data()
        }
        xattrStore[n.fileid] = m.isEmpty ? nil : m
        reply(FSSetXattrResult(freeSpace: nil), nil)
    }
    func listXattrs(of item: FSItem, context: FSContext, replyHandler reply: @escaping (FSListXattrsResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); defer { Stats.shared.end(.listxattr, t) }
        guard let n = item as? NNode else { reply(nil, perr(EINVAL)); return }
        os_unfair_lock_lock(&lock); let names = xattrStore[n.fileid]?.keys.sorted() ?? []; os_unfair_lock_unlock(&lock)
        reply(FSListXattrsResult(xattrNames: names.map { FSFileName(string: $0) }), nil)
    }
}
