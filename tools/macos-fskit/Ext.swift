// LayerFSKit: FSKit V3 (macOS 27) module used to profile FSKit and serve LayerFS.
// Backends are chosen at load time from `<source>/.lfskit-config` (key=value lines):
//   backend=mem | pass        (mem: in-memory tree; pass: passthrough to `root=`)
//   root=<dir>                (pass backend directory; default <source>/root)
//   cache=wb | wt | rc | none | off   (kernel data cache coherency; off = no DataCacheHandler)
// A lookup of `.lfsstats-<anything>` in any directory returns a synthetic file whose
// contents are the per-operation counters since the previous dump (then resets them).
import Foundation
import FSKit
import os

let log = Logger(subsystem: "dev.layerfs.fskit", category: "fs")
@inline(__always) func perr(_ e: Int32) -> NSError { fs_errorForPOSIXError(e) as NSError }
@inline(__always) func nowNs() -> UInt64 { clock_gettime_nsec_np(CLOCK_UPTIME_RAW) }
func nowTS() -> timespec { var ts = timespec(); clock_gettime(CLOCK_REALTIME, &ts); return ts }

// MARK: - counters

enum OpK: Int, CaseIterable {
    case lookup, lookupNeg, getattr, setattr, create, mkdir, symlink, link, remove, rename,
         enumerate, enumEntries, readlink, open, close, upgrade, read, readBytes, write, writeBytes,
         getxattr, setxattr, listxattr, reclaim, sync, deactivate, access, statfs
}
final class Stats {
    static let shared = Stats()
    private var lock = os_unfair_lock()
    private var n = [UInt64](repeating: 0, count: OpK.allCases.count)
    private var ns = [UInt64](repeating: 0, count: OpK.allCases.count)
    private var rsz: [Int: UInt64] = [:], wsz: [Int: UInt64] = [:]
    private var inflight = 0, maxInflight = 0
    private var since = nowNs()
    var negNames: [String: Int] = [:]
    func neg(_ s: String) { os_unfair_lock_lock(&lock); let k = s.count > 2 && s.hasPrefix("._") ? "._*" : s; if negNames.count < 64 || negNames[k] != nil { negNames[k, default: 0] += 1 }; os_unfair_lock_unlock(&lock) }
    @inline(__always) func begin() -> UInt64 {
        os_unfair_lock_lock(&lock); inflight += 1; if inflight > maxInflight { maxInflight = inflight }
        os_unfair_lock_unlock(&lock); return nowNs()
    }
    @inline(__always) func end(_ k: OpK, _ t0: UInt64, add: UInt64 = 0) {
        let d = nowNs() - t0
        os_unfair_lock_lock(&lock); inflight -= 1
        n[k.rawValue] += 1; ns[k.rawValue] += d
        if add > 0 {
            if k == .read { n[OpK.readBytes.rawValue] += add; rsz[1 << (64 - (add - 1).leadingZeroBitCount), default: 0] += 1 }
            if k == .write { n[OpK.writeBytes.rawValue] += add; wsz[1 << (64 - (add - 1).leadingZeroBitCount), default: 0] += 1 }
        }
        os_unfair_lock_unlock(&lock)
    }
    func count(_ k: OpK, _ v: UInt64 = 1) { os_unfair_lock_lock(&lock); n[k.rawValue] += v; os_unfair_lock_unlock(&lock) }
    func dump() -> String {
        os_unfair_lock_lock(&lock); defer { os_unfair_lock_unlock(&lock) }
        var s = "window_ms=\((nowNs() - since) / 1_000_000) max_inflight=\(maxInflight)\n"
        for k in OpK.allCases where n[k.rawValue] > 0 {
            if k == .readBytes || k == .writeBytes || k == .enumEntries { s += "\(k)=\(n[k.rawValue])\n"; continue }
            s += "\(k)=\(n[k.rawValue]) total_us=\(ns[k.rawValue] / 1000) avg_ns=\(ns[k.rawValue] / max(n[k.rawValue], 1))\n"
        }
        if !rsz.isEmpty { s += "read_sizes=" + rsz.sorted { $0.key < $1.key }.map { "\($0.key):\($0.value)" }.joined(separator: ",") + "\n" }
        if !wsz.isEmpty { s += "write_sizes=" + wsz.sorted { $0.key < $1.key }.map { "\($0.key):\($0.value)" }.joined(separator: ",") + "\n" }
        if !negNames.isEmpty { s += "neg_names=" + negNames.sorted { $0.value > $1.value }.prefix(12).map { "\($0.key):\($0.value)" }.joined(separator: ",") + "\n" }
        negNames = [:]
        n = n.map { _ in 0 }; ns = ns.map { _ in 0 }; rsz = [:]; wsz = [:]; maxInflight = inflight; since = nowNs()
        return s
    }
}

// MARK: - configuration

struct Config {
    var backend = "pass"
    var root = ""
    var cache = "wb"
    var xattr = "on"
    static func load(source: String) -> Config {
        var c = Config(); c.root = source + "/root"
        if let txt = try? String(contentsOfFile: source + "/.lfskit-config", encoding: .utf8) {
            for line in txt.split(separator: "\n") {
                let p = line.split(separator: "=", maxSplits: 1).map { String($0).trimmingCharacters(in: .whitespaces) }
                guard p.count == 2 else { continue }
                switch p[0] { case "backend": c.backend = p[1]; case "root": c.root = p[1]; case "cache": c.cache = p[1]; case "xattr": c.xattr = p[1]; default: break }
            }
        }
        return c
    }
}

// MARK: - nodes

final class Node: FSItem {
    let id: UInt64
    var type: FSItem.ItemType
    var mode: UInt32
    var uid: UInt32, gid: UInt32, flags: UInt32 = 0
    var nlink: UInt32
    var parentID: UInt64
    var mtime: timespec, ctime: timespec, atime: timespec, btime: timespec
    // mem backend
    var data = Data()
    var children: [String: Node] = [:]
    var link = ""
    var xattrs: [String: Data] = [:]
    var version: UInt64 = 1
    var enumNames: [String]? = nil
    var enumVersion: UInt64 = 0
    // pass backend
    var path = ""
    var fd: Int32 = -1
    // synthetic stats file
    var synthetic: Data? = nil

    init(id: UInt64, type: FSItem.ItemType, mode: UInt32, parent: UInt64, uid: UInt32, gid: UInt32) {
        self.id = id; self.type = type; self.mode = mode; self.parentID = parent
        self.uid = uid; self.gid = gid
        nlink = type == .directory ? 2 : 1
        let t = nowTS(); mtime = t; ctime = t; atime = t; btime = t
        super.init()
    }
    var size: UInt64 {
        if let s = synthetic { return UInt64(s.count) }
        return UInt64(type == .symlink ? link.utf8.count : (type == .directory ? 64 + children.count * 32 : data.count))
    }
    func fill(_ a: FSItem.Attributes) {
        a.type = type; a.mode = mode; a.uid = uid; a.gid = gid; a.flags = flags
        a.linkCount = nlink
        let sz = size
        a.size = sz; a.allocSize = (sz + 4095) / 4096 * 4096
        a.fileID = FSItem.Identifier(rawValue: id) ?? .invalid
        a.parentID = FSItem.Identifier(rawValue: parentID) ?? .invalid
        a.modifyTime = mtime; a.changeTime = ctime; a.accessTime = atime; a.birthTime = btime
    }
    func attrs() -> FSItem.Attributes { let a = FSItem.Attributes(); fill(a); return a }
}

func itemType(_ m: mode_t) -> FSItem.ItemType {
    switch m & S_IFMT { case S_IFDIR: return .directory; case S_IFLNK: return .symlink; case S_IFREG: return .file
    case S_IFIFO: return .fifo; case S_IFCHR: return .charDevice; case S_IFBLK: return .blockDevice; case S_IFSOCK: return .socket
    default: return .unknown }
}

// MARK: - volume

final class LVolume: FSVolume, FSVolume.Handler, FSVolume.ReadWriteHandler, FSVolume.XattrHandler,
                     FSVolume.DataCacheHandler, FSVolume.ItemDeactivationHandler {
    let cfg: Config
    var lock = os_unfair_lock()
    var nextID: UInt64 = 1000
    let root: Node
    var byIno: [UInt64: Node] = [:]       // pass backend: inode -> node (hard links share)
    let pass: Bool
    let coherency: FSVolume.KernelCacheCoherencyType
    let myUID = getuid(), myGID = getgid()

    init(cfg: Config) {
        self.cfg = cfg
        pass = cfg.backend == "pass"
        switch cfg.cache { case "wt": coherency = .writeThrough; case "rc": coherency = .readCache; case "none": coherency = .noCache; default: coherency = .writeBack }
        root = Node(id: FSItem.Identifier.rootDirectory.rawValue, type: .directory, mode: UInt32(S_IFDIR) | 0o755,
                    parent: FSItem.Identifier.parentOfRoot.rawValue, uid: getuid(), gid: getgid())
        super.init(volumeID: FSVolume.Identifier(uuid: UUID()), volumeName: FSFileName(string: "LayerFSKit"))
        if pass { root.path = cfg.root; var st = stat(); if lstat(cfg.root, &st) == 0 { apply(st, to: root) } }
    }

    @inline(__always) func L() { os_unfair_lock_lock(&lock) }
    @inline(__always) func U() { os_unfair_lock_unlock(&lock) }
    func node(_ i: FSItem) throws -> Node { guard let n = i as? Node else { throw perr(EINVAL) }; return n }
    func dir(_ i: FSItem) throws -> Node { let n = try node(i); guard n.type == .directory else { throw perr(ENOTDIR) }; return n }
    func key(_ n: FSFileName) throws -> String { guard let s = n.string else { throw perr(EILSEQ) }; return s }
    func newID() -> UInt64 { nextID += 1; return nextID }

    func apply(_ st: stat, to n: Node) {
        n.type = itemType(st.st_mode); n.mode = UInt32(st.st_mode); n.uid = st.st_uid; n.gid = st.st_gid
        n.flags = st.st_flags; n.nlink = UInt32(st.st_nlink)
        n.mtime = st.st_mtimespec; n.ctime = st.st_ctimespec; n.atime = st.st_atimespec; n.btime = st.st_birthtimespec
        n.data = Data(); passSize[ObjectIdentifier(n)] = UInt64(st.st_size)
    }
    var passSize: [ObjectIdentifier: UInt64] = [:]
    func passAttrs(_ n: Node) -> FSItem.Attributes {
        let a = n.attrs()
        if n.synthetic == nil, let s = passSize[ObjectIdentifier(n)] { a.size = s; a.allocSize = (s + 4095) / 4096 * 4096 }
        return a
    }
    func attrsOf(_ n: Node) -> FSItem.Attributes { pass ? passAttrs(n) : n.attrs() }
    func passNode(path: String, parent: Node) throws -> Node {
        var st = stat()
        if lstat(path, &st) != 0 { throw perr(errno) }
        let ino = UInt64(st.st_ino)
        if let n = byIno[ino] { n.path = path; n.parentID = parent.id; apply(st, to: n); return n }
        let n = Node(id: ino, type: itemType(st.st_mode), mode: UInt32(st.st_mode), parent: parent.id, uid: st.st_uid, gid: st.st_gid)
        n.path = path; apply(st, to: n); byIno[ino] = n
        return n
    }
    func refresh(_ n: Node) { if pass && n.synthetic == nil { var st = stat(); if lstat(n.path, &st) == 0 { apply(st, to: n) } } }

    // PathConf
    var maximumLinkCount: Int { 32767 }
    var maximumNameLength: Int { 255 }
    var restrictsOwnershipChanges: Bool { false }
    var truncatesLongNames: Bool { false }
    var maximumXattrSize: Int { 65536 }
    var maximumFileSize: UInt64 { 1 << 46 }

    var supportedVolumeCapabilities: FSVolume.SupportedCapabilities {
        let c = FSVolume.SupportedCapabilities()
        c.supportsHardLinks = true; c.supportsSymbolicLinks = true
        c.supportsPersistentObjectIDs = true; c.doesNotSupportVolumeSizes = true
        c.supports64BitObjectIDs = true; c.supportsHiddenFiles = true
        c.supportsSparseFiles = true; c.supportsFastStatFS = true; c.supports2TBFiles = true
        c.caseFormat = .sensitive
        return c
    }
    var volumeStatistics: FSStatFSResult {
        Stats.shared.count(.statfs)
        let s = FSStatFSResult(fileSystemTypeName: "lfskit")
        s.blockSize = 4096; s.ioSize = 1 << 20
        s.totalBlocks = 1 << 30; s.availableBlocks = 1 << 29; s.freeBlocks = 1 << 29; s.usedBlocks = 1 << 29
        s.totalFiles = 1 << 32; s.freeFiles = 1 << 31
        return s
    }
    var enableOpenUnlinkEmulation: Bool { !pass }
    var itemDeactivationPolicy: FSVolume.ItemDeactivationOptions { [] }
    var isDataCacheInhibited: Bool { cfg.cache == "off" }
    var xattrOperationsInhibited: Bool { cfg.xattr == "off" }

    func activateVolume(options: FSTaskOptions, replyHandler reply: @escaping (FSActivateResult?, (any Error)?) -> Void) {
        log.notice("LFSKIT activate backend=\(self.cfg.backend, privacy: .public) root=\(self.cfg.root, privacy: .public) cache=\(self.cfg.cache, privacy: .public)")
        reply(FSActivateResult(rootItem: root), nil)
    }
    func deactivateVolume(options: FSDeactivateOptions, replyHandler reply: @escaping ((any Error)?) -> Void) { reply(nil) }
    func mount(options: FSTaskOptions, replyHandler reply: @escaping ((any Error)?) -> Void) { reply(nil) }
    func unmount(replyHandler reply: @escaping () -> Void) {
        L(); for n in byIno.values where n.fd >= 0 { Darwin.close(n.fd); n.fd = -1 }; U()
        reply()
    }
    func synchronize(flags: FSSyncFlags, replyHandler reply: @escaping ((any Error)?) -> Void) {
        let t = Stats.shared.begin(); Stats.shared.end(.sync, t); reply(nil)
    }
    func reclaimItem(_ item: FSItem, replyHandler reply: @escaping ((any Error)?) -> Void) {
        let t = Stats.shared.begin()
        if let n = item as? Node, pass {
            L(); if n.fd >= 0 { Darwin.close(n.fd); n.fd = -1 }
            if byIno[n.id] === n { byIno[n.id] = nil }; passSize[ObjectIdentifier(n)] = nil; U()
        }
        Stats.shared.end(.reclaim, t); reply(nil)
    }
    func deactivateItem(_ item: FSItem, context: FSContext, replyHandler reply: @escaping (FSDeactivateItemResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); Stats.shared.end(.deactivate, t); reply(FSDeactivateItemResult(freeSpace: nil), nil)
    }

    func lookupItem(named name: FSFileName, in directory: FSItem, context: FSContext,
                    replyHandler reply: @escaping (FSLookupItemResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin()
        do {
            L(); defer { U() }
            let d = try dir(directory); let k = try key(name)
            if k.hasPrefix(".lfsstats") {
                let n = Node(id: newID(), type: .file, mode: UInt32(S_IFREG) | 0o444, parent: d.id, uid: myUID, gid: myGID)
                n.synthetic = Data(Stats.shared.dump().utf8); Stats.shared.end(.lookup, t)
                reply(FSLookupItemResult(foundItem: n, itemName: name, itemAttributes: n.attrs()), nil)
                return
            }
            let c: Node
            if pass { c = try passNode(path: d.path + "/" + k, parent: d) }
            else { guard let m = d.children[k] else { throw perr(ENOENT) }; c = m }
            Stats.shared.end(.lookup, t)
            reply(FSLookupItemResult(foundItem: c, itemName: name, itemAttributes: attrsOf(c)), nil)
        } catch { Stats.shared.end(.lookupNeg, t); Stats.shared.neg(name.string ?? "?"); reply(nil, error) }
    }

    func getAttributes(_ desired: FSItem.GetAttributesRequest, of item: FSItem, context: FSContext,
                       replyHandler reply: @escaping (FSGetAttributesResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin()
        do { L(); defer { U() }; let n = try node(item); refresh(n)
            let a = attrsOf(n); Stats.shared.end(.getattr, t); reply(FSGetAttributesResult(attributes: a), nil)
        } catch { Stats.shared.end(.getattr, t); reply(nil, error) }
    }

    func setAttributes(_ r: FSItem.SetAttributesRequest, on item: FSItem, context: FSContext,
                       replyHandler reply: @escaping (FSSetAttributesResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin()
        defer { Stats.shared.end(.setattr, t) }
        do {
            L(); defer { U() }
            let n = try node(item)
            var used: FSItem.Attribute = []
            if pass {
                let p = n.path
                if r.isValid(.size) { if n.type == .file { if truncate(p, off_t(r.size)) != 0 { throw perr(errno) } }; used.insert(.size) }
                if r.isValid(.mode) { if lchmod(p, mode_t(r.mode & 0o7777)) != 0 { throw perr(errno) }; used.insert(.mode) }
                if r.isValid(.uid) || r.isValid(.gid) {
                    _ = lchown(p, r.isValid(.uid) ? r.uid : UInt32.max, r.isValid(.gid) ? r.gid : UInt32.max)
                    if r.isValid(.uid) { used.insert(.uid) }; if r.isValid(.gid) { used.insert(.gid) }
                }
                if r.isValid(.flags) { _ = lchflags(p, r.flags); used.insert(.flags) }
                if r.isValid(.modifyTime) || r.isValid(.accessTime) {
                    var ts = [timespec(tv_sec: 0, tv_nsec: Int(UTIME_OMIT)), timespec(tv_sec: 0, tv_nsec: Int(UTIME_OMIT))]
                    if r.isValid(.accessTime) { ts[0] = r.accessTime; used.insert(.accessTime) }
                    if r.isValid(.modifyTime) { ts[1] = r.modifyTime; used.insert(.modifyTime) }
                    if utimensat(AT_FDCWD, p, ts, AT_SYMLINK_NOFOLLOW) != 0 { throw perr(errno) }
                }
                if r.isValid(.birthTime) { used.insert(.birthTime) }
                if r.isValid(.changeTime) { used.insert(.changeTime) }
                refresh(n)
            } else {
                if r.isValid(.size) {
                    if n.type == .file {
                        let s = Int(r.size)
                        if s < n.data.count { n.data.removeSubrange(s...) } else if s > n.data.count { n.data.append(Data(count: s - n.data.count)) }
                        n.mtime = nowTS()
                    }
                    used.insert(.size)
                }
                if r.isValid(.mode) { n.mode = (n.mode & UInt32(S_IFMT)) | (r.mode & 0o7777); used.insert(.mode) }
                if r.isValid(.uid) { n.uid = r.uid; used.insert(.uid) }
                if r.isValid(.gid) { n.gid = r.gid; used.insert(.gid) }
                if r.isValid(.flags) { n.flags = r.flags; used.insert(.flags) }
                if r.isValid(.modifyTime) { n.mtime = r.modifyTime; used.insert(.modifyTime) }
                if r.isValid(.accessTime) { n.atime = r.accessTime; used.insert(.accessTime) }
                if r.isValid(.birthTime) { n.btime = r.birthTime; used.insert(.birthTime) }
                if r.isValid(.changeTime) { n.ctime = r.changeTime; used.insert(.changeTime) } else { n.ctime = nowTS() }
            }
            r.consumedAttributes = used
            reply(FSSetAttributesResult(attributes: attrsOf(n), freeSpace: nil), nil)
        } catch { reply(nil, error) }
    }

    func createItem(named name: FSFileName, type: FSItem.ItemType, in directory: FSItem, attributes a: FSItem.SetAttributesRequest,
                    context: FSContext, replyHandler reply: @escaping (FSCreateItemResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin()
        defer { Stats.shared.end(type == .directory ? .mkdir : .create, t) }
        do {
            L(); defer { U() }
            let d = try dir(directory); let k = try key(name)
            let perm = a.isValid(.mode) ? (a.mode & 0o7777) : (type == .directory ? 0o755 : 0o644)
            let n: Node
            if pass {
                let p = d.path + "/" + k
                if type == .directory { if mkdir(p, mode_t(perm)) != 0 { throw perr(errno) } }
                else if type == .file { let fd = Darwin.open(p, O_CREAT | O_EXCL | O_RDWR, mode_t(perm)); if fd < 0 { throw perr(errno) }; Darwin.close(fd) }
                else { throw perr(ENOTSUP) }
                n = try passNode(path: p, parent: d); refresh(d)
            } else {
                if d.children[k] != nil { throw perr(EEXIST) }
                guard type == .file || type == .directory else { throw perr(ENOTSUP) }
                n = Node(id: newID(), type: type, mode: (type == .directory ? UInt32(S_IFDIR) : UInt32(S_IFREG)) | perm, parent: d.id,
                         uid: a.isValid(.uid) ? a.uid : myUID, gid: a.isValid(.gid) ? a.gid : d.gid)
                d.children[k] = n; d.version += 1
                if type == .directory { d.nlink += 1 }
                d.mtime = nowTS(); d.ctime = d.mtime
            }
            reply(FSCreateItemResult(newItem: n, newItemName: name, newItemAttributes: attrsOf(n), directoryAttributes: attrsOf(d), freeSpace: nil), nil)
        } catch { reply(nil, error) }
    }

    func createSymbolicLink(named name: FSFileName, in directory: FSItem, attributes a: FSItem.SetAttributesRequest, linkContents contents: FSFileName,
                            context: FSContext, replyHandler reply: @escaping (FSCreateSymlinkResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); defer { Stats.shared.end(.symlink, t) }
        do {
            L(); defer { U() }
            let d = try dir(directory); let k = try key(name)
            let n: Node
            if pass {
                let p = d.path + "/" + k
                if symlink(contents.string ?? "", p) != 0 { throw perr(errno) }
                n = try passNode(path: p, parent: d); refresh(d)
            } else {
                if d.children[k] != nil { throw perr(EEXIST) }
                n = Node(id: newID(), type: .symlink, mode: UInt32(S_IFLNK) | 0o755, parent: d.id, uid: myUID, gid: d.gid)
                n.link = contents.string ?? ""
                d.children[k] = n; d.version += 1; d.mtime = nowTS(); d.ctime = d.mtime
            }
            reply(FSCreateSymlinkResult(newItem: n, newItemName: name, newItemAttributes: attrsOf(n), directoryAttributes: attrsOf(d), freeSpace: nil), nil)
        } catch { reply(nil, error) }
    }

    func createLink(to item: FSItem, named name: FSFileName, in directory: FSItem, context: FSContext,
                    replyHandler reply: @escaping (FSCreateLinkResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); defer { Stats.shared.end(.link, t) }
        do {
            L(); defer { U() }
            let d = try dir(directory); let k = try key(name); let n = try node(item)
            if n.type == .directory { throw perr(EPERM) }
            if pass {
                if Darwin.link(n.path, d.path + "/" + k) != 0 { throw perr(errno) }
                refresh(n); refresh(d)
            } else {
                if d.children[k] != nil { throw perr(EEXIST) }
                d.children[k] = n; d.version += 1; n.nlink += 1; n.ctime = nowTS(); d.mtime = nowTS(); d.ctime = d.mtime
            }
            reply(FSCreateLinkResult(linkName: name, linkAttributes: attrsOf(n), directoryAttributes: attrsOf(d), freeSpace: nil), nil)
        } catch { reply(nil, error) }
    }

    func removeItem(_ item: FSItem, named name: FSFileName, from directory: FSItem, context: FSContext,
                    replyHandler reply: @escaping (FSRemoveItemResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); defer { Stats.shared.end(.remove, t) }
        do {
            L(); defer { U() }
            let d = try dir(directory); let k = try key(name); let n = try node(item)
            if pass {
                let p = d.path + "/" + k
                if (n.type == .directory ? rmdir(p) : unlink(p)) != 0 { throw perr(errno) }
                if n.type == .directory { n.nlink = 0 } else if n.nlink > 0 { n.nlink -= 1 }
                refresh(d)
            } else {
                if n.type == .directory {
                    if !n.children.isEmpty { throw perr(ENOTEMPTY) }
                    d.nlink -= 1; n.nlink = 0
                } else if n.nlink > 0 { n.nlink -= 1 }
                d.children[k] = nil; d.version += 1; d.mtime = nowTS(); d.ctime = d.mtime; n.ctime = nowTS()
            }
            reply(FSRemoveItemResult(itemAttributes: attrsOf(n), directoryAttributes: attrsOf(d), freeSpace: nil), nil)
        } catch { reply(nil, error) }
    }

    func renameItem(_ item: FSItem, inDirectory src: FSItem, named srcName: FSFileName, to dstName: FSFileName, inDirectory dst: FSItem,
                    overItem: FSItem?, context: FSContext, replyHandler reply: @escaping (FSRenameItemResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); defer { Stats.shared.end(.rename, t) }
        do {
            L(); defer { U() }
            let s = try dir(src), d = try dir(dst), n = try node(item)
            let sk = try key(srcName), dk = try key(dstName)
            var over: Node? = nil
            if pass {
                if Darwin.rename(s.path + "/" + sk, d.path + "/" + dk) != 0 { throw perr(errno) }
                n.path = d.path + "/" + dk; n.parentID = d.id
                if let o = overItem as? Node, o !== n { over = o; if o.nlink > 0 { o.nlink -= 1 } }
                refresh(n); refresh(s); refresh(d)
            } else {
                if let o = d.children[dk], o !== n {
                    if o.type == .directory {
                        if n.type != .directory { throw perr(EISDIR) }
                        if !o.children.isEmpty { throw perr(ENOTEMPTY) }
                        d.nlink -= 1; o.nlink = 0
                    } else {
                        if n.type == .directory { throw perr(ENOTDIR) }
                        o.nlink -= 1
                    }
                    over = o
                }
                s.children[sk] = nil; d.children[dk] = n; s.version += 1; d.version += 1
                if n.type == .directory && s !== d { s.nlink -= 1; d.nlink += 1 }
                n.parentID = d.id; n.ctime = nowTS(); s.mtime = nowTS(); s.ctime = s.mtime; d.mtime = s.mtime; d.ctime = s.mtime
            }
            reply(FSRenameItemResult(newName: dstName, renamedItemAttributes: attrsOf(n), sourceDirectoryAttributes: attrsOf(s),
                                     destinationDirectoryAttributes: attrsOf(d), overItemAttributes: over.map { attrsOf($0) }, freeSpace: nil), nil)
        } catch { reply(nil, error) }
    }

    func enumerateDirectory(_ directory: FSItem, startingAt cookie: FSDirectoryCookie, verifier: FSDirectoryVerifier,
                            attributes: FSItem.GetAttributesRequest?, packer: FSDirectoryEntryPacker, context: FSContext,
                            replyHandler reply: @escaping (FSEnumerateDirectoryResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); defer { Stats.shared.end(.enumerate, t) }
        do {
            L(); defer { U() }
            let d = try dir(directory)
            var packed: UInt64 = 0
            if pass {
                guard let dp = opendir(d.path) else { throw perr(errno) }
                defer { closedir(dp) }
                var i: UInt64 = 0
                while let e = readdir(dp) {
                    let nm = withUnsafePointer(to: e.pointee.d_name) { $0.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) } }
                    if nm == "." || nm == ".." { continue }
                    i += 1
                    if i <= cookie.rawValue { continue }
                    var a: FSItem.Attributes? = nil
                    var ty = FSItem.ItemType.unknown
                    var id = UInt64(e.pointee.d_ino)
                    if attributes != nil, let c = try? passNode(path: d.path + "/" + nm, parent: d) { a = passAttrs(c); ty = c.type; id = c.id }
                    else { ty = e.pointee.d_type == DT_DIR ? .directory : (e.pointee.d_type == DT_LNK ? .symlink : .file) }
                    if !packer.packEntry(name: FSFileName(string: nm), itemType: ty, itemID: FSItem.Identifier(rawValue: id) ?? .invalid,
                                         nextCookie: FSDirectoryCookie(rawValue: i), attributes: a) { break }
                    packed += 1
                }
            } else {
                if d.enumNames == nil || d.enumVersion != d.version { d.enumNames = d.children.keys.sorted(); d.enumVersion = d.version }
                let names = d.enumNames!
                var i = Int(cookie.rawValue)
                while i < names.count {
                    guard let n = d.children[names[i]] else { i += 1; continue }
                    if !packer.packEntry(name: FSFileName(string: names[i]), itemType: n.type,
                                         itemID: FSItem.Identifier(rawValue: n.id) ?? .invalid,
                                         nextCookie: FSDirectoryCookie(rawValue: UInt64(i + 1)),
                                         attributes: attributes != nil ? n.attrs() : nil) { break }
                    i += 1; packed += 1
                }
            }
            Stats.shared.count(.enumEntries, packed)
            reply(FSEnumerateDirectoryResult(verifier: d.version), nil)
        } catch { reply(nil, error) }
    }

    func readSymbolicLink(_ item: FSItem, context: FSContext, replyHandler reply: @escaping (FSReadSymlinkResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); defer { Stats.shared.end(.readlink, t) }
        do {
            L(); defer { U() }
            let n = try node(item); guard n.type == .symlink else { throw perr(EINVAL) }
            var s = n.link
            if pass {
                var buf = [CChar](repeating: 0, count: 1025)
                let r = readlink(n.path, &buf, 1024); if r < 0 { throw perr(errno) }
                buf[r] = 0; s = String(cString: buf)
            }
            reply(FSReadSymlinkResult(contents: FSFileName(string: s), symlinkAttributes: attrsOf(n)), nil)
        } catch { reply(nil, error) }
    }

    // MARK: data cache / open-close
    func open(_ item: FSItem, modes: FSVolume.OpenModes, cacheMode: FSVolume.DataCacheMode, context: FSContext,
              replyHandler reply: @escaping (FSOpenItemResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); defer { Stats.shared.end(.open, t) }
        var g = coherency
        if (item as? Node)?.synthetic != nil { g = .noCache }
        switch cacheMode {
        case .none: g = .noCache
        case .readWithCache: if g != .noCache { g = .readCache }
        default: break
        }
        reply(FSOpenItemResult(grantedCoherency: g), nil)
    }
    func close(_ item: FSItem, context: FSContext, replyHandler reply: @escaping () -> Void) {
        let t = Stats.shared.begin()
        if pass, let n = item as? Node { L(); if n.fd >= 0 { Darwin.close(n.fd); n.fd = -1 }; U() }
        Stats.shared.end(.close, t); reply()
    }
    func upgrade(_ item: FSItem, cacheMode: FSVolume.DataCacheMode, context: FSContext,
                 replyHandler reply: @escaping (FSUpgradeItemResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); defer { Stats.shared.end(.upgrade, t) }
        reply(FSUpgradeItemResult(grantedCoherency: cacheMode == .readWithCache ? .readCache : coherency), nil)
    }

    func passFD(_ n: Node) throws -> Int32 {
        if n.fd >= 0 { return n.fd }
        var fd = Darwin.open(n.path, O_RDWR)
        if fd < 0 { fd = Darwin.open(n.path, O_RDONLY) }
        if fd < 0 { throw perr(errno) }
        n.fd = fd; return fd
    }

    func read(from item: FSItem, at offset: off_t, length: Int, into buffer: FSMutableFileDataBuffer,
              replyHandler reply: @escaping (FSReadFileResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin()
        do {
            let n = try node(item)
            var got = 0
            if let s = n.synthetic {
                let start = Int(offset)
                if start < s.count {
                    got = min(length, s.count - start, buffer.length)
                    buffer.withUnsafeMutableBytes { dst in s.withUnsafeBytes { src in dst.baseAddress!.copyMemory(from: src.baseAddress! + start, byteCount: got) } }
                }
            } else if pass {
                L(); let fd = try passFD(n); U()
                got = buffer.withUnsafeMutableBytes { dst in pread(fd, dst.baseAddress!, min(length, dst.count), offset) }
                if got < 0 { throw perr(errno) }
            } else {
                L(); defer { U() }
                guard n.type == .file else { throw perr(EISDIR) }
                let start = Int(offset)
                if start < n.data.count {
                    got = min(length, n.data.count - start, buffer.length)
                    buffer.withUnsafeMutableBytes { dst in n.data.withUnsafeBytes { src in dst.baseAddress!.copyMemory(from: src.baseAddress! + start, byteCount: got) } }
                }
            }
            Stats.shared.end(.read, t, add: UInt64(got))
            reply(FSReadFileResult(bytesRead: got, itemAttributes: attrsOf(n)), nil)
        } catch { Stats.shared.end(.read, t); reply(nil, error) }
    }

    func write(contents: Data, to item: FSItem, at offset: off_t, replyHandler reply: @escaping (FSWriteFileResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin()
        do {
            let n = try node(item)
            if pass {
                L(); let fd = try passFD(n); U()
                let w = contents.withUnsafeBytes { pwrite(fd, $0.baseAddress!, $0.count, offset) }
                if w < 0 { throw perr(errno) }
                L(); let end = UInt64(offset) + UInt64(w)
                if end > (passSize[ObjectIdentifier(n)] ?? 0) { passSize[ObjectIdentifier(n)] = end }
                n.mtime = nowTS(); n.ctime = n.mtime; U()
            } else {
                L(); defer { U() }
                guard n.type == .file else { throw perr(EISDIR) }
                let start = Int(offset), end = start + contents.count
                if n.data.count < end { if n.data.count < start { n.data.append(Data(count: start - n.data.count)) }
                    n.data.replaceSubrange(start..<n.data.count, with: contents)
                } else { n.data.replaceSubrange(start..<end, with: contents) }
                n.mtime = nowTS(); n.ctime = n.mtime
            }
            Stats.shared.end(.write, t, add: UInt64(contents.count))
            L(); let a = attrsOf(n); U()
            reply(FSWriteFileResult(bytesWritten: contents.count, itemAttributes: a, freeSpace: nil), nil)
        } catch { Stats.shared.end(.write, t); reply(nil, error) }
    }

    // MARK: xattrs
    func getXattr(named name: FSFileName, of item: FSItem, context: FSContext, replyHandler reply: @escaping (FSGetXattrResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); defer { Stats.shared.end(.getxattr, t) }
        do {
            L(); defer { U() }
            let n = try node(item); let k = try key(name)
            if pass {
                let sz = getxattr(n.path, k, nil, 0, 0, XATTR_NOFOLLOW); if sz < 0 { throw perr(errno) }
                var d = Data(count: sz)
                let r = d.withUnsafeMutableBytes { getxattr(n.path, k, $0.baseAddress, sz, 0, XATTR_NOFOLLOW) }
                if r < 0 { throw perr(errno) }
                reply(FSGetXattrResult(xattrValue: d.prefix(r)), nil)
            } else {
                guard let v = n.xattrs[k] else { throw perr(ENOATTR) }
                reply(FSGetXattrResult(xattrValue: v), nil)
            }
        } catch { reply(nil, error) }
    }
    func setXattr(named name: FSFileName, to value: Data?, on item: FSItem, policy: FSVolume.SetXattrPolicy, context: FSContext,
                  replyHandler reply: @escaping (FSSetXattrResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); defer { Stats.shared.end(.setxattr, t) }
        do {
            L(); defer { U() }
            let n = try node(item); let k = try key(name)
            if pass {
                if policy == .delete { if removexattr(n.path, k, XATTR_NOFOLLOW) != 0 { throw perr(errno) } }
                else {
                    let opt = XATTR_NOFOLLOW | (policy == .mustCreate ? XATTR_CREATE : 0) | (policy == .mustReplace ? XATTR_REPLACE : 0)
                    let v = value ?? Data()
                    let r = v.withUnsafeBytes { setxattr(n.path, k, $0.baseAddress, v.count, 0, opt) }
                    if r != 0 { throw perr(errno) }
                }
            } else {
                switch policy {
                case .mustCreate: if n.xattrs[k] != nil { throw perr(EEXIST) }; n.xattrs[k] = value ?? Data()
                case .mustReplace: if n.xattrs[k] == nil { throw perr(ENOATTR) }; n.xattrs[k] = value ?? Data()
                case .delete: if n.xattrs.removeValue(forKey: k) == nil { throw perr(ENOATTR) }
                default: n.xattrs[k] = value ?? Data()
                }
                n.ctime = nowTS()
            }
            reply(FSSetXattrResult(freeSpace: nil), nil)
        } catch { reply(nil, error) }
    }
    func listXattrs(of item: FSItem, context: FSContext, replyHandler reply: @escaping (FSListXattrsResult?, (any Error)?) -> Void) {
        let t = Stats.shared.begin(); defer { Stats.shared.end(.listxattr, t) }
        do {
            L(); defer { U() }
            let n = try node(item)
            var names: [String] = []
            if pass {
                let sz = listxattr(n.path, nil, 0, XATTR_NOFOLLOW)
                if sz > 0 {
                    var buf = [CChar](repeating: 0, count: sz)
                    let r = listxattr(n.path, &buf, sz, XATTR_NOFOLLOW)
                    if r > 0 { names = buf[0..<r].split(separator: 0).map { String(cString: Array($0) + [0]) } }
                }
            } else { names = n.xattrs.keys.sorted() }
            reply(FSListXattrsResult(xattrNames: names.map { FSFileName(string: $0) }), nil)
        } catch { reply(nil, error) }
    }
}

// MARK: - file system

final class LFileSystem: FSUnaryFileSystem, FSUnaryFileSystemOperations {
    func source(of r: FSResource) -> String? {
        if let p = r as? FSPathURLResource { return p.url.path }
        if let g = r as? FSGenericURLResource { return g.url.path }
        return nil
    }
    func probeResource(resource: FSResource, replyHandler: @escaping (FSProbeResult?, (any Error)?) -> Void) {
        replyHandler(.usable(name: "LayerFSKit", containerID: FSContainerIdentifier(uuid: UUID())), nil)
    }
    func loadResource(resource: FSResource, options: FSTaskOptions, replyHandler: @escaping (FSVolume?, (any Error)?) -> Void) {
        guard let src = source(of: resource) else { replyHandler(nil, perr(EINVAL)); return }
        if let p = resource as? FSPathURLResource { _ = p.url.startAccessingSecurityScopedResource() }
        var cfg = Config.load(source: src)
        // `<anything>/fskit/<port>`: client of the LayerFS daemon's loopback NFSv3 export on <port>
        let parts = src.split(separator: "/")
        if parts.count >= 2, parts[parts.count - 2] == "fskit", let port = UInt16(parts[parts.count - 1]) {
            cfg.backend = "nfs"
            if let env = try? String(contentsOfFile: src + "/../options", encoding: .utf8) {
                for line in env.split(separator: "\n") { let kv = line.split(separator: "=", maxSplits: 1).map(String.init)
                    if kv.count == 2 { if kv[0] == "cache" { cfg.cache = kv[1] }; if kv[0] == "xattr" { cfg.xattr = kv[1] } } }
            }
            log.notice("LFSKIT loadResource nfs port=\(port) cache=\(cfg.cache, privacy: .public)")
            containerStatus = .ready
            do { replyHandler(try NfsVolume(port: port, cfg: cfg), nil) } catch { replyHandler(nil, error) }
            return
        }
        log.notice("LFSKIT loadResource src=\(src, privacy: .public) backend=\(cfg.backend, privacy: .public) opts=\(options.taskOptions.joined(separator: "|"), privacy: .public)")
        containerStatus = .ready
        replyHandler(LVolume(cfg: cfg), nil)
    }
    func unloadResource(resource: FSResource, options: FSTaskOptions, replyHandler reply: @escaping ((any Error)?) -> Void) { reply(nil) }
}

@main
struct LayerFSKitExtension: UnaryFileSystemExtension {
    let fs = LFileSystem()
    var fileSystem: LFileSystem { fs }
}
