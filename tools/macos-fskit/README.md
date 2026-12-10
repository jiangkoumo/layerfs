# LayerFSKit — FSKit module for the experimental macOS `fskit` route

> **Status:** Experimental evaluation tool (MACPERF-FSKIT-9, 2026-12-10). Not a
> default route, not built by Cargo, not released.

`LAYERFS_MACOS_ROUTE=fskit` keeps the daemon's loopback NFSv3 export and mounts
it through this FSKit module instead of the kernel NFS client
([kernel routes](../../docs/architecture/engine/kernel-routes/README.md#macos-fskit-client-of-the-nfsv3-export-layerfs_macos_routefskit-experimental)).

## Files

| File | What it is |
| --- | --- |
| `Ext.swift` | The `FSUnaryFileSystem` module (macOS 27 handler API), its per-operation counters and two profiling backends: `mem` (in-memory tree) and `pass` (pass-through to a directory) |
| `Nfs.swift` | The `nfs` backend: an NFSv3 client of the daemon's export (MOUNT v3 + NFS v3 over loopback TCP, AUTH_UNIX, a connection pool, 256 KiB READ/WRITE windows sent concurrently) |
| `Host.swift`, `App-Info.plist` | The containing app `LayerFSKit.app` (`dev.layerfs.fskit`) |
| `Ext-Info.plist`, `ext.entitlements` | The extension `dev.layerfs.fskit.ext`, short name `lfskit`, path URL resources; App Sandbox with network client only |
| `build.sh`, `install.sh` | Ad hoc build into `out/` and install into `/Applications/LayerFSKit.app` |

## Build, install, enable

```sh
tools/macos-fskit/build.sh 1          # needs the macOS 27 SDK (Command Line Tools)
tools/macos-fskit/install.sh          # copies to /Applications and registers with pluginkit
```

Then turn the module on: System Settings → General → Login Items & Extensions
→ File System Extensions → **LayerFSKit**. Until then a mount fails
`Module dev.layerfs.fskit.ext is disabled!` (`mount` exit 69).

- Signing is ad hoc and the extension carries **no**
  `com.apple.developer.fskit.fsmodule` entitlement: AMFI refuses that
  entitlement ad hoc, and the module loads without it with SIP on.
- **Every rebuild needs the switch again.** A fresh registration starts
  disabled. Replacing only the files inside an installed bundle keeps the
  switch for a moment, but LaunchServices drops that registration within
  minutes (seen with and without an `Info.plist` change), and it then has to
  be registered and turned on again.

## Use

```sh
export LAYERFS_MACOS_ROUTE=fskit      # read by the CLI and passed to Sandbox daemons
layerfs sandbox create sb
layerfs workspace mount <store>/<project> <branch> --sandbox sb --name ws
```

The daemon mounts `<daemon>/fskit/<port>` with
`/sbin/mount -F -t lfskit -o nobrowse`; the module reads the export port from
the last path component. The `mem` and `pass` backends are selected by a
`<source>/.lfskit-config` file (`backend=mem|pass`, `root=`, `cache=wb|wt|rc|none|off`,
`xattr=on|off`); the sandbox lets the module read only `LFSKIT_SCRATCH`
(default `/private/tmp/`) given at build time. A lookup of `.lfsstats-<any>`
in any directory returns the counters since the previous lookup of one.

## Semantics that differ from the kernel NFS client

- Extended attributes are kept in the module, per export fileid, for the
  volume's lifetime and are never committed (the kernel NFS client keeps them
  in AppleDouble companions that live in the export only).
- Export fileids 1 and 2 collide with FSKit's parent-of-root and root
  identifiers; non-root items with those fileids are shown as `fileid | 1<<61`.
- The root `.fseventsd` cannot be created (fseventsd logs FSKit volumes, which
  would make its log a Workspace change).
- Flags, birth time and change time in a SETATTR are accepted without effect.

## Known problems

- Each FSKit upcall costs about 56–77 µs through `fskitd` before any export
  work; the route is slower than the NFSv3 and APFSX routes on metadata.
- `fskitd` was seen twice to stop launching the module after an unmount
  (mounts then hang until killed); only restarting `fskitd` recovered.
- A Commit's `sync_volume_np` in the daemon takes about 68 µs per FSKit vnode
  the kernel still references (about 340 ms after a 5,000-file scan), while
  the same call from a shell returns in under 1 ms; not explained.
- `setAttributes` reads the access and modify time of a request even when
  they are not set (FSKit logs a fault; the value is not used).
