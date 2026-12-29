# GPU Renderer (`gvx-gpu-renderer`)

`ext/workers/gpu-renderer/` builds the `gvx-gpu-renderer` worker executable for macOS and Linux. The macOS bundle (`darwin/arm64`) adds the `libvulkan.dylib` shim, links `virglrenderer` (`venus` and `vrend`) and `libepoxy` statically, and bundles KosmicKrisp (`libvulkan_kosmickrisp.dylib`). The Linux build (`linux/amd64`, `linux/arm64`) is a VirGL-only EGL/GBM worker with seccomp confinement. The two platforms share the protocol, wire, self-test, and `virglrenderer` sources under `src/`.

## Build Modes (Descriptive Module)

`scripts/gpu/build-renderer.sh` reads all pinned source commits, archive digests, and Homebrew pins from [`third_party.lock`](third_party.lock). It supports three driver sources through `--driver-source`.

| Driver source | Driver origin | Intended use |
| :--- | :--- | :--- |
| `pinned` (default) | SHA-256-verified Homebrew bottles (`BOTTLE.*` in `third_party.lock`) | Local development and `ci.yml` validation |
| `mesa-source` | Pinned Mesa tarball (`DRIVER_SOURCE_*`) with `patches/mesa/*.patch` | Release archives (`release.yml`) and full WebGL conformance runs |
| `homebrew` | Local unpinned Homebrew formulas | Local experiments only; `package-renderer.sh` rejects it |

When `build-renderer.sh` stages a driver into `build/gpu/cache/`, it writes SHA-256 digests of every staged output file to `.gvx-stage.sha256`. On later runs, the script verifies that manifest before reusing the cached directory and rebuilds the staged driver on any missing file or digest mismatch.

[Mesa](patches/mesa/README.md) and [virglrenderer](patches/virglrenderer/README.md) patch notes document the pinned driver patches.

## Release Reproducibility and Toolchain Pins (Descriptive Module)

In `--driver-source mesa-source` mode, Meson links static archives and bitcode from four Homebrew formulas (`llvm`, `libclc`, `spirv-llvm-translator`, and `spirv-tools`) into `libvulkan_kosmickrisp.dylib`. Release reproducibility therefore depends on matching those exact Homebrew toolchain versions in addition to the Mesa source tarball and patches.

`third_party.lock` pins each required formula version under `TOOLCHAIN.<formula>.version`. Both `scripts/gpu/build-renderer.sh` and `scripts/gpu/stage_driver.py` compare `brew list --versions <formula>` against the pinned version and fail on any mismatch. The scripts record the verified versions as `BUILD_TOOL` lines in `BUILDINFO`.

The version pin is a host check that fails closed; it does not download a pinned toolchain. When Homebrew updates one of the four formulas, the `release.yml` build fails until a maintainer updates `third_party.lock`. Run a `mesa-source` build with the new pins before you push a release tag. An old tag cannot be rebuilt after Homebrew removes the pinned formula version.

## Build and Verification Procedure (Procedural Module)

Run these steps on an Apple Silicon host with macOS 26 or later.

1. Install the build tools `meson`, `ninja`, and `pkgconf`.
2. For a `mesa-source` build, install `cmake`, `llvm`, `libclc`, `spirv-llvm-translator`, and `spirv-tools`.
3. Run `scripts/gpu/build-renderer.sh` to create the bundle in `build/gpu/gvx-gpu-renderer/`.
4. Run the `venus` self-test.
5. Verify that the `venus` self-test prints `selftest: PASS`.
6. Run the `virgl` self-test.
7. Verify that the `virgl` self-test prints `selftest: PASS`.

```bash
scripts/gpu/build-renderer.sh
build/gpu/gvx-gpu-renderer/bin/gvx-gpu-renderer --selftest
build/gpu/gvx-gpu-renderer/bin/gvx-gpu-renderer --selftest --mode=virgl
```

## Linux Build Dependencies (Descriptive Module)

The Linux worker is a C11 program built with Meson and Ninja. It uses the system pkg-config modules below; the verified host was Debian 13 on `linux/amd64` with glibc 2.41.

| Requirement | pkg-config module | Debian/Ubuntu package | Notes |
| :--- | :--- | :--- | :--- |
| C library | not a module | `libc6-dev` | glibc only. `src/confine.h` rejects musl and other libcs at compile time because the thread-creation filter matches glibc's `clone` flags; musl uses `CLONE_DETACHED` and is not verified. |
| EGL | `egl` | `libegl-dev` | Creates the platform GL contexts through EGL. |
| GBM | `gbm` | `libgbm-dev` | Allocates render buffers for the EGL/GBM backend. |
| libepoxy | `epoxy` | `libepoxy-dev` | Loads OpenGL and EGL function pointers. |
| libdrm | `libdrm`, `libdrm_amdgpu` | `libdrm-dev` | Auto-detected by the `virglrenderer` subproject; present in the verified build. The GPU-free confinement test does not include a DRM header. |
| Python YAML | `python3` with PyYAML | `python3-yaml` | `virglrenderer` configure-time module check. |
| Build tools | not a module | `meson`, `ninja-build`, `pkg-config`, `gcc` | Meson, Ninja, pkg-config, and the C11 compiler. |

The worker directly declares `egl`, `gbm`, `epoxy`, and `threads` in `meson.build`. The `threads` dependency is part of glibc and needs no separate package. The pinned `virglrenderer` subproject sets `venus=false`, `vrend=true`, and empty `platforms=`. It builds only the VirGL renderer, with Venus, video, and the EGL/GLX winsys disabled. The apt line installs build dependencies, not a worker package.

## Linux Render Node and Confinement Policy (Descriptive Module)

The worker opens exactly one DRM render node, `/dev/dri/renderD128` by default or the `GVX_GPU_RENDER_NODE` path. Initialization and serving are separate checks:

- During initialization, EGL/GBM and the loaded GL driver may open the selected render node and non-DRM driver files. After the probe context closes, the worker scans `/proc/self/fd` and fails startup if any other DRM or accel character device remains, including a primary card node, control node, other render node (DRM major 226), or accel node (major 261). This check runs before seccomp and returns `GVX_GPU_EXIT_INIT` on failure.
- Before serving, `confine_apply` validates the selected render node, assigns each retained descriptor one explicit role, and installs the default-deny seccomp filter with TSYNC. The permitted roles are the caller-supplied standard streams on fds 0 to 2 (regular files or FIFOs, `/dev/null`, or a conventional Linux tty character device), the exact inherited serving socket, the exact pre-opened `/proc/self/fd` directory, the exact pre-opened `/proc/self/status` regular file, and character devices for the selected render node. Other character devices, sockets, directories, block devices, anonymous inodes, and retained files or devices on other descriptors fail closed; there is no generic close-on-exec helper role.
- Launcher compatibility: the normal `gvx` launch supplies `/dev/null` on stdin and stdout, an anonymous pipe on stderr, and the serving socket on descriptor 3. The documented standalone `gvx-gpu-renderer --selftest` invocation can use a tty, shell redirection, a pipe, or `/dev/null` on fds 0 to 2; those same types on another descriptor are rejected.
- The filter allows DRM ioctls only on the selected render node descriptors enumerated before TSYNC. It also pins those slots, the inherited serving socket, the pre-opened `/proc/self/fd` directory, and the pre-opened `/proc/self/status` file against close or replacement. Other rules deny new file opens, sockets, execution, and forks; permit threads; and disable core dumps and dumpability. `getdents64` is allowed only on the pinned directory descriptor number.
- Before TSYNC, the worker snapshots the bounded role and identity of every intended retained descriptor (standard streams, serving socket, scan directory, memory status file, and selected-node descriptors). A post-TSYNC recheck verifies the directory, granted descriptor, and socket identities, re-enumerates `/proc/self/fd` through the pinned directory, requires every descriptor to keep a permitted role, requires the retained selected-node descriptor set to exactly equal the granted set, and compares the full role/identity snapshot. A deleted standard stream keeps its open identity; a closed standard stream must stay absent, and a missing, extra, or changed role fails closed. The worker retains the directory and status descriptors until exit. Failure at this stage returns `GVX_GPU_EXIT_CONFINE`.
- Confined descriptor measurement uses the raw allowlisted `SYS_fstat` syscall through `confine_fstat`, not libc `fstat()`. glibc 2.36 dispatches `fstat()` to `newfstatat(AT_EMPTY_PATH)`, which the filter denies; compile-time assertions in `src/confine_linux.c` verify that the native Linux `stat` layout matches glibc on `amd64` and `arm64`.

## Linux Memory Watchdog (Descriptive Module)

The Linux watchdog measures `VmHWM` from the pre-opened `/proc/self/status` descriptor. `VmHWM` is the resident-set high-water mark of the worker address space since exec, so a launcher's pre-exec peak does not count. This metric is conservative because it counts resident shared and file-backed pages. The watchdog polls every `GVX_GPU_WATCHDOG_PERIOD_MILLIS` and exits with `GVX_GPU_EXIT_MEMORY_LIMIT` once armed and above the limit. If sampling fails for a bounded number of consecutive polls after arming, the watchdog writes a diagnostic with the failure count and last error, then exits with `GVX_GPU_EXIT_MEMORY_LIMIT` instead of serving without memory enforcement. The limit is `--memory-limit` plus `GVX_GPU_WATCHDOG_HEADROOM_BYTES`.

`confine_apply` opens `/proc/self/status` before seccomp and gives that exact descriptor the proc-status role. The worker includes the descriptor in the pre-TSYNC snapshot and pins it against close and replacement. The filter needs no new path or open grant because retained descriptors already use `read` and `lseek`. The GPU-free `watchdog-linux-memory` test checks that a 64 MiB launcher does not trip a 32 MiB child limit. It also checks that 64 MiB of worker growth trips the limit, and that consecutive sampling failures from a truncated isolated status fixture fail closed with a diagnostic.

## Linux Build and Verification (Procedural Module)

The Linux worker builds from a pinned `virglrenderer` checkout in Meson's `subprojects/` directory. The same lock file pins the macOS script, but the Linux build runs the fetch and Meson steps directly and does not edit or run `scripts/gpu/build-renderer.sh`.

> [!IMPORTANT]
> This procedure builds from source. `meson test` needs no GPU. The worker's `--selftest` needs a host render node such as `/dev/dri/renderD128`, but does not start a guest.

1. Install the Meson, Ninja, pkg-config, C compiler, Python YAML, and graphics development packages.
2. Read the pinned `virglrenderer` URL and commit from [`third_party.lock`](third_party.lock). Clone and detach that commit in the worker's Meson `subprojects/` directory.
3. Configure and compile the worker from the repository root.
4. Run the host-side Meson test. It needs no render node.
5. Point an `ext_gpu` `rungvx` at the built worker, or set `GVX_GPU_RENDERER`.

```bash
# 1. Build dependencies (Debian/Ubuntu package names).
sudo apt-get install --no-install-recommends \
  meson ninja-build pkg-config gcc libc6-dev python3-yaml \
  libegl-dev libgbm-dev libepoxy-dev libdrm-dev
```

```bash
# 2. Fetch the pinned virglrenderer checkout. third_party.lock also holds dotted
#    TOOLCHAIN.* and BOTTLE.* keys that a shell cannot source, so read the two
#    simple keys with sed instead of sourcing the whole file.
lock=ext/workers/gpu-renderer/third_party.lock
url=$(sed -n 's/^VIRGLRENDERER_URL=//p' "$lock")
commit=$(sed -n 's/^VIRGLRENDERER_COMMIT=//p' "$lock")
mkdir -p ext/workers/gpu-renderer/subprojects
git clone "$url" ext/workers/gpu-renderer/subprojects/virglrenderer
git -C ext/workers/gpu-renderer/subprojects/virglrenderer checkout --detach "$commit"
```

The checkout is the unmodified pinned commit. `scripts/gpu/build-renderer.sh` applies its own macOS patch series and driver staging, but the Linux Meson flow does not run that script.

```bash
# 3. Configure and compile. build_info is an optional label of at most 55 bytes.
meson setup build/linux ext/workers/gpu-renderer -Dbuild_info=linux-virgl
meson compile -C build/linux
```

The executable is `build/linux/gvx-gpu-renderer`. Meson 1.3 or newer is required; the verified host used Meson 1.7.0, Ninja 1.12.1, and GCC 14.2.0 on Debian 13.

```bash
# 4. Host-side verification: the seccomp confinement test needs no render node.
meson test -C build/linux
```

The `confine-linux-seccomp` test prints `1/2 confine-linux-seccomp OK` and the `watchdog-linux-memory` test prints `2/2 watchdog-linux-memory OK`, with `Ok: 2`. The confinement test covers the DRM/primary/accel descriptor classification, the explicit retained descriptor roles with positive and negative fixtures (including conventional `/dev/null`, tty stdio, and the pinned status file, plus rejection of former close-on-exec helper types), bounded snapshot equality including deleted and closed standard streams, the production dumpability helper in a child process, post-initialization validation rejection, and the production post-filter recheck under the installed filter with a `/dev/zero` stand-in. The recheck cases reject a close-on-exec non-stdio descriptor, an inherited non-role descriptor, an additional same-device descriptor, a duplicate status descriptor, and a standard stream closed after the snapshot, then pass with the exact granted set and the pre-TSYNC snapshot of the deleted stdin stream. The test also compares the raw native `confine_fstat` helper with libc `fstat` metadata before confinement, verifies that `getdents64` is denied on an unrelated directory descriptor, reads `VmHWM` through the pinned status descriptor, and verifies that both pinned proc descriptors reject close and replacement. The watchdog test allocates real memory in a launcher and in a growing child, then checks that only the growing child trips the limit and that a truncated isolated status fixture fails closed after consecutive sampling failures. Both tests need glibc and no graphics development headers beyond libc. The worker's own `--selftest` opens the EGL/GBM render node and fails on a host without `/dev/dri/renderD128`, so it is not a hardware-free check.

```bash
# 5. Wire an ext_gpu rungvx to the locally built worker.
rungvx run --backend=kvm -gpu=virgl -gpu-renderer="$PWD/build/linux/gvx-gpu-renderer" IMAGE [COMMAND...]
```

On Linux only `-gpu=virgl` runs, on the `kvm` backend with usable `/dev/kvm` and guest Mesa (`libgl1-mesa-dri`, `libegl-mesa0`). Select it explicitly with `--backend=kvm`; platform `auto` resolves to `systrap` on Linux and is rejected for GPU. `-gpu-renderer` or `GVX_GPU_RENDERER` locates the worker, and the worker alone opens the host render node. Section 4.15 of [`docs/cli.md`](../../../docs/cli.md) lists the runtime limits and renderer search paths.
