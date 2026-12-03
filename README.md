# Meshrix Client — managed-device client workspace

The maintained Meshrix Entry client is Rust-native: one workspace and three
crates provide the core library, the CLI and the GPUI desktop app. A device
registers with the organization's Meshrix server, publishes its capabilities,
parks on the hibernating WebSocket wake channel `/api/endpoints/worker/wake`
with zero idle requests (falling back to bounded HTTP polling only when
WebSocket upgrade is unavailable), executes claimed tasks locally inside an OS
sandbox and durably reports coalesced progress and results. The native client
uses A4AA for Agent adaptation and AwP for
behavior profiles. This repository is the client's standalone home — it was
extracted from the Meshrix.js monorepo's `apps/entry-native` tree with its
history intact.

| Crate | Binary | Purpose |
|---|---|---|
| `meshrix-entry-core` | (lib) | Custody adapters, Ed25519 signature policy, OS sandbox, managed configuration/journal/runtime, server transport, A4AA/AwP Agent execution |
| `meshrix-entry-cli` | `meshrix-entry` | clap CLI for the managed-device lifecycle |
| `meshrix-entry-gui` | `meshrix-entry-gui` | GPUI desktop shell (tasks, Agent profiles, OS sandbox boundary, endpoint enrollment) |

## Build

```sh
cargo build --release --bins
# → target/release/meshrix-entry       (CLI)
# → target/release/meshrix-entry-gui   (desktop window)
```

Cross-target builds need the Rust target toolchain and any C/assembler tools
used by native dependencies such as `ring`. These are build-machine
requirements; they do not imply that recipients need a compiler or Cargo.
The target triple alone does not establish static linkage or runtime support.

## Build on a Linux host

For a clean Linux x86_64 or aarch64 GNU host, the maintained entry builds both
CLI and GUI from public locked dependencies, without Docker or sibling
source repositories:

```sh
node tools/build-linux.mjs --host
# → dist/linux-host/meshrix-entry
# → dist/linux-host/meshrix-entry-gui
```

Install a native GNU Rust/Cargo toolchain, a C compiler, `pkg-config`, and
`bubblewrap` first — compilation runs dependency build scripts inside a
`bwrap` filesystem and network sandbox, and the entry refuses to build
without it. GUI development and runtime dependencies include fontconfig,
freetype, X11/Wayland, xkbcommon and EGL/Vulkan. On a Debian/Ubuntu
development machine these are normally provided by `build-essential pkg-config
bubblewrap libfontconfig1-dev libfreetype-dev libxcb1-dev libx11-dev
libwayland-dev libxkbcommon-dev libxkbcommon-x11-dev libegl1-mesa-dev
libvulkan-dev`. Installing OS packages
remains an explicit operator action; the build entry does not use sudo or
modify system packages.

The entry checks the native Rust target and the public registry dependency
sources, then runs Cargo with `--release --locked --bins`. It stages outputs
only after both binaries exist, retaining the last successful output on build
failure. `host-build-manifest.json` records the target, tool versions, public
dependency versions and lockfile digest. `CARGO_BUILD_JOBS` may limit compiler
concurrency. No enrollment or credentials are created during the build.

These GNU binaries are linked for the observed host. They **do not** establish
a musl/static CLI, a glibc 2.28 floor, another architecture's qualification, or
portable release-archive readiness. Do not feed `dist/linux-host` to the
portable packager. A successful GUI build or `--help` invocation is not visual
acceptance: launching the window needs a display server and graphics support.

## Portable Linux artifacts

The no-option Linux build entry uses the same pinned public dependencies in a
separate Docker workflow and produces the client binaries from the
integrated native workspace. Packaging is a separate step that consumes the
build manifest rather than guessing Cargo output paths:

```sh
node tools/build-linux.mjs
node tools/package-linux.mjs \
  --input-dir dist/linux \
  --output-dir dist/linux/packages
```

The CLI artifacts target musl for x86_64 and aarch64. GUI artifacts target
GNU for both architectures and include the GPUI X11 and Wayland backends.
The packaging step writes versioned `tar.gz` archives plus
`package-manifest.json`. Each archive can be extracted and launched directly;
there is no installer or AppImage/FUSE prerequisite. The GUI still needs a
host display server or compositor and a compatible graphics driver. The exact
glibc floor, ELF dependencies and any bundled user-space libraries are
artifact-specific facts established by the Linux artifact verification; a
target name is not evidence of universal Linux compatibility.

The build manifest records the committed lockfile hash and public registry
dependency provenance from Cargo metadata. No private sibling repositories or
local dependency patches are required. A host build does not qualify the Docker
container path: all cross-target artifacts still require their own build,
packaging and runtime verification before publication. The CLI and GUI archives
include the native workspace license and third-party license notices; the GUI
archive also includes the Inter font license for its embedded fonts.

On the build and packaging host, install `readelf` or `llvm-readelf` and keep
a local Linux Docker daemon available on aarch64 or x86_64; the builder image
follows the daemon's native architecture and cross-compiles the remaining
target set. The packager uses the image's target sysroots to stage only
measured, licensed GUI runtime libraries; these are build-time requirements
and are not required on recipient machines.

## Portable macOS artifacts

The maintained macOS build entry produces the same client binaries on a
local macOS host (aarch64 or x86_64) and cross-compiles the other
architecture through the installed Rust targets:

```sh
node tools/build-macos.mjs
node tools/package-macos.mjs \
  --input-dir dist/macos \
  --output-dir dist/macos/packages
```

Both artifacts are thin single-architecture Mach-O executables linked only
against system dylibs and frameworks; nothing is bundled and no Homebrew
library is required. The binaries are unsigned; recipients launching an
archive downloaded through a browser clear the Gatekeeper quarantine
attribute once. Minimum macOS, Mach-O architecture and direct library
references are recorded per archive by the macOS artifact verification.

## Portable Windows artifacts

The maintained Windows build entry runs on a Windows host with the MSVC
toolchain (`x86_64-pc-windows-msvc`); cross-compiling from another OS is not
a maintained path:

```sh
MESH_RELEASE_ISOLATED_HOST=1 node tools/build-windows.mjs
node tools/package-windows.mjs \
  --input-dir dist/windows \
  --output-dir dist/windows/packages
```

Compilation executes third-party build scripts and proc macros, so the build
entry refuses an ordinary workstation: run it on a disposable or isolated
build host (VM, sandbox, or dedicated builder) and attest to that boundary
with `MESH_RELEASE_ISOLATED_HOST=1`.

Both artifacts are thin single-architecture PE executables linked only
against system libraries; nothing is bundled and no third-party runtime is
required. The binaries are unsigned. PE machine type and direct library
references are recorded per archive by the Windows artifact verification.

## Verify

From the repository root, run the native workspace checks independently:

```sh
cargo test --manifest-path Cargo.toml --workspace --all-targets --locked --no-fail-fast
```

### Managed Endpoint integration check (opt-in)

`tools/verify-managed-integration.mjs` is a standalone client-owned functional
check for the managed-device path: a real Meshrix.js server, a real standard
MCP SDK client, and the built `meshrix-entry` managed runtime exchanging one
synthetic command task through the governed queue, including durable
acknowledgement and restart idempotency. It runs entirely on synthetic data in
a temporary root — no real Agents, no account service — and is not a Core
release or deployment gate.

Prerequisites: a Meshrix.js source checkout and a Node release matching that
checkout's declared `engines`, plus an already-built CLI:

```sh
cargo build -p meshrix-entry-cli --locked
node --conditions=source tools/verify-managed-integration.mjs \
  --server-root ../Meshrix.js --client-binary target/debug/meshrix-entry
```

The script prints a JSON check list and exits non-zero on failure. All
processes and temporary roots are removed when it finishes.

## Environment

| Variable | CLI flag | Meaning |
|---|---|---|
| `MESHRIX_ENTRY_DATA_DIR` | `--data-dir` | Managed config + file-custody directory (default: platform config dir) |
| `MESHRIX_CUSTODY` | `--custody` | `auto` (default) or `file` |
| `MESHRIX_CUSTODY_SECRET` | `--custody-secret` | 64-hex wrap secret, required for `file` custody |
| `MESHRIX_MANAGED_ENROLLMENT_TOKEN` | — | Organization enrollment token (env or stdin, never argv) |

Custody: `auto` selects macOS Keychain on macOS, DPAPI on Windows, and
requires `file` (with a wrap secret) elsewhere. Secrets never leave the
selected adapter.

## CLI

```sh
meshrix-entry managed status                                # configuration + enrollment state (JSON)
meshrix-entry managed init --origin https://meshrix.example # set the server origin (immutable once set)
meshrix-entry managed init --origin http://localhost:8080 --allow-loopback-http   # development loopback
meshrix-entry managed login --organization <org_id> --capability <operation_id> --label <device_name>
# Open the displayed account link on another device and confirm the named organization, device and operation.
# The 8-character code expires after 5 minutes and is consumed atomically on confirmation.
meshrix-entry managed enroll                                # enroll with MESHRIX_MANAGED_ENROLLMENT_TOKEN
meshrix-entry managed run                                   # canonical managed runtime (single owner)
meshrix-entry managed tasks                                 # durable task journal (JSON)
meshrix-entry managed output --task-id <id> [--stream stderr] [--offset N]
```

`managed run` holds a kernel-owned lock for the device state — a second
concurrent launch, CLI or GUI, refuses to start a competing owner. `init`
and `enroll` serialize under the same owner identity.

## Account portal sign-in

Both clients create the same device-code request. The CLI displays the account
portal link and code; Desktop opens that same HTTPS link in the system
browser. The portal owns the choice of sign-in provider, the return to the
original request, and explicit approval of the device and operation.
The original client detects completion automatically. If that fails, the
portal displays a second, one-use completion code. Enter it on the original
device with `managed finish` (stdin) or the Desktop completion field.
Completion requires that device's private credential. Neither code is a
device session credential. The return flow requires a current hosted account
service. Old enrollment tokens remain available for existing integrations.

## GUI

`meshrix-entry-gui` opens a single GPUI desktop window with four primary
surfaces and a reflowing settings side panel:

- **Tasks (`任务`)** — durable managed task journal, read-only ANSI-safe live
  stdout/stderr stream, inline local operator approval/denial for out-of-bounds
  or high-risk tool requests, and process-tree Kill-Switch.
- **Agents (`代理`)** — detected local CLI/ACP/RPC/Serve Agents, AwP profiles,
  published capability security policies, custom Agent specs and fixed command
  capabilities.
- **Boundary (`边界`)** — OS sandbox posture (`sandbox-exec`, `bwrap`, Windows
  Job Object), read-only self-escalation locks, and named local workspaces.
- **Endpoint (`接入`)** — server origin, private CA bundle, organization
  enrollment token, and Ed25519 task signature policy and trusted keys.

The render loop is fully message-driven; all `ManagedService` calls run on a
background tokio worker that also owns the single `ManagedRuntime` under the
kernel owner lock, never aborting in-flight tasks when configuration is updated.
