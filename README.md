# Meshrix Client — native client workspace

The maintained Meshrix Entry client is Rust-native: one workspace and four
crates provide the core library, the embeddable SDK, the CLI/TUI and the
egui desktop app. The native client uses A4AA for Agent adaptation and AwP
for behavior profiles. This repository is the client's standalone home —
it was extracted from the Meshrix.js monorepo's `apps/entry-native` tree
with its history intact; the wire-contract source of truth remains
`packages/contracts` in [Meshrix.js](https://github.com/Meshrix-Platform/Meshrix.js).

| Crate | Binary | Purpose |
|---|---|---|
| `meshrix-entry-core` | (lib) | Identity, custody, recovery, pairing, relay sessions, account client, MCP bridge, A4AA/AwP Agent runtime |
| `meshrix-client` | (lib) | Embeddable SDK for headless consumers: `enroll_device`, `MeshrixClient::open/invoke/query/close` — governed-operation invocation without product internals |
| `meshrix-entry-cli` | `meshrix-entry` | clap CLI + ratatui TUI dashboard |
| `meshrix-entry-gui` | `meshrix-entry-gui` | egui desktop shell (account, pairing, connections, recovery, events) |

## SDK surface

```rust
let enrolled = meshrix_client::enroll_device(&custody, None)?;
// → hand enrolled.registration_record() to your registration ceremony;
//   it returns the ClientConfig fields (relay, route, admission…).
let client = meshrix_client::MeshrixClient::open(config).await?;
let outcome = client.invoke("release.intent", serde_json::json!({...})).await?;
let ledger = client.query(&operation_id).await?;   // after reconnect/ambiguity
client.close("done");
```

`invoke` is deliberately the whole business surface: operation names and
payloads belong to the embedder, while enrollment, custody, admission,
correlation and operation recovery stay inside the client stack.

## Build

```sh
cargo build --release --bins
# → target/release/meshrix-entry       (CLI + TUI)
# → target/release/meshrix-entry-gui   (desktop window)
```

Cross-target builds need the Rust target toolchain and any C/assembler tools
used by native dependencies such as `ring`. These are build-machine
requirements; they do not imply that recipients need a compiler or Cargo.
The target triple alone does not establish static linkage or runtime support.

## Build on a Linux host

For a clean Linux x86_64 or aarch64 GNU host, the maintained entry builds both
CLI/TUI and GUI from public locked dependencies, without Docker or sibling
source repositories:

```sh
node tools/build-linux.mjs --host
# → dist/linux-host/meshrix-entry
# → dist/linux-host/meshrix-entry-gui
```

Install a native GNU Rust/Cargo toolchain, a C compiler, Protobuf `protoc`
(`PROTOC` may select its executable), `pkg-config`, and `bubblewrap` first —
compilation runs dependency build scripts inside a `bwrap` filesystem and
network sandbox, and the entry refuses to build without it. GUI development
and runtime dependencies include X11/Wayland, xkbcommon and OpenGL/EGL. On a
Debian/Ubuntu development machine these are normally provided by
`build-essential protobuf-compiler pkg-config bubblewrap libx11-dev
libxcursor-dev libxi-dev libxrandr-dev libxinerama-dev libwayland-dev
libxkbcommon-dev libgl1-mesa-dev libegl1-mesa-dev`. Installing OS packages
remains an explicit operator action; the build entry does not use sudo or
modify system packages.

The entry checks the native Rust target and the public registry dependency
sources, then runs Cargo with `--release --locked --bins`. It stages outputs
only after both binaries exist, retaining the last successful output on build
failure. `host-build-manifest.json` records the target, tool versions, public
dependency versions and lockfile digest. `CARGO_BUILD_JOBS` may limit compiler
concurrency. No account login or credentials are created during the build.

These GNU binaries are linked for the observed host. They **do not** establish
a musl/static CLI, a glibc 2.28 floor, another architecture's qualification, or
portable release-archive readiness. Do not feed `dist/linux-host` to the
portable packager. A successful GUI build or `--help` invocation is not visual
acceptance: launching the window needs a display server and graphics support.

## Portable Linux artifacts

The no-option Linux build entry uses the same pinned public dependencies in a
separate Docker workflow and produces four client binaries from the
integrated native workspace. Packaging is a separate step that consumes the
build manifest rather than guessing Cargo output paths:

```sh
node tools/build-linux.mjs
node tools/package-linux.mjs \
  --input-dir dist/linux \
  --output-dir dist/linux/packages
```

The CLI/TUI artifacts target musl for x86_64 and aarch64. GUI artifacts target
GNU for both architectures and include the eframe X11 and Wayland backends.
The packaging step writes four versioned `tar.gz` archives plus
`package-manifest.json`. Each archive can be extracted and launched directly;
there is no installer or AppImage/FUSE prerequisite. The GUI still needs a
host display server or compositor and a compatible graphics driver. The exact
glibc floor, ELF dependencies and any bundled user-space libraries are
artifact-specific facts established by the Linux artifact verification; a
target name is not evidence of universal Linux compatibility.

The build manifest records the committed lockfile hash and public registry
dependency provenance from Cargo metadata. No private sibling repositories or
local dependency patches are required. A host build does not qualify the Docker
container path: all four cross-target artifacts still require their own build,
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

The maintained macOS build entry produces the same four client binaries on a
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
library is required. The packager downloads a checksum-pinned `protoc` for
the libsignal protobuf build so a clean host needs only Rust and the Xcode
command-line tools. The binaries are unsigned; recipients launching an
archive downloaded through a browser clear the Gatekeeper quarantine
attribute once. Minimum macOS, Mach-O architecture and direct library
references are recorded per archive by the macOS artifact verification.

## Verify

From the repository root, run the native workspace checks independently:

```sh
cargo test --manifest-path Cargo.toml --workspace --all-targets --locked --no-fail-fast
```

## Environment

| Variable | CLI flag | Meaning |
|---|---|---|
| `MESHRIX_ENTRY_DATA_DIR` | `--data-dir` | Config + file-custody directory (default: platform config dir) |
| `MESHRIX_ACCOUNT_ORIGIN` | `--account-origin` | Bare HTTPS origin of the account service |
| `MESHRIX_CUSTODY` | `--custody` | `auto` (default), `os`, or `file` |
| `MESHRIX_CUSTODY_SECRET` | `--custody-secret` | 64-hex wrap secret, required for `file` custody |
| `MESHRIX_INSECURE_LOOPBACK` | `--allow-insecure-loopback` | Literal `ws://` loopback relays (fixtures only) |

Custody: `auto` selects macOS Keychain on macOS, DPAPI on Windows, and
requires `file` (with a wrap secret) elsewhere. Secrets never leave the
selected adapter.

## CLI

```sh
meshrix-entry status                      # redacted service state (JSON)
meshrix-entry login                       # browser sign-in; polls transaction status
meshrix-entry pair '<invite text>'        # challenge → browser step-up → enrolled
meshrix-entry connections                 # list enrolled endpoints
meshrix-entry connect <connection-id>     # open session, stream events
meshrix-entry request <id> '<json-rpc>'   # one-shot request
meshrix-entry query-op <id> <op-id>       # endpoint operation ledger
meshrix-entry disconnect <id>
meshrix-entry recover <id> '<recovery text>'
meshrix-entry mcp-stdio <id>              # newline-framed JSON-RPC over stdio
meshrix-entry agent-cards                 # read-only A4AA card availability
meshrix-entry agent-specs                 # saved A4AA AgentSpec ids
meshrix-entry profile-enroll <card-id>    # explicitly save one card as an AwP profile
meshrix-entry profiles                    # list saved behavior profiles
meshrix-entry profile-upsert <id> '<json>' # patch AwP profile fields
meshrix-entry profile-remove <id>
meshrix-entry profile-set-enabled <id> false
meshrix-entry agent-upsert '<spec-json>'  # save an A4AA AgentSpec
meshrix-entry agent-remove <agent-id>     # also removes dependent profiles
meshrix-entry chat <connection> <profile-id> '<prompt>' --model <id> --effort <level>
meshrix-entry tui                         # live ratatui dashboard
```

`agent-cards` reports supported/detected adapters without writing local
configuration. `profile-enroll` is the explicit action that saves an A4AA
AgentSpec and an AwP profile; `profiles` lists only saved profiles. The
`profile-upsert` argument is an AwP `ProfilePatch` JSON object, so AwP owns
profile validation and patch behavior. Optional per-turn `--model` and
`--effort` values override the selected profile through AwP. The TUI shows
saved profiles with `p` and the read-only A4AA card list with `a`.
CLI profile and AgentSpec listings return summaries and omit instructions,
paths and environment contents.

The card catalog reports model, effort, execution-mode and permission-mode
support, plus card allowlists and model-enumeration routes. Profile and per-turn
selector requests are checked against the selected A4AA lane. Supported mode
and permission selectors are forwarded through session configuration.
This client rejects AwP `mechanisms` because it does not install the
resulting agent artifacts; unsupported requests fail with an explanation.
Permission-mode presets are separate from runtime tool approval decisions.
The execution path applies profile instructions and instruction mode, model,
effort, working directory and environment; profile MCP servers apply on ACP
lanes. AwP `contextWindow`, capability preferences, skill references, state
keys and extensions remain stored metadata in this client, not active Agent
behavior.
An empty registry stays empty until an explicit card enrollment or AgentSpec
registration.

Existing local Agent IDs and secret references are retained when the former
`agents.json` document is converted to the AwP-backed registry. Account,
device and endpoint profiles remain separate.

`login`/`pair` print a browser URL and poll the account transaction.
`pair --no-wait` prints the step-up URL and PKCE verifier for a later manual
finish.

## GUI

`meshrix-entry-gui` opens a single window:

- **Account** card — sign-in state, browser link for the login transaction.
- **Pair a new endpoint** — invite paste → challenge → step-up approval link → enrolled.
- **Recovery** — select a connection, paste the one-time recovery text, run.
- **Connections** — live session/route state per enrolled endpoint;
  connect / disconnect / recover actions.
- **Agents** — separate A4AA card availability from saved AwP profiles; enroll
  cards explicitly, edit common profile fields or apply an AwP patch, toggle
  Peer availability, and remove profiles.
- **Events** — rolling session event feed.

The render loop is fully message-driven; all `EntryService` calls run on a
background tokio worker.

## Protocol parity

`entry-core` mirrors the TS wire contracts byte-for-byte:

- pairing invite + restricted bootstrap → challenge → step-up permit
  (`pair_device`, bound to `bootstrapId` + challenge `target`) → signed
  completion, checkpointed in custody for completion-replay;
- device identity = Ed25519 keypair in custody + DER device certificate;
- forward sessions = WSS transport → pinned inner TLS → JSON-RPC channel,
  relay admission honesty (rejected/retryable, route generation tracking);
- recovery = recovery text (RFC-4648 lowercase base32 groups) → vault bundle
  → recover_device channel → fresh key + admission rollover;
- MCP face = a newline-delimited stdio bridge served by the native client.

Wire-level behavior is keyed on the same JSON field names and validation
rules as `packages/contracts` + `packages/entry-transport`.
