# Meshrix Entry portable Windows artifact

Version: `{{version}}`  
Component: `{{component}}`  
Architecture: `{{arch}}`  
Rust target: `{{rustTarget}}` (`{{libc}}`)  
Build source qualification: `{{buildSource}}`

Extract the archive into a directory you can write to, then launch the PE
entrypoint from that directory:

```powershell
.\{{binary}} --version
```

For the GUI, run `bin\meshrix-entry-gui.exe` to open the desktop application. For the
CLI, run `bin\meshrix-entry.exe managed status` or another `managed` subcommand. The archive does not
install system packages, modify user configuration or include enrolled-agent
state, credentials, journals or local build caches.

Each artifact is a single-architecture PE executable for the MSVC toolchain
linked only against Windows system libraries. No third-party runtime library
is required or bundled. The binary is unsigned: verify the archive's SHA-256
against `SHA256SUMS.txt` published with the release, then approve the
entrypoint once when Microsoft Defender SmartScreen flags a file downloaded
from a browser.

The packager reads the actual PE headers and records these facts:

- PE format: `{{peFormat}}`
- PE machine: `{{peMachine}}`
- PE subsystem: `{{peSubsystem}}`

`artifact.json` records the artifact target, sanitized build-source
qualification and PE facts. `THIRD_PARTY_LICENSES.md` indexes Cargo
dependency license files under `licenses/`. The GUI archive also carries the
Inter font license for the fonts embedded in its binary.
