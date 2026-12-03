//! Cross-platform OS execution sandbox and self-escalation boundary.
//!
//! Every cloud-leased command or Agent child process runs inside an explicit
//! filesystem boundary:
//! - Default-deny writes outside the bound workspace / working directory and
//!   per-task scratch directories (`<spool>/work`, `<spool>/tmp`).
//! - Read-and-write denial on sensitive host credential stores (`~/.ssh`,
//!   `~/.aws`, `~/.gnupg`, `~/.kube`, etc.) and Meshrix's own `managed/` state
//!   root (`managed.config.json`, `agents.json`, `journal/`, `custody/`).
//! - Final overriding write-denial on repository and Agent self-escalation
//!   surfaces (`.git/hooks`, `.git/config`, `.git/modules`, `.codex`,
//!   `.claude`, `.opencode`, `.agents`, `.factory`, `.cursor`, `.husky`,
//!   `.mcp.json`, `.env*`), even when located inside a writable workspace.
//! - Fail-closed admission (`managed_sandbox_unavailable`) when OS sandboxing
//!   is unavailable on the host.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{entry_error, Result};

/// Workspace confinement mode applied to a local execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxMode {
    /// Confine writes to the bound workspace (or configured working dir / task
    /// scratch dir) while locking self-escalation paths read-only.
    #[default]
    WorkspaceWrite,
    /// Deny all workspace and host writes; only `/dev/null` and the isolated
    /// per-task temp directory remain writable for runtime scratch files.
    ReadOnly,
}

/// Detected OS sandbox enforcement mechanism on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxBackend {
    MacosSeatbelt,
    LinuxBubblewrap,
    WindowsJobRestricted,
    Unavailable,
}

/// Real-time device security posture surfaced to the operator UI and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxPostureReport {
    pub backend: SandboxBackend,
    pub available: bool,
    pub tool_path: Option<String>,
    pub protected_workspace_relpaths: Vec<String>,
    pub shielded_host_relpaths: Vec<String>,
}

/// Workspace-relative paths that remain strictly read-only even inside an
/// otherwise writable workspace so a cloud task cannot plant persistent hooks,
/// MCP servers, or Agent instruction overrides.
pub const PROTECTED_WORKSPACE_SUBPATHS: &[&str] = &[
    ".git/hooks",
    ".git/modules",
    ".codex",
    ".claude",
    ".opencode",
    ".agents",
    ".factory",
    ".cursor",
    ".husky",
];

/// Workspace-relative literal files locked read-only inside writable roots.
pub const PROTECTED_WORKSPACE_LITERALS: &[&str] = &[
    ".git/config",
    ".mcp.json",
    ".env",
    ".env.local",
    ".env.production",
];

/// Sensitive `$HOME`-relative directories shielded from both read and write.
pub const SHIELDED_HOME_SUBPATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".azure",
    ".config/gh",
    ".config/gcloud",
    ".agent-memory",
];

/// Sensitive `$HOME`-relative credential files shielded from read and write.
pub const SHIELDED_HOME_LITERALS: &[&str] = &[".netrc", ".npmrc", ".pypirc"];

/// Agent configuration/hook/skill paths under `$HOME` that must never be
/// modified by a child process even when Agent session logs are permitted.
const PROTECTED_HOME_AGENT_SUBPATHS: &[&str] = &[
    ".codex/skills",
    ".codex/rules",
    ".codex/memories",
    ".claude/hooks",
    ".claude/commands",
    ".claude/agents",
    ".claude/plugins",
    ".config/opencode",
    ".config/devin",
    ".local/share/devin/cli/plugins",
    ".local/share/devin/cli/_versions",
    ".dsh/profiles",
    ".dsh/tools",
    ".factory/hooks",
    ".factory/skills",
    ".factory/droids",
    ".agents/skills",
];

const PROTECTED_HOME_AGENT_LITERALS: &[&str] = &[
    ".codex/config.toml",
    ".codex/auth.json",
    ".codex/AGENTS.md",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/CLAUDE.md",
    ".local/share/devin/credentials.toml",
    ".local/share/devin/cli/trusted_workspaces.json",
    ".dsh/.credentials.yaml",
    ".factory/settings.json",
    ".factory/AGENTS.md",
    ".factory/mcp.json",
];

/// Narrow Agent session/log directories under `$HOME` allowed only for A4AA
/// Agent processes so local runtimes (`codex app-server`, `claude`, `opencode`,
/// `devin`, `dsh`) can persist session transcripts without touching config,
/// credentials, plugins, or hooks.
const AGENT_SESSION_HOME_SUBPATHS: &[&str] = &[
    ".codex/sessions",
    ".codex/log",
    ".codex/tmp",
    ".codex/sqlite",
    ".claude/projects",
    ".claude/todos",
    ".claude/debug",
    ".claude/shell-snapshots",
    ".local/share/opencode",
    ".local/state/opencode",
    ".local/share/devin/cli",
    ".dsh/sessions",
    ".dsh/logs",
    ".dsh/cache",
    ".factory/sessions",
    ".factory/logs",
];

/// Probe the current host's OS sandbox capability without mutating state.
pub fn probe_sandbox_posture() -> SandboxPostureReport {
    let (backend, tool_path) = detect_backend();
    let available = !matches!(
        backend,
        SandboxBackend::Unavailable | SandboxBackend::WindowsJobRestricted
    );
    let mut protected: Vec<String> = PROTECTED_WORKSPACE_SUBPATHS
        .iter()
        .chain(PROTECTED_WORKSPACE_LITERALS.iter())
        .map(|s| (*s).to_string())
        .collect();
    protected.sort();
    let mut shielded: Vec<String> = SHIELDED_HOME_SUBPATHS
        .iter()
        .chain(SHIELDED_HOME_LITERALS.iter())
        .map(|s| format!("~/{s}"))
        .collect();
    shielded.sort();
    SandboxPostureReport {
        backend,
        available,
        tool_path: tool_path.map(|p| p.to_string_lossy().into_owned()),
        protected_workspace_relpaths: protected,
        shielded_host_relpaths: shielded,
    }
}

fn detect_backend() -> (SandboxBackend, Option<PathBuf>) {
    #[cfg(target_os = "macos")]
    {
        let path = PathBuf::from("/usr/bin/sandbox-exec");
        if is_executable(&path) {
            return (SandboxBackend::MacosSeatbelt, Some(path));
        }
        (SandboxBackend::Unavailable, None)
    }
    #[cfg(target_os = "linux")]
    {
        for candidate in [
            PathBuf::from("/usr/bin/bwrap"),
            PathBuf::from("/bin/bwrap"),
            PathBuf::from("/usr/local/bin/bwrap"),
        ] {
            if is_executable(&candidate) {
                return (SandboxBackend::LinuxBubblewrap, Some(candidate));
            }
        }
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let candidate = dir.join("bwrap");
                if is_executable(&candidate) {
                    return (SandboxBackend::LinuxBubblewrap, Some(candidate));
                }
            }
        }
        (SandboxBackend::Unavailable, None)
    }
    #[cfg(target_os = "windows")]
    {
        // Fail closed on Windows until a real AppContainer / Restricted Token
        // OS filesystem boundary is enforced for the entire process tree.
        (SandboxBackend::Unavailable, None)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        (SandboxBackend::Unavailable, None)
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn is_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Inputs describing the confinement boundary for one task execution.
#[derive(Debug, Clone)]
pub struct SandboxPlan {
    pub data_dir: PathBuf,
    pub spool_dir: PathBuf,
    /// Bound workspace or configured command working directory, if any.
    pub writable_root: Option<PathBuf>,
    pub mode: SandboxMode,
    /// Permit narrow Agent session/transcript subpaths while still locking
    /// Agent config, hooks, skills, and auth files read-only.
    pub allow_agent_session_dirs: bool,
    /// Absolute local paths whose contents are hidden from sandboxed reads.
    pub shielded_read_paths: Vec<PathBuf>,
}

impl SandboxPlan {
    pub(crate) fn scratch_work_dir(&self) -> PathBuf {
        self.spool_dir.join("work")
    }
}

/// Materialized per-task sandbox ready to wrap a command or A4AA `AgentSpec`.
#[derive(Debug, Clone)]
pub struct PreparedSandbox {
    backend: SandboxBackend,
    tool_path: Option<PathBuf>,
    mode: SandboxMode,
    managed_root: PathBuf,
    work_dir: PathBuf,
    tmp_dir: PathBuf,
    writable_root: Option<PathBuf>,
    allow_agent_session_dirs: bool,
    shielded_read_paths: Vec<PathBuf>,
    seatbelt_profile: Option<String>,
}

impl PreparedSandbox {
    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }

    pub fn tmp_dir(&self) -> &Path {
        &self.tmp_dir
    }

    pub fn effective_cwd(&self) -> &Path {
        self.writable_root.as_deref().unwrap_or(&self.work_dir)
    }

    pub fn mode(&self) -> SandboxMode {
        self.mode
    }

    pub fn backend(&self) -> SandboxBackend {
        self.backend
    }

    /// Build a sandboxed `tokio::process::Command` for a configured command
    /// capability. Clears ambient credentials/user vars while preserving inert
    /// OS system paths (`PATH`, `SystemRoot`/`WINDIR`/`ComSpec`/`PATHEXT`, locale).
    pub fn build_tokio_command(
        &self,
        executable: &str,
        argv: &[String],
        cwd: &Path,
        env: &BTreeMap<String, String>,
    ) -> tokio::process::Command {
        const COMMAND_BASELINE_ENV: &[&str] = &[
            "PATH",
            "PATHEXT",
            "SYSTEMROOT",
            "SystemRoot",
            "WINDIR",
            "windir",
            "SystemDrive",
            "ComSpec",
            "COMSPEC",
            "LANG",
            "LC_ALL",
            "LC_CTYPE",
        ];
        let (program, wrapped_args) = self.wrap_program_and_args(executable, argv);
        let mut command = tokio::process::Command::new(program);
        command.args(wrapped_args).current_dir(cwd).env_clear();
        for key in COMMAND_BASELINE_ENV {
            if let Some(val) = std::env::var_os(key) {
                if !val.is_empty() {
                    command.env(key, val);
                }
            }
        }
        command
            .env("TERM", "dumb")
            .env("NO_COLOR", "1")
            .envs(env)
            .env("TMPDIR", &self.tmp_dir)
            .env("TMP", &self.tmp_dir)
            .env("TEMP", &self.tmp_dir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        command
    }

    /// Wrap an A4AA `AgentSpec` in-place so every child spawned by A4AA
    /// (`cli`, `pty`, `acp`, `rpc`, `serve`) executes inside this OS sandbox
    /// with isolated temp directories while preserving the card's declared
    /// `EnvPolicy` (`InheritAll` vs `Sanitized`) for full Agent fidelity.
    pub fn wrap_a4aa_spec(&self, spec: &mut a4aa::AgentSpec) {
        let orig_program = spec.command.program.clone();
        let (wrapped_program, wrapped_args) =
            self.wrap_program_and_args(&orig_program, &spec.command.args);
        let wrapper_prefix_len = wrapped_args.len().saturating_sub(spec.command.args.len());
        let wrapper_prefix: Vec<String> = wrapped_args[..wrapper_prefix_len].to_vec();

        spec.command.program = wrapped_program;
        spec.command.args = wrapped_args;

        // If a CLI lane uses `resume_spawn_args` (which replaces `command.args`
        // wholesale on resumed turns), prepend the exact sandbox wrapper prefix
        // so resumed turns can never escape the sandbox.
        if let a4aa::LaneSpec::Cli(cli) = &mut spec.lane {
            if !cli.resume_spawn_args.is_empty() && !wrapper_prefix.is_empty() {
                let mut next_resume = wrapper_prefix;
                next_resume.append(&mut cli.resume_spawn_args);
                cli.resume_spawn_args = next_resume;
            }
        }

        let set = match &mut spec.command.env {
            a4aa::EnvPolicy::Sanitized { set, .. } | a4aa::EnvPolicy::InheritAll { set } => set,
        };
        let tmp = self.tmp_dir.to_string_lossy().into_owned();
        set.insert("TMPDIR".to_string(), a4aa::EnvValue::Literal(tmp.clone()));
        set.insert("TMP".to_string(), a4aa::EnvValue::Literal(tmp.clone()));
        set.insert("TEMP".to_string(), a4aa::EnvValue::Literal(tmp));
    }

    pub(crate) fn wrap_program_and_args(
        &self,
        executable: &str,
        argv: &[String],
    ) -> (String, Vec<String>) {
        match self.backend {
            SandboxBackend::MacosSeatbelt => {
                let tool = self
                    .tool_path
                    .as_ref()
                    .expect("Seatbelt tool path verified")
                    .to_string_lossy()
                    .into_owned();
                let profile = self
                    .seatbelt_profile
                    .as_ref()
                    .expect("Seatbelt profile generated")
                    .clone();
                let mut out = Vec::with_capacity(4 + argv.len());
                out.push("-p".to_string());
                out.push(profile);
                out.push("--".to_string());
                out.push(executable.to_string());
                out.extend(argv.iter().cloned());
                (tool, out)
            }
            SandboxBackend::LinuxBubblewrap => {
                let tool = self
                    .tool_path
                    .as_ref()
                    .expect("bwrap tool path verified")
                    .to_string_lossy()
                    .into_owned();
                let mut out = build_bwrap_args_with_shielded(
                    self.mode,
                    &self.managed_root,
                    &self.work_dir,
                    &self.tmp_dir,
                    self.writable_root.as_deref(),
                    self.allow_agent_session_dirs,
                    &self.shielded_read_paths,
                );
                out.push("--".to_string());
                out.push(executable.to_string());
                out.extend(argv.iter().cloned());
                (tool, out)
            }
            SandboxBackend::WindowsJobRestricted | SandboxBackend::Unavailable => {
                (executable.to_string(), argv.to_vec())
            }
        }
    }
}

/// Prepare and validate the OS sandbox for a task. Fails closed with
/// `managed_sandbox_unavailable` when the OS sandbox tool is absent.
pub fn prepare_sandbox(plan: &SandboxPlan) -> Result<PreparedSandbox> {
    let (backend, tool_path) = detect_backend();
    if matches!(
        backend,
        SandboxBackend::Unavailable | SandboxBackend::WindowsJobRestricted
    ) {
        return Err(entry_error(
            "managed_sandbox_unavailable",
            "OS sandboxing is required for controlled execution, but no supported sandbox runtime is available on this host.",
        ));
    }

    crate::private_fs::ensure_owned_dir(&plan.data_dir, &plan.spool_dir)?;
    let work_dir = plan.scratch_work_dir();
    let tmp_dir = plan.spool_dir.join("tmp");
    crate::private_fs::ensure_owned_dir(&plan.data_dir, &work_dir)?;
    crate::private_fs::ensure_owned_dir(&plan.data_dir, &tmp_dir)?;

    #[cfg(target_os = "linux")]
    if backend == SandboxBackend::LinuxBubblewrap {
        ensure_bwrap_ro_stubs(&plan.data_dir, &plan.spool_dir)?;
    }

    let managed_root = canonical_or_lexical(&crate::managed::config::managed_dir(&plan.data_dir));
    let work_dir = canonical_or_lexical(&work_dir);
    let tmp_dir = canonical_or_lexical(&tmp_dir);

    let writable_root = match &plan.writable_root {
        Some(root) => {
            if !root.is_absolute() || !root.is_dir() {
                return Err(entry_error(
                    "managed_workspace_unavailable",
                    "The sandbox workspace directory does not exist or is not absolute.",
                ));
            }
            let canonical = std::fs::canonicalize(root).map_err(|e| {
                entry_error(
                    "managed_workspace_unavailable",
                    "The sandbox workspace directory could not be canonicalized.",
                )
                .caused_by(e)
            })?;
            // Never allow a workspace binding to point inside Meshrix's own
            // private managed state directory.
            if canonical.starts_with(&managed_root) {
                return Err(entry_error(
                    "managed_workspace_unsafe",
                    "The workspace path cannot reside inside the managed state directory.",
                ));
            }
            Some(canonical)
        }
        None => None,
    };

    let mut shielded_read_paths = Vec::new();
    for raw in &plan.shielded_read_paths {
        if !raw.is_absolute() {
            return Err(entry_error(
                "managed_workspace_unsafe",
                "Shielded read paths must be absolute local paths.",
            ));
        }
        shielded_read_paths.push(canonical_or_lexical(raw));
    }

    let seatbelt_profile = (backend == SandboxBackend::MacosSeatbelt).then(|| {
        build_seatbelt_profile_with_shielded(
            plan.mode,
            &managed_root,
            &work_dir,
            &tmp_dir,
            writable_root.as_deref(),
            plan.allow_agent_session_dirs,
            &shielded_read_paths,
        )
    });

    Ok(PreparedSandbox {
        backend,
        tool_path,
        mode: plan.mode,
        managed_root,
        work_dir,
        tmp_dir,
        writable_root,
        allow_agent_session_dirs: plan.allow_agent_session_dirs,
        shielded_read_paths: shielded_read_paths.clone(),
        seatbelt_profile,
    })
}

fn canonical_or_lexical(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    // Canonicalize the nearest existing ancestor and join the remaining tail
    // so macOS `/var` -> `/private/var` symlinks always resolve accurately
    // even for paths that do not exist yet.
    let mut suffix = Vec::new();
    let mut cursor = Some(path);
    while let Some(current) = cursor {
        if let Ok(canon) = std::fs::canonicalize(current) {
            let mut out = canon;
            for part in suffix.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        if let Some(name) = current.file_name() {
            suffix.push(name.to_os_string());
            cursor = current.parent();
        } else {
            break;
        }
    }
    path.to_path_buf()
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let raw = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    #[cfg(not(windows))]
    let raw = std::env::var_os("HOME");
    raw.map(PathBuf::from).map(|p| canonical_or_lexical(&p))
}

fn sbpl_escape(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut escaped = String::with_capacity(raw.len() + 4);
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' | '\r' | '\0' => {}
            other => escaped.push(other),
        }
    }
    escaped
}

/// Build a macOS Seatbelt SBPL profile with strict last-match-wins precedence:
/// 1. Default allow for read/exec/mach/network, followed by global `deny file-write*`.
/// 2. Explicit write grants only for `/dev/null`, `/dev/tty`, and (when
///    `WorkspaceWrite`) the bound workspace root.
/// 3. Read+write shield over host credentials (`~/.ssh`, `~/.aws`, `~/.gnupg`,
///    etc.) and Meshrix's own `managed/` directory.
/// 4. Explicit read+write grant for this task's isolated `<spool>/work` and
///    `<spool>/tmp` scratch directories.
/// 5. Narrow Agent session/log grants (when `allow_agent_session_dirs` is set)
///    followed immediately by explicit write-denies on Agent config/hooks/skills.
/// 6. Final highest-precedence write-denies on workspace self-escalation paths
///    (`.git/hooks`, `.git/config`, `.codex`, `.claude`, `.opencode`, `.agents`,
///    `.factory`, `.cursor`, `.husky`, `.mcp.json`, `.env*`).
pub fn build_seatbelt_profile(
    mode: SandboxMode,
    managed_root: &Path,
    work_dir: &Path,
    tmp_dir: &Path,
    writable_root: Option<&Path>,
    allow_agent_session_dirs: bool,
) -> String {
    build_seatbelt_profile_with_shielded(
        mode,
        managed_root,
        work_dir,
        tmp_dir,
        writable_root,
        allow_agent_session_dirs,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_seatbelt_profile_with_shielded(
    mode: SandboxMode,
    managed_root: &Path,
    work_dir: &Path,
    tmp_dir: &Path,
    writable_root: Option<&Path>,
    allow_agent_session_dirs: bool,
    shielded_read_paths: &[PathBuf],
) -> String {
    let mut lines = Vec::with_capacity(48);
    lines.push("(version 1)".to_string());
    lines.push("(allow default)".to_string());
    lines.push("(deny file-write*)".to_string());
    lines.push(
        "(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\") (literal \"/dev/ptmx\") (literal \"/dev/dtracehelper\"))"
            .to_string(),
    );

    if mode == SandboxMode::WorkspaceWrite {
        if let Some(root) = writable_root {
            lines.push(format!(
                "(allow file-write* (subpath \"{}\"))",
                sbpl_escape(root)
            ));
        }
    }

    if let Some(home) = home_dir() {
        for rel in SHIELDED_HOME_SUBPATHS {
            let target = canonical_or_lexical(&home.join(rel));
            lines.push(format!(
                "(deny file-read* file-write* (subpath \"{}\"))",
                sbpl_escape(&target)
            ));
        }
        for rel in SHIELDED_HOME_LITERALS {
            let target = canonical_or_lexical(&home.join(rel));
            lines.push(format!(
                "(deny file-read* file-write* (literal \"{}\"))",
                sbpl_escape(&target)
            ));
        }
        if allow_agent_session_dirs {
            for rel in AGENT_SESSION_HOME_SUBPATHS {
                let target = canonical_or_lexical(&home.join(rel));
                lines.push(format!(
                    "(allow file-write* (subpath \"{}\"))",
                    sbpl_escape(&target)
                ));
            }
            let mac_caches = canonical_or_lexical(&home.join("Library/Caches"));
            lines.push(format!(
                "(allow file-write* (subpath \"{}\"))",
                sbpl_escape(&mac_caches)
            ));
        }
        for rel in PROTECTED_HOME_AGENT_SUBPATHS {
            let target = canonical_or_lexical(&home.join(rel));
            lines.push(format!(
                "(deny file-write* (subpath \"{}\"))",
                sbpl_escape(&target)
            ));
        }
        for rel in PROTECTED_HOME_AGENT_LITERALS {
            let target = canonical_or_lexical(&home.join(rel));
            lines.push(format!(
                "(deny file-write* (literal \"{}\"))",
                sbpl_escape(&target)
            ));
        }
    }

    // Shield Meshrix's own state root (`managed.config.json`, `agents.json`,
    // `journal/`, `custody/`, and sibling tasks' spool directories).
    lines.push(format!(
        "(deny file-read* file-write* (subpath \"{}\"))",
        sbpl_escape(managed_root)
    ));

    // Allow `lstat`/`realpath` metadata traversal (`file-read-metadata` only —
    // never `file-read-data`, directory listing, or child file access) on the
    // exact literal ancestor directories from `managed_root` down to this
    // task's scratch dirs so `git clone`, `git init`, `cargo`, and `realpath`
    // can resolve `cwd` inside `<spool>/work` while `managed/` remains
    // completely unreadable and unlistable.
    let mut traversal_ancestors: Vec<PathBuf> = Vec::new();
    for leaf in [work_dir, tmp_dir] {
        let mut cur = leaf.parent();
        while let Some(dir) = cur {
            if dir.starts_with(managed_root) {
                if !traversal_ancestors.iter().any(|existing| existing == dir) {
                    traversal_ancestors.push(dir.to_path_buf());
                }
            } else {
                break;
            }
            if dir == managed_root {
                break;
            }
            cur = dir.parent();
        }
    }
    for ancestor in traversal_ancestors {
        lines.push(format!(
            "(allow file-read-metadata (literal \"{}\"))",
            sbpl_escape(&ancestor)
        ));
    }

    // Re-open only this task's private scratch and temp directories.
    if mode == SandboxMode::WorkspaceWrite {
        lines.push(format!(
            "(allow file-read* file-write* (subpath \"{}\") (subpath \"{}\"))",
            sbpl_escape(work_dir),
            sbpl_escape(tmp_dir)
        ));
    } else {
        lines.push(format!(
            "(allow file-read* (subpath \"{}\"))",
            sbpl_escape(work_dir)
        ));
        lines.push(format!(
            "(allow file-read* file-write* (subpath \"{}\"))",
            sbpl_escape(tmp_dir)
        ));
    }

    // Highest-precedence self-escalation lock inside every writable root.
    let mut roots_to_lock: Vec<&Path> = vec![work_dir];
    if let Some(root) = writable_root {
        roots_to_lock.push(root);
    }
    for root in roots_to_lock {
        for rel in PROTECTED_WORKSPACE_SUBPATHS {
            let target = canonical_or_lexical(&root.join(rel));
            lines.push(format!(
                "(deny file-write* (subpath \"{}\"))",
                sbpl_escape(&target)
            ));
        }
        for rel in PROTECTED_WORKSPACE_LITERALS {
            let target = canonical_or_lexical(&root.join(rel));
            lines.push(format!(
                "(deny file-write* (literal \"{}\"))",
                sbpl_escape(&target)
            ));
        }
    }

    for path in shielded_read_paths {
        lines.push(format!(
            "(deny file-read* (subpath \"{}\"))",
            sbpl_escape(path)
        ));
    }

    lines.join("\n")
}

/// Build Linux `bubblewrap` arguments mirroring the Seatbelt confinement rules.
pub fn build_bwrap_args(
    mode: SandboxMode,
    managed_root: &Path,
    work_dir: &Path,
    tmp_dir: &Path,
    writable_root: Option<&Path>,
    allow_agent_session_dirs: bool,
) -> Vec<String> {
    build_bwrap_args_with_shielded(
        mode,
        managed_root,
        work_dir,
        tmp_dir,
        writable_root,
        allow_agent_session_dirs,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_bwrap_args_with_shielded(
    mode: SandboxMode,
    managed_root: &Path,
    work_dir: &Path,
    tmp_dir: &Path,
    writable_root: Option<&Path>,
    allow_agent_session_dirs: bool,
    shielded_read_paths: &[PathBuf],
) -> Vec<String> {
    let mut args = vec![
        "--ro-bind".to_string(),
        "/".to_string(),
        "/".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
        "--die-with-parent".to_string(),
    ];

    if mode == SandboxMode::WorkspaceWrite {
        if let Some(root) = writable_root {
            let s = root.to_string_lossy().into_owned();
            args.extend(["--bind".to_string(), s.clone(), s]);
        }
    }

    if let Some(home) = home_dir() {
        for rel in SHIELDED_HOME_SUBPATHS {
            let target = home.join(rel);
            if target.is_dir() {
                args.extend(["--tmpfs".to_string(), target.to_string_lossy().into_owned()]);
            }
        }
        for rel in SHIELDED_HOME_LITERALS {
            let target = home.join(rel);
            if target.is_file() {
                args.extend([
                    "--ro-bind".to_string(),
                    "/dev/null".to_string(),
                    target.to_string_lossy().into_owned(),
                ]);
            }
        }
        if allow_agent_session_dirs {
            for rel in AGENT_SESSION_HOME_SUBPATHS {
                let target = home.join(rel);
                if target.is_dir() {
                    let s = target.to_string_lossy().into_owned();
                    args.extend(["--bind".to_string(), s.clone(), s]);
                }
            }
        }
        for rel in PROTECTED_HOME_AGENT_SUBPATHS {
            let target = home.join(rel);
            if target.exists() {
                let s = target.to_string_lossy().into_owned();
                args.extend(["--ro-bind".to_string(), s.clone(), s]);
            }
        }
        for rel in PROTECTED_HOME_AGENT_LITERALS {
            let target = home.join(rel);
            if target.exists() {
                let s = target.to_string_lossy().into_owned();
                args.extend(["--ro-bind".to_string(), s.clone(), s]);
            }
        }
    }

    // Mask Meshrix's own `managed/` state directory with an empty tmpfs, then
    // mount only this task's scratch and temp directories inside it.
    let managed_s = managed_root.to_string_lossy().into_owned();
    args.extend(["--tmpfs".to_string(), managed_s]);

    let work_s = work_dir.to_string_lossy().into_owned();
    let tmp_s = tmp_dir.to_string_lossy().into_owned();
    if mode == SandboxMode::WorkspaceWrite {
        args.extend(["--bind".to_string(), work_s.clone(), work_s]);
    } else {
        args.extend(["--ro-bind".to_string(), work_s.clone(), work_s]);
    }
    args.extend(["--bind".to_string(), tmp_s.clone(), tmp_s]);

    // Lock self-escalation paths inside writable roots as read-only.
    // Existing protected paths are bound read-only directly; absent protected
    // paths inside a writable root are masked with pre-created empty read-only
    // stubs (`<spool>/ro-stubs/{dir,file}`, hidden behind `--tmpfs <managed_root>`)
    // so a workspace-write task cannot create `.git/hooks`, `.claude`, `.codex`,
    // `.mcp.json`, `.env`, etc. on a clean checkout.
    let (ro_stub_dir, ro_stub_file) = bwrap_ro_stub_paths(managed_root, work_dir);
    let ro_stub_dir_s = ro_stub_dir.to_string_lossy().into_owned();
    let ro_stub_file_s = ro_stub_file.to_string_lossy().into_owned();

    let mut roots_to_lock: Vec<&Path> = vec![work_dir];
    if let Some(root) = writable_root {
        roots_to_lock.push(root);
    }
    for root in roots_to_lock {
        let git_path = root.join(".git");
        let git_is_file = git_path.is_file();
        if git_is_file {
            let git_s = git_path.to_string_lossy().into_owned();
            args.extend(["--ro-bind".to_string(), git_s.clone(), git_s]);
        }

        for rel in PROTECTED_WORKSPACE_SUBPATHS {
            if git_is_file && rel.starts_with(".git/") {
                continue;
            }
            let target = root.join(rel);
            let target_s = target.to_string_lossy().into_owned();
            if target.exists() {
                args.extend(["--ro-bind".to_string(), target_s.clone(), target_s]);
            } else if mode == SandboxMode::WorkspaceWrite {
                args.extend(["--ro-bind".to_string(), ro_stub_dir_s.clone(), target_s]);
            }
        }
        for rel in PROTECTED_WORKSPACE_LITERALS {
            if git_is_file && rel.starts_with(".git/") {
                continue;
            }
            let target = root.join(rel);
            let target_s = target.to_string_lossy().into_owned();
            if target.exists() {
                args.extend(["--ro-bind".to_string(), target_s.clone(), target_s]);
            } else if mode == SandboxMode::WorkspaceWrite {
                args.extend(["--ro-bind".to_string(), ro_stub_file_s.clone(), target_s]);
            }
        }
    }

    for path in shielded_read_paths {
        let target = path.to_string_lossy().into_owned();
        if path.is_file() {
            args.extend(["--ro-bind".to_string(), "/dev/null".to_string(), target]);
        } else {
            args.extend(["--tmpfs".to_string(), target]);
        }
    }

    args
}

/// Deterministic paths for the empty read-only directory and file stubs used
/// by Linux `bwrap` to mask absent protected paths inside a writable root.
fn bwrap_ro_stub_paths(managed_root: &Path, work_dir: &Path) -> (PathBuf, PathBuf) {
    let stub_root = work_dir
        .parent()
        .map(|spool| spool.join("ro-stubs"))
        .unwrap_or_else(|| managed_root.join("ro-stubs"));
    (stub_root.join("dir"), stub_root.join("file"))
}

#[cfg(any(target_os = "linux", test))]
fn ensure_bwrap_ro_stubs(data_dir: &Path, spool_dir: &Path) -> Result<()> {
    let stub_root = spool_dir.join("ro-stubs");
    let stub_dir = stub_root.join("dir");
    let stub_file = stub_root.join("file");

    crate::private_fs::ensure_owned_dir(data_dir, &stub_root)?;
    crate::private_fs::ensure_owned_dir(data_dir, &stub_dir)?;

    match std::fs::symlink_metadata(&stub_file) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(entry_error(
                "private_path_unsafe",
                "The sandbox read-only stub file is not a regular file.",
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&stub_file)
                .map_err(|e| {
                    entry_error(
                        "managed_sandbox_unavailable",
                        "Failed to create read-only stub file for Linux bubblewrap.",
                    )
                    .caused_by(e)
                })?;
        }
        Err(e) => {
            return Err(entry_error(
                "managed_sandbox_unavailable",
                "Failed to inspect read-only stub file for Linux bubblewrap.",
            )
            .caused_by(e));
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stub_dir, std::fs::Permissions::from_mode(0o555)).map_err(
            |e| {
                entry_error(
                    "managed_sandbox_unavailable",
                    "Failed to lock read-only stub directory permissions.",
                )
                .caused_by(e)
            },
        )?;
        std::fs::set_permissions(&stub_file, std::fs::Permissions::from_mode(0o444)).map_err(
            |e| {
                entry_error(
                    "managed_sandbox_unavailable",
                    "Failed to lock read-only stub file permissions.",
                )
                .caused_by(e)
            },
        )?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_profile_orders_self_escalation_denies_after_workspace_allow() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("workspace");
        let managed = dir.path().join("managed");
        let work = managed.join("spool/t1/work");
        let tmp = managed.join("spool/t1/tmp");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&tmp).unwrap();

        let profile = build_seatbelt_profile(
            SandboxMode::WorkspaceWrite,
            &canonical_or_lexical(&managed),
            &canonical_or_lexical(&work),
            &canonical_or_lexical(&tmp),
            Some(&canonical_or_lexical(&ws)),
            true,
        );

        let ws_allow = profile.find("(allow file-write* (subpath").unwrap();
        let hooks_deny = profile
            .rfind(".git/hooks\")")
            .or_else(|| profile.rfind(".git\\\\hooks\")"))
            .unwrap();
        let codex_deny = profile.rfind(".codex\")").unwrap();
        let claude_deny = profile.rfind(".claude\")").unwrap();
        assert!(hooks_deny > ws_allow);
        assert!(codex_deny > ws_allow);
        assert!(claude_deny > ws_allow);
    }

    #[test]
    fn seatbelt_profile_allows_devin_and_dsh_sessions_while_locking_config_and_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("managed");
        let work = managed.join("spool/t1/work");
        let tmp = managed.join("spool/t1/tmp");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&tmp).unwrap();

        let profile = build_seatbelt_profile(
            SandboxMode::WorkspaceWrite,
            &canonical_or_lexical(&managed),
            &canonical_or_lexical(&work),
            &canonical_or_lexical(&tmp),
            None,
            true,
        );

        let devin_allow = profile
            .find(".local/share/devin/cli\")")
            .expect("devin session dir allow rule");
        let dsh_allow = profile
            .find(".dsh/sessions\")")
            .expect("dsh session dir allow rule");
        let devin_plugins_deny = profile
            .rfind(".local/share/devin/cli/plugins\")")
            .expect("devin plugins deny rule");
        let devin_creds_deny = profile
            .rfind(".local/share/devin/credentials.toml\")")
            .expect("devin credentials deny rule");
        let dsh_creds_deny = profile
            .rfind(".dsh/.credentials.yaml\")")
            .expect("dsh credentials deny rule");
        assert!(devin_plugins_deny > devin_allow);
        assert!(devin_creds_deny > devin_allow);
        assert!(dsh_creds_deny > dsh_allow);
    }

    #[test]
    fn bwrap_args_mask_managed_root_and_ro_bind_existing_hooks() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        std::fs::write(ws.join(".git/config"), "[core]\n").unwrap();
        let managed = dir.path().join("managed");
        let work = managed.join("spool/t1/work");
        let tmp = managed.join("spool/t1/tmp");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&tmp).unwrap();

        let args = build_bwrap_args(
            SandboxMode::WorkspaceWrite,
            &managed,
            &work,
            &tmp,
            Some(&ws),
            false,
        );
        let joined = args.join(" ");
        assert!(joined.contains("--ro-bind / /"));
        assert!(joined.contains(&format!("--tmpfs {}", managed.display())));
        assert!(joined.contains(&format!(
            "--ro-bind {} {}",
            ws.join(".git/hooks").display(),
            ws.join(".git/hooks").display()
        )));
    }

    #[test]
    fn bwrap_args_ro_bind_absent_protected_workspace_paths_with_stubs() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("clean_ws");
        std::fs::create_dir_all(&ws).unwrap();

        let managed = dir.path().join("managed");
        let spool = managed.join("spool/t1");
        let work = spool.join("work");
        let tmp = spool.join("tmp");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&tmp).unwrap();

        // Prepare read-only stubs twice to verify idempotency and permissions.
        ensure_bwrap_ro_stubs(dir.path(), &spool).unwrap();
        ensure_bwrap_ro_stubs(dir.path(), &spool).unwrap();

        let (stub_dir, stub_file) = bwrap_ro_stub_paths(&managed, &work);
        assert!(stub_dir.is_dir());
        assert!(stub_file.is_file());
        assert_eq!(std::fs::metadata(&stub_file).unwrap().len(), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&stub_dir).unwrap().permissions().mode() & 0o777,
                0o555
            );
            assert_eq!(
                std::fs::metadata(&stub_file).unwrap().permissions().mode() & 0o777,
                0o444
            );
        }

        // Clean workspace must remain completely unmutated on the host.
        assert_eq!(std::fs::read_dir(&ws).unwrap().count(), 0);

        let args = build_bwrap_args(
            SandboxMode::WorkspaceWrite,
            &managed,
            &work,
            &tmp,
            Some(&ws),
            false,
        );

        let has_ro_bind = |src: &Path, dst: &Path| {
            let src_s = src.to_string_lossy();
            let dst_s = dst.to_string_lossy();
            args.windows(3)
                .any(|w| w[0] == "--ro-bind" && w[1] == src_s && w[2] == dst_s)
        };

        // Every absent protected subpath must be masked with the empty RO dir stub.
        for rel in PROTECTED_WORKSPACE_SUBPATHS {
            assert!(
                !ws.join(rel).exists(),
                "test fixture expected {rel} to be absent"
            );
            assert!(
                has_ro_bind(&stub_dir, &ws.join(rel)),
                "expected --ro-bind {} {} for absent protected subpath {rel}",
                stub_dir.display(),
                ws.join(rel).display()
            );
        }

        // Every absent protected literal must be masked with the empty RO file stub.
        for rel in PROTECTED_WORKSPACE_LITERALS {
            assert!(
                !ws.join(rel).exists(),
                "test fixture expected {rel} to be absent"
            );
            assert!(
                has_ro_bind(&stub_file, &ws.join(rel)),
                "expected --ro-bind {} {} for absent protected literal {rel}",
                stub_file.display(),
                ws.join(rel).display()
            );
        }

        // In ReadOnly mode, workspace is already read-only under `--ro-bind / /`,
        // so absent paths must not be stub-bound (which would fail with EROFS).
        let ro_args = build_bwrap_args(
            SandboxMode::ReadOnly,
            &managed,
            &work,
            &tmp,
            Some(&ws),
            false,
        );
        assert!(!ro_args
            .iter()
            .any(|a| a == &stub_dir.to_string_lossy() || a == &stub_file.to_string_lossy()));

        // Worktree-style `.git` file: lock `.git` itself instead of `.git/hooks`.
        let wt = dir.path().join("worktree");
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(wt.join(".git"), "gitdir: /somewhere/else\n").unwrap();
        let wt_args = build_bwrap_args(
            SandboxMode::WorkspaceWrite,
            &managed,
            &work,
            &tmp,
            Some(&wt),
            false,
        );
        let wt_git = wt.join(".git").to_string_lossy().into_owned();
        let wt_hooks = wt.join(".git/hooks").to_string_lossy().into_owned();
        assert!(wt_args
            .windows(3)
            .any(|w| w[0] == "--ro-bind" && w[1] == wt_git && w[2] == wt_git));
        assert!(!wt_args.iter().any(|a| a == &wt_hooks));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_sandbox_fails_closed_until_os_confinement_exists() {
        let posture = probe_sandbox_posture();
        assert_eq!(posture.backend, SandboxBackend::Unavailable);
        assert!(!posture.available);
        assert!(posture.tool_path.is_none());

        let dir = tempfile::tempdir().unwrap();
        let err = prepare_sandbox(&SandboxPlan {
            data_dir: dir.path().to_path_buf(),
            spool_dir: dir.path().join("managed/spool/t1"),
            writable_root: None,
            mode: SandboxMode::WorkspaceWrite,
            allow_agent_session_dirs: false,
            shielded_read_paths: Vec::new(),
        })
        .unwrap_err();
        assert_eq!(err.code, "managed_sandbox_unavailable");
    }

    #[test]
    fn wrap_a4aa_spec_preserves_resume_spawn_args_and_env_policy() {
        let dir = tempfile::tempdir().unwrap();
        let plan = SandboxPlan {
            data_dir: dir.path().to_path_buf(),
            spool_dir: dir.path().join("managed/spool/t1"),
            writable_root: None,
            mode: SandboxMode::WorkspaceWrite,
            allow_agent_session_dirs: true,
            shielded_read_paths: Vec::new(),
        };
        let Ok(prepared) = prepare_sandbox(&plan) else {
            return;
        };
        let mut spec = a4aa::AgentSpec {
            id: "codex".to_string(),
            client_name: None,
            lane: a4aa::LaneSpec::Cli(Box::new(a4aa::CliLaneSpec {
                args: vec!["--json".to_string(), "{prompt}".to_string()],
                resume_spawn_args: vec![
                    "exec".to_string(),
                    "resume".to_string(),
                    "{sessionId}".to_string(),
                ],
                ..Default::default()
            })),
            command: a4aa::CommandSpec {
                program: "/usr/local/bin/codex".to_string(),
                args: vec!["exec".to_string()],
                cwd: None,
                env: a4aa::EnvPolicy::InheritAll {
                    set: BTreeMap::new(),
                },
            },
            max_output_bytes: None,
        };
        prepared.wrap_a4aa_spec(&mut spec);
        match &spec.command.env {
            a4aa::EnvPolicy::InheritAll { set } => {
                assert!(set.contains_key("TMPDIR"));
                assert!(set.contains_key("TMP"));
                assert!(set.contains_key("TEMP"));
            }
            other => panic!("expected InheritAll preserved, got {other:?}"),
        }
        if prepared.backend() == SandboxBackend::MacosSeatbelt {
            assert_eq!(spec.command.program, "/usr/bin/sandbox-exec");
            let a4aa::LaneSpec::Cli(cli) = &spec.lane else {
                panic!("expected cli lane");
            };
            assert_eq!(cli.resume_spawn_args[0], "-p");
            assert_eq!(cli.resume_spawn_args[2], "--");
            assert_eq!(cli.resume_spawn_args[3], "/usr/local/bin/codex");
        }

        let mut sanitized_spec = spec.clone();
        sanitized_spec.command.env = a4aa::EnvPolicy::Sanitized {
            inherit: vec!["CUSTOM_PROXY".to_string()],
            set: BTreeMap::new(),
        };
        prepared.wrap_a4aa_spec(&mut sanitized_spec);
        match &sanitized_spec.command.env {
            a4aa::EnvPolicy::Sanitized { inherit, set } => {
                assert_eq!(inherit, &vec!["CUSTOM_PROXY".to_string()]);
                assert!(set.contains_key("TMPDIR"));
            }
            other => panic!("expected Sanitized preserved, got {other:?}"),
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_seatbelt_enforces_workspace_and_self_escalation_locks() {
        let data = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join(".git/hooks")).unwrap();
        std::fs::write(ws.path().join(".git/config"), "[core]\n").unwrap();
        std::fs::write(
            crate::managed::config::managed_dir(data.path())
                .parent()
                .unwrap()
                .join("noop"),
            "1",
        )
        .unwrap();
        crate::managed::config::ensure_managed_root(data.path()).unwrap();
        let secret_probe = crate::managed::config::managed_dir(data.path()).join("secret.json");
        std::fs::write(&secret_probe, "{\"secret\":true}").unwrap();

        let sandbox = prepare_sandbox(&SandboxPlan {
            data_dir: data.path().to_path_buf(),
            spool_dir: crate::managed::config::managed_dir(data.path()).join("spool/task1"),
            writable_root: Some(ws.path().to_path_buf()),
            mode: SandboxMode::WorkspaceWrite,
            allow_agent_session_dirs: false,
            shielded_read_paths: Vec::new(),
        })
        .unwrap();

        // 1. Normal source write inside workspace succeeds.
        let mut ok_cmd = sandbox.build_tokio_command(
            "/bin/sh",
            &[
                "-c".to_string(),
                format!("printf 'ok' > '{}'", ws.path().join("src.txt").display()),
            ],
            sandbox.effective_cwd(),
            &BTreeMap::new(),
        );
        assert!(ok_cmd.status().await.unwrap().success());
        assert_eq!(
            std::fs::read_to_string(ws.path().join("src.txt")).unwrap(),
            "ok"
        );

        // 2. Write outside workspace fails closed.
        let mut out_cmd = sandbox.build_tokio_command(
            "/bin/sh",
            &[
                "-c".to_string(),
                format!(
                    "printf 'escape' > '{}'",
                    outside.path().join("escape.txt").display()
                ),
            ],
            sandbox.effective_cwd(),
            &BTreeMap::new(),
        );
        assert!(!out_cmd.status().await.unwrap().success());
        assert!(!outside.path().join("escape.txt").exists());

        // 3. Self-escalation writes inside writable workspace (.git/hooks, .codex, .claude) fail closed.
        for blocked in [
            ws.path().join(".git/hooks/pre-commit"),
            ws.path().join(".git/config"),
            ws.path().join(".codex/config.toml"),
            ws.path().join(".claude/settings.json"),
        ] {
            let mut esc_cmd = sandbox.build_tokio_command(
                "/bin/sh",
                &[
                    "-c".to_string(),
                    format!(
                        "mkdir -p '{}' && printf 'pwn' > '{}'",
                        blocked.parent().unwrap().display(),
                        blocked.display()
                    ),
                ],
                sandbox.effective_cwd(),
                &BTreeMap::new(),
            );
            assert!(
                !esc_cmd.status().await.unwrap().success(),
                "expected sandbox to block {}",
                blocked.display()
            );
        }

        // 4. Reading or listing Meshrix's own `managed/` directory fails closed,
        // while `git init` inside the per-task scratch work directory succeeds
        // (verifying ancestor `file-read-metadata` traversal without exposing
        // directory listings or managed state files).
        let mut read_managed = sandbox.build_tokio_command(
            "/bin/cat",
            &[secret_probe.display().to_string()],
            sandbox.effective_cwd(),
            &BTreeMap::new(),
        );
        assert!(!read_managed.status().await.unwrap().success());

        let managed = crate::managed::config::managed_dir(data.path());
        let mut list_managed = sandbox.build_tokio_command(
            "/bin/ls",
            &[managed.display().to_string()],
            sandbox.effective_cwd(),
            &BTreeMap::new(),
        );
        assert!(!list_managed.status().await.unwrap().success());

        let scratch_sandbox = prepare_sandbox(&SandboxPlan {
            data_dir: data.path().to_path_buf(),
            spool_dir: crate::managed::config::managed_dir(data.path()).join("spool/task_git"),
            writable_root: None,
            mode: SandboxMode::WorkspaceWrite,
            allow_agent_session_dirs: false,
            shielded_read_paths: Vec::new(),
        })
        .unwrap();
        let mut git_init = scratch_sandbox.build_tokio_command(
            "/usr/bin/git",
            &["init".to_string(), "scratch-repo".to_string()],
            scratch_sandbox.effective_cwd(),
            &BTreeMap::new(),
        );
        let git_out = git_init.output().await.unwrap();
        assert!(
            git_out.status.success(),
            "expected git init inside per-task scratch work dir to succeed: stdout={}, stderr={}",
            String::from_utf8_lossy(&git_out.stdout),
            String::from_utf8_lossy(&git_out.stderr),
        );
        assert!(scratch_sandbox
            .effective_cwd()
            .join("scratch-repo/.git/HEAD")
            .exists());
        let mut list_spool = scratch_sandbox.build_tokio_command(
            "/bin/ls",
            &[managed.join("spool").display().to_string()],
            scratch_sandbox.effective_cwd(),
            &BTreeMap::new(),
        );
        assert!(!list_spool.status().await.unwrap().success());

        // 5. ReadOnly mode blocks writing even inside the bound workspace.
        let ro_sandbox = prepare_sandbox(&SandboxPlan {
            data_dir: data.path().to_path_buf(),
            spool_dir: crate::managed::config::managed_dir(data.path()).join("spool/task2"),
            writable_root: Some(ws.path().to_path_buf()),
            mode: SandboxMode::ReadOnly,
            allow_agent_session_dirs: false,
            shielded_read_paths: Vec::new(),
        })
        .unwrap();
        let mut ro_cmd = ro_sandbox.build_tokio_command(
            "/bin/sh",
            &[
                "-c".to_string(),
                format!("printf 'nope' > '{}'", ws.path().join("ro.txt").display()),
            ],
            ro_sandbox.effective_cwd(),
            &BTreeMap::new(),
        );
        assert!(!ro_cmd.status().await.unwrap().success());
        assert!(!ws.path().join("ro.txt").exists());
    }

    #[test]
    fn shielded_read_paths_emit_seatbelt_denies_and_bwrap_masks() {
        let shielded = PathBuf::from("/tmp/meshrix-shielded-sibling");
        let profile = build_seatbelt_profile_with_shielded(
            SandboxMode::WorkspaceWrite,
            Path::new("/tmp/meshrix-managed"),
            Path::new("/tmp/meshrix-managed/spool/t/work"),
            Path::new("/tmp/meshrix-managed/spool/t/tmp"),
            Some(Path::new("/tmp/meshrix-workspace")),
            false,
            std::slice::from_ref(&shielded),
        );
        assert!(profile.contains("(deny file-read* (subpath \"/tmp/meshrix-shielded-sibling\"))"));

        let args = build_bwrap_args_with_shielded(
            SandboxMode::WorkspaceWrite,
            Path::new("/tmp/meshrix-managed"),
            Path::new("/tmp/meshrix-managed/spool/t/work"),
            Path::new("/tmp/meshrix-managed/spool/t/tmp"),
            Some(Path::new("/tmp/meshrix-workspace")),
            false,
            std::slice::from_ref(&shielded),
        );
        let position = args
            .iter()
            .position(|arg| arg == "/tmp/meshrix-shielded-sibling")
            .expect("shielded path is masked");
        assert_eq!(args[position - 1], "--tmpfs");
    }

    #[test]
    fn shielded_home_subpaths_include_agent_memory_and_emit_seatbelt_deny() {
        assert!(SHIELDED_HOME_SUBPATHS.contains(&".agent-memory"));
        let profile = build_seatbelt_profile(
            SandboxMode::WorkspaceWrite,
            Path::new("/tmp/meshrix-managed"),
            Path::new("/tmp/meshrix-managed/spool/t/work"),
            Path::new("/tmp/meshrix-managed/spool/t/tmp"),
            None,
            true,
        );
        if let Some(home) = home_dir() {
            let expected = canonical_or_lexical(&home.join(".agent-memory"));
            assert!(
                profile.contains(&format!(
                    "(deny file-read* file-write* (subpath \"{}\"))",
                    sbpl_escape(&expected)
                )),
                "Seatbelt profile must deny reads and writes under ~/.agent-memory"
            );
        }
    }
}
