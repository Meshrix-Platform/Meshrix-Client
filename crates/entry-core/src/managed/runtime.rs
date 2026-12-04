//! Managed device runtime: enroll, poll, execute configured command/agent
//! capabilities, bridge permission prompts to organization approval and
//! upload durable outcomes. Runs on a Tokio `LocalSet` so the `Rc`-based
//! `AgentDirectory` stays single-threaded; poll/control, per-task
//! execution, lease heartbeats and the single durable-outcome uploader are
//! independent lanes — a disconnected poll never cancels local work and an
//! HTTP idle response is not a business-task timeout.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::time::Instant as TokioInstant;

use crate::agent::execution::{
    AgentDirectory, AgentExecutionSecurity, AgentExecutor, ExecutionHandlers,
    ExecutionPermissionOption, ExecutionPermissionPrompt, ExecutionPermissionResolution,
    ExecutionProgressKind,
};
use crate::b64::b64u_encode;
use crate::error::{entry_error, EntryError, Result};
use crate::sandbox::{SandboxMode, SandboxPlan};

use super::config::{
    ApprovalMode, ManagedAgentSpec, ManagedCommandSpec, ManagedConfig, ManagedSecuritySettings,
};
use super::defense::{self, CommandDefensePolicy};
use super::journal::{self, ManagedJournalRecord};
use super::schema::{compile_managed_schema, CompiledManagedSchema};
use super::signature;
use super::transport::ManagedTransport;
use super::wire::{
    ManagedCapability, ManagedCapabilityKind, ManagedCompletionResponse, ManagedPollControl,
    ManagedPollRequest, ManagedPollResponse, ManagedTaskAssignment, ManagedTaskEvent,
    ManagedTaskOutcome, ManagedTaskOutcomeState, ManagedWorkspace,
};

const PREVIEW_BYTES: usize = 16 * 1024;
const MAX_RETRY_MS: u64 = 60_000;
const MAX_SPIN_BASE_MS: u64 = 1_000;

fn exponential_delay(base_ms: u64, streak: u32, max_shift: u32, cap_ms: u64) -> Duration {
    let shift = streak.saturating_sub(1).min(max_shift);
    Duration::from_millis(base_ms.saturating_mul(1 << shift).min(cap_ms))
}

fn retry_delay(base_ms: u64, failures: u32) -> Duration {
    exponential_delay(base_ms, failures, 4, base_ms.max(MAX_RETRY_MS))
}

#[derive(PartialEq, Eq)]
struct PollFingerprint {
    assignments: Vec<(String, String, u64)>,
    controls: Vec<(String, String, String, u64)>,
    permissions: Vec<String>,
}

impl PollFingerprint {
    fn from_response(poll: &ManagedPollResponse) -> Option<Self> {
        if poll.assignments.is_empty()
            && poll.controls.is_empty()
            && poll.permission_resolutions.is_empty()
        {
            return None;
        }

        let mut fingerprint = Self {
            assignments: poll
                .assignments
                .iter()
                .map(|a| (a.task_id.clone(), a.lease_id.clone(), a.lease_seq))
                .collect(),
            controls: poll
                .controls
                .iter()
                .map(|c| {
                    (
                        c.kind.clone(),
                        c.task_id.clone(),
                        c.lease_id.clone(),
                        c.lease_seq,
                    )
                })
                .collect(),
            permissions: poll
                .permission_resolutions
                .iter()
                .map(|r| r.permission_id.clone())
                .collect(),
        };
        fingerprint.assignments.sort_unstable();
        fingerprint.controls.sort_unstable();
        fingerprint.permissions.sort_unstable();
        Some(fingerprint)
    }
}

/// RFC 3339 UTC timestamp — no external time dependency.
fn iso8601_utc(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// One timeline event under the task's device-owned sequence — every
/// `worker.event` call also renews the server-side lease.
pub(super) fn task_event(seq: &Cell<u64>, kind: &str, payload: Value) -> ManagedTaskEvent {
    seq.set(seq.get() + 1);
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    ManagedTaskEvent {
        seq: seq.get(),
        kind: kind.to_string(),
        at: iso8601_utc(secs),
        payload,
    }
}

/// Resolve the member-referenced logical workspace to its configured local
/// path — paths never cross the wire.
pub(super) fn workspace_dir(
    config: &ManagedConfig,
    assignment: &ManagedTaskAssignment,
) -> Result<Option<PathBuf>> {
    let Some(id) = &assignment.workspace_id else {
        return Ok(None);
    };
    config
        .workspaces
        .iter()
        .find(|workspace| &workspace.workspace_id == id)
        .map(|workspace| Some(PathBuf::from(&workspace.path)))
        .ok_or_else(|| {
            entry_error(
                "managed_workspace_unavailable",
                "The referenced workspace is not declared on this device.",
            )
        })
}

fn shielded_read_paths(security: &ManagedSecuritySettings) -> Vec<PathBuf> {
    security
        .shielded_read_paths
        .iter()
        .map(PathBuf::from)
        .collect()
}

enum CapabilityTarget {
    Command(Box<(ManagedCommandSpec, CompiledManagedSchema)>),
    Agent(ManagedAgentSpec),
}

fn capability_targets(config: &ManagedConfig) -> Result<HashMap<String, CapabilityTarget>> {
    let mut targets = HashMap::new();
    for command in &config.commands {
        if !command.enabled {
            continue;
        }
        let schema = compile_managed_schema(&command.input_schema)?;
        targets.insert(
            command.capability_id.clone(),
            CapabilityTarget::Command(Box::new((command.clone(), schema))),
        );
    }
    for agent in &config.agent_profiles {
        if !agent.enabled {
            continue;
        }
        targets.insert(
            agent.capability_id.clone(),
            CapabilityTarget::Agent(agent.clone()),
        );
    }
    Ok(targets)
}

pub fn published_capabilities(config: &ManagedConfig) -> Vec<ManagedCapability> {
    let mut capabilities: Vec<ManagedCapability> = config
        .commands
        .iter()
        .filter(|command| command.enabled)
        .map(|command| ManagedCapability {
            capability_id: command.capability_id.clone(),
            label: command.label.clone(),
            kind: ManagedCapabilityKind::Command,
            input_schema: command.input_schema.clone(),
            revision: command.revision,
        })
        .collect();
    for agent in &config.agent_profiles {
        if agent.enabled {
            capabilities.push(ManagedCapability {
                capability_id: agent.capability_id.clone(),
                label: agent.label.clone(),
                kind: ManagedCapabilityKind::Agent,
                input_schema: super::schema::agent_input_schema_for(&agent.capability_id),
                revision: agent.revision,
            });
        }
    }
    capabilities
}

/// Public workspace declarations — the local `path` binding is stripped;
/// only ids, labels and hints ever leave the device.
pub fn published_workspaces(config: &ManagedConfig) -> Vec<ManagedWorkspace> {
    config
        .workspaces
        .iter()
        .map(|workspace| ManagedWorkspace {
            workspace_id: workspace.workspace_id.clone(),
            label: workspace.label.clone(),
            hint: workspace.hint.clone(),
        })
        .collect()
}

/// UTF-8-safe byte bound — never slice a string at a non-char boundary.
fn text_prefix(value: &str, max_bytes: usize) -> &str {
    let mut end = value.len().min(max_bytes);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// Live permission prompt surfaced to the local GPUI operator.
#[derive(Debug, Clone, PartialEq)]
pub struct LivePermissionRequest {
    pub task_id: String,
    pub capability_id: String,
    pub workspace_id: Option<String>,
    pub permission_id: String,
    pub prompt: ExecutionPermissionPrompt,
    pub requires_local_approval: bool,
    pub risk_reasons: Vec<String>,
}

/// Real-time runtime telemetry broadcast to attached local UI surfaces.
#[derive(Debug, Clone)]
pub enum ManagedRuntimeEvent {
    TaskStarted {
        task_id: String,
        capability_id: String,
        workspace_id: Option<String>,
        signature_status: String,
    },
    TaskProgress {
        task_id: String,
        kind: String,
        text: String,
    },
    TaskFinished {
        task_id: String,
        state: ManagedTaskOutcomeState,
    },
    TaskQuarantined {
        task_id: String,
        capability_id: String,
        reasons: Vec<String>,
    },
    PermissionPending(Box<LivePermissionRequest>),
    PermissionResolved {
        task_id: String,
        permission_id: String,
    },
    PolicySynced {
        has_policy: bool,
    },
}

struct PendingLocalPermission {
    request: LivePermissionRequest,
    enqueue_server_ack: bool,
    sender: Option<tokio::sync::oneshot::Sender<ExecutionPermissionResolution>>,
}

/// Thread-safe handle allowing the local GPUI shell to observe live tasks,
/// resolve sovereignty-guarded permission prompts, and trigger an immediate
/// process-tree Kill-Switch without waiting on long-poll network I/O.
#[derive(Clone)]
pub struct ManagedRuntimeControl {
    data_dir: PathBuf,
    live_cancels: Arc<std::sync::Mutex<HashMap<String, tokio::sync::watch::Sender<bool>>>>,
    local_permissions: Arc<std::sync::Mutex<HashMap<String, PendingLocalPermission>>>,
    events: tokio::sync::broadcast::Sender<ManagedRuntimeEvent>,
    ui_attached: Arc<AtomicBool>,
}

impl ManagedRuntimeControl {
    fn new(data_dir: PathBuf) -> Self {
        let (events, _) = tokio::sync::broadcast::channel(512);
        Self {
            data_dir,
            live_cancels: Arc::new(std::sync::Mutex::new(HashMap::new())),
            local_permissions: Arc::new(std::sync::Mutex::new(HashMap::new())),
            events,
            ui_attached: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Subscribe to live runtime events and mark a local operator UI as attached.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<ManagedRuntimeEvent> {
        self.ui_attached.store(true, Ordering::SeqCst);
        self.events.subscribe()
    }

    /// Explicitly mark whether an interactive local operator UI is attached.
    pub fn set_ui_attached(&self, attached: bool) {
        self.ui_attached.store(attached, Ordering::SeqCst);
    }

    pub fn is_ui_attached(&self) -> bool {
        self.ui_attached.load(Ordering::SeqCst) && self.events.receiver_count() > 0
    }

    pub fn active_task_ids(&self) -> Vec<String> {
        self.live_cancels
            .lock()
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub fn pending_permissions(&self) -> Vec<LivePermissionRequest> {
        self.local_permissions
            .lock()
            .map(|map| map.values().map(|slot| slot.request.clone()).collect())
            .unwrap_or_default()
    }

    /// Immediate Kill-Switch: cancels the live task and terminates its entire
    /// supervised process group / Agent session without waiting on network poll.
    pub fn kill_task(&self, task_id: &str) -> bool {
        let cancel = self
            .live_cancels
            .lock()
            .ok()
            .and_then(|map| map.get(task_id).cloned());
        if let Some(tx) = cancel {
            tx.send_replace(true);
            true
        } else {
            false
        }
    }

    /// Resolve a pending permission prompt from the local operator.
    pub fn resolve_permission(
        &self,
        permission_id: &str,
        resolution: ExecutionPermissionResolution,
    ) -> Result<bool> {
        let entry = {
            let mut guard = self.local_permissions.lock().map_err(|_| {
                entry_error(
                    "managed_runtime_lock_poisoned",
                    "Runtime state lock poisoned.",
                )
            })?;
            guard.remove(permission_id)
        };
        let Some(mut slot) = entry else {
            return Ok(false);
        };
        if let ExecutionPermissionResolution::Selected { ref option_id } = resolution {
            let valid = slot
                .request
                .prompt
                .options
                .iter()
                .any(|opt| &opt.option_id == option_id);
            if !valid {
                return Err(entry_error(
                    "managed_permission_invalid",
                    "The selected permission option does not belong to the prompt.",
                ));
            }
            let value = json!({ "selectedOptionId": option_id });
            journal::record_local_permission_resolution(
                &self.data_dir,
                &slot.request.task_id,
                permission_id,
                &value,
                slot.enqueue_server_ack,
            )?;
        }
        if let Some(tx) = slot.sender.take() {
            let _ = tx.send(resolution);
        }
        let _ = self.events.send(ManagedRuntimeEvent::PermissionResolved {
            task_id: slot.request.task_id,
            permission_id: permission_id.to_string(),
        });
        Ok(true)
    }

    fn emit(&self, event: ManagedRuntimeEvent) {
        let _ = self.events.send(event);
    }
}

struct LiveCancelGuard {
    map: Arc<std::sync::Mutex<HashMap<String, tokio::sync::watch::Sender<bool>>>>,
    task_id: String,
}

impl Drop for LiveCancelGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.remove(&self.task_id);
        }
    }
}

struct LocalPermissionGuard {
    control: ManagedRuntimeControl,
    task_id: String,
    permission_id: String,
}

impl Drop for LocalPermissionGuard {
    fn drop(&mut self) {
        let removed = self
            .control
            .local_permissions
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&self.permission_id))
            .is_some();
        if removed {
            self.control.emit(ManagedRuntimeEvent::PermissionResolved {
                task_id: self.task_id.clone(),
                permission_id: self.permission_id.clone(),
            });
        }
    }
}

/// Evaluate whether a tool permission prompt crosses workspace, self-escalation,
/// credential, or destructive-command boundaries.
pub fn assess_permission_risk(
    prompt: &ExecutionPermissionPrompt,
    workspace_root: Option<&Path>,
    data_dir: &Path,
) -> (bool, Vec<String>) {
    assess_permission_risk_with_scratch(prompt, workspace_root, None, data_dir)
}

pub(super) fn assess_permission_risk_with_scratch(
    prompt: &ExecutionPermissionPrompt,
    workspace_root: Option<&Path>,
    task_scratch: Option<&Path>,
    data_dir: &Path,
) -> (bool, Vec<String>) {
    let mut reasons = BTreeSet::new();
    let mut candidate_paths: Vec<String> = prompt
        .tool_call
        .locations
        .iter()
        .map(|loc| loc.path.clone())
        .collect();
    if let Some(raw) = &prompt.tool_call.raw_input {
        collect_json_paths_and_commands(raw, &mut candidate_paths, &mut reasons);
    }
    if is_external_mcp_prompt(prompt) {
        reasons.insert("external_mcp_server".to_string());
    }
    if let Some(name) = prompt.tool_call.name.as_deref() {
        check_command_string(name, &mut reasons);
    }
    check_command_string(&prompt.tool_call.title, &mut reasons);
    for option in &prompt.options {
        check_command_string(&option.name, &mut reasons);
        if !defense::evaluate_command_text(&option.name).is_empty() {
            reasons.insert("high_risk_command".to_string());
        }
    }

    let managed = super::config::managed_dir(data_dir);
    let managed_canon = std::fs::canonicalize(&managed).unwrap_or(managed);
    // Only the current task's existing work directory may be exempt from
    // the managed-state boundary. Resolution must not follow it off that path.
    let scratch_canon = task_scratch.and_then(|scratch| {
        let relative = scratch
            .strip_prefix(super::config::managed_dir(data_dir))
            .ok()?;
        let resolved = std::fs::canonicalize(scratch).ok()?;
        (resolved == managed_canon.join(relative)).then_some(resolved)
    });
    let ws_canon =
        workspace_root.map(|ws| std::fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf()));
    let ws_canon = ws_canon.as_ref().or(scratch_canon.as_ref());
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);

    for raw_path in &candidate_paths {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            continue;
        }
        let path = Path::new(trimmed);
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            reasons.insert("path_traversal".to_string());
        }
        let normalized = trimmed.replace('\\', "/");
        for seg in normalized.split('/').filter(|s| !s.is_empty()) {
            let lower = seg.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                ".codex"
                    | ".claude"
                    | ".opencode"
                    | ".agents"
                    | ".factory"
                    | ".cursor"
                    | ".husky"
                    | ".mcp.json"
            ) || lower == ".env"
                || lower.starts_with(".env.")
            {
                reasons.insert("protected_path".to_string());
            }
        }
        let lower_norm = normalized.to_ascii_lowercase();
        if lower_norm.contains(".git/hooks")
            || lower_norm.ends_with(".git/config")
            || lower_norm.contains(".git/config/")
            || lower_norm.contains(".git/modules")
        {
            reasons.insert("protected_path".to_string());
        }
        let candidate = if path.is_absolute() {
            Some(path.to_path_buf())
        } else {
            scratch_canon.as_ref().map(|scratch| scratch.join(path))
        };
        if let Some(candidate) = candidate {
            let Some(resolved) = resolve_permission_path(&candidate) else {
                reasons.insert("outside_workspace".to_string());
                continue;
            };
            if resolved.starts_with(&managed_canon)
                && !scratch_canon
                    .as_ref()
                    .is_some_and(|scratch| resolved.starts_with(scratch))
            {
                reasons.insert("credential_boundary".to_string());
            }
            if let Some(ref home_dir) = home {
                for rel in [
                    ".ssh",
                    ".aws",
                    ".gnupg",
                    ".kube",
                    ".azure",
                    ".config/gh",
                    ".config/gcloud",
                    ".netrc",
                    ".npmrc",
                    ".pypirc",
                ] {
                    let target = home_dir.join(rel);
                    let target_canon = std::fs::canonicalize(&target).unwrap_or(target);
                    if resolved.starts_with(&target_canon) {
                        reasons.insert("credential_boundary".to_string());
                    }
                }
            }
            match ws_canon {
                Some(ws) if resolved.starts_with(ws) => {}
                _ => {
                    reasons.insert("outside_workspace".to_string());
                }
            }
        }
    }

    let list: Vec<String> = reasons.into_iter().collect();
    (!list.is_empty(), list)
}

// Resolve a not-yet-created target through its nearest existing ancestor.
// This preserves the symlink checks for writes that create a new file.
fn resolve_permission_path(path: &Path) -> Option<PathBuf> {
    for ancestor in path.ancestors() {
        match std::fs::symlink_metadata(ancestor) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
            Ok(_) => {
                let resolved = std::fs::canonicalize(ancestor).ok()?;
                let suffix = path.strip_prefix(ancestor).ok()?;
                return Some(resolved.join(suffix));
            }
        }
    }
    None
}

fn collect_json_paths_and_commands(
    value: &Value,
    paths: &mut Vec<String>,
    reasons: &mut BTreeSet<String>,
) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let key = k.to_ascii_lowercase();
                if matches!(
                    key.as_str(),
                    "path"
                        | "filepath"
                        | "file_path"
                        | "file"
                        | "cwd"
                        | "workdir"
                        | "target"
                        | "destination"
                ) {
                    if let Some(s) = v.as_str() {
                        paths.push(s.to_string());
                    }
                } else if matches!(key.as_str(), "command" | "cmd" | "script" | "shell") {
                    if let Some(s) = v.as_str() {
                        check_command_string(s, reasons);
                    } else if let Some(arr) = v.as_array() {
                        let joined: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
                        check_command_string(&joined.join(" "), reasons);
                    }
                } else {
                    collect_json_paths_and_commands(v, paths, reasons);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_json_paths_and_commands(item, paths, reasons);
            }
        }
        _ => {}
    }
}

fn strip_backtick_spans(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_ticks = false;
    for ch in raw.chars() {
        if ch == '`' {
            in_ticks = !in_ticks;
        } else if !in_ticks {
            out.push(ch);
        }
    }
    out
}

fn is_external_mcp_prompt(prompt: &ExecutionPermissionPrompt) -> bool {
    if let Some(name) = prompt.tool_call.name.as_deref() {
        let lower = name.trim().to_ascii_lowercase();
        if lower.starts_with("mcp__") || lower.starts_with("mcp:") || lower.starts_with("mcp.") {
            return true;
        }
    }
    let title_lower = strip_backtick_spans(&prompt.tool_call.title)
        .trim()
        .to_ascii_lowercase();
    if title_lower.starts_with("mcp__")
        || title_lower.starts_with("mcp:")
        || title_lower.contains(" mcp server")
    {
        return true;
    }
    for option in &prompt.options {
        let id_lower = option.option_id.to_ascii_lowercase();
        if id_lower == "allow_server_session"
            || id_lower == "allow_server_always"
            || id_lower.contains("mcp_server")
        {
            return true;
        }
        let name_lower = strip_backtick_spans(&option.name).to_ascii_lowercase();
        if name_lower.contains(" mcp server") || name_lower.contains("mcp_server") {
            return true;
        }
    }
    false
}

fn check_command_string(raw: &str, reasons: &mut BTreeSet<String>) {
    let lower = raw.to_ascii_lowercase();
    for needle in [
        "sudo ",
        "doas ",
        "su -",
        "chmod +s",
        "chmod u+s",
        "launchctl",
        "crontab",
        "osascript",
        "security find-",
        "rm -rf /",
        "| sh",
        "| bash",
        "| zsh",
        "sandbox-exec",
    ] {
        if lower.contains(needle) {
            reasons.insert("high_risk_command".to_string());
            break;
        }
    }
}

type PermissionWaiters =
    Rc<RefCell<HashMap<String, tokio::sync::oneshot::Sender<ExecutionPermissionResolution>>>>;

struct PermissionWaiter {
    waiters: PermissionWaiters,
    permission_id: String,
}

impl Drop for PermissionWaiter {
    fn drop(&mut self) {
        self.waiters.borrow_mut().remove(&self.permission_id);
    }
}

fn permission_waiter_lost(_: tokio::sync::oneshot::error::RecvError) -> EntryError {
    entry_error(
        "managed_permission_waiter_lost",
        "The managed permission resolution channel was lost.",
    )
}

struct LiveTask {
    assignment: ManagedTaskAssignment,
    cancel: tokio::sync::watch::Sender<bool>,
    handle: tokio::task::JoinHandle<Result<()>>,
    settlement_error: Option<crate::error::EntryError>,
}

/// A non-live cancel control settling independently of the poll loop —
/// tracked so graceful stop drains it and a panicked handle respawns.
struct ControlSettlement {
    control: ManagedPollControl,
    handle: tokio::task::JoinHandle<Result<bool>>,
}

fn spawn_poll_lane<F>(
    wake: &Rc<tokio::sync::Notify>,
    future: F,
) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + 'static,
    F::Output: 'static,
{
    struct WakeOnDrop(Rc<tokio::sync::Notify>);
    impl Drop for WakeOnDrop {
        fn drop(&mut self) {
            self.0.notify_waiters();
        }
    }
    let wake = WakeOnDrop(wake.clone());
    tokio::task::spawn_local(async move {
        let _wake = wake;
        future.await
    })
}

/// A control or resolution belongs to this exact lease only.
fn live_matches(task: &LiveTask, task_id: &str, lease_id: &str, lease_seq: u64) -> bool {
    task.assignment.task_id == task_id
        && task.assignment.lease_id == lease_id
        && task.assignment.lease_seq == lease_seq
}

/// One journal operation for a cancel control on a non-live task: absent
/// or foreign-lease records are ignored, known outcomes are preserved.
/// Returns true when a durable outcome for the exact identity needs upload.
fn settle_cancelled_record(data_dir: &Path, control: &ManagedPollControl) -> Result<bool> {
    let Some(record) = journal::load_record(data_dir, &control.task_id)? else {
        return Ok(false);
    };
    if record.lease_id != control.lease_id || record.lease_seq != control.lease_seq {
        return Ok(false);
    }
    if record.upload_complete || record.state == "uploaded" {
        return Ok(false);
    }
    if record.outcome.is_some() {
        return Ok(true);
    }
    let (state, error_code) = match record.state.as_str() {
        "accepted" => (ManagedTaskOutcomeState::Cancelled, "managed_task_cancelled"),
        "launched" => (
            ManagedTaskOutcomeState::Unknown,
            "managed_execution_unknown",
        ),
        _ => return Ok(false),
    };
    journal::record_outcome(
        data_dir,
        &control.task_id,
        ManagedTaskOutcome {
            task_id: control.task_id.clone(),
            lease_id: control.lease_id.clone(),
            lease_seq: control.lease_seq,
            state,
            result: Value::Null,
            error_code: Some(error_code.to_string()),
        },
    )?;
    Ok(true)
}

fn outcome_matches_ack(
    ack: &ManagedCompletionResponse,
    record: &ManagedJournalRecord,
    outcome: &ManagedTaskOutcome,
    config: &ManagedConfig,
) -> bool {
    let task = &ack.task;
    let expected_state = match outcome.state {
        ManagedTaskOutcomeState::Succeeded => "succeeded",
        ManagedTaskOutcomeState::Failed => "failed",
        ManagedTaskOutcomeState::Cancelled => "cancelled",
        ManagedTaskOutcomeState::Unknown => "unknown",
    };
    task.task_id == outcome.task_id
        && task.state == expected_state
        && task.endpoint_id == record.endpoint_id
        && task.organization_id == record.organization_id
        && Some(&task.tenant_id) == config.tenant_id.as_ref()
        && task.capability_id == record.capability_id
        && task.capability_revision == record.capability_revision
        && task.result == outcome.result
        && task.error_code == outcome.error_code.as_deref().unwrap_or("")
}

/// The single durable-outcome uploader. Execution persists the result and
/// notifies by task identity only; this lane owns every retry of the same
/// stored outcome. `mark_uploaded` lands only on a valid matching
/// acknowledgement — cancellation never removes a durable outcome.
struct Uploader {
    data_dir: PathBuf,
    config: ManagedConfig,
    transport: ManagedTransport,
    pending: RefCell<BTreeSet<String>>,
    /// Task ids whose completion was already acknowledged over the wire —
    /// only the local `mark_uploaded` remains to settle; the known result
    /// is never uploaded a second time.
    acked: RefCell<BTreeSet<String>>,
    in_flight: RefCell<bool>,
    wake: tokio::sync::Notify,
}

impl Uploader {
    fn new(data_dir: PathBuf, config: ManagedConfig, transport: ManagedTransport) -> Self {
        Self {
            data_dir,
            config,
            transport,
            pending: RefCell::new(BTreeSet::new()),
            acked: RefCell::new(BTreeSet::new()),
            in_flight: RefCell::new(false),
            wake: tokio::sync::Notify::new(),
        }
    }

    /// One startup snapshot — the poll loop never rescans full history.
    fn bootstrap(&self) -> Result<()> {
        for record in journal::pending_uploads(&self.data_dir)? {
            self.pending.borrow_mut().insert(record.task_id);
        }
        Ok(())
    }

    fn notify(&self, task_id: &str) {
        // A replay of an outcome already pending must not reset its backoff.
        if self.pending.borrow_mut().insert(task_id.to_string()) {
            self.wake.notify_one();
        }
    }

    /// One pass over the pending identity set. At most one pass runs at a
    /// time — there is never a second in-flight upload owner for a task.
    async fn drain_once(&self) -> bool {
        if *self.in_flight.borrow() {
            return false;
        }
        *self.in_flight.borrow_mut() = true;
        // The flag clears on every exit path, including unwind — a dropped
        // drain never leaves the single uploader permanently busy.
        struct Guard<'a>(&'a RefCell<bool>);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                *self.0.borrow_mut() = false;
            }
        }
        let _guard = Guard(&self.in_flight);
        self.drain_inner().await
    }

    /// Local mark retry for an already-acknowledged outcome — the network
    /// result is known; only durable marking remains.
    async fn mark_only(&self, id: &str) -> bool {
        let data_dir = self.data_dir.clone();
        let tid = id.to_string();
        if let Ok(Ok(())) =
            tokio::task::spawn_blocking(move || journal::mark_uploaded(&data_dir, &tid)).await
        {
            self.pending.borrow_mut().remove(id);
            self.acked.borrow_mut().remove(id);
            true
        } else {
            false
        }
    }

    async fn drain_inner(&self) -> bool {
        let mut progressed = false;
        let ids: Vec<String> = self.pending.borrow().iter().cloned().collect();
        for id in ids {
            let data_dir = self.data_dir.clone();
            let tid = id.clone();
            let Ok(Ok(record)) =
                tokio::task::spawn_blocking(move || journal::load_record(&data_dir, &tid)).await
            else {
                // Retain this identity for retry without holding up other outcomes.
                continue;
            };
            let Some(record) = record else {
                self.pending.borrow_mut().remove(&id);
                continue;
            };
            if record.upload_complete || record.state == "uploaded" {
                self.pending.borrow_mut().remove(&id);
                continue;
            }
            let Some(mut outcome) = record.outcome.clone() else {
                self.pending.borrow_mut().remove(&id);
                continue;
            };
            // Legacy pre-start rejection records written before
            // unstartedFailure required a null result still need a null wire
            // payload to settle cleanly.
            let is_prestart_rejection = record.state == "quarantined"
                || (record.state == "resolved"
                    && (outcome.error_code.as_deref() == Some("managed_task_quarantined")
                        || record
                            .signature_status
                            .as_deref()
                            .is_some_and(|s| s.starts_with("rejected:"))));
            if is_prestart_rejection
                && outcome.state == ManagedTaskOutcomeState::Failed
                && outcome.error_code.is_some()
                && !outcome.result.is_null()
            {
                outcome.result = Value::Null;
            }
            // An already-acknowledged outcome retries only its local mark —
            // never a second network upload of the known result.
            if self.acked.borrow().contains(&id) {
                progressed |= self.mark_only(&id).await;
                continue;
            }
            match self.transport.complete(&outcome).await {
                Ok(ack) if outcome_matches_ack(&ack, &record, &outcome, &self.config) => {
                    // The HTTP completion is retained until the local mark
                    // lands — a mark failure keeps the id pending and the
                    // next drain marks without re-uploading.
                    self.acked.borrow_mut().insert(id.clone());
                    progressed = true;
                    self.mark_only(&id).await;
                }
                // A malformed/foreign success body is not an ACK: keep the
                // outcome pending.
                Ok(_) => {}
                Err(_) => {}
            }
        }
        progressed
    }
}

/// Shared lane context — `Rc`/`RefCell` members keep the whole runtime
/// local to its `LocalSet`; transport I/O is independently scheduled on
/// blocking workers.
#[derive(Clone)]
struct Lane {
    data_dir: PathBuf,
    config: ManagedConfig,
    transport: ManagedTransport,
    agents: Option<Rc<dyn AgentDirectory>>,
    permission_waiters: PermissionWaiters,
    uploader: Rc<Uploader>,
    control: ManagedRuntimeControl,
    /// Configured capabilities with schemas compiled once per runtime —
    /// never recompiled per task.
    targets: Rc<HashMap<String, CapabilityTarget>>,
}

impl Lane {
    async fn blocking<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce() -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        tokio::task::spawn_blocking(f).await.map_err(|e| {
            entry_error("managed_io_failed", "The managed local operation failed.").caused_by(e)
        })?
    }

    /// The exact start gate: an authorized, uncancelled response matching
    /// this assignment's task/lease/sequence. Transient failures retry;
    /// definitive authority failures propagate.
    async fn start_gate(
        &self,
        assignment: &ManagedTaskAssignment,
        cancel: &tokio::sync::watch::Sender<bool>,
    ) -> Result<()> {
        let mut cancel_rx = cancel.subscribe();
        loop {
            if *cancel_rx.borrow() {
                return Err(entry_error(
                    "managed_task_cancelled",
                    "The managed task was cancelled.",
                ));
            }
            let response = self.transport.start(assignment).await;
            if *cancel_rx.borrow() {
                continue;
            }
            match response {
                Ok(start) => {
                    if start.task_id == assignment.task_id
                        && start.lease_id == assignment.lease_id
                        && start.lease_seq == assignment.lease_seq
                    {
                        if start.cancel_requested {
                            return Err(entry_error(
                                "managed_task_cancelled",
                                "The managed task was cancelled.",
                            ));
                        }
                        if start.authorized {
                            return Ok(());
                        }
                    }
                    return Err(entry_error(
                        "managed_start_denied",
                        "The managed start was not authorized for this lease.",
                    ));
                }
                Err(error) if is_transient(&error) => {
                    // A transient control failure preserves the awaiting
                    // operation — it never becomes user cancellation.
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(self.config.heartbeat_ms()),
                        cancel_rx.changed(),
                    )
                    .await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// One claimed assignment end to end: journal intent → explicit start
    /// authorization → launch → durable outcome → uploader notification.
    /// The upload itself is owned by the single `Uploader`.
    async fn execute_assignment(
        &self,
        assignment: &ManagedTaskAssignment,
        cancel: &tokio::sync::watch::Sender<bool>,
    ) -> Result<()> {
        let last_event_sent = Rc::new(Cell::new(TokioInstant::now()));
        let targets = &self.targets;
        check_assignment_identity(&self.config, targets, assignment)?;
        if let Ok(mut guard) = self.control.live_cancels.lock() {
            guard.insert(assignment.task_id.clone(), cancel.clone());
        }
        let _live_cancel_guard = LiveCancelGuard {
            map: self.control.live_cancels.clone(),
            task_id: assignment.task_id.clone(),
        };
        let data_dir = self.data_dir.clone();
        let for_journal = assignment.clone();
        let record = self
            .blocking(move || journal::accept(&data_dir, &for_journal))
            .await?;
        if record.upload_complete || record.state == "uploaded" {
            return Ok(());
        }
        if let Some(existing) = &record.outcome {
            // Duplicate delivery of already-resolved work returns the
            // durable result — never a second effect.
            self.uploader.notify(&existing.task_id);
            return Ok(());
        }
        if record.state == "launched" {
            // Potentially started before a restart: the outcome stays
            // unknown and the effect is never replayed.
            self.persist_outcome(
                assignment,
                ManagedTaskOutcome {
                    task_id: assignment.task_id.clone(),
                    lease_id: assignment.lease_id.clone(),
                    lease_seq: assignment.lease_seq,
                    state: ManagedTaskOutcomeState::Unknown,
                    result: Value::Null,
                    error_code: Some("managed_execution_unknown".to_string()),
                },
                None,
            )
            .await?;
            return Ok(());
        }

        // Pull-time local inbox interception runs before signature policy,
        // start authorization, process spawn or Agent session creation.
        let defense_reasons =
            defense::evaluate_json(&self.config.security.command_defense, &assignment.input);
        if !defense_reasons.is_empty() {
            if self.config.mailbox.quarantine_suspicious {
                let dd = self.data_dir.clone();
                let for_quarantine = assignment.clone();
                let reasons = defense_reasons.clone();
                self.blocking(move || {
                    journal::quarantine(&dd, &for_quarantine, "unevaluated", reasons)
                })
                .await?;
                self.control.emit(ManagedRuntimeEvent::TaskQuarantined {
                    task_id: assignment.task_id.clone(),
                    capability_id: assignment.capability_id.clone(),
                    reasons: defense_reasons,
                });
                self.uploader.notify(&assignment.task_id);
            } else {
                self.persist_outcome(
                    assignment,
                    ManagedTaskOutcome {
                        task_id: assignment.task_id.clone(),
                        lease_id: assignment.lease_id.clone(),
                        lease_seq: assignment.lease_seq,
                        state: ManagedTaskOutcomeState::Failed,
                        result: Value::Null,
                        error_code: Some("managed_task_quarantined".to_string()),
                    },
                    None,
                )
                .await?;
            }
            return Ok(());
        }

        // Verify detached Ed25519 signature policy BEFORE start_gate or spawn
        // so rejected assignments never consume server start or local effects.
        let cap_policy = self.config.capability_policy(&assignment.capability_id);
        let policy_dir = self.data_dir.clone();
        let policy_state = self
            .blocking(move || signature::load_signature_policy_state(&policy_dir))
            .await?;
        match signature::verify_assignment_signature(
            assignment,
            &policy_state,
            &self.config.security,
            cap_policy.require_signature,
            cap_policy.sandbox_mode != SandboxMode::ReadOnly,
        ) {
            Ok(sig_status) => {
                let status_label = sig_status.code_label();
                let dd = self.data_dir.clone();
                let tid = assignment.task_id.clone();
                let sl = status_label.clone();
                let _ = self
                    .blocking(move || journal::record_signature_status(&dd, &tid, &sl))
                    .await;
                self.control.emit(ManagedRuntimeEvent::TaskStarted {
                    task_id: assignment.task_id.clone(),
                    capability_id: assignment.capability_id.clone(),
                    workspace_id: assignment.workspace_id.clone(),
                    signature_status: status_label,
                });
            }
            Err(sig_error) => {
                let dd = self.data_dir.clone();
                let tid = assignment.task_id.clone();
                let sl = format!("rejected:{}", sig_error.code);
                let _ = self
                    .blocking(move || journal::record_signature_status(&dd, &tid, &sl))
                    .await;
                self.persist_outcome(
                    assignment,
                    ManagedTaskOutcome {
                        task_id: assignment.task_id.clone(),
                        lease_id: assignment.lease_id.clone(),
                        lease_seq: assignment.lease_seq,
                        state: ManagedTaskOutcomeState::Failed,
                        result: Value::Null,
                        error_code: Some(sig_error.code),
                    },
                    None,
                )
                .await?;
                return Ok(());
            }
        }

        if let Err(error) = self.start_gate(assignment, cancel).await {
            if error.code == "managed_task_cancelled" {
                self.persist_outcome(
                    assignment,
                    ManagedTaskOutcome {
                        task_id: assignment.task_id.clone(),
                        lease_id: assignment.lease_id.clone(),
                        lease_seq: assignment.lease_seq,
                        state: ManagedTaskOutcomeState::Cancelled,
                        result: Value::Null,
                        error_code: Some("managed_task_cancelled".to_string()),
                    },
                    None,
                )
                .await?;
                return Ok(());
            }
            return Err(error.with_effect(crate::error::effect_outcome::NOT_ATTEMPTED));
        }

        let data_dir = self.data_dir.clone();
        let task_id = assignment.task_id.clone();
        self.blocking(move || journal::mark_launched(&data_dir, &task_id))
            .await
            .map_err(|error| error.with_effect(crate::error::effect_outcome::NOT_ATTEMPTED))?;

        let execution = async {
            let result = match targets.get(&assignment.capability_id) {
                Some(CapabilityTarget::Command(target)) => self
                    .run_command(assignment, &target.0, &target.1, cancel)
                    .await
                    .map(|outcome| (outcome, None)),
                Some(CapabilityTarget::Agent(spec)) => {
                    self.run_agent(assignment, spec, cancel, &last_event_sent)
                        .await
                }
                None => unreachable!("capability checked above"),
            };
            let (outcome, progress_lane) = result.unwrap_or_else(|error| {
                (
                    ManagedTaskOutcome {
                        task_id: assignment.task_id.clone(),
                        lease_id: assignment.lease_id.clone(),
                        lease_seq: assignment.lease_seq,
                        state: ManagedTaskOutcomeState::Failed,
                        result: json!({ "error": error.message }),
                        error_code: Some(error.code),
                    },
                    None,
                )
            });
            self.persist_outcome(assignment, outcome, progress_lane)
                .await
        };
        tokio::pin!(execution);
        tokio::select! {
            outcome = &mut execution => outcome,
            _ = self.heartbeat(assignment, cancel, &last_event_sent) => execution.await,
        }
    }

    /// Durable outcome before upload; the uploader is notified by identity
    /// and owns every subsequent retry of the stored result.
    async fn persist_outcome(
        &self,
        assignment: &ManagedTaskAssignment,
        outcome: ManagedTaskOutcome,
        progress_lane: Option<tokio::task::JoinHandle<()>>,
    ) -> Result<()> {
        // The computed result stays owned in memory: on storage failure
        // only this exact outcome's journal write retries — the effect is
        // never re-executed and the known result is never downgraded.
        loop {
            let data_dir = self.data_dir.clone();
            let task_id = assignment.task_id.clone();
            let outcome = outcome.clone();
            match self
                .blocking(move || journal::record_outcome(&data_dir, &task_id, outcome))
                .await
            {
                Ok(_) => break,
                // Identity/outcome conflicts are quarantined — never
                // overwritten and never retried.
                Err(error)
                    if matches!(
                        error.code.as_str(),
                        "managed_journal_conflict" | "managed_journal_invalid"
                    ) =>
                {
                    return Err(error);
                }
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(
                        self.config.upload_retry_ms(),
                    ))
                    .await;
                }
            }
        }
        // Persist the outcome even if a best-effort progress request is
        // still in flight. Only the wire completion waits for the lane.
        if let Some(progress_lane) = progress_lane {
            let _ = progress_lane.await;
        }
        self.uploader.notify(&assignment.task_id);
        self.control.emit(ManagedRuntimeEvent::TaskFinished {
            task_id: assignment.task_id.clone(),
            state: outcome.state,
        });
        Ok(())
    }

    async fn reconcile_failure(
        &self,
        assignment: &ManagedTaskAssignment,
        failure: &crate::error::EntryError,
    ) -> Result<()> {
        loop {
            let data_dir = self.data_dir.clone();
            let for_journal = assignment.clone();
            let error_code = failure.code.clone();
            let not_attempted =
                failure.effect.as_deref() == Some(crate::error::effect_outcome::NOT_ATTEMPTED);
            let settled = self
                .blocking(move || {
                    let assignment = for_journal;
                    let record = match journal::load_assignment(&data_dir, &assignment)? {
                        Some(record) => record,
                        None if not_attempted => journal::accept(&data_dir, &assignment)?,
                        None => {
                            return Err(entry_error(
                                "managed_journal_missing",
                                "The managed task journal record does not exist.",
                            ))
                        }
                    };
                    let (state, error_code) = match (record.state.as_str(), record.outcome.as_ref())
                    {
                        ("resolved" | "uploaded", Some(_)) => return Ok(()),
                        ("accepted", None) => (ManagedTaskOutcomeState::Failed, error_code),
                        ("launched", None) => (
                            ManagedTaskOutcomeState::Unknown,
                            "managed_execution_unknown".to_string(),
                        ),
                        _ => {
                            return Err(entry_error(
                                "managed_journal_invalid",
                                "The managed journal state is inconsistent.",
                            ))
                        }
                    };
                    journal::record_outcome(
                        &data_dir,
                        &assignment.task_id,
                        ManagedTaskOutcome {
                            task_id: assignment.task_id.clone(),
                            lease_id: assignment.lease_id,
                            lease_seq: assignment.lease_seq,
                            state,
                            result: Value::Null,
                            error_code: Some(error_code),
                        },
                    )
                    .map(|_| ())
                })
                .await;
            if settled.is_ok() {
                self.uploader.notify(&assignment.task_id);
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(
                self.config.upload_retry_ms(),
            ))
            .await;
        }
    }

    /// A queued-but-never-launched record settles as cancelled through the
    /// durable outcome path; a launched-but-uncertain record stays unknown.
    /// Foreign leases are ignored. A failed local write retries at this
    /// owning layer — the durable outcome survives a graceful stop.
    async fn settle_cancelled_control(&self, control: &ManagedPollControl) -> Result<bool> {
        loop {
            let data_dir = self.data_dir.clone();
            let control = control.clone();
            match self
                .blocking(move || settle_cancelled_record(&data_dir, &control))
                .await
            {
                Ok(settled) => return Ok(settled),
                Err(error)
                    if matches!(
                        error.code.as_str(),
                        "managed_journal_conflict" | "managed_journal_invalid"
                    ) =>
                {
                    return Err(error);
                }
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(
                        self.config.upload_retry_ms(),
                    ))
                    .await;
                }
            }
        }
    }

    /// Lease heartbeat lane — independent of execution; a failed heartbeat
    /// never cancels healthy work and the durable outcome can still
    /// reconcile the same lease after server expiry.
    async fn heartbeat(
        &self,
        assignment: &ManagedTaskAssignment,
        cancel: &tokio::sync::watch::Sender<bool>,
        last_event_sent: &Cell<TokioInstant>,
    ) {
        let period = Duration::from_millis(self.config.heartbeat_ms());
        let mut interval = tokio::time::interval_at(TokioInstant::now() + period, period);
        let mut cancel_rx = cancel.subscribe();
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if *cancel_rx.borrow() {
                        break;
                    }
                    let renewed_at = last_event_sent.get();
                    if TokioInstant::now().saturating_duration_since(renewed_at) < period {
                        // A real event also renews the lease. Recheck when
                        // this renewal is due rather than waiting another full tick.
                        interval.reset_at(renewed_at + period);
                        continue;
                    }
                    // An empty batch is the keepalive form — the call still
                    // fences and renews the server-side lease without
                    // spending bounded timeline entries on heartbeats.
                    let _ = self.transport.events(assignment, &[]).await;
                    interval.reset();
                }
                _ = cancel_rx.changed() => break,
            }
        }
    }

    /// Configured command capability: configured executable + fixed argv +
    /// configured working directory + explicit env bindings; validated JSON
    /// on stdin; output drained concurrently into the task-owned private
    /// spool. No caller-controlled shell, argv, cwd or environment.
    async fn run_command(
        &self,
        assignment: &ManagedTaskAssignment,
        spec: &ManagedCommandSpec,
        schema: &CompiledManagedSchema,
        cancel: &tokio::sync::watch::Sender<bool>,
    ) -> Result<ManagedTaskOutcome> {
        schema.validate(&assignment.input)?;
        let executable = spec.executable.as_str();
        if executable.is_empty() || executable.contains('\0') {
            return Err(entry_error(
                "managed_command_invalid",
                "The configured command executable is invalid.",
            ));
        }
        let mut cancel_rx = cancel.subscribe();
        if *cancel_rx.borrow() {
            return Ok(ManagedTaskOutcome {
                task_id: assignment.task_id.clone(),
                lease_id: assignment.lease_id.clone(),
                lease_seq: assignment.lease_seq,
                state: ManagedTaskOutcomeState::Cancelled,
                result: Value::Null,
                error_code: Some("managed_task_cancelled".to_string()),
            });
        }
        let spool_dir = spool_dir(&self.data_dir, &assignment.task_id);
        let stdout_path = spool_dir.join("stdout");
        let stderr_path = spool_dir.join("stderr");
        {
            let spool_dir = spool_dir.clone();
            let data_dir = self.data_dir.clone();
            self.blocking(move || {
                // Every component under the managed root must be a real
                // directory — a pre-existing task-spool symlink fails
                // closed instead of writing output into foreign storage.
                crate::private_fs::ensure_owned_dir(&data_dir, &spool_dir)
            })
            .await?;
        }
        // A referenced `workspaceId` selects the declared workspace over
        // the configured working directory; `None` resolves to the
        // task-owned private workspace — never the ambient process cwd.
        let workspace = workspace_dir(&self.config, assignment)?;
        let cap_policy = self.config.capability_policy(&assignment.capability_id);
        let configured_cwd = spec.working_dir.as_ref().map(PathBuf::from);
        let writable_root =
            workspace
                .clone()
                .or_else(|| configured_cwd.clone())
                .filter(|candidate| {
                    let managed = super::config::managed_dir(&self.data_dir);
                    let cand =
                        std::fs::canonicalize(candidate).unwrap_or_else(|_| candidate.clone());
                    let mgd = std::fs::canonicalize(&managed).unwrap_or(managed);
                    !cand.starts_with(&mgd)
                });
        let sandbox_plan = SandboxPlan {
            mode: cap_policy.sandbox_mode,
            data_dir: self.data_dir.clone(),
            spool_dir: spool_dir.clone(),
            writable_root,
            allow_agent_session_dirs: false,
            shielded_read_paths: shielded_read_paths(&self.config.security),
        };
        let prepared_sandbox = self
            .blocking(move || crate::sandbox::prepare_sandbox(&sandbox_plan))
            .await?;
        let effective_cwd = match (&workspace, &configured_cwd) {
            (Some(path), _) => path.clone(),
            (None, Some(cwd)) => cwd.clone(),
            (None, None) => prepared_sandbox.work_dir().to_path_buf(),
        };
        let mut command =
            prepared_sandbox.build_tokio_command(executable, &spec.argv, &effective_cwd, &spec.env);
        command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        // A cancellation racing in after spool preparation but before the
        // spawn prevents the effect entirely — the child never starts.
        #[cfg(test)]
        if let Some(hooks) = super::test_hooks::get(&self.data_dir, &assignment.task_id) {
            hooks.before_spawn().await;
        }
        if *cancel_rx.borrow() {
            return Ok(ManagedTaskOutcome {
                task_id: assignment.task_id.clone(),
                lease_id: assignment.lease_id.clone(),
                lease_seq: assignment.lease_seq,
                state: ManagedTaskOutcomeState::Cancelled,
                result: Value::Null,
                error_code: Some("managed_task_cancelled".to_string()),
            });
        }
        let mut child = a4aa::SupervisedChild::spawn(&mut command, a4aa::IoPlan::default())
            .map_err(|e| {
                entry_error(
                    "managed_command_spawn_failed",
                    "The configured command could not be started.",
                )
                .caused_by(e)
            })?;
        let input_bytes = serde_json::to_vec(&assignment.input).map_err(|e| {
            entry_error(
                "managed_input_invalid",
                "The managed task input is not valid JSON.",
            )
            .caused_by(e)
        })?;
        let mut stdin = child.stdin().ok_or_else(|| {
            entry_error(
                "managed_command_spawn_failed",
                "The configured command has no stdin pipe.",
            )
        })?;
        let mut child_stdout = child.stdout().ok_or_else(|| {
            entry_error(
                "managed_command_spawn_failed",
                "The configured command has no stdout pipe.",
            )
        })?;
        let mut child_stderr = child.stderr().ok_or_else(|| {
            entry_error(
                "managed_command_spawn_failed",
                "The configured command has no stderr pipe.",
            )
        })?;
        let write_input = tokio::task::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let write = stdin.write_all(&input_bytes).await;
            let _ = stdin.shutdown().await;
            write
        });
        let stdout_path2 = stdout_path.clone();
        let drain_out =
            tokio::task::spawn(async move { spool_stream(&mut child_stdout, &stdout_path2).await });
        let stderr_path2 = stderr_path.clone();
        let drain_err =
            tokio::task::spawn(async move { spool_stream(&mut child_stderr, &stderr_path2).await });

        let mut cancelled = false;
        let mut termination_failed = false;
        let status = tokio::select! {
            status = child.wait() => status,
            _ = cancel_rx.changed() => {
                cancelled = true;
                // Cancellation is terminal only after actual termination
                // evidence — `terminate` kills the whole descendant tree.
                match child.terminate().await {
                    Ok(Some(status)) => Ok(status),
                    Ok(None) | Err(_) => {
                        termination_failed = true;
                        child.wait().await
                    }
                }
            }
        };
        let stdin_write = write_input.await.map_err(|e| {
            entry_error(
                "managed_command_failed",
                "The configured command did not complete.",
            )
            .caused_by(e)
        })?;
        let stdout_bytes = drain_out.await.map_err(|e| {
            entry_error(
                "managed_command_failed",
                "The managed output could not be spooled.",
            )
            .caused_by(e)
        })??;
        let stderr_bytes = drain_err.await.map_err(|e| {
            entry_error(
                "managed_command_failed",
                "The managed output could not be spooled.",
            )
            .caused_by(e)
        })??;

        let (exit_code, state) = match (cancelled, termination_failed, status) {
            // Termination could not be proven — the outcome is unknown, not
            // falsely cancelled.
            (true, true, _) => (None, ManagedTaskOutcomeState::Unknown),
            (true, false, _) => (None, ManagedTaskOutcomeState::Cancelled),
            (false, _, Ok(status)) if status.success() => {
                // A child that succeeded before consuming its input still
                // completed — but a failed stdin write to a successful exit
                // must not be reported as clean input delivery.
                match stdin_write {
                    Ok(()) => (status.code(), ManagedTaskOutcomeState::Succeeded),
                    Err(_) => (status.code(), ManagedTaskOutcomeState::Failed),
                }
            }
            (false, _, Ok(status)) => (status.code(), ManagedTaskOutcomeState::Failed),
            (false, _, Err(e)) => {
                return Err(entry_error(
                    "managed_command_failed",
                    "The configured command did not complete.",
                )
                .caused_by(e));
            }
        };
        let result = loop {
            let task_id = assignment.task_id.clone();
            let stdout_path = stdout_path.clone();
            let stderr_path = stderr_path.clone();
            #[cfg(test)]
            let output_hooks = super::test_hooks::get(&self.data_dir, &task_id);
            let result = self
                .blocking(move || {
                    #[cfg(test)]
                    if output_hooks.is_some_and(|hooks| hooks.command_preview.take()) {
                        return Err(entry_error(
                            "managed_output_read_failed",
                            "The managed output could not be read.",
                        ));
                    }
                    task_result(
                        &task_id,
                        &stdout_path,
                        &stderr_path,
                        stdout_bytes,
                        stderr_bytes,
                        exit_code,
                    )
                })
                .await;
            match result {
                Ok(result) => break result,
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(
                        self.config.upload_retry_ms(),
                    ))
                    .await
                }
            }
        };
        Ok(ManagedTaskOutcome {
            task_id: assignment.task_id.clone(),
            lease_id: assignment.lease_id.clone(),
            lease_seq: assignment.lease_seq,
            state,
            result,
            error_code: match state {
                ManagedTaskOutcomeState::Cancelled => Some("managed_task_cancelled".to_string()),
                ManagedTaskOutcomeState::Failed => Some("managed_command_failed".to_string()),
                ManagedTaskOutcomeState::Unknown => Some("managed_execution_unknown".to_string()),
                _ => None,
            },
        })
    }

    /// Agent capability through the neutral `AgentExecutor`/`AgentDirectory`
    /// contract: explicit profile selection only, closed input, A4AA
    /// supervision, a live `worker/start` gate at every actual prompt
    /// boundary and organization-scoped permission waiting.
    async fn run_agent(
        &self,
        assignment: &ManagedTaskAssignment,
        spec: &ManagedAgentSpec,
        cancel: &tokio::sync::watch::Sender<bool>,
        last_event_sent: &Rc<Cell<TokioInstant>>,
    ) -> Result<(ManagedTaskOutcome, Option<tokio::task::JoinHandle<()>>)> {
        super::schema::validate_agent_input_for(&assignment.capability_id, &assignment.input)?;
        // A referenced workspace resolves to its real declared path on this
        // device and becomes the turn's working directory — never a virtual
        // mapping and never the member-visible identifier.
        let workspace = workspace_dir(&self.config, assignment)?;
        let workspace_unbound = workspace.is_none();
        let agents = self.agents.clone().ok_or_else(|| {
            entry_error(
                "managed_agent_directory_missing",
                "No Agent directory is configured on this device.",
            )
        })?;
        let executor: Rc<dyn AgentExecutor> = agents.get(&spec.profile_id).ok_or_else(|| {
            entry_error(
                "managed_agent_profile_unpublished",
                "The managed Agent profile is not selected on this device.",
            )
        })?;
        let input = &assignment.input;
        let prompt = input["prompt"].as_str().unwrap_or_default().to_string();
        let model = input
            .get("model")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let effort = input
            .get("effort")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let resume = input
            .get("resume")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string);

        let mut cancel_rx = cancel.subscribe();
        if *cancel_rx.borrow() {
            return Ok((
                ManagedTaskOutcome {
                    task_id: assignment.task_id.clone(),
                    lease_id: assignment.lease_id.clone(),
                    lease_seq: assignment.lease_seq,
                    state: ManagedTaskOutcomeState::Cancelled,
                    result: Value::Null,
                    error_code: Some("managed_task_cancelled".to_string()),
                },
                None,
            ));
        }

        let event_seq = Rc::new(Cell::new(0u64));
        let observed_session_id = Rc::new(std::cell::RefCell::new(None::<String>));
        let gate_lane = self.clone();
        let transport = self.transport.clone();
        let assignment_c = assignment.clone();
        let data_dir = self.data_dir.clone();
        let waiters = self.permission_waiters.clone();
        let cancel_lane = cancel.clone();
        let retry_ms = self.config.upload_retry_ms();
        let (progress_tx, mut latest_rx) =
            tokio::sync::watch::channel::<Option<(&'static str, String)>>(None);
        let progress_tx = Rc::new(progress_tx);
        let progress_lane = {
            let transport = transport.clone();
            let progress_assignment = assignment_c.clone();
            let progress_seq = event_seq.clone();
            let progress_renewal = last_event_sent.clone();
            let flush_period = Duration::from_millis(self.config.progress_flush_ms());
            tokio::task::spawn_local(async move {
                let mut last_projection = None;
                let mut next_flush = TokioInstant::now();
                while latest_rx.changed().await.is_ok() {
                    if TokioInstant::now() < next_flush {
                        // Mark superseded values seen until the pacing window
                        // ends or the sender closes. Even on close, the watch
                        // value still contains the last projection to flush.
                        let _ = tokio::time::timeout_at(next_flush, async {
                            while latest_rx.changed().await.is_ok() {}
                        })
                        .await;
                    }
                    let projection = latest_rx.borrow_and_update().clone();
                    if projection == last_projection {
                        continue;
                    }
                    if let Some((kind, text)) = &projection {
                        next_flush = TokioInstant::now() + flush_period;
                        let event = task_event(
                            &progress_seq,
                            &format!("agent.{kind}"),
                            json!({ "text": text }),
                        );
                        if transport
                            .events(&progress_assignment, &[event])
                            .await
                            .is_ok()
                        {
                            progress_renewal.set(TokioInstant::now());
                        }
                        last_projection = projection;
                    }
                }
            })
        };
        let cap_policy = self.config.capability_policy(&assignment.capability_id);
        let agent_spool = spool_dir(&self.data_dir, &assignment.task_id);
        let sandbox_plan = SandboxPlan {
            mode: cap_policy.sandbox_mode,
            data_dir: self.data_dir.clone(),
            spool_dir: agent_spool.clone(),
            writable_root: workspace.clone(),
            allow_agent_session_dirs: true,
            shielded_read_paths: shielded_read_paths(&self.config.security),
        };
        {
            let spool = agent_spool.clone();
            let dd = self.data_dir.clone();
            self.blocking(move || crate::private_fs::ensure_owned_dir(&dd, &spool))
                .await?;
        }
        let handlers = ExecutionHandlers {
            // Every actual prompt boundary re-runs the exact start gate —
            // revocation during preparation prevents the prompt.
            before_prompt: {
                let gate_lane = gate_lane.clone();
                let assignment = assignment_c.clone();
                let cancel = cancel_lane.clone();
                Box::new(move || {
                    let gate_lane = gate_lane.clone();
                    let assignment = assignment.clone();
                    let cancel = cancel.clone();
                    Box::pin(async move { gate_lane.start_gate(&assignment, &cancel).await })
                })
            },
            on_progress: {
                // One bounded coalesced lane per task for streaming chatter,
                // while `Session` emits directly on the transport so the
                // resumable native session ID is durably recorded before the
                // prompt runs and can never be coalesced away.
                let latest_tx = Rc::downgrade(&progress_tx);
                let control = self.control.clone();
                let progress_task_id = assignment_c.task_id.clone();
                let session_transport = transport.clone();
                let session_assignment = assignment_c.clone();
                let session_seq = event_seq.clone();
                let observed_session = observed_session_id.clone();
                let session_renewal = last_event_sent.clone();
                Box::new(move |kind: ExecutionProgressKind, text: String| {
                    let latest_tx = latest_tx.clone();
                    let control = control.clone();
                    let progress_task_id = progress_task_id.clone();
                    let session_transport = session_transport.clone();
                    let session_assignment = session_assignment.clone();
                    let session_seq = session_seq.clone();
                    let observed_session = observed_session.clone();
                    let session_renewal = session_renewal.clone();
                    Box::pin(async move {
                        if kind == ExecutionProgressKind::Session {
                            let trimmed = text.trim().to_string();
                            if !trimmed.is_empty() {
                                *observed_session.borrow_mut() = Some(trimmed.clone());
                                control.emit(ManagedRuntimeEvent::TaskProgress {
                                    task_id: progress_task_id,
                                    kind: "session".to_string(),
                                    text: trimmed.clone(),
                                });
                                if session_transport
                                    .events(
                                        &session_assignment,
                                        &[task_event(
                                            &session_seq,
                                            "agent.session",
                                            json!({ "sessionId": trimmed }),
                                        )],
                                    )
                                    .await
                                    .is_ok()
                                {
                                    session_renewal.set(TokioInstant::now());
                                }
                            }
                            return Ok(());
                        }
                        let kind = match kind {
                            ExecutionProgressKind::State => "state",
                            ExecutionProgressKind::Message => "message",
                            ExecutionProgressKind::Tool => "tool",
                            ExecutionProgressKind::Plan => "plan",
                            ExecutionProgressKind::Session => unreachable!(),
                        };
                        control.emit(ManagedRuntimeEvent::TaskProgress {
                            task_id: progress_task_id,
                            kind: kind.to_string(),
                            text: text.clone(),
                        });
                        // Bounded/coalesced: superseded projections may be
                        // dropped; the durable final text/outcome is never
                        // carried by the event timeline.
                        if let Some(latest_tx) = latest_tx.upgrade() {
                            let _ =
                                latest_tx.send(Some((kind, text_prefix(&text, 4096).to_string())));
                        }
                        Ok(())
                    })
                })
            },
            request_permission: {
                let data_dir = data_dir.clone();
                let waiters = waiters.clone();
                let assignment = assignment_c.clone();
                let transport = transport.clone();
                let control = self.control.clone();
                let workspace_for_perm = workspace.clone();
                let scratch_for_perm = workspace.is_none().then(|| sandbox_plan.scratch_work_dir());
                let approval_mode = cap_policy.approval_mode;
                let defense_policy = self.config.security.command_defense.clone();
                Box::new(move |prompt: ExecutionPermissionPrompt| {
                    let data_dir = data_dir.clone();
                    let waiters = waiters.clone();
                    let assignment = assignment.clone();
                    let transport = transport.clone();
                    let cancel = cancel_lane.clone();
                    let control = control.clone();
                    let ws = workspace_for_perm.clone();
                    let scratch = scratch_for_perm.clone();
                    let defense_policy = defense_policy.clone();
                    Box::pin(async move {
                        request_permission_lane_with_policy(
                            data_dir,
                            waiters,
                            transport,
                            assignment,
                            prompt,
                            cancel,
                            retry_ms,
                            approval_mode,
                            ws,
                            scratch,
                            Some(control),
                            defense_policy,
                        )
                        .await
                    })
                })
            },
            security: AgentExecutionSecurity {
                sandbox_plan: Some(sandbox_plan),
                prompt_envelope: cap_policy.prompt_envelope,
            },
        };
        let execution = executor.start(
            &assignment.task_id,
            &prompt,
            model,
            effort,
            workspace,
            resume,
            handlers,
        );
        let mut result_rx = execution.result;
        let cancel_exec = execution.cancel;
        // `result` is a one-shot channel — flatten the receive layer so a
        // dropped sender reports a failed execution, not a cancelled task.
        let result: Result<crate::agent::execution::ExecutionResult> = tokio::select! {
            result = &mut result_rx => result.unwrap_or_else(|_| Err(entry_error(
                "managed_execution_lost",
                "The managed execution ended without a result.",
            ))),
            _ = cancel_rx.changed() => {
                (cancel_exec)().await;
                result_rx.await.unwrap_or_else(|_| Err(entry_error(
                    "managed_execution_lost",
                    "The managed execution ended without a result.",
                )))
            }
        };
        // A `cancelled` stop reason only counts with provider cleanup
        // evidence; a local cancel racing a completed result preserves the
        // completed result; a failed turn under local cancel is unknown,
        // never falsely succeeded.
        let local_cancel = *cancel_rx.borrow();
        let mut state = match &result {
            Ok(result) if result.stop_reason == "cancelled" && result.cleanup_complete => {
                ManagedTaskOutcomeState::Cancelled
            }
            Ok(result) if result.stop_reason == "cancelled" => ManagedTaskOutcomeState::Unknown,
            Ok(_) => ManagedTaskOutcomeState::Succeeded,
            Err(_) if local_cancel => ManagedTaskOutcomeState::Unknown,
            Err(_) => ManagedTaskOutcomeState::Failed,
        };
        let (text, stop_reason, mut execution_error, result_session_id) = match result {
            Ok(result) => (result.text, result.stop_reason, None, result.session_id),
            Err(error) => (String::new(), error.code.clone(), Some(error.code), None),
        };
        let final_session_id = result_session_id.or_else(|| observed_session_id.borrow().clone());
        let text = std::sync::Arc::new(text);
        // Full Agent text is spooled privately like command output.
        let stdout_path = spool_dir(&self.data_dir, &assignment.task_id).join("agent.stdout");
        loop {
            let stdout_path = stdout_path.clone();
            let text = text.clone();
            #[cfg(test)]
            let output_hooks = super::test_hooks::get(&self.data_dir, &assignment.task_id);
            let written = self
                .blocking(move || {
                    #[cfg(test)]
                    if output_hooks.is_some_and(|hooks| hooks.agent_spool_write.take()) {
                        return Err(entry_error(
                            "managed_output_write_failed",
                            "The managed output could not be written.",
                        ));
                    }
                    if let Some(parent) = stdout_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    crate::private_fs::private_write_atomic(&stdout_path, text.as_bytes())
                })
                .await;
            if written.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(
                self.config.upload_retry_ms(),
            ))
            .await;
        }
        let bytes = text.len() as u64;
        let preview = text_prefix(&text, PREVIEW_BYTES).to_string();
        let mut outcome_result = json!({
            "stopReason": stop_reason,
            "outputRef": format!("task.{}", b64u_encode(assignment.task_id.as_bytes())),
            "stdout": { "bytes": bytes, "preview": preview, "truncated": bytes > PREVIEW_BYTES as u64 },
        });
        if let Some(sid) = final_session_id {
            if let Some(obj) = outcome_result.as_object_mut() {
                obj.insert("sessionId".to_string(), Value::String(sid));
            }
        }
        if state == ManagedTaskOutcomeState::Succeeded && workspace_unbound {
            let work_dir = agent_spool.join("work");
            if let Ok(Some(repo_state)) = self
                .blocking(move || Ok(super::publication::inspect_scratch_repo(&work_dir)))
                .await
            {
                if let Some(obj) = outcome_result.as_object_mut() {
                    obj.insert(
                        "commitSha".to_string(),
                        Value::String(repo_state.commit_sha.clone()),
                    );
                    if !repo_state.branch.is_empty() {
                        obj.insert("branch".to_string(), Value::String(repo_state.branch.clone()));
                    }
                }
                if self.config.publication.enabled
                    && !super::schema::is_evaluator_capability(&assignment.capability_id)
                {
                    let _ = progress_tx.send(Some((
                        "state",
                        "Running configured local publisher".to_string(),
                    )));
                    let outcome = super::publication::publish_scratch_repo(
                        &self.config.publication,
                        &repo_state,
                        self.transport.device_credential(),
                    )
                    .await;
                    if let Some(obj) = outcome_result.as_object_mut() {
                        if let Ok(val) = serde_json::to_value(&outcome) {
                            obj.insert("publication".to_string(), val);
                        }
                        if outcome.status == "published" {
                            if let Some(pr_num) = outcome.pr_number {
                                obj.insert("prNumber".to_string(), json!(pr_num));
                            }
                            if let Some(ref pr_url) = outcome.pr_url {
                                obj.insert("prUrl".to_string(), Value::String(pr_url.clone()));
                            }
                        }
                    }
                    if outcome.status == "failed" {
                        state = ManagedTaskOutcomeState::Failed;
                        execution_error = outcome.error_code;
                    }
                }
            }
        }
        // The runtime owns the only strong sender, so a retained callback
        // cannot keep the progress lane waiting after the prompt and publisher finish.
        drop(progress_tx);
        Ok((
            ManagedTaskOutcome {
                task_id: assignment.task_id.clone(),
                lease_id: assignment.lease_id.clone(),
                lease_seq: assignment.lease_seq,
                state,
                result: outcome_result,
                error_code: match state {
                    ManagedTaskOutcomeState::Cancelled => {
                        Some("managed_task_cancelled".to_string())
                    }
                    ManagedTaskOutcomeState::Failed => execution_error,
                    ManagedTaskOutcomeState::Unknown => {
                        Some("managed_execution_unknown".to_string())
                    }
                    _ => None,
                },
            },
            Some(progress_lane),
        ))
    }
}

/// Definitive credential/endpoint revocation — never a transient outage.
fn is_revocation(error: &EntryError) -> bool {
    error.code.ends_with("credential_invalid") || error.code.ends_with("endpoint_revoked")
}

/// Transient transport failures preserve the awaiting operation; definitive
/// server domain codes propagate untouched.
fn is_transient(error: &EntryError) -> bool {
    matches!(
        error.code.as_str(),
        "managed_transport_unavailable" | "managed_transport_failed" | "managed_response_invalid"
    )
}

async fn sleep_until_stop(stop: &AtomicBool, delay: Duration) {
    let deadline = Instant::now() + delay;
    while !stop.load(Ordering::SeqCst) {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        tokio::time::sleep(remaining.min(Duration::from_millis(200))).await;
    }
}

pub(super) fn validate_permission_reply(
    permission: &super::wire::ManagedPermissionRecord,
    assignment: &ManagedTaskAssignment,
    permission_id: &str,
    prompt: &Value,
) -> Result<()> {
    let valid_state = match (
        permission.state.as_str(),
        permission.selected_option_id.as_deref(),
    ) {
        ("pending", None) => true,
        ("resolved", Some(selected)) => prompt
            .get("options")
            .and_then(Value::as_array)
            .is_some_and(|options| {
                options
                    .iter()
                    .any(|option| option.get("optionId").and_then(Value::as_str) == Some(selected))
            }),
        _ => false,
    };
    if permission.permission_id != permission_id
        || permission.task_id != assignment.task_id
        || permission.prompt != *prompt
        || !valid_state
    {
        return Err(entry_error(
            "managed_permission_invalid",
            "The managed permission reply does not match the requested prompt and state.",
        ));
    }
    Ok(())
}

/// Durable resolution for a permission id, if one already landed.
fn stored_resolution(
    record: &ManagedJournalRecord,
    permission_id: &str,
) -> Option<ExecutionPermissionResolution> {
    record
        .resolved_permissions
        .get(permission_id)
        .and_then(|value| {
            value
                .get("selectedOptionId")
                .and_then(|v| v.as_str())
                .map(|id| ExecutionPermissionResolution::Selected {
                    option_id: id.to_string(),
                })
        })
}

/// Waiter-keyed permission lane: the waiter is registered and the prompt
/// persisted BEFORE the request leaves, so an early poll resolution fulfils
/// the registered waiter even while the HTTP reply is withheld. Only
/// explicit cancellation returns `Cancelled`; persistence/definitive
/// authority failures propagate as `Err`. Transient failures retry the same
/// idempotent prompt at the configured retry interval — never Agent replay.
#[cfg(test)]
pub(super) async fn request_permission_lane(
    data_dir: PathBuf,
    waiters: PermissionWaiters,
    transport: ManagedTransport,
    assignment: ManagedTaskAssignment,
    prompt: ExecutionPermissionPrompt,
    cancel: tokio::sync::watch::Sender<bool>,
    retry_ms: u64,
) -> Result<ExecutionPermissionResolution> {
    request_permission_lane_with_policy(
        data_dir,
        waiters,
        transport,
        assignment,
        prompt,
        cancel,
        retry_ms,
        ApprovalMode::SandboxGuarded,
        None,
        None,
        None,
        CommandDefensePolicy::default(),
    )
    .await
}

/// Pick the least-escalating permission option for unattended `SandboxAuto`
/// execution: prefer a session-scoped grant, then allow-once, then reject,
/// and never select always/global/bypass escalations.
pub(super) fn select_sandbox_auto_option(
    options: &[ExecutionPermissionOption],
) -> ExecutionPermissionResolution {
    let mut allow_once: Option<&str> = None;
    let mut deny: Option<&str> = None;
    for option in options {
        let id_lower = option.option_id.to_ascii_lowercase();
        let kind_lower = option.kind.to_ascii_lowercase();
        if id_lower.contains("always")
            || id_lower.contains("global")
            || id_lower.contains("bypass")
            || id_lower.contains("server")
        {
            continue;
        }
        if kind_lower == "reject_once" || kind_lower == "reject_always" {
            if deny.is_none() {
                deny = Some(option.option_id.as_str());
            }
            continue;
        }
        if id_lower.contains("session") || kind_lower == "allow_session" {
            return ExecutionPermissionResolution::Selected {
                option_id: option.option_id.clone(),
            };
        }
        if (kind_lower == "allow_once" || id_lower == "allow_once") && allow_once.is_none() {
            allow_once = Some(option.option_id.as_str());
        }
    }
    if let Some(option_id) = allow_once {
        return ExecutionPermissionResolution::Selected {
            option_id: option_id.to_string(),
        };
    }
    if let Some(option_id) = deny {
        return ExecutionPermissionResolution::Selected {
            option_id: option_id.to_string(),
        };
    }
    ExecutionPermissionResolution::Cancelled
}

/// Fail-closed deny selector for headless `SandboxAuto` when a prompt is
/// classified as high-risk (e.g. an external host MCP server or protected path).
/// Prefers `reject_once` over `reject_always` so the agent receives a clean
/// tool-level denial without aborting the rest of its sandboxed session, and
/// falls back to `Cancelled` whenever no explicit reject option is offered.
pub(super) fn select_sandbox_auto_deny_option(
    options: &[ExecutionPermissionOption],
) -> ExecutionPermissionResolution {
    let mut reject_always: Option<&str> = None;
    for option in options {
        let id_lower = option.option_id.to_ascii_lowercase();
        let kind_lower = option.kind.to_ascii_lowercase();
        if id_lower.contains("allow") || id_lower.contains("bypass") {
            continue;
        }
        if kind_lower == "reject_once" {
            return ExecutionPermissionResolution::Selected {
                option_id: option.option_id.clone(),
            };
        }
        if kind_lower == "reject_always" && reject_always.is_none() {
            reject_always = Some(option.option_id.as_str());
        }
    }
    if let Some(option_id) = reject_always {
        return ExecutionPermissionResolution::Selected {
            option_id: option_id.to_string(),
        };
    }
    ExecutionPermissionResolution::Cancelled
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn request_permission_lane_with_policy(
    data_dir: PathBuf,
    waiters: PermissionWaiters,
    transport: ManagedTransport,
    assignment: ManagedTaskAssignment,
    prompt: ExecutionPermissionPrompt,
    cancel: tokio::sync::watch::Sender<bool>,
    retry_ms: u64,
    approval_mode: ApprovalMode,
    workspace_root: Option<PathBuf>,
    task_scratch: Option<PathBuf>,
    control: Option<ManagedRuntimeControl>,
    defense_policy: CommandDefensePolicy,
) -> Result<ExecutionPermissionResolution> {
    if approval_mode == ApprovalMode::ReadOnly {
        return Ok(ExecutionPermissionResolution::Cancelled);
    }
    let blocked_reasons = defense::evaluate_permission(
        &defense_policy,
        &prompt.tool_call.title,
        prompt.tool_call.raw_input.as_ref(),
    );
    if !blocked_reasons.is_empty() {
        return Ok(ExecutionPermissionResolution::Cancelled);
    }
    let (high_risk, risk_reasons) = assess_permission_risk_with_scratch(
        &prompt,
        workspace_root.as_deref(),
        task_scratch.as_deref(),
        &data_dir,
    );
    let requires_local_approval = approval_mode == ApprovalMode::StrictLocal || high_risk;
    let dd = data_dir.clone();
    let tid = assignment.task_id.clone();
    let permission_id = tokio::task::spawn_blocking(move || journal::next_permission_id(&dd, &tid))
        .await
        .map_err(|e| {
            entry_error("managed_io_failed", "The managed local operation failed.").caused_by(e)
        })??;
    let prompt_value = serde_json::to_value(&prompt).map_err(|e| {
        entry_error(
            "managed_permission_invalid",
            "The managed permission prompt is not serializable.",
        )
        .caused_by(e)
    })?;
    {
        let dd = data_dir.clone();
        let tid = assignment.task_id.clone();
        let pid = permission_id.clone();
        let pv = prompt_value.clone();
        tokio::task::spawn_blocking(move || {
            journal::persist_permission_prompt(&dd, &tid, &pid, &pv)
        })
        .await
        .map_err(|e| {
            entry_error("managed_io_failed", "The managed local operation failed.").caused_by(e)
        })??;
    }
    // High-risk / StrictLocal operations require explicit local device
    // sovereignty: remote cloud resolutions cannot satisfy them, and headless
    // runs without an attached local UI fail closed immediately.
    if requires_local_approval {
        let ui_attached = control.as_ref().is_some_and(|ctrl| ctrl.is_ui_attached());
        if !ui_attached {
            if approval_mode == ApprovalMode::SandboxAuto {
                let decision = select_sandbox_auto_deny_option(&prompt.options);
                let resolution_value = match &decision {
                    ExecutionPermissionResolution::Selected { option_id } => json!({
                        "selectedOptionId": option_id,
                        "auto": "sandbox-auto-deny",
                        "riskReasons": risk_reasons,
                    }),
                    ExecutionPermissionResolution::Cancelled => json!({
                        "cancelled": true,
                        "auto": "sandbox-auto-deny",
                        "riskReasons": risk_reasons,
                    }),
                };
                let dd = data_dir.clone();
                let tid = assignment.task_id.clone();
                let pid = permission_id.clone();
                tokio::task::spawn_blocking(move || {
                    journal::record_local_permission_resolution(
                        &dd,
                        &tid,
                        &pid,
                        &resolution_value,
                        false,
                    )
                })
                .await
                .map_err(|e| {
                    entry_error("managed_io_failed", "The managed local operation failed.")
                        .caused_by(e)
                })??;
                return Ok(decision);
            }
            return Ok(ExecutionPermissionResolution::Cancelled);
        }
        let Some(control) = control else {
            return Ok(ExecutionPermissionResolution::Cancelled);
        };
        let (local_tx, mut local_rx) = tokio::sync::oneshot::channel();
        let req = LivePermissionRequest {
            task_id: assignment.task_id.clone(),
            capability_id: assignment.capability_id.clone(),
            workspace_id: assignment.workspace_id.clone(),
            permission_id: permission_id.clone(),
            prompt: prompt.clone(),
            requires_local_approval: true,
            risk_reasons,
        };
        if let Ok(mut guard) = control.local_permissions.lock() {
            guard.insert(
                permission_id.clone(),
                PendingLocalPermission {
                    request: req.clone(),
                    enqueue_server_ack: false,
                    sender: Some(local_tx),
                },
            );
        }
        let _local_guard = LocalPermissionGuard {
            control: control.clone(),
            task_id: assignment.task_id.clone(),
            permission_id: permission_id.clone(),
        };
        control.emit(ManagedRuntimeEvent::PermissionPending(Box::new(req)));
        let mut cancel_rx = cancel.subscribe();
        if *cancel_rx.borrow() {
            return Ok(ExecutionPermissionResolution::Cancelled);
        }
        let decision = tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|cancelled| *cancelled) => {
                ExecutionPermissionResolution::Cancelled
            }
            res = &mut local_rx => res.unwrap_or(ExecutionPermissionResolution::Cancelled),
        };
        return Ok(decision);
    }

    if approval_mode == ApprovalMode::SandboxAuto {
        if *cancel.borrow() {
            return Ok(ExecutionPermissionResolution::Cancelled);
        }
        let decision = select_sandbox_auto_option(&prompt.options);
        let resolution_value = match &decision {
            ExecutionPermissionResolution::Selected { option_id } => {
                json!({ "selectedOptionId": option_id, "auto": "sandbox-auto" })
            }
            ExecutionPermissionResolution::Cancelled => {
                json!({ "cancelled": true, "auto": "sandbox-auto" })
            }
        };
        let dd = data_dir.clone();
        let tid = assignment.task_id.clone();
        let pid = permission_id.clone();
        tokio::task::spawn_blocking(move || {
            journal::record_local_permission_resolution(&dd, &tid, &pid, &resolution_value, false)
        })
        .await
        .map_err(|e| {
            entry_error("managed_io_failed", "The managed local operation failed.").caused_by(e)
        })??;
        return Ok(decision);
    }

    let (tx, mut rx) = tokio::sync::oneshot::channel();
    waiters.borrow_mut().insert(permission_id.clone(), tx);
    let _waiter = PermissionWaiter {
        waiters,
        permission_id: permission_id.clone(),
    };
    let (local_tx, mut local_rx) = tokio::sync::oneshot::channel();
    let _local_guard = if let Some(ref ctrl) = control {
        let req = LivePermissionRequest {
            task_id: assignment.task_id.clone(),
            capability_id: assignment.capability_id.clone(),
            workspace_id: assignment.workspace_id.clone(),
            permission_id: permission_id.clone(),
            prompt: prompt.clone(),
            requires_local_approval: false,
            risk_reasons,
        };
        if let Ok(mut guard) = ctrl.local_permissions.lock() {
            guard.insert(
                permission_id.clone(),
                PendingLocalPermission {
                    request: req.clone(),
                    enqueue_server_ack: true,
                    sender: Some(local_tx),
                },
            );
        }
        ctrl.emit(ManagedRuntimeEvent::PermissionPending(Box::new(req)));
        Some(LocalPermissionGuard {
            control: ctrl.clone(),
            task_id: assignment.task_id.clone(),
            permission_id: permission_id.clone(),
        })
    } else {
        drop(local_tx);
        None
    };
    let mut local_open = _local_guard.is_some();
    let mut cancel_rx = cancel.subscribe();
    let resolution = loop {
        if *cancel_rx.borrow() {
            return Ok(ExecutionPermissionResolution::Cancelled);
        }
        // An early resolution may already be durable while a delayed
        // request is still in flight — fulfil the waiter from the journal.
        {
            let dd = data_dir.clone();
            let tid = assignment.task_id.clone();
            let pid = permission_id.clone();
            let stored = tokio::task::spawn_blocking(move || {
                journal::load_record(&dd, &tid)
                    .map(|record| record.and_then(|record| stored_resolution(&record, &pid)))
            })
            .await
            .map_err(|e| {
                entry_error("managed_io_failed", "The managed local operation failed.").caused_by(e)
            })?;
            if let Some(resolution) = stored? {
                break resolution;
            }
        }
        let request = transport.request_permission(&assignment, &permission_id, &prompt_value);
        tokio::pin!(request);
        // Select concurrently on the request reply, a registered resolution
        // waiter and explicit cancellation — a withheld HTTP reply cannot
        // strand an already-durable resolution.
        enum Step {
            Requested(Result<super::wire::ManagedPermissionCreated>),
            Resolved(ExecutionPermissionResolution),
            Cancelled,
        }
        let step = tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|cancelled| *cancelled) => Step::Cancelled,
            resolution = &mut rx => Step::Resolved(resolution.map_err(permission_waiter_lost)?),
            local_res = &mut local_rx, if local_open => {
                match local_res {
                    Ok(decision) => Step::Resolved(decision),
                    Err(_) => {
                        local_open = false;
                        continue;
                    }
                }
            }
            response = &mut request => Step::Requested(response),
        };
        match step {
            Step::Cancelled => {
                return Ok(ExecutionPermissionResolution::Cancelled);
            }
            Step::Resolved(resolution) => break resolution,
            Step::Requested(Err(error)) => {
                if is_transient(&error) {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(retry_ms),
                        cancel_rx.wait_for(|cancelled| *cancelled),
                    )
                    .await;
                    continue;
                }
                return Err(error);
            }
            Step::Requested(Ok(created)) => {
                // The permission-created DTO must echo this prompt's exact
                // stable identity — a foreign or mismatched reply is a
                // definitive failure, not a resolution.
                let permission = &created.permission;
                validate_permission_reply(permission, &assignment, &permission_id, &prompt_value)?;
                // The request landed; now await either organization or local
                // operator resolution — no timeout, no auto-grant.
                let resolved = loop {
                    tokio::select! {
                        biased;
                        _ = cancel_rx.wait_for(|cancelled| *cancelled) => {
                            return Ok(ExecutionPermissionResolution::Cancelled);
                        }
                        resolution = &mut rx => break resolution.map_err(permission_waiter_lost)?,
                        local_res = &mut local_rx, if local_open => {
                            match local_res {
                                Ok(decision) => break decision,
                                Err(_) => {
                                    local_open = false;
                                }
                            }
                        }
                    }
                };
                break resolved;
            }
        }
    };
    if *cancel_rx.borrow() {
        return Ok(ExecutionPermissionResolution::Cancelled);
    }
    Ok(resolution)
}

/// Drain a process stream into its private task-owned spool file; returns
/// the byte count. The file is created private with create_new and never
/// follows an existing symlink — only the task id names it.
async fn spool_stream(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    path: &Path,
) -> Result<u64> {
    use tokio::io::AsyncWriteExt;
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|e| {
            entry_error(
                "managed_spool_failed",
                "The managed output spool cannot be created.",
            )
            .caused_by(e)
        })?;
    }
    if let Ok(meta) = tokio::fs::symlink_metadata(path).await {
        if meta.file_type().is_symlink() {
            return Err(entry_error(
                "managed_spool_failed",
                "The managed output spool path is unsafe.",
            ));
        }
    }
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        options.mode(0o600);
    }
    let mut file = options.open(path).await.map_err(|e| {
        entry_error(
            "managed_spool_failed",
            "The managed output spool cannot be opened.",
        )
        .caused_by(e)
    })?;
    let bytes = tokio::io::copy(reader, &mut file).await.map_err(|e| {
        entry_error(
            "managed_spool_failed",
            "The managed output could not be spooled.",
        )
        .caused_by(e)
    })?;
    file.flush().await.map_err(|e| {
        entry_error(
            "managed_spool_failed",
            "The managed output could not be flushed.",
        )
        .caused_by(e)
    })?;
    file.sync_all().await.map_err(|e| {
        entry_error(
            "managed_spool_failed",
            "The managed output could not be persisted.",
        )
        .caused_by(e)
    })?;
    Ok(bytes)
}

/// Truthful bounded result: private spool retains full raw bytes; the wire
/// result carries lossy previews, byte counts, truncation flags and an
/// opaque reference — never host paths.
pub(super) fn task_result(
    task_id: &str,
    stdout_path: &Path,
    stderr_path: &Path,
    stdout_bytes: u64,
    stderr_bytes: u64,
    exit_code: Option<i32>,
) -> Result<Value> {
    let (stdout_preview, stdout_lossy, stdout_truncated) = read_preview(stdout_path, stdout_bytes)?;
    let (stderr_preview, stderr_lossy, stderr_truncated) = read_preview(stderr_path, stderr_bytes)?;
    Ok(json!({
        "exitCode": exit_code,
        "outputRef": format!("task.{}", b64u_encode(task_id.as_bytes())),
        "stdout": {
            "bytes": stdout_bytes,
            "preview": stdout_preview,
            "truncated": stdout_truncated,
            "lossy": stdout_lossy,
        },
        "stderr": {
            "bytes": stderr_bytes,
            "preview": stderr_preview,
            "truncated": stderr_truncated,
            "lossy": stderr_lossy,
        },
    }))
}

/// Bounded preview: raw spool bytes are preserved untouched; the RENDERED
/// UTF-8 output is capped at `PREVIEW_BYTES` after lossy conversion so
/// expansion of replacement characters cannot exceed the wire budget. The
/// second flag reports actual lossy conversion — distinct from raw-output
/// truncation.
fn read_preview(path: &Path, total_bytes: u64) -> Result<(String, bool, bool)> {
    let file = match crate::private_fs::open_owned_file(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && total_bytes == 0 => {
            return Ok((String::new(), false, false));
        }
        Err(e) => {
            return Err(entry_error(
                "managed_spool_failed",
                "The managed output could not be read.",
            )
            .caused_by(e));
        }
    };
    let actual_bytes = file
        .metadata()
        .map_err(|e| {
            entry_error(
                "managed_spool_failed",
                "The managed output could not be inspected.",
            )
            .caused_by(e)
        })?
        .len();
    if actual_bytes != total_bytes {
        return Err(entry_error(
            "managed_spool_failed",
            "The managed output size does not match its recorded result.",
        ));
    }
    let read_bytes = total_bytes.min((PREVIEW_BYTES + char::MAX.len_utf8() - 1) as u64);
    let mut buffer = Vec::with_capacity(read_bytes as usize);
    file.take(read_bytes)
        .read_to_end(&mut buffer)
        .map_err(|e| {
            entry_error(
                "managed_spool_failed",
                "The managed output could not be read.",
            )
            .caused_by(e)
        })?;
    if buffer.len() as u64 != read_bytes {
        return Err(entry_error(
            "managed_spool_failed",
            "The managed output is not fully available.",
        ));
    }
    let mut preview = String::with_capacity(buffer.len().min(PREVIEW_BYTES));
    let mut consumed = 0_u64;
    let mut lossy = false;
    for chunk in buffer.utf8_chunks() {
        let prefix = text_prefix(chunk.valid(), PREVIEW_BYTES - preview.len());
        preview.push_str(prefix);
        consumed += prefix.len() as u64;
        if prefix.len() != chunk.valid().len() {
            return Ok((preview, lossy, true));
        }
        if !chunk.invalid().is_empty() {
            if preview.len() + '\u{fffd}'.len_utf8() > PREVIEW_BYTES {
                return Ok((preview, lossy, true));
            }
            preview.push('\u{fffd}');
            consumed += chunk.invalid().len() as u64;
            lossy = true;
        }
    }
    Ok((preview, lossy, consumed < total_bytes))
}

fn check_assignment_identity(
    config: &ManagedConfig,
    targets: &HashMap<String, CapabilityTarget>,
    assignment: &ManagedTaskAssignment,
) -> Result<()> {
    if !assignment.protocol_ok() {
        return Err(entry_error(
            "managed_assignment_protocol_invalid",
            "The managed assignment protocol is not current.",
        ));
    }
    if Some(&assignment.endpoint_id) != config.endpoint_id.as_ref()
        || Some(&assignment.organization_id) != config.organization_id.as_ref()
    {
        return Err(entry_error(
            "managed_assignment_foreign",
            "The managed assignment does not belong to this device.",
        ));
    }
    let revision = match targets.get(&assignment.capability_id) {
        Some(CapabilityTarget::Command(target)) => target.0.revision,
        Some(CapabilityTarget::Agent(spec)) => spec.revision,
        None => {
            return Err(entry_error(
                "managed_capability_unpublished",
                "The managed capability is not enabled on this device.",
            ));
        }
    };
    if revision != assignment.capability_revision {
        return Err(entry_error(
            "managed_capability_revision_mismatch",
            "The managed capability revision is not current.",
        ));
    }
    Ok(())
}

fn spool_dir(data_dir: &Path, task_id: &str) -> PathBuf {
    super::config::managed_dir(data_dir)
        .join("spool")
        .join(b64u_encode(task_id.as_bytes()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedOutputStream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedOutputChunk {
    pub offset: u64,
    pub next_offset: u64,
    pub total_bytes: u64,
    pub bytes: Vec<u8>,
}

/// Bounded byte access to the private task-owned spool by task id and
/// stream only — no arbitrary caller paths, no unbounded reads.
pub fn read_task_output(
    data_dir: &Path,
    task_id: &str,
    stream: ManagedOutputStream,
    offset: u64,
    max_bytes: usize,
) -> Result<ManagedOutputChunk> {
    if !(1..=65_536).contains(&max_bytes) {
        return Err(entry_error(
            "managed_output_range_invalid",
            "The managed output chunk size is out of range.",
        ));
    }
    // The task must belong to this device's journal — output is never
    // addressable by name alone.
    if journal::load_record(data_dir, task_id)?.is_none() {
        return Err(entry_error(
            "managed_task_unknown",
            "The managed task does not exist on this device.",
        ));
    }
    let dir = spool_dir(data_dir, task_id);
    let name = match (stream, dir.join("agent.stdout").exists()) {
        (ManagedOutputStream::Stdout, true) => "agent.stdout",
        (ManagedOutputStream::Stdout, false) => "stdout",
        (ManagedOutputStream::Stderr, _) => "stderr",
    };
    let path = dir.join(name);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // A missing spool at offset > 0 is a range error (total 0), not
            // an impossible successful empty chunk.
            if offset > 0 {
                return Err(entry_error(
                    "managed_output_range_invalid",
                    "The managed output offset is out of range.",
                ));
            }
            return Ok(ManagedOutputChunk {
                offset,
                next_offset: offset,
                total_bytes: 0,
                bytes: Vec::new(),
            });
        }
        Err(e) => {
            return Err(entry_error(
                "managed_spool_failed",
                "The managed output could not be read.",
            )
            .caused_by(e));
        }
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(entry_error(
            "managed_spool_failed",
            "The managed output spool path is unsafe.",
        ));
    }
    let total = meta.len();
    if offset > total {
        return Err(entry_error(
            "managed_output_range_invalid",
            "The managed output offset is out of range.",
        ));
    }
    let file = crate::private_fs::open_owned_file(&path).map_err(|e| {
        entry_error(
            "managed_spool_failed",
            "The managed output could not be read.",
        )
        .caused_by(e)
    })?;
    use std::io::{Seek, SeekFrom};
    let mut file = std::io::BufReader::new(file);
    file.seek(SeekFrom::Start(offset)).map_err(|e| {
        entry_error(
            "managed_spool_failed",
            "The managed output could not be read.",
        )
        .caused_by(e)
    })?;
    let want = max_bytes.min((total - offset) as usize);
    let mut bytes = vec![0u8; want];
    file.read_exact(&mut bytes).map_err(|e| {
        entry_error(
            "managed_spool_failed",
            "The managed output could not be read.",
        )
        .caused_by(e)
    })?;
    let read = bytes.len();
    Ok(ManagedOutputChunk {
        offset,
        next_offset: offset + read as u64,
        total_bytes: total,
        bytes,
    })
}

pub struct ManagedRuntime {
    data_dir: PathBuf,
    config: ManagedConfig,
    transport: ManagedTransport,
    agents: Option<Rc<dyn AgentDirectory>>,
    permission_waiters: PermissionWaiters,
    uploader: Rc<Uploader>,
    control: ManagedRuntimeControl,
    stop: Arc<AtomicBool>,
    /// Kernel-held exclusive ownership of this managed data root — no
    /// second runtime can ever own the same state, and the lock is
    /// released by the kernel on process death.
    owner: Arc<crate::custody::KernelFileLock>,
}

impl ManagedRuntime {
    pub fn new(data_dir: &Path, config: ManagedConfig, credential: &str) -> Result<Self> {
        super::config::ensure_managed_root(data_dir)?;
        let owner = crate::custody::KernelFileLock::try_acquire(
            &super::config::managed_dir(data_dir),
            "runtime.owner.lock",
        )?
        .ok_or_else(|| {
            entry_error(
                "managed_runtime_busy",
                "Another managed runtime already owns this device state.",
            )
        })?;
        let transport = ManagedTransport::new(
            &config.server_origin,
            Some(credential),
            config.private_ca_pem.as_deref(),
        )?;
        Self::assemble(data_dir, config, transport, owner)
    }

    /// Development constructor for literal loopback origins only — callers
    /// must have proven the explicit development flag.
    pub fn new_development(
        data_dir: &Path,
        config: ManagedConfig,
        credential: &str,
    ) -> Result<Self> {
        super::config::ensure_managed_root(data_dir)?;
        let owner = crate::custody::KernelFileLock::try_acquire(
            &super::config::managed_dir(data_dir),
            "runtime.owner.lock",
        )?
        .ok_or_else(|| {
            entry_error(
                "managed_runtime_busy",
                "Another managed runtime already owns this device state.",
            )
        })?;
        let transport = ManagedTransport::new_development(
            &config.server_origin,
            Some(credential),
            config.private_ca_pem.as_deref(),
        )?;
        Self::assemble(data_dir, config, transport, owner)
    }

    fn assemble(
        data_dir: &Path,
        config: ManagedConfig,
        transport: ManagedTransport,
        owner: crate::custody::KernelFileLock,
    ) -> Result<Self> {
        // Configuration must be internally consistent before ownership is
        // exercised — construction fails closed.
        super::config::validate_config(&config)?;
        if !config.configured() {
            return Err(entry_error(
                "managed_not_enrolled",
                "The managed device must be enrolled before starting execution.",
            ));
        }
        let uploader = Rc::new(Uploader::new(
            data_dir.to_path_buf(),
            config.clone(),
            transport.clone(),
        ));
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            config,
            transport,
            agents: None,
            permission_waiters: Rc::new(RefCell::new(HashMap::new())),
            uploader,
            control: ManagedRuntimeControl::new(data_dir.to_path_buf()),
            stop: Arc::new(AtomicBool::new(false)),
            owner: Arc::new(owner),
        })
    }

    pub fn with_agent_directory(mut self, agents: Rc<dyn AgentDirectory>) -> Self {
        self.agents = Some(agents);
        self
    }

    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        self.stop.clone()
    }

    pub fn control_handle(&self) -> ManagedRuntimeControl {
        self.control.clone()
    }

    fn lane(&self, targets: Rc<HashMap<String, CapabilityTarget>>) -> Lane {
        Lane {
            data_dir: self.data_dir.clone(),
            config: self.config.clone(),
            transport: self.transport.clone(),
            agents: self.agents.clone(),
            permission_waiters: self.permission_waiters.clone(),
            uploader: self.uploader.clone(),
            control: self.control.clone(),
            targets,
        }
    }

    /// Execute one claimed assignment end to end on its own `LocalSet`;
    /// the same single `Uploader` carries the outcome afterwards.
    #[cfg(test)]
    pub async fn execute_assignment(&self, assignment: &ManagedTaskAssignment) -> Result<()> {
        let (cancel, _rx) = tokio::sync::watch::channel(false);
        self.execute_assignment_with_cancel(assignment, &cancel)
            .await
    }

    #[cfg(test)]
    pub async fn execute_assignment_with_cancel(
        &self,
        assignment: &ManagedTaskAssignment,
        cancel: &tokio::sync::watch::Sender<bool>,
    ) -> Result<()> {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let targets = Rc::new(capability_targets(&self.config)?);
                self.lane(targets)
                    .execute_assignment(assignment, cancel)
                    .await
            })
            .await?;
        // Same single uploader, driven to settlement for the test path —
        // the durable outcome survives every failed ACK attempt.
        let mut failures = 0u32;
        while !self.uploader.pending.borrow().is_empty() {
            failures = if self.uploader.drain_once().await {
                0
            } else {
                failures.saturating_add(1)
            };
            if !self.uploader.pending.borrow().is_empty() {
                tokio::time::sleep(retry_delay(self.config.upload_retry_ms(), failures)).await;
            }
        }
        Ok(())
    }

    /// Continuous poll/control lane. `LocalSet` keeps Agent executors
    /// single-threaded; per-assignment lanes never block polling.
    pub async fn run(&self) -> Result<()> {
        let local = tokio::task::LocalSet::new();
        local.run_until(self.run_inner()).await
    }

    /// Fetch and atomically persist the organization's signature policy sheet.
    /// Emits `ManagedRuntimeEvent::PolicySynced` ONLY after atomic persistence
    /// succeeds. Fetch or save errors are returned cleanly without claiming
    /// synced so task admission fails closed if no authenticated policy exists.
    pub(crate) async fn sync_signature_policy(&self) -> Result<bool> {
        let resp = self.transport.signature_policy().await?;
        let has_policy = resp.policy.is_some();
        let dd = self.data_dir.clone();
        let pol = resp.policy;
        let saved = tokio::task::spawn_blocking(move || {
            signature::save_signature_policy(&dd, pol.as_ref())
        })
        .await
        .map_err(|e| {
            entry_error(
                "managed_signature_policy_write_failed",
                format!("Signature policy persistence worker failed: {e}"),
            )
        })?;
        saved?;
        self.control
            .emit(ManagedRuntimeEvent::PolicySynced { has_policy });
        Ok(has_policy)
    }

    async fn run_inner(&self) -> Result<()> {
        let retry_ms = self.config.upload_retry_ms();
        let capabilities = published_capabilities(&self.config);
        let workspaces = published_workspaces(&self.config);
        let mut catalog_errors = 0u32;
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return Ok(());
            }
            match self
                .transport
                .publish_catalog(&capabilities, &workspaces)
                .await
            {
                Ok(_) => break,
                Err(error) if is_transient(&error) => {
                    catalog_errors = catalog_errors.saturating_add(1);
                    tracing::warn!(
                        code = %error.code,
                        attempt = catalog_errors,
                        message = %error.message,
                        "managed catalog publish transiently unavailable; retrying with backoff"
                    );
                    sleep_until_stop(&self.stop, retry_delay(retry_ms, catalog_errors)).await;
                }
                Err(error) => return Err(error),
            }
        }

        if let Err(error) = self.sync_signature_policy().await {
            if is_revocation(&error) {
                return Err(error);
            }
            tracing::warn!(
                code = %error.code,
                message = %error.message,
                "managed signature policy sync failed; refusing unsigned tasks until synced"
            );
        }

        let live: Rc<RefCell<HashMap<String, LiveTask>>> = Rc::new(RefCell::new(HashMap::new()));
        let mut settling: HashMap<(String, String, u64), ControlSettlement> = HashMap::new();
        let targets: Rc<HashMap<String, CapabilityTarget>> =
            Rc::new(capability_targets(&self.config)?);
        let lane = self.lane(targets.clone());

        // Startup reconciliation: launched-before-stop records settle as
        // unknown and accepted-but-never-launched records settle as
        // failed — in both cases without any effect replay. The uploader
        // snapshot is the single owner of outcome retries.
        for record in journal::unresolved_records(&self.data_dir)? {
            let (state, error_code) = match record.state.as_str() {
                "launched" => (
                    ManagedTaskOutcomeState::Unknown,
                    "managed_execution_unknown",
                ),
                _ => (ManagedTaskOutcomeState::Failed, "managed_execution_failed"),
            };
            let outcome = ManagedTaskOutcome {
                task_id: record.task_id.clone(),
                lease_id: record.lease_id.clone(),
                lease_seq: record.lease_seq,
                state,
                result: Value::Null,
                error_code: Some(error_code.to_string()),
            };
            let data_dir = self.data_dir.clone();
            let task_id = record.task_id.clone();
            lane.blocking(move || journal::record_outcome(&data_dir, &task_id, outcome))
                .await?;
        }
        self.uploader.bootstrap()?;

        // The single uploader lane — independent of poll/control; a stalled
        // upload never blocks heartbeats, polls or cancellations.
        let uploader_task = {
            let uploader = self.uploader.clone();
            let stop = self.stop.clone();
            tokio::task::spawn_local(async move {
                // One more drain after stop may still land; failures stay
                // durably pending for the next run — never retried forever.
                let mut drained_after_stop = false;
                let mut failures = 0u32;
                loop {
                    let progressed = uploader.drain_once().await;
                    let idle = uploader.pending.borrow().is_empty();
                    if stop.load(Ordering::SeqCst) {
                        if idle || drained_after_stop {
                            break;
                        }
                        drained_after_stop = true;
                    }
                    failures = if progressed || idle {
                        0
                    } else {
                        failures.saturating_add(1)
                    };
                    tokio::select! {
                        biased;
                        _ = uploader.wake.notified() => failures = 0,
                        _ = tokio::time::sleep(retry_delay(
                            uploader.config.upload_retry_ms(), failures,
                        )), if !idle => {}
                    }
                }
            })
        };

        // Admission stays open until stop; after stop, control-only
        // polling continues while live work — including permission
        // waiters — drains. A storage failure pauses admission without
        // propagating out of healthy work.
        let mut consecutive_poll_errors = 0u32;
        let mut consecutive_spin_polls = 0u32;
        let mut consecutive_idle_polls = 0u32;
        let mut consecutive_wake_errors = 0u32;
        let mut wake_supported = true;
        let mut wake_confirmed = false;
        let mut last_poll_fingerprint = None;
        let settled = Rc::new(tokio::sync::Notify::new());
        let (idle_base_ms, idle_cap_ms) = self.config.idle_poll_intervals_ms();
        let control_interval = Duration::from_millis(self.config.mailbox.poll_interval_ms());
        let explicit_interval =
            Duration::from_millis(self.config.mailbox.poll_interval_ms.unwrap_or(0));
        loop {
            // Observe finished lanes — a panicked/aborted task whose record
            // is launched-but-unresolved settles as durable unknown.
            let finished: Vec<String> = live
                .borrow()
                .iter()
                .filter(|(_, task)| task.handle.is_finished())
                .map(|(id, _)| id.clone())
                .collect();
            for task_id in finished {
                let Some(mut task) = live.borrow_mut().remove(&task_id) else {
                    continue;
                };
                let failure = match task.handle.await {
                    Ok(Ok(())) => continue,
                    Ok(Err(error)) => error,
                    Err(_) => entry_error(
                        "managed_execution_failed",
                        "The managed execution was interrupted.",
                    ),
                };
                let failure = task.settlement_error.get_or_insert(failure).clone();
                let task_lane = lane.clone();
                let assignment = task.assignment.clone();
                let owner = self.owner.clone();
                task.handle = spawn_poll_lane(&settled, async move {
                    let _owner = owner;
                    task_lane.reconcile_failure(&assignment, &failure).await
                });
                live.borrow_mut().insert(task_id, task);
            }

            // Observe finished control settlements — a completed settle is
            // removed; a failed or panicked handle respawns the same
            // control so the cancellation is never silently dropped.
            let finished_controls: Vec<(String, String, u64)> = settling
                .iter()
                .filter(|(_, settlement)| settlement.handle.is_finished())
                .map(|(key, _)| key.clone())
                .collect();
            for key in finished_controls {
                let Some(mut settlement) = settling.remove(&key) else {
                    continue;
                };
                match settlement.handle.await {
                    Ok(Ok(true)) => self.uploader.notify(&settlement.control.task_id),
                    Ok(Ok(false)) => {}
                    Ok(Err(_)) | Err(_) => {
                        settlement.handle =
                            self.spawn_control_settlement(&lane, &settlement.control, &settled);
                        settling.insert(key, settlement);
                    }
                }
            }

            let admission_open = !self.stop.load(Ordering::SeqCst);
            if !admission_open && live.borrow().is_empty() && settling.is_empty() {
                break;
            }
            let admission_open = admission_open
                && settling.is_empty()
                && !live
                    .borrow()
                    .values()
                    .any(|task| task.settlement_error.is_some());
            let live_count = live.borrow().len();
            let capacity = self.config.concurrency();
            let data_dir = self.data_dir.clone();
            // A pending-ACK read failure pauses admission and keeps
            // control-only polling — it is never propagated out of live work.
            let (batch_size, acks) = match lane
                .blocking(move || journal::pending_ack_batch(&data_dir))
                .await
            {
                Ok(acks) => {
                    let batch_size = if !admission_open || live_count >= capacity {
                        0
                    } else {
                        (capacity - live_count) as u32
                    };
                    (batch_size, acks)
                }
                Err(_) => (0, Vec::new()),
            };
            {
                let data_dir = self.data_dir.clone();
                let max_retained = self.config.mailbox.max_retained_tasks;
                let _ = lane
                    .blocking(move || journal::prune_mailbox(&data_dir, max_retained))
                    .await;
            }
            let request = ManagedPollRequest {
                batch_size,
                wait_ms: if batch_size == 0 || wake_confirmed {
                    0
                } else {
                    self.config.poll_wait_ms()
                },
                lease_timeout_ms: self.config.lease_timeout_ms(),
                acknowledged_permission_ids: acks.clone(),
            };
            let poll_started = Instant::now();
            let poll = match self.transport.poll(&request).await {
                Ok(poll) if poll.protocol == super::wire::MANAGED_ENDPOINT_PROTOCOL => poll,
                Err(error) if is_revocation(&error) => {
                    // Definitive revocation is not a transient outage:
                    // admission closes and live execution is explicitly cancelled.
                    self.stop.store(true, Ordering::SeqCst);
                    for task in live.borrow().values() {
                        task.cancel.send_replace(true);
                    }
                    continue;
                }
                _ => {
                    // Neither transport failures nor invalid replies clear ACKs
                    // or affect live work. Retry only the poll.
                    consecutive_poll_errors = consecutive_poll_errors.saturating_add(1);
                    consecutive_idle_polls = 0;
                    tokio::time::sleep(retry_delay(retry_ms, consecutive_poll_errors)).await;
                    continue;
                }
            };
            let elapsed = poll_started.elapsed();
            consecutive_poll_errors = 0;
            let fingerprint = PollFingerprint::from_response(&poll);
            let empty = fingerprint.is_none();
            // A replay can spawn a short-lived lane without doing new work.
            // Compare lease/control identities, not the number of spawned lanes.
            let spinning = if fingerprint.is_some() {
                fingerprint == last_poll_fingerprint
            } else {
                elapsed < Duration::from_millis(request.wait_ms) / 2
            };
            last_poll_fingerprint = fingerprint;
            consecutive_spin_polls = if spinning {
                consecutive_spin_polls.saturating_add(1)
            } else {
                0
            };
            // The sent ACK batch clears only on a successful response.
            if !acks.is_empty() {
                let data_dir = self.data_dir.clone();
                let sent = acks.clone();
                let _ = lane
                    .blocking(move || journal::clear_acks(&data_dir, &sent))
                    .await;
            }

            // Durably apply permission resolutions before acknowledging;
            // the server repeats unacknowledged resolutions.
            for resolution in &poll.permission_resolutions {
                let data_dir = self.data_dir.clone();
                let task_id = resolution.task_id.clone();
                let permission_id = resolution.permission_id.clone();
                let value = resolution.resolution.clone();
                let lease_id = resolution.lease_id.clone();
                let lease_seq = resolution.lease_seq;
                let applied = lane
                    .blocking(move || {
                        // The resolution must bind the exact recorded
                        // task/lease and the stored prompt/options — a
                        // foreign or stale lease is rejected outright.
                        let record =
                            journal::load_record(&data_dir, &task_id)?.ok_or_else(|| {
                                entry_error(
                                    "managed_permission_foreign",
                                    "The managed permission resolution is not for this device.",
                                )
                            })?;
                        if record.lease_id != lease_id || record.lease_seq != lease_seq {
                            return Err(entry_error(
                                "managed_permission_foreign",
                                "The managed permission resolution is not for this lease.",
                            ));
                        }
                        let prompt =
                            record
                                .permission_prompts
                                .get(&permission_id)
                                .ok_or_else(|| {
                                    entry_error(
                                "managed_permission_foreign",
                                "The managed permission resolution is not for a pending prompt.",
                            )
                                })?;
                        // The selected option must be an exact stored
                        // opaque option id — no trimming, no coercion.
                        let selected = value
                            .get("selectedOptionId")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| {
                                entry_error(
                                    "managed_permission_invalid",
                                    "The managed permission resolution selects no option.",
                                )
                            })?;
                        let valid = prompt
                            .get("options")
                            .and_then(|v| v.as_array())
                            .is_some_and(|options| {
                                options.iter().any(|option| {
                                    option.get("optionId").and_then(|v| v.as_str())
                                        == Some(selected)
                                })
                            });
                        if !valid {
                            return Err(entry_error(
                                "managed_permission_invalid",
                                "The managed permission resolution selects an unknown option.",
                            ));
                        }
                        journal::record_permission_resolution(
                            &data_dir,
                            &task_id,
                            &permission_id,
                            &value,
                        )
                    })
                    .await;
                if applied.is_ok() {
                    if let Some(waiter) = self
                        .permission_waiters
                        .borrow_mut()
                        .remove(&resolution.permission_id)
                    {
                        let selected = resolution
                            .resolution
                            .get("selectedOptionId")
                            .and_then(|v| v.as_str())
                            .map(|id| ExecutionPermissionResolution::Selected {
                                option_id: id.to_string(),
                            })
                            .unwrap_or(ExecutionPermissionResolution::Cancelled);
                        let _ = waiter.send(selected);
                    }
                }
            }

            for control in &poll.controls {
                if control.kind != "cancel" {
                    continue;
                }
                let live_cancel = live
                    .borrow()
                    .get(&control.task_id)
                    .filter(|task| {
                        live_matches(task, &control.task_id, &control.lease_id, control.lease_seq)
                    })
                    .map(|task| task.cancel.clone());
                match live_cancel {
                    // send_replace persists the value even before any
                    // receiver subscribes.
                    Some(cancel) => {
                        cancel.send_replace(true);
                        #[cfg(test)]
                        if let Some(hooks) =
                            super::test_hooks::get(&self.data_dir, &control.task_id)
                        {
                            hooks.cancel_seen.notify();
                        }
                    }
                    None => {
                        let key = (
                            control.task_id.clone(),
                            control.lease_id.clone(),
                            control.lease_seq,
                        );
                        if let std::collections::hash_map::Entry::Vacant(entry) =
                            settling.entry(key)
                        {
                            let handle = self.spawn_control_settlement(&lane, control, &settled);
                            entry.insert(ControlSettlement {
                                control: control.clone(),
                                handle,
                            });
                        }
                    }
                }
            }

            for assignment in &poll.assignments {
                if !admission_open {
                    break;
                }
                if live.borrow().contains_key(&assignment.task_id)
                    || live.borrow().len() >= capacity
                    || check_assignment_identity(&self.config, &targets, assignment).is_err()
                {
                    continue;
                }
                // A cancel control delivered in the same poll as the
                // assignment still applies: the channel starts cancelled so
                // the task is journaled and settled — never started.
                let (cancel, _rx) =
                    tokio::sync::watch::channel(poll.controls.iter().any(|control| {
                        control.kind == "cancel"
                            && control.task_id == assignment.task_id
                            && control.lease_id == assignment.lease_id
                            && control.lease_seq == assignment.lease_seq
                    }));
                let task_lane = lane.clone();
                let task_assignment = assignment.clone();
                let task_id = assignment.task_id.clone();
                let lane_cancel = cancel.clone();
                let owner = self.owner.clone();
                let handle = spawn_poll_lane(&settled, async move {
                    let _owner = owner;
                    task_lane
                        .execute_assignment(&task_assignment, &lane_cancel)
                        .await
                });
                live.borrow_mut().insert(
                    task_id,
                    LiveTask {
                        assignment: assignment.clone(),
                        cancel,
                        handle,
                        settlement_error: None,
                    },
                );
            }

            let live_count = live.borrow().len();
            let idle = empty && acks.is_empty() && live_count == 0 && settling.is_empty();
            consecutive_idle_polls = if idle && batch_size > 0 {
                consecutive_idle_polls.saturating_add(1)
            } else {
                0
            };
            let mut delay = if batch_size == 0 {
                control_interval
            } else if consecutive_idle_polls > 0 {
                // This is a quiet gap after the response, independent of how
                // much time the server spent holding the long poll.
                exponential_delay(idle_base_ms, consecutive_idle_polls, 63, idle_cap_ms)
            } else if empty && request.wait_ms == 0 {
                // Explicit short polling must not loop unpaced with live work.
                Duration::from_millis(idle_base_ms)
            } else {
                explicit_interval
            };
            if spinning {
                delay = delay.max(exponential_delay(
                    retry_ms.min(MAX_SPIN_BASE_MS),
                    consecutive_spin_polls,
                    // The sixth doubling reaches the production cap after 32s.
                    6,
                    retry_ms.saturating_mul(12).min(MAX_RETRY_MS),
                ));
            }
            if delay.is_zero() {
                continue;
            }
            if idle && batch_size > 0 && wake_supported {
                match self.transport.wait_for_wake(&self.stop).await {
                    Ok(super::wake::WakeWaitOutcome::Woken) => {
                        wake_confirmed = true;
                        consecutive_wake_errors = 0;
                        consecutive_idle_polls = 0;
                        consecutive_spin_polls = 0;
                        continue;
                    }
                    Ok(super::wake::WakeWaitOutcome::Stopped) => {
                        continue;
                    }
                    Ok(super::wake::WakeWaitOutcome::Disconnected) => {
                        wake_confirmed = true;
                        consecutive_wake_errors = consecutive_wake_errors.saturating_add(1);
                        sleep_until_stop(&self.stop, retry_delay(retry_ms, consecutive_wake_errors))
                            .await;
                        continue;
                    }
                    Ok(super::wake::WakeWaitOutcome::Unsupported) => {
                        wake_supported = false;
                        sleep_until_stop(&self.stop, delay).await;
                    }
                    Err(error) if is_revocation(&error) => {
                        self.stop.store(true, Ordering::SeqCst);
                        for task in live.borrow().values() {
                            task.cancel.send_replace(true);
                        }
                        continue;
                    }
                    Err(_) => {
                        consecutive_wake_errors = consecutive_wake_errors.saturating_add(1);
                        sleep_until_stop(&self.stop, retry_delay(retry_ms, consecutive_wake_errors))
                            .await;
                        continue;
                    }
                }
            } else if live_count == 0 && settling.is_empty() {
                sleep_until_stop(&self.stop, delay).await;
            } else if batch_size == 0 || (!spinning && live_count >= capacity) {
                // A slot may have finished during the poll itself. Otherwise
                // wait for either the next control check or task settlement.
                if !live.borrow().values().any(|task| task.handle.is_finished())
                    && !settling
                        .values()
                        .any(|control| control.handle.is_finished())
                {
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = settled.notified() => {}
                    }
                }
            } else {
                tokio::time::sleep(delay).await;
            }
        }

        // Graceful stop: admission is closed; live work drains into durable
        // outcomes before this service returns — the LocalSet is never
        // dropped on top of healthy tasks.
        // The owned uploader lane is joined, not abandoned: a withheld
        // reply is aborted and still-unacknowledged outcomes stay durable
        // pending — recovered on the next run, never discarded.
        uploader_task.abort();
        let _ = uploader_task.await;
        Ok(())
    }

    /// Independent settlement lane for a cancel control on a non-live
    /// task — a stalled poll or an early stop never drops the control.
    fn spawn_control_settlement(
        &self,
        lane: &Lane,
        control: &ManagedPollControl,
        settled: &Rc<tokio::sync::Notify>,
    ) -> tokio::task::JoinHandle<Result<bool>> {
        let task_lane = lane.clone();
        let control = control.clone();
        let owner = self.owner.clone();
        spawn_poll_lane(settled, async move {
            let _owner = owner;
            task_lane.settle_cancelled_control(&control).await
        })
    }
}
