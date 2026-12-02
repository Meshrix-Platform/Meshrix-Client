//! Root GPUI workspace shell (`EntryWorkspace`): top status/action chrome,
//! left sidebar rail (`任务`, `代理`, `边界`, `接入`), master–detail main area,
//! and reflowing right-hand settings side panel.

use std::collections::HashMap;
use std::path::PathBuf;

use a4aa::{LaneSpec, StreamMode};
use gpui::{
    div, prelude::*, px, AnyElement, App, Context, CursorStyle, Entity, FontWeight, Render,
    ScrollHandle, Task, Window,
};
use meshrix_entry_core::managed::config::{ApprovalMode, ManagedConfig};
use meshrix_entry_core::managed::runtime::{ManagedOutputStream, ManagedRuntimeEvent};
use meshrix_entry_core::managed::service::ManagedServiceStatus;
use meshrix_entry_core::sandbox::{probe_sandbox_posture, SandboxMode};
use meshrix_entry_core::terminal::{TerminalLine, TerminalSanitizer};
use tokio::sync::mpsc;

use crate::assets::icons;
use crate::text_input::TextInput;
use crate::theme::{
    chrome_icon_button, icon, resolve_theme, status_capsule, ui_font_family, CapsuleTone,
    ThemePreference, ThemeTokens,
};
use crate::views::boundary::backend_short_label;
use crate::views::{agents, boundary, endpoint, settings, tasks};
use crate::worker::{BackendSnapshot, NoticeTone, WorkerBridge, WorkerCommand, WorkerEvent};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavTab {
    Tasks,
    Agents,
    Boundary,
    Endpoint,
}

impl NavTab {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tasks => "任务",
            Self::Agents => "代理",
            Self::Boundary => "边界",
            Self::Endpoint => "接入",
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            Self::Tasks => icons::TASKS,
            Self::Agents => icons::AGENTS,
            Self::Boundary => icons::BOUNDARY,
            Self::Endpoint => icons::ENDPOINT,
        }
    }

    pub fn all() -> [Self; 4] {
        [Self::Tasks, Self::Agents, Self::Boundary, Self::Endpoint]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskDetailViewMode {
    Stdout,
    Stderr,
    Audit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentDetailTarget {
    Profile(String),
    CustomAgent(Option<String>),
    CommandCapability(Option<String>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustomLaneChoice {
    PtyCli,
    StdioCli,
    Acp,
    Rpc,
    Serve,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoundarySelection {
    SandboxPosture,
    Workspace(Option<String>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndpointSelection {
    OriginAndEnroll,
    SignatureAndKeys(Option<String>),
}

pub struct WorkspaceInputs {
    pub prof_name: Entity<TextInput>,
    pub prof_desc: Entity<TextInput>,
    pub prof_model: Entity<TextInput>,
    pub prof_effort: Entity<TextInput>,
    pub prof_mode: Entity<TextInput>,
    pub prof_perm: Entity<TextInput>,
    pub prof_instructions: Entity<TextInput>,

    pub cap_id: Entity<TextInput>,
    pub cap_label: Entity<TextInput>,

    pub secret_ref: Entity<TextInput>,
    pub secret_val: Entity<TextInput>,

    pub custom_id: Entity<TextInput>,
    pub custom_name: Entity<TextInput>,
    pub custom_program: Entity<TextInput>,
    pub custom_spawn_args: Entity<TextInput>,
    pub custom_extra: Entity<TextInput>,

    pub cmd_id: Entity<TextInput>,
    pub cmd_label: Entity<TextInput>,
    pub cmd_exe: Entity<TextInput>,
    pub cmd_argv: Entity<TextInput>,
    pub cmd_cwd: Entity<TextInput>,

    pub ws_id: Entity<TextInput>,
    pub ws_label: Entity<TextInput>,
    pub ws_path: Entity<TextInput>,

    pub origin_url: Entity<TextInput>,
    pub private_ca_path: Entity<TextInput>,
    pub enroll_token: Entity<TextInput>,
    pub completion_code: Entity<TextInput>,
    pub login_org: Entity<TextInput>,
    pub login_cap: Entity<TextInput>,
    pub login_label: Entity<TextInput>,

    pub key_id: Entity<TextInput>,
    pub key_pub: Entity<TextInput>,
    pub key_label: Entity<TextInput>,

    pub tune_concurrency: Entity<TextInput>,
    pub tune_poll_ms: Entity<TextInput>,
    pub tune_heartbeat_ms: Entity<TextInput>,
}

impl WorkspaceInputs {
    fn new(cx: &mut App) -> Self {
        let defaults = ManagedConfig::default();
        let tuning_input = |cx: &mut App, value: String| {
            let placeholder = format!("默认 {value}");
            TextInput::new(cx, value, placeholder, true, false)
        };
        Self {
            prof_name: TextInput::new(cx, "", "例如 Codex 主力开发", false, false),
            prof_desc: TextInput::new(cx, "", "可选职责备注", false, false),
            prof_model: TextInput::new(cx, "", "留空使用代理默认模型", true, false),
            prof_effort: TextInput::new(cx, "", "low / medium / high", true, false),
            prof_mode: TextInput::new(cx, "", "可选执行模式", true, false),
            prof_perm: TextInput::new(cx, "", "可选代理权限预设", true, false),
            prof_instructions: TextInput::new(cx, "", "可选固定附加指令", false, false),

            cap_id: TextInput::new(cx, "", "例如 agent.codex", true, false),
            cap_label: TextInput::new(cx, "", "例如 Codex 研发代理", false, false),

            secret_ref: TextInput::new(cx, "", "例如 openai.api_key", true, false),
            secret_val: TextInput::new(cx, "", "输入密钥值", true, true),

            custom_id: TextInput::new(cx, "", "例如 local-runner", true, false),
            custom_name: TextInput::new(cx, "", "例如 本地自定义代理", false, false),
            custom_program: TextInput::new(cx, "", "/usr/local/bin/my-agent", true, false),
            custom_spawn_args: TextInput::new(cx, "", "例如 serve --stdio", true, false),
            custom_extra: TextInput::new(cx, "{prompt}", "{prompt} 或 RPC 方法名", true, false),

            cmd_id: TextInput::new(cx, "", "例如 cmd.cargo_test", true, false),
            cmd_label: TextInput::new(cx, "", "例如 运行工作区测试", false, false),
            cmd_exe: TextInput::new(cx, "", "例如 cargo", true, false),
            cmd_argv: TextInput::new(cx, "", "例如 test --workspace --locked", true, false),
            cmd_cwd: TextInput::new(cx, "", "留空则使用任务绑定的工作区", true, false),

            ws_id: TextInput::new(cx, "", "例如 repo.main", true, false),
            ws_label: TextInput::new(cx, "", "例如 主仓库目录", false, false),
            ws_path: TextInput::new(cx, "", "/abs/path/to/workspace", true, false),

            origin_url: TextInput::new(cx, "", "https://meshrix.example.org", true, false),
            private_ca_path: TextInput::new(cx, "", "/optional/path/to/ca.pem", true, false),
            completion_code: TextInput::new(cx, "", "XXXX-XXXX", true, true),
            login_org: TextInput::new(cx, "", "org_…", true, false),
            login_cap: TextInput::new(cx, "", "例如 org.example.review", true, false),
            login_label: TextInput::new(cx, "", "此设备的显示名称", false, false),
            enroll_token: TextInput::new(cx, "", "met_...", true, true),

            key_id: TextInput::new(cx, "", "例如 org.signing.2026", true, false),
            key_pub: TextInput::new(cx, "", "Base64URL 或 64 位 Hex 公钥", true, false),
            key_label: TextInput::new(cx, "", "例如 组织生产签名密钥", false, false),

            tune_concurrency: tuning_input(cx, defaults.concurrency().to_string()),
            tune_poll_ms: tuning_input(cx, defaults.poll_wait_ms().to_string()),
            tune_heartbeat_ms: tuning_input(cx, defaults.heartbeat_ms().to_string()),
        }
    }

    fn apply_theme(&self, pref: ThemePreference, cx: &mut App) {
        let all = [
            &self.prof_name,
            &self.prof_desc,
            &self.prof_model,
            &self.prof_effort,
            &self.prof_mode,
            &self.prof_perm,
            &self.prof_instructions,
            &self.cap_id,
            &self.cap_label,
            &self.secret_ref,
            &self.secret_val,
            &self.custom_id,
            &self.custom_name,
            &self.custom_program,
            &self.custom_spawn_args,
            &self.custom_extra,
            &self.cmd_id,
            &self.cmd_label,
            &self.cmd_exe,
            &self.cmd_argv,
            &self.cmd_cwd,
            &self.ws_id,
            &self.ws_label,
            &self.ws_path,
            &self.origin_url,
            &self.private_ca_path,
            &self.enroll_token,
            &self.completion_code,
            &self.login_org,
            &self.login_cap,
            &self.login_label,
            &self.key_id,
            &self.key_pub,
            &self.key_label,
            &self.tune_concurrency,
            &self.tune_poll_ms,
            &self.tune_heartbeat_ms,
        ];
        for input in all {
            input.update(cx, |inp, cx| inp.set_theme(pref, cx));
        }
    }
}

struct TaskTerminalBuffer {
    task_id: String,
    stream: ManagedOutputStream,
    sanitizer: TerminalSanitizer,
    next_offset: u64,
    total_bytes: u64,
}

impl TaskTerminalBuffer {
    fn new(task_id: String, stream: ManagedOutputStream) -> Self {
        Self {
            task_id,
            stream,
            sanitizer: TerminalSanitizer::default(),
            next_offset: 0,
            total_bytes: 0,
        }
    }
}

pub struct EntryWorkspace {
    cmd_tx: mpsc::UnboundedSender<WorkerCommand>,
    _event_task: Task<()>,

    pub nav_tab: NavTab,
    pub theme_pref: ThemePreference,
    pub settings_open: bool,

    pub snapshot: BackendSnapshot,
    pub notice: Option<(NoticeTone, String)>,
    pub logs: Vec<String>,

    pub selected_task_id: Option<String>,
    pub task_detail_mode: TaskDetailViewMode,
    pub terminal_follow: bool,
    pub terminal_scroll: ScrollHandle,
    terminal_buf: Option<TaskTerminalBuffer>,
    pub live_progress_by_task: HashMap<String, Vec<String>>,

    pub agent_detail_target: AgentDetailTarget,
    pub custom_lane_choice: CustomLaneChoice,
    pub cap_sandbox_mode: SandboxMode,
    pub cap_approval_mode: ApprovalMode,
    pub cap_require_signature: bool,
    pub cap_prompt_envelope: bool,
    pub cmd_sandbox_mode: SandboxMode,
    pub cmd_require_signature: bool,

    pub boundary_selection: BoundarySelection,
    pub endpoint_selection: EndpointSelection,
    pub allow_loopback_http: bool,

    synced_initial_forms: bool,
    pub inputs: WorkspaceInputs,
}

impl EntryWorkspace {
    pub fn new(data_dir: PathBuf, bridge: WorkerBridge, cx: &mut Context<Self>) -> Self {
        let WorkerBridge {
            cmd_tx,
            mut event_rx,
        } = bridge;
        let inputs = WorkspaceInputs::new(cx);

        let event_task = cx.spawn(async move |this, cx| {
            while let Some(ev) = event_rx.recv().await {
                if this
                    .update(cx, |ws, cx| {
                        ws.apply_worker_event(ev, cx);
                    })
                    .is_err()
                {
                    break;
                }
            }
        });

        let initial_snapshot = BackendSnapshot {
            data_dir,
            custody_kind: "initializing".to_string(),
            custody_available: true,
            status: ManagedServiceStatus {
                state: "unconfigured".to_string(),
                server_origin: String::new(),
                endpoint_id: None,
                organization_id: None,
                tenant_id: None,
                running: false,
                published_capabilities: Vec::new(),
                tasks_accepted: 0,
                tasks_launched: 0,
                tasks_resolved: 0,
                tasks_uploaded: 0,
            },
            gui_owns_runtime: false,
            stopping_runtime: false,
            config: ManagedConfig::default(),
            sandbox_posture: probe_sandbox_posture(),
            signature_policy: None,
            tasks: Vec::new(),
            active_task_ids: Vec::new(),
            pending_permissions: Vec::new(),
            profiles: Vec::new(),
            agents: Vec::new(),
            discovered_cards: Vec::new(),
        };

        Self {
            cmd_tx,
            _event_task: event_task,
            nav_tab: NavTab::Tasks,
            theme_pref: ThemePreference::System,
            settings_open: false,
            snapshot: initial_snapshot,
            notice: None,
            logs: Vec::new(),
            selected_task_id: None,
            task_detail_mode: TaskDetailViewMode::Stdout,
            terminal_follow: true,
            terminal_scroll: ScrollHandle::new(),
            terminal_buf: None,
            live_progress_by_task: HashMap::new(),
            agent_detail_target: AgentDetailTarget::CustomAgent(None),
            custom_lane_choice: CustomLaneChoice::PtyCli,
            cap_sandbox_mode: SandboxMode::WorkspaceWrite,
            cap_approval_mode: ApprovalMode::SandboxGuarded,
            cap_require_signature: false,
            cap_prompt_envelope: true,
            cmd_sandbox_mode: SandboxMode::WorkspaceWrite,
            cmd_require_signature: false,
            boundary_selection: BoundarySelection::SandboxPosture,
            endpoint_selection: EndpointSelection::OriginAndEnroll,
            allow_loopback_http: false,
            synced_initial_forms: false,
            inputs,
        }
    }

    pub fn send_cmd(&self, cmd: WorkerCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn set_theme_preference(&mut self, pref: ThemePreference, cx: &mut Context<Self>) {
        self.theme_pref = pref;
        self.inputs.apply_theme(pref, cx);
        cx.notify();
    }

    pub fn select_task(&mut self, task_id: String, cx: &mut Context<Self>) {
        let stream = match self.task_detail_mode {
            TaskDetailViewMode::Stderr => ManagedOutputStream::Stderr,
            _ => ManagedOutputStream::Stdout,
        };
        self.selected_task_id = Some(task_id.clone());
        self.terminal_buf = Some(TaskTerminalBuffer::new(task_id.clone(), stream));
        self.send_cmd(WorkerCommand::SelectWatchedTask {
            task_id: Some(task_id),
            stream,
            offset: 0,
        });
        cx.notify();
    }

    pub fn set_task_detail_mode(&mut self, mode: TaskDetailViewMode, cx: &mut Context<Self>) {
        if self.task_detail_mode == mode {
            return;
        }
        self.task_detail_mode = mode;
        if let Some(tid) = self.selected_task_id.clone() {
            match mode {
                TaskDetailViewMode::Stdout | TaskDetailViewMode::Stderr => {
                    let stream = if mode == TaskDetailViewMode::Stderr {
                        ManagedOutputStream::Stderr
                    } else {
                        ManagedOutputStream::Stdout
                    };
                    self.terminal_buf = Some(TaskTerminalBuffer::new(tid.clone(), stream));
                    self.send_cmd(WorkerCommand::SelectWatchedTask {
                        task_id: Some(tid),
                        stream,
                        offset: 0,
                    });
                }
                TaskDetailViewMode::Audit => {}
            }
        }
        cx.notify();
    }

    pub fn current_terminal_lines(&self) -> Vec<TerminalLine> {
        self.terminal_buf
            .as_ref()
            .map(|b| b.sanitizer.rendered_lines())
            .unwrap_or_default()
    }

    pub fn current_terminal_total_bytes(&self) -> u64 {
        self.terminal_buf.as_ref().map_or(0, |b| b.total_bytes)
    }

    pub fn current_terminal_plain_text(&self) -> String {
        self.current_terminal_lines()
            .into_iter()
            .map(|l| l.plain_text())
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn select_profile_editor(&mut self, profile_id: &str, cx: &mut Context<Self>) {
        self.agent_detail_target = AgentDetailTarget::Profile(profile_id.to_string());
        if let Some(pv) = self
            .snapshot
            .profiles
            .iter()
            .find(|p| p.profile.id == profile_id)
            .cloned()
        {
            self.inputs
                .prof_name
                .update(cx, |i, cx| i.set_text(pv.profile.name.clone(), cx));
            self.inputs.prof_desc.update(cx, |i, cx| {
                i.set_text(pv.description.clone().unwrap_or_default(), cx)
            });
            self.inputs.prof_model.update(cx, |i, cx| {
                i.set_text(pv.profile.model.clone().unwrap_or_default(), cx)
            });
            self.inputs.prof_effort.update(cx, |i, cx| {
                i.set_text(pv.profile.effort.clone().unwrap_or_default(), cx)
            });
            self.inputs.prof_mode.update(cx, |i, cx| {
                i.set_text(pv.profile.mode.clone().unwrap_or_default(), cx)
            });
            self.inputs.prof_perm.update(cx, |i, cx| {
                i.set_text(pv.profile.permission.clone().unwrap_or_default(), cx)
            });
            self.inputs.prof_instructions.update(cx, |i, cx| {
                i.set_text(pv.profile.instructions.clone().unwrap_or_default(), cx)
            });

            if let Some(cap) = self
                .snapshot
                .config
                .agent_profiles
                .iter()
                .find(|c| c.profile_id == profile_id)
                .cloned()
            {
                let pol = self.snapshot.config.capability_policy(&cap.capability_id);
                self.inputs
                    .cap_id
                    .update(cx, |i, cx| i.set_text(cap.capability_id.clone(), cx));
                self.inputs
                    .cap_label
                    .update(cx, |i, cx| i.set_text(cap.label.clone(), cx));
                self.cap_sandbox_mode = pol.sandbox_mode;
                self.cap_approval_mode = pol.approval_mode;
                self.cap_require_signature = pol.require_signature;
                self.cap_prompt_envelope = pol.prompt_envelope;
            } else {
                let default_cap_id = format!("agent.{}", pv.profile.id);
                let default_label = if pv.profile.name.is_empty() {
                    pv.profile.id.clone()
                } else {
                    pv.profile.name.clone()
                };
                self.inputs
                    .cap_id
                    .update(cx, |i, cx| i.set_text(default_cap_id, cx));
                self.inputs
                    .cap_label
                    .update(cx, |i, cx| i.set_text(default_label, cx));
                self.cap_sandbox_mode = SandboxMode::WorkspaceWrite;
                self.cap_approval_mode = ApprovalMode::SandboxGuarded;
                self.cap_require_signature = false;
                self.cap_prompt_envelope = true;
            }
        }
        cx.notify();
    }

    pub fn select_custom_agent_editor(&mut self, agent_id: Option<&str>, cx: &mut Context<Self>) {
        self.agent_detail_target = AgentDetailTarget::CustomAgent(agent_id.map(str::to_string));
        if let Some(entry) =
            agent_id.and_then(|aid| self.snapshot.agents.iter().find(|a| a.id == aid).cloned())
        {
            self.inputs
                .custom_id
                .update(cx, |i, cx| i.set_text(entry.spec.id.clone(), cx));
            self.inputs.custom_name.update(cx, |i, cx| {
                i.set_text(entry.spec.client_name.clone().unwrap_or_default(), cx)
            });
            self.inputs.custom_program.update(cx, |i, cx| {
                i.set_text(entry.spec.command.program.clone(), cx)
            });
            self.inputs.custom_spawn_args.update(cx, |i, cx| {
                i.set_text(entry.spec.command.args.join(" "), cx)
            });
            match &entry.spec.lane {
                LaneSpec::Cli(cli) => {
                    self.custom_lane_choice = if cli.stream == StreamMode::Pty {
                        CustomLaneChoice::PtyCli
                    } else {
                        CustomLaneChoice::StdioCli
                    };
                    self.inputs
                        .custom_extra
                        .update(cx, |i, cx| i.set_text(cli.args.join(" "), cx));
                }
                LaneSpec::Acp { .. } => {
                    self.custom_lane_choice = CustomLaneChoice::Acp;
                    self.inputs
                        .custom_extra
                        .update(cx, |i, cx| i.set_text("", cx));
                }
                LaneSpec::Rpc(rpc) => {
                    self.custom_lane_choice = CustomLaneChoice::Rpc;
                    self.inputs
                        .custom_extra
                        .update(cx, |i, cx| i.set_text(rpc.prompt.method.clone(), cx));
                }
                LaneSpec::Serve { .. } => {
                    self.custom_lane_choice = CustomLaneChoice::Serve;
                    self.inputs
                        .custom_extra
                        .update(cx, |i, cx| i.set_text("", cx));
                }
            }
        } else {
            self.inputs.custom_id.update(cx, |i, cx| i.set_text("", cx));
            self.inputs
                .custom_name
                .update(cx, |i, cx| i.set_text("", cx));
            self.inputs
                .custom_program
                .update(cx, |i, cx| i.set_text("", cx));
            self.inputs
                .custom_spawn_args
                .update(cx, |i, cx| i.set_text("", cx));
            self.inputs
                .custom_extra
                .update(cx, |i, cx| i.set_text("{prompt}", cx));
            self.custom_lane_choice = CustomLaneChoice::PtyCli;
        }
        cx.notify();
    }

    pub fn select_command_editor(&mut self, cap_id: Option<&str>, cx: &mut Context<Self>) {
        self.agent_detail_target = AgentDetailTarget::CommandCapability(cap_id.map(str::to_string));
        if let Some(cmd) = cap_id.and_then(|cid| {
            self.snapshot
                .config
                .commands
                .iter()
                .find(|c| c.capability_id == cid)
                .cloned()
        }) {
            let pol = self.snapshot.config.capability_policy(&cmd.capability_id);
            self.inputs
                .cmd_id
                .update(cx, |i, cx| i.set_text(cmd.capability_id, cx));
            self.inputs
                .cmd_label
                .update(cx, |i, cx| i.set_text(cmd.label, cx));
            self.inputs
                .cmd_exe
                .update(cx, |i, cx| i.set_text(cmd.executable, cx));
            self.inputs
                .cmd_argv
                .update(cx, |i, cx| i.set_text(cmd.argv.join(" "), cx));
            self.inputs.cmd_cwd.update(cx, |i, cx| {
                i.set_text(cmd.working_dir.unwrap_or_default(), cx)
            });
            self.cmd_sandbox_mode = pol.sandbox_mode;
            self.cmd_require_signature = pol.require_signature;
        } else {
            self.inputs.cmd_id.update(cx, |i, cx| i.set_text("", cx));
            self.inputs.cmd_label.update(cx, |i, cx| i.set_text("", cx));
            self.inputs.cmd_exe.update(cx, |i, cx| i.set_text("", cx));
            self.inputs.cmd_argv.update(cx, |i, cx| i.set_text("", cx));
            self.inputs.cmd_cwd.update(cx, |i, cx| i.set_text("", cx));
            self.cmd_sandbox_mode = SandboxMode::WorkspaceWrite;
            self.cmd_require_signature = false;
        }
        cx.notify();
    }

    pub fn select_workspace_editor(&mut self, ws_id: Option<&str>, cx: &mut Context<Self>) {
        self.boundary_selection = BoundarySelection::Workspace(ws_id.map(str::to_string));
        if let Some(w) = ws_id.and_then(|wid| {
            self.snapshot
                .config
                .workspaces
                .iter()
                .find(|w| w.workspace_id == wid)
                .cloned()
        }) {
            self.inputs
                .ws_id
                .update(cx, |i, cx| i.set_text(w.workspace_id, cx));
            self.inputs
                .ws_label
                .update(cx, |i, cx| i.set_text(w.label, cx));
            self.inputs
                .ws_path
                .update(cx, |i, cx| i.set_text(w.path, cx));
        } else {
            self.inputs.ws_id.update(cx, |i, cx| i.set_text("", cx));
            self.inputs.ws_label.update(cx, |i, cx| i.set_text("", cx));
            self.inputs.ws_path.update(cx, |i, cx| i.set_text("", cx));
        }
        cx.notify();
    }

    pub fn select_trusted_key_editor(&mut self, key_id: Option<&str>, cx: &mut Context<Self>) {
        self.endpoint_selection = EndpointSelection::SignatureAndKeys(key_id.map(str::to_string));
        if let Some(k) = key_id.and_then(|kid| {
            self.snapshot
                .config
                .security
                .trusted_keys
                .iter()
                .find(|k| k.key_id == kid)
                .cloned()
        }) {
            self.inputs
                .key_id
                .update(cx, |i, cx| i.set_text(k.key_id, cx));
            self.inputs
                .key_pub
                .update(cx, |i, cx| i.set_text(k.public_key, cx));
            self.inputs
                .key_label
                .update(cx, |i, cx| i.set_text(k.label.unwrap_or_default(), cx));
        } else {
            self.inputs.key_id.update(cx, |i, cx| i.set_text("", cx));
            self.inputs.key_pub.update(cx, |i, cx| i.set_text("", cx));
            self.inputs.key_label.update(cx, |i, cx| i.set_text("", cx));
        }
        cx.notify();
    }

    fn apply_worker_event(&mut self, ev: WorkerEvent, cx: &mut Context<Self>) {
        match ev {
            WorkerEvent::EnrollmentConfirmed => cx.activate(true),
            WorkerEvent::OpenAccountPortal(url) => {
                cx.open_url(&url);
                self.notice = Some((
                    NoticeTone::Info,
                    "请在 Meshrix 网页登录并确认设备，本窗口会自动更新。".into(),
                ));
            }
            WorkerEvent::Snapshot(snap) => {
                let first_sync = !self.synced_initial_forms;
                self.synced_initial_forms = true;
                self.snapshot = *snap;

                if first_sync {
                    if !self.snapshot.config.server_origin.is_empty() {
                        let orig = self.snapshot.config.server_origin.clone();
                        self.inputs
                            .origin_url
                            .update(cx, |i, cx| i.set_text(orig, cx));
                    }
                    self.allow_loopback_http = self.snapshot.config.allow_insecure_loopback_http;
                    let conc = self.snapshot.config.concurrency().to_string();
                    let poll = self.snapshot.config.poll_wait_ms().to_string();
                    let hb = self.snapshot.config.heartbeat_ms().to_string();
                    self.inputs
                        .tune_concurrency
                        .update(cx, |i, cx| i.set_text(conc, cx));
                    self.inputs
                        .tune_poll_ms
                        .update(cx, |i, cx| i.set_text(poll, cx));
                    self.inputs
                        .tune_heartbeat_ms
                        .update(cx, |i, cx| i.set_text(hb, cx));

                    if self.snapshot.status.state == "unconfigured" {
                        self.nav_tab = NavTab::Endpoint;
                    }
                }

                if self.selected_task_id.is_none() {
                    if let Some(first_task) = self.snapshot.tasks.first() {
                        let tid = first_task.task_id.clone();
                        self.select_task(tid, cx);
                    }
                }

                if matches!(
                    self.agent_detail_target,
                    AgentDetailTarget::CustomAgent(None)
                ) {
                    if let Some(first_prof) = self.snapshot.profiles.first() {
                        let pid = first_prof.profile.id.clone();
                        self.select_profile_editor(&pid, cx);
                    }
                }
            }
            WorkerEvent::TaskOutput {
                task_id,
                stream,
                chunk,
            } => {
                if let Some(buf) = self
                    .terminal_buf
                    .as_mut()
                    .filter(|b| b.task_id == task_id && b.stream == stream)
                {
                    if chunk.offset == 0 && buf.next_offset > 0 {
                        buf.sanitizer.clear();
                        buf.next_offset = 0;
                    }
                    if chunk.offset == buf.next_offset && !chunk.bytes.is_empty() {
                        buf.sanitizer.push_bytes(&chunk.bytes);
                        buf.next_offset = chunk.next_offset;
                    }
                    buf.total_bytes = chunk.total_bytes;
                    if self.terminal_follow {
                        self.terminal_scroll.scroll_to_bottom();
                    }
                }
            }
            WorkerEvent::RuntimeEvent(rt_ev) => match rt_ev {
                ManagedRuntimeEvent::TaskStarted {
                    task_id,
                    capability_id,
                    ..
                } => {
                    self.push_log(format!("任务开始: {capability_id} ({task_id})"));
                    let auto_select = self.selected_task_id.is_none()
                        || self.selected_task_id.as_ref().is_some_and(|cur| {
                            !self.snapshot.active_task_ids.iter().any(|a| a == cur)
                        });
                    self.send_cmd(WorkerCommand::RefreshAll);
                    if auto_select {
                        self.select_task(task_id, cx);
                    }
                }
                ManagedRuntimeEvent::TaskProgress {
                    task_id,
                    kind,
                    text,
                } => {
                    let slot = self
                        .live_progress_by_task
                        .entry(task_id.clone())
                        .or_default();
                    for line in text.lines() {
                        if !line.trim().is_empty() {
                            slot.push(format!("[{kind}] {line}"));
                        }
                    }
                    if slot.len() > 600 {
                        let drop_n = slot.len() - 600;
                        slot.drain(..drop_n);
                    }
                    if self.selected_task_id.as_deref() == Some(task_id.as_str())
                        && self.terminal_follow
                    {
                        self.terminal_scroll.scroll_to_bottom();
                    }
                }
                ManagedRuntimeEvent::TaskFinished { task_id, state } => {
                    self.push_log(format!("任务结束: {task_id} ({state:?})"));
                    self.send_cmd(WorkerCommand::RefreshAll);
                }
                ManagedRuntimeEvent::TaskQuarantined {
                    task_id,
                    capability_id,
                    reasons,
                } => {
                    self.push_log(format!(
                        "任务已隔离: {capability_id} ({task_id}) — {}",
                        reasons.join("; ")
                    ));
                    self.send_cmd(WorkerCommand::RefreshAll);
                }
                ManagedRuntimeEvent::PermissionPending(req) => {
                    self.push_log(format!(
                        "本地审批挂起: {} · {}",
                        req.task_id, req.prompt.tool_call.title
                    ));
                    let tid = req.task_id.clone();
                    if !self
                        .snapshot
                        .pending_permissions
                        .iter()
                        .any(|p| p.permission_id == req.permission_id)
                    {
                        self.snapshot.pending_permissions.push(*req);
                    }
                    self.nav_tab = NavTab::Tasks;
                    if self.selected_task_id.as_deref() != Some(tid.as_str()) {
                        self.select_task(tid, cx);
                    }
                }
                ManagedRuntimeEvent::PermissionResolved { permission_id, .. } => {
                    self.snapshot
                        .pending_permissions
                        .retain(|p| p.permission_id != permission_id);
                }
                ManagedRuntimeEvent::PolicySynced { .. } => {
                    self.send_cmd(WorkerCommand::RefreshAll);
                }
            },
            WorkerEvent::Notice { tone, message } => {
                self.notice = Some((tone, message));
            }
            WorkerEvent::Log(line) => {
                self.push_log(line);
            }
        }
        cx.notify();
    }

    fn push_log(&mut self, line: String) {
        self.logs.push(line);
        if self.logs.len() > 200 {
            let excess = self.logs.len() - 200;
            self.logs.drain(..excess);
        }
    }

    fn render_chrome_bar(&self, t: &ThemeTokens, cx: &mut Context<Self>) -> AnyElement {
        let status = &self.snapshot.status;
        let posture = &self.snapshot.sandbox_posture;

        let (enroll_tone, enroll_txt) = match status.state.as_str() {
            "enrolled" => (CapsuleTone::Active, "已注册"),
            "configured" => (CapsuleTone::Warn, "待注册"),
            _ => (CapsuleTone::Neutral, "未配置"),
        };

        let (sb_tone, sb_txt) = if posture.available {
            (CapsuleTone::Accent, backend_short_label(posture.backend))
        } else {
            (CapsuleTone::Danger, "沙盒缺失")
        };

        let (run_tone, run_txt) = if self.snapshot.stopping_runtime {
            (CapsuleTone::Warn, "排空停止中")
        } else if status.running {
            (
                CapsuleTone::Active,
                if self.snapshot.gui_owns_runtime {
                    "服务运行中"
                } else {
                    "外部进程运行中"
                },
            )
        } else {
            (CapsuleTone::Neutral, "服务已停止")
        };

        let runtime_btn = if self.snapshot.gui_owns_runtime {
            chrome_icon_button("chrome-stop-runtime", t, icons::STOP, false, true).on_click(
                cx.listener(|this, _, _, _cx| {
                    this.send_cmd(WorkerCommand::StopRuntime);
                }),
            )
        } else {
            chrome_icon_button("chrome-start-runtime", t, icons::PLAY, false, false).on_click(
                cx.listener(|this, _, _, _cx| {
                    this.send_cmd(WorkerCommand::StartRuntime);
                }),
            )
        };

        div()
            .h(px(42.0))
            .w_full()
            .px(px(12.0))
            .flex_shrink_0()
            .bg(t.chrome_bg)
            .border_b_1()
            .border_color(t.hairline)
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.0))
                    .child(gpui::img(icons::BRAND_LOGO).size(px(20.0)).flex_shrink_0())
                    .child(status_capsule(t, enroll_tone, enroll_txt))
                    .child(status_capsule(t, sb_tone, sb_txt))
                    .child(status_capsule(t, run_tone, run_txt)),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(6.0))
                    .child(runtime_btn)
                    .child(
                        chrome_icon_button("chrome-refresh", t, icons::REFRESH, false, false)
                            .on_click(cx.listener(|this, _, _, _cx| {
                                this.send_cmd(WorkerCommand::RefreshAll);
                            })),
                    )
                    .child(
                        chrome_icon_button(
                            "chrome-settings-toggle",
                            t,
                            icons::SETTINGS,
                            self.settings_open,
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings_open = !this.settings_open;
                            cx.notify();
                        })),
                    ),
            )
            .into_any_element()
    }

    fn render_sidebar(&self, t: &ThemeTokens, cx: &mut Context<Self>) -> AnyElement {
        let pending_perm_count = self.snapshot.pending_permissions.len();
        let active_task_count = self.snapshot.active_task_ids.len();
        let hover_bg = t.hover_bg;

        let nav_items: Vec<AnyElement> = NavTab::all()
            .into_iter()
            .enumerate()
            .map(|(idx, tab)| {
                let active = self.nav_tab == tab;
                let fg = if active { t.accent } else { t.fg_muted };
                let bg = if active {
                    t.selected_bg
                } else {
                    gpui::rgba(0x00000000).into()
                };

                let badge: Option<AnyElement> = if tab == NavTab::Tasks && pending_perm_count > 0 {
                    Some(
                        div()
                            .px(px(5.0))
                            .py(px(1.0))
                            .rounded(px(6.0))
                            .bg(t.red)
                            .text_size(px(10.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(gpui::rgb(0xffffff))
                            .child(pending_perm_count.to_string())
                            .into_any_element(),
                    )
                } else if tab == NavTab::Tasks && active_task_count > 0 {
                    Some(
                        div()
                            .px(px(5.0))
                            .py(px(1.0))
                            .rounded(px(6.0))
                            .bg(t.green_soft)
                            .text_size(px(10.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.green)
                            .child(active_task_count.to_string())
                            .into_any_element(),
                    )
                } else {
                    None
                };

                let mut btn = div()
                    .id(("sidebar-tab", idx))
                    .w_full()
                    .h(px(34.0))
                    .px(px(10.0))
                    .rounded(px(6.0))
                    .bg(bg)
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .cursor(CursorStyle::PointingHand)
                    .hover(move |s| if active { s } else { s.bg(hover_bg) })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.nav_tab = tab;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(8.0))
                            .child(icon(tab.icon(), fg))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(if active {
                                        FontWeight::SEMIBOLD
                                    } else {
                                        FontWeight::MEDIUM
                                    })
                                    .text_color(fg)
                                    .child(tab.label()),
                            ),
                    );
                if let Some(b) = badge {
                    btn = btn.child(b);
                }
                btn.into_any_element()
            })
            .collect();

        div()
            .w(px(112.0))
            .flex_shrink_0()
            .h_full()
            .bg(t.sidebar_bg)
            .border_r_1()
            .border_color(t.hairline)
            .p(px(8.0))
            .flex()
            .flex_col()
            .gap(px(4.0))
            .children(nav_items)
            .into_any_element()
    }

    fn render_notice_bar(&self, t: &ThemeTokens, cx: &mut Context<Self>) -> Option<AnyElement> {
        let (tone, msg) = self.notice.as_ref()?;
        let (fg, bg, border) = match tone {
            NoticeTone::Info => (t.accent, t.accent_soft, t.accent.opacity(0.45)),
            NoticeTone::Success => (t.green, t.green_soft, t.green.opacity(0.45)),
            NoticeTone::Warn => (t.amber, t.amber_soft, t.amber.opacity(0.45)),
            NoticeTone::Error => (t.red, t.red_soft, t.red.opacity(0.45)),
        };
        Some(
            div()
                .w_full()
                .h(px(30.0))
                .px(px(12.0))
                .flex_shrink_0()
                .bg(bg)
                .border_b_1()
                .border_color(border)
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .text_size(px(11.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(fg)
                        .min_w_0()
                        .overflow_hidden()
                        .child(msg.clone()),
                )
                .child(
                    chrome_icon_button("dismiss-notice-btn", t, icons::CLOSE, false, false)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.notice = None;
                            cx.notify();
                        })),
                )
                .into_any_element(),
        )
    }
}

impl Render for EntryWorkspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = resolve_theme(self.theme_pref, window.appearance());

        let chrome = self.render_chrome_bar(&t, cx);
        let notice = self.render_notice_bar(&t, cx);
        let sidebar = self.render_sidebar(&t, cx);

        let main_surface = match self.nav_tab {
            NavTab::Tasks => tasks::render_tasks_view(self, &t, cx),
            NavTab::Agents => agents::render_agents_view(self, &t, cx),
            NavTab::Boundary => boundary::render_boundary_view(self, &t, cx),
            NavTab::Endpoint => endpoint::render_endpoint_view(self, &t, cx),
        };

        let settings_side = self
            .settings_open
            .then(|| settings::render_settings_panel(self, &t, cx));

        let mut body_row = div()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .w_full()
            .flex()
            .flex_row()
            .overflow_hidden()
            .child(sidebar)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .min_h_0()
                    .overflow_hidden()
                    .child(main_surface),
            );
        if let Some(panel) = settings_side {
            body_row = body_row.child(panel);
        }

        let mut root = div()
            .size_full()
            .bg(t.app_bg)
            .text_color(t.fg)
            .font_family(ui_font_family())
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(chrome);
        if let Some(nb) = notice {
            root = root.child(nb);
        }
        root.child(body_row)
    }
}
