//! Real backend worker driving `ManagedService`, `FileAgentProfileRegistry`,
//! OS `CustodyAdapter`, and the single-owner `ManagedRuntime` on a dedicated
//! Tokio `LocalSet` thread.

use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use a4aa::{
    AgentSpec, CliLaneSpec, CommandSpec, EnvPolicy, LaneSpec, RpcCallSpec, RpcLaneSpec, StreamMode,
};
use awp::{Profile, ProfilePatch};
use meshrix_entry_core::agent::execution::{AgentDirectory, ExecutionPermissionResolution};
use meshrix_entry_core::agent::registry::{
    AgentCardAvailability, AgentLaneSummary, FileAgentProfileRegistry,
};
use meshrix_entry_core::agent::secrets::CustodySecretResolver;
use meshrix_entry_core::custody::{assert_custody_ref, CustodyAdapter};
use meshrix_entry_core::managed::config::{
    device_credential, managed_dir, select_managed_custody, set_server_origin,
    ExecutionSecurityPolicy, ManagedAgentSpec, ManagedCommandSpec, ManagedConfig,
    ManagedWorkspaceSpec,
};
use meshrix_entry_core::managed::journal::{self, ManagedJournalRecord};
use meshrix_entry_core::managed::runtime::{
    LivePermissionRequest, ManagedOutputChunk, ManagedOutputStream, ManagedRuntimeControl,
    ManagedRuntimeEvent,
};
use meshrix_entry_core::managed::service::{ManagedService, ManagedServiceStatus};
use meshrix_entry_core::managed::signature::TrustedSigningKey;
use meshrix_entry_core::sandbox::SandboxPostureReport;
use tokio::sync::mpsc;

/// Custom 4-lane agent form payload submitted from the Agents pane.
#[derive(Clone, Debug)]
pub enum CustomLaneForm {
    Cli { pty: bool, prompt_args: Vec<String> },
    Acp { prefer_load: bool },
    Rpc { prompt_method: String },
    Serve,
}

#[derive(Clone, Debug)]
pub struct CustomAgentInput {
    pub id: String,
    pub display_name: String,
    pub program: String,
    pub spawn_args: Vec<String>,
    pub lane: CustomLaneForm,
    pub is_update: bool,
}

#[derive(Clone, Debug)]
pub struct ProfileFormInput {
    pub profile_id: String,
    pub agent_id: String,
    pub name: String,
    pub description: Option<String>,
    pub model: Option<String>,
    pub effort: Option<String>,
    pub mode: Option<String>,
    pub permission: Option<String>,
    pub instructions: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ProfileView {
    pub profile: Profile,
    pub enabled: bool,
    pub description: Option<String>,
    pub transport: Option<String>,
    pub detected: Option<String>,
    pub lanes: Vec<AgentLaneSummary>,
}

#[derive(Clone, Debug)]
pub struct AgentEntryView {
    pub id: String,
    pub spec: AgentSpec,
    pub is_card: bool,
}

#[derive(Clone, Debug)]
pub struct BackendSnapshot {
    pub data_dir: PathBuf,
    pub custody_kind: String,
    pub custody_available: bool,
    pub status: ManagedServiceStatus,
    pub gui_owns_runtime: bool,
    pub stopping_runtime: bool,
    pub config: ManagedConfig,
    pub sandbox_posture: SandboxPostureReport,
    pub signature_policy: Option<serde_json::Value>,
    pub tasks: Vec<ManagedJournalRecord>,
    pub active_task_ids: Vec<String>,
    pub pending_permissions: Vec<LivePermissionRequest>,
    pub profiles: Vec<ProfileView>,
    pub agents: Vec<AgentEntryView>,
    pub discovered_cards: Vec<AgentCardAvailability>,
}

pub enum WorkerCommand {
    FinishLogin {
        code: String,
    },
    PortalLogin {
        organization: String,
        capability: String,
        label: String,
    },
    RefreshAll,
    DiscoverAgents,
    InitOrigin {
        origin: String,
        allow_loopback: bool,
        private_ca_pem_path: Option<String>,
    },
    Enroll {
        token: String,
    },
    SyncSignaturePolicy,
    StartRuntime,
    StopRuntime,
    SelectWatchedTask {
        task_id: Option<String>,
        stream: ManagedOutputStream,
        offset: u64,
    },
    KillTask {
        task_id: String,
    },
    ResolvePermission {
        permission_id: String,
        resolution: ExecutionPermissionResolution,
    },
    EnrollCard {
        card_id: String,
    },
    SelectAgentLane {
        agent_id: String,
        lane_index: usize,
    },
    SaveCustomAgent {
        input: CustomAgentInput,
    },
    RemoveAgent {
        agent_id: String,
    },
    UpsertProfile {
        input: ProfileFormInput,
    },
    SetProfileEnabled {
        profile_id: String,
        enabled: bool,
    },
    RemoveProfile {
        profile_id: String,
    },
    StoreSecret {
        reference: String,
        value: String,
    },
    SaveAgentCapability {
        capability_id: String,
        profile_id: String,
        label: String,
        enabled: bool,
        policy: ExecutionSecurityPolicy,
    },
    SetAgentCapabilityEnabled {
        capability_id: String,
        enabled: bool,
    },
    RemoveAgentCapability {
        capability_id: String,
    },
    SaveCommandCapability {
        capability_id: String,
        label: String,
        executable: String,
        argv: Vec<String>,
        working_dir: Option<String>,
        enabled: bool,
        policy: ExecutionSecurityPolicy,
    },
    SetCommandCapabilityEnabled {
        capability_id: String,
        enabled: bool,
    },
    RemoveCommandCapability {
        capability_id: String,
    },
    SaveWorkspace {
        workspace_id: String,
        label: String,
        path: String,
    },
    RemoveWorkspace {
        workspace_id: String,
    },
    SetGlobalRequireSignature {
        required: bool,
    },
    AddTrustedKey {
        key: TrustedSigningKey,
    },
    RemoveTrustedKey {
        key_id: String,
    },
    UpdateRuntimeTuning {
        concurrency: Option<u32>,
        poll_wait_ms: Option<u64>,
        heartbeat_ms: Option<u64>,
    },
}

#[derive(Clone, Debug)]
pub enum NoticeTone {
    Info,
    Success,
    Warn,
    Error,
}

#[derive(Clone, Debug)]
pub enum WorkerEvent {
    OpenAccountPortal(String),
    EnrollmentConfirmed,
    Snapshot(Box<BackendSnapshot>),
    TaskOutput {
        task_id: String,
        stream: ManagedOutputStream,
        chunk: ManagedOutputChunk,
    },
    RuntimeEvent(ManagedRuntimeEvent),
    Notice {
        tone: NoticeTone,
        message: String,
    },
    Log(String),
}

pub struct WorkerBridge {
    pub cmd_tx: mpsc::UnboundedSender<WorkerCommand>,
    pub event_rx: mpsc::UnboundedReceiver<WorkerEvent>,
}

pub fn spawn_worker(
    data_dir: PathBuf,
    wrap_secret: Option<[u8; 32]>,
) -> anyhow::Result<WorkerBridge> {
    let custody_box: Box<dyn CustodyAdapter> = select_managed_custody(&data_dir, wrap_secret)?;
    let custody: Arc<dyn CustodyAdapter> = Arc::from(custody_box);
    let service = ManagedService::open(data_dir.clone());

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<WorkerCommand>();
    let (event_tx, event_rx) = mpsc::unbounded_channel::<WorkerEvent>();

    std::thread::Builder::new()
        .name("meshrix-entry-worker".to_string())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build current-thread tokio runtime for entry-gui worker");
            rt.block_on(worker_main(service, custody, cmd_rx, event_tx));
        })?;

    Ok(WorkerBridge { cmd_tx, event_rx })
}

struct ActiveRuntimeSlot {
    handle: tokio::task::JoinHandle<meshrix_entry_core::Result<()>>,
    stop: Arc<AtomicBool>,
    control: ManagedRuntimeControl,
    forwarder: tokio::task::JoinHandle<()>,
    stopping: bool,
}

struct WatchedStream {
    task_id: String,
    stream: ManagedOutputStream,
    next_offset: u64,
}

fn send_notice(
    event_tx: &mpsc::UnboundedSender<WorkerEvent>,
    tone: NoticeTone,
    msg: impl Into<String>,
) {
    let message = msg.into();
    let _ = event_tx.send(WorkerEvent::Log(message.clone()));
    let _ = event_tx.send(WorkerEvent::Notice { tone, message });
}

async fn worker_main(
    service: ManagedService,
    custody: Arc<dyn CustodyAdapter>,
    mut cmd_rx: mpsc::UnboundedReceiver<WorkerCommand>,
    event_tx: mpsc::UnboundedSender<WorkerEvent>,
) {
    tokio::task::LocalSet::new()
        .run_until(async move {
            let push = |ev: WorkerEvent| {
                let _ = event_tx.send(ev);
            };
            let push_log = |msg: String| {
                let _ = event_tx.send(WorkerEvent::Log(msg));
            };

            let agents_path = managed_dir(service.data_dir()).join("agents.json");
            let resolver = Arc::new(CustodySecretResolver {
                custody: custody.clone(),
            });
            let registry = match FileAgentProfileRegistry::open_explicit(agents_path, resolver) {
                Ok(reg) => reg,
                Err(e) => {
                    send_notice(&event_tx, NoticeTone::Error, format!("代理注册表打开失败: {e}"));
                    return;
                }
            };

            let mut discovered_cards: Vec<AgentCardAvailability> = registry
                .available_agent_cards()
                .unwrap_or_default();
            let mut runtime_slot: Option<ActiveRuntimeSlot> = None;
            let mut watched: Option<WatchedStream> = None;
            let mut login: Option<DesktopLoginTask> = None;

            let emit_snapshot = |runtime_slot: &Option<ActiveRuntimeSlot>,
                                 discovered_cards: &[AgentCardAvailability]| {
                match collect_snapshot(
                    &service,
                    custody.as_ref(),
                    &registry,
                    runtime_slot,
                    discovered_cards,
                ) {
                    Ok(snap) => push(WorkerEvent::Snapshot(Box::new(snap))),
                    Err(e) => push_log(format!("状态快照读取失败: {e}")),
                }
            };

            emit_snapshot(&runtime_slot, &discovered_cards);

            let mut live_tail_interval =
                tokio::time::interval(std::time::Duration::from_millis(750));
            live_tail_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                let should_poll_tail = runtime_slot
                    .as_ref()
                    .is_some_and(|s| !s.control.active_task_ids().is_empty())
                    || (runtime_slot.is_none() && watched.is_some());

                tokio::select! {
                    _ = live_tail_interval.tick(), if should_poll_tail => {
                        if let Some(w) = watched.as_mut() {
                            drain_spool_into_ui(&service, w, &event_tx);
                        }
                        if runtime_slot.is_none()
                            && service.runtime_running().unwrap_or(false)
                        {
                            emit_snapshot(&runtime_slot, &discovered_cards);
                        }
                    }
                    result = async {
                        match login.as_mut() {
                            Some(job) => job.await,
                            None => std::future::pending().await,
                        }
                    } => {
                        login = None;
                        match result {
                            Ok(Ok(receipt)) => {
                                let _ = event_tx.send(WorkerEvent::EnrollmentConfirmed);
                                let _ = service.sync_signature_policy(custody.as_ref()).await;
                                send_notice(&event_tx, NoticeTone::Success, format!("登录成功，设备已登记：{}",receipt.endpoint_id));
                            }
                            Ok(Err(e)) => send_notice(&event_tx, NoticeTone::Error, format!("桌面登录失败：{e}")),
                            Err(_) => send_notice(&event_tx, NoticeTone::Error, "桌面登录任务中断"),
                        }
                        emit_snapshot(&runtime_slot,&discovered_cards);
                    }
                    finished = async {
                        match runtime_slot.as_mut() {
                            Some(slot) => Some((&mut slot.handle).await),
                            None => std::future::pending().await,
                        }
                    } => {
                        if let Some(slot) = runtime_slot.take() {
                            slot.control.set_ui_attached(false);
                            slot.forwarder.abort();
                        }
                        match finished {
                            Some(Ok(Ok(()))) => send_notice(&event_tx, NoticeTone::Success, "受管执行服务已停止"),
                            Some(Ok(Err(e))) => send_notice(&event_tx, NoticeTone::Error, format!("执行服务异常退出: {e}")),
                            Some(Err(join_err)) => send_notice(&event_tx, NoticeTone::Error, format!("执行服务协程中断: {join_err}")),
                            None => {}
                        }
                        if let Some(w) = watched.as_mut() {
                            drain_spool_into_ui(&service, w, &event_tx);
                        }
                        emit_snapshot(&runtime_slot, &discovered_cards);
                    }
                    cmd = cmd_rx.recv() => {
                        let Some(cmd) = cmd else {
                            if let Some(slot) = runtime_slot.as_ref() {
                                slot.control.set_ui_attached(false);
                                slot.stop.store(true, Ordering::SeqCst);
                            }
                            break;
                        };

                        handle_command(
                            cmd,
                            &service,
                            &custody,
                            &mut login,
                            &registry,
                            &mut discovered_cards,
                            &mut runtime_slot,
                            &mut watched,
                            &event_tx,
                        ).await;
                    }
                }
            }
        })
        .await;
}

fn start_runtime_slot(
    service: &ManagedService,
    custody: &dyn CustodyAdapter,
    registry: &Rc<FileAgentProfileRegistry>,
    event_tx: &mpsc::UnboundedSender<WorkerEvent>,
) -> anyhow::Result<ActiveRuntimeSlot> {
    let config = service
        .config()?
        .ok_or_else(|| anyhow::anyhow!("请先在「接入」页配置服务端地址并完成注册"))?;
    if !config.configured() {
        anyhow::bail!("设备尚未完成组织注册，请先提交注册令牌");
    }
    let credential = device_credential(&config, custody)?;
    let agents_dir: Rc<dyn AgentDirectory> = registry.clone();
    let runtime = service
        .runtime(&config, &credential)?
        .with_agent_directory(agents_dir);
    let stop = runtime.stop_handle();
    let control = runtime.control_handle();
    let mut rx = control.subscribe();
    let tx_clone = event_tx.clone();
    let forwarder = tokio::task::spawn_local(async move {
        loop {
            match rx.recv().await {
                Ok(rt_ev) => {
                    let _ = tx_clone.send(WorkerEvent::RuntimeEvent(rt_ev));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    let handle = tokio::task::spawn_local(async move { runtime.run().await });
    Ok(ActiveRuntimeSlot {
        handle,
        stop,
        control,
        forwarder,
        stopping: false,
    })
}

/// Safely apply a `ManagedConfig` mutation:
/// - When no GUI runtime is running, saves directly under `runtime.owner.lock`.
/// - When THIS GUI owns an idle runtime (0 live tasks, 0 pending uploads),
///   cleanly cycles the runtime around the atomic save so `publish_catalog`
///   updates the Meshrix server immediately without requiring manual stop/start.
/// - When live tasks or pending uploads exist, refuses without interrupting
///   paid/in-flight work.
async fn mutate_managed_config(
    service: &ManagedService,
    custody: &dyn CustodyAdapter,
    registry: &Rc<FileAgentProfileRegistry>,
    runtime_slot: &mut Option<ActiveRuntimeSlot>,
    event_tx: &mpsc::UnboundedSender<WorkerEvent>,
    f: impl FnOnce(&mut ManagedConfig) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let mut config = service.config()?.unwrap_or_default();
    f(&mut config)?;

    if let Some(slot) = runtime_slot.as_ref() {
        let active = slot.control.active_task_ids();
        let pending_up = journal::pending_uploads(service.data_dir()).unwrap_or_default();
        if !active.is_empty() || !pending_up.is_empty() || slot.stopping {
            anyhow::bail!("当前有任务正在执行或待上报结果，待任务完成后再变更受管配置");
        }
        if let Some(old_slot) = runtime_slot.take() {
            old_slot.control.set_ui_attached(false);
            old_slot.stop.store(true, Ordering::SeqCst);
            old_slot.forwarder.abort();
            old_slot.handle.abort();
            let _ = old_slot.handle.await;
        }
        service.save_config(&config)?;
        let restarted = start_runtime_slot(service, custody, registry, event_tx)?;
        *runtime_slot = Some(restarted);
        Ok(())
    } else {
        service.save_config(&config)?;
        Ok(())
    }
}

type DesktopLoginTask = tokio::task::JoinHandle<
    meshrix_entry_core::Result<meshrix_entry_core::managed::service::ManagedEnrollReceipt>,
>;

#[allow(clippy::too_many_arguments)]
async fn handle_command(
    cmd: WorkerCommand,
    service: &ManagedService,
    custody_handle: &Arc<dyn CustodyAdapter>,
    login: &mut Option<DesktopLoginTask>,
    registry: &Rc<FileAgentProfileRegistry>,
    discovered_cards: &mut Vec<AgentCardAvailability>,
    runtime_slot: &mut Option<ActiveRuntimeSlot>,
    watched: &mut Option<WatchedStream>,
    event_tx: &mpsc::UnboundedSender<WorkerEvent>,
) {
    let custody = custody_handle.as_ref();
    let mut need_snapshot = true;

    match cmd {
        WorkerCommand::PortalLogin {
            organization,
            capability,
            label,
        } => {
            if login.is_some() {
                send_notice(event_tx, NoticeTone::Warn, "请完成已打开的浏览器登录。");
            } else if runtime_slot.is_some() {
                send_notice(
                    event_tx,
                    NoticeTone::Warn,
                    "设备运行中，请先核对当前登记状态。",
                );
            } else if organization.trim().is_empty()
                || capability.trim().is_empty()
                || label.trim().is_empty()
            {
                send_notice(
                    event_tx,
                    NoticeTone::Warn,
                    "请填写组织 ID、设备名称和允许的操作 ID。",
                );
            } else {
                let service = ManagedService::open(service.data_dir().to_owned());
                let custody = custody_handle.clone();
                let tx = event_tx.clone();
                *login = Some(tokio::task::spawn_local(async move {
                    service
                        .login(
                            custody.as_ref(),
                            organization.trim(),
                            capability.trim(),
                            label.trim(),
                            |prompt| {
                                let _ = tx.send(WorkerEvent::OpenAccountPortal(prompt.url));
                            },
                        )
                        .await
                }));
            }
        }
        WorkerCommand::FinishLogin { code } => {
            // Explicit handoff from polling to manual recovery. Only the
            // device holding the original credential can consume this code.
            if runtime_slot.is_some() {
                send_notice(event_tx, NoticeTone::Warn, "请先核对正在运行的设备。");
            } else {
                if let Some(job) = login.take() {
                    job.abort();
                    let _ = job.await;
                }
                let service = ManagedService::open(service.data_dir().to_owned());
                let custody = custody_handle.clone();
                *login = Some(tokio::task::spawn_local(async move {
                    service.finish_login(custody.as_ref(), &code).await
                }));
            }
        }
        WorkerCommand::RefreshAll => {
            if let Some(w) = watched.as_mut() {
                drain_spool_into_ui(service, w, event_tx);
            }
        }
        WorkerCommand::DiscoverAgents => match registry.available_agent_cards() {
            Ok(cards) => {
                let callable_count = cards.iter().filter(|c| c.callable).count();
                *discovered_cards = cards;
                send_notice(
                    event_tx,
                    NoticeTone::Success,
                    format!("本机扫描完成，发现 {callable_count} 个可调用代理"),
                );
            }
            Err(e) => send_notice(
                event_tx,
                NoticeTone::Error,
                format!("扫描本机代理失败: {e}"),
            ),
        },
        WorkerCommand::InitOrigin {
            origin,
            allow_loopback,
            private_ca_pem_path,
        } => {
            let res = mutate_managed_config(
                service,
                custody,
                registry,
                runtime_slot,
                event_tx,
                |config| {
                    config.allow_insecure_loopback_http = allow_loopback;
                    set_server_origin(config, origin.trim())?;
                    if let Some(ca_path) = private_ca_pem_path
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                    {
                        let pem = std::fs::read_to_string(&ca_path)?;
                        config.private_ca_pem = Some(pem);
                    }
                    Ok(())
                },
            )
            .await;
            match res {
                Ok(()) => send_notice(event_tx, NoticeTone::Success, "服务端地址已保存"),
                Err(e) => send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("保存服务端地址失败: {e}"),
                ),
            }
        }
        WorkerCommand::Enroll { token } => {
            let trimmed = token.trim().to_string();
            if trimmed.is_empty() {
                send_notice(event_tx, NoticeTone::Warn, "请输入组织注册令牌");
            } else if runtime_slot.is_some() {
                send_notice(event_tx, NoticeTone::Warn, "请先停止运行服务后再重新注册");
            } else {
                match service.enroll(custody, &trimmed).await {
                    Ok(receipt) => {
                        let _ = service.sync_signature_policy(custody).await;
                        send_notice(
                            event_tx,
                            NoticeTone::Success,
                            format!(
                                "设备已接入端点 {} ({:?})",
                                receipt.endpoint_id, receipt.state
                            ),
                        );
                    }
                    Err(e) => {
                        send_notice(event_tx, NoticeTone::Error, format!("设备注册失败: {e}"))
                    }
                }
            }
        }
        WorkerCommand::SyncSignaturePolicy => match service.sync_signature_policy(custody).await {
            Ok(Some(_)) => send_notice(event_tx, NoticeTone::Success, "组织签名策略已同步并落盘"),
            Ok(None) => send_notice(
                event_tx,
                NoticeTone::Success,
                "服务端未配置组织签名策略，已清空缓存",
            ),
            Err(e) => send_notice(
                event_tx,
                NoticeTone::Error,
                format!("同步签名策略失败: {e}"),
            ),
        },
        WorkerCommand::StartRuntime => {
            if runtime_slot.is_some() {
                send_notice(event_tx, NoticeTone::Warn, "受管执行服务已在运行中");
            } else {
                match start_runtime_slot(service, custody, registry, event_tx) {
                    Ok(slot) => {
                        *runtime_slot = Some(slot);
                        send_notice(event_tx, NoticeTone::Success, "受管执行服务已启动");
                    }
                    Err(e) => {
                        send_notice(event_tx, NoticeTone::Error, format!("启动服务失败: {e}"))
                    }
                }
            }
        }
        WorkerCommand::StopRuntime => {
            if let Some(slot) = runtime_slot.as_mut() {
                slot.stopping = true;
                slot.stop.store(true, Ordering::SeqCst);
                send_notice(
                    event_tx,
                    NoticeTone::Success,
                    "已关闭新任务准入，正在排空执行队列",
                );
            }
        }
        WorkerCommand::SelectWatchedTask {
            task_id,
            stream,
            offset,
        } => {
            need_snapshot = false;
            match task_id {
                Some(tid) => {
                    let mut w = WatchedStream {
                        task_id: tid,
                        stream,
                        next_offset: offset,
                    };
                    drain_spool_into_ui(service, &mut w, event_tx);
                    *watched = Some(w);
                }
                None => {
                    *watched = None;
                }
            }
        }

        WorkerCommand::KillTask { task_id } => {
            let killed = runtime_slot
                .as_ref()
                .is_some_and(|slot| slot.control.kill_task(&task_id));
            if killed {
                send_notice(
                    event_tx,
                    NoticeTone::Warn,
                    format!("已触发终止信号，正在回收任务 {task_id} 进程树"),
                );
            } else {
                send_notice(
                    event_tx,
                    NoticeTone::Warn,
                    "该任务当前不在本实例活跃进程表中",
                );
            }
        }
        WorkerCommand::ResolvePermission {
            permission_id,
            resolution,
        } => {
            if let Some(slot) = runtime_slot.as_ref() {
                match slot.control.resolve_permission(&permission_id, resolution) {
                    Ok(true) => {
                        send_notice(event_tx, NoticeTone::Success, "本地审批决定已记录并下发")
                    }
                    Ok(false) => {
                        send_notice(event_tx, NoticeTone::Warn, "该审批请求已失效或已处理")
                    }
                    Err(e) => {
                        send_notice(event_tx, NoticeTone::Error, format!("审批提交失败: {e}"))
                    }
                }
            } else {
                send_notice(event_tx, NoticeTone::Warn, "本地运行实例未启动");
            }
        }
        WorkerCommand::EnrollCard { card_id } => match registry.enroll_card(&card_id).await {
            Ok(profile) => {
                if let Ok(cards) = registry.available_agent_cards() {
                    *discovered_cards = cards;
                }
                send_notice(
                    event_tx,
                    NoticeTone::Success,
                    format!("已纳管代理 {}（默认配置 {}）", card_id, profile.id),
                );
            }
            Err(e) => send_notice(event_tx, NoticeTone::Error, format!("纳管代理失败: {e}")),
        },
        WorkerCommand::SelectAgentLane {
            agent_id,
            lane_index,
        } => match registry.select_primary_lane(&agent_id, lane_index).await {
            Ok(spec) => {
                if let Ok(cards) = registry.available_agent_cards() {
                    *discovered_cards = cards;
                }
                send_notice(
                    event_tx,
                    NoticeTone::Success,
                    format!("代理 {} 已切换至通道 {}", agent_id, lane_badge_name(&spec)),
                );
            }
            Err(e) => send_notice(event_tx, NoticeTone::Error, format!("切换通道失败: {e}")),
        },
        WorkerCommand::SaveCustomAgent { input } => {
            let res: anyhow::Result<()> = async {
                let id = input.id.trim().to_string();
                let program = input.program.trim().to_string();
                if id.is_empty() || program.is_empty() {
                    anyhow::bail!("代理 ID 与可执行程序路径不能为空");
                }
                let lane = match input.lane {
                    CustomLaneForm::Cli { pty, prompt_args } => {
                        let args = if prompt_args.is_empty() {
                            vec!["{prompt}".to_string()]
                        } else {
                            prompt_args
                        };
                        LaneSpec::Cli(Box::new(CliLaneSpec {
                            args,
                            stream: if pty {
                                StreamMode::Pty
                            } else {
                                StreamMode::Stdio
                            },
                            ..CliLaneSpec::default()
                        }))
                    }
                    CustomLaneForm::Acp { prefer_load } => LaneSpec::Acp {
                        mcp_servers: Vec::new(),
                        prefer_load,
                        auth_key: None,
                    },
                    CustomLaneForm::Rpc { prompt_method } => {
                        let method = if prompt_method.trim().is_empty() {
                            "prompt".to_string()
                        } else {
                            prompt_method.trim().to_string()
                        };
                        LaneSpec::Rpc(Box::new(RpcLaneSpec {
                            prompt: RpcCallSpec {
                                method,
                                params: serde_json::json!({ "prompt": "{prompt}" }),
                            },
                            kill_on_cancel: true,
                            ..RpcLaneSpec::default()
                        }))
                    }
                    CustomLaneForm::Serve => LaneSpec::Serve {
                        mcp_servers: Vec::new(),
                    },
                };
                let spec = AgentSpec {
                    id: id.clone(),
                    client_name: (!input.display_name.trim().is_empty())
                        .then(|| input.display_name.trim().to_string()),
                    lane,
                    command: CommandSpec {
                        program,
                        args: input.spawn_args,
                        cwd: None,
                        env: EnvPolicy::default(),
                    },
                    max_output_bytes: None,
                };
                if input.is_update {
                    registry.update_agent(&id, spec).await?;
                } else {
                    registry.register_agent(spec).await?;
                    let profile_name = if input.display_name.trim().is_empty() {
                        id.clone()
                    } else {
                        input.display_name.trim().to_string()
                    };
                    if registry.profile_details(&id)?.is_none() {
                        registry
                            .upsert_profile(
                                &id,
                                ProfilePatch {
                                    name: Some(profile_name),
                                    agent: Some(id.clone()),
                                    ..ProfilePatch::default()
                                },
                            )
                            .await?;
                    }
                }
                Ok(())
            }
            .await;
            match res {
                Ok(()) => send_notice(event_tx, NoticeTone::Success, "自定义代理配置已保存"),
                Err(e) => send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("保存自定义代理失败: {e}"),
                ),
            }
        }
        WorkerCommand::RemoveAgent { agent_id } => match registry.remove_agent(&agent_id).await {
            Ok(true) => {
                if let Ok(cards) = registry.available_agent_cards() {
                    *discovered_cards = cards;
                }
                send_notice(
                    event_tx,
                    NoticeTone::Success,
                    format!("已移除代理 {agent_id}"),
                );
            }
            Ok(false) => send_notice(event_tx, NoticeTone::Warn, "未找到该代理"),
            Err(e) => send_notice(event_tx, NoticeTone::Error, format!("移除代理失败: {e}")),
        },
        WorkerCommand::UpsertProfile { input } => {
            let res: anyhow::Result<()> = async {
                let pid = input.profile_id.trim();
                let aid = input.agent_id.trim();
                if pid.is_empty() || aid.is_empty() {
                    anyhow::bail!("Profile ID 与关联代理不能为空");
                }
                let mut patch = registry
                    .profile_details(pid)?
                    .map(|(existing, _, _)| existing.to_patch())
                    .unwrap_or_default();
                patch.agent = Some(aid.to_string());
                patch.name = Some(if input.name.trim().is_empty() {
                    pid.to_string()
                } else {
                    input.name.trim().to_string()
                });
                patch.model = clean_opt(input.model);
                patch.effort = clean_opt(input.effort);
                patch.mode = clean_opt(input.mode);
                patch.permission = clean_opt(input.permission);
                patch.instructions = clean_opt(input.instructions);
                registry.upsert_profile(pid, patch).await?;
                registry
                    .set_profile_description(pid, clean_opt(input.description))
                    .await?;
                Ok(())
            }
            .await;
            match res {
                Ok(()) => send_notice(event_tx, NoticeTone::Success, "Profile 配置已保存"),
                Err(e) => send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("保存 Profile 失败: {e}"),
                ),
            }
        }
        WorkerCommand::SetProfileEnabled {
            profile_id,
            enabled,
        } => {
            if let Err(e) = registry.set_profile_enabled(&profile_id, enabled).await {
                send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("更新启用状态失败: {e}"),
                );
            }
        }
        WorkerCommand::RemoveProfile { profile_id } => {
            let referenced = service.config().ok().flatten().is_some_and(|cfg| {
                cfg.agent_profiles
                    .iter()
                    .any(|c| c.profile_id == profile_id)
            });
            if referenced {
                send_notice(
                    event_tx,
                    NoticeTone::Warn,
                    "请先撤销该 Profile 关联的受管能力发布，再删除 Profile",
                );
            } else {
                match registry.remove_profile(&profile_id).await {
                    Ok(true) => send_notice(
                        event_tx,
                        NoticeTone::Success,
                        format!("已删除 Profile {profile_id}"),
                    ),
                    Ok(false) => send_notice(event_tx, NoticeTone::Warn, "Profile 不存在"),
                    Err(e) => send_notice(
                        event_tx,
                        NoticeTone::Error,
                        format!("删除 Profile 失败: {e}"),
                    ),
                }
            }
        }
        WorkerCommand::StoreSecret { reference, value } => {
            let ref_trimmed = reference.trim();
            if value.is_empty() {
                send_notice(event_tx, NoticeTone::Warn, "凭据值不能为空");
            } else {
                let res = assert_custody_ref(ref_trimmed)
                    .and_then(|valid_ref| custody.store_secret(valid_ref, value.as_bytes()));
                match res {
                    Ok(()) => send_notice(
                        event_tx,
                        NoticeTone::Success,
                        format!("密钥引用 {ref_trimmed} 已安全写入系统凭据库"),
                    ),
                    Err(e) => {
                        send_notice(event_tx, NoticeTone::Error, format!("写入凭据失败: {e}"))
                    }
                }
            }
        }
        WorkerCommand::SaveAgentCapability {
            capability_id,
            profile_id,
            label,
            enabled,
            policy,
        } => {
            let cap_id = capability_id.trim().to_string();
            let prof_id = profile_id.trim().to_string();
            let lbl = if label.trim().is_empty() {
                cap_id.clone()
            } else {
                label.trim().to_string()
            };
            let res = mutate_managed_config(
                service,
                custody,
                registry,
                runtime_slot,
                event_tx,
                |config| {
                    if let Some(existing) = config
                        .agent_profiles
                        .iter_mut()
                        .find(|a| a.capability_id == cap_id)
                    {
                        existing.profile_id = prof_id;
                        existing.label = lbl;
                        existing.enabled = enabled;
                        existing.revision = existing.revision.saturating_add(1);
                    } else {
                        config.agent_profiles.push(ManagedAgentSpec {
                            capability_id: cap_id.clone(),
                            profile_id: prof_id,
                            label: lbl,
                            revision: 1,
                            enabled,
                        });
                    }
                    config
                        .security
                        .capability_policies
                        .insert(cap_id.clone(), policy);
                    Ok(())
                },
            )
            .await;
            match res {
                Ok(()) => send_notice(
                    event_tx,
                    NoticeTone::Success,
                    format!("受管代理能力 {cap_id} 已保存"),
                ),
                Err(e) => send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("保存代理能力失败: {e}"),
                ),
            }
        }
        WorkerCommand::SetAgentCapabilityEnabled {
            capability_id,
            enabled,
        } => {
            let res = mutate_managed_config(
                service,
                custody,
                registry,
                runtime_slot,
                event_tx,
                |config| {
                    if let Some(existing) = config
                        .agent_profiles
                        .iter_mut()
                        .find(|a| a.capability_id == capability_id)
                    {
                        existing.enabled = enabled;
                    }
                    Ok(())
                },
            )
            .await;
            if let Err(e) = res {
                send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("切换能力开关失败: {e}"),
                );
            }
        }
        WorkerCommand::RemoveAgentCapability { capability_id } => {
            let res = mutate_managed_config(
                service,
                custody,
                registry,
                runtime_slot,
                event_tx,
                |config| {
                    config
                        .agent_profiles
                        .retain(|a| a.capability_id != capability_id);
                    config.security.capability_policies.remove(&capability_id);
                    Ok(())
                },
            )
            .await;
            match res {
                Ok(()) => send_notice(event_tx, NoticeTone::Success, "已移除受管代理能力"),
                Err(e) => send_notice(event_tx, NoticeTone::Error, format!("移除失败: {e}")),
            }
        }
        WorkerCommand::SaveCommandCapability {
            capability_id,
            label,
            executable,
            argv,
            working_dir,
            enabled,
            policy,
        } => {
            let cap_id = capability_id.trim().to_string();
            let exe = executable.trim().to_string();
            let lbl = if label.trim().is_empty() {
                cap_id.clone()
            } else {
                label.trim().to_string()
            };
            let res = mutate_managed_config(
                service,
                custody,
                registry,
                runtime_slot,
                event_tx,
                |config| {
                    let wd = clean_opt(working_dir);
                    if let Some(existing) = config
                        .commands
                        .iter_mut()
                        .find(|c| c.capability_id == cap_id)
                    {
                        existing.label = lbl;
                        existing.executable = exe;
                        existing.argv = argv;
                        existing.working_dir = wd;
                        existing.enabled = enabled;
                        existing.revision = existing.revision.saturating_add(1);
                    } else {
                        config.commands.push(ManagedCommandSpec {
                            capability_id: cap_id.clone(),
                            label: lbl,
                            executable: exe,
                            argv,
                            working_dir: wd,
                            env: Default::default(),
                            input_schema: serde_json::json!({
                                "type": "object",
                                "additionalProperties": true
                            }),
                            revision: 1,
                            enabled,
                        });
                    }
                    config
                        .security
                        .capability_policies
                        .insert(cap_id.clone(), policy);
                    Ok(())
                },
            )
            .await;
            match res {
                Ok(()) => send_notice(
                    event_tx,
                    NoticeTone::Success,
                    format!("命令能力 {cap_id} 已保存"),
                ),
                Err(e) => send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("保存命令能力失败: {e}"),
                ),
            }
        }
        WorkerCommand::SetCommandCapabilityEnabled {
            capability_id,
            enabled,
        } => {
            let res = mutate_managed_config(
                service,
                custody,
                registry,
                runtime_slot,
                event_tx,
                |config| {
                    if let Some(existing) = config
                        .commands
                        .iter_mut()
                        .find(|c| c.capability_id == capability_id)
                    {
                        existing.enabled = enabled;
                    }
                    Ok(())
                },
            )
            .await;
            if let Err(e) = res {
                send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("切换命令能力失败: {e}"),
                );
            }
        }
        WorkerCommand::RemoveCommandCapability { capability_id } => {
            let res = mutate_managed_config(
                service,
                custody,
                registry,
                runtime_slot,
                event_tx,
                |config| {
                    config.commands.retain(|c| c.capability_id != capability_id);
                    config.security.capability_policies.remove(&capability_id);
                    Ok(())
                },
            )
            .await;
            match res {
                Ok(()) => send_notice(event_tx, NoticeTone::Success, "已移除受管命令能力"),
                Err(e) => send_notice(event_tx, NoticeTone::Error, format!("移除失败: {e}")),
            }
        }
        WorkerCommand::SaveWorkspace {
            workspace_id,
            label,
            path,
        } => {
            let ws_id = workspace_id.trim().to_string();
            let ws_path = path.trim().to_string();
            let lbl = if label.trim().is_empty() {
                ws_id.clone()
            } else {
                label.trim().to_string()
            };
            let res = mutate_managed_config(
                service,
                custody,
                registry,
                runtime_slot,
                event_tx,
                |config| {
                    let p = PathBuf::from(&ws_path);
                    if !p.is_absolute() || !p.is_dir() {
                        anyhow::bail!("工作区路径必须是本机已存在的绝对目录");
                    }
                    if let Some(existing) = config
                        .workspaces
                        .iter_mut()
                        .find(|w| w.workspace_id == ws_id)
                    {
                        existing.label = lbl;
                        existing.path = ws_path;
                    } else {
                        config.workspaces.push(ManagedWorkspaceSpec {
                            workspace_id: ws_id.clone(),
                            label: lbl,
                            path: ws_path,
                            hint: None,
                        });
                    }
                    Ok(())
                },
            )
            .await;
            match res {
                Ok(()) => send_notice(
                    event_tx,
                    NoticeTone::Success,
                    format!("工作区边界 {ws_id} 已保存"),
                ),
                Err(e) => send_notice(event_tx, NoticeTone::Error, format!("保存工作区失败: {e}")),
            }
        }
        WorkerCommand::RemoveWorkspace { workspace_id } => {
            let res = mutate_managed_config(
                service,
                custody,
                registry,
                runtime_slot,
                event_tx,
                |config| {
                    config.workspaces.retain(|w| w.workspace_id != workspace_id);
                    Ok(())
                },
            )
            .await;
            match res {
                Ok(()) => send_notice(event_tx, NoticeTone::Success, "工作区声明已移除"),
                Err(e) => send_notice(event_tx, NoticeTone::Error, format!("移除工作区失败: {e}")),
            }
        }
        WorkerCommand::SetGlobalRequireSignature { required } => {
            let res = mutate_managed_config(
                service,
                custody,
                registry,
                runtime_slot,
                event_tx,
                |config| {
                    config.security.require_signature = required;
                    Ok(())
                },
            )
            .await;
            if let Err(e) = res {
                send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("更新强制验签开关失败: {e}"),
                );
            }
        }
        WorkerCommand::AddTrustedKey { key } => {
            let res = mutate_managed_config(
                service,
                custody,
                registry,
                runtime_slot,
                event_tx,
                |config| {
                    config
                        .security
                        .trusted_keys
                        .retain(|k| k.key_id != key.key_id);
                    config.security.trusted_keys.push(key);
                    Ok(())
                },
            )
            .await;
            match res {
                Ok(()) => send_notice(event_tx, NoticeTone::Success, "可信 Ed25519 公钥已固定"),
                Err(e) => send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("添加可信公钥失败: {e}"),
                ),
            }
        }
        WorkerCommand::RemoveTrustedKey { key_id } => {
            let res = mutate_managed_config(
                service,
                custody,
                registry,
                runtime_slot,
                event_tx,
                |config| {
                    config.security.trusted_keys.retain(|k| k.key_id != key_id);
                    Ok(())
                },
            )
            .await;
            match res {
                Ok(()) => send_notice(event_tx, NoticeTone::Success, "已移除固定公钥"),
                Err(e) => send_notice(event_tx, NoticeTone::Error, format!("移除公钥失败: {e}")),
            }
        }
        WorkerCommand::UpdateRuntimeTuning {
            concurrency,
            poll_wait_ms,
            heartbeat_ms,
        } => {
            let res = mutate_managed_config(
                service,
                custody,
                registry,
                runtime_slot,
                event_tx,
                |config| {
                    config.concurrency = concurrency;
                    config.poll_wait_ms = poll_wait_ms;
                    config.heartbeat_ms = heartbeat_ms;
                    Ok(())
                },
            )
            .await;
            match res {
                Ok(()) => send_notice(event_tx, NoticeTone::Success, "运行调度参数已更新"),
                Err(e) => send_notice(
                    event_tx,
                    NoticeTone::Error,
                    format!("更新运行参数失败: {e}"),
                ),
            }
        }
    }

    if need_snapshot {
        match collect_snapshot(service, custody, registry, runtime_slot, discovered_cards) {
            Ok(snap) => {
                let _ = event_tx.send(WorkerEvent::Snapshot(Box::new(snap)));
            }
            Err(e) => {
                let _ = event_tx.send(WorkerEvent::Log(format!("状态刷新失败: {e}")));
            }
        }
    }
}

fn drain_spool_into_ui(
    service: &ManagedService,
    watched: &mut WatchedStream,
    event_tx: &mpsc::UnboundedSender<WorkerEvent>,
) {
    // Read up to 4 chunks per drain pass so large build logs catch up smoothly
    // without blocking the worker loop.
    for _ in 0..4 {
        match service.task_output(
            &watched.task_id,
            watched.stream,
            watched.next_offset,
            32_768,
        ) {
            Ok(chunk) => {
                let progressed = chunk.next_offset > watched.next_offset;
                let first_empty = watched.next_offset == 0 && chunk.bytes.is_empty();
                watched.next_offset = chunk.next_offset;
                if progressed || first_empty {
                    let _ = event_tx.send(WorkerEvent::TaskOutput {
                        task_id: watched.task_id.clone(),
                        stream: watched.stream,
                        chunk: chunk.clone(),
                    });
                }
                if !progressed || chunk.next_offset >= chunk.total_bytes {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

fn collect_snapshot(
    service: &ManagedService,
    custody: &dyn CustodyAdapter,
    registry: &Rc<FileAgentProfileRegistry>,
    runtime_slot: &Option<ActiveRuntimeSlot>,
    discovered_cards: &[AgentCardAvailability],
) -> anyhow::Result<BackendSnapshot> {
    let mut status = service.status()?;
    let gui_owns_runtime = runtime_slot.is_some();
    if gui_owns_runtime {
        status.running = true;
    }
    let stopping_runtime = runtime_slot.as_ref().is_some_and(|s| s.stopping);
    let config = service.config()?.unwrap_or_default();
    let sandbox_posture = service.sandbox_posture();
    let signature_policy = service.signature_policy()?;
    let tasks = service.tasks().unwrap_or_default();
    let (active_task_ids, pending_permissions) = match runtime_slot {
        Some(slot) => (
            slot.control.active_task_ids(),
            slot.control.pending_permissions(),
        ),
        None => (Vec::new(), Vec::new()),
    };

    let raw_agents = registry.list_agents().unwrap_or_default();
    let card_ids: std::collections::HashSet<&str> =
        discovered_cards.iter().map(|c| c.id.as_str()).collect();

    let mut agents = Vec::with_capacity(raw_agents.len());
    for spec in raw_agents {
        let is_card = card_ids.contains(spec.id.as_str());
        agents.push(AgentEntryView {
            id: spec.id.clone(),
            spec,
            is_card,
        });
    }

    let raw_profiles = registry.list_profiles().unwrap_or_default();
    let mut profiles = Vec::with_capacity(raw_profiles.len());
    for p in raw_profiles {
        let (_, enabled, description) = registry
            .profile_details(&p.id)
            .ok()
            .flatten()
            .unwrap_or_else(|| (p.clone(), true, None));
        let lanes = registry.agent_lanes(&p.agent).unwrap_or_default();
        let transport = lanes.iter().find(|l| l.is_primary).map(lane_summary_label);
        let detected = discovered_cards
            .iter()
            .find(|c| c.id == p.agent)
            .and_then(|c| c.detected.clone());
        profiles.push(ProfileView {
            profile: p,
            enabled,
            description,
            transport,
            detected,
            lanes,
        });
    }

    Ok(BackendSnapshot {
        data_dir: service.data_dir().to_path_buf(),
        custody_kind: custody.kind().to_string(),
        custody_available: custody.available(),
        status,
        gui_owns_runtime,
        stopping_runtime,
        config,
        sandbox_posture,
        signature_policy,
        tasks,
        active_task_ids,
        pending_permissions,
        profiles,
        agents,
        discovered_cards: discovered_cards.to_vec(),
    })
}

pub fn lane_summary_label(lane: &AgentLaneSummary) -> String {
    if lane.transport == "cli" && lane.pty {
        "PTY/CLI".to_string()
    } else {
        match lane.transport.as_str() {
            "cli" => "CLI".to_string(),
            "acp" => "ACP".to_string(),
            "rpc" => "RPC".to_string(),
            "serve" => "Serve".to_string(),
            other => other.to_uppercase(),
        }
    }
}

fn lane_badge_name(spec: &AgentSpec) -> &'static str {
    match &spec.lane {
        LaneSpec::Cli(cli) if cli.stream == StreamMode::Pty => "PTY/CLI",
        LaneSpec::Cli(_) => "CLI",
        LaneSpec::Acp { .. } => "ACP",
        LaneSpec::Rpc(_) => "RPC",
        LaneSpec::Serve { .. } => "Serve",
    }
}

fn clean_opt(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}
