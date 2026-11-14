// Release builds ship as a Windows GUI binary: the console subsystem would
// otherwise flash a terminal window on launch. Debug builds keep the console
// so tracing output stays visible.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Meshrix Entry — managed-endpoint desktop shell on `entry-core`.
//!
//! A background tokio worker owns the single `ManagedService`; while the
//! device service runs it also owns the single `ManagedRuntime` under the
//! kernel owner lock — a second UI or daemon can never execute the same
//! device state. The egui UI is fully message-driven (`Action` → worker,
//! `Event` → UI) so the render loop never blocks on the network, the
//! journal or the child executor.

use std::sync::Arc;

use eframe::egui;
use meshrix_entry_core::managed::config::{
    default_data_dir, device_credential, load_managed_config, managed_dir, select_managed_custody,
    set_server_origin, ManagedConfig, MANAGED_CONFIG_SCHEMA,
};
use meshrix_entry_core::managed::journal::ManagedJournalRecord;
use meshrix_entry_core::managed::runtime::{ManagedOutputChunk, ManagedOutputStream};
use meshrix_entry_core::managed::service::{ManagedService, ManagedServiceStatus};
use tokio::sync::mpsc;

mod theme;
use theme::Role;

// ── message plumbing ────────────────────────────────────────────────────────

enum Action {
    /// Configure the server origin (and the optional loopback development
    /// flag) behind the owner lock.
    Init { origin: String, loopback: bool },
    /// Bind this device to the organization with an enrollment token.
    Enroll { token: String },
    /// Start the managed runtime on this device.
    StartRun,
    /// Graceful stop — closes admission, drains live work, keeps
    /// control-only polling until the runtime settles.
    StopRun,
    /// Read one output chunk for the selected task.
    Output {
        task_id: String,
        stream: ManagedOutputStream,
        offset: u64,
    },
}

enum Event {
    Status(Box<ManagedServiceStatus>),
    Tasks(Vec<ManagedJournalRecord>),
    Output {
        task_id: String,
        chunk: ManagedOutputChunk,
    },
    Log(String),
}

struct Bridge {
    action_tx: mpsc::UnboundedSender<Action>,
    event_rx: mpsc::UnboundedReceiver<Event>,
}

/// File-custody secret from the environment — mirrors the CLI; absent
/// means the system custody preference resolves.
fn wrap_secret() -> Option<[u8; 32]> {
    let raw = std::env::var("MESHRIX_CUSTODY_SECRET").ok()?;
    let raw = raw.trim();
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).ok())
        .collect::<Option<_>>()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

fn spawn_worker(service: ManagedService) -> (Bridge, std::thread::JoinHandle<()>) {
    let (action_tx, action_rx) = mpsc::unbounded_channel::<Action>();
    let (event_tx, event_rx) = mpsc::unbounded_channel::<Event>();
    // The managed runtime is `Rc`/`LocalSet`-bound — the worker lives on a
    // dedicated thread driving a current-thread runtime.
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(worker_loop(service, action_rx, event_tx));
    });
    (
        Bridge {
            action_tx,
            event_rx,
        },
        handle,
    )
}

async fn worker_loop(
    service: ManagedService,
    mut action_rx: mpsc::UnboundedReceiver<Action>,
    event_tx: mpsc::UnboundedSender<Event>,
) {
    // The whole worker loop runs inside one LocalSet so the
    // managed runtime can be spawned and supervised without ever
    // leaving the single-owner model.
    tokio::task::LocalSet::new()
        .run_until(async move {
                    let push = |event: Event| {
                        let _ = event_tx.send(event);
                    };
                    let refresh = |push: &dyn Fn(Event)| {
                        match service.status() {
                            Ok(status) => push(Event::Status(Box::new(status))),
                            Err(e) => push(Event::Log(format!("status: {e}"))),
                        }
                        match service.tasks() {
                            Ok(tasks) => push(Event::Tasks(tasks)),
                            Err(e) => push(Event::Log(format!("tasks: {e}"))),
                        }
                    };
                    let mut run_handle: Option<tokio::task::JoinHandle<()>> = None;
                    let mut run_stop: Option<Arc<std::sync::atomic::AtomicBool>> = None;
                    refresh(&push);
                    let mut tick = tokio::time::interval(std::time::Duration::from_millis(1000));
                    loop {
                        tokio::select! {
                            _ = tick.tick() => refresh(&push),
                            finished = async {
                                match run_handle.as_mut() {
                                    Some(handle) => Some(handle.await),
                                    None => std::future::pending().await,
                                }
                            } => {
                                run_handle = None;
                                run_stop = None;
                                match finished {
                                    Some(Ok(())) => push(Event::Log("service stopped".into())),
                                    Some(Err(e)) => push(Event::Log(format!("service task ended: {e}"))),
                                    None => {}
                                }
                                refresh(&push);
                            }
                            action = action_rx.recv() => {
                                let Some(action) = action else { break };
                                match action {
                                    Action::Init { origin, loopback } => {
                                        let result = (|| -> anyhow::Result<()> {
                                            let mut config = service.config()?.unwrap_or(ManagedConfig {
                                                schema: MANAGED_CONFIG_SCHEMA.to_string(),
                                                server_origin: String::new(),
                                                allow_insecure_loopback_http: false,
                                                private_ca_pem: None,
                                                credential_ref: None,
                                                endpoint_id: None,
                                                organization_id: None,
                                                tenant_id: None,
                                                commands: vec![],
                                                agent_profiles: vec![],
                                                workspaces: vec![],
                                                concurrency: None,
                                                poll_wait_ms: None,
                                                heartbeat_ms: None,
                                                upload_retry_ms: None,
                                            });
                                            config.allow_insecure_loopback_http = loopback;
                                            set_server_origin(&mut config, &origin)?;
                                            service.save_config(&config)?;
                                            Ok(())
                                        })();
                                        match result {
                                            Ok(()) => push(Event::Log("origin configured".into())),
                                            Err(e) => push(Event::Log(format!("init: {e}"))),
                                        }
                                        refresh(&push);
                                    }
                                    Action::Enroll { token } => {
                                        let result = async {
                                            let custody = select_managed_custody(
                                                service.data_dir(),
                                                wrap_secret(),
                                            )?;
                                            service.enroll(custody.as_ref(), &token).await
                                        }
                                        .await;
                                        match result {
                                            Ok(receipt) => push(Event::Log(format!(
                                                "enrolled endpoint {} ({:?})",
                                                receipt.endpoint_id, receipt.state
                                            ))),
                                            Err(e) => push(Event::Log(format!("enroll: {e}"))),
                                        }
                                        refresh(&push);
                                    }
                                    Action::StartRun => {
                                        if run_handle.is_some() {
                                            push(Event::Log("service already running".into()));
                                            continue;
                                        }
                                        let built = async {
                                            let config = service.config()?.ok_or_else(|| {
                                                anyhow::anyhow!("configure and enroll first")
                                            })?;
                                            if !config.configured() {
                                                anyhow::bail!("the device is not enrolled");
                                            }
                                            let custody = select_managed_custody(
                                                service.data_dir(),
                                                wrap_secret(),
                                            )?;
                                            let credential =
                                                device_credential(&config, custody.as_ref())?;
                                            let registry = meshrix_entry_core::agent::registry::FileAgentProfileRegistry::open_explicit(
                                                managed_dir(service.data_dir()).join("agents.json"),
                                                std::sync::Arc::new(
                                                    meshrix_entry_core::agent::secrets::CustodySecretResolver {
                                                        custody: std::sync::Arc::from(custody),
                                                    },
                                                ),
                                            )?;
                                            anyhow::Ok(
                                                service
                                                    .runtime(&config, &credential)?
                                                    .with_agent_directory(registry),
                                            )
                                        }
                                        .await;
                                        match built {
                                            Ok(managed) => {
                                                run_stop = Some(managed.stop_handle());
                                                let log_tx = event_tx.clone();
                                                run_handle = Some(tokio::task::spawn_local(async move {
                                                    let ctrl_c = tokio::signal::ctrl_c();
                                                    let stop = managed.stop_handle();
                                                    let run = managed.run();
                                                    tokio::pin!(run);
                                                    tokio::select! {
                                                        _ = ctrl_c => {
                                                            stop.store(
                                                                true,
                                                                std::sync::atomic::Ordering::SeqCst,
                                                            );
                                                            let _ = log_tx.send(Event::Log(
                                                                "interrupted — draining".into(),
                                                            ));
                                                            let _ = (&mut run).await;
                                                        }
                                                        result = &mut run => {
                                                            if let Err(e) = result {
                                                                let _ = log_tx.send(Event::Log(
                                                                    format!("service error: {e}"),
                                                                ));
                                                            }
                                                        }
                                                    }
                                                }));
                                                push(Event::Log("service running".into()));
                                            }
                                            Err(e) => push(Event::Log(format!("run: {e}"))),
                                        }
                                        refresh(&push);
                                    }
                                    Action::StopRun => {
                                        match &run_stop {
                                            Some(stop) => {
                                                stop.store(true, std::sync::atomic::Ordering::SeqCst);
                                                push(Event::Log("stop requested — draining".into()));
                                            }
                                            None => push(Event::Log("service is not running".into())),
                                        }
                                    }
                                    Action::Output { task_id, stream, offset } => {
                                        match service.task_output(&task_id, stream, offset, 65_536) {
                                            Ok(chunk) => push(Event::Output { task_id, chunk }),
                                            Err(e) => push(Event::Log(format!("output: {e}"))),
                                        }
                                    }
                                }
                            }
                        }
                    }
        })
        .await;
}

// ── UI ──────────────────────────────────────────────────────────────────────

struct App {
    bridge: Bridge,
    _worker: std::thread::JoinHandle<()>,
    status: Option<ManagedServiceStatus>,
    tasks: Vec<ManagedJournalRecord>,
    selected: Option<String>,
    stream: ManagedOutputStream,
    output_offset: u64,
    output_follow: bool,
    output: Vec<Vec<u8>>,
    origin: String,
    loopback: bool,
    token: String,
    log: Vec<String>,
    log_open: bool,
}

impl App {
    fn drain_events(&mut self) {
        while let Ok(event) = self.bridge.event_rx.try_recv() {
            match event {
                Event::Status(status) => self.status = Some(*status),
                Event::Tasks(tasks) => self.tasks = tasks,
                Event::Output { task_id, chunk } => {
                    if self.selected.as_deref() == Some(task_id.as_str()) {
                        if !chunk.bytes.is_empty() {
                            self.output.push(chunk.bytes);
                        }
                        self.output_offset = chunk.next_offset;
                    }
                }
                Event::Log(line) => {
                    self.log.push(line);
                    if self.log.len() > 200 {
                        self.log.drain(..self.log.len() - 200);
                    }
                }
            }
        }
    }

    fn select(&mut self, task_id: &str) {
        self.selected = Some(task_id.to_string());
        self.output.clear();
        self.output_offset = 0;
        self.send(Action::Output {
            task_id: task_id.to_string(),
            stream: self.stream,
            offset: 0,
        });
    }

    fn send(&self, action: Action) {
        let _ = self.bridge.action_tx.send(action);
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        ctx.request_repaint_after(std::time::Duration::from_millis(500));
        theme::apply_style(ctx, ctx.style().visuals.dark_mode);
        let t = theme::tokens(ctx.style().visuals.dark_mode);

        egui::TopBottomPanel::top("status")
            .frame(egui::Frame::default().fill(t.toolbar_bg))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    theme::paint_icon(
                        ui.painter(),
                        theme::Icon::Endpoint,
                        egui::Pos2::new(ui.cursor().min.x + 9.0, ui.cursor().min.y + 9.0),
                        18.0,
                        t.accent,
                    );
                    ui.add_space(22.0);
                    theme::label(ui, "Meshrix Entry", Role::Title2, t.label);
                    ui.separator();
                    if let Some(status) = &self.status {
                        let tone = match status.state.as_str() {
                            "enrolled" => t.green,
                            "configured" => t.orange,
                            _ => t.neutral,
                        };
                        theme::status_pill(ui, tone, &status.state);
                        if status.running {
                            theme::status_pill(ui, t.green, "running");
                        }
                        if let Some(id) = &status.endpoint_id {
                            theme::label(ui, id, Role::MonoSmall, t.secondary_label);
                        }
                        if let Some(org) = &status.organization_id {
                            theme::label(ui, org, Role::MonoSmall, t.secondary_label);
                        }
                    }
                });
                theme::hairline_bottom(ui, &t);
            });

        egui::SidePanel::left("setup")
            .frame(egui::Frame::default().fill(t.sidebar_bg))
            .min_width(280.0)
            .show(ctx, |ui| {
                theme::section_label(ui, &t, "ENROLLMENT");
                theme::group(ui, &t, |ui| {
                    theme::grow(ui, &t, true, |ui| {
                        ui.vertical(|ui| {
                            theme::label(ui, "Server origin", Role::Callout, t.secondary_label);
                            theme::input_frame(&t).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.text_edit_singleline(&mut self.origin);
                            });
                            ui.checkbox(
                                &mut self.loopback,
                                "allow insecure loopback (development)",
                            );
                        });
                    });
                    theme::grow(ui, &t, false, |ui| {
                        if theme::button(ui, &t, "Configure", theme::Btn::Primary, true).clicked() {
                            self.send(Action::Init {
                                origin: self.origin.trim().to_string(),
                                loopback: self.loopback,
                            });
                        }
                    });
                    theme::grow(ui, &t, false, |ui| {
                        ui.vertical(|ui| {
                            theme::label(ui, "Enrollment token", Role::Callout, t.secondary_label);
                            theme::input_frame(&t).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.text_edit_singleline(&mut self.token);
                            });
                        });
                    });
                    theme::grow(ui, &t, false, |ui| {
                        if theme::button(ui, &t, "Enroll", theme::Btn::Primary, true).clicked() {
                            self.send(Action::Enroll {
                                token: self.token.trim().to_string(),
                            });
                        }
                    });
                });
                ui.add_space(12.0);
                theme::section_label(ui, &t, "SERVICE");
                theme::group(ui, &t, |ui| {
                    theme::grow(ui, &t, true, |ui| {
                        let running = self.status.as_ref().is_some_and(|s| s.running);
                        if theme::button(ui, &t, "Start", theme::Btn::Bordered, !running).clicked()
                        {
                            self.send(Action::StartRun);
                        }
                        if theme::button(ui, &t, "Stop", theme::Btn::Bordered, running).clicked() {
                            self.send(Action::StopRun);
                        }
                    });
                });
                if let Some(status) = &self.status {
                    ui.add_space(10.0);
                    theme::section_label(ui, &t, "PUBLISHED CAPABILITIES");
                    theme::group(ui, &t, |ui| {
                        for (i, cap) in status.published_capabilities.iter().enumerate() {
                            theme::grow(ui, &t, i == 0, |ui| {
                                theme::label(ui, cap, Role::MonoSmall, t.accent);
                            });
                        }
                    });
                    ui.add_space(10.0);
                    theme::label(
                        ui,
                        format!(
                            "tasks — accepted {} launched {} resolved {} uploaded {}",
                            status.tasks_accepted,
                            status.tasks_launched,
                            status.tasks_resolved,
                            status.tasks_uploaded
                        ),
                        Role::Footnote,
                        t.secondary_label,
                    );
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if theme::disclosure(ui, &t, self.log_open).clicked() {
                        self.log_open = !self.log_open;
                    }
                    theme::section_label(ui, &t, "LOG");
                });
                if self.log_open {
                    egui::ScrollArea::vertical()
                        .max_height(160.0)
                        .show(ui, |ui| {
                            for line in self.log.iter().rev() {
                                theme::label(ui, line, Role::MonoSmall, t.secondary_label);
                            }
                        });
                }
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            theme::label(ui, "Managed tasks", Role::Headline, t.label);
            ui.add_space(6.0);
            egui::ScrollArea::vertical()
                .max_height(220.0)
                .show(ui, |ui| {
                    let mut clicked: Option<String> = None;
                    egui::Grid::new("tasks").striped(true).show(ui, |ui| {
                        for record in &self.tasks {
                            let shown = theme::ellipsize(ui, &record.task_id, Role::Mono, 180.0);
                            if ui
                                .selectable_label(
                                    self.selected.as_deref() == Some(record.task_id.as_str()),
                                    egui::RichText::new(shown).font(Role::Mono.font()),
                                )
                                .clicked()
                            {
                                clicked = Some(record.task_id.clone());
                            }
                            theme::label(ui, &record.capability_id, Role::Mono, t.secondary_label);
                            let state_color = match record.state.as_str() {
                                "accepted" => t.orange,
                                "launched" => t.accent,
                                "resolved" => t.green,
                                _ => t.neutral,
                            };
                            theme::label(ui, &record.state, Role::BodyMedium, state_color);
                            if let Some(outcome) = &record.outcome {
                                let tone = if matches!(
                                    outcome.state,
                                    meshrix_entry_core::managed::wire::ManagedTaskOutcomeState::Failed
                                        | meshrix_entry_core::managed::wire::ManagedTaskOutcomeState::Cancelled
                                ) {
                                    t.red
                                } else {
                                    t.tertiary_label
                                };
                                theme::label(
                                    ui,
                                    format!("{:?}", outcome.state),
                                    Role::Callout,
                                    tone,
                                );
                            }
                            ui.end_row();
                        }
                    });
                    if let Some(id) = clicked {
                        self.select(&id);
                    }
                });
            ui.add_space(8.0);
            if self.selected.is_some() {
                let mut picked: Option<ManagedOutputStream> = None;
                ui.horizontal(|ui| {
                    theme::label(ui, "Output", Role::Headline, t.label);
                    for (label, stream) in [
                        ("stdout", ManagedOutputStream::Stdout),
                        ("stderr", ManagedOutputStream::Stderr),
                    ] {
                        if ui
                            .selectable_label(self.stream == stream, label)
                            .clicked()
                        {
                            picked = Some(stream);
                        }
                    }
                    if let Some(stream) = picked {
                        self.stream = stream;
                        if let Some(id) = self.selected.clone() {
                            self.select(&id);
                        }
                    }
                    ui.checkbox(&mut self.output_follow, "follow");
                    if theme::button(ui, &t, "more", theme::Btn::Quiet, true).clicked()
                        || (self.output_follow && self.tasks_have_live())
                    {
                        if let Some(id) = &self.selected {
                            self.send(Action::Output {
                                task_id: id.clone(),
                                stream: self.stream,
                                offset: self.output_offset,
                            });
                        }
                    }
                });
                egui::ScrollArea::vertical()
                    .id_salt("output")
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for bytes in &self.output {
                            let text = String::from_utf8_lossy(bytes);
                            theme::label(ui, text.as_ref(), Role::MonoSmall, t.label);
                        }
                    });
            } else {
                theme::label(
                    ui,
                    "Select a task to inspect its spooled output.",
                    Role::Callout,
                    t.tertiary_label,
                );
            }
        });
    }
}

impl App {
    /// Output follow polls while the selected record is not yet in a
    /// terminal durable state — a settled task never re-fetches.
    fn tasks_have_live(&self) -> bool {
        self.selected.as_ref().is_some_and(|id| {
            self.tasks
                .iter()
                .any(|r| &r.task_id == id && r.outcome.is_none())
        })
    }
}

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt::init();
    let data_dir = std::env::var_os("MESHRIX_ENTRY_DATA_DIR")
        .map(std::path::PathBuf::from)
        .or_else(default_data_dir)
        .expect("no per-user data directory — set MESHRIX_ENTRY_DATA_DIR");
    let stored = load_managed_config(&data_dir).ok().flatten();
    let (bridge, worker) = spawn_worker(ManagedService::open(data_dir));
    let mut app = App {
        bridge,
        _worker: worker,
        status: None,
        tasks: Vec::new(),
        selected: None,
        stream: ManagedOutputStream::Stdout,
        output_offset: 0,
        output_follow: true,
        output: Vec::new(),
        origin: String::new(),
        loopback: false,
        token: String::new(),
        log: Vec::new(),
        log_open: true,
    };
    if let Some(config) = stored {
        app.origin = config.server_origin;
        app.loopback = config.allow_insecure_loopback_http;
    }

    let logo_img =
        egui_extras::image::load_image_bytes(include_bytes!(concat!(env!("OUT_DIR"), "/logo.png")))
            .ok();
    let mut viewport = egui::ViewportBuilder::default()
        .with_app_id("ai.meshrix.entry")
        .with_title("Meshrix Entry");
    if let Some(img) = &logo_img {
        viewport = viewport.with_icon(std::sync::Arc::new(egui::IconData {
            rgba: img.as_raw().to_vec(),
            width: img.width() as u32,
            height: img.height() as u32,
        }));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    // Dropping the app closes the action channel — the worker exits, the
    // runtime joins, and the durable journal owns anything still in
    // flight.
    eframe::run_native(
        "meshrix-entry",
        options,
        Box::new(move |cc| {
            theme::install(&cc.egui_ctx);
            Ok(Box::new(app))
        }),
    )
}
