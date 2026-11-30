//! Meshrix Entry — managed-device CLI on `entry-core`.
//!
//! The `managed` command family covers the organization-governed device
//! lifecycle: configure the Meshrix server origin, enroll with an
//! organization token, run the canonical managed runtime, and read durable
//! task records and spooled output.

use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use meshrix_entry_core::managed::config::default_data_dir;

#[derive(Parser)]
#[command(
    name = "meshrix-entry",
    version,
    about = "Meshrix Entry managed-device client — native binary"
)]
struct Cli {
    /// Data directory for managed config + file custody (default: platform
    /// config dir).
    #[arg(long, global = true, env = "MESHRIX_ENTRY_DATA_DIR")]
    data_dir: Option<PathBuf>,
    /// Custody backend: auto | file (`file` requires --custody-secret).
    #[arg(long, global = true, env = "MESHRIX_CUSTODY", default_value = "auto")]
    custody: String,
    /// 64-hex wrap secret for `file` custody (required when custody=file).
    #[arg(long, global = true, env = "MESHRIX_CUSTODY_SECRET")]
    custody_secret: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Managed Endpoint lifecycle: organization-governed enrollment,
    /// configuration status and the canonical local managed runtime.
    Managed {
        #[command(subcommand)]
        command: ManagedCommand,
    },
}

#[derive(Subcommand)]
enum ManagedCommand {
    /// Report managed configuration and enrollment state.
    Status,
    /// Configure the managed server origin (self-hosted HTTPS; loopback
    /// HTTP only with --allow-loopback-http for development).
    Init {
        #[arg(long)]
        origin: String,
        #[arg(long)]
        allow_loopback_http: bool,
        /// Optional PEM file of a private CA for self-hosted TLS.
        #[arg(long)]
        private_ca_pem_file: Option<PathBuf>,
    },
    /// Pair this device through the Meshrix account portal using a single-use code.
    Login {
        #[arg(long)]
        organization: String,
        #[arg(long)]
        capability: String,
        #[arg(long)]
        label: String,
    },
    /// Enroll this device with an organization enrollment token. The token
    /// is read from MESHRIX_MANAGED_ENROLLMENT_TOKEN or stdin — never argv.
    Enroll,
    /// Run the canonical managed device runtime (headless unattended form).
    /// A second concurrent launch refuses to start a competing owner.
    Run,
    /// List durable managed task records (journal view — safe while the
    /// service runs elsewhere).
    Tasks,
    /// Read one bounded chunk of a task's spooled output.
    Output {
        #[arg(long)]
        task_id: String,
        #[arg(long, default_value = "stdout")]
        stream: String,
        #[arg(long, default_value_t = 0)]
        offset: u64,
    },
}

fn data_dir(cli: &Cli) -> anyhow::Result<PathBuf> {
    cli.data_dir
        .clone()
        .or_else(default_data_dir)
        .context("no per-user data directory could be resolved; pass --data-dir explicitly")
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();

    let Command::Managed { command } = &cli.command;
    run_managed(&cli, command).await
}

/* --------------------------- managed lifecycle --------------------------- */

mod managed_ops {
    use std::io::{IsTerminal, Read};
    use std::path::Path;

    use anyhow::{bail, Context};
    use serde_json::{json, Value};

    use meshrix_entry_core::custody::lock::KernelFileLock;
    use meshrix_entry_core::managed::config::{
        device_credential, load_managed_config, managed_dir, save_managed_config,
        select_managed_custody, set_server_origin, ManagedConfig,
    };
    use meshrix_entry_core::managed::runtime::{published_capabilities, ManagedRuntime};
    use meshrix_entry_core::managed::transport::ManagedTransport;

    use super::ManagedCommand;

    /// Enrollment token custody: read from the environment or a non-TTY
    /// stdin pipe — never argv and never echoed on a terminal.
    fn enrollment_token() -> anyhow::Result<String> {
        if let Ok(token) = std::env::var("MESHRIX_MANAGED_ENROLLMENT_TOKEN") {
            let token = token.trim().to_string();
            if !token.is_empty() {
                return Ok(token);
            }
        }
        if std::io::stdin().is_terminal() {
            bail!("set MESHRIX_MANAGED_ENROLLMENT_TOKEN or pipe the token on stdin");
        }
        let mut buffer = String::new();
        std::io::stdin().read_to_string(&mut buffer)?;
        let token = buffer.trim().to_string();
        if token.is_empty() {
            bail!("an enrollment token is required");
        }
        Ok(token)
    }

    fn transport_for(
        config: &ManagedConfig,
        credential: Option<&str>,
    ) -> anyhow::Result<ManagedTransport> {
        Ok(if config.allow_insecure_loopback_http {
            ManagedTransport::new_development(
                &config.server_origin,
                credential,
                config.private_ca_pem.as_deref(),
            )?
        } else {
            ManagedTransport::new(
                &config.server_origin,
                credential,
                config.private_ca_pem.as_deref(),
            )?
        })
    }

    pub async fn run(
        data_dir: &Path,
        wrap_secret: Option<[u8; 32]>,
        command: &ManagedCommand,
    ) -> anyhow::Result<()> {
        match command {
            ManagedCommand::Status => {
                match load_managed_config(data_dir)? {
                    None => println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "state": "unconfigured",
                        }))?
                    ),
                    Some(config) => println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "state": if config.configured() { "enrolled" } else { "configured" },
                            "serverOrigin": config.server_origin,
                            "endpointId": config.endpoint_id,
                            "organizationId": config.organization_id,
                            "capabilities": published_capabilities(&config)
                                .iter()
                                .map(|cap| cap.capability_id.clone())
                                .collect::<Vec<_>>(),
                        }))?
                    ),
                }
                Ok(())
            }
            ManagedCommand::Init {
                origin,
                allow_loopback_http,
                private_ca_pem_file,
            } => {
                // Configuration/registration mutation serializes under the
                // same runtime owner identity — a held lock refuses
                // mutation rather than waiting behind a running service.
                let _owner =
                    KernelFileLock::try_acquire(&managed_dir(data_dir), "runtime.owner.lock")?
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "managed_runtime_busy: a managed runtime owns this device state"
                            )
                        })?;
                let mut config = load_managed_config(data_dir)?.unwrap_or_default();
                config.allow_insecure_loopback_http = *allow_loopback_http;
                // An existing configured origin cannot be changed in place.
                set_server_origin(&mut config, origin)?;
                if let Some(path) = private_ca_pem_file {
                    config.private_ca_pem = Some(std::fs::read_to_string(path)?);
                }
                save_managed_config(data_dir, &config)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "state": "configured",
                        "serverOrigin": config.server_origin,
                    }))?
                );
                Ok(())
            }
            ManagedCommand::Login {
                organization,
                capability,
                label,
            } => {
                use meshrix_entry_core::managed::transport::DeviceCodeState;
                let _owner =
                    KernelFileLock::try_acquire(&managed_dir(data_dir), "runtime.owner.lock")?
                        .context("managed_runtime_busy: a runtime owns this configuration")?;
                let mut config = load_managed_config(data_dir)?.unwrap_or_default();
                if config.server_origin.is_empty() {
                    set_server_origin(&mut config, "https://device.meshrix.io")?;
                    save_managed_config(data_dir, &config)?;
                }
                let portal = if config.server_origin == "https://device.meshrix.io" {
                    "https://account.meshrix.io".to_owned()
                } else if config.allow_insecure_loopback_http
                    && config.server_origin.starts_with("http://")
                {
                    meshrix_entry_core::managed::config::validate_origin(
                        &config.server_origin,
                        true,
                    )?;
                    config.server_origin.clone()
                } else {
                    bail!("This login command pairs with the hosted Meshrix device service; use a separate data directory.");
                };
                if config
                    .organization_id
                    .as_ref()
                    .is_some_and(|org| org != organization)
                {
                    bail!("This data directory belongs to another organization.");
                }
                let custody = select_managed_custody(data_dir, wrap_secret)?;
                let credential = device_credential(&config, custody.as_ref())?;
                let transport = transport_for(&config, None)?;
                let mut state = transport
                    .begin_device_login(&credential, organization, capability, label)
                    .await?;
                let mut pending_id = None;
                loop {
                    match state {
                        DeviceCodeState::Enrolled {
                            endpoint_id,
                            organization_id,
                            tenant_id,
                        } => {
                            if organization_id != *organization
                                || tenant_id != format!("organization:{organization}")
                                || pending_id.as_ref().is_some_and(|id| id != &endpoint_id)
                            {
                                bail!("Device enrollment identity mismatch.");
                            }
                            config.endpoint_id = Some(endpoint_id);
                            config.organization_id = Some(organization_id);
                            config.tenant_id = Some(tenant_id);
                            save_managed_config(data_dir, &config)?;
                            println!(
                                "{}",
                                serde_json::to_string(
                                    &json!({"state":"enrolled","organizationId":config.organization_id,"endpointId":config.endpoint_id})
                                )?
                            );
                            break;
                        }
                        DeviceCodeState::Expired => {
                            bail!("Pairing code expired or was replaced. Run managed login again.")
                        }
                        DeviceCodeState::Pending {
                            request_id,
                            user_code,
                        } => {
                            if pending_id.is_none() {
                                let code = user_code.context("Pairing response missing code")?;
                                if code.len() != 9
                                    || code.as_bytes()[4] != b'-'
                                    || !code.bytes().enumerate().all(|(i, b)| {
                                        i == 4 || b.is_ascii_uppercase() || b.is_ascii_digit()
                                    })
                                {
                                    bail!("Invalid device code response");
                                }
                                let id =
                                    request_id.context("Pairing response missing request ID")?;
                                eprintln!("Open {portal}/account#entry={code} in your own browser.\nOne-time device code: {code}\nConfirm the device, organization and operation. Waiting for approval...");
                                pending_id = Some(id);
                            }
                        }
                    }
                    let id = pending_id
                        .as_deref()
                        .context("Pairing request is unavailable")?;
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        match transport.poll_device_login(&credential, id).await {
                            Ok(next) => {
                                state = next;
                                break;
                            }
                            Err(error) if error.code == "managed_transport_unavailable" => continue,
                            Err(error) => return Err(error.into()),
                        }
                    }
                }
                Ok(())
            }
            ManagedCommand::Enroll => {
                let _owner =
                    KernelFileLock::try_acquire(&managed_dir(data_dir), "runtime.owner.lock")?
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "managed_runtime_busy: a managed runtime owns this device state"
                            )
                        })?;
                let mut config = load_managed_config(data_dir)?
                    .context("run `managed init --origin <https://...>` first")?;
                let custody = select_managed_custody(data_dir, wrap_secret)?;
                // Mint and durably store the credential BEFORE enrollment;
                // the conditional-insert winner is preserved, never
                // rewritten or deleted after a successful bind.
                let credential = device_credential(&config, custody.as_ref())?;
                let token = enrollment_token()?;
                let transport = transport_for(&config, None)?;
                let response = transport
                    .enroll(&token, &credential, &published_capabilities(&config))
                    .await?;
                config.endpoint_id = Some(response.device.endpoint_id.clone());
                config.organization_id = Some(response.device.organization_id.clone());
                config.tenant_id = Some(response.device.tenant_id.clone());
                save_managed_config(data_dir, &config)?;
                // Enrollment output carries no credential material.
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "endpointId": response.endpoint.endpoint_id,
                        "organizationId": response.endpoint.organization_id,
                        "state": response.endpoint.state,
                    }))?
                );
                Ok(())
            }
            ManagedCommand::Tasks => {
                let service = meshrix_entry_core::managed::service::ManagedService::open(
                    data_dir.to_path_buf(),
                );
                let records = service.tasks()?;
                let rows: Vec<Value> = records
                    .iter()
                    .map(|r| {
                        json!({
                            "taskId": r.task_id,
                            "capabilityId": r.capability_id,
                            "state": r.state,
                            "outcome": r.outcome.as_ref().map(|o| serde_json::to_value(o.state).unwrap_or(Value::Null)),
                            "errorCode": r.outcome.as_ref().and_then(|o| o.error_code.clone()),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&json!(rows))?);
                Ok(())
            }
            ManagedCommand::Output {
                task_id,
                stream,
                offset,
            } => {
                let stream = match stream.as_str() {
                    "stdout" => meshrix_entry_core::managed::runtime::ManagedOutputStream::Stdout,
                    "stderr" => meshrix_entry_core::managed::runtime::ManagedOutputStream::Stderr,
                    other => bail!("unknown stream {other} — stdout|stderr"),
                };
                let chunk = meshrix_entry_core::managed::runtime::read_task_output(
                    data_dir, task_id, stream, *offset, 65_536,
                )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "offset": chunk.offset,
                        "nextOffset": chunk.next_offset,
                        "totalBytes": chunk.total_bytes,
                        "bytes": String::from_utf8_lossy(&chunk.bytes),
                    }))?
                );
                Ok(())
            }
            ManagedCommand::Run => {
                let config = load_managed_config(data_dir)?
                    .context("run `managed init --origin <https://...>` first")?;
                if !config.configured() {
                    bail!("this device is not enrolled; run `managed enroll` first");
                }
                let custody = select_managed_custody(data_dir, wrap_secret)?;
                let credential = device_credential(&config, custody.as_ref())?;
                // Single-owner kernel lock is taken inside the runtime
                // constructor; a second contender fails managed_runtime_busy.
                let registry =
                    meshrix_entry_core::agent::registry::FileAgentProfileRegistry::open_explicit(
                        managed_dir(data_dir).join("agents.json"),
                        std::sync::Arc::new(
                            meshrix_entry_core::agent::secrets::CustodySecretResolver {
                                custody: std::sync::Arc::from(custody),
                            },
                        ),
                    )?;
                let runtime = if config.allow_insecure_loopback_http {
                    ManagedRuntime::new_development(data_dir, config, &credential)?
                } else {
                    ManagedRuntime::new(data_dir, config, &credential)?
                }
                .with_agent_directory(registry);
                let stop = runtime.stop_handle();
                tokio::spawn(async move {
                    let _ = tokio::signal::ctrl_c().await;
                    stop.store(true, std::sync::atomic::Ordering::SeqCst);
                });
                runtime.run().await?;
                Ok(())
            }
        }
    }
}

async fn run_managed(cli: &Cli, command: &ManagedCommand) -> anyhow::Result<()> {
    let wrap_secret = if cli.custody == "file" {
        let secret = cli
            .custody_secret
            .as_deref()
            .context("--custody-secret (or MESHRIX_CUSTODY_SECRET) is required for file custody")?;
        let bytes = hex_decode(secret).context("custody secret must be 64 hex chars")?;
        Some(
            <[u8; 32]>::try_from(bytes.as_slice())
                .map_err(|_| anyhow::anyhow!("custody secret must be exactly 32 bytes (64 hex)"))?,
        )
    } else {
        None
    };
    managed_ops::run(&data_dir(cli)?, wrap_secret, command).await
}

#[cfg(test)]
mod managed_cli_tests {
    use meshrix_entry_core::custody::lock::KernelFileLock;
    use meshrix_entry_core::managed::config::managed_dir;

    /// CLI registration mutation refuses a held runtime owner lock —
    /// init/enroll never mutate configuration behind a running runtime.
    #[test]
    fn managed_init_refuses_held_runtime_lock() {
        let dir =
            std::env::temp_dir().join(format!("meshrix-cli-lock-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lock_dir = managed_dir(&dir);
        let _owner = KernelFileLock::try_acquire(&lock_dir, "runtime.owner.lock")
            .unwrap()
            .expect("the fixture lock must be held");
        let result = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(super::managed_ops::run(
                &dir,
                None,
                &super::ManagedCommand::Init {
                    origin: "https://example.invalid".to_string(),
                    allow_loopback_http: false,
                    private_ca_pem_file: None,
                },
            ));
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("managed_runtime_busy"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
