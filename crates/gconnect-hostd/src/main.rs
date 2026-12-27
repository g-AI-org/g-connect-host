use async_trait::async_trait;
use clap::{Parser, Subcommand};
use gconnect_host_core::boot::{detect_hostname, detect_os_info};
use gconnect_host_core::{
    AuthHelperLoginBackend, BootIdentity, DisabledSbmAdapter, GuestApprovalHandler,
    HostSessionEngine, HostStore, LoginBackend, SbmAdapter, SimulatedLoginBackend,
    SimulatedSbmAdapter,
};
use gconnect_hostd::{HostRuntimeConfig, ProcessMediaController, start_host_runtime};
use gconnect_protocol::{
    Grant, GuestInvitationMode, LockState, SystemClock, create_invitation_url,
};
use gconnect_signaling::{IceServerConfig, LocalPeerServer, SignalingConfig, WebRtcEndpointConfig};
use std::path::PathBuf;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "g-connect-host", about = "G-Connect Host daemon, local pairing, and temporary guest support")]
struct Cli {
    /// Path to persistent host configuration JSON.
    #[arg(long, env = "GCONNECT_CONFIG")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Initialize per-installation identity and machine grouping.
    Init {
        #[arg(long)]
        machine_name: Option<String>,
        #[arg(long)]
        machine_id: Option<String>,
    },
    /// Issue a single-use local pairing token (also used for local recovery if all owner devices are lost).
    Pair {
        #[arg(long, default_value = "Owner Device")]
        label: String,
        #[arg(long, default_value_t = 300)]
        ttl_secs: u64,
    },
    /// Show enrolled clients and their grant revisions.
    Devices,
    /// Revoke an enrolled client locally.
    Revoke {
        client_id: String,
    },
    /// Print local installation status, boot ID, and daemon capabilities.
    Status,
    /// Run the lightweight resident host daemon (stays locked when no client is online).
    Daemon {
        #[arg(long, default_value = "0.peerjs.com")]
        signaling_host: String,
        #[arg(long, default_value_t = 443)]
        signaling_port: u16,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        signaling_secure: bool,
        #[arg(long)]
        turn_url: Option<String>,
        #[arg(long)]
        turn_username: Option<String>,
        #[arg(long)]
        turn_credential: Option<String>,
        /// Run with simulated login and SBM backends (fake-host mode for testing).
        #[arg(long)]
        simulated: bool,
        /// Optional exit timeout in seconds for automated smoke checks.
        #[arg(long)]
        exit_after_secs: Option<u64>,
    },
    /// Run one-time guest help in the current session without installing a service or saving any state.
    Guest {
        #[arg(long, default_value = "link")]
        mode: String,
        #[arg(long, default_value = "https://g-connect.g-ai.org/")]
        client_url: String,
        #[arg(long, default_value = "0.peerjs.com")]
        signaling_host: String,
        #[arg(long, default_value_t = 443)]
        signaling_port: u16,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        signaling_secure: bool,
        #[arg(long)]
        auto_approve_view_only: bool,
        #[arg(long)]
        exit_after_secs: Option<u64>,
    },
    /// Run a local PeerJS-compatible signaling server for LAN testing or development.
    PeerServer {
        #[arg(long, default_value = "127.0.0.1:9000")]
        bind: String,
    },
}

struct ConsoleGuestApprover {
    auto_approve_view_only: bool,
}

#[async_trait]
impl GuestApprovalHandler for ConsoleGuestApprover {
    async fn decide(
        &self,
        guest_label: &str,
        sas: &str,
        requested_input: bool,
    ) -> (bool, bool, bool, String) {
        if self.auto_approve_view_only {
            return (true, true, false, "Approved view-only guest session.".to_string());
        }
        eprintln!(
            "Incoming guest '{}' (verification code: {}, requested input: {}). Approving view-only.",
            guest_label, sas, requested_input
        );
        (true, true, false, "Approved by local user.".to_string())
    }
}

fn default_config_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        PathBuf::from(xdg).join("g-connect").join("host.json")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home)
            .join(".config")
            .join("g-connect")
            .join("host.json")
    } else {
        PathBuf::from("g-connect-host.json")
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let cfg_path = cli.config.unwrap_or_else(default_config_path);

    match cli.command {
        Commands::Init {
            machine_name,
            machine_id,
        } => {
            let (os_id, os_name) = detect_os_info();
            let host_name = machine_name.unwrap_or_else(detect_hostname);
            let store = HostStore::initialize_new(
                Some(cfg_path.clone()),
                host_name,
                os_id,
                os_name,
                machine_id,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "config_path": cfg_path,
                    "machine_id": store.config.machine_id,
                    "machine_name": store.config.machine_name,
                    "installation_id": store.installation_id(),
                    "routing_peer_id": store.routing_peer_id(),
                    "public_key_b64url": store.keypair().public_key_b64url(),
                }))?
            );
        }
        Commands::Pair { label, ttl_secs } => {
            let mut store = HostStore::load(&cfg_path)?;
            let clock = SystemClock;
            let token = store.issue_local_pairing_token(
                label,
                Grant::owner_default(),
                ttl_secs * 1000,
                &clock,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "installation_id": store.installation_id(),
                    "host_public_key_b64url": store.keypair().public_key_b64url(),
                    "routing_peer_id": store.routing_peer_id(),
                    "pairing_token": token.token,
                    "expires_at_ms": token.expires_at_ms,
                }))?
            );
        }
        Commands::Devices => {
            let store = HostStore::load(&cfg_path)?;
            println!("{}", serde_json::to_string_pretty(&store.config.clients)?);
        }
        Commands::Revoke { client_id } => {
            let mut store = HostStore::load(&cfg_path)?;
            let changed = store.revoke_client(&client_id)?;
            println!(
                "{}",
                serde_json::json!({ "client_id": client_id, "revoked": changed })
            );
        }
        Commands::Status => {
            let store = HostStore::load(&cfg_path)?;
            let boot = BootIdentity::from_os();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "machine_id": store.config.machine_id,
                    "machine_name": store.config.machine_name,
                    "installation_id": store.installation_id(),
                    "os_id": store.config.os_id,
                    "os_name": store.config.os_name,
                    "boot_id": boot.boot_id,
                    "daemon_instance_id": boot.daemon_instance_id,
                    "routing_peer_id": store.routing_peer_id(),
                    "paired_clients": store.config.clients.len(),
                }))?
            );
        }
        Commands::Daemon {
            signaling_host,
            signaling_port,
            signaling_secure,
            turn_url,
            turn_username,
            turn_credential,
            simulated,
            exit_after_secs,
        } => {
            let store = if cfg_path.is_file() {
                HostStore::load(&cfg_path)?
            } else {
                let (os_id, os_name) = detect_os_info();
                HostStore::initialize_new(Some(cfg_path.clone()), detect_hostname(), os_id, os_name, None)?
            };
            let peer_id = store.routing_peer_id().to_string();
            let boot = BootIdentity::from_os();
            let clock = Arc::new(SystemClock);
            let login: Arc<dyn LoginBackend> = if simulated {
                Arc::new(SimulatedLoginBackend::new(LockState::LockedGreeter, false))
            } else {
                let helper = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join("g-connect-auth-helper")))
                    .unwrap_or_else(|| PathBuf::from("g-connect-auth-helper"));
                Arc::new(AuthHelperLoginBackend::new(helper, false))
            };
            let sbm: Arc<dyn SbmAdapter> = if simulated {
                Arc::new(SimulatedSbmAdapter::with_default_targets())
            } else {
                Arc::new(DisabledSbmAdapter)
            };
            let media = Arc::new(ProcessMediaController::new(
                ProcessMediaController::resolve_worker_binary(),
                simulated,
                false,
            ));

            let engine = Arc::new(HostSessionEngine::new(
                store, boot, clock, login, sbm, media, None,
            ));

            let mut ice_servers = IceServerConfig::default_stun();
            if let Some(url) = turn_url {
                ice_servers.push(IceServerConfig {
                    urls: vec![url],
                    username: turn_username,
                    credential: turn_credential,
                });
            }

            let runtime_cfg = HostRuntimeConfig {
                signaling: SignalingConfig {
                    host: signaling_host,
                    port: signaling_port,
                    path: "/".to_string(),
                    secure: signaling_secure,
                    key: "peerjs".to_string(),
                },
                webrtc: WebRtcEndpointConfig {
                    ice_servers,
                    force_relay: false,
                },
                peer_id: peer_id.clone(),
            };

            let handle = start_host_runtime(engine, runtime_cfg);
            println!(
                "{}",
                serde_json::json!({
                    "event": "daemon_started",
                    "peer_id": peer_id,
                    "simulated": simulated,
                })
            );

            if let Some(secs) = exit_after_secs {
                tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
            } else {
                tokio::signal::ctrl_c().await?;
            }
            handle.shutdown();
        }
        Commands::Guest {
            mode,
            client_url,
            signaling_host,
            signaling_port,
            signaling_secure,
            auto_approve_view_only,
            exit_after_secs,
        } => {
            // In-memory store ONLY: temporary mode leaves zero config files, services, or grants!
            let (os_id, os_name) = detect_os_info();
            let store = HostStore::initialize_new(None, detect_hostname(), os_id, os_name, None)?;
            let peer_id = store.routing_peer_id().to_string();
            let boot = BootIdentity::from_os();
            let clock = Arc::new(SystemClock);
            let login: Arc<dyn LoginBackend> = Arc::new(SimulatedLoginBackend::new(LockState::Unlocked, false));
            let sbm: Arc<dyn SbmAdapter> = Arc::new(DisabledSbmAdapter);
            let media = Arc::new(ProcessMediaController::new(
                ProcessMediaController::resolve_worker_binary(),
                false,
                false,
            ));
            let approver = Arc::new(ConsoleGuestApprover {
                auto_approve_view_only,
            });
            let engine = Arc::new(HostSessionEngine::new(
                store,
                boot,
                clock.clone(),
                login,
                sbm,
                media,
                Some(approver),
            ));
            let inv_mode = if mode == "code" {
                GuestInvitationMode::ShortCode
            } else {
                GuestInvitationMode::PrefilledLink
            };
            let inv = engine.guests.lock().unwrap().issue(&peer_id, inv_mode, clock.as_ref());

            if inv_mode == GuestInvitationMode::PrefilledLink {
                let link = create_invitation_url(
                    &client_url,
                    &inv.routing_peer_id,
                    &inv.invitation_id,
                    &inv.proof_secret,
                )
                .map_err(|e| anyhow::anyhow!(e))?;
                println!(
                    "{}",
                    serde_json::json!({
                        "mode": "prefilled_link",
                        "expires_at_ms": inv.expires_at_ms,
                        "url": link,
                    })
                );
            } else {
                println!(
                    "{}",
                    serde_json::json!({
                        "mode": "short_code",
                        "routing_peer_id": inv.routing_peer_id,
                        "invitation_id": inv.invitation_id,
                        "code": inv.proof_secret,
                        "expires_at_ms": inv.expires_at_ms,
                    })
                );
            }

            let runtime_cfg = HostRuntimeConfig {
                signaling: SignalingConfig {
                    host: signaling_host,
                    port: signaling_port,
                    path: "/".to_string(),
                    secure: signaling_secure,
                    key: "peerjs".to_string(),
                },
                webrtc: WebRtcEndpointConfig::default(),
                peer_id,
            };
            let handle = start_host_runtime(engine, runtime_cfg);
            if let Some(secs) = exit_after_secs {
                tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
            } else {
                tokio::signal::ctrl_c().await?;
            }
            handle.shutdown();
        }
        Commands::PeerServer { bind } => {
            let server = LocalPeerServer::start(&bind).await?;
            println!(
                "{}",
                serde_json::json!({
                    "event": "peer_server_listening",
                    "port": server.port(),
                })
            );
            tokio::signal::ctrl_c().await?;
            server.stop();
        }
    }

    Ok(())
}
