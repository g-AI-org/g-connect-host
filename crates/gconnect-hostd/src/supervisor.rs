use async_trait::async_trait;
use gconnect_host_core::MediaSessionController;
use gconnect_protocol::{ErrorCode, InputEvent};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tracing::{info, warn};
use uuid::Uuid;

struct ActiveWorker {
    child: Child,
    stdin: Option<tokio::process::ChildStdin>,
    allow_input: bool,
}

/// Supervises the separate unprivileged `g-connect-worker` process strictly on demand.
/// Keeps capture, encoding, and Wayland dependencies completely out of the resident host daemon.
pub struct ProcessMediaController {
    worker_bin: Option<PathBuf>,
    synthetic: bool,
    vaapi_supported: bool,
    workers: Mutex<HashMap<String, ActiveWorker>>,
}

impl ProcessMediaController {
    pub fn new(worker_bin: Option<PathBuf>, synthetic: bool, vaapi_supported: bool) -> Self {
        Self {
            worker_bin,
            synthetic,
            vaapi_supported,
            workers: Mutex::new(HashMap::new()),
        }
    }

    pub fn resolve_worker_binary() -> Option<PathBuf> {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sibling = dir.join("g-connect-worker");
                if sibling.is_file() {
                    return Some(sibling);
                }
            }
        }
        None
    }
}

#[async_trait]
impl MediaSessionController for ProcessMediaController {
    fn is_worker_running(&self) -> bool {
        self.workers
            .try_lock()
            .map(|m| !m.is_empty())
            .unwrap_or(false)
    }

    fn supports_vaapi(&self) -> bool {
        self.vaapi_supported
    }

    async fn start_worker(
        &self,
        session_id: &str,
        allow_input: bool,
        _force_relay: bool,
    ) -> Result<String, (ErrorCode, String)> {
        let media_session_id = format!("media_{}", Uuid::new_v4().simple());
        let Some(bin) = &self.worker_bin else {
            return Err((
                ErrorCode::CapabilityUnavailable,
                "g-connect-worker binary not found alongside host daemon.".to_string(),
            ));
        };

        let mut cmd = Command::new(bin);
        cmd.arg("--stdio-session");
        if allow_input {
            cmd.arg("--allow-input");
        }
        if self.synthetic {
            cmd.arg("--synthetic");
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|e| {
            (
                ErrorCode::CapabilityUnavailable,
                format!("Failed to launch g-connect-worker: {e}"),
            )
        })?;
        let stdin = child.stdin.take();
        info!(%session_id, %media_session_id, pid = ?child.id(), allow_input, "launched on-demand g-connect-worker");

        let mut map = self.workers.lock().await;
        if let Some(mut old) = map.remove(session_id) {
            let _ = old.child.kill().await;
            let _ = old.child.wait().await;
        }
        map.insert(
            session_id.to_string(),
            ActiveWorker {
                child,
                stdin,
                allow_input,
            },
        );
        Ok(media_session_id)
    }

    async fn stop_worker(&self, session_id: &str, reason: &str) {
        let active = self.workers.lock().await.remove(session_id);
        let Some(mut worker) = active else {
            return;
        };
        if let Some(mut stdin) = worker.stdin.take() {
            let stop_cmd = serde_json::json!({ "cmd": "stop", "reason": reason }).to_string();
            let _ = stdin.write_all(format!("{stop_cmd}\n").as_bytes()).await;
            let _ = stdin.shutdown().await;
        }
        // Wait briefly for graceful exit, then force-kill so worker always exits well under 5s.
        match tokio::time::timeout(std::time::Duration::from_millis(800), worker.child.wait()).await {
            Ok(_) => info!(%session_id, %reason, "g-connect-worker exited cleanly"),
            Err(_) => {
                warn!(%session_id, %reason, "g-connect-worker did not exit in 800ms; terminating");
                let _ = worker.child.kill().await;
                let _ = worker.child.wait().await;
            }
        }
    }

    async fn forward_input(&self, session_id: &str, event: InputEvent) -> Result<(), (ErrorCode, String)> {
        let mut map = self.workers.lock().await;
        let Some(worker) = map.get_mut(session_id) else {
            return Ok(());
        };
        if !worker.allow_input && !matches!(event, InputEvent::ReleaseAll) {
            return Err((
                ErrorCode::PermissionDenied,
                "Worker is in view-only mode; input rejected.".to_string(),
            ));
        }
        if let Some(stdin) = &mut worker.stdin {
            let line = serde_json::json!({ "cmd": "input", "event": event }).to_string();
            let _ = stdin.write_all(format!("{line}\n").as_bytes()).await;
        }
        Ok(())
    }
}
