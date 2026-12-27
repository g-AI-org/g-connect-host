use async_trait::async_trait;
use gconnect_protocol::{ErrorCode, LockState, LoginMode, PromptStyle};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginStepOutcome {
    Prompt {
        attempt_id: String,
        style: PromptStyle,
        message: String,
    },
    Succeeded {
        attempt_id: String,
        lock_state: LockState,
        user: String,
        message: String,
    },
    Failed {
        attempt_id: String,
        code: ErrorCode,
        message: String,
    },
}

#[async_trait]
pub trait LoginBackend: Send + Sync {
    fn supports_interactive(&self) -> bool;
    fn supports_auto_login(&self) -> bool;
    fn current_lock_state(&self) -> LockState;
    fn active_session_user(&self) -> Option<String>;

    async fn start_login(
        &self,
        os_user: &str,
        mode: LoginMode,
        boot_id: &str,
        installation_id: &str,
    ) -> LoginStepOutcome;

    async fn submit_response(&self, attempt_id: &str, response: &str) -> LoginStepOutcome;
    async fn cancel(&self, attempt_id: &str) -> LoginStepOutcome;
    fn notify_local_login(&self, user: &str);
}

struct SimAttempt {
    os_user: String,
    stage: u8,
    requires_mfa: bool,
    cancelled: bool,
    preempted: bool,
}

struct SimState {
    lock_state: LockState,
    active_user: Option<String>,
    passwords: HashMap<String, String>,
    mfa_codes: HashMap<String, String>,
    attempts: HashMap<String, SimAttempt>,
}

/// Simulated greeter and session-locker backend for deterministic testing of cold login,
/// existing locked sessions, wrong passwords, MFA prompts, local login preemption, and auto-login.
pub struct SimulatedLoginBackend {
    state: Mutex<SimState>,
    allow_auto_login: bool,
}

impl SimulatedLoginBackend {
    pub fn new(initial_lock_state: LockState, allow_auto_login: bool) -> Self {
        let mut passwords = HashMap::new();
        passwords.insert("alice".to_string(), "correct-horse-battery".to_string());
        Self {
            state: Mutex::new(SimState {
                lock_state: initial_lock_state,
                active_user: if initial_lock_state == LockState::Unlocked {
                    Some("alice".to_string())
                } else {
                    None
                },
                passwords,
                mfa_codes: HashMap::new(),
                attempts: HashMap::new(),
            }),
            allow_auto_login,
        }
    }

    pub fn set_user_password(&self, user: &str, password: &str) {
        let mut s = self.state.lock().unwrap();
        s.passwords.insert(user.to_string(), password.to_string());
    }

    pub fn set_user_mfa(&self, user: &str, code: &str) {
        let mut s = self.state.lock().unwrap();
        s.mfa_codes.insert(user.to_string(), code.to_string());
    }

    pub fn set_lock_state(&self, lock_state: LockState, active_user: Option<String>) {
        let mut s = self.state.lock().unwrap();
        s.lock_state = lock_state;
        s.active_user = active_user;
    }
}

#[async_trait]
impl LoginBackend for SimulatedLoginBackend {
    fn supports_interactive(&self) -> bool {
        true
    }

    fn supports_auto_login(&self) -> bool {
        self.allow_auto_login
    }

    fn current_lock_state(&self) -> LockState {
        self.state.lock().unwrap().lock_state
    }

    fn active_session_user(&self) -> Option<String> {
        self.state.lock().unwrap().active_user.clone()
    }

    async fn start_login(
        &self,
        os_user: &str,
        mode: LoginMode,
        _boot_id: &str,
        _installation_id: &str,
    ) -> LoginStepOutcome {
        let mut s = self.state.lock().unwrap();
        let attempt_id = format!("login_{}", Uuid::new_v4().simple());

        if s.lock_state == LockState::Unlocked {
            return LoginStepOutcome::Succeeded {
                attempt_id,
                lock_state: LockState::Unlocked,
                user: s
                    .active_user
                    .clone()
                    .unwrap_or_else(|| os_user.to_string()),
                message: "Session is already unlocked.".to_string(),
            };
        }

        if mode == LoginMode::Automatic {
            if !self.allow_auto_login {
                return LoginStepOutcome::Failed {
                    attempt_id,
                    code: ErrorCode::AutoLoginDisabled,
                    message: "Automatic login is not enabled on this installation.".to_string(),
                };
            }
            if !s.passwords.contains_key(os_user) {
                return LoginStepOutcome::Failed {
                    attempt_id,
                    code: ErrorCode::LoginFailed,
                    message: "Unknown OS user.".to_string(),
                };
            }
            s.lock_state = LockState::Unlocked;
            s.active_user = Some(os_user.to_string());
            return LoginStepOutcome::Succeeded {
                attempt_id,
                lock_state: LockState::Unlocked,
                user: os_user.to_string(),
                message: "Automatic login completed.".to_string(),
            };
        }

        let requires_mfa = s.mfa_codes.contains_key(os_user);
        let prompt_msg = match s.lock_state {
            LockState::LockedGreeter => format!("Password for {os_user} (greeter):"),
            LockState::LockedSession => format!("Unlock session password for {os_user}:"),
            LockState::Recovery => format!("Recovery passphrase for {os_user}:"),
            LockState::Unlocked => unreachable!(),
        };
        s.attempts.insert(
            attempt_id.clone(),
            SimAttempt {
                os_user: os_user.to_string(),
                stage: 0,
                requires_mfa,
                cancelled: false,
                preempted: false,
            },
        );
        LoginStepOutcome::Prompt {
            attempt_id,
            style: PromptStyle::EchoOff,
            message: prompt_msg,
        }
    }

    async fn submit_response(&self, attempt_id: &str, response: &str) -> LoginStepOutcome {
        let mut s = self.state.lock().unwrap();
        let Some(attempt) = s.attempts.get_mut(attempt_id) else {
            return LoginStepOutcome::Failed {
                attempt_id: attempt_id.to_string(),
                code: ErrorCode::LoginFailed,
                message: "Unknown or expired login attempt.".to_string(),
            };
        };
        if attempt.preempted {
            s.attempts.remove(attempt_id);
            return LoginStepOutcome::Failed {
                attempt_id: attempt_id.to_string(),
                code: ErrorCode::LocalLoginPreempted,
                message: "Remote login cancelled because a local login succeeded.".to_string(),
            };
        }
        if attempt.cancelled {
            s.attempts.remove(attempt_id);
            return LoginStepOutcome::Failed {
                attempt_id: attempt_id.to_string(),
                code: ErrorCode::LoginCancelled,
                message: "Login attempt was cancelled.".to_string(),
            };
        }
        let user = attempt.os_user.clone();
        let stage = attempt.stage;
        let requires_mfa = attempt.requires_mfa;

        if stage == 0 {
            let ok = s.passwords.get(&user).map(|p| p == response).unwrap_or(false);
            if !ok {
                s.attempts.remove(attempt_id);
                return LoginStepOutcome::Failed {
                    attempt_id: attempt_id.to_string(),
                    code: ErrorCode::LoginFailed,
                    message: "Authentication failed.".to_string(),
                };
            }
            if requires_mfa {
                if let Some(a) = s.attempts.get_mut(attempt_id) {
                    a.stage = 1;
                }
                return LoginStepOutcome::Prompt {
                    attempt_id: attempt_id.to_string(),
                    style: PromptStyle::EchoOn,
                    message: "Verification code:".to_string(),
                };
            }
        } else {
            let ok = s.mfa_codes.get(&user).map(|c| c == response).unwrap_or(false);
            if !ok {
                s.attempts.remove(attempt_id);
                return LoginStepOutcome::Failed {
                    attempt_id: attempt_id.to_string(),
                    code: ErrorCode::LoginFailed,
                    message: "Second-factor verification failed.".to_string(),
                };
            }
        }

        s.attempts.remove(attempt_id);
        s.lock_state = LockState::Unlocked;
        s.active_user = Some(user.clone());
        LoginStepOutcome::Succeeded {
            attempt_id: attempt_id.to_string(),
            lock_state: LockState::Unlocked,
            user,
            message: "OS authentication succeeded.".to_string(),
        }
    }

    async fn cancel(&self, attempt_id: &str) -> LoginStepOutcome {
        let mut s = self.state.lock().unwrap();
        if let Some(a) = s.attempts.get_mut(attempt_id) {
            a.cancelled = true;
        }
        s.attempts.remove(attempt_id);
        LoginStepOutcome::Failed {
            attempt_id: attempt_id.to_string(),
            code: ErrorCode::LoginCancelled,
            message: "Login cancelled.".to_string(),
        }
    }

    fn notify_local_login(&self, user: &str) {
        let mut s = self.state.lock().unwrap();
        s.lock_state = LockState::Unlocked;
        s.active_user = Some(user.to_string());
        for attempt in s.attempts.values_mut() {
            attempt.preempted = true;
        }
    }
}

/// Narrowly scoped subprocess adapter delegating OS authentication to `g-connect-auth-helper`
/// so the network daemon stays completely unprivileged.
pub struct AuthHelperLoginBackend {
    helper_bin: PathBuf,
    mode_arg: String,
    lock_state: Mutex<LockState>,
    active_user: Mutex<Option<String>>,
    pending_users: Mutex<HashMap<String, String>>,
}

#[derive(Serialize)]
struct HelperRequest<'a> {
    action: &'a str,
    user: &'a str,
    boot_id: &'a str,
    installation_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
}

#[derive(Deserialize)]
struct HelperReply {
    ok: bool,
    message: String,
}

impl AuthHelperLoginBackend {
    pub fn new(helper_bin: PathBuf, use_real_pam: bool) -> Self {
        let (lock_state, active_user) = detect_linux_session_state();
        Self {
            helper_bin,
            mode_arg: if use_real_pam { "pam" } else { "probe" }.to_string(),
            lock_state: Mutex::new(lock_state),
            active_user: Mutex::new(active_user),
            pending_users: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl LoginBackend for AuthHelperLoginBackend {
    fn supports_interactive(&self) -> bool {
        self.helper_bin.is_file() && self.mode_arg == "pam"
    }

    fn supports_auto_login(&self) -> bool {
        false
    }

    fn current_lock_state(&self) -> LockState {
        let (st, usr) = detect_linux_session_state();
        *self.lock_state.lock().unwrap() = st;
        *self.active_user.lock().unwrap() = usr;
        st
    }

    fn active_session_user(&self) -> Option<String> {
        self.active_user.lock().unwrap().clone()
    }

    async fn start_login(
        &self,
        os_user: &str,
        mode: LoginMode,
        _boot_id: &str,
        _installation_id: &str,
    ) -> LoginStepOutcome {
        let attempt_id = format!("login_{}", Uuid::new_v4().simple());
        if mode == LoginMode::Automatic {
            return LoginStepOutcome::Failed {
                attempt_id,
                code: ErrorCode::AutoLoginDisabled,
                message: "Automatic login is disabled on this system.".to_string(),
            };
        }
        if !self.supports_interactive() {
            return LoginStepOutcome::Failed {
                attempt_id,
                code: ErrorCode::CapabilityUnavailable,
                message: "OS login helper is not enabled on this installation.".to_string(),
            };
        }
        self.pending_users
            .lock()
            .unwrap()
            .insert(attempt_id.clone(), os_user.to_string());
        LoginStepOutcome::Prompt {
            attempt_id,
            style: PromptStyle::EchoOff,
            message: format!("Password for {os_user}:"),
        }
    }

    async fn submit_response(&self, attempt_id: &str, response: &str) -> LoginStepOutcome {
        let user = self.pending_users.lock().unwrap().remove(attempt_id);
        let Some(os_user) = user else {
            return LoginStepOutcome::Failed {
                attempt_id: attempt_id.to_string(),
                code: ErrorCode::LoginFailed,
                message: "Unknown login attempt.".to_string(),
            };
        };
        let mut child = match Command::new(&self.helper_bin)
            .arg("--mode")
            .arg(&self.mode_arg)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                return LoginStepOutcome::Failed {
                    attempt_id: attempt_id.to_string(),
                    code: ErrorCode::CapabilityUnavailable,
                    message: format!("Auth helper unavailable: {e}"),
                };
            }
        };
        if let Some(mut stdin) = child.stdin.take() {
            let req = HelperRequest {
                action: "authenticate",
                user: &os_user,
                boot_id: "",
                installation_id: "",
                password: Some(response),
            };
            if let Ok(mut line) = serde_json::to_string(&req) {
                line.push('\n');
                let _ = stdin.write_all(line.as_bytes()).await;
            }
        }
        let mut stdout_line = String::new();
        if let Some(stdout) = child.stdout.take() {
            let mut reader = BufReader::new(stdout);
            let _ = reader.read_line(&mut stdout_line).await;
        }
        let _ = child.wait().await;
        match serde_json::from_str::<HelperReply>(&stdout_line) {
            Ok(reply) if reply.ok => {
                *self.lock_state.lock().unwrap() = LockState::Unlocked;
                *self.active_user.lock().unwrap() = Some(os_user.clone());
                LoginStepOutcome::Succeeded {
                    attempt_id: attempt_id.to_string(),
                    lock_state: LockState::Unlocked,
                    user: os_user,
                    message: reply.message,
                }
            }
            Ok(reply) => LoginStepOutcome::Failed {
                attempt_id: attempt_id.to_string(),
                code: ErrorCode::LoginFailed,
                message: reply.message,
            },
            Err(_) => LoginStepOutcome::Failed {
                attempt_id: attempt_id.to_string(),
                code: ErrorCode::LoginFailed,
                message: "Auth helper returned an invalid response.".to_string(),
            },
        }
    }

    async fn cancel(&self, attempt_id: &str) -> LoginStepOutcome {
        self.pending_users.lock().unwrap().remove(attempt_id);
        LoginStepOutcome::Failed {
            attempt_id: attempt_id.to_string(),
            code: ErrorCode::LoginCancelled,
            message: "Login cancelled.".to_string(),
        }
    }

    fn notify_local_login(&self, user: &str) {
        *self.lock_state.lock().unwrap() = LockState::Unlocked;
        *self.active_user.lock().unwrap() = Some(user.to_string());
        self.pending_users.lock().unwrap().clear();
    }
}

fn detect_linux_session_state() -> (LockState, Option<String>) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = std::process::Command::new("loginctl")
            .args(["list-sessions", "--no-legend"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 && parts[3] != "-" {
                    let sid = parts[0];
                    let user = parts[2].to_string();
                    if let Ok(show) = std::process::Command::new("loginctl")
                        .args(["show-session", sid, "-p", "Class", "-p", "State", "-p", "LockedHint"])
                        .output()
                    {
                        let s = String::from_utf8_lossy(&show.stdout);
                        if s.contains("Class=user") && s.contains("State=active") {
                            if s.contains("LockedHint=yes") {
                                return (LockState::LockedSession, Some(user));
                            }
                            return (LockState::Unlocked, Some(user));
                        }
                    }
                }
            }
        }
        (LockState::LockedGreeter, None)
    }
    #[cfg(not(target_os = "linux"))]
    {
        (LockState::Unlocked, std::env::var("USER").ok())
    }
}
