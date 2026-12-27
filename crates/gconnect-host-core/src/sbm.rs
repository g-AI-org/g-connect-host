use gconnect_protocol::{
    BootCancelResponse, BootStageResponse, BootTarget, BootTargetsResponse, ErrorCode,
    RestartResponse,
};
use std::sync::Mutex;
use uuid::Uuid;

pub trait SbmAdapter: Send + Sync {
    fn is_supported(&self) -> bool;
    fn supports_restart(&self) -> bool;
    fn list_targets(&self) -> BootTargetsResponse;
    fn stage_target(&self, target_id: &str) -> Result<BootStageResponse, (ErrorCode, String)>;
    fn cancel_staged(&self, attempt_id: &str) -> Result<BootCancelResponse, (ErrorCode, String)>;
    fn request_restart(&self, attempt_id: Option<&str>) -> Result<RestartResponse, (ErrorCode, String)>;
    fn staged_target_id(&self) -> Option<String>;
}

/// Default production adapter until `sbm-agent` confirms one-shot boot support on the target host.
/// Keeps real boot selection and restart actions cleanly disabled.
pub struct DisabledSbmAdapter;

impl SbmAdapter for DisabledSbmAdapter {
    fn is_supported(&self) -> bool {
        false
    }

    fn supports_restart(&self) -> bool {
        false
    }

    fn list_targets(&self) -> BootTargetsResponse {
        BootTargetsResponse {
            supported: false,
            targets: vec![],
            staged_target_id: None,
            staged_attempt_id: None,
        }
    }

    fn stage_target(&self, _target_id: &str) -> Result<BootStageResponse, (ErrorCode, String)> {
        Err((
            ErrorCode::CapabilityUnavailable,
            "Smart Boot Menu agent integration is not enabled on this installation.".to_string(),
        ))
    }

    fn cancel_staged(&self, _attempt_id: &str) -> Result<BootCancelResponse, (ErrorCode, String)> {
        Err((
            ErrorCode::CapabilityUnavailable,
            "Smart Boot Menu agent integration is not enabled on this installation.".to_string(),
        ))
    }

    fn request_restart(&self, _attempt_id: Option<&str>) -> Result<RestartResponse, (ErrorCode, String)> {
        Err((
            ErrorCode::CapabilityUnavailable,
            "Graceful restart through Smart Boot Menu is not enabled on this installation.".to_string(),
        ))
    }

    fn staged_target_id(&self) -> Option<String> {
        None
    }
}

struct SimSbmState {
    targets: Vec<BootTarget>,
    staged_target_id: Option<String>,
    staged_attempt_id: Option<String>,
    inhibitors: Vec<String>,
    restart_initiated_count: u32,
    cancellable: bool,
}

/// Simulated Smart Boot Menu agent for verifying staging, inhibitors, cancellation,
/// destination verification, wrong-OS mismatch, and Recovery permissions without rebooting.
pub struct SimulatedSbmAdapter {
    state: Mutex<SimSbmState>,
}

impl SimulatedSbmAdapter {
    pub fn with_default_targets() -> Self {
        Self::new(vec![
            BootTarget {
                target_id: "arch-linux".to_string(),
                label: "Arch Linux".to_string(),
                os_id: "arch".to_string(),
                is_recovery: false,
                installation_id: Some("inst_arch_001".to_string()),
            },
            BootTarget {
                target_id: "fedora-linux".to_string(),
                label: "Fedora Workstation".to_string(),
                os_id: "fedora".to_string(),
                is_recovery: false,
                installation_id: Some("inst_fedora_002".to_string()),
            },
            BootTarget {
                target_id: "sbm-recovery".to_string(),
                label: "SBM Recovery".to_string(),
                os_id: "sbm-recovery".to_string(),
                is_recovery: true,
                installation_id: Some("inst_recovery_003".to_string()),
            },
        ])
    }

    pub fn new(targets: Vec<BootTarget>) -> Self {
        Self {
            state: Mutex::new(SimSbmState {
                targets,
                staged_target_id: None,
                staged_attempt_id: None,
                inhibitors: vec![],
                restart_initiated_count: 0,
                cancellable: true,
            }),
        }
    }

    pub fn set_inhibitors(&self, inhibitors: Vec<String>) {
        self.state.lock().unwrap().inhibitors = inhibitors;
    }

    pub fn restart_count(&self) -> u32 {
        self.state.lock().unwrap().restart_initiated_count
    }

    pub fn staged_attempt_id(&self) -> Option<String> {
        self.state.lock().unwrap().staged_attempt_id.clone()
    }
}

impl SbmAdapter for SimulatedSbmAdapter {
    fn is_supported(&self) -> bool {
        true
    }

    fn supports_restart(&self) -> bool {
        true
    }

    fn list_targets(&self) -> BootTargetsResponse {
        let s = self.state.lock().unwrap();
        BootTargetsResponse {
            supported: true,
            targets: s.targets.clone(),
            staged_target_id: s.staged_target_id.clone(),
            staged_attempt_id: s.staged_attempt_id.clone(),
        }
    }

    fn stage_target(&self, target_id: &str) -> Result<BootStageResponse, (ErrorCode, String)> {
        let mut s = self.state.lock().unwrap();
        if !s.targets.iter().any(|t| t.target_id == target_id) {
            return Err((
                ErrorCode::BootTargetNotAllowed,
                format!("Boot target '{target_id}' is not permitted by SBM policy."),
            ));
        }
        let attempt_id = format!("boot_attempt_{}", Uuid::new_v4().simple());
        s.staged_target_id = Some(target_id.to_string());
        s.staged_attempt_id = Some(attempt_id.clone());
        Ok(BootStageResponse {
            staged: true,
            target_id: target_id.to_string(),
            attempt_id,
            cancellable: s.cancellable,
        })
    }

    fn cancel_staged(&self, attempt_id: &str) -> Result<BootCancelResponse, (ErrorCode, String)> {
        let mut s = self.state.lock().unwrap();
        if s.staged_attempt_id.as_deref() != Some(attempt_id) {
            return Err((
                ErrorCode::BootTargetNotAllowed,
                "No matching staged boot attempt to cancel.".to_string(),
            ));
        }
        if !s.cancellable {
            return Err((
                ErrorCode::CapabilityUnavailable,
                "This staged boot selection cannot be cancelled.".to_string(),
            ));
        }
        s.staged_target_id = None;
        s.staged_attempt_id = None;
        Ok(BootCancelResponse {
            cancelled: true,
            attempt_id: attempt_id.to_string(),
        })
    }

    fn request_restart(&self, attempt_id: Option<&str>) -> Result<RestartResponse, (ErrorCode, String)> {
        let mut s = self.state.lock().unwrap();
        if let Some(req_attempt) = attempt_id {
            if s.staged_attempt_id.as_deref() != Some(req_attempt) {
                return Err((
                    ErrorCode::BootMismatch,
                    "Restart attempt_id does not match the staged boot selection.".to_string(),
                ));
            }
        }
        if !s.inhibitors.is_empty() {
            return Err((
                ErrorCode::RestartInhibited,
                format!("Restart blocked by active inhibitors: {}", s.inhibitors.join(", ")),
            ));
        }
        s.restart_initiated_count += 1;
        Ok(RestartResponse {
            initiated: true,
            attempt_id: s.staged_attempt_id.clone(),
            inhibitors: vec![],
            message: "Graceful OS restart initiated.".to_string(),
        })
    }

    fn staged_target_id(&self) -> Option<String> {
        self.state.lock().unwrap().staged_target_id.clone()
    }
}
