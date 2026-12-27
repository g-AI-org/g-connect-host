use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct BootIdentity {
    pub boot_id: String,
    pub daemon_instance_id: String,
}

impl BootIdentity {
    pub fn from_os() -> Self {
        let boot_id = read_os_boot_id().unwrap_or_else(|| format!("boot_{}", Uuid::new_v4()));
        Self {
            boot_id,
            daemon_instance_id: format!("dmn_{}", Uuid::new_v4().simple()),
        }
    }

    pub fn simulated(boot_id: impl Into<String>, daemon_instance_id: impl Into<String>) -> Self {
        Self {
            boot_id: boot_id.into(),
            daemon_instance_id: daemon_instance_id.into(),
        }
    }

    /// Simulates a daemon restart: generates a new daemon_instance_id while preserving the OS boot_id.
    pub fn restart_daemon(&self) -> Self {
        Self {
            boot_id: self.boot_id.clone(),
            daemon_instance_id: format!("dmn_{}", Uuid::new_v4().simple()),
        }
    }
}

pub struct SystemBootIdentity;

impl SystemBootIdentity {
    pub fn current() -> BootIdentity {
        BootIdentity::from_os()
    }
}

fn read_os_boot_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(format!("boot_{trimmed}"));
            }
        }
    }
    None
}

pub fn detect_os_info() -> (String, String) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/etc/os-release") {
            let mut id = None;
            let mut pretty = None;
            for line in raw.lines() {
                if let Some(v) = line.strip_prefix("ID=") {
                    id = Some(v.trim_matches('"').to_string());
                } else if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
                    pretty = Some(v.trim_matches('"').to_string());
                }
            }
            if let (Some(os_id), Some(os_name)) = (id, pretty) {
                return (os_id, os_name);
            }
        }
        ("linux".to_string(), "Linux".to_string())
    }
    #[cfg(target_os = "macos")]
    {
        ("macos".to_string(), "macOS".to_string())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        ("unknown".to_string(), "Unknown OS".to_string())
    }
}

pub fn detect_hostname() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: gethostname writes a NUL-terminated string into buf up to buf.len().
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        if rc == 0 {
            let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if let Ok(s) = std::str::from_utf8(&buf[..len]) {
                if !s.is_empty() {
                    return s.to_string();
                }
            }
        }
    }
    "g-connect-host".to_string()
}
