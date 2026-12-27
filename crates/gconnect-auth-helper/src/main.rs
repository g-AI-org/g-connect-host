use clap::Parser;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Write};

#[derive(Parser, Debug)]
#[command(name = "g-connect-auth-helper", about = "Narrowly scoped OS authentication helper for G-Connect Host")]
struct Args {
    /// Mode: probe | simulated | pam
    #[arg(long, default_value = "probe")]
    mode: String,
}

#[derive(Deserialize)]
struct AuthRequest {
    action: String,
    user: String,
    #[serde(default)]
    boot_id: String,
    #[serde(default)]
    installation_id: String,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Serialize)]
struct AuthReply {
    ok: bool,
    mode: String,
    pam_available: bool,
    message: String,
}

fn main() {
    let args = Args::parse();

    if args.mode == "probe" {
        let pam_ok = probe_libpam();
        let reply = AuthReply {
            ok: true,
            mode: "probe".to_string(),
            pam_available: pam_ok,
            message: if pam_ok {
                "libpam.so.0 available for narrow PAM conversation.".to_string()
            } else {
                "libpam.so.0 not available on this platform.".to_string()
            },
        };
        println!("{}", serde_json::to_string(&reply).unwrap());
        return;
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines().map_while(Result::ok) {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(mut req) = serde_json::from_str::<AuthRequest>(&line) else {
            let reply = AuthReply {
                ok: false,
                mode: args.mode.clone(),
                pam_available: probe_libpam(),
                message: "Invalid helper request.".to_string(),
            };
            let _ = writeln!(stdout, "{}", serde_json::to_string(&reply).unwrap());
            let _ = stdout.flush();
            continue;
        };

        let reply = if req.action != "authenticate" {
            AuthReply {
                ok: false,
                mode: args.mode.clone(),
                pam_available: probe_libpam(),
                message: "Unsupported helper action.".to_string(),
            }
        } else {
            let _ = (&req.boot_id, &req.installation_id);
            let mut password = req.password.take().unwrap_or_default();
            let result = match args.mode.as_str() {
                "simulated" => {
                    let expected = std::env::var("GCONNECT_SIM_PASSWORD")
                        .unwrap_or_else(|_| "correct-horse-battery".to_string());
                    if req.user == "alice" && password == expected {
                        Ok("Simulated PAM authentication succeeded.".to_string())
                    } else {
                        Err("Simulated authentication failed.".to_string())
                    }
                }
                "pam" => authenticate_pam(&req.user, &password),
                _ => Err("Unknown helper mode.".to_string()),
            };
            // Immediately zero password bytes in memory; never log or persist.
            zeroize_string(&mut password);
            match result {
                Ok(msg) => AuthReply {
                    ok: true,
                    mode: args.mode.clone(),
                    pam_available: probe_libpam(),
                    message: msg,
                },
                Err(msg) => AuthReply {
                    ok: false,
                    mode: args.mode.clone(),
                    pam_available: probe_libpam(),
                    message: msg,
                },
            }
        };

        let _ = writeln!(stdout, "{}", serde_json::to_string(&reply).unwrap());
        let _ = stdout.flush();
    }
}

fn zeroize_string(s: &mut String) {
    // SAFETY: Overwriting string bytes with zero ASCII NUL bytes keeps valid UTF-8.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
}

#[cfg(target_os = "linux")]
fn probe_libpam() -> bool {
    use std::ffi::CString;
    let name = CString::new("libpam.so.0").unwrap();
    // SAFETY: dlopen/dlclose of standard system shared library for read-only availability check.
    unsafe {
        let handle = libc::dlopen(name.as_ptr(), libc::RTLD_LAZY);
        if !handle.is_null() {
            libc::dlclose(handle);
            true
        } else {
            false
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn probe_libpam() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn authenticate_pam(user: &str, password: &str) -> Result<String, String> {
    use std::ffi::{CStr, CString, c_char, c_int, c_void};

    #[repr(C)]
    struct PamMessage {
        msg_style: c_int,
        msg: *const c_char,
    }

    #[repr(C)]
    struct PamResponse {
        resp: *mut c_char,
        resp_retcode: c_int,
    }

    type ConvFn = unsafe extern "C" fn(
        num_msg: c_int,
        msg: *mut *const PamMessage,
        resp: *mut *mut PamResponse,
        appdata_ptr: *mut c_void,
    ) -> c_int;

    #[repr(C)]
    struct PamConv {
        conv: ConvFn,
        appdata_ptr: *mut c_void,
    }

    const PAM_SUCCESS: c_int = 0;
    const PAM_PROMPT_ECHO_OFF: c_int = 1;
    const PAM_PROMPT_ECHO_ON: c_int = 2;
    const PAM_CONV_ERR: c_int = 19;

    unsafe extern "C" fn conv_cb(
        num_msg: c_int,
        msg: *mut *const PamMessage,
        resp: *mut *mut PamResponse,
        appdata_ptr: *mut c_void,
    ) -> c_int {
        if num_msg <= 0 || msg.is_null() || resp.is_null() || appdata_ptr.is_null() {
            return PAM_CONV_ERR;
        }
        let pass_cstr = unsafe { CStr::from_ptr(appdata_ptr as *const c_char) };
        let count = num_msg as usize;
        let alloc = unsafe {
            libc::calloc(count, std::mem::size_of::<PamResponse>()) as *mut PamResponse
        };
        if alloc.is_null() {
            return PAM_CONV_ERR;
        }
        for i in 0..count {
            let m = unsafe { *msg.add(i) };
            if m.is_null() {
                continue;
            }
            let style = unsafe { (*m).msg_style };
            if style == PAM_PROMPT_ECHO_OFF || style == PAM_PROMPT_ECHO_ON {
                let dup = unsafe { libc::strdup(pass_cstr.as_ptr()) };
                if dup.is_null() {
                    return PAM_CONV_ERR;
                }
                unsafe {
                    (*alloc.add(i)).resp = dup;
                    (*alloc.add(i)).resp_retcode = 0;
                }
            }
        }
        unsafe {
            *resp = alloc;
        }
        PAM_SUCCESS
    }

    type PamStartFn = unsafe extern "C" fn(
        *const c_char,
        *const c_char,
        *const PamConv,
        *mut *mut c_void,
    ) -> c_int;
    type PamAuthFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
    type PamEndFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;

    let lib_name = CString::new("libpam.so.0").unwrap();
    let svc = CString::new("login").unwrap();
    let user_c = CString::new(user).map_err(|_| "Invalid username.".to_string())?;
    let pass_c = CString::new(password).map_err(|_| "Invalid password bytes.".to_string())?;

    unsafe {
        let handle = libc::dlopen(lib_name.as_ptr(), libc::RTLD_NOW);
        if handle.is_null() {
            return Err("libpam.so.0 unavailable.".to_string());
        }
        let s_start = CString::new("pam_start").unwrap();
        let s_auth = CString::new("pam_authenticate").unwrap();
        let s_acct = CString::new("pam_acct_mgmt").unwrap();
        let s_end = CString::new("pam_end").unwrap();

        let pam_start: PamStartFn = std::mem::transmute(libc::dlsym(handle, s_start.as_ptr()));
        let pam_authenticate: PamAuthFn = std::mem::transmute(libc::dlsym(handle, s_auth.as_ptr()));
        let pam_acct_mgmt: PamAuthFn = std::mem::transmute(libc::dlsym(handle, s_acct.as_ptr()));
        let pam_end: PamEndFn = std::mem::transmute(libc::dlsym(handle, s_end.as_ptr()));

        let conv = PamConv {
            conv: conv_cb,
            appdata_ptr: pass_c.as_ptr() as *mut c_void,
        };
        let mut pamh: *mut c_void = std::ptr::null_mut();
        let mut rc = pam_start(svc.as_ptr(), user_c.as_ptr(), &conv, &mut pamh);
        if rc != PAM_SUCCESS {
            libc::dlclose(handle);
            return Err(format!("pam_start failed ({rc})."));
        }
        rc = pam_authenticate(pamh, 0);
        if rc == PAM_SUCCESS {
            rc = pam_acct_mgmt(pamh, 0);
        }
        pam_end(pamh, rc);
        libc::dlclose(handle);
        if rc == PAM_SUCCESS {
            Ok("PAM authentication succeeded.".to_string())
        } else {
            Err(format!("PAM authentication rejected ({rc})."))
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn authenticate_pam(_user: &str, _password: &str) -> Result<String, String> {
    Err("PAM authentication is only supported on Linux hosts.".to_string())
}
