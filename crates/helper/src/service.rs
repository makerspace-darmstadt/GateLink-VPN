// SPDX-License-Identifier: GPL-3.0-or-later
//! The helper as a Windows service: `gatelinkvpn --service`, started by the service manager as the system. It
//! listens on a named pipe; for every connection it checks who is calling, then runs one session as a child
//! process (`gatelinkvpn --backend`) and carries the pipe's data to and from that process, so the session code is
//! the same as on Linux. If the child dies without tearing down, the service removes what it left: charon with
//! its adapter, the gateway's route, the DNS rule. It does the same when it starts, which is at boot: a rule
//! that sends every name to a VPN that is gone would leave the PC without name resolution.
//!
//! Started from a console by an administrator (`gatelinkvpn --service`), it runs the same loop without the service
//! manager, for development.

use gatelinkvpn_core::protocol::BackendEvent;
use gatelinkvpn_platform_windows::pipe::{self, Listener, Pipe};
use gatelinkvpn_platform_windows::{dns, route};
use gatelinkvpn_strongswan::{charon, winsys};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, GetLastError, NO_ERROR,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};

/// The service's name in the service manager (the installer registers it under this name).
pub const NAME: &str = "gatelinkvpn";
/// How long a session gets to tear down when the service is stopped.
const TEARDOWN: Duration = Duration::from_secs(8);

static STOPPING: AtomicBool = AtomicBool::new(false);
static SESSIONS: AtomicUsize = AtomicUsize::new(0);
static STATUS: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());

fn log_file() -> PathBuf {
    Path::new(charon::RUN_DIR)
        .parent()
        .unwrap_or(Path::new(charon::RUN_DIR))
        .join("service.log")
}

/// A line in the service's log, a file only the system and administrators can open.
fn log(m: String) {
    eprintln!("gatelinkvpn service: {m}");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_file())
    {
        let _ = writeln!(f, "{now} {m}");
    }
}

fn refuse(pipe: &Pipe, why: &str) {
    let ev = BackendEvent::Error {
        message: gatelinkvpn_core::diag(
            "error",
            "the VPN service refused the request",
            why,
            "start the connection from the installed app",
        ),
    };
    let mut w = pipe;
    let _ = writeln!(w, "{}", ev.to_line());
    let _ = writeln!(w, "{}", BackendEvent::Disconnected.to_line());
    pipe.hang_up();
}

/// Remove what a session that died left behind, unless another session runs by now (it cleaned up at its start).
fn clean_up() {
    let Ok(_lock) = charon::lock() else {
        return;
    };
    let stale = charon::kill_stale();
    let routes = route::purge();
    let rule = dns::remove();
    if stale + routes > 0 || rule {
        log(format!(
            "cleaned up after a session that died: {stale} charon, {routes} route(s), DNS rule: {rule}"
        ));
    }
}

/// Whether `caller` is a program from the folder this service is installed in. Only administrators can put a
/// program there, so this is the installed app (or what an administrator put next to it).
fn installed_program(caller: &Path, service: &Path) -> bool {
    let folder = |p: &Path| {
        p.parent()
            .map(|d| d.to_string_lossy().replace('/', "\\").to_lowercase())
    };
    match (folder(caller), folder(service)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// One connection: check the caller, run the session as a child, clean up if it died.
fn serve(pipe: Arc<Pipe>) {
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            log(format!("own program file: {e}"));
            refuse(&pipe, "it couldn't find its own program");
            return;
        }
    };
    match pipe.client_program() {
        Ok(p) if installed_program(&p, &exe) => log(format!("session for {}", p.display())),
        Ok(p) => {
            log(format!("refused: called by {}", p.display()));
            refuse(&pipe, "the caller isn't the installed app");
            return;
        }
        Err(e) => {
            log(format!("refused: {e}"));
            refuse(&pipe, "it couldn't tell who is calling");
            return;
        }
    }
    let child = Command::new(&exe)
        .arg("--backend")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())
        // the session never outlives the service
        .and_then(|c| winsys::end_with_us(&c).map(|()| c));
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            log(format!("cannot start the session: {e}"));
            refuse(&pipe, "it couldn't start the session process");
            return;
        }
    };
    let stdin: Arc<Mutex<Option<ChildStdin>>> = Arc::new(Mutex::new(child.stdin.take()));
    let mut stdout = child.stdout.take().expect("piped");
    // app → session: the request, then "disconnect"; the app going away closes the session's stdin, which ends it
    let (p, i) = (pipe.clone(), stdin.clone());
    let to_child = std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match (&*p).read(&mut buf) {
                Ok(n) if n > 0 => {
                    let mut g = i.lock().expect("no panics while held");
                    if g.as_mut().is_none_or(|w| w.write_all(&buf[..n]).is_err()) {
                        break;
                    }
                }
                _ => break,
            }
        }
        i.lock().expect("no panics while held").take();
    });
    // session → app: events and log lines
    let p = pipe.clone();
    let to_app = std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        while let Ok(n) = stdout.read(&mut buf) {
            if n == 0 || (&*p).write_all(&buf[..n]).is_err() {
                break;
            }
        }
    });
    let mut asked: Option<Instant> = None;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Ok(s),
            Ok(None) => {}
            Err(e) => break Err(e),
        }
        if STOPPING.load(Ordering::SeqCst) {
            match asked {
                // the service is being stopped: ask the session to tear down
                None => {
                    if let Some(w) = stdin.lock().expect("no panics while held").as_mut() {
                        let _ = w.write_all(b"disconnect\n");
                    }
                    asked = Some(Instant::now());
                }
                Some(t) if t.elapsed() > TEARDOWN => {
                    let _ = child.kill();
                }
                Some(_) => {}
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let _ = to_app.join();
    pipe.hang_up();
    let _ = to_child.join();
    // 0: ended in order; 1: failed and said so, after tearing down
    if !matches!(status.as_ref().map(|s| s.code()), Ok(Some(0 | 1))) {
        log(format!("the session process died: {status:?}"));
        clean_up();
    }
}

/// Listen and serve until the service is stopped.
fn run() -> i32 {
    if let Err(e) = winsys::private_dir(Path::new(charon::RUN_DIR)) {
        eprintln!("gatelinkvpn service: {e}");
        return 1;
    }
    // a session that died while no service was running (a crash, a power cut)
    clean_up();
    let mut listener = Listener::new(pipe::NAME);
    log("listening".into());
    loop {
        match listener.accept(&|| STOPPING.load(Ordering::SeqCst)) {
            Ok(Some(pipe)) => {
                SESSIONS.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    serve(Arc::new(pipe));
                    SESSIONS.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Ok(None) => break,
            Err(e) => {
                log(format!("pipe: {e}"));
                if STOPPING.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
    let t0 = Instant::now();
    while SESSIONS.load(Ordering::SeqCst) > 0 && t0.elapsed() < TEARDOWN + Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(100));
    }
    clean_up();
    log("stopped".into());
    0
}

fn report(state: u32, exit: u32) {
    let handle = STATUS.load(Ordering::SeqCst);
    if handle.is_null() {
        return;
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        // stopping waits for the sessions to tear down
        dwWaitHint: (TEARDOWN.as_millis() as u32) + 4000,
    };
    // SAFETY: the handle the service manager gave us and a complete structure
    unsafe { SetServiceStatus(handle, &status) };
}

unsafe extern "system" fn on_control(
    control: u32,
    _event: u32,
    _data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            STOPPING.store(true, Ordering::SeqCst);
            report(SERVICE_STOP_PENDING, NO_ERROR);
        }
        SERVICE_CONTROL_INTERROGATE => {}
        _ => {}
    }
    NO_ERROR
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

unsafe extern "system" fn service_entry(_argc: u32, _argv: *mut *mut u16) {
    let name = wide(NAME);
    // SAFETY: a NUL-terminated name and a handler that lives as long as the program
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(on_control), std::ptr::null()) };
    if handle.is_null() {
        return;
    }
    STATUS.store(handle, Ordering::SeqCst);
    report(SERVICE_START_PENDING, NO_ERROR);
    report(SERVICE_RUNNING, NO_ERROR);
    let code = run();
    report(SERVICE_STOPPED, code as u32);
}

/// Entry point for `gatelinkvpn --service`.
pub fn service_main() -> i32 {
    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_entry),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: a table ended by an empty entry; returns when the service has stopped
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } != 0 {
        return 0;
    }
    // SAFETY: no preconditions
    match unsafe { GetLastError() } {
        // not started by the service manager: an administrator's console, for development
        ERROR_FAILED_SERVICE_CONTROLLER_CONNECT => {
            eprintln!("gatelinkvpn service: not started as a service: serving from this console");
            run()
        }
        e => {
            eprintln!("gatelinkvpn service: Windows error {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_programs_from_the_services_own_folder_are_served() {
        let service = Path::new(r"C:\Program Files\GateLink VPN\gatelinkvpn.exe");
        assert!(installed_program(service, service));
        assert!(installed_program(
            Path::new(r"c:\program files\gatelink vpn\GATELINKVPN.EXE"),
            service
        ));
        assert!(!installed_program(
            Path::new(r"C:\Users\x\Downloads\gatelinkvpn.exe"),
            service
        ));
        assert!(!installed_program(
            Path::new(r"C:\Program Files\GateLink VPN\sub\gatelinkvpn.exe"),
            service
        ));
    }
}
