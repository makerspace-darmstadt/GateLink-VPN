//! The helper as a LaunchDaemon on macOS: `fgipsec --daemon`, started by launchd as root when the app connects to
//! the helper's socket. For every connection it checks who is calling (`peer`), then runs one session as a child
//! process (`fgipsec --backend`) with the connection as its stdin and stdout, so the session code is the same as
//! on Linux. If that child dies without tearing down, the daemon removes what it left: charon and its tunnel
//! device, the routes that outlive the device. With no session and no caller for a while it exits; launchd starts
//! it again on the next connection.

use fgipsec_core::protocol::BackendEvent;
use fgipsec_platform_macos::{peer, route};
use fgipsec_strongswan::charon;
use std::ffi::{c_char, c_int};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The name of the socket in the LaunchDaemon's property list.
const LAUNCHD_SOCKET: &[u8] = b"Listener\0";
/// How long the daemon stays without work before it exits (when launchd can start it again).
const IDLE: Duration = Duration::from_secs(30);

static SESSIONS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" {
    fn launch_activate_socket(name: *const c_char, fds: *mut *mut c_int, cnt: *mut usize) -> c_int;
}

fn log(m: String) {
    eprintln!("fgipsec daemon: {m}");
}

/// The listening socket launchd holds for us, or None when launchd didn't start this process.
fn launchd_listener() -> Option<UnixListener> {
    let (mut fds, mut n) = (std::ptr::null_mut::<c_int>(), 0usize);
    // SAFETY: a NUL-terminated name and two valid out-pointers; on success `fds` is a malloc'd array of `n`
    // descriptors that are ours from then on, read once and freed
    unsafe {
        if launch_activate_socket(LAUNCHD_SOCKET.as_ptr().cast(), &mut fds, &mut n) != 0
            || fds.is_null()
        {
            return None;
        }
        let first = (n > 0).then(|| *fds);
        libc::free(fds.cast());
        // session processes must not inherit the listener
        if let Some(fd) = first {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        first.map(|fd| UnixListener::from_raw_fd(fd))
    }
}

/// The socket made by ourselves: for a daemon started by hand (`sudo fgipsec --daemon`) during development.
fn own_listener() -> Result<UnixListener, String> {
    let _ = std::fs::remove_file(peer::SOCKET);
    let l = UnixListener::bind(peer::SOCKET).map_err(|e| format!("{}: {e}", peer::SOCKET))?;
    // every local user may connect; who gets served is decided per connection
    std::fs::set_permissions(peer::SOCKET, std::fs::Permissions::from_mode(0o666))
        .map_err(|e| format!("{}: {e}", peer::SOCKET))?;
    Ok(l)
}

fn refuse(mut stream: &UnixStream, why: &str) {
    let ev = BackendEvent::Error {
        message: fgipsec_core::diag(
            "error",
            "the VPN helper refused the request",
            why,
            "start the connection from the app, as the user logged in at this Mac",
        ),
    };
    let _ = writeln!(stream, "{}", ev.to_line());
    let _ = writeln!(stream, "{}", BackendEvent::Disconnected.to_line());
}

/// Remove what a session that died left behind, unless another session runs by now (it cleaned up at its start).
fn clean_up() {
    let Ok(_lock) = charon::lock() else {
        return;
    };
    let stale = charon::kill_stale();
    let routes = route::purge();
    if stale + routes > 0 {
        log(format!(
            "cleaned up after a session that died: {stale} charon, {routes} route(s)"
        ));
    }
}

/// One connection: check the caller, run the session as a child on the connection, clean up if it died.
fn serve(stream: UnixStream) {
    match peer::check_client(stream.as_raw_fd(), peer::TEAM_ID) {
        Ok(note) => log(note),
        Err(why) => {
            log(format!("refused: {why}"));
            refuse(&stream, &why);
            return;
        }
    }
    let child = std::env::current_exe()
        .map_err(|e| e.to_string())
        .and_then(|exe| {
            let (i, o) = (
                stream.try_clone().map_err(|e| e.to_string())?,
                stream.try_clone().map_err(|e| e.to_string())?,
            );
            Command::new(exe)
                .arg("--backend")
                .env_clear()
                .stdin(Stdio::from(OwnedFd::from(i)))
                .stdout(Stdio::from(OwnedFd::from(o)))
                .spawn()
                .map_err(|e| e.to_string())
        });
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            log(format!("cannot start the session: {e}"));
            refuse(&stream, "it couldn't start the session process");
            return;
        }
    };
    // the child has the connection now; ours must close, or the app never sees the end of the session
    drop(stream);
    let status = child.wait();
    // 0: ended in order; 1: failed and said so, after tearing down
    if !matches!(status.as_ref().map(|s| s.code()), Ok(Some(0 | 1))) {
        log(format!("the session process died: {status:?}"));
        clean_up();
    }
}

/// Entry point for `fgipsec --daemon`.
pub fn daemon_main() -> i32 {
    // SAFETY: geteuid has no preconditions; ignoring SIGPIPE needs no handler
    unsafe {
        if libc::geteuid() != 0 {
            eprintln!("the daemon must run as root");
            return 1;
        }
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let (listener, on_demand) = match launchd_listener() {
        Some(l) => (l, true),
        None => match own_listener() {
            Ok(l) => {
                log(format!(
                    "not started by launchd: listening on {}",
                    peer::SOCKET
                ));
                (l, false)
            }
            Err(e) => {
                log(e);
                return 1;
            }
        },
    };
    if peer::TEAM_ID.is_none() {
        log("development build: callers are checked by user only, not by code signature".into());
    }
    // a session that died while no daemon was running
    clean_up();
    if let Err(e) = listener.set_nonblocking(true) {
        log(format!("listener: {e}"));
        return 1;
    }
    let mut idle_since = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                // the listener is non-blocking; a connection must not be
                if let Err(e) = stream.set_nonblocking(false) {
                    log(format!("connection: {e}"));
                    continue;
                }
                SESSIONS.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    serve(stream);
                    SESSIONS.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if SESSIONS.load(Ordering::SeqCst) > 0 {
                    idle_since = Instant::now();
                } else if on_demand && idle_since.elapsed() > IDLE {
                    return 0;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => {
                log(format!("accept: {e}"));
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
}
