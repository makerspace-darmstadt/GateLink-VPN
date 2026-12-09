// SPDX-License-Identifier: GPL-3.0-or-later
//! The helper as a LaunchDaemon on macOS: `gatelinkvpn --daemon`, started by launchd as root when the app connects to
//! the helper's socket. For every connection it checks who is calling (`peer`), then runs one session as a child
//! process (`gatelinkvpn --backend`) with the connection as its stdin and stdout, so the session code is the same as
//! on Linux. If that child dies without tearing down, the daemon removes what it left: charon and its tunnel
//! device, the routes that outlive the device. With no session and no caller for a while it exits; launchd starts
//! it again on the next connection.
//!
//! Updates: the session process is always started from the program file as it is on disk, so after the app was
//! replaced by a newer one, the app and the session speak the same version of the protocol. The daemon itself
//! would still be the old program; it notices that its file changed and exits as soon as no session runs, and
//! launchd starts the new one for the next connection.

use gatelinkvpn_core::protocol::BackendEvent;
use gatelinkvpn_platform_macos::{peer, route};
use gatelinkvpn_strongswan::charon;
use std::ffi::{c_char, c_int};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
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

/// What tells one program file from its replacement: device, inode, size and modification time.
type FileId = (u64, u64, u64, i64);

fn file_id(path: &std::path::Path) -> Option<FileId> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.size(), m.mtime()))
}

/// Whether the program this daemon runs from was replaced or removed since it started (`started`: its file
/// then). A file that can't be read for a moment in the middle of an update counts as changed: the next start
/// is launchd's business, and it waits for a connection.
fn replaced(exe: &std::path::Path, started: Option<FileId>) -> bool {
    started.is_some() && file_id(exe) != started
}

fn log(m: String) {
    eprintln!("gatelinkvpn daemon: {m}");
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

/// The socket made by ourselves: for a daemon started by hand (`sudo gatelinkvpn --daemon`) during development.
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
        message: gatelinkvpn_core::diag(
            "error",
            "the VPN helper refused the request",
            why,
            "start the connection from the app, as the user logged in at this Mac",
        ),
    };
    let _ = writeln!(stream, "{}", ev.to_line());
    let _ = writeln!(stream, "{}", BackendEvent::Disconnected.to_line());
}

/// The app was moved to the Trash without its uninstall: serve nobody from there, and take the helper out of the
/// system. Whoever connected (the app, started from the Trash) is told why.
fn leave_the_trash(listener: &UnixListener) {
    log("the app is in the Trash: refusing requests and removing the helper's registration".into());
    let ev = BackendEvent::Error {
        message: gatelinkvpn_core::diag(
            "error",
            "the app is in the Trash",
            "its VPN helper doesn't run from there",
            "move the app back to the Applications folder and start it from there",
        ),
    };
    let _ = listener.set_nonblocking(true);
    // the connection launchd started us for, and what else comes in the next moment
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(1) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = writeln!(stream, "{}", ev.to_line());
                let _ = writeln!(stream, "{}", BackendEvent::Disconnected.to_line());
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    clean_up();
    if let Err(e) = gatelinkvpn_platform_macos::service::remove() {
        // not allowed from here: at least until the next restart, when the system looks for the app again
        log(format!("unregistering: {e}; unloading the helper instead"));
        let _ = Command::new("/bin/launchctl")
            .args([
                "bootout",
                "system/de.makerspace-darmstadt.gatelinkvpn.helper",
            ])
            .env_clear()
            .status();
    }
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

/// Entry point for `gatelinkvpn --daemon`.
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
    if on_demand
        && std::env::current_exe()
            .is_ok_and(|exe| gatelinkvpn_platform_macos::service::in_trash(&exe))
    {
        leave_the_trash(&listener);
        return 0;
    }
    if peer::TEAM_ID.is_none() {
        log("development build: callers are checked by user only, not by code signature".into());
    }
    // a session that died while no daemon was running
    clean_up();
    if let Err(e) = listener.set_nonblocking(true) {
        log(format!("listener: {e}"));
        return 1;
    }
    let exe = std::env::current_exe().ok();
    let started = exe.as_deref().and_then(file_id);
    let mut idle_since = Instant::now();
    let mut ticks = 0u32;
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
                } else if on_demand && ticks.is_multiple_of(10) {
                    // about every two seconds
                    if let Some(exe) = &exe
                        && replaced(exe, started)
                    {
                        log("the app was updated or removed: leaving, launchd starts the new helper".into());
                        return 0;
                    }
                }
                ticks = ticks.wrapping_add(1);
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => {
                log(format!("accept: {e}"));
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replaced_or_removed_program_file_is_noticed() {
        let dir = std::env::temp_dir().join(format!("fgd{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("gatelinkvpn");
        std::fs::write(&exe, b"old").unwrap();
        let started = file_id(&exe);
        assert!(started.is_some());
        assert!(!replaced(&exe, started), "unchanged");
        // an update writes a new file and moves it into place: another inode
        let new = dir.join("new");
        std::fs::write(&new, b"newer").unwrap();
        std::fs::rename(&new, &exe).unwrap();
        assert!(replaced(&exe, started), "replaced");
        let started = file_id(&exe);
        std::fs::remove_file(&exe).unwrap();
        assert!(replaced(&exe, started), "removed");
        // without knowing our own file there is nothing to compare
        assert!(!replaced(&exe, None));
        let _ = std::fs::remove_dir_all(dir);
    }
}
