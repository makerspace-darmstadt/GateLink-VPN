// SPDX-License-Identifier: GPL-3.0-or-later
//! How the app reaches the privileged helper on macOS: a unix socket that the helper daemon (a LaunchDaemon,
//! started by launchd on the first connection) listens on. The request goes in as one JSON line, then the socket
//! stays open as the control channel; events and log lines come back on it, as with the helper's stdin and stdout
//! on Linux.

use crate::peer;
use crate::service::{self, State};
use gatelinkvpn_core::engine::HelperLauncher;
use gatelinkvpn_core::protocol::BackendRequest;
use gatelinkvpn_core::session::{Control, Event, Pumped, Sink, abandoned_note, pump};
use gatelinkvpn_strongswan::charon;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub struct Daemon;

/// How long the helper gets for its first line. launchd starts it on the connection and it reports at once; a
/// socket that launchd holds for a helper it can't start accepts the connection and stays silent for ever.
const FIRST_LINE: Duration = Duration::from_secs(10);

fn not_installed() -> String {
    gatelinkvpn_core::diag(
        "error",
        "the VPN helper isn't installed",
        "it sets up the tunnel with system rights; the app itself has none",
        "reinstall the app. From source: sudo sh packaging/macos/dev-install.sh",
    )
}

impl HelperLauncher for Daemon {
    fn missing_engine(&self) -> Option<String> {
        if !Path::new(peer::SOCKET).exists() {
            if !service::bundled() {
                return Some(not_installed());
            }
            // from the app bundle: register the helper now, so macOS asks the user early; whether it is allowed
            // is looked at when connecting
            let _ = service::ensure();
        }
        charon::charon_binary().is_none().then(charon::install_hint)
    }

    fn run(
        &self,
        req: &BackendRequest,
        control: &Control,
        cancel: &AtomicBool,
        send: Sink,
    ) -> Result<(), String> {
        let socket = Path::new(peer::SOCKET);
        let stream = match UnixStream::connect(socket) {
            Ok(s) => s,
            // no socket: the helper isn't registered. A socket nobody listens on: it was registered once and
            // isn't any more (after "Remove from this Mac", the file stays until the next restart).
            Err(e) if unregistered(&e) => {
                helper_ready()?;
                match connect_soon(socket) {
                    Ok(s) => s,
                    // registered and allowed, and still not there: something else left a socket file in its
                    // place, or macOS unloaded it and goes on calling it enabled. Registering it anew makes
                    // launchd listen again
                    Err(e) if unregistered(&e) => {
                        match service::reregister() {
                            // macOS takes a new registration only some time after it removed the old one
                            State::Missing(_) => return Err(set_up_again()),
                            state => usable(state)?,
                        }
                        connect_soon(socket).map_err(|e| match unregistered(&e) {
                            true => not_running(),
                            false => unreachable_helper(&e),
                        })?
                    }
                    Err(e) => return Err(unreachable_helper(&e)),
                }
            }
            Err(e) => return Err(unreachable_helper(&e)),
        };
        run_on(stream, true, FIRST_LINE, req, control, cancel, send)
    }
}

/// The helper is registered and the user hasn't allowed it yet, as far as this program has seen.
static AWAITS_APPROVAL: AtomicBool = AtomicBool::new(false);

/// Register the helper when the app starts, so the window can say then that it has to be allowed, and not in
/// the middle of the first connection. Opens nothing: the window shows a notice with a button to System
/// Settings. Does nothing in a copy that isn't the app bundle. Whether it is allowed is looked at again when
/// connecting.
pub fn register_early() {
    if service::bundled() && service::ensure() == State::NeedsApproval {
        AWAITS_APPROVAL.store(true, Ordering::Relaxed);
    }
}

/// Whether the helper waited for the user's approval when this program last looked (for a notice in the window).
pub fn awaits_approval() -> bool {
    AWAITS_APPROVAL.load(Ordering::Relaxed)
}

/// Look again whether the helper still waits for approval. Cheap; registers nothing.
pub fn recheck_approval() {
    AWAITS_APPROVAL.store(service::approval_pending(), Ordering::Relaxed);
}

/// Open System Settings where the user allows the helper.
pub fn open_approval_settings() {
    service::open_settings();
}

/// The helper's socket is missing or nobody listens on it.
fn unregistered(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
    )
}

fn unreachable_helper(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => not_installed(),
        _ => format!("cannot reach the VPN helper: {e}"),
    }
}

/// Connect to the helper right after its registration: launchd needs a moment to listen on the socket.
fn connect_soon(socket: &Path) -> std::io::Result<UnixStream> {
    let t0 = std::time::Instant::now();
    loop {
        match UnixStream::connect(socket) {
            Ok(s) => return Ok(s),
            Err(e) if unregistered(&e) && t0.elapsed() < std::time::Duration::from_secs(3) => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(e),
        }
    }
}

/// The helper was taken out to be registered anew, and macOS hasn't accepted it again yet.
fn set_up_again() -> String {
    gatelinkvpn_core::diag(
        "error",
        "the VPN helper is being set up again",
        "it couldn't be reached, so the app registered it anew; macOS needs a moment before it accepts that",
        "connect again in a moment. If this stays, restart the Mac",
    )
}

/// The helper is registered and allowed, and macOS doesn't start it, also not after a new registration.
fn not_running() -> String {
    gatelinkvpn_core::diag(
        "error",
        "the VPN helper isn't running",
        "macOS has it registered and doesn't start it; that happens after the app was replaced by another version",
        "restart the Mac. Or in System Settings → General → Login Items & Extensions, switch this app off and on \
         again, then connect",
    )
}

/// The helper can't be reached: register it from the app bundle and say what the user has to do.
fn helper_ready() -> Result<(), String> {
    if !service::bundled() {
        return Err(not_installed());
    }
    usable(service::ensure())
}

/// Ok for a helper the system runs, else what the user has to do.
fn usable(state: State) -> Result<(), String> {
    match state {
        State::Enabled => Ok(()),
        State::NeedsApproval => {
            AWAITS_APPROVAL.store(true, Ordering::Relaxed);
            service::open_settings();
            Err(gatelinkvpn_core::diag(
                "error",
                "the VPN helper isn't allowed yet",
                "macOS asks you once before an app may run a helper with system rights",
                "in System Settings → General → Login Items & Extensions, allow this app in the background, then \
                 connect again",
            ))
        }
        State::Missing(why) => Err(gatelinkvpn_core::diag(
            "error",
            "the VPN helper couldn't be set up",
            &why,
            "move the app to the Applications folder and start it from there; if that doesn't help, reinstall it",
        )),
    }
}

/// `Daemon::run` on the socket at `path`, without registering anything. `check`: insist that root listens there.
#[cfg(test)]
fn run_at(
    path: &Path,
    check: bool,
    first_line: Duration,
    req: &BackendRequest,
    control: &Control,
    cancel: &AtomicBool,
    send: Sink,
) -> Result<(), String> {
    let stream = UnixStream::connect(path).map_err(|e| unreachable_helper(&e))?;
    run_on(stream, check, first_line, req, control, cancel, send)
}

/// One session on a connection to the helper.
fn run_on(
    mut stream: UnixStream,
    check: bool,
    first_line: Duration,
    req: &BackendRequest,
    control: &Control,
    cancel: &AtomicBool,
    send: Sink,
) -> Result<(), String> {
    if check {
        peer::check_daemon(stream.as_raw_fd())?;
    }
    let line = serde_json::to_string(req).map_err(|e| e.to_string())? + "\n";
    stream
        .write_all(line.as_bytes())
        .map_err(|e| format!("sending the request to the VPN helper: {e}"))?;
    let writer = stream.try_clone().map_err(|e| e.to_string())?;
    control.attach(Box::new(writer));
    if cancel.load(Ordering::SeqCst) {
        control.disconnect();
    }
    let reader = stream.try_clone().map_err(|e| e.to_string())?;
    let ended = pump(reader, Some(first_line), cancel, &send);
    // closing the socket ends a helper that still runs, or that starts later
    control.detach();
    let _ = stream.shutdown(std::net::Shutdown::Both);
    match ended {
        // how the session ended was reported as an event; the helper closing the socket is the normal end
        Pumped::Ended => Ok(()),
        Pumped::Abandoned => {
            send(Event::Log(abandoned_note()));
            Ok(())
        }
        Pumped::NoAnswer => Err(gatelinkvpn_core::diag(
            "error",
            "the VPN helper doesn't answer",
            "macOS didn't start it. That happens when this copy of the app isn't the one the helper was allowed \
             for, such as a build with another signature",
            "install the app again from its disk image and start it from the Applications folder",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gatelinkvpn_core::protocol::BackendEvent;
    use gatelinkvpn_core::session::Event;
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};

    /// A stand-in for the daemon: reads the request, answers with an event and a log line, waits for
    /// "disconnect", answers, closes.
    #[test]
    fn request_goes_in_events_come_back_and_disconnect_reaches_the_helper() {
        let dir = std::env::temp_dir().join(format!("fgl{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut lines = BufReader::new(s.try_clone().unwrap()).lines();
            let request = lines.next().unwrap().unwrap();
            let mut s = s;
            writeln!(s, "{}", BackendEvent::Connected.to_line()).unwrap();
            writeln!(s, "[*] hello").unwrap();
            let control = lines.next().unwrap().unwrap();
            writeln!(s, "{}", BackendEvent::Disconnected.to_line()).unwrap();
            (request, control)
        });
        let req: BackendRequest = gatelinkvpn_core::protocol::sample_request();
        let control = Arc::new(Control::default());
        let events = Arc::new(Mutex::new(Vec::new()));
        let (ev, ct) = (events.clone(), control.clone());
        let send: Sink = Arc::new(move |e| {
            if matches!(e, Event::Backend(BackendEvent::Connected)) {
                ct.disconnect();
            }
            ev.lock().unwrap().push(match e {
                Event::Backend(b) => b.to_line(),
                Event::Log(l) => l,
                _ => "other".into(),
            });
        });
        run_at(
            &path,
            false,
            FIRST_LINE,
            &req,
            &control,
            &AtomicBool::new(false),
            send,
        )
        .unwrap();
        let (request, ctl) = server.join().unwrap();
        assert!(
            request.starts_with('{') && request.contains("gateway"),
            "one JSON line"
        );
        assert_eq!(ctl, "disconnect");
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 3, "{events:?}");
        assert!(
            events[1].contains("hello") && events[2].contains("disconnected"),
            "{events:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// After the helper was unregistered its socket file stays, with nobody listening: that must lead to a
    /// new registration, like a missing socket, and not to a plain "connection refused".
    #[test]
    fn a_socket_nobody_listens_on_counts_as_unregistered() {
        let dir = std::env::temp_dir().join(format!("fgu{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s");
        drop(UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        let e = UnixStream::connect(&path).unwrap_err();
        assert!(unregistered(&e), "{e}");
        let e = UnixStream::connect(dir.join("none")).unwrap_err();
        assert!(unregistered(&e), "{e}");
        assert!(!unregistered(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
        // in a copy that isn't the app bundle there is nothing to register
        assert!(helper_ready().unwrap_err().contains("isn't installed"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A socket that accepts and never answers: what launchd leaves when it can't start the helper.
    #[test]
    fn a_helper_that_never_starts_is_an_error_not_an_endless_wait() {
        let dir = std::env::temp_dir().join(format!("fgs{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s");
        let _ = std::fs::remove_file(&path);
        let _listener = UnixListener::bind(&path).unwrap();
        let req: BackendRequest = gatelinkvpn_core::protocol::sample_request();
        let e = run_at(
            &path,
            false,
            Duration::from_millis(300),
            &req,
            &Control::default(),
            &AtomicBool::new(false),
            Arc::new(|_| {}),
        )
        .unwrap_err();
        assert!(e.contains("doesn't answer"), "{e}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn no_socket_means_the_helper_isnt_installed() {
        let req: BackendRequest = gatelinkvpn_core::protocol::sample_request();
        let e = run_at(
            Path::new("/nonexistent/gatelinkvpn.sock"),
            true,
            FIRST_LINE,
            &req,
            &Control::default(),
            &AtomicBool::new(false),
            Arc::new(|_| {}),
        )
        .unwrap_err();
        assert!(e.contains("isn't installed"), "{e}");
    }
}
