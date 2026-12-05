//! How the app reaches the privileged helper on macOS: a unix socket that the helper daemon (a LaunchDaemon,
//! started by launchd on the first connection) listens on. The request goes in as one JSON line, then the socket
//! stays open as the control channel; events and log lines come back on it, as with the helper's stdin and stdout
//! on Linux.

use crate::peer;
use crate::service::{self, State};
use fgipsec_core::engine::HelperLauncher;
use fgipsec_core::protocol::BackendRequest;
use fgipsec_core::session::{Control, Sink, stdout_event};
use fgipsec_strongswan::charon;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

pub struct Daemon;

fn not_installed() -> String {
    fgipsec_core::diag(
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
        if !socket.exists() {
            helper_ready(socket)?;
        }
        run_at(socket, true, req, control, cancel, send)
    }
}

/// The helper's socket is missing: register the helper from the app bundle and say what the user has to do.
fn helper_ready(socket: &Path) -> Result<(), String> {
    match service::ensure() {
        State::Enabled => {
            // launchd creates the socket right after the registration
            let t0 = std::time::Instant::now();
            while !socket.exists() && t0.elapsed() < std::time::Duration::from_secs(3) {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Ok(())
        }
        State::NeedsApproval => {
            service::open_settings();
            Err(fgipsec_core::diag(
                "error",
                "the VPN helper isn't allowed yet",
                "macOS asks you once before an app may run a helper with system rights",
                "in System Settings → General → Login Items & Extensions, allow this app in the background, then \
                 connect again",
            ))
        }
        State::Missing(why) => Err(fgipsec_core::diag(
            "error",
            "the VPN helper couldn't be set up",
            &why,
            "move the app to the Applications folder and start it from there; if that doesn't help, reinstall it",
        )),
    }
}

/// `Daemon::run` on the socket at `path`. `check`: insist that root listens there (always, outside tests).
fn run_at(
    path: &Path,
    check: bool,
    req: &BackendRequest,
    control: &Control,
    cancel: &AtomicBool,
    send: Sink,
) -> Result<(), String> {
    let mut stream = UnixStream::connect(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => not_installed(),
        _ => format!("cannot reach the VPN helper: {e}"),
    })?;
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
    for line in BufReader::new(&stream).lines().map_while(Result::ok) {
        send(stdout_event(line));
    }
    control.detach();
    // how the session ended was reported as an event; the helper closing the socket is the normal end
    let _ = send;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgipsec_core::protocol::BackendEvent;
    use fgipsec_core::session::Event;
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
        let req: BackendRequest = fgipsec_core::protocol::sample_request();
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
        run_at(&path, false, &req, &control, &AtomicBool::new(false), send).unwrap();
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

    #[test]
    fn no_socket_means_the_helper_isnt_installed() {
        let req: BackendRequest = fgipsec_core::protocol::sample_request();
        let e = run_at(
            Path::new("/nonexistent/fgipsec.sock"),
            true,
            &req,
            &Control::default(),
            &AtomicBool::new(false),
            Arc::new(|_| {}),
        )
        .unwrap_err();
        assert!(e.contains("isn't installed"), "{e}");
    }
}
