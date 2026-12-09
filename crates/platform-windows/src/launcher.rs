// SPDX-License-Identifier: GPL-3.0-or-later
//! How the app reaches the privileged helper on Windows: the service's named pipe (`pipe`). The request goes in
//! as one JSON line, then the pipe stays open as the control channel; events and log lines come back on it, as
//! with the helper's stdin and stdout on Linux.

use crate::pipe::{self, Pipe};
use gatelinkvpn_core::engine::HelperLauncher;
use gatelinkvpn_core::protocol::BackendRequest;
use gatelinkvpn_core::session::{Control, Event, Pumped, Sink, abandoned_note, pump};
use gatelinkvpn_strongswan::charon;
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub struct Service;

fn not_running() -> String {
    gatelinkvpn_core::diag(
        "error",
        "the VPN service isn't running",
        "it sets up the tunnel with system rights; the app itself has none",
        "start the service \"GateLink VPN\" (Services, or restart the PC); if it isn't there, reinstall the app",
    )
}

/// The control channel: writes to the pipe the session reads from.
struct Reader(Arc<Pipe>);

impl Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        (&*self.0).read(buf)
    }
}

struct Writer(Arc<Pipe>);

impl Write for Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        (&*self.0).write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl HelperLauncher for Service {
    fn missing_engine(&self) -> Option<String> {
        if !Pipe::exists(pipe::NAME) {
            return Some(not_running());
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
        run_at(pipe::NAME, req, control, cancel, send)
    }
}

/// One session on the pipe `name`.
pub fn run_at(
    name: &str,
    req: &BackendRequest,
    control: &Control,
    cancel: &AtomicBool,
    send: Sink,
) -> Result<(), String> {
    let pipe = match Pipe::connect(name) {
        Ok(p) => Arc::new(p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(not_running()),
        Err(e) => return Err(format!("cannot reach the VPN service: {e}")),
    };
    // the request carries the password: it goes to the system's service only
    if !pipe.owned_by_system()? {
        return Err(gatelinkvpn_core::diag(
            "error",
            "the VPN service's channel belongs to another program",
            "something other than the service answers on its pipe; nothing was sent to it",
            "restart the PC; if this comes again, reinstall the app and have the PC checked",
        ));
    }
    let line = serde_json::to_string(req).map_err(|e| e.to_string())? + "\n";
    (&*pipe)
        .write_all(line.as_bytes())
        .map_err(|e| format!("sending the request to the VPN service: {e}"))?;
    control.attach(Box::new(Writer(pipe.clone())));
    if cancel.load(Ordering::SeqCst) {
        control.disconnect();
    }
    let ended = pump(Reader(pipe.clone()), None, cancel, &send);
    control.detach();
    if ended == Pumped::Abandoned {
        // the reader still holds the pipe: end its read, so the pipe closes and the service ends the session
        pipe.hang_up();
        send(Event::Log(abandoned_note()));
    }
    // how the session ended was reported as an event; the service closing the pipe is the normal end
    Ok(())
}
