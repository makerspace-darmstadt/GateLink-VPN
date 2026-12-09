// SPDX-License-Identifier: GPL-3.0-or-later
//! The helper's entry: signals (Linux and macOS), the request on stdin, then stdin as the control channel.

use crate::session::{STOP, VERBOSE, blog, status};
use gatelinkvpn_core::protocol::{BackendEvent, BackendRequest};
use std::io::BufRead;
use std::sync::atomic::Ordering;

#[cfg(unix)]
extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// Take the signals that end a session, and refuse to run without root.
#[cfg(unix)]
fn prepare() -> Result<(), String> {
    // SAFETY: on_signal only stores to an atomic, which is async-signal-safe; SIG_IGN needs no handler.
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    // SAFETY: geteuid has no preconditions and can't fail.
    if unsafe { libc::geteuid() } != 0 {
        return Err("backend must run as root".into());
    }
    Ok(())
}

/// Windows: the service starts this process and ends it through stdin; what it may do is decided by the
/// rights it runs with.
#[cfg(windows)]
fn prepare() -> Result<(), String> {
    Ok(())
}

/// Entry point for `gatelinkvpn --backend`, run as root: read the request, then run the session with `run`.
pub fn privileged_main(run: fn(&BackendRequest) -> Result<(), String>) -> i32 {
    if let Err(message) = prepare() {
        status(BackendEvent::Error { message });
        return 1;
    }
    let mut first = String::new();
    if std::io::stdin().read_line(&mut first).unwrap_or(0) == 0 {
        return 1;
    }
    let req: BackendRequest = match serde_json::from_str(&first) {
        Ok(r) => r,
        Err(e) => {
            status(BackendEvent::Error {
                message: format!("bad backend request: {e}"),
            });
            return 1;
        }
    };
    VERBOSE.store(req.verbose, Ordering::Relaxed);
    // the first sign of life: the app stops waiting for a helper that never says anything
    blog(format!("VPN helper {} started", env!("CARGO_PKG_VERSION")));
    std::thread::spawn(|| {
        for line in std::io::stdin().lock().lines() {
            match line {
                Ok(l) if ["disconnect", "quit", "stop"].contains(&l.trim()) => break,
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        STOP.store(true, Ordering::SeqCst); // also on EOF: front-end went away
    });
    match run(&req) {
        Ok(()) => 0,
        Err(e) => {
            blog(format!("ERROR: {e}"));
            status(BackendEvent::Error { message: e });
            status(BackendEvent::Disconnected);
            1
        }
    }
}
