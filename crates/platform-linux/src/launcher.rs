// SPDX-License-Identifier: GPL-3.0-or-later
//! How the app starts the privileged helper on Linux: `pkexec <this binary> --backend`. The request goes to its
//! stdin, which then stays open as the control channel; stdout carries events and log lines, stderr log lines.

use gatelinkvpn_core::engine::HelperLauncher;
use gatelinkvpn_core::protocol::BackendRequest;
use gatelinkvpn_core::session::{Control, Event, Pumped, Sink, abandoned_note, pump};
use gatelinkvpn_strongswan::charon;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

pub struct Pkexec;

impl HelperLauncher for Pkexec {
    fn missing_engine(&self) -> Option<String> {
        charon::charon_binary().is_none().then(charon::install_hint)
    }

    fn run(
        &self,
        req: &BackendRequest,
        control: &Control,
        cancel: &AtomicBool,
        send: Sink,
    ) -> Result<(), String> {
        let exe =
            std::env::current_exe().map_err(|e| format!("cannot locate own executable: {e}"))?;
        send(Event::Elevating);
        send(Event::Log(
            "requesting root privileges (pkexec) to set up the tunnel".into(),
        ));
        let mut child = Command::new("pkexec")
            .arg(&exe)
            .arg("--backend")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot start pkexec: {e}"))?;
        let mut stdin = child.stdin.take().unwrap();
        let line = serde_json::to_string(req).map_err(|e| e.to_string())? + "\n";
        stdin
            .write_all(line.as_bytes())
            .map_err(|e| format!("backend stdin: {e}"))?;
        stdin.flush().ok();
        control.attach(Box::new(stdin));
        if cancel.load(Ordering::SeqCst) {
            control.disconnect();
        }
        let stderr = child.stderr.take().unwrap();
        let s4 = send.clone();
        let eth = std::thread::spawn(move || {
            for l in BufReader::new(stderr).lines().map_while(Result::ok) {
                if !l.trim().is_empty() {
                    s4(Event::Log(l));
                }
            }
        });
        // no time limit for the first line: the password prompt comes before it
        let ended = pump(child.stdout.take().unwrap(), None, cancel, &send);
        control.detach();
        if ended == Pumped::Abandoned {
            // the closed stdin ends the helper (or a prompt still open leads to one that exits at once)
            send(Event::Log(abandoned_note()));
            std::thread::spawn(move || {
                let _ = child.wait();
                let _ = eth.join();
            });
            return Ok(());
        }
        let _ = eth.join();
        let st = child.wait().map_err(|e| e.to_string())?;
        match st.code() {
            Some(0) => Ok(()),
            Some(126) => Err("root authorization was cancelled".into()),
            Some(127) => Err("not authorized to run the VPN backend as root (pkexec)".into()),
            Some(1) => Ok(()), // backend already reported the error via a status event
            c => Err(format!("backend exited with status {c:?} (see log)")),
        }
    }
}
