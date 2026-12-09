// SPDX-License-Identifier: GPL-3.0-or-later
//! `Engine` on a private charon: the process, its VICI connection and the one connection it runs.

use crate::charon::{self, ConnParams};
use crate::vici::{EventName, Vici};
use gatelinkvpn_core::engine::{Engine, Established};
use gatelinkvpn_core::net::IfName;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct StrongswanEngine {
    child: Child,
    vici: Vici,
    params: ConnParams,
    /// the TUN device charon reported creating for its own ESP, once seen in its log
    tun: Arc<Mutex<Option<IfName>>>,
}

impl StrongswanEngine {
    /// Start charon with `conf`, wait for its control socket and check its plugins (`resolve` too when `dns`).
    /// charon's own log goes to `log`, always: startup and plugin errors are only explained there.
    /// Call this from the main thread: charon gets SIGTERM when the calling thread ends.
    pub fn start(
        binary: &str,
        conf: &Path,
        params: ConnParams,
        dns: bool,
        log: impl Fn(String) + Send + 'static,
    ) -> Result<Self, String> {
        if let Some(why) = charon::tcp_unsupported(binary, params.transport) {
            return Err(why);
        }
        let mut child = charon::spawn(binary, conf)?;
        let stderr = child.stderr.take().expect("piped stderr");
        let tun = Arc::new(Mutex::new(None));
        let seen = tun.clone();
        std::thread::spawn(move || {
            for l in BufReader::new(stderr).lines().map_while(Result::ok) {
                // the first one is the device for ESP: it is created while the plugins load
                if let Some(name) = charon::created_tun(&l)
                    && let Ok(mut seen) = seen.lock()
                    && seen.is_none()
                {
                    *seen = Some(name);
                }
                log(format!("charon: {l}"));
            }
        });
        let vici = charon::wait_for_socket(&mut child, Duration::from_secs(5)).and_then(|mut v| {
            charon::check_plugins_for(&mut v, dns, params.transport)?;
            Ok(v)
        });
        match vici {
            Ok(vici) => Ok(Self {
                child,
                vici,
                params,
                tun,
            }),
            Err(e) => {
                charon::stop(&mut child, Duration::from_secs(5));
                Err(e)
            }
        }
    }

    /// The TUN device charon does its own ESP on (`charon::userspace_esp`), as charon named it in its log. Waits
    /// up to `timeout` for that line.
    pub fn tun_name(&self, timeout: Duration) -> Result<IfName, String> {
        let t0 = Instant::now();
        loop {
            if let Some(name) = self.tun.lock().ok().and_then(|t| t.clone()) {
                return Ok(name);
            }
            if t0.elapsed() > timeout {
                return Err("strongSwan didn't create its tunnel device; see the log above".into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Stop charon: SIGTERM, so it removes its SAs and policies, then SIGKILL after `grace`.
    pub fn stop(mut self, grace: Duration) {
        charon::stop(&mut self.child, grace);
    }
}

impl Engine for StrongswanEngine {
    fn connect(&mut self, stop: &AtomicBool, log: &dyn Fn(String)) -> Result<Established, String> {
        loop {
            let e = match charon::connect(&mut self.vici, &self.params, stop, log) {
                Ok(est) => return Ok(est),
                Err(e) => e,
            };
            if stop.load(Ordering::SeqCst) {
                // charon answers the given-up command on the old connection some time: ending the SA needs a
                // new one. Without one, stopping charon ends it.
                if e == crate::vici::STOPPED
                    && let Ok(v) = Vici::connect(&charon::socket_path())
                {
                    self.vici = v;
                }
                return Err(e);
            }
            // another address of the same VPN, only when this one couldn't be reached at all
            let next = self
                .params
                .next_backup()
                .filter(|_| charon::unreachable(&e));
            let Some(next) = next else {
                return Err(e);
            };
            log(format!(
                "no answer from {}, trying the backup gateway {}",
                self.params.gateway, next.gateway
            ));
            charon::terminate(&mut self.vici);
            self.params = next;
        }
    }

    fn watch(&mut self) -> Result<(), String> {
        // charon reports the SA going down (gateway delete, DPD timeout) as ike-updown
        self.vici.register(EventName::IkeUpdown)
    }

    fn ended(&mut self, timeout: Duration) -> Result<bool, String> {
        Ok(matches!(
            self.vici.next_event(timeout)?,
            Some((EventName::IkeUpdown, body)) if charon::is_down(&body)
        ))
    }

    fn disconnect(&mut self) {
        charon::terminate(&mut self.vici);
    }
}
