//! One VPN session with the engine running: connect, set up the tunnel, wait, tear down. Also the helper's output:
//! status events and log lines on stdout.

use fgipsec_core::engine::{Engine, TunnelDevice, TunnelOpts};
use fgipsec_core::net::Ipv4Net;
use fgipsec_core::protocol::BackendEvent;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Set when the app asks to disconnect, goes away, or a signal arrives.
pub static STOP: AtomicBool = AtomicBool::new(false);
pub static VERBOSE: AtomicBool = AtomicBool::new(false);

fn out(line: String) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{line}"); // never panic on a closed pipe
    let _ = o.flush();
}
pub fn status(ev: BackendEvent) {
    out(ev.to_line());
}
pub fn blog(m: String) {
    out(format!("[*] {m}"));
}
pub fn bdbg(m: String) {
    if VERBOSE.load(Ordering::Relaxed) {
        out(format!("[d] {m}"));
    }
}

/// Networks for log lines: "10.0.0.0/8, 10.1.0.0/16".
fn nets<T: ToString>(v: &[T]) -> String {
    v.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Run the session on `engine` and `tun` until it ends, then tear both down. `tun` exists already: where the system
/// allows it, it is created before IKE, so the engine can attach the VPN's DNS servers to it. `after_up` runs once
/// the tunnel is configured and before waiting: the place to give up privileges.
pub fn run(
    engine: &mut dyn Engine,
    tun: &mut dyn TunnelDevice,
    opts: &TunnelOpts,
    after_up: &dyn Fn() -> Result<(), String>,
) -> Result<(), String> {
    let result = up_and_wait(engine, tun, opts, after_up);
    // the SA first: the engine then removes the VPN's DNS servers while the device still exists
    engine.disconnect();
    tun.down(&bdbg);
    if result.is_ok() {
        blog("disconnected".into());
        status(BackendEvent::Disconnected);
    }
    result
}

/// Connect, configure the device, run `after_up` and wait until the session ends. The caller tears down.
fn up_and_wait(
    engine: &mut dyn Engine,
    tun: &mut dyn TunnelDevice,
    opts: &TunnelOpts,
    after_up: &dyn Fn() -> Result<(), String>,
) -> Result<(), String> {
    let est = engine.connect(&blog)?;
    blog(format!(
        "IKE SA + child SA established: ip {} traffic selectors [{}]{}",
        est.vip,
        nets(&est.remote_ts),
        if est.split_include.is_empty() {
            String::new()
        } else {
            format!(" split networks [{}]", nets(&est.split_include))
        }
    ));
    // a split network outside the selectors gets a route, but the gateway's policy drops its traffic
    let uncovered: Vec<Ipv4Net> = est
        .split_include
        .iter()
        .filter(|n| !est.remote_ts.iter().any(|ts| ts.contains(n)))
        .copied()
        .collect();
    if !uncovered.is_empty() {
        blog(format!(
            "WARNING: the gateway's Phase 2 selector doesn't cover the split network(s) [{}]",
            nets(&uncovered)
        ));
    }
    if let Some(ip6) = est.v6.vip {
        blog(format!(
            "IPv6: ip {ip6} traffic selectors [{}]{}",
            nets(&est.v6.remote_ts),
            if est.v6.split_include.is_empty() {
                String::new()
            } else {
                format!(" split networks [{}]", nets(&est.v6.split_include))
            }
        ));
    }
    status(BackendEvent::Established {
        ip: est.vip,
        ip6: est.v6.vip,
    });
    if STOP.load(Ordering::SeqCst) {
        return Ok(());
    }
    tun.configure(&est, opts, &bdbg)?;
    status(BackendEvent::TunnelUp {
        ifname: opts.ifname.clone(),
        ip: est.vip,
        ip6: est.v6.vip,
        routes: tun.routes().to_vec(),
        routes6: tun.routes6().to_vec(),
        full_tunnel: tun.full_tunnel(),
    });
    blog(format!(
        "tunnel up: {} ip={} routes [{}]{}",
        opts.ifname,
        est.vip,
        nets(tun.routes()),
        match est.v6.vip {
            Some(ip6) => format!(" ip6={ip6} routes6 [{}]", nets(tun.routes6())),
            None => String::new(),
        }
    ));

    engine.watch()?;
    after_up()?;
    status(BackendEvent::Connected);

    let mut reason = "disconnect requested";
    while !STOP.load(Ordering::SeqCst) {
        match engine.ended(Duration::from_secs(1)) {
            Ok(true) => {
                reason = "the gateway ended the connection";
                break;
            }
            Ok(false) => {}
            Err(e) => {
                blog(format!("the IKE engine stopped: {e}"));
                reason = "strongSwan stopped";
                break;
            }
        }
    }
    blog(format!("disconnecting: {reason}"));
    status(BackendEvent::Disconnecting);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgipsec_core::engine::Established;
    use std::cell::RefCell;
    use std::net::Ipv4Addr;
    use std::rc::Rc;

    type Calls = Rc<RefCell<Vec<&'static str>>>;

    struct FakeEngine {
        calls: Calls,
        connect: Result<(), String>,
    }

    impl Engine for FakeEngine {
        fn connect(&mut self, _: &dyn Fn(String)) -> Result<Established, String> {
            self.calls.borrow_mut().push("connect");
            self.connect.clone().map(|()| Established {
                v6: Default::default(),
                gateway: Ipv4Addr::new(198, 51, 100, 7),
                vip: Ipv4Addr::new(10, 98, 0, 2),
                remote_ts: vec!["10.0.0.0/8".parse().unwrap()],
                split_include: vec![],
                dns: vec![],
            })
        }
        fn watch(&mut self) -> Result<(), String> {
            self.calls.borrow_mut().push("watch");
            Ok(())
        }
        fn ended(&mut self, _: Duration) -> Result<bool, String> {
            self.calls.borrow_mut().push("ended");
            Ok(true)
        }
        fn disconnect(&mut self) {
            self.calls.borrow_mut().push("disconnect");
        }
    }

    struct FakeTunnel {
        calls: Calls,
        configure: Result<(), String>,
        routes: Vec<Ipv4Net>,
    }

    impl TunnelDevice for FakeTunnel {
        fn configure(
            &mut self,
            est: &Established,
            _: &TunnelOpts,
            _: &dyn Fn(String),
        ) -> Result<(), String> {
            self.calls.borrow_mut().push("configure");
            self.routes = est.gateway_routes().to_vec();
            self.configure.clone()
        }
        fn routes(&self) -> &[Ipv4Net] {
            &self.routes
        }
        fn routes6(&self) -> &[fgipsec_core::net::Ipv6Net] {
            &[]
        }
        fn full_tunnel(&self) -> bool {
            false
        }
        fn down(&mut self, _: &dyn Fn(String)) {
            self.calls.borrow_mut().push("down");
        }
    }

    fn opts() -> TunnelOpts {
        TunnelOpts {
            ifname: "fgipsec0".parse().unwrap(),
            mtu: fgipsec_core::net::Mtu::try_from(1400).unwrap(),
            routes: None,
            block_ipv6: true,
            set_dns: true,
            dns_domains: vec![],
        }
    }

    fn session(
        connect: Result<(), String>,
        configure: Result<(), String>,
    ) -> (Result<(), String>, Vec<&'static str>) {
        let calls = Calls::default();
        let mut engine = FakeEngine {
            calls: calls.clone(),
            connect,
        };
        let mut tun = FakeTunnel {
            calls: calls.clone(),
            configure,
            routes: vec![],
        };
        let c = calls.clone();
        let r = run(&mut engine, &mut tun, &opts(), &move || {
            c.borrow_mut().push("after_up");
            Ok(())
        });
        let calls = calls.borrow().clone();
        (r, calls)
    }

    #[test]
    fn a_session_runs_its_steps_in_order_and_tears_down_sa_first() {
        let (r, calls) = session(Ok(()), Ok(()));
        assert_eq!(r, Ok(()));
        assert_eq!(
            calls,
            [
                "connect",
                "configure",
                "watch",
                "after_up",
                "ended",
                "disconnect",
                "down"
            ]
        );
    }

    #[test]
    fn a_failed_step_still_tears_everything_down() {
        let (r, calls) = session(Err("no proposal chosen".into()), Ok(()));
        assert_eq!(r, Err("no proposal chosen".into()));
        assert_eq!(calls, ["connect", "disconnect", "down"]);
        let (r, calls) = session(Ok(()), Err("route failed".into()));
        assert_eq!(r, Err("route failed".into()));
        assert_eq!(calls, ["connect", "configure", "disconnect", "down"]);
    }
}
