// SPDX-License-Identifier: GPL-3.0-or-later
//! One VPN session with the engine running: connect, set up the tunnel, wait, tear down. Also the helper's output:
//! status events and log lines on stdout.

use gatelinkvpn_core::engine::{Engine, Established, TunnelDevice, TunnelOpts};
use gatelinkvpn_core::net::{Ipv4Net, Ipv6Net};
use gatelinkvpn_core::protocol::BackendEvent;
use std::io::Write;
use std::net::IpAddr;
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

/// The warnings for a routing choice of the profile (`o.routes`, `o.routes6`) that sends more into the tunnel than the
/// gateway's Phase 2 selectors carry: such traffic gets a route and no answer. Nothing to say when the gateway's own
/// routes are used. What the gateway's firewall policy lets through can't be seen from here.
pub fn override_warnings(est: &Established, o: &TunnelOpts) -> Vec<String> {
    let mut w = Vec::new();
    let mut check = |what: &str, all: bool, uncovered: Vec<String>, ts: String| {
        if all && !uncovered.is_empty() {
            w.push(format!(
                "WARNING: all {what}traffic is routed through the VPN, but the gateway's Phase 2 selector carries \
                 only [{ts}]: everything else gets no answer"
            ));
        } else if !uncovered.is_empty() {
            w.push(format!(
                "WARNING: the gateway's Phase 2 selector [{ts}] doesn't cover the profile's network(s) [{}]: \
                 their traffic is routed through the VPN and gets no answer",
                uncovered.join(", ")
            ));
        }
    };
    // as the tunnel devices read a list: 0.0.0.0/0 or ::/0 anywhere in it is all traffic of that family
    if let Some(routes) = &o.routes {
        let uncovered = routes
            .iter()
            .filter(|n| !est.remote_ts.iter().any(|ts| ts.contains(n)))
            .map(ToString::to_string)
            .collect();
        let all = routes.iter().any(|n| n.prefix() == 0);
        check("", all, uncovered, nets(&est.remote_ts));
    }
    if let (Some(routes), Some(_)) = (&o.routes6, est.v6.vip) {
        let uncovered = routes
            .iter()
            .filter(|n| !est.v6.remote_ts.iter().any(|ts| ts.contains(n)))
            .map(ToString::to_string)
            .collect();
        let all = routes.iter().any(|n| n.prefix() == 0);
        check("IPv6 ", all, uncovered, nets(&est.v6.remote_ts));
    }
    // a list's IPv6 networks without an IPv6 address; "all traffic" has the IPv6 block for that
    let listed6 = |r: &Vec<Ipv6Net>| !r.is_empty() && r.iter().all(|n| n.prefix() != 0);
    if est.v6.vip.is_none() && o.routes6.as_ref().is_some_and(listed6) {
        w.push(
            "WARNING: the profile lists IPv6 networks, but there is no IPv6 address from the gateway (or IPv6 is \
             turned off in the profile): they are not routed through the VPN"
                .into(),
        );
    }
    w
}

/// The warnings for DNS servers in use (`est.dns`: the profile's, else the gateway's) that the routes through the
/// tunnel leave out. A server of the gateway inside a traffic selector has a route of its own by now
/// (`Established::dns_hosts`), so one that is left is outside the selectors too.
pub fn dns_warnings(
    est: &Established,
    o: &TunnelOpts,
    routes: &[Ipv4Net],
    routes6: &[Ipv6Net],
) -> Vec<String> {
    if !o.set_dns {
        return vec![];
    }
    let own = !o.dns_servers.is_empty();
    est.dns
        .iter()
        .filter(|ip| match ip {
            IpAddr::V4(a) => !routes.iter().any(|n| n.contains(&Ipv4Net::host(*a))),
            IpAddr::V6(a) => !routes6.iter().any(|n| n.contains(&Ipv6Net::host(*a))),
        })
        .map(|ip| {
            if own {
                format!(
                    "WARNING: the profile's DNS server {ip} is outside the networks routed through the VPN"
                )
            } else {
                format!(
                    "WARNING: the gateway's DNS server {ip} is outside what its Phase 2 selector carries: it can't \
                     be reached through the VPN, and names only it knows won't resolve"
                )
            }
        })
        .collect()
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
    run_until(&STOP, engine, tun, opts, after_up)
}

/// `run`, ended by `stop`.
fn run_until(
    stop: &AtomicBool,
    engine: &mut dyn Engine,
    tun: &mut dyn TunnelDevice,
    opts: &TunnelOpts,
    after_up: &dyn Fn() -> Result<(), String>,
) -> Result<(), String> {
    let result = up_and_wait(stop, engine, tun, opts, after_up);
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
    stop: &AtomicBool,
    engine: &mut dyn Engine,
    tun: &mut dyn TunnelDevice,
    opts: &TunnelOpts,
    after_up: &dyn Fn() -> Result<(), String>,
) -> Result<(), String> {
    let mut est = match engine.connect(stop, &blog) {
        // asked to stop while connecting: whatever the attempt ended with, it isn't an error to report
        Err(_) if stop.load(Ordering::SeqCst) => {
            blog("disconnecting: stopped while connecting".into());
            status(BackendEvent::Disconnecting);
            return Ok(());
        }
        r => r?,
    };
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
    override_warnings(&est, opts).into_iter().for_each(blog);
    let (hosts, hosts6) = est.dns_hosts(opts);
    if !hosts.is_empty() || !hosts6.is_empty() {
        blog(format!(
            "the gateway's DNS server(s) outside the routed networks get their own route through the VPN: [{}]",
            hosts
                .iter()
                .map(|h| h.addr().to_string())
                .chain(hosts6.iter().map(|h| h.addr().to_string()))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    status(BackendEvent::Established {
        ip: est.vip,
        ip6: est.v6.vip,
    });
    if stop.load(Ordering::SeqCst) {
        return Ok(());
    }
    // the profile's own DNS servers take the place of the gateway's
    if opts.set_dns && !opts.dns_servers.is_empty() {
        blog(format!(
            "DNS servers from the profile: [{}]{}",
            nets(&opts.dns_servers),
            if est.dns.is_empty() {
                String::new()
            } else {
                format!(" (not used: the gateway's [{}])", nets(&est.dns))
            }
        ));
        est.dns = opts.dns_servers.clone();
    }
    // the domains the gateway pushed join the profile's, unless the profile has its own: the device gets one list
    let merged;
    let opts = if est.dns_domains.is_empty() {
        opts
    } else {
        blog(format!(
            "DNS domains from the gateway: [{}]{}",
            nets(
                &est.dns_domains
                    .iter()
                    .map(|d| d.as_str())
                    .collect::<Vec<_>>()
            ),
            if !opts.set_dns {
                " (not used: the profile leaves DNS alone)"
            } else if !opts.pushed_dns_domains {
                " (not used: the profile has its own DNS settings)"
            } else {
                ""
            }
        ));
        if opts.pushed_dns_domains {
            merged = TunnelOpts {
                dns_domains: est.match_domains(&opts.dns_domains),
                ..opts.clone()
            };
            &merged
        } else {
            opts
        }
    };
    tun.configure(&est, opts, &bdbg)?;
    dns_warnings(&est, opts, tun.routes(), tun.routes6())
        .into_iter()
        .for_each(blog);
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
    while !stop.load(Ordering::SeqCst) {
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
    use std::cell::RefCell;
    use std::net::Ipv4Addr;
    use std::rc::Rc;

    type Calls = Rc<RefCell<Vec<&'static str>>>;

    struct FakeEngine {
        calls: Calls,
        connect: Result<(), String>,
        /// DNS domains the gateway pushes
        domains: Vec<&'static str>,
        /// the user cancels while it connects
        stopped_meanwhile: bool,
    }

    impl Engine for FakeEngine {
        fn connect(
            &mut self,
            stop: &AtomicBool,
            _: &dyn Fn(String),
        ) -> Result<Established, String> {
            self.calls.borrow_mut().push("connect");
            if self.stopped_meanwhile {
                stop.store(true, Ordering::SeqCst);
                return Err("given up".into());
            }
            self.connect.clone().map(|()| Established {
                v6: Default::default(),
                gateway: Ipv4Addr::new(198, 51, 100, 7).into(),
                vip: Ipv4Addr::new(10, 98, 0, 2),
                remote_ts: vec!["10.0.0.0/8".parse().unwrap()],
                split_include: vec![],
                dns: vec![],
                dns_domains: self.domains.iter().map(|d| d.parse().unwrap()).collect(),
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
        /// the DNS domains the device was configured with
        domains: Rc<RefCell<Vec<String>>>,
    }

    impl TunnelDevice for FakeTunnel {
        fn configure(
            &mut self,
            est: &Established,
            o: &TunnelOpts,
            _: &dyn Fn(String),
        ) -> Result<(), String> {
            self.calls.borrow_mut().push("configure");
            *self.domains.borrow_mut() = o
                .dns_domains
                .iter()
                .map(|d| d.as_str().to_owned())
                .collect();
            self.routes = est.gateway_routes().to_vec();
            self.configure.clone()
        }
        fn routes(&self) -> &[Ipv4Net] {
            &self.routes
        }
        fn routes6(&self) -> &[gatelinkvpn_core::net::Ipv6Net] {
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
            ifname: "gatelinkvpn0".parse().unwrap(),
            mtu: gatelinkvpn_core::net::Mtu::try_from(1400).unwrap(),
            routes: None,
            routes6: None,
            block_ipv6: true,
            set_dns: true,
            dns_domains: vec![],
            dns_servers: vec![],
            pushed_dns_domains: true,
        }
    }

    /// A stop flag of the test's own: `STOP` belongs to the whole process, and the test of the signals sets it
    /// while these run.
    fn unstopped() -> AtomicBool {
        AtomicBool::new(false)
    }

    fn session(
        connect: Result<(), String>,
        configure: Result<(), String>,
    ) -> (Result<(), String>, Vec<&'static str>) {
        let calls = Calls::default();
        let mut engine = FakeEngine {
            calls: calls.clone(),
            connect,
            domains: vec![],
            stopped_meanwhile: false,
        };
        let mut tun = FakeTunnel {
            calls: calls.clone(),
            configure,
            routes: vec![],
            domains: Default::default(),
        };
        let c = calls.clone();
        let r = run_until(&unstopped(), &mut engine, &mut tun, &opts(), &move || {
            c.borrow_mut().push("after_up");
            Ok(())
        });
        let calls = calls.borrow().clone();
        (r, calls)
    }

    /// The DNS domains the device is configured with, for what the profile names and the gateway pushes.
    fn domains_configured(profile: &[&str], pushed: &[&'static str]) -> Vec<String> {
        let mut engine = FakeEngine {
            calls: Calls::default(),
            connect: Ok(()),
            domains: pushed.to_vec(),
            stopped_meanwhile: false,
        };
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut tun = FakeTunnel {
            calls: Calls::default(),
            configure: Ok(()),
            routes: vec![],
            domains: seen.clone(),
        };
        let o = TunnelOpts {
            dns_domains: profile.iter().map(|d| d.parse().unwrap()).collect(),
            ..opts()
        };
        run_until(&unstopped(), &mut engine, &mut tun, &o, &|| Ok(())).unwrap();
        seen.take()
    }

    fn est(ts: &[&str], vip6: bool, ts6: &[&str]) -> Established {
        Established {
            gateway: Ipv4Addr::new(198, 51, 100, 7).into(),
            vip: Ipv4Addr::new(10, 98, 0, 2),
            remote_ts: ts.iter().map(|t| t.parse().unwrap()).collect(),
            split_include: vec![],
            dns: vec![],
            dns_domains: vec![],
            v6: gatelinkvpn_core::engine::Established6 {
                vip: vip6.then(|| "fd00:134::10".parse().unwrap()),
                remote_ts: ts6.iter().map(|t| t.parse().unwrap()).collect(),
                split_include: vec![],
            },
        }
    }

    /// The profile's choices as the helper gets them: the gateway's routes, all traffic, or a list.
    fn chosen(routes: Option<&[&str]>, routes6: &[&str]) -> TunnelOpts {
        let all = routes.is_some_and(|r| r.contains(&"0.0.0.0/0"));
        TunnelOpts {
            routes: routes.map(|r| r.iter().map(|n| n.parse().unwrap()).collect()),
            routes6: routes.map(|_| {
                let r6: &[&str] = if all { &["::/0"] } else { routes6 };
                r6.iter().map(|n| n.parse().unwrap()).collect()
            }),
            ..opts()
        }
    }

    fn warnings(e: &Established, routes: Option<&[&str]>) -> Vec<String> {
        override_warnings(e, &chosen(routes, &[]))
    }

    #[test]
    fn routes_of_the_profile_outside_the_selectors_are_warned_about() {
        let narrow = est(&["10.0.0.0/8", "192.168.179.0/24"], false, &[]);
        assert!(
            warnings(&narrow, None).is_empty(),
            "the gateway's own routes"
        );
        assert!(
            warnings(&narrow, Some(&["10.1.0.0/16", "192.168.179.0/24"])).is_empty(),
            "inside the selectors"
        );
        // 10.0.0.0/7 is only half covered
        let w = warnings(
            &narrow,
            Some(&["10.1.0.0/16", "172.16.0.0/12", "10.0.0.0/7"]),
        );
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].starts_with("WARNING: ")
                && w[0]
                    .contains("doesn't cover the profile's network(s) [172.16.0.0/12, 10.0.0.0/7]"),
            "{w:?}"
        );
        assert!(!w[0].contains("  "), "{w:?}");

        let w = warnings(&narrow, Some(&["0.0.0.0/0"]));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("all traffic") && w[0].contains("only [10.0.0.0/8, 192.168.179.0/24]"),
            "{w:?}"
        );
        assert!(warnings(&est(&["0.0.0.0/0"], false, &[]), Some(&["0.0.0.0/0"])).is_empty());
    }

    #[test]
    fn ipv6_routes_of_the_profile_are_checked_against_the_ipv6_selectors() {
        let v6_narrow = est(&["0.0.0.0/0"], true, &["fd00:179::/64"]);
        let w = warnings(&v6_narrow, Some(&["0.0.0.0/0"]));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("all IPv6 traffic") && w[0].contains("only [fd00:179::/64]"),
            "{w:?}"
        );
        assert!(warnings(&est(&["0.0.0.0/0"], true, &["::/0"]), Some(&["0.0.0.0/0"])).is_empty());
        // no IPv6 address: no IPv6 is routed
        assert!(warnings(&est(&["0.0.0.0/0"], false, &[]), Some(&["0.0.0.0/0"])).is_empty());
        // a list: its IPv6 networks count, and without any there is nothing to check
        assert!(warnings(&v6_narrow, Some(&["10.0.0.0/8"])).is_empty());
        let list = |r6: &[&str]| chosen(Some(&["10.0.0.0/8"]), r6);
        assert!(override_warnings(&v6_narrow, &list(&["fd00:179::/80"])).is_empty());
        let w = override_warnings(&v6_narrow, &list(&["fd00:179::/80", "fd00:200::/64"]));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains(
                "selector [fd00:179::/64] doesn't cover the profile's network(s) [fd00:200::/64]"
            ),
            "{w:?}"
        );
        // listed, but the gateway gave no IPv6 address
        let w = override_warnings(&est(&["0.0.0.0/0"], false, &[]), &list(&["fd00:179::/80"]));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("no IPv6 address"), "{w:?}");
    }

    #[test]
    fn dns_servers_outside_the_routes_are_warned_about() {
        let mut e = est(&["10.0.0.0/8"], true, &["fd00:179::/64"]);
        e.dns = vec![
            "10.1.0.53".parse().unwrap(),
            "192.0.2.53".parse().unwrap(),
            "fd00:179::53".parse().unwrap(),
            "2001:db8::53".parse().unwrap(),
        ];
        let routes: Vec<Ipv4Net> = vec!["10.1.0.0/16".parse().unwrap()];
        let routes6: Vec<Ipv6Net> = vec!["fd00:179::/64".parse().unwrap()];
        let w = dns_warnings(&e, &opts(), &routes, &routes6);
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(
            w[0].contains("the gateway's DNS server 192.0.2.53 ") && !w[0].contains("  "),
            "{w:?}"
        );
        assert!(
            w[1].contains("the gateway's DNS server 2001:db8::53 "),
            "{w:?}"
        );
        // all traffic: the two halves cover every server
        assert!(dns_warnings(&e, &opts(), &Ipv4Net::HALVES, &Ipv6Net::HALVES).is_empty());
        // the profile's own servers
        let own = TunnelOpts {
            dns_servers: e.dns.clone(),
            ..opts()
        };
        let w = dns_warnings(&e, &own, &routes, &[]);
        assert_eq!(w.len(), 3, "{w:?}");
        assert!(
            w[0].contains("the profile's DNS server 192.0.2.53 is outside"),
            "{w:?}"
        );
        // DNS left alone
        let off = TunnelOpts {
            set_dns: false,
            ..opts()
        };
        assert!(dns_warnings(&e, &off, &[], &[]).is_empty());
    }

    #[test]
    fn a_profile_with_its_own_dns_settings_ignores_the_gateways_domains() {
        let mut engine = FakeEngine {
            calls: Calls::default(),
            connect: Ok(()),
            domains: vec!["lab.example.com"],
            stopped_meanwhile: false,
        };
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut tun = FakeTunnel {
            calls: Calls::default(),
            configure: Ok(()),
            routes: vec![],
            domains: seen.clone(),
        };
        let o = TunnelOpts {
            dns_domains: vec!["corp.example.com".parse().unwrap()],
            pushed_dns_domains: false,
            ..opts()
        };
        run_until(&unstopped(), &mut engine, &mut tun, &o, &|| Ok(())).unwrap();
        assert_eq!(seen.take(), ["corp.example.com"]);
    }

    #[test]
    fn the_gateways_dns_domains_join_the_profiles() {
        assert_eq!(
            domains_configured(&[], &["lab.example.com", "example.org"]),
            ["lab.example.com", "example.org"],
            "an empty profile list: the pushed domains alone"
        );
        assert_eq!(
            domains_configured(
                &["corp.example.com", "example.org"],
                &["example.org", "lab.example.com"]
            ),
            ["corp.example.com", "example.org", "lab.example.com"],
            "the profile's first and all kept, a repeat once"
        );
        assert_eq!(
            domains_configured(&["corp.example.com"], &[]),
            ["corp.example.com"],
            "nothing pushed: as before"
        );
        assert!(domains_configured(&[], &[]).is_empty());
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
    fn stopping_while_it_connects_ends_the_session_without_an_error() {
        let calls = Calls::default();
        let mut engine = FakeEngine {
            calls: calls.clone(),
            connect: Ok(()),
            domains: vec![],
            stopped_meanwhile: true,
        };
        let mut tun = FakeTunnel {
            calls: calls.clone(),
            configure: Ok(()),
            routes: vec![],
            domains: Default::default(),
        };
        let stop = AtomicBool::new(false);
        let r = run_until(&stop, &mut engine, &mut tun, &opts(), &|| Ok(()));
        assert_eq!(r, Ok(()));
        assert_eq!(*calls.borrow(), ["connect", "disconnect", "down"]);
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
