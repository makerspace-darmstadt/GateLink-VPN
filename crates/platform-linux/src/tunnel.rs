// SPDX-License-Identifier: GPL-3.0-or-later
//! Tunnel plumbing: our xfrm interface (bound to charon's SAs by `IF_ID`) or, with TCP transport, the TUN device
//! charon does its own ESP on; and once charon has the SA up the virtual
//! IP, routes, the IPv6 block and, in full tunnel, DNS routing. Every step records how to undo it.

use crate::netlink::{self, IfIndex};
use crate::resolved;
use gatelinkvpn_core::engine::{Established, TunnelDevice, TunnelOpts};
use gatelinkvpn_core::net::{IfName, Ipv4Net, Ipv6Net};
use std::net::IpAddr;

#[derive(Debug, PartialEq)]
enum Undo {
    Link(IfIndex),
    Route(Ipv4Net),
    Route6(Ipv6Net),
    /// the host route to a gateway reached over IPv6, on the interface that leads to it
    Gateway6(Ipv6Net, IfIndex),
    Ipv6Block,
}

pub struct Tunnel {
    undo: Vec<Undo>,
    pub index: IfIndex,
    pub routes: Vec<Ipv4Net>,
    pub routes6: Vec<Ipv6Net>,
    pub full: bool,
}

impl Tunnel {
    /// Create the xfrm interface. Done before the IKE negotiation, so charon can hand the VPN's DNS servers to
    /// resolvconf for this interface as soon as it gets them.
    pub fn create(o: &TunnelOpts, log: &dyn Fn(String)) -> Result<Tunnel, String> {
        log(format!(
            "creating xfrm interface {} (if_id {:#x})",
            o.ifname,
            netlink::IF_ID
        ));
        let index = netlink::add_xfrm_link(&o.ifname)?;
        Ok(Tunnel {
            undo: vec![Undo::Link(index)],
            index,
            routes: vec![],
            routes6: vec![],
            full: false,
        })
    }
}

impl Tunnel {
    /// Use the TUN device `name` that the engine created for its own ESP (TCP transport). It disappears with the
    /// engine, so only what is added to it is undone here.
    pub fn attach(name: &IfName, log: &dyn Fn(String)) -> Result<Tunnel, String> {
        let index = netlink::link_index(name)?.ok_or_else(|| {
            format!("the engine's tunnel device {name} doesn't exist; is /dev/net/tun available?")
        })?;
        log(format!("using the engine's tunnel device {name}"));
        Ok(Tunnel {
            undo: vec![],
            index,
            routes: vec![],
            routes6: vec![],
            full: false,
        })
    }
}

impl Tunnel {
    /// The IPv6 address and routes, when the gateway assigned an address. Returns whether all IPv6 goes through
    /// the tunnel. A gateway reached over IPv6 has its own route by now (`keep_gateway`).
    fn configure6(
        &mut self,
        est: &Established,
        o: &TunnelOpts,
        log: &dyn Fn(String),
    ) -> Result<bool, String> {
        let Some(vip) = est.v6.vip else {
            return Ok(false);
        };
        netlink::add_addr6(self.index, vip)?;
        let mut routes = est.wanted6(o);
        let full = routes.iter().any(|r| r.prefix() == 0);
        if full {
            routes = Ipv6Net::HALVES.to_vec();
        }
        let mut added = 0;
        for r in &routes {
            log(format!("route {r} via {}", o.ifname));
            match netlink::add_route6(*r, self.index) {
                Ok(()) => {
                    self.undo.push(Undo::Route6(*r));
                    added += 1;
                }
                Err(e) => log(format!("WARNING: route {r}: {e}")),
            }
        }
        self.routes6 = routes;
        // "all IPv6" only counts when both halves are in place: otherwise the block has to cover the rest
        Ok(full && added == Ipv6Net::HALVES.len())
    }
}

impl Tunnel {
    /// Keep the gateway reachable outside the tunnel before everything else goes in: a host route the way
    /// packets to it go now.
    fn keep_gateway(&mut self, est: &Established, log: &dyn Fn(String)) -> Result<(), String> {
        let added = match est.gateway {
            IpAddr::V4(g) => {
                let (via, oif) = netlink::route_to(g)?;
                let host = Ipv4Net::new(g, 32)?;
                let added = netlink::add_route_via(host, via, oif)?;
                if added {
                    self.undo.push(Undo::Route(host));
                }
                added
            }
            IpAddr::V6(g) => {
                let (via, oif) = netlink::route_to6(g)?;
                let host = Ipv6Net::truncated(g, 128)?;
                let added = netlink::add_route_via6(host, via, oif)?;
                if added {
                    self.undo.push(Undo::Gateway6(host, oif));
                }
                added
            }
        };
        if !added {
            // e.g. left by another VPN client: it does the job, and it isn't ours to remove
            log(format!(
                "using the existing route to the gateway {}",
                est.gateway
            ));
        }
        Ok(())
    }
}

impl TunnelDevice for Tunnel {
    /// Bring the interface up with what the gateway assigned. On error the caller runs `down`.
    fn configure(
        &mut self,
        est: &Established,
        o: &TunnelOpts,
        log: &dyn Fn(String),
    ) -> Result<(), String> {
        netlink::link_up(self.index, o.mtu)?;
        netlink::add_addr(self.index, est.vip)?;
        let mut routes = est.wanted(o);
        self.full = routes.iter().any(|r| r.prefix() == 0);
        // what would take the gateway's own address into the tunnel, or block it: all IPv4 for an IPv4 gateway;
        // for one reached over IPv6 (NAT64) the IPv6 routes, and the IPv6 block that comes with all IPv4
        let covered = match est.gateway {
            IpAddr::V4(_) => self.full,
            IpAddr::V6(_) => self.full || est.v6.vip.is_some(),
        };
        if covered {
            self.keep_gateway(est, log)?;
        }
        if self.full {
            // cover 0/0 with two /1 routes
            routes = Ipv4Net::HALVES.to_vec();
        }
        // IPv6 is extra: when it can't be set up, the tunnel works for IPv4 and IPv6 is treated as not offered
        let full6 = match self.configure6(est, o, log) {
            Ok(full6) => full6,
            Err(e) => {
                log(format!("WARNING: no IPv6 through the VPN: {e}"));
                false
            }
        };
        // all IPv4 goes through the tunnel and IPv6 doesn't: block it, or it would bypass the VPN. Networks routed
        // through the tunnel are more specific than the block and stay reachable.
        if self.full && o.block_ipv6 && !full6 {
            netlink::add_ipv6_block()?;
            self.undo.push(Undo::Ipv6Block);
        }
        for r in &routes {
            log(format!("route {r} via {}", o.ifname));
            match netlink::add_route(*r, self.index, Some(est.vip)) {
                Ok(()) => self.undo.push(Undo::Route(*r)),
                Err(e) => log(format!("WARNING: route {r}: {e}")),
            }
        }
        self.routes = routes;
        if o.set_dns && !o.dns_servers.is_empty() {
            log(format!(
                "DNS servers {} on {}",
                o.dns_servers
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                o.ifname
            ));
            // only systemd-resolved takes servers for one interface from us
            if let Err(e) = resolved::set_servers(self.index.get(), &o.dns_servers) {
                log(format!(
                    "WARNING: the profile's DNS servers are not used, this needs systemd-resolved: {e}"
                ));
            }
        }
        if o.set_dns && (self.full || !o.dns_domains.is_empty()) {
            // a DNS failure leaves a working tunnel: warn, don't fail
            if let Err(e) = resolved::route_queries(self.index.get(), self.full, &o.dns_domains) {
                log(format!(
                    "WARNING: DNS queries not routed through the VPN: {e}"
                ));
            }
        }
        Ok(())
    }

    fn routes(&self) -> &[Ipv4Net] {
        &self.routes
    }

    fn routes6(&self) -> &[Ipv6Net] {
        &self.routes6
    }

    fn full_tunnel(&self) -> bool {
        self.full
    }

    /// Undo everything, newest first; each step independent.
    fn down(&mut self, log: &dyn Fn(String)) {
        while let Some(u) = self.undo.pop() {
            let r = match &u {
                Undo::Link(i) => netlink::del_link(*i),
                Undo::Route(n) => netlink::del_route(*n),
                Undo::Route6(n) => netlink::del_route6(*n, self.index),
                Undo::Gateway6(n, oif) => netlink::del_route6(*n, *oif),
                Undo::Ipv6Block => netlink::del_ipv6_block(),
            };
            if let Err(e) = r {
                log(format!("cleanup {u:?}: {e}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! Real kernel tests in a throwaway network namespace: run with `scripts/netns-test.sh`.
    use super::*;
    use gatelinkvpn_core::net::{IfName, Mtu};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn est(remote_ts: &[&str]) -> Established {
        Established {
            v6: Default::default(),
            gateway: Ipv4Addr::new(198, 51, 100, 7).into(),
            vip: Ipv4Addr::new(10, 98, 0, 2),
            remote_ts: remote_ts.iter().map(|t| t.parse().unwrap()).collect(),
            split_include: vec![],
            dns: vec![],
            dns_domains: vec![],
        }
    }

    fn opts(routes: Option<Vec<Ipv4Net>>) -> TunnelOpts {
        TunnelOpts {
            ifname: "gatelinkvpntest0".parse().unwrap(),
            mtu: Mtu::try_from(1400).unwrap(),
            // as the profile's choices: the gateway's, all traffic, or a list without IPv6 networks
            routes6: routes.as_ref().map(|r| {
                if r.iter().any(|n| n.prefix() == 0) {
                    vec![Ipv6Net::ALL]
                } else {
                    vec![]
                }
            }),
            routes,
            block_ipv6: true,
            set_dns: false,
            dns_domains: vec![],
            dns_servers: vec![],
            pushed_dns_domains: true,
        }
    }

    fn quiet(_: String) {}

    #[test]
    #[ignore]
    fn split_tunnel_up_and_down() {
        let mut t = Tunnel::create(&opts(None), &quiet).unwrap();
        t.configure(&est(&["10.10.0.0/16", "10.20.0.0/16"]), &opts(None), &quiet)
            .unwrap();
        assert!(!t.full);
        assert_eq!(t.routes.len(), 2);
        assert!(
            netlink::link_index(&"gatelinkvpntest0".parse().unwrap())
                .unwrap()
                .is_some()
        );
        t.down(&quiet);
        assert!(
            netlink::link_index(&"gatelinkvpntest0".parse().unwrap())
                .unwrap()
                .is_none()
        );
        assert_eq!(netlink::purge().unwrap(), 0, "nothing left behind");
    }

    #[test]
    #[ignore]
    fn full_tunnel_keeps_gateway_route_and_blocks_ipv6() {
        // uplink with a default route, as on a real machine
        let up: IfName = "gatelinkvpnup0".parse().unwrap();
        netlink::add_dummy_for_tests(&up, Ipv4Addr::new(192, 0, 2, 10), 24).unwrap();
        let ui = netlink::link_index(&up).unwrap().unwrap();
        netlink::add_route_via(
            "0.0.0.0/0".parse().unwrap(),
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            ui,
        )
        .unwrap();

        let mut t = Tunnel::create(&opts(None), &quiet).unwrap();
        t.configure(&est(&["0.0.0.0/0"]), &opts(None), &quiet)
            .unwrap();
        assert!(t.full);
        assert_eq!(t.routes, Ipv4Net::HALVES);
        assert_eq!(
            netlink::route_to(Ipv4Addr::new(198, 51, 100, 7)).unwrap(),
            (Some(Ipv4Addr::new(192, 0, 2, 1)), ui),
            "gateway stays outside"
        );
        assert_eq!(
            netlink::route_to(Ipv4Addr::new(203, 0, 113, 9)).unwrap().1,
            t.index,
            "everything else goes in"
        );
        t.down(&quiet);
        assert_eq!(
            netlink::route_to(Ipv4Addr::new(203, 0, 113, 9)).unwrap().1,
            ui,
            "back to normal"
        );
    }

    /// An uplink without IPv4 and a gateway behind NAT64. Returns the uplink, the router and the gateway.
    fn nat64() -> (IfIndex, Ipv6Addr, Ipv6Addr) {
        let up: IfName = "gatelinkvpnup0".parse().unwrap();
        netlink::add_dummy_for_tests(&up, "2001:db8:1::10".parse::<Ipv6Addr>().unwrap(), 64)
            .unwrap();
        let ui = netlink::link_index(&up).unwrap().unwrap();
        let router: Ipv6Addr = "fe80::1".parse().unwrap();
        netlink::add_route_via6("::/0".parse().unwrap(), Some(router), ui).unwrap();
        (ui, router, "64:ff9b::c633:6407".parse().unwrap())
    }

    #[test]
    #[ignore]
    fn full_tunnel_keeps_a_gateway_behind_nat64_outside_the_ipv6_block() {
        let (ui, router, gateway) = nat64();
        let other: Ipv6Addr = "2001:db8:2::1".parse().unwrap();
        let mut e = est(&["0.0.0.0/0"]);
        e.gateway = gateway.into();

        let mut t = Tunnel::create(&opts(None), &quiet).unwrap();
        t.configure(&e, &opts(None), &quiet).unwrap();
        assert!(t.full);
        assert_eq!(
            netlink::route_to6(gateway).unwrap(),
            (Some(router), ui),
            "gateway stays reachable"
        );
        assert!(netlink::route_to6(other).is_err(), "the rest is blocked");
        assert_eq!(
            netlink::route_to(Ipv4Addr::new(203, 0, 113, 9)).unwrap().1,
            t.index,
            "IPv4 goes in"
        );
        t.down(&quiet);
        assert_eq!(
            netlink::route_to6(other).unwrap(),
            (Some(router), ui),
            "back to normal"
        );
        assert_eq!(
            netlink::purge().unwrap(),
            1,
            "only the test's default route is left"
        );
    }

    #[test]
    #[ignore]
    fn all_ipv6_through_a_split_tunnel_keeps_a_gateway_behind_nat64_outside() {
        // only some IPv4 networks, but the gateway assigned an IPv6 address and routes all of IPv6
        let (ui, router, gateway) = nat64();
        let mut e = est(&["10.10.0.0/16"]);
        e.gateway = gateway.into();
        e.v6.vip = Some("fd00:98::2".parse().unwrap());
        e.v6.remote_ts = vec![Ipv6Net::ALL];

        let mut t = Tunnel::create(&opts(None), &quiet).unwrap();
        t.configure(&e, &opts(None), &quiet).unwrap();
        assert!(!t.full);
        assert_eq!(t.routes6, Ipv6Net::HALVES);
        assert_eq!(
            netlink::route_to6(gateway).unwrap(),
            (Some(router), ui),
            "gateway stays outside"
        );
        assert_eq!(
            netlink::route_to6("2001:db8:2::1".parse().unwrap())
                .unwrap()
                .1,
            t.index,
            "everything else goes in"
        );
        t.down(&quiet);
        assert_eq!(
            netlink::purge().unwrap(),
            1,
            "only the test's default route is left"
        );
    }

    #[test]
    #[ignore]
    fn existing_route_to_the_gateway_is_used_and_left_alone() {
        // e.g. left behind by another VPN client: full tunnel must still work, and not delete it afterwards
        let up: IfName = "gatelinkvpnup0".parse().unwrap();
        netlink::add_dummy_for_tests(&up, Ipv4Addr::new(192, 0, 2, 10), 24).unwrap();
        let ui = netlink::link_index(&up).unwrap().unwrap();
        netlink::add_route_via(
            "0.0.0.0/0".parse().unwrap(),
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            ui,
        )
        .unwrap();
        netlink::add_foreign_route_for_tests(
            "198.51.100.7/32".parse().unwrap(),
            Ipv4Addr::new(192, 0, 2, 1),
            ui,
        )
        .unwrap();

        let mut t = Tunnel::create(&opts(None), &quiet).unwrap();
        t.configure(&est(&["0.0.0.0/0"]), &opts(None), &quiet)
            .unwrap();
        t.down(&quiet);
        assert_eq!(
            netlink::route_to(Ipv4Addr::new(198, 51, 100, 7)).unwrap(),
            (Some(Ipv4Addr::new(192, 0, 2, 1)), ui),
            "still there"
        );
    }

    #[test]
    #[ignore]
    fn failure_midway_undoes_earlier_steps() {
        // full tunnel without any route to the gateway: route_to fails after the interface exists
        let mut t = Tunnel::create(&opts(None), &quiet).unwrap();
        let e = t
            .configure(&est(&["0.0.0.0/0"]), &opts(None), &quiet)
            .unwrap_err();
        assert!(
            e.contains("198.51.100.7") || e.contains("unreachable"),
            "{e}"
        );
        t.down(&quiet);
        assert!(
            netlink::link_index(&"gatelinkvpntest0".parse().unwrap())
                .unwrap()
                .is_none(),
            "interface removed again"
        );
    }
}
