// SPDX-License-Identifier: GPL-3.0-or-later
//! The seams between the portable connection logic and what differs per system: the IKE engine, the tunnel device
//! and the way the unprivileged app reaches its privileged helper.
//!
//! One implementation of each exists so far: strongSwan (`gatelinkvpn-strongswan`), the Linux XFRM interface and the
//! `pkexec` launcher (`gatelinkvpn-platform-linux`). The helper's session logic is written against these traits, so
//! macOS and Windows add implementations, not a second copy of that logic.

use crate::net::{DnsName, IfName, Ipv4Net, Ipv6Net, Mtu};
use crate::protocol::BackendRequest;
use crate::session::{Control, Sink};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// xfrm interface id shared by the Linux tunnel interface and the engine's SAs and policies.
pub const IF_ID: u32 = 0x5a17;

/// What the gateway gave us once the tunnel is up.
#[derive(Debug, Clone, PartialEq)]
pub struct Established {
    /// the gateway's address as the engine resolved it: IPv6 on a network that reaches it through NAT64
    pub gateway: IpAddr,
    pub vip: Ipv4Addr,
    /// remote traffic selectors (what the FortiGate routes through the tunnel)
    pub remote_ts: Vec<Ipv4Net>,
    /// the split networks the gateway pushed (INTERNAL_IP4_SUBNET); empty: none, or the engine can't ask for them
    pub split_include: Vec<Ipv4Net>,
    /// the VPN's DNS servers: the gateway's, or the profile's own once the session has put them here. The helper
    /// sets them up itself (macOS, Windows) or only checks the routes to them (Linux, where the engine does)
    pub dns: Vec<IpAddr>,
    /// the domains the gateway wants resolved through its DNS servers (INTERNAL_DNS_DOMAIN); empty: none, or the
    /// engine can't ask for them
    pub dns_domains: Vec<DnsName>,
    /// the same for IPv6; all empty when the gateway gave no IPv6 address or none was asked for
    pub v6: Established6,
}

/// The IPv6 side of `Established`: what goes through the tunnel, whichever way the gateway itself is reached.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Established6 {
    pub vip: Option<Ipv6Addr>,
    pub remote_ts: Vec<Ipv6Net>,
    /// INTERNAL_IP6_SUBNET
    pub split_include: Vec<Ipv6Net>,
}

impl Established6 {
    /// As `Established::gateway_routes`; nothing without an address.
    pub fn gateway_routes(&self) -> &[Ipv6Net] {
        if self.vip.is_none() {
            &[]
        } else if self.split_include.is_empty() {
            &self.remote_ts
        } else {
            &self.split_include
        }
    }
}

impl Established {
    /// The IPv4 networks to route: the profile's (`o.routes`), else what the gateway says; and a route of its own
    /// for each of the gateway's DNS servers that would be outside them (`dns_hosts`).
    pub fn wanted(&self, o: &TunnelOpts) -> Vec<Ipv4Net> {
        let mut r = self.chosen(o);
        r.extend(self.dns_hosts(o).0);
        r
    }

    /// The same for IPv6. Nothing without an IPv6 address.
    pub fn wanted6(&self, o: &TunnelOpts) -> Vec<Ipv6Net> {
        let mut r = self.chosen6(o);
        r.extend(self.dns_hosts(o).1);
        r
    }

    /// Whether the routes would take the gateway's own address into the tunnel, or block it. Then it needs a route
    /// of its own outside the tunnel first, or the IKE and ESP packets to it go into the tunnel and are lost.
    /// IPv4 gateway: a routed network holds its address, in a split tunnel too. One reached over IPv6 (NAT64):
    /// a routed IPv6 network does, or all IPv4 is routed, which brings the IPv6 block.
    pub fn routes_cover_gateway(&self, o: &TunnelOpts) -> bool {
        match self.gateway {
            IpAddr::V4(g) => self.wanted(o).iter().any(|n| n.contains(&Ipv4Net::host(g))),
            IpAddr::V6(g) => {
                self.wanted(o).iter().any(|n| n.prefix() == 0)
                    || self
                        .wanted6(o)
                        .iter()
                        .any(|n| n.contains(&Ipv6Net::host(g)))
            }
        }
    }

    fn chosen(&self, o: &TunnelOpts) -> Vec<Ipv4Net> {
        o.routes
            .clone()
            .unwrap_or_else(|| self.gateway_routes().to_vec())
    }

    fn chosen6(&self, o: &TunnelOpts) -> Vec<Ipv6Net> {
        if self.v6.vip.is_none() {
            return vec![];
        }
        o.routes6
            .clone()
            .unwrap_or_else(|| self.v6.gateway_routes().to_vec())
    }

    /// The gateway's DNS servers that get a host route through the tunnel: those in use (the profile sets up DNS
    /// and names no servers of its own) that the routed networks leave out and a traffic selector carries. A
    /// gateway whose split networks, or a profile whose list, forgets the DNS server would otherwise have its
    /// names asked over the normal network, where that server doesn't answer. `self.dns` must still hold the
    /// gateway's servers.
    pub fn dns_hosts(&self, o: &TunnelOpts) -> (Vec<Ipv4Net>, Vec<Ipv6Net>) {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        if !o.set_dns || !o.dns_servers.is_empty() {
            return (v4, v6);
        }
        let (routes, routes6) = (self.chosen(o), self.chosen6(o));
        for ip in &self.dns {
            match ip {
                IpAddr::V4(a) => {
                    let h = Ipv4Net::host(*a);
                    if !routes.iter().any(|n| n.contains(&h))
                        && self.remote_ts.iter().any(|n| n.contains(&h))
                        && !v4.contains(&h)
                    {
                        v4.push(h);
                    }
                }
                IpAddr::V6(a) => {
                    let h = Ipv6Net::host(*a);
                    if self.v6.vip.is_some()
                        && !routes6.iter().any(|n| n.contains(&h))
                        && self.v6.remote_ts.iter().any(|n| n.contains(&h))
                        && !v6.contains(&h)
                    {
                        v6.push(h);
                    }
                }
            }
        }
        (v4, v6)
    }

    /// The domains to resolve through the VPN's DNS servers: the profile's, then those the gateway pushed that the
    /// profile doesn't name already, `DnsName::MAX_LIST` at most. The profile's entries always stay.
    pub fn match_domains(&self, profile: &[DnsName]) -> Vec<DnsName> {
        let mut all = profile.to_vec();
        for d in &self.dns_domains {
            if all.len() >= DnsName::MAX_LIST.max(profile.len()) {
                break;
            }
            if !all.contains(d) {
                all.push(d.clone());
            }
        }
        all
    }

    /// What the gateway wants routed through the tunnel: its split networks, else the traffic selectors. FortiOS
    /// leaves the selector at 0.0.0.0/0 unless Phase 2 narrows it, so the split networks are the better answer.
    pub fn gateway_routes(&self) -> &[Ipv4Net] {
        if self.split_include.is_empty() {
            &self.remote_ts
        } else {
            &self.split_include
        }
    }
}

/// A running IKE engine with one connection loaded. Runs in the privileged helper.
pub trait Engine {
    /// Negotiate the IKE SA and the child SA; engine log lines go to `log`. Gives up with an error soon after
    /// `stop` is set; `disconnect` then ends what was begun.
    fn connect(&mut self, stop: &AtomicBool, log: &dyn Fn(String)) -> Result<Established, String>;

    /// Start reporting when the SA goes down. Called once the tunnel is up, before `ended`.
    fn watch(&mut self) -> Result<(), String>;

    /// Wait up to `timeout`: Ok(true) when the gateway ended the connection, Ok(false) when it's still up, Err when
    /// the engine itself stopped.
    fn ended(&mut self, timeout: Duration) -> Result<bool, String>;

    /// End the SA (best effort; also fine if it's already gone).
    fn disconnect(&mut self);
}

/// How the tunnel device is set up.
#[derive(Clone)]
pub struct TunnelOpts {
    pub ifname: IfName,
    pub mtu: Mtu,
    /// None = use the gateway's traffic selectors; Some = override (0.0.0.0/0 = full tunnel)
    pub routes: Option<Vec<Ipv4Net>>,
    /// the same for IPv6 (::/0 = all IPv6); used when the gateway assigned an IPv6 address
    pub routes6: Option<Vec<Ipv6Net>>,
    pub block_ipv6: bool,
    pub set_dns: bool,
    /// the DNS servers to use instead of the gateway's; empty: the gateway's
    pub dns_servers: Vec<IpAddr>,
    /// names to look up through the VPN's DNS servers, and to complete short names with: the profile's; with
    /// `pushed_dns_domains` the session adds those the gateway pushed (`Established::match_domains`) before the
    /// device is configured
    pub dns_domains: Vec<DnsName>,
    pub pushed_dns_domains: bool,
}

/// The tunnel device with its address, routes and DNS routing. Runs in the privileged helper. Creating it is the
/// implementation's own constructor: what exists before IKE starts differs per system.
pub trait TunnelDevice {
    /// Bring the device up with what the gateway assigned. On error the caller runs `down`.
    fn configure(
        &mut self,
        est: &Established,
        o: &TunnelOpts,
        log: &dyn Fn(String),
    ) -> Result<(), String>;

    /// The networks routed through the tunnel, once configured.
    fn routes(&self) -> &[Ipv4Net];

    /// The IPv6 networks routed through the tunnel, once configured.
    fn routes6(&self) -> &[Ipv6Net];

    /// Whether everything goes through the tunnel.
    fn full_tunnel(&self) -> bool;

    /// Undo everything; each step independent.
    fn down(&mut self, log: &dyn Fn(String));
}

/// How the unprivileged app starts the privileged helper and talks to it (`protocol`): `pkexec` on Linux.
pub trait HelperLauncher: Send + Sync {
    /// Why no connection can be made on this system (the IKE engine isn't installed, as a diag with what to do), or
    /// None.
    fn missing_engine(&self) -> Option<String>;

    /// Run the helper with `req` until the connection ends. The helper's control channel is attached to `control`
    /// while it runs; its events and log lines go to `send`.
    fn run(
        &self,
        req: &BackendRequest,
        control: &Control,
        cancel: &AtomicBool,
        send: Sink,
    ) -> Result<(), String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_routes_follow_the_address_and_the_routing_choice() {
        let mut e = Established {
            gateway: Ipv4Addr::new(198, 51, 100, 7).into(),
            v6: Established6::default(),
            vip: Ipv4Addr::new(10, 98, 0, 2),
            remote_ts: vec!["10.10.0.0/16".parse().unwrap()],
            split_include: vec![],
            dns: vec![],
            dns_domains: vec![],
        };
        let o = |routes6: Option<&[&str]>| TunnelOpts {
            routes6: routes6.map(|r| r.iter().map(|n| n.parse().unwrap()).collect()),
            ..opts()
        };
        e.v6.remote_ts = vec![Ipv6Net::ALL];
        assert!(
            e.wanted6(&o(None)).is_empty(),
            "no address: nothing to route"
        );
        assert!(
            e.wanted6(&o(Some(&["::/0"]))).is_empty(),
            "nor with all traffic"
        );
        e.v6.vip = Some("fd00:98::2".parse().unwrap());
        assert_eq!(e.wanted6(&o(None)), [Ipv6Net::ALL], "the selector");
        e.v6.split_include = vec!["fd00:10::/64".parse().unwrap()];
        assert_eq!(
            e.wanted6(&o(None)),
            e.v6.split_include,
            "split networks win"
        );
        assert_eq!(
            e.wanted6(&o(Some(&["::/0"]))),
            [Ipv6Net::ALL],
            "all traffic"
        );
        assert_eq!(
            e.wanted6(&o(Some(&["fd00:20::/64"]))),
            ["fd00:20::/64".parse::<Ipv6Net>().unwrap()],
            "the profile's list"
        );
        assert!(
            e.wanted6(&o(Some(&[]))).is_empty(),
            "a list without IPv6 networks"
        );
    }

    fn opts() -> TunnelOpts {
        TunnelOpts {
            ifname: "gatelinkvpn0".parse().unwrap(),
            mtu: Mtu::try_from(1400).unwrap(),
            routes: None,
            routes6: None,
            block_ipv6: true,
            set_dns: true,
            dns_servers: vec![],
            dns_domains: vec![],
            pushed_dns_domains: true,
        }
    }

    #[test]
    fn a_dns_server_of_the_gateway_outside_the_routes_gets_its_own() {
        let nets = |v: &[&str]| -> Vec<Ipv4Net> { v.iter().map(|n| n.parse().unwrap()).collect() };
        let mut e = Established {
            gateway: Ipv4Addr::new(198, 51, 100, 7).into(),
            v6: Established6::default(),
            vip: Ipv4Addr::new(10, 98, 0, 2),
            remote_ts: nets(&["10.0.0.0/8"]),
            split_include: nets(&["10.10.0.0/16"]),
            dns: vec![
                "10.10.0.53".parse().unwrap(), // inside the split network
                "10.20.0.53".parse().unwrap(), // outside it, inside the selector
                "10.20.0.53".parse().unwrap(), // once is enough
                "192.0.2.53".parse().unwrap(), // outside the selector: a route wouldn't help
                "fd00:179::53".parse().unwrap(),
            ],
            dns_domains: vec![],
        };
        assert_eq!(e.wanted(&opts()), nets(&["10.10.0.0/16", "10.20.0.53/32"]));
        assert!(
            e.wanted6(&opts()).is_empty(),
            "no IPv6 address, no IPv6 route"
        );
        // the profile's list
        let custom = TunnelOpts {
            routes: Some(nets(&["10.20.0.0/16"])),
            ..opts()
        };
        assert_eq!(e.wanted(&custom), nets(&["10.20.0.0/16", "10.10.0.53/32"]));
        // all traffic covers every server
        let full = TunnelOpts {
            routes: Some(vec![Ipv4Net::ALL]),
            ..opts()
        };
        assert_eq!(e.wanted(&full), [Ipv4Net::ALL]);
        // DNS left alone, or the profile's own servers (the session has put them in `dns`): no routes for them
        let off = TunnelOpts {
            set_dns: false,
            ..opts()
        };
        assert_eq!(e.wanted(&off), nets(&["10.10.0.0/16"]));
        let own = TunnelOpts {
            dns_servers: e.dns.clone(),
            ..opts()
        };
        assert_eq!(e.wanted(&own), nets(&["10.10.0.0/16"]));

        e.v6 = Established6 {
            vip: Some("fd00:98::2".parse().unwrap()),
            remote_ts: vec!["fd00:179::/64".parse().unwrap()],
            split_include: vec!["fd00:179:0:0:1::/80".parse().unwrap()],
        };
        assert_eq!(
            e.wanted6(&opts()),
            [
                "fd00:179:0:0:1::/80".parse::<Ipv6Net>().unwrap(),
                "fd00:179::53/128".parse().unwrap()
            ]
        );
        assert_eq!(e.dns_hosts(&opts()).0, nets(&["10.20.0.53/32"]));
    }

    #[test]
    fn a_gateway_inside_a_routed_network_needs_its_own_route() {
        let nets = |v: &[&str]| -> Vec<Ipv4Net> { v.iter().map(|n| n.parse().unwrap()).collect() };
        let mut e = Established {
            gateway: Ipv4Addr::new(203, 0, 113, 10).into(),
            v6: Established6::default(),
            vip: Ipv4Addr::new(10, 98, 0, 2),
            remote_ts: nets(&["10.10.0.0/16"]),
            split_include: vec![],
            dns: vec![],
            dns_domains: vec![],
        };
        let custom = |routes: &[&str]| TunnelOpts {
            routes: Some(nets(routes)),
            ..opts()
        };
        assert!(!e.routes_cover_gateway(&opts()), "a split tunnel elsewhere");
        assert!(
            e.routes_cover_gateway(&custom(&["0.0.0.0/0"])),
            "all traffic"
        );
        // a split tunnel that holds the gateway's address: from the profile's list, or pushed by the gateway
        assert!(e.routes_cover_gateway(&custom(&["203.0.113.0/24"])));
        assert!(!e.routes_cover_gateway(&custom(&["203.0.112.0/24"])));
        e.split_include = nets(&["203.0.113.8/29"]);
        assert!(e.routes_cover_gateway(&opts()));

        // reached over IPv6 (NAT64): IPv4 routes don't touch it, all IPv4 brings the IPv6 block
        e.gateway = "64:ff9b::cb00:710a"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .into();
        assert!(!e.routes_cover_gateway(&opts()));
        assert!(e.routes_cover_gateway(&custom(&["0.0.0.0/0"])));
        e.v6.vip = Some("fd00:98::2".parse().unwrap());
        e.v6.remote_ts = vec!["fd00:10::/64".parse().unwrap()];
        assert!(!e.routes_cover_gateway(&opts()), "IPv6 routes elsewhere");
        e.v6.remote_ts = vec![Ipv6Net::ALL];
        assert!(e.routes_cover_gateway(&opts()), "all IPv6");
    }

    #[test]
    fn pushed_dns_domains_are_added_to_the_profiles() {
        let names = |v: &[&str]| -> Vec<DnsName> { v.iter().map(|d| d.parse().unwrap()).collect() };
        let mut est = Established {
            gateway: Ipv4Addr::new(198, 51, 100, 7).into(),
            v6: Established6::default(),
            vip: Ipv4Addr::new(10, 98, 0, 2),
            remote_ts: vec![Ipv4Net::ALL],
            split_include: vec![],
            dns: vec![],
            dns_domains: names(&["b.example", "a.example", "c.example"]),
        };
        assert_eq!(est.match_domains(&[]), est.dns_domains);
        assert_eq!(
            est.match_domains(&names(&["z.example", "a.example"])),
            names(&["z.example", "a.example", "b.example", "c.example"]),
            "the profile's entries first and in their order, no repeats"
        );
        est.dns_domains.clear();
        assert_eq!(
            est.match_domains(&names(&["z.example"])),
            names(&["z.example"])
        );
        // the list stays bounded, and never loses a profile entry
        est.dns_domains = (0..100)
            .map(|i| format!("d{i}.example").parse().unwrap())
            .collect();
        let profile = names(&["z.example"]);
        let all = est.match_domains(&profile);
        assert_eq!(all.len(), DnsName::MAX_LIST);
        assert_eq!(all[0], profile[0]);
    }

    #[test]
    fn pushed_split_networks_win_over_the_traffic_selector() {
        let mut est = Established {
            gateway: Ipv4Addr::new(198, 51, 100, 7).into(),
            v6: Established6::default(),
            vip: Ipv4Addr::new(10, 98, 0, 2),
            remote_ts: vec![Ipv4Net::ALL],
            split_include: vec![],
            dns: vec![],
            dns_domains: vec![],
        };
        assert_eq!(est.gateway_routes(), [Ipv4Net::ALL]);
        est.split_include = vec!["192.168.179.0/24".parse().unwrap()];
        assert_eq!(est.gateway_routes(), est.split_include);
    }
}
