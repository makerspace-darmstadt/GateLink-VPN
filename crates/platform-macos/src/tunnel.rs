// SPDX-License-Identifier: GPL-3.0-or-later
//! The tunnel on macOS: the utun device strongSwan does its own ESP on gets the address the gateway assigned, the
//! routes, the IPv6 block and the DNS entry. The device and every route through it disappear with charon; what
//! doesn't is undone here and remembered for `route::purge`.

use crate::dns::Resolver;
use crate::route::{self, Kept};
use fgipsec_core::engine::{Established, TunnelDevice, TunnelOpts};
use fgipsec_core::net::{IfName, Ipv4Net, Ipv6Net};
use std::net::IpAddr;

pub struct Tunnel {
    ifname: IfName,
    kept: Vec<Kept>,
    routes: Vec<Ipv4Net>,
    routes6: Vec<Ipv6Net>,
    /// the routes that were added, to remove on `down` while charon still runs
    added: Vec<Ipv4Net>,
    added6: Vec<Ipv6Net>,
    full: bool,
    dns: Option<Resolver>,
}

impl Tunnel {
    /// Use the utun device `name` that the engine created.
    pub fn attach(name: &IfName, log: &dyn Fn(String)) -> Result<Tunnel, String> {
        if !route::exists(name) {
            return Err(format!("the engine's tunnel device {name} doesn't exist"));
        }
        log(format!("using the engine's tunnel device {name}"));
        Ok(Tunnel {
            ifname: name.clone(),
            kept: vec![],
            routes: vec![],
            routes6: vec![],
            added: vec![],
            added6: vec![],
            full: false,
            dns: None,
        })
    }

    /// The IPv6 address and routes, when the gateway assigned an address. Returns whether all IPv6 goes through
    /// the tunnel.
    fn configure6(
        &mut self,
        est: &Established,
        o: &TunnelOpts,
        log: &dyn Fn(String),
    ) -> Result<bool, String> {
        let Some(vip) = est.v6.vip else {
            return Ok(false);
        };
        route::set_addr6(&self.ifname, vip)?;
        let mut routes = est.wanted6(o.routes.as_deref());
        let full = routes.iter().any(|r| r.prefix() == 0);
        if full {
            routes = Ipv6Net::HALVES.to_vec();
        }
        for r in &routes {
            log(format!("route {r} via {}", self.ifname));
            match route::add_route6(*r, &self.ifname) {
                Ok(()) => self.added6.push(*r),
                Err(e) => log(format!("WARNING: route {r}: {e}")),
            }
        }
        let all = full && self.added6.len() == Ipv6Net::HALVES.len();
        self.routes6 = routes;
        Ok(all)
    }

    /// Keep the gateway reachable outside the tunnel before everything else goes in.
    fn keep_gateway(&mut self, est: &Established, log: &dyn Fn(String)) -> Result<(), String> {
        let (hop, interface) = match est.gateway {
            IpAddr::V4(g) => {
                let via = route::route_to(g)?;
                let hop = via.gateway.map(|hop| route::add_gateway_route(g, hop));
                (hop, via.interface)
            }
            IpAddr::V6(g) => {
                let via = route::route_to6(g)?;
                let hop = via
                    .gateway
                    .map(|hop| route::add_gateway_route6(g, &via, hop));
                (hop, via.interface)
            }
        };
        match hop {
            // on a directly connected network: that network's own route is more specific than our two halves
            None => log(format!(
                "the gateway {} is on the local network ({interface}), no extra route needed",
                est.gateway
            )),
            Some(Ok(k)) => self.kept.push(k),
            // e.g. left by another VPN client: it does the job, and it isn't ours to remove
            Some(Err(e)) if e.contains("File exists") => log(format!(
                "using the existing route to the gateway {}",
                est.gateway
            )),
            Some(Err(e)) => return Err(e),
        }
        Ok(())
    }
}

impl TunnelDevice for Tunnel {
    fn configure(
        &mut self,
        est: &Established,
        o: &TunnelOpts,
        log: &dyn Fn(String),
    ) -> Result<(), String> {
        route::set_addr(&self.ifname, est.vip, o.mtu)?;
        let mut routes = o
            .routes
            .clone()
            .unwrap_or_else(|| est.gateway_routes().to_vec());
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
        // all IPv4 goes through the tunnel and IPv6 doesn't: block it, or it would bypass the VPN
        if self.full && o.block_ipv6 && !full6 {
            for half in Ipv6Net::HALVES {
                // a half that already goes through the tunnel has its route there
                if self.added6.contains(&half) {
                    continue;
                }
                self.kept.push(route::add_block6(half)?);
            }
        }
        for r in &routes {
            log(format!("route {r} via {}", self.ifname));
            match route::add_route(*r, &self.ifname) {
                Ok(()) => self.added.push(*r),
                Err(e) => log(format!("WARNING: route {r}: {e}")),
            }
        }
        self.routes = routes;
        if o.set_dns {
            // a network without IPv4 (IPv6 only, the gateway behind NAT64): macOS gives programs no IPv4
            // address for a name unless the tunnel is the main IPv4 service, which also takes the network's IPv6
            let lone = !crate::dns::network_has_ipv4();
            let device = self.ifname.to_string();
            let main = (lone && self.full).then_some((device.as_str(), est.vip));
            // a DNS failure leaves a working tunnel: warn, don't fail
            match Resolver::set(&est.dns, self.full, &o.dns_domains, main) {
                Ok(Some(r)) => {
                    log(format!(
                        "DNS: {} for {}",
                        est.dns
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", "),
                        if self.full {
                            "every name".to_owned()
                        } else {
                            o.dns_domains
                                .iter()
                                .map(|d| d.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        }
                    ));
                    self.dns = Some(r);
                    if main.is_some() {
                        log("this network has no IPv4: the tunnel is the system's main IPv4 service".into());
                    } else if lone {
                        log("WARNING: this network has no IPv4, and only part of the traffic goes through \
                             the VPN: macOS gives most programs no IPv4 address for a name, so the VPN's names \
                             don't resolve in them. Addresses work. Sending all traffic through the VPN \
                             avoids it"
                            .into());
                    }
                }
                Ok(None) if est.dns.is_empty() => log("the gateway sent no DNS servers".into()),
                Ok(None) => log(
                    "the VPN's DNS servers aren't used: only part of the traffic goes through the VPN and the \
                     profile names no DNS domains and the gateway sent none"
                        .into(),
                ),
                Err(e) => log(format!("WARNING: the VPN's DNS servers weren't set up: {e}")),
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
        self.dns = None;
        // charon may be gone already, and the device and its routes with it: then there is nothing to remove
        let device = route::exists(&self.ifname);
        while let Some(r) = self.added.pop() {
            if device && let Err(e) = route::del_route(r, &self.ifname) {
                log(format!("cleanup route {r}: {e}"));
            }
        }
        while let Some(r) = self.added6.pop() {
            if device && let Err(e) = route::del_route6(r, &self.ifname) {
                log(format!("cleanup route {r}: {e}"));
            }
        }
        while let Some(k) = self.kept.pop() {
            if let Err(e) = route::del_kept(&k) {
                log(format!("cleanup {k:?}: {e}"));
            }
        }
        route::forget_all();
    }
}
