// SPDX-License-Identifier: GPL-3.0-or-later
//! The tunnel on Windows: the Wintun adapter strongSwan does its own ESP on already has its address (charon
//! sets it); here it gets the MTU, the routes and the DNS rule. The adapter and every route through it disappear
//! with charon; what doesn't is undone here and remembered for `route::purge` and `dns::remove`.
//! IPv4 only so far: the Wintun device takes no IPv6 address yet.

use crate::dns::Rule;
use crate::route::{self, Kept, Luid};
use fgipsec_core::engine::{Established, TunnelDevice, TunnelOpts};
use fgipsec_core::net::{Ipv4Net, Ipv6Net};
use std::net::Ipv4Addr;

pub struct Tunnel {
    luid: Luid,
    kept: Vec<Kept>,
    routes: Vec<Ipv4Net>,
    /// the routes that were added, to remove on `down` while charon still runs
    added: Vec<Ipv4Net>,
    full: bool,
    dns: Option<Rule>,
}

impl Tunnel {
    /// Use the Wintun adapter the engine created.
    pub fn attach(log: &dyn Fn(String)) -> Result<Tunnel, String> {
        let luid = route::adapter().ok_or("the engine's Wintun adapter doesn't exist")?;
        log("using the engine's Wintun adapter".into());
        Ok(Tunnel {
            luid,
            kept: vec![],
            routes: vec![],
            added: vec![],
            full: false,
            dns: None,
        })
    }
}

/// The gateway's address for the route that keeps it outside the tunnel. One reached over IPv6 (NAT64) isn't
/// handled on this system yet: all traffic through the VPN would block or swallow the way to it.
fn gateway4(est: &Established) -> Result<std::net::Ipv4Addr, String> {
    match est.gateway {
        std::net::IpAddr::V4(g) => Ok(g),
        std::net::IpAddr::V6(g) => Err(fgipsec_core::diag(
            "error",
            "this network reaches the gateway over IPv6 only",
            &format!(
                "its address here is {g}; sending all traffic through the VPN isn't supported that way yet"
            ),
            "use a network with IPv4, or a connection that routes only the VPN's networks",
        )),
    }
}

impl TunnelDevice for Tunnel {
    fn configure(
        &mut self,
        est: &Established,
        o: &TunnelOpts,
        log: &dyn Fn(String),
    ) -> Result<(), String> {
        if let Err(e) = route::set_mtu(self.luid, o.mtu) {
            log(format!("WARNING: {e}"));
        }
        let mut routes = o
            .routes
            .clone()
            .unwrap_or_else(|| est.gateway_routes().to_vec());
        self.full = routes.iter().any(|r| r.prefix() == 0);
        if self.full {
            // keep the gateway reachable outside the tunnel before everything else goes in
            self.kept.push(route::add_gateway_route(gateway4(est)?)?);
            routes = Ipv4Net::HALVES.to_vec();
        }
        if est.v6.vip.is_some() {
            log("WARNING: no IPv6 through the VPN on Windows yet".into());
        }
        if self.full && o.block_ipv6 {
            log("WARNING: IPv6 is not blocked on Windows yet; it goes around the VPN".into());
        }
        for r in &routes {
            log(format!("route {r} via the Wintun adapter"));
            match route::add_route(*r, self.luid, Ipv4Addr::UNSPECIFIED) {
                Ok(()) => self.added.push(*r),
                Err(e) => log(format!("WARNING: route {r}: {e}")),
            }
        }
        self.routes = routes;
        if o.set_dns {
            // a DNS failure leaves a working tunnel: warn, don't fail
            match Rule::set(&est.dns, self.full, &o.dns_domains) {
                Ok(Some(r)) => {
                    log(format!(
                        "DNS: {} for {}",
                        est.dns
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", "),
                        crate::dns::namespaces(self.full, &o.dns_domains).join(", ")
                    ));
                    self.dns = Some(r);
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
        &[]
    }

    fn full_tunnel(&self) -> bool {
        self.full
    }

    /// Undo everything, newest first; each step independent.
    fn down(&mut self, log: &dyn Fn(String)) {
        self.dns = None;
        // charon may be gone already, and the adapter and its routes with it: then there is nothing to remove
        let device = route::adapter().is_some();
        while let Some(r) = self.added.pop() {
            if device && let Err(e) = route::del_route(r, self.luid, Ipv4Addr::UNSPECIFIED) {
                log(format!("cleanup route {r}: {e}"));
            }
        }
        while let Some(k) = self.kept.pop() {
            if let Err(e) = route::del_kept(&k) {
                log(format!("cleanup {k:?}: {e}"));
            }
        }
    }
}
