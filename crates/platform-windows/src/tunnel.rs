// SPDX-License-Identifier: GPL-3.0-or-later
//! The tunnel on Windows: the Wintun adapter strongSwan does its own ESP on already has its addresses (charon
//! sets them); here it gets the MTU, the routes, the IPv6 block and the DNS rule. The adapter and every route
//! through it disappear with charon; what doesn't is undone here and remembered for `route::purge` and
//! `dns::remove`.

use crate::block::Refuse6;
use crate::dns::Rule;
use crate::route::{self, Kept, Luid};
use fgipsec_core::engine::{Established, TunnelDevice, TunnelOpts};
use fgipsec_core::net::{Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr};

pub struct Tunnel {
    luid: Luid,
    kept: Vec<Kept>,
    routes: Vec<Ipv4Net>,
    routes6: Vec<Ipv6Net>,
    /// the routes that were added, to remove on `down` while charon still runs
    added: Vec<Ipv4Net>,
    /// the same for IPv6: the routes the VPN carries and the ones that block
    added6: Vec<Ipv6Net>,
    full: bool,
    dns: Option<Rule>,
    /// set while IPv6 is blocked: programs get an error at once instead of waiting
    refuse6: Option<Refuse6>,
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
            routes6: vec![],
            added: vec![],
            added6: vec![],
            full: false,
            dns: None,
            refuse6: None,
        })
    }

    /// The IPv6 routes, when the gateway assigned an address (charon has put it on the adapter). Returns whether
    /// all IPv6 goes through the tunnel.
    fn configure6(
        &mut self,
        est: &Established,
        o: &TunnelOpts,
        log: &dyn Fn(String),
    ) -> Result<bool, String> {
        if est.v6.vip.is_none() {
            return Ok(false);
        }
        route::setup6(self.luid, o.mtu)?;
        let mut routes = est.wanted6(o.routes.as_deref());
        let full = routes.iter().any(|r| r.prefix() == 0);
        if full {
            routes = Ipv6Net::HALVES.to_vec();
        }
        let mut added = 0;
        for r in &routes {
            log(format!("route {r} via the Wintun adapter"));
            match route::add_route6(*r, self.luid) {
                Ok(()) => {
                    self.added6.push(*r);
                    added += 1;
                }
                Err(e) => log(format!("WARNING: route {r}: {e}")),
            }
        }
        self.routes6 = routes;
        Ok(full && added == Ipv6Net::HALVES.len())
    }

    /// All IPv4 goes through the tunnel and IPv6 doesn't: send IPv6 into the adapter too, where nothing carries
    /// it, or it would go around the VPN. The routes are the block; the filter on top only makes programs fail
    /// at once instead of waiting for a timeout.
    fn block6(&mut self, log: &dyn Fn(String)) {
        for half in Ipv6Net::HALVES {
            // a half that already goes through the tunnel has its route there
            if self.added6.contains(&half) {
                continue;
            }
            match route::add_route6(half, self.luid) {
                Ok(()) => self.added6.push(half),
                // also when the system has IPv6 turned off: then there is nothing to block
                Err(e) => log(format!(
                    "WARNING: IPv6 ({half}) couldn't be blocked and may go around the VPN: {e}"
                )),
            }
        }
        // only when nothing of IPv6 goes through the tunnel: the filter refuses all of it on the adapter
        if self.routes6.is_empty() && !self.added6.is_empty() {
            match Refuse6::set(self.luid) {
                Ok(r) => {
                    log("IPv6 is blocked while the VPN is up".into());
                    self.refuse6 = Some(r);
                }
                Err(e) => log(format!(
                    "IPv6 is blocked, but programs that try it will wait for a timeout: {e}"
                )),
            }
        }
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
        // what would take the gateway's own address into the tunnel, or block it: all IPv4 for an IPv4 gateway;
        // for one reached over IPv6 (NAT64) the IPv6 routes, and the IPv6 block that comes with all IPv4
        let covered = match est.gateway {
            IpAddr::V4(_) => self.full,
            IpAddr::V6(_) => self.full || est.v6.vip.is_some(),
        };
        if covered {
            // keep the gateway reachable outside the tunnel before everything else goes in
            self.kept.push(route::add_gateway_route(est.gateway)?);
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
        if self.full && o.block_ipv6 && !full6 {
            self.block6(log);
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
        &self.routes6
    }

    fn full_tunnel(&self) -> bool {
        self.full
    }

    /// Undo everything, newest first; each step independent.
    fn down(&mut self, log: &dyn Fn(String)) {
        self.dns = None;
        self.refuse6 = None;
        // charon may be gone already, and the adapter and its routes with it: then there is nothing to remove
        let device = route::adapter().is_some();
        while let Some(r) = self.added.pop() {
            if device && let Err(e) = route::del_route(r, self.luid, Ipv4Addr::UNSPECIFIED) {
                log(format!("cleanup route {r}: {e}"));
            }
        }
        while let Some(r) = self.added6.pop() {
            if device && let Err(e) = route::del_route6(r, self.luid) {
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
