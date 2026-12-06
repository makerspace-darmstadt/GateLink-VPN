// SPDX-License-Identifier: GPL-3.0-or-later
//! The helper on Windows, run by the service as the system: a private strongSwan charon does IKEv2 and ESP on a
//! Wintun adapter it creates and gives it the virtual address; we add the MTU, the routes and the DNS rule.

use crate::session::{self, bdbg, blog, status};
use fgipsec_core::engine::TunnelOpts;
use fgipsec_core::protocol::{BackendEvent, BackendRequest};
use fgipsec_platform_windows::tunnel::Tunnel;
use fgipsec_platform_windows::{dns, route};
use fgipsec_strongswan::StrongswanEngine;
use fgipsec_strongswan::charon::{self, ConnParams};
use std::time::Duration;

pub fn run_privileged(r: &BackendRequest) -> Result<(), String> {
    let binary = charon::charon_binary().ok_or_else(charon::install_hint)?;
    // held until this process exits
    let _lock = charon::lock()?;
    if charon::kill_stale() > 0 {
        blog("stopped a charon left behind by a previous run".into());
    }
    let n = route::purge();
    if n > 0 {
        blog(format!(
            "removed {n} route(s) left behind by a previous run"
        ));
    }
    if dns::remove() {
        blog("removed a DNS rule left behind by a previous run".into());
    }
    // with DNS wanted, our plugin asks the gateway for its servers
    let conf = charon::write_config(&charon::config_for(
        binary,
        u32::from(r.natt_keepalive.get()),
        r.verbose,
        r.set_dns.then_some("fgattr"),
        r.transport,
    ))?;
    status(BackendEvent::IkeStart {
        gateway: r.gateway.clone(),
    });
    let mut params = ConnParams::from_request(r)?;
    // the Wintun device takes no IPv6 address yet
    params.ipv6 = false;
    let mut engine = StrongswanEngine::start(binary, &conf, params, r.set_dns, blog)?;
    let result = tunnel_session(r, &mut engine);
    // the SA was ended over VICI; when charon is gone, Wintun removes the adapter with its address and routes
    engine.stop(Duration::from_secs(5));
    result
}

/// The session on the running charon: its Wintun adapter, then connect, wait and tear down (`session::run`).
fn tunnel_session(r: &BackendRequest, engine: &mut StrongswanEngine) -> Result<(), String> {
    // the adapter has a fixed name: the profile's interface name has no meaning here
    let ifname = engine.tun_name(Duration::from_secs(5))?;
    let opts = TunnelOpts {
        ifname,
        mtu: r.mtu,
        routes: r.routes.overrides(),
        block_ipv6: r.block_ipv6,
        set_dns: r.set_dns,
        dns_servers: r.dns_servers.clone(),
        dns_domains: r.dns_domains.clone(),
        pushed_dns_domains: r.pushed_dns_domains,
    };
    let mut tun = Tunnel::attach(&bdbg)?;
    session::run(engine, &mut tun, &opts, &|| Ok(()))
}
