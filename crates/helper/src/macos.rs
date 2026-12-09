// SPDX-License-Identifier: GPL-3.0-or-later
//! The helper on macOS, run as root: a private strongSwan charon does IKEv2 and ESP on a utun device it creates;
//! we give that device its address and routes and set up DNS. It stays root: routes are removed at the end.

use crate::session::{self, bdbg, blog, status};
use gatelinkvpn_core::engine::TunnelOpts;
use gatelinkvpn_core::protocol::{BackendEvent, BackendRequest};
use gatelinkvpn_platform_macos::route;
use gatelinkvpn_platform_macos::tunnel::Tunnel;
use gatelinkvpn_strongswan::StrongswanEngine;
use gatelinkvpn_strongswan::charon::{self, ConnParams};
use std::time::Duration;

pub(crate) fn run_privileged(r: &BackendRequest) -> Result<(), String> {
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
    let params = ConnParams::from_request(r)?;
    let mut engine = StrongswanEngine::start(binary, &conf, params, r.set_dns, blog)?;
    let result = tunnel_session(r, &mut engine);
    // SIGTERM: charon removes its SAs and its utun device
    engine.stop(Duration::from_secs(5));
    result
}

/// The session on the running charon: its utun device, then connect, wait and tear down (`session::run`).
fn tunnel_session(r: &BackendRequest, engine: &mut StrongswanEngine) -> Result<(), String> {
    // macOS numbers utun devices itself: the profile's interface name has no meaning here
    let ifname = engine.tun_name(Duration::from_secs(5))?;
    let opts = TunnelOpts {
        ifname,
        mtu: r.mtu,
        routes: r.routes.overrides(),
        routes6: r.routes.overrides6(),
        block_ipv6: r.block_ipv6,
        set_dns: r.set_dns,
        dns_servers: r.dns_servers.clone(),
        dns_domains: r.dns_domains.clone(),
        pushed_dns_domains: r.pushed_dns_domains,
    };
    let mut tun = Tunnel::attach(&opts.ifname, &bdbg)?;
    session::run(engine, &mut tun, &opts, &|| Ok(()))
}
