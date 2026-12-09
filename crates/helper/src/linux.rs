// SPDX-License-Identifier: GPL-3.0-or-later
//! The helper on Linux, run as root by `pkexec <app> --backend`: a private strongSwan charon does IKEv2 and the XFRM
//! SAs; we add the xfrm interface, routes and DNS, then drop to the user + CAP_NET_ADMIN.

use crate::session::{self, bdbg, blog, status};
use gatelinkvpn_core::engine::TunnelOpts;
use gatelinkvpn_core::net::{IfName, Transport};
use gatelinkvpn_core::protocol::{BackendEvent, BackendRequest};
use gatelinkvpn_platform_linux::tunnel::Tunnel;
use gatelinkvpn_platform_linux::{netlink, privdrop, systemd};
use gatelinkvpn_strongswan::StrongswanEngine;
use gatelinkvpn_strongswan::charon::{self, ConnParams};
use std::time::Duration;

pub(crate) fn run_privileged(r: &BackendRequest) -> Result<(), String> {
    let binary = charon::charon_binary().ok_or_else(charon::install_hint)?;
    // held until this process exits, also across the privilege drop
    let _lock = charon::lock()?;
    if charon::kill_stale() > 0 {
        blog("stopped a charon left behind by a previous run".into());
    }
    let n = netlink::purge()?;
    if n > 0 {
        blog(format!("purged {n} stale item(s) from a previous run"));
    }
    // UDP: our xfrm interface under the profile's name. TCP: the TUN device charon creates for its own ESP
    let ifname = match r.transport {
        Transport::Udp => {
            netlink::ensure_free(&r.ifname)?;
            r.ifname.clone()
        }
        Transport::Tcp => charon::next_tun_name()?,
    };
    // before charon starts, so it runs in the scope too
    systemd::guard(&ifname)?;
    // charon asks the gateway for its DNS servers and hands them to the system; with servers of the profile's own
    // it doesn't ask, and the tunnel device gets those instead
    let gateway_dns = r.set_dns && r.dns_servers.is_empty();
    let dns_name = gateway_dns
        .then(|| charon::resolvconf_name(&ifname, charon::resolvconf_target().as_deref()));
    let conf = charon::write_config(&charon::config_for(
        binary,
        u32::from(r.natt_keepalive.get()),
        r.verbose,
        dns_name.as_deref(),
        r.transport,
    ))?;
    status(BackendEvent::IkeStart {
        gateway: r.gateway.clone(),
    });
    let params = ConnParams::from_request(r)?;
    // charon must be started from this (the main) thread: it gets SIGTERM when this thread ends
    let mut engine = StrongswanEngine::start(binary, &conf, params, gateway_dns, blog)?;
    let result = tunnel_session(r, ifname, &mut engine);
    // SIGTERM so charon removes its SAs and policies; the kept CAP_KILL allows this after the privilege drop too
    engine.stop(Duration::from_secs(5));
    result
}

/// The session on the running charon: the tunnel device, then connect, wait and tear down (`session::run`).
fn tunnel_session(
    r: &BackendRequest,
    ifname: IfName,
    engine: &mut StrongswanEngine,
) -> Result<(), String> {
    // the interface exists before IKE, so charon can hand the VPN's DNS servers to resolvconf for it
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
    let mut tun = match r.transport {
        Transport::Udp => Tunnel::create(&opts, &bdbg)?,
        Transport::Tcp => Tunnel::attach(&opts.ifname, &bdbg)?,
    };
    session::run(engine, &mut tun, &opts, &|| {
        privdrop::drop_to(privdrop::pkexec_uid()?)?;
        blog(
            "running as your user now, keeping only the network-admin and kill capabilities".into(),
        );
        Ok(())
    })
}
