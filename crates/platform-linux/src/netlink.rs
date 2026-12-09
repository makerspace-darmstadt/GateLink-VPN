// SPDX-License-Identifier: GPL-3.0-or-later
//! Kernel network setup over netlink (rtnetlink, smol socket): the xfrm interface, its address, routes and the IPv6
//! block. Every function takes typed values only and runs one blocking request; no commands, no text parsing.

use futures_util::{
    TryStreamExt,
    future::{Either, select},
    pin_mut,
};
use gatelinkvpn_core::net::{IfName, Ipv4Net, Ipv6Net, Mtu};
use netlink_packet_route::link::{
    InfoData, InfoKind, InfoXfrm, LinkAttribute, LinkInfo, LinkMessage,
};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_sys::SmolSocket;
use rtnetlink::{Handle, LinkUnspec, LinkXfrm, RouteMessageBuilder};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;

/// Routes we add carry this protocol number, so they can always be found again (also after a crash).
pub const RT_PROTO: u8 = 233;
pub use gatelinkvpn_core::engine::IF_ID;

/// A kernel interface index. Only this module makes one, from a lookup or from a link it just created, so it named a
/// real interface when it was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IfIndex(NonZeroU32);

impl IfIndex {
    fn from_kernel(i: u32) -> Result<Self, String> {
        NonZeroU32::new(i)
            .map(Self)
            .ok_or_else(|| "the kernel reported interface index 0".to_string())
    }
    pub fn get(self) -> u32 {
        self.0.get()
    }
}

/// Run `f` with a fresh netlink handle, driving the connection on this thread until `f` finishes.
fn with_handle<T>(f: impl AsyncFnOnce(Handle) -> Result<T, rtnetlink::Error>) -> Result<T, String> {
    let (conn, handle, _) = rtnetlink::new_connection_with_socket::<SmolSocket>()
        .map_err(|e| format!("netlink: {e}"))?;
    async_io::block_on(async {
        let op = f(handle);
        pin_mut!(conn, op);
        match select(op, conn).await {
            Either::Left((r, _)) => r.map_err(|e| e.to_string()),
            Either::Right(_) => Err("netlink connection closed".into()),
        }
    })
}

fn get_link(name: &IfName) -> Result<Option<LinkMessage>, String> {
    with_handle(async |h| {
        let mut links = h.link().get().match_name(name.to_string()).execute();
        match links.try_next().await {
            Ok(l) => Ok(l),
            // ENODEV: no such interface
            Err(rtnetlink::Error::NetlinkError(e)) if e.raw_code() == -libc::ENODEV => Ok(None),
            Err(e) => Err(e),
        }
    })
}

/// Whether `l` is an xfrm interface bound to our `IF_ID`, i.e. one we created.
fn is_ours(l: &LinkMessage) -> bool {
    l.attributes.iter().any(|a| match a {
        LinkAttribute::LinkInfo(info) => {
            info.contains(&LinkInfo::Kind(InfoKind::Xfrm))
                && info
                    .iter()
                    .any(|i| matches!(i, LinkInfo::Data(InfoData::Xfrm(d)) if d.contains(&InfoXfrm::IfId(IF_ID))))
        }
        _ => false,
    })
}

/// Index of the interface `name`, or None if it doesn't exist.
pub fn link_index(name: &IfName) -> Result<Option<IfIndex>, String> {
    get_link(name)?
        .map(|l| IfIndex::from_kernel(l.header.index))
        .transpose()
}

/// Create the xfrm interface `name` bound to `IF_ID`; returns its index.
pub fn add_xfrm_link(name: &IfName) -> Result<IfIndex, String> {
    with_handle(async |h| {
        h.link()
            .add(LinkXfrm::new(&name.to_string(), 0, IF_ID).build())
            .execute()
            .await
    })?;
    link_index(name)?.ok_or_else(|| format!("interface {name} vanished right after creating it"))
}

/// Set MTU and bring the interface up.
pub fn link_up(index: IfIndex, mtu: Mtu) -> Result<(), String> {
    with_handle(async |h| {
        h.link()
            .set(
                LinkUnspec::new_with_index(index.get())
                    .mtu(u16::from(mtu).into())
                    .up()
                    .build(),
            )
            .execute()
            .await
    })
}

/// Delete interface `index` (also drops its addresses and routes, and resolved's per-link DNS).
pub fn del_link(index: IfIndex) -> Result<(), String> {
    with_handle(async |h| h.link().del(index.get()).execute().await)
}

/// Add `addr/32` to interface `index`.
pub fn add_addr(index: IfIndex, addr: Ipv4Addr) -> Result<(), String> {
    with_handle(async |h| {
        h.address()
            .add(index.get(), addr.into(), 32)
            .execute()
            .await
    })
}

/// Add `addr/128` to interface `index`.
pub fn add_addr6(index: IfIndex, addr: Ipv6Addr) -> Result<(), String> {
    with_handle(async |h| {
        h.address()
            .add(index.get(), addr.into(), 128)
            .execute()
            .await
    })
}

fn v6_route(net: Ipv6Net) -> RouteMessageBuilder<Ipv6Addr> {
    RouteMessageBuilder::<Ipv6Addr>::new()
        .destination_prefix(net.addr(), net.prefix())
        .protocol(RouteProtocol::Other(RT_PROTO))
}

/// Route the IPv6 network `net` through interface `index`.
pub fn add_route6(net: Ipv6Net, index: IfIndex) -> Result<(), String> {
    let m = v6_route(net).output_interface(index.get()).build();
    with_handle(async |h| h.route().add(m).execute().await)
}

/// Delete our IPv6 route to `net` on interface `index`.
pub fn del_route6(net: Ipv6Net, index: IfIndex) -> Result<(), String> {
    let m = v6_route(net).output_interface(index.get()).build();
    with_handle(async |h| h.route().del(m).execute().await)
}

fn v4_route(net: Ipv4Net) -> RouteMessageBuilder<Ipv4Addr> {
    RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(net.addr(), net.prefix())
        .protocol(RouteProtocol::Other(RT_PROTO))
}

/// Route `net` through interface `index`, with `src` as preferred source address.
pub fn add_route(net: Ipv4Net, index: IfIndex, src: Option<Ipv4Addr>) -> Result<(), String> {
    let mut b = v4_route(net)
        .output_interface(index.get())
        .scope(RouteScope::Link);
    if let Some(s) = src {
        b = b.pref_source(s);
    }
    with_handle(async |h| h.route().add(b.build()).execute().await)
}

/// Route `net` via `gateway` on interface `index` (the host route that keeps the VPN gateway reachable outside the
/// tunnel in full-tunnel mode). An existing route to `net` (e.g. left by another VPN client) is fine: returns false
/// and leaves it alone.
pub fn add_route_via(
    net: Ipv4Net,
    gateway: Option<Ipv4Addr>,
    index: IfIndex,
) -> Result<bool, String> {
    let mut b = v4_route(net).output_interface(index.get());
    match gateway {
        Some(g) => b = b.gateway(g),
        None => b = b.scope(RouteScope::Link),
    }
    with_handle(async |h| match h.route().add(b.build()).execute().await {
        Ok(()) => Ok(true),
        Err(rtnetlink::Error::NetlinkError(e)) if e.raw_code() == -libc::EEXIST => Ok(false),
        Err(e) => Err(e),
    })
}

/// Delete our route to `net` (any scope, like `ip route del`).
pub fn del_route(net: Ipv4Net) -> Result<(), String> {
    with_handle(async |h| {
        h.route()
            .del(v4_route(net).scope(RouteScope::NoWhere).build())
            .execute()
            .await
    })
}

/// How the kernel currently reaches `dst`: (gateway, interface index). Used before going full tunnel.
pub fn route_to(dst: Ipv4Addr) -> Result<(Option<Ipv4Addr>, IfIndex), String> {
    let msg = RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(dst, 32)
        .build();
    let r = with_handle(async |h| h.route().get(msg).execute().try_next().await)?
        .ok_or_else(|| format!("no route to {dst}"))?;
    let mut gw = None;
    let mut oif = None;
    for a in &r.attributes {
        match a {
            RouteAttribute::Gateway(RouteAddress::Inet(g)) => gw = Some(*g),
            RouteAttribute::Oif(i) => oif = Some(*i),
            _ => {}
        }
    }
    let oif = oif.ok_or_else(|| format!("route to {dst} has no output interface"))?;
    Ok((gw, IfIndex::from_kernel(oif)?))
}

/// `route_to` for an IPv6 address. The next hop is usually link-local and means nothing without the interface.
pub fn route_to6(dst: Ipv6Addr) -> Result<(Option<Ipv6Addr>, IfIndex), String> {
    let msg = RouteMessageBuilder::<Ipv6Addr>::new()
        .destination_prefix(dst, 128)
        .build();
    let r = with_handle(async |h| h.route().get(msg).execute().try_next().await)
        .map_err(|e| format!("no route to {dst}: {e}"))?
        .ok_or_else(|| format!("no route to {dst}"))?;
    let mut gw = None;
    let mut oif = None;
    for a in &r.attributes {
        match a {
            RouteAttribute::Gateway(RouteAddress::Inet6(g)) => gw = Some(*g),
            RouteAttribute::Oif(i) => oif = Some(*i),
            _ => {}
        }
    }
    let oif = oif.ok_or_else(|| format!("route to {dst} has no output interface"))?;
    Ok((gw, IfIndex::from_kernel(oif)?))
}

/// `add_route_via` for IPv6: the host route to a gateway that is reached over IPv6 (NAT64).
pub fn add_route_via6(
    net: Ipv6Net,
    gateway: Option<Ipv6Addr>,
    index: IfIndex,
) -> Result<bool, String> {
    let mut b = v6_route(net).output_interface(index.get());
    if let Some(g) = gateway {
        b = b.gateway(g);
    }
    with_handle(async |h| match h.route().add(b.build()).execute().await {
        Ok(()) => Ok(true),
        Err(rtnetlink::Error::NetlinkError(e)) if e.raw_code() == -libc::EEXIST => Ok(false),
        Err(e) => Err(e),
    })
}

/// The IPv4 address of interface `name` and the IPv4 networks routed through it (main table), for an interface another
/// program set up. Needs no privileges.
pub fn ipv4_of(name: &IfName) -> Result<(Option<Ipv4Addr>, Vec<Ipv4Net>), String> {
    use netlink_packet_route::address::{AddressAttribute, AddressMessage};
    let index = link_index(name)?.ok_or_else(|| format!("interface {name} doesn't exist"))?;
    let addrs: Vec<AddressMessage> = with_handle(async |h| {
        h.address()
            .get()
            .set_link_index_filter(index.get())
            .execute()
            .try_collect()
            .await
    })?;
    let ip = addrs
        .iter()
        .flat_map(|a| &a.attributes)
        .find_map(|a| match a {
            AddressAttribute::Local(std::net::IpAddr::V4(ip)) => Some(*ip),
            _ => None,
        });
    let msg = RouteMessageBuilder::<Ipv4Addr>::new().build();
    let all: Vec<RouteMessage> =
        with_handle(async |h| h.route().get(msg).execute().try_collect().await)?;
    let mut routes = Vec::new();
    for r in all.iter().filter(|r| r.header.table == libc::RT_TABLE_MAIN) {
        let mut dst = Ipv4Addr::UNSPECIFIED;
        let mut through = false;
        for a in &r.attributes {
            match a {
                RouteAttribute::Destination(RouteAddress::Inet(d)) => dst = *d,
                RouteAttribute::Oif(i) => through = *i == index.get(),
                _ => {}
            }
        }
        if through && let Ok(n) = Ipv4Net::new(dst, r.header.destination_prefix_length) {
            routes.push(n);
        }
    }
    Ok((ip, routes))
}

/// The two halves of IPv6 the block makes unreachable: `::/1` and `8000::/1`.
const V6_HALVES: [Ipv6Addr; 2] = [
    Ipv6Addr::UNSPECIFIED,
    Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0),
];

fn v6_unreachable(dst: Ipv6Addr) -> RouteMessage {
    RouteMessageBuilder::<Ipv6Addr>::new()
        .destination_prefix(dst, 1)
        .kind(RouteType::Unreachable)
        .priority(1)
        .protocol(RouteProtocol::Other(RT_PROTO))
        .build()
}

/// Block IPv6 while all IPv4 goes through the tunnel: unreachable `::/1` and `8000::/1`, metric 1.
pub fn add_ipv6_block() -> Result<(), String> {
    for dst in V6_HALVES {
        with_handle(async |h| h.route().add(v6_unreachable(dst)).execute().await)?;
    }
    Ok(())
}

pub fn del_ipv6_block() -> Result<(), String> {
    let mut first_err = Ok(());
    for dst in V6_HALVES {
        let r = with_handle(async |h| h.route().del(v6_unreachable(dst)).execute().await);
        if first_err.is_ok() {
            first_err = r;
        }
    }
    first_err
}

/// All routes (IPv4 and IPv6) tagged with `RT_PROTO`.
fn our_routes() -> Result<Vec<RouteMessage>, String> {
    let mut out = Vec::new();
    for v6 in [false, true] {
        let msg = if v6 {
            RouteMessageBuilder::<Ipv6Addr>::new().build()
        } else {
            RouteMessageBuilder::<Ipv4Addr>::new().build()
        };
        let all: Vec<RouteMessage> =
            with_handle(async |h| h.route().get(msg).execute().try_collect().await)?;
        out.extend(
            all.into_iter()
                .filter(|r| r.header.protocol == RouteProtocol::Other(RT_PROTO)),
        );
    }
    Ok(out)
}

/// Remove leftovers of a session that died without cleanup: routes tagged `RT_PROTO` and every xfrm interface bound
/// to `IF_ID`, whatever its name. Returns the number of items removed.
pub fn purge() -> Result<usize, String> {
    let mut n = 0;
    for r in our_routes()? {
        // a route can already be gone with its interface; that's fine
        if with_handle(async |h| h.route().del(r).execute().await).is_ok() {
            n += 1;
        }
    }
    let links: Vec<LinkMessage> =
        with_handle(async |h| h.link().get().execute().try_collect().await)?;
    for l in links.iter().filter(|l| is_ours(l)) {
        // one that's gone since the dump is fine too; one in the way of this session `ensure_free` reports
        if del_link(IfIndex::from_kernel(l.header.index)?).is_ok() {
            n += 1;
        }
    }
    Ok(n)
}

/// Refuse an interface name someone else already uses: we never delete or take over another program's interface (a
/// profile could name docker0 or wg0). Run after `purge`, which removes our own.
pub fn ensure_free(name: &IfName) -> Result<(), String> {
    match get_link(name)? {
        Some(_) => Err(format!(
            "interface {name} exists and isn't an GateLink VPN interface (xfrm, if_id {IF_ID:#x}); choose another interface name"
        )),
        None => Ok(()),
    }
}

/// A route someone else added (no `RT_PROTO` tag), for the kernel tests.
#[cfg(test)]
pub fn add_foreign_route_for_tests(
    net: Ipv4Net,
    gateway: Ipv4Addr,
    index: IfIndex,
) -> Result<(), String> {
    let msg = RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(net.addr(), net.prefix())
        .gateway(gateway)
        .output_interface(index.get())
        .build();
    with_handle(async |h| h.route().add(msg).execute().await)
}

/// A dummy "uplink" with an address, for the kernel tests.
#[cfg(test)]
pub fn add_dummy_for_tests(
    name: &IfName,
    addr: impl Into<std::net::IpAddr>,
    prefix: u8,
) -> Result<(), String> {
    let addr = addr.into();
    with_handle(async |h| {
        h.link()
            .add(rtnetlink::LinkDummy::new(&name.to_string()).build())
            .execute()
            .await
    })?;
    let i = link_index(name)?.ok_or("dummy interface missing")?;
    link_up(i, Mtu::try_from(1500).expect("in range"))?;
    // the kernel adds its own link route for the prefix
    with_handle(async |h| h.address().add(i.get(), addr, prefix).execute().await)
}

#[cfg(test)]
mod tests {
    //! Real kernel tests. They need CAP_NET_ADMIN in a throwaway network namespace, so they're ignored by default;
    //! run them with `scripts/netns-test.sh`.
    use super::*;

    fn ifn() -> IfName {
        "gatelinkvpntest0".parse().unwrap()
    }

    #[test]
    #[ignore]
    fn xfrm_link_address_routes_and_purge() {
        let i = add_xfrm_link(&ifn()).unwrap();
        assert_eq!(link_index(&ifn()).unwrap(), Some(i));
        link_up(i, Mtu::try_from(1400).unwrap()).unwrap();
        add_addr(i, Ipv4Addr::new(10, 98, 0, 2)).unwrap();
        add_route(
            "10.10.0.0/16".parse().unwrap(),
            i,
            Some(Ipv4Addr::new(10, 98, 0, 2)),
        )
        .unwrap();
        add_ipv6_block().unwrap();
        assert_eq!(our_routes().unwrap().len(), 3);
        del_route("10.10.0.0/16".parse().unwrap()).unwrap();
        assert_eq!(our_routes().unwrap().len(), 2);
        assert_eq!(purge().unwrap(), 3, "two IPv6 routes + the interface");
        assert_eq!(link_index(&ifn()).unwrap(), None);
        assert!(our_routes().unwrap().is_empty());
        assert_eq!(purge().unwrap(), 0, "purge is idempotent");
    }

    #[test]
    #[ignore]
    fn purge_finds_our_interface_under_any_name() {
        // the cleanup after a crash doesn't know which name the profile used
        let n: IfName = "otherarch0".parse().unwrap();
        add_xfrm_link(&n).unwrap();
        assert_eq!(purge().unwrap(), 1);
        assert_eq!(link_index(&n).unwrap(), None);
    }

    #[test]
    #[ignore]
    fn a_foreign_interface_with_our_name_is_refused_and_left_alone() {
        // e.g. a shared profile with ifname = "docker0": must not delete someone else's interface as root
        let n = ifn();
        add_dummy_for_tests(&n, Ipv4Addr::new(192, 0, 2, 10), 24).unwrap();
        assert_eq!(purge().unwrap(), 0, "only ours are purged");
        let e = ensure_free(&n).unwrap_err();
        assert!(e.contains("isn't an GateLink VPN interface"), "{e}");
        assert!(link_index(&n).unwrap().is_some(), "left alone");
        assert!(add_xfrm_link(&n).is_err(), "and not taken over either");
    }

    #[test]
    #[ignore]
    fn route_to_finds_the_path_and_host_route_goes_via_it() {
        // a dummy uplink with a default route, like a real machine
        let up: IfName = "gatelinkvpnup0".parse().unwrap();
        add_dummy_for_tests(&up, Ipv4Addr::new(192, 0, 2, 10), 24).unwrap();
        let ui = link_index(&up).unwrap().unwrap();
        add_route_via(
            "0.0.0.0/0".parse().unwrap(),
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            ui,
        )
        .unwrap();
        let (gw, oif) = route_to(Ipv4Addr::new(198, 51, 100, 7)).unwrap();
        assert_eq!((gw, oif), (Some(Ipv4Addr::new(192, 0, 2, 1)), ui));
        add_route_via("198.51.100.7/32".parse().unwrap(), gw, oif).unwrap();
        assert_eq!(purge().unwrap(), 2, "our default + host route");
        del_link(ui).unwrap();
    }

    #[test]
    #[ignore]
    fn route_to6_finds_the_path_and_host_route_goes_via_it() {
        // an uplink without IPv4: a default route to the router's link-local address, as a router advertisement
        // sets it up
        let up: IfName = "gatelinkvpnup0".parse().unwrap();
        add_dummy_for_tests(&up, "2001:db8:1::10".parse::<Ipv6Addr>().unwrap(), 64).unwrap();
        let ui = link_index(&up).unwrap().unwrap();
        let router: Ipv6Addr = "fe80::1".parse().unwrap();
        add_route_via6("::/0".parse().unwrap(), Some(router), ui).unwrap();
        let gateway: Ipv6Addr = "64:ff9b::c633:6407".parse().unwrap();
        let (gw, oif) = route_to6(gateway).unwrap();
        assert_eq!((gw, oif), (Some(router), ui));
        let host = Ipv6Net::truncated(gateway, 128).unwrap();
        assert!(add_route_via6(host, gw, oif).unwrap());
        // the host route is more specific than the block
        add_ipv6_block().unwrap();
        assert_eq!(route_to6(gateway).unwrap(), (Some(router), ui));
        assert!(route_to6("2001:db8:2::1".parse().unwrap()).is_err());
        del_route6(host, ui).unwrap();
        assert!(route_to6(gateway).is_err(), "the block covers it now");
        assert_eq!(purge().unwrap(), 3, "our default + the block");
        del_link(ui).unwrap();
    }
}
