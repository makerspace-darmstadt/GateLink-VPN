// SPDX-License-Identifier: GPL-3.0-or-later
//! Addresses and routes with the system's own `ifconfig` and `route`: fixed program paths, an empty environment,
//! and arguments made from typed values only (interface names, addresses, networks), never from free text.
//!
//! Routes through the tunnel device disappear with it. The two kinds that don't (the route that keeps the gateway
//! outside the tunnel, and the IPv6 block) are written to a file before they are added, so `purge` can remove them
//! after a crash.

use gatelinkvpn_core::net::{IfName, Ipv4Net, Ipv6Net, Mtu};
use gatelinkvpn_strongswan::charon::RUN_DIR;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const IFCONFIG: &str = "/sbin/ifconfig";
const ROUTE: &str = "/sbin/route";

/// A route that outlives the tunnel device.
#[derive(Debug, Clone, PartialEq)]
pub enum Kept {
    /// the gateway's address, outside the tunnel
    Gateway(Ipv4Addr),
    /// the same where the gateway is reached over IPv6 (NAT64)
    Gateway6(Ipv6Addr),
    /// half of the IPv6 address space, rejected
    Block6(Ipv6Net),
}

impl Kept {
    fn line(&self) -> String {
        match self {
            Kept::Gateway(a) => format!("gateway {a}"),
            Kept::Gateway6(a) => format!("gateway6 {a}"),
            Kept::Block6(n) => format!("block6 {n}"),
        }
    }

    fn parse(line: &str) -> Option<Kept> {
        match line.split_once(' ')? {
            ("gateway", a) => a.parse().ok().map(Kept::Gateway),
            ("gateway6", a) => a.parse().ok().map(Kept::Gateway6),
            ("block6", n) => n.parse().ok().map(Kept::Block6),
            _ => None,
        }
    }

    fn delete_args(&self) -> Vec<String> {
        match self {
            Kept::Gateway(a) => args(&["-n", "delete", "-inet", "-host", &a.to_string()]),
            Kept::Gateway6(a) => args(&["-n", "delete", "-inet6", "-host", &a.to_string()]),
            Kept::Block6(n) => args(&["-n", "delete", "-inet6", "-net", &n.to_string(), "::1"]),
        }
    }
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

/// Run `program`; its output on success. Both tools report some failures only on stderr, so anything there counts.
fn run(program: &str, args: &[String]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    let err = String::from_utf8_lossy(&out.stderr);
    if out.status.success() && err.trim().is_empty() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let said = if err.trim().is_empty() {
            String::from_utf8_lossy(&out.stdout)
        } else {
            err
        };
        Err(format!(
            "{program} {}: {}",
            args.join(" "),
            said.trim().replace('\n', "; ")
        ))
    }
}

pub fn exists(ifname: &IfName) -> bool {
    run(IFCONFIG, &args(&[&ifname.to_string()])).is_ok()
}

fn addr_args(ifname: &IfName, vip: Ipv4Addr, mtu: Mtu) -> Vec<String> {
    let vip = vip.to_string();
    // a point-to-point device: the peer address is our own, routes say what goes through it
    args(&[
        &ifname.to_string(),
        "inet",
        &vip,
        &vip,
        "netmask",
        "255.255.255.255",
        "mtu",
        &u16::from(mtu).to_string(),
        "up",
    ])
}

/// The tunnel address, the MTU, and the device up.
pub fn set_addr(ifname: &IfName, vip: Ipv4Addr, mtu: Mtu) -> Result<(), String> {
    run(IFCONFIG, &addr_args(ifname, vip, mtu)).map(drop)
}

pub fn set_addr6(ifname: &IfName, vip: Ipv6Addr) -> Result<(), String> {
    run(
        IFCONFIG,
        &args(&[
            &ifname.to_string(),
            "inet6",
            &vip.to_string(),
            "prefixlen",
            "128",
        ]),
    )
    .map(drop)
}

fn route_args(verb: &str, net: Ipv4Net, ifname: &IfName) -> Vec<String> {
    args(&[
        "-n",
        verb,
        "-inet",
        "-net",
        &net.to_string(),
        "-interface",
        &ifname.to_string(),
    ])
}

fn route6_args(verb: &str, net: Ipv6Net, ifname: &IfName) -> Vec<String> {
    args(&[
        "-n",
        verb,
        "-inet6",
        "-net",
        &net.to_string(),
        "-interface",
        &ifname.to_string(),
    ])
}

pub fn add_route(net: Ipv4Net, ifname: &IfName) -> Result<(), String> {
    run(ROUTE, &route_args("add", net, ifname)).map(drop)
}

pub fn del_route(net: Ipv4Net, ifname: &IfName) -> Result<(), String> {
    run(ROUTE, &route_args("delete", net, ifname)).map(drop)
}

pub fn add_route6(net: Ipv6Net, ifname: &IfName) -> Result<(), String> {
    run(ROUTE, &route6_args("add", net, ifname)).map(drop)
}

pub fn del_route6(net: Ipv6Net, ifname: &IfName) -> Result<(), String> {
    run(ROUTE, &route6_args("delete", net, ifname)).map(drop)
}

/// How the system reaches an address now: the next hop (None when it is on a directly connected network) and the
/// interface.
#[derive(Debug, PartialEq)]
pub struct Via {
    pub gateway: Option<Ipv4Addr>,
    pub interface: IfName,
}

/// `route -n get` output: "    gateway: 192.168.178.1" and "  interface: en0".
fn parse_get(out: &str) -> Option<Via> {
    let field = |name: &str| {
        out.lines()
            .filter_map(|l| l.trim().split_once(": "))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.trim())
    };
    Some(Via {
        // an on-link destination has no gateway line, or names the interface ("link#12") there
        gateway: field("gateway").and_then(|g| g.parse().ok()),
        interface: field("interface")?.parse().ok()?,
    })
}

pub fn route_to(addr: Ipv4Addr) -> Result<Via, String> {
    let a = args(&["-n", "get", "-inet", &addr.to_string()]);
    let out = run(ROUTE, &a)?;
    parse_get(&out).ok_or_else(|| format!("no route to {addr}"))
}

/// The same for an IPv6 address. A link-local next hop comes with its interface ("fe80::1%en0").
#[derive(Debug, PartialEq)]
pub struct Via6 {
    pub gateway: Option<Ipv6Addr>,
    pub interface: IfName,
}

fn parse_get6(out: &str) -> Option<Via6> {
    let field = |name: &str| {
        out.lines()
            .filter_map(|l| l.trim().split_once(": "))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.trim())
    };
    Some(Via6 {
        gateway: field("gateway")
            .map(|g| g.split_once('%').map_or(g, |(a, _)| a))
            .and_then(|g| g.parse().ok()),
        interface: field("interface")?.parse().ok()?,
    })
}

pub fn route_to6(addr: Ipv6Addr) -> Result<Via6, String> {
    let a = args(&["-n", "get", "-inet6", &addr.to_string()]);
    let out = run(ROUTE, &a)?;
    parse_get6(&out).ok_or_else(|| format!("no route to {addr}"))
}

/// The next hop as `route` takes it: a link-local address needs its interface.
fn hop6(via: &Via6, hop: Ipv6Addr) -> String {
    if hop.segments()[0] & 0xffc0 == 0xfe80 {
        format!("{hop}%{}", via.interface)
    } else {
        hop.to_string()
    }
}

/// Keep `gateway` reachable through `hop` while IPv6 goes through the tunnel or is blocked.
pub fn add_gateway_route6(gateway: Ipv6Addr, via: &Via6, hop: Ipv6Addr) -> Result<Kept, String> {
    let k = Kept::Gateway6(gateway);
    remember(&k)?;
    run(
        ROUTE,
        &args(&[
            "-n",
            "add",
            "-inet6",
            "-host",
            &gateway.to_string(),
            &hop6(via, hop),
        ]),
    )?;
    Ok(k)
}

fn undo_path() -> PathBuf {
    Path::new(RUN_DIR).join("routes")
}

fn remember(k: &Kept) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = undo_path();
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    writeln!(f, "{}", k.line()).map_err(|e| format!("{}: {e}", path.display()))
}

/// Keep `gateway` reachable through `via` (a next hop) while everything else goes through the tunnel.
pub fn add_gateway_route(gateway: Ipv4Addr, via: Ipv4Addr) -> Result<Kept, String> {
    let k = Kept::Gateway(gateway);
    remember(&k)?;
    run(
        ROUTE,
        &args(&[
            "-n",
            "add",
            "-inet",
            "-host",
            &gateway.to_string(),
            &via.to_string(),
        ]),
    )?;
    Ok(k)
}

/// Reject IPv6 to `half` (one of `Ipv6Net::HALVES`). Networks with a route of their own, such as the local
/// network, are more specific and stay reachable; the default route is less specific and loses.
pub fn add_block6(half: Ipv6Net) -> Result<Kept, String> {
    let k = Kept::Block6(half);
    remember(&k)?;
    run(
        ROUTE,
        &args(&[
            "-n",
            "add",
            "-inet6",
            "-net",
            &half.to_string(),
            "::1",
            "-reject",
        ]),
    )?;
    Ok(k)
}

pub fn del_kept(k: &Kept) -> Result<(), String> {
    run(ROUTE, &k.delete_args()).map(drop)
}

/// A session that ended in order has nothing left to remember.
pub fn forget_all() {
    let _ = std::fs::remove_file(undo_path());
}

/// Remove what a crashed session left behind. Returns how many routes were removed. Lines that aren't ours are
/// skipped: the file is in a directory only root writes, but nothing in it is ever run as text.
pub fn purge() -> usize {
    let Ok(text) = std::fs::read_to_string(undo_path()) else {
        return 0;
    };
    let n = text
        .lines()
        .filter_map(Kept::parse)
        .filter(|k| del_kept(k).is_ok())
        .count();
    forget_all();
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ifn() -> IfName {
        "utun7".parse().unwrap()
    }

    #[test]
    fn the_address_is_point_to_point_with_itself() {
        let a = addr_args(
            &ifn(),
            Ipv4Addr::new(10, 212, 134, 10),
            Mtu::try_from(1400).unwrap(),
        );
        assert_eq!(
            a.join(" "),
            "utun7 inet 10.212.134.10 10.212.134.10 netmask 255.255.255.255 mtu 1400 up"
        );
    }

    #[test]
    fn routes_name_the_network_and_the_device() {
        let net: Ipv4Net = "192.168.179.0/24".parse().unwrap();
        assert_eq!(
            route_args("add", net, &ifn()).join(" "),
            "-n add -inet -net 192.168.179.0/24 -interface utun7"
        );
        assert_eq!(
            route_args("add", Ipv4Net::HALVES[1], &ifn()).join(" "),
            "-n add -inet -net 128.0.0.0/1 -interface utun7"
        );
        let net6: Ipv6Net = "fd00:179::/64".parse().unwrap();
        assert_eq!(
            route6_args("delete", net6, &ifn()).join(" "),
            "-n delete -inet6 -net fd00:179::/64 -interface utun7"
        );
    }

    #[test]
    fn reads_next_hop_and_interface_from_route_get() {
        let out = "   route to: 198.51.100.7\ndestination: default\n       mask: default\n    gateway: 192.168.178.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n";
        assert_eq!(
            parse_get(out),
            Some(Via {
                gateway: Some(Ipv4Addr::new(192, 168, 178, 1)),
                interface: "en0".parse().unwrap()
            })
        );
        let onlink = "   route to: 192.168.178.20\ndestination: 192.168.178.20\n  interface: en0\n      flags: <UP,HOST,DONE,LLINFO,WASCLONED,IFSCOPE,IFREF>\n";
        assert_eq!(parse_get(onlink).unwrap().gateway, None);
        let nat64 = "   route to: 64:ff9b::c000:201\ndestination: default\n    gateway: fe80::1%en0\n  interface: en0\n";
        let via = parse_get6(nat64).unwrap();
        assert_eq!(via.gateway, Some("fe80::1".parse().unwrap()));
        assert_eq!(hop6(&via, via.gateway.unwrap()), "fe80::1%en0");
        assert_eq!(hop6(&via, "2001:db8::1".parse().unwrap()), "2001:db8::1");
        let linkgw = "destination: 192.168.178.0\n    gateway: link#12\n  interface: en0\n";
        assert_eq!(parse_get(linkgw).unwrap().gateway, None);
        assert_eq!(
            parse_get("route: writing to routing socket: not in table\n"),
            None
        );
    }

    #[test]
    fn kept_routes_survive_the_undo_file_and_nothing_else_does() {
        let g = Kept::Gateway(Ipv4Addr::new(198, 51, 100, 7));
        let b = Kept::Block6(Ipv6Net::HALVES[1]);
        assert_eq!(Kept::parse(&g.line()), Some(g.clone()));
        assert_eq!(Kept::parse(&b.line()), Some(b.clone()));
        assert_eq!(
            g.delete_args().join(" "),
            "-n delete -inet -host 198.51.100.7"
        );
        assert_eq!(
            b.delete_args().join(" "),
            "-n delete -inet6 -net 8000::/1 ::1"
        );
        for bad in [
            "",
            "gateway",
            "gateway -interface",
            "block6 ::/1 extra",
            "rm -rf /",
            "gateway 1.2.3.4; x",
        ] {
            assert_eq!(Kept::parse(bad), None, "{bad}");
        }
    }
}
