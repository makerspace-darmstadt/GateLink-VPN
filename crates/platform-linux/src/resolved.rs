// SPDX-License-Identifier: GPL-3.0-or-later
//! Which DNS queries go to the VPN link, set through systemd-resolved's D-Bus API (what `resolvectl domain` and
//! `resolvectl default-route` do). Full tunnel: all of them. The profile's DNS domains: names under them, and they
//! complete short names. The VPN's DNS servers themselves reach the
//! system through charon's resolve plugin and resolvconf(8); this only adds the routing. resolved accepts these calls
//! from root without asking polkit, so they run before the privilege drop. Without resolved there is nothing to route:
//! resolvconf then makes the VPN servers the system's servers anyway.

use gatelinkvpn_core::net::DnsName;

#[zbus::proxy(
    interface = "org.freedesktop.resolve1.Manager",
    default_service = "org.freedesktop.resolve1",
    default_path = "/org/freedesktop/resolve1"
)]
trait Manager {
    fn set_link_domains(&self, ifindex: i32, domains: &[(&str, bool)]) -> zbus::Result<()>;
    #[zbus(name = "SetLinkDNS")]
    fn set_link_dns(&self, ifindex: i32, addresses: &[(i32, Vec<u8>)]) -> zbus::Result<()>;
    fn set_link_default_route(&self, ifindex: i32, enable: bool) -> zbus::Result<()>;
}

/// The routing-only domain "." : every query.
pub const ROUTE_ALL: [(&str, bool); 1] = [(".", true)];

/// The link's domains for resolved: the search domains (false: also used to complete short names), and with `all`
/// the routing-only domain for every query.
pub fn link_domains(all: bool, domains: &[DnsName]) -> Vec<(&str, bool)> {
    let search = domains.iter().map(|d| (d.as_str(), false));
    search.chain(all.then_some(ROUTE_ALL[0])).collect()
}

/// A DNS server as resolved takes it: the address family (AF_INET 2, AF_INET6 10) and the address bytes.
pub fn link_server(ip: &std::net::IpAddr) -> (i32, Vec<u8>) {
    match ip {
        std::net::IpAddr::V4(a) => (2, a.octets().to_vec()),
        std::net::IpAddr::V6(a) => (10, a.octets().to_vec()),
    }
}

/// Make `servers` the DNS servers of interface `ifindex` (what `resolvectl dns` does). They go when the interface
/// does.
pub fn set_servers(ifindex: u32, servers: &[std::net::IpAddr]) -> Result<(), String> {
    let conn = zbus::blocking::Connection::system().map_err(|e| format!("system D-Bus: {e}"))?;
    let m = ManagerProxyBlocking::new(&conn).map_err(|e| format!("systemd-resolved: {e}"))?;
    let list: Vec<_> = servers.iter().map(link_server).collect();
    m.set_link_dns(ifindex as i32, &list)
        .map_err(|e| format!("systemd-resolved SetLinkDNS: {e}"))
}

/// Send queries for `domains`, or with `all` every query, to interface `ifindex`.
pub fn route_queries(ifindex: u32, all: bool, domains: &[DnsName]) -> Result<(), String> {
    let conn = zbus::blocking::Connection::system().map_err(|e| format!("system D-Bus: {e}"))?;
    let m = ManagerProxyBlocking::new(&conn).map_err(|e| format!("systemd-resolved: {e}"))?;
    let i = ifindex as i32;
    m.set_link_domains(i, &link_domains(all, domains))
        .map_err(|e| format!("systemd-resolved SetLinkDomains: {e}"))?;
    m.set_link_default_route(i, all)
        .map_err(|e| format!("systemd-resolved SetLinkDefaultRoute: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servers_go_to_resolved_as_family_and_bytes() {
        assert_eq!(
            link_server(&"10.0.0.53".parse().unwrap()),
            (2, vec![10, 0, 0, 53])
        );
        let (family, bytes) = link_server(&"fd00::53".parse().unwrap());
        assert_eq!(
            (family, bytes.len(), bytes[0], bytes[15]),
            (10, 16, 0xfd, 0x53)
        );
    }

    #[test]
    fn all_queries_route_to_the_vpn() {
        assert_eq!(link_domains(true, &[]), [(".", true)]);
    }

    #[test]
    fn dns_domains_are_search_domains_of_the_link() {
        let d: Vec<DnsName> = vec!["corp.example.com".parse().unwrap()];
        assert_eq!(link_domains(false, &d), [("corp.example.com", false)]);
        assert_eq!(
            link_domains(true, &d),
            [("corp.example.com", false), (".", true)]
        );
    }
}
