// SPDX-License-Identifier: GPL-3.0-or-later
//! Routes on Windows through the IP Helper API. The Wintun adapter and every route through it disappear with
//! charon. The one route that doesn't (the gateway's own, on the physical adapter, when everything goes through
//! the VPN) is remembered in a file so that the next start can remove it after a crash.

use gatelinkvpn_core::net::{Ipv4Net, Ipv6Net, Mtu};
use gatelinkvpn_strongswan::charon::RUN_DIR;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceGuidToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2, GetBestRoute2,
    GetIpInterfaceEntry, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
    SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, MIB_IPPROTO_NETMGMT, RouterDiscoveryDisabled, SOCKADDR_INET,
};
use windows_sys::core::GUID;

/// The Wintun adapter's fixed GUID (third_party/strongswan/windows/tun_device_wintun.c).
pub const ADAPTER_GUID: GUID = GUID {
    data1: 0xF61B_5E0C,
    data2: 0x5A7D,
    data3: 0x4C3A,
    data4: [0x9A, 0x1E, 0x0C, 0x7E, 0x5D, 0x2B, 0x4A, 0x11],
};
/// The same as text, as the registry names the adapter.
pub const ADAPTER_GUID_TEXT: &str = "{F61B5E0C-5A7D-4C3A-9A1E-0C7E5D2B4A11}";

/// An adapter as Windows identifies it.
#[derive(Clone, Copy)]
pub struct Luid(NET_LUID_LH);

impl Luid {
    /// As the IP Helper API takes it.
    pub(crate) fn raw(self) -> NET_LUID_LH {
        self.0
    }

    pub(crate) fn value(self) -> u64 {
        // SAFETY: every bit pattern of the union is a valid u64
        unsafe { self.0.Value }
    }
}

/// The engine's Wintun adapter, or None while it doesn't exist.
pub fn adapter() -> Option<Luid> {
    // SAFETY: plain data, all zero is valid
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    // SAFETY: a valid GUID and out-pointer
    if unsafe { ConvertInterfaceGuidToLuid(&ADAPTER_GUID, &mut luid) } != NO_ERROR {
        return None;
    }
    // the conversion is arithmetic: ask for the interface to know whether it exists
    interface_row(Luid(luid), AF_INET).ok().map(|_| Luid(luid))
}

/// The adapter's settings for IPv4 or IPv6. An error for IPv6 also when the system has IPv6 turned off.
fn interface_row(luid: Luid, family: ADDRESS_FAMILY) -> Result<MIB_IPINTERFACE_ROW, String> {
    // SAFETY: plain data, all zero is valid
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    row.Family = family;
    row.InterfaceLuid = luid.0;
    // SAFETY: a row with family and adapter set
    match unsafe { GetIpInterfaceEntry(&mut row) } {
        NO_ERROR => Ok(row),
        e => Err(format!("Windows error {e}")),
    }
}

/// Set the adapter's IPv4 MTU.
pub fn set_mtu(luid: Luid, mtu: Mtu) -> Result<(), String> {
    let mut row =
        interface_row(luid, AF_INET).map_err(|e| format!("reading the adapter's settings: {e}"))?;
    row.NlMtu = u32::from(mtu.get());
    // Windows refuses a row for IPv4 that carries a site prefix length
    row.SitePrefixLength = 0;
    // SAFETY: a row read from the system with one field changed
    match unsafe { SetIpInterfaceEntry(&mut row) } {
        NO_ERROR => Ok(()),
        e => Err(format!("setting the MTU: Windows error {e}")),
    }
}

/// The smallest MTU IPv6 works with; Windows takes no smaller one for it.
const MIN_MTU6: u32 = 1280;

/// Prepare the adapter for IPv6: its MTU, and no router discovery or duplicate address detection, because
/// nothing but the VPN is on this link. An error when the adapter has no IPv6 (turned off on the system) or the
/// profile's MTU is too small for it.
pub fn setup6(luid: Luid, mtu: Mtu) -> Result<(), String> {
    let mtu = u32::from(mtu.get());
    if mtu < MIN_MTU6 {
        return Err(format!(
            "IPv6 needs an MTU of at least {MIN_MTU6}, the connection's is {mtu}"
        ));
    }
    let mut row = interface_row(luid, AF_INET6)
        .map_err(|e| format!("the adapter has no IPv6 (is it turned off on this system?): {e}"))?;
    row.NlMtu = mtu;
    row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
    row.DadTransmits = 0;
    // SAFETY: a row read from the system with three fields changed
    match unsafe { SetIpInterfaceEntry(&mut row) } {
        NO_ERROR => Ok(()),
        e => Err(format!("setting up IPv6 on the adapter: Windows error {e}")),
    }
}

fn v4(addr: Ipv4Addr) -> SOCKADDR_INET {
    // SAFETY: plain data, all zero is valid
    let mut s: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    s.Ipv4.sin_family = AF_INET;
    s.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.octets());
    s
}

fn v6(addr: Ipv6Addr) -> SOCKADDR_INET {
    // SAFETY: plain data, all zero is valid
    let mut s: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    s.Ipv6.sin6_family = AF_INET6;
    s.Ipv6.sin6_addr.u.Byte = addr.octets();
    s
}

fn addr(a: IpAddr) -> SOCKADDR_INET {
    match a {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => v6(a),
    }
}

fn row(net: Ipv4Net, luid: Luid, hop: Ipv4Addr) -> MIB_IPFORWARD_ROW2 {
    forward_row(v4(net.addr()), net.prefix(), luid, v4(hop))
}

/// An IPv6 route straight into the adapter.
fn row6(net: Ipv6Net, luid: Luid) -> MIB_IPFORWARD_ROW2 {
    forward_row(
        v6(net.addr()),
        net.prefix(),
        luid,
        v6(Ipv6Addr::UNSPECIFIED),
    )
}

fn forward_row(
    net: SOCKADDR_INET,
    prefix: u8,
    luid: Luid,
    hop: SOCKADDR_INET,
) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: plain data, all zero is valid; InitializeIpForwardEntry then sets the defaults
    let mut r: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    // SAFETY: a valid row
    unsafe { InitializeIpForwardEntry(&mut r) };
    r.InterfaceLuid = luid.0;
    r.DestinationPrefix.Prefix = net;
    r.DestinationPrefix.PrefixLength = prefix;
    r.NextHop = hop;
    r.Metric = 0;
    r.Protocol = MIB_IPPROTO_NETMGMT;
    r
}

/// Route `net` through the adapter `luid`, to `hop` (0.0.0.0: directly).
pub fn add_route(net: Ipv4Net, luid: Luid, hop: Ipv4Addr) -> Result<(), String> {
    // SAFETY: a fully initialised row
    match unsafe { CreateIpForwardEntry2(&row(net, luid, hop)) } {
        NO_ERROR | ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        e => Err(format!("Windows error {e}")),
    }
}

/// Remove that route; one that is gone already is fine.
pub fn del_route(net: Ipv4Net, luid: Luid, hop: Ipv4Addr) -> Result<(), String> {
    // SAFETY: a fully initialised row
    match unsafe { DeleteIpForwardEntry2(&row(net, luid, hop)) } {
        NO_ERROR | ERROR_NOT_FOUND => Ok(()),
        e => Err(format!("Windows error {e}")),
    }
}

/// Route the IPv6 network `net` into the adapter `luid`. With an IPv6 address on the adapter the VPN carries it;
/// without one nothing can be sent there, which is how IPv6 is blocked while all IPv4 goes through the VPN.
/// Like every route through the adapter it disappears with charon.
pub fn add_route6(net: Ipv6Net, luid: Luid) -> Result<(), String> {
    // SAFETY: a fully initialised row
    match unsafe { CreateIpForwardEntry2(&row6(net, luid)) } {
        NO_ERROR | ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        e => Err(format!("Windows error {e}")),
    }
}

/// Remove that route; one that is gone already is fine.
pub fn del_route6(net: Ipv6Net, luid: Luid) -> Result<(), String> {
    // SAFETY: a fully initialised row
    match unsafe { DeleteIpForwardEntry2(&row6(net, luid)) } {
        NO_ERROR | ERROR_NOT_FOUND => Ok(()),
        e => Err(format!("Windows error {e}")),
    }
}

/// A route that stays when charon dies: the gateway's own. The gateway has an IPv6 address where the network
/// reaches it through NAT64; the next hop is of the same family (unspecified: the gateway is on the link).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Kept {
    pub gateway: IpAddr,
    luid: u64,
    hop: IpAddr,
}

fn kept_file() -> PathBuf {
    PathBuf::from(RUN_DIR).join("routes")
}

impl Kept {
    fn line(&self) -> String {
        format!("gateway {} {} {}", self.gateway, self.luid, self.hop)
    }

    fn parse(line: &str) -> Option<Kept> {
        let mut f = line.split_whitespace();
        (f.next()? == "gateway").then_some(())?;
        let k = Kept {
            gateway: f.next()?.parse().ok()?,
            luid: f.next()?.parse().ok()?,
            hop: f.next()?.parse().ok()?,
        };
        (k.gateway.is_ipv4() == k.hop.is_ipv4()).then_some(k)
    }

    /// The host route: a /32 or a /128.
    fn row(&self) -> MIB_IPFORWARD_ROW2 {
        let prefix = if self.gateway.is_ipv4() { 32 } else { 128 };
        forward_row(
            addr(self.gateway),
            prefix,
            Luid(NET_LUID_LH { Value: self.luid }),
            addr(self.hop),
        )
    }

    /// Remove the route; one that is gone already is fine.
    fn remove(&self) -> Result<(), String> {
        // SAFETY: a fully initialised row
        match unsafe { DeleteIpForwardEntry2(&self.row()) } {
            NO_ERROR | ERROR_NOT_FOUND => Ok(()),
            e => Err(format!("Windows error {e}")),
        }
    }
}

/// Keep the gateway reachable outside the tunnel: a host route the way packets to it go now. Remembered in the
/// run directory until `del_kept`.
pub fn add_gateway_route(gateway: IpAddr) -> Result<Kept, String> {
    let dest = addr(gateway);
    // SAFETY: plain data, all zero is valid
    let (mut best, mut src): (MIB_IPFORWARD_ROW2, SOCKADDR_INET) =
        unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    // SAFETY: a valid destination and two valid out-pointers; no source or adapter given
    let rc = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &dest,
            0,
            &mut best,
            &mut src,
        )
    };
    if rc != NO_ERROR {
        return Err(format!(
            "no route to the gateway {gateway}: Windows error {rc}"
        ));
    }
    // an IPv6 next hop is link-local as a rule; the adapter that goes into the route with it says which link
    let hop: IpAddr = match gateway {
        IpAddr::V4(_) => {
            // SAFETY: the route is IPv4, as the destination was
            let hop = unsafe { best.NextHop.Ipv4.sin_addr.S_un.S_addr };
            Ipv4Addr::from(hop.to_ne_bytes()).into()
        }
        IpAddr::V6(_) => {
            // SAFETY: the route is IPv6, as the destination was
            let hop = unsafe { best.NextHop.Ipv6.sin6_addr.u.Byte };
            Ipv6Addr::from(hop).into()
        }
    };
    let k = Kept {
        gateway,
        luid: Luid(best.InterfaceLuid).value(),
        hop,
    };
    // SAFETY: a fully initialised row
    match unsafe { CreateIpForwardEntry2(&k.row()) } {
        NO_ERROR | ERROR_OBJECT_ALREADY_EXISTS => {}
        e => return Err(format!("route to the gateway: Windows error {e}")),
    }
    // remembered after it exists: a crash in between leaves a host route to an address that is reached the
    // same way without it
    let _ = std::fs::write(kept_file(), k.line() + "\n");
    Ok(k)
}

pub fn del_kept(k: &Kept) -> Result<(), String> {
    k.remove()?;
    let _ = std::fs::remove_file(kept_file());
    Ok(())
}

/// Remove what a session that died left behind. Returns how many routes were removed.
pub fn purge() -> usize {
    let Ok(text) = std::fs::read_to_string(kept_file()) else {
        return 0;
    };
    let n = text
        .lines()
        .filter_map(Kept::parse)
        .filter(|k| k.remove().is_ok())
        .count();
    let _ = std::fs::remove_file(kept_file());
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kept_route_is_read_back_as_written() {
        for (gateway, hop) in [
            ("198.51.100.7", "192.0.2.1"),
            // through NAT64, the router's link-local address as next hop
            ("64:ff9b::c633:6407", "fe80::1"),
            ("64:ff9b::c633:6407", "::"),
        ] {
            let k = Kept {
                gateway: gateway.parse().unwrap(),
                luid: 0x0006_0080_0000_0000,
                hop: hop.parse().unwrap(),
            };
            assert_eq!(Kept::parse(&k.line()), Some(k));
        }
        assert_eq!(Kept::parse("gateway 198.51.100.7 1 fe80::1"), None);
        assert_eq!(Kept::parse("route 198.51.100.7 1 192.0.2.1"), None);
    }
}
