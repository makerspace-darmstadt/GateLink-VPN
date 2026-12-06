// SPDX-License-Identifier: GPL-3.0-or-later
//! Routes on Windows through the IP Helper API. The Wintun adapter and every route through it disappear with
//! charon. The one route that doesn't (the gateway's own, on the physical adapter, when everything goes through
//! the VPN) is remembered in a file so that the next start can remove it after a crash.

use fgipsec_core::net::{Ipv4Net, Mtu};
use fgipsec_strongswan::charon::RUN_DIR;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceGuidToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2, GetBestRoute2,
    GetIpInterfaceEntry, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
    SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, MIB_IPPROTO_NETMGMT, SOCKADDR_INET};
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

    fn value(self) -> u64 {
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
    interface_row(Luid(luid)).ok().map(|_| Luid(luid))
}

fn interface_row(luid: Luid) -> Result<MIB_IPINTERFACE_ROW, String> {
    // SAFETY: plain data, all zero is valid
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    row.Family = AF_INET;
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
        interface_row(luid).map_err(|e| format!("reading the adapter's settings: {e}"))?;
    row.NlMtu = u32::from(mtu.get());
    // Windows refuses a row for IPv4 that carries a site prefix length
    row.SitePrefixLength = 0;
    // SAFETY: a row read from the system with one field changed
    match unsafe { SetIpInterfaceEntry(&mut row) } {
        NO_ERROR => Ok(()),
        e => Err(format!("setting the MTU: Windows error {e}")),
    }
}

fn v4(addr: Ipv4Addr) -> SOCKADDR_INET {
    // SAFETY: plain data, all zero is valid
    let mut s: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    s.Ipv4.sin_family = AF_INET;
    s.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.octets());
    s
}

fn row(net: Ipv4Net, luid: Luid, hop: Ipv4Addr) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: plain data, all zero is valid; InitializeIpForwardEntry then sets the defaults
    let mut r: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    // SAFETY: a valid row
    unsafe { InitializeIpForwardEntry(&mut r) };
    r.InterfaceLuid = luid.0;
    r.DestinationPrefix.Prefix = v4(net.addr());
    r.DestinationPrefix.PrefixLength = net.prefix();
    r.NextHop = v4(hop);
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

/// A route that stays when charon dies: the gateway's own.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Kept {
    pub gateway: Ipv4Addr,
    luid: u64,
    hop: Ipv4Addr,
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
        Some(Kept {
            gateway: f.next()?.parse().ok()?,
            luid: f.next()?.parse().ok()?,
            hop: f.next()?.parse().ok()?,
        })
    }

    fn net(&self) -> Ipv4Net {
        Ipv4Net::new(self.gateway, 32).expect("a host route")
    }

    fn luid(&self) -> Luid {
        Luid(NET_LUID_LH { Value: self.luid })
    }
}

/// Keep the gateway reachable outside the tunnel: a host route the way packets to it go now. Remembered in the
/// run directory until `del_kept`.
pub fn add_gateway_route(gateway: Ipv4Addr) -> Result<Kept, String> {
    let dest = v4(gateway);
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
    // SAFETY: the route is IPv4, as the destination was
    let hop = Ipv4Addr::from(unsafe { best.NextHop.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes());
    let k = Kept {
        gateway,
        luid: Luid(best.InterfaceLuid).value(),
        hop,
    };
    add_route(k.net(), k.luid(), k.hop).map_err(|e| format!("route to the gateway: {e}"))?;
    // remembered after it exists: a crash in between leaves a host route to an address that is reached the
    // same way without it
    let _ = std::fs::write(kept_file(), k.line() + "\n");
    Ok(k)
}

pub fn del_kept(k: &Kept) -> Result<(), String> {
    del_route(k.net(), k.luid(), k.hop)?;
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
        .filter(|k| del_route(k.net(), k.luid(), k.hop).is_ok())
        .count();
    let _ = std::fs::remove_file(kept_file());
    n
}
