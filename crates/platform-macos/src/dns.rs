// SPDX-License-Identifier: GPL-3.0-or-later
//! The VPN's DNS servers, given to the system's resolver through SystemConfiguration: a DNS entry in the dynamic
//! store, as VPN software adds one. It is a *temporary* value: configd removes it when our session with the store
//! closes, so also when the helper dies.
//!
//! Split tunnel: the servers answer for the profile's domains only (`SupplementalMatchDomains`), which are also
//! used to complete short names. All traffic: they answer for every name (the empty match domain).

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::{CFString, CFStringRef};
use gatelinkvpn_core::net::DnsName;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::net::{IpAddr, Ipv4Addr};

const KEY: &str = "State:/Network/Service/gatelinkvpn/DNS";
/// Our service's name in the store.
const SERVICE: &str = "gatelinkvpn";
/// The tunnel's IPv4 entry, for a network that has no IPv4 of its own (IPv6 only, the gateway reached through
/// NAT64). Without a main IPv4 service macOS marks every resolver "AAAA only" and gives programs no IPv4 address
/// for any name: the VPN's names resolve in `dscacheutil` and nowhere else. Only an entry with a router counts
/// (configd, IPMonitor: a service is "routable" for IPv4 when it has a default route).
///
/// All traffic through the VPN: the entry alone makes the tunnel the system's main service. macOS has one main
/// service for IPv4 and IPv6 together, so the network's own IPv6 loses its default route and its DNS servers,
/// which is right in that mode.
///
/// Split tunnel: the network must stay the main service. The service gets the rank "Never" (`KEY_RANK`), which
/// scopes the entry's default route to the tunnel device, and the DNS entry is one configd trusts:
/// `ConfirmedServiceID` with our service's name, and the device. A trusted entry's resolvers take their flags
/// from the service itself ("Request A records", as the tunnel is routable for IPv4) and are bound to the
/// device. `ConfirmedServiceID` is in Apple's private schema; without its effect the names don't resolve, as
/// before, and nothing else changes. Tried on such a network, 2026-12-06 and 12-07: address only, rank "Never"
/// or "Last" with a plain DNS entry, and a device without `ConfirmedServiceID` all leave the resolvers
/// "AAAA only".
const KEY4: &str = "State:/Network/Service/gatelinkvpn/IPv4";
const KEY_RANK: &str = "State:/Network/Service/gatelinkvpn";
const GLOBAL4: &str = "State:/Network/Global/IPv4";

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(
        allocator: *const c_void,
        name: CFStringRef,
        callout: *const c_void,
        context: *mut c_void,
    ) -> *const c_void;
    fn SCDynamicStoreAddTemporaryValue(
        store: *const c_void,
        key: CFStringRef,
        value: *const c_void,
    ) -> u8;
    fn SCDynamicStoreRemoveValue(store: *const c_void, key: CFStringRef) -> u8;
    fn SCDynamicStoreCopyValue(store: *const c_void, key: CFStringRef) -> *const c_void;
    fn SCError() -> c_int;
    fn SCErrorString(status: c_int) -> *const c_char;
    fn CFRelease(cf: *const c_void);
}

fn last_error() -> String {
    // SAFETY: SCErrorString returns a pointer to a static, NUL-terminated string for any status
    unsafe { CStr::from_ptr(SCErrorString(SCError())) }
        .to_string_lossy()
        .into_owned()
}

/// Whether the system has a main IPv4 service: a network with IPv4 and a router. Without one, programs get no
/// IPv4 address for a name (see `KEY4`). True when configd can't be asked.
pub fn network_has_ipv4() -> bool {
    let name = CFString::new("gatelinkvpn");
    let key = CFString::new(GLOBAL4);
    // SAFETY: valid CFStrings; no callout and no context, which the API allows; both results are checked and
    // released once
    unsafe {
        let store = SCDynamicStoreCreate(
            std::ptr::null(),
            name.as_concrete_TypeRef(),
            std::ptr::null(),
            std::ptr::null_mut(),
        );
        if store.is_null() {
            return true;
        }
        let value = SCDynamicStoreCopyValue(store, key.as_concrete_TypeRef());
        CFRelease(store);
        if value.is_null() {
            return false;
        }
        CFRelease(value);
        true
    }
}

/// What goes into the store, as plain values: checked in tests without a store.
#[derive(Debug, PartialEq)]
struct Entry {
    servers: Vec<String>,
    match_domains: Vec<String>,
    search_domains: Vec<String>,
    /// whether the match domains stay out of the search list
    no_search: bool,
    /// the tunnel device, for an entry configd trusts (see `KEY4`)
    trusted: Option<String>,
    /// whether the service must not become the system's main one
    never_main: bool,
    /// the tunnel's IPv4 entry: device and address
    v4: Option<(String, Ipv4Addr)>,
}

/// None: nothing useful to set (no servers, or a split tunnel without domains to ask them for).
fn entry(
    servers: &[IpAddr],
    full: bool,
    domains: &[DnsName],
    lone: Option<(&str, Ipv4Addr)>,
) -> Option<Entry> {
    if servers.is_empty() || (!full && domains.is_empty()) {
        return None;
    }
    let names: Vec<String> = domains.iter().map(|d| d.as_str().to_owned()).collect();
    Some(Entry {
        servers: servers.iter().map(ToString::to_string).collect(),
        match_domains: if full {
            vec![String::new()]
        } else {
            names.clone()
        },
        search_domains: if full { names } else { vec![] },
        no_search: full,
        trusted: lone.filter(|_| !full).map(|(device, _)| device.to_owned()),
        never_main: lone.is_some() && !full,
        v4: lone.map(|(device, vip)| (device.to_owned(), vip)),
    })
}

fn strings(v: &[String]) -> CFType {
    CFArray::from_CFTypes(&v.iter().map(|s| CFString::new(s)).collect::<Vec<_>>()).as_CFType()
}

/// The entry in the store. Dropping it removes the entry.
pub struct Resolver {
    store: *const c_void,
}

impl Resolver {
    /// Tell the system to ask `servers`: for every name with `full`, else for names in `domains`. With `lone`
    /// (the tunnel device and its address), for a network without IPv4, the tunnel also gets an IPv4 entry so
    /// that programs get IPv4 addresses for names, see `KEY4`. Ok(None) when there is nothing to set.
    pub fn set(
        servers: &[IpAddr],
        full: bool,
        domains: &[DnsName],
        lone: Option<(&str, Ipv4Addr)>,
    ) -> Result<Option<Resolver>, String> {
        let Some(e) = entry(servers, full, domains, lone) else {
            return Ok(None);
        };
        let mut pairs = vec![
            (CFString::new("ServerAddresses"), strings(&e.servers)),
            (
                CFString::new("SupplementalMatchDomains"),
                strings(&e.match_domains),
            ),
            (
                CFString::new("SupplementalMatchDomainsNoSearch"),
                CFNumber::from(i32::from(e.no_search)).as_CFType(),
            ),
        ];
        if !e.search_domains.is_empty() {
            pairs.push((CFString::new("SearchDomains"), strings(&e.search_domains)));
        }
        if let Some(device) = &e.trusted {
            pairs.push((
                CFString::new("ConfirmedServiceID"),
                CFString::new(SERVICE).as_CFType(),
            ));
            pairs.push((
                CFString::new("InterfaceName"),
                CFString::new(device).as_CFType(),
            ));
        }
        let dict = CFDictionary::from_CFType_pairs(&pairs);
        let name = CFString::new(SERVICE);
        // SAFETY: valid CFString; no callout and no context, which the API allows; the result is checked
        let store = unsafe {
            SCDynamicStoreCreate(
                std::ptr::null(),
                name.as_concrete_TypeRef(),
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        };
        if store.is_null() {
            return Err(format!("no connection to configd: {}", last_error()));
        }
        let r = Resolver { store };
        // the rank first, so that the IPv4 entry never makes the tunnel the main service; the DNS entry last,
        // when the service it names is there
        if e.never_main {
            let rank = CFDictionary::from_CFType_pairs(&[(
                CFString::new("PrimaryRank"),
                CFString::new("Never").as_CFType(),
            )]);
            r.add(KEY_RANK, &rank)
                .map_err(|e| format!("the tunnel's rank wasn't accepted: {e}"))?;
        }
        if let Some((device, vip)) = &e.v4 {
            let v4 = CFDictionary::from_CFType_pairs(&[
                (CFString::new("Addresses"), strings(&[vip.to_string()])),
                (
                    CFString::new("SubnetMasks"),
                    strings(&["255.255.255.255".to_owned()]),
                ),
                (
                    CFString::new("InterfaceName"),
                    CFString::new(device).as_CFType(),
                ),
                (
                    CFString::new("Router"),
                    CFString::new(&vip.to_string()).as_CFType(),
                ),
            ]);
            r.add(KEY4, &v4)
                .map_err(|e| format!("the tunnel's IPv4 entry wasn't accepted: {e}"))?;
        }
        r.add(KEY, &dict)
            .map_err(|e| format!("the DNS entry wasn't accepted: {e}"))?;
        Ok(Some(r))
    }

    /// Add a temporary value: configd removes it when our session with the store closes.
    fn add(&self, key: &str, value: &CFDictionary<CFString, CFType>) -> Result<(), String> {
        let key = CFString::new(key);
        // SAFETY: store is a live SCDynamicStore; key and value are valid CF objects for the duration of the
        // calls. The removal is for an entry a session of ours left (possible only while that session is still
        // open), which would block ours
        let ok = unsafe {
            SCDynamicStoreRemoveValue(self.store, key.as_concrete_TypeRef());
            SCDynamicStoreAddTemporaryValue(
                self.store,
                key.as_concrete_TypeRef(),
                value.as_concrete_TypeRef().cast(),
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(())
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        // the DNS entry first, the rank last: the reverse of `set`
        for key in [KEY, KEY4, KEY_RANK] {
            let key = CFString::new(key);
            // SAFETY: store is the live SCDynamicStore we created and own
            unsafe { SCDynamicStoreRemoveValue(self.store, key.as_concrete_TypeRef()) };
        }
        // SAFETY: released exactly once, here
        unsafe { CFRelease(self.store) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn servers() -> Vec<IpAddr> {
        vec![
            "10.10.10.1".parse().unwrap(),
            "fd00:179::53".parse().unwrap(),
        ]
    }

    fn domains() -> Vec<DnsName> {
        vec!["corp.example".parse().unwrap()]
    }

    #[test]
    fn split_tunnel_asks_the_vpn_servers_for_the_profile_domains() {
        let e = entry(&servers(), false, &domains(), None).unwrap();
        assert_eq!(e.servers, ["10.10.10.1", "fd00:179::53"]);
        assert_eq!(e.match_domains, ["corp.example"]);
        assert!(e.search_domains.is_empty() && !e.no_search, "{e:?}");
        assert!(
            e.trusted.is_none() && !e.never_main && e.v4.is_none(),
            "{e:?}"
        );
    }

    #[test]
    fn on_a_network_without_ipv4_a_split_tunnel_is_trusted_and_never_the_main_service() {
        let vip: Ipv4Addr = "10.1.252.10".parse().unwrap();
        let e = entry(&servers(), false, &domains(), Some(("utun8", vip))).unwrap();
        assert_eq!(e.trusted.as_deref(), Some("utun8"));
        assert!(e.never_main);
        assert_eq!(e.v4, Some(("utun8".to_owned(), vip)));
    }

    #[test]
    fn on_a_network_without_ipv4_all_traffic_makes_the_tunnel_the_main_service() {
        let vip: Ipv4Addr = "10.1.252.10".parse().unwrap();
        let e = entry(&servers(), true, &domains(), Some(("utun8", vip))).unwrap();
        assert!(e.trusted.is_none() && !e.never_main, "{e:?}");
        assert_eq!(e.v4, Some(("utun8".to_owned(), vip)));
    }

    #[test]
    fn all_traffic_asks_them_for_every_name() {
        let e = entry(&servers(), true, &domains(), None).unwrap();
        assert_eq!(e.match_domains, [""]);
        assert_eq!(e.search_domains, ["corp.example"]);
        assert!(e.no_search);
        assert!(entry(&servers(), true, &[], None).is_some());
    }

    #[test]
    fn nothing_is_set_without_servers_or_without_a_use_for_them() {
        assert_eq!(entry(&[], true, &domains(), None), None);
        assert_eq!(entry(&servers(), false, &[], None), None);
    }
}
