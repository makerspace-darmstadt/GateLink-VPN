//! What our `fgattr` plugin (third_party/strongswan/plugins/fgattr) wrote while the IKE SA came up: the
//! configuration attributes stock strongSwan doesn't request, one `<type> <hex>` line each. The file is written by
//! charon from what the gateway sent, so every line is checked and anything else is skipped.

use fgipsec_core::net::{Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// INTERNAL_IP4_SUBNET (RFC 7296): a network the gateway wants routed through the tunnel, as address and mask.
const INTERNAL_IP4_SUBNET: u32 = 13;
/// INTERNAL_IP6_SUBNET: the same for IPv6, as address and prefix length.
const INTERNAL_IP6_SUBNET: u32 = 15;
/// INTERNAL_IP4_DNS and INTERNAL_IP6_DNS: a DNS server, as its address. Only asked for where the helper sets up
/// DNS itself (`plugins.fgattr.dns`).
const INTERNAL_IP4_DNS: u32 = 3;
const INTERNAL_IP6_DNS: u32 = 10;
/// More DNS servers than a resolver uses; the rest is dropped.
pub const MAX_DNS: usize = 8;
/// More split networks than any gateway sends; the rest is dropped.
pub const MAX_NETWORKS: usize = 256;
const MAX_FILE: u64 = 64 * 1024;

/// What the gateway pushed besides address and DNS servers.
#[derive(Debug, Default, PartialEq)]
pub struct Pushed {
    pub split_include: Vec<Ipv4Net>,
    pub split_include6: Vec<Ipv6Net>,
    /// the VPN's DNS servers, in the order sent
    pub dns: Vec<IpAddr>,
}

/// The split-include networks in `text`, in the order sent, without repeats. Lines that are something else or
/// malformed go to `log` and are skipped.
pub fn parse(text: &str, log: &dyn Fn(String)) -> Pushed {
    let mut nets = Vec::new();
    let mut nets6 = Vec::new();
    let mut dns = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let parsed = line
            .split_once(' ')
            .and_then(|(t, hex)| Some((t.parse::<u32>().ok()?, hex)));
        match parsed {
            Some((INTERNAL_IP4_SUBNET, hex)) => match subnet(hex) {
                Some(n) if nets.contains(&n) => {}
                Some(n) if nets.len() < MAX_NETWORKS => nets.push(n),
                Some(_) => {}
                None => log(format!(
                    "ignoring a split network the gateway sent malformed: {}",
                    shown(hex)
                )),
            },
            Some((INTERNAL_IP6_SUBNET, hex)) => match subnet6(hex) {
                Some(n) if nets6.contains(&n) => {}
                Some(n) if nets6.len() < MAX_NETWORKS => nets6.push(n),
                Some(_) => {}
                None => log(format!(
                    "ignoring an IPv6 split network the gateway sent malformed: {}",
                    shown(hex)
                )),
            },
            Some((t @ (INTERNAL_IP4_DNS | INTERNAL_IP6_DNS), hex)) => match dns_server(t, hex) {
                Some(a) if dns.contains(&a) || dns.len() >= MAX_DNS => {}
                Some(a) => dns.push(a),
                None => log(format!(
                    "ignoring a DNS server the gateway sent malformed: {}",
                    shown(hex)
                )),
            },
            Some((t, _)) => log(format!("ignoring pushed attribute {t}")),
            None => log(format!(
                "ignoring a malformed attribute line: {}",
                shown(line)
            )),
        }
    }
    Pushed {
        split_include: nets,
        split_include6: nets6,
        dns,
    }
}

/// 4 or 16 bytes in hex. FortiOS fills unset server slots with the unspecified address: those aren't servers.
fn dns_server(kind: u32, hex: &str) -> Option<IpAddr> {
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let addr: IpAddr = match (kind, hex.len()) {
        (INTERNAL_IP4_DNS, 8) => Ipv4Addr::from(u32::from_str_radix(hex, 16).ok()?).into(),
        (INTERNAL_IP6_DNS, 32) => Ipv6Addr::from(u128::from_str_radix(hex, 16).ok()?).into(),
        _ => return None,
    };
    (!addr.is_unspecified() && !addr.is_multicast()).then_some(addr)
}

/// 17 bytes in hex: address, then the prefix length. Host bits the gateway left set are cleared.
fn subnet6(hex: &str) -> Option<Ipv6Net> {
    if hex.len() != 34 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let addr = u128::from_str_radix(&hex[..32], 16).ok()?;
    let prefix = u8::from_str_radix(&hex[32..], 16).ok()?;
    Ipv6Net::truncated(Ipv6Addr::from(addr), prefix).ok()
}

/// Read `path` and return its split-include networks. No file: the gateway sent none, or charon has no `fgattr`.
pub fn read(path: &Path, log: &dyn Fn(String)) -> Pushed {
    use std::io::Read;
    let Ok(f) = std::fs::File::open(path) else {
        return Pushed::default();
    };
    let mut text = String::new();
    match f.take(MAX_FILE).read_to_string(&mut text) {
        Ok(_) => parse(&text, log),
        Err(e) => {
            log(format!("{}: {e}", path.display()));
            Pushed::default()
        }
    }
}

/// 8 bytes in hex: address, then a mask of leading ones. Host bits the gateway left set are cleared.
fn subnet(hex: &str) -> Option<Ipv4Net> {
    if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let addr = u32::from_str_radix(&hex[..8], 16).ok()?;
    let mask = u32::from_str_radix(&hex[8..], 16).ok()?;
    let prefix = mask.leading_ones();
    if mask.checked_shl(prefix).unwrap_or(0) != 0 {
        return None; // ones after a zero: not a prefix mask
    }
    Ipv4Net::new(Ipv4Addr::from(addr & mask), prefix as u8).ok()
}

/// A piece of untrusted text for a log line: short, printable ASCII only.
fn shown(s: &str) -> String {
    s.chars()
        .take(40)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn parse(text: &str) -> (Vec<String>, Vec<String>) {
        let log = RefCell::new(Vec::new());
        let nets = super::parse(text, &|l| log.borrow_mut().push(l)).split_include;
        (
            nets.iter().map(ToString::to_string).collect(),
            log.into_inner(),
        )
    }

    #[test]
    fn reads_the_networks_fortios_sends() {
        // as captured in spike S1c: 192.168.179.0/24, then a second network
        let (nets, log) = parse("13 c0a8b300ffffff00\n13 0a000000ff000000\n");
        assert_eq!(nets, ["192.168.179.0/24", "10.0.0.0/8"]);
        assert!(log.is_empty());
    }

    #[test]
    fn a_default_route_and_a_host_are_networks_too() {
        let (nets, _) = parse("13 0000000000000000\n13 0a010203ffffffff\n");
        assert_eq!(nets, ["0.0.0.0/0", "10.1.2.3/32"]);
    }

    #[test]
    fn repeats_are_dropped_and_host_bits_cleared() {
        let (nets, log) = parse("13 c0a8b300ffffff00\n13 c0a8b3 05ffffff00\n13 c0a8b305ffffff00\n");
        assert_eq!(nets, ["192.168.179.0/24"]);
        assert_eq!(log.len(), 1, "the line with a space in the value");
    }

    #[test]
    fn malformed_lines_are_skipped_and_logged_without_control_characters() {
        let (nets, log) = parse(
            "13 c0a8b300ffff00ff\n13 c0a8b300ffffff\n13 zzzzzzzzzzzzzzzz\n16 00\nnonsense\x1b[31m\n\n13\n13 +0a00000ff000000\n",
        );
        assert!(nets.is_empty(), "{nets:?}");
        assert_eq!(log.len(), 7);
        assert!(log.iter().all(|l| l.chars().all(|c| !c.is_control())));
        assert!(log[3].contains("attribute 16"));
    }

    #[test]
    fn the_number_of_networks_is_limited() {
        let text: String = (0..1000u32)
            .map(|i| format!("13 0a{:04x}00ffffff00\n", i))
            .collect();
        assert_eq!(parse(&text).0.len(), MAX_NETWORKS);
    }

    #[test]
    fn reads_dns_servers_and_skips_empty_slots() {
        let log = RefCell::new(Vec::new());
        let p = super::parse(
            "3 0a0a0a01\n3 00000000\n10 fd000179000000000000000000000053\n3 0a0a0a01\n3 0a0a\n10 0a0a0a01\n",
            &|l| log.borrow_mut().push(l),
        );
        assert_eq!(
            p.dns,
            [
                "10.10.10.1".parse::<IpAddr>().unwrap(),
                "fd00:179::53".parse().unwrap()
            ]
        );
        assert_eq!(log.borrow().len(), 3, "{:?}", log.borrow());
        let many: String = (1..=20).map(|i| format!("3 0a0000{i:02x}\n")).collect();
        assert_eq!(super::parse(&many, &|_| {}).dns.len(), MAX_DNS);
    }

    #[test]
    fn no_file_means_no_networks() {
        assert_eq!(
            read(Path::new("/nonexistent/fgipsec-attrs"), &|_| {}),
            Pushed::default()
        );
    }

    #[test]
    fn reads_ipv6_networks_next_to_ipv4_ones() {
        let log = RefCell::new(Vec::new());
        let p = super::parse(
            "13 c0a8b300ffffff00\n15 fd00017900000000000000000000000040\n15 fd00017900000000000000000000000140\n15 0000000000000000000000000000000000\n15 fd0001790000000000000000000000000081\n15 fd00\n",
            &|l| log.borrow_mut().push(l),
        );
        assert_eq!(p.split_include.len(), 1);
        let nets: Vec<String> = p.split_include6.iter().map(ToString::to_string).collect();
        assert_eq!(
            nets,
            ["fd00:179::/64", "::/0"],
            "host bits cleared, the repeat dropped"
        );
        assert_eq!(
            log.borrow().len(),
            2,
            "a prefix over 128 and a short value: {log:?}"
        );
    }
}
