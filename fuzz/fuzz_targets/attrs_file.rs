// SPDX-License-Identifier: GPL-3.0-or-later
//! The file our charon plugin writes from the gateway's configuration attributes: any text gives at most
//! `MAX_NETWORKS` distinct networks and `MAX_DOMAINS` distinct, valid DNS domains, and log lines without control
//! characters.
#![no_main]

use gatelinkvpn_strongswan::attrs;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let pushed = attrs::parse(text, &|line| {
        assert!(!line.chars().any(char::is_control), "{line:?}");
    });
    assert!(pushed.split_include.len() <= attrs::MAX_NETWORKS);
    assert!(pushed.split_include6.len() <= attrs::MAX_NETWORKS);
    assert!(pushed.dns.len() <= attrs::MAX_DNS);
    assert!(pushed.dns_domains.len() <= attrs::MAX_DOMAINS);
    for (i, n) in pushed.split_include.iter().enumerate() {
        assert!(!pushed.split_include[..i].contains(n));
    }
    for (i, d) in pushed.dns_domains.iter().enumerate() {
        assert!(!pushed.dns_domains[..i].contains(d));
        // a pushed domain is a host name the profile would accept too, already in its stored form
        let again: gatelinkvpn_core::net::DnsName = d.as_str().parse().expect("valid name");
        assert_eq!(&again, d);
    }
});
