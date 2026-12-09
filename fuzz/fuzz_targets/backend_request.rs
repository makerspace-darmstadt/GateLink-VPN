// SPDX-License-Identifier: GPL-3.0-or-later
//! The JSON line the root backend reads first: an arbitrary request must either be rejected or be a request that
//! serializes and parses back to itself, and whose values reach charon's config and VICI message without panicking.
#![no_main]

use gatelinkvpn_strongswan::charon::{self, ConnParams};
use gatelinkvpn_core::protocol::BackendRequest;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let Ok(r) = serde_json::from_str::<BackendRequest>(text) else {
        return;
    };
    let json = serde_json::to_string(&r).unwrap();
    let back: BackendRequest =
        serde_json::from_str(&json).expect("an accepted request round-trips");
    assert_eq!(back, r);
    let _ = r.routes.overrides();
    let dns = r.set_dns.then(|| charon::resolvconf_name(&r.ifname, None));
    for binary in ["/usr/lib/gatelinkvpn/charon", "/usr/sbin/charon-systemd"] {
        let _ = charon::config_for(
            binary,
            u32::from(r.natt_keepalive.get()),
            r.verbose,
            dns.as_deref(),
            r.transport,
        );
    }
    // a request that needs a pre-shared key it doesn't have, or wants TCP on port 500, stops here
    let Ok(params) = ConnParams::from_request(&r) else {
        assert!(r.check().is_err());
        return;
    };
    serde_vici::to_vec(&charon::conn_message(&params)).expect("the load-conn message encodes");
});
