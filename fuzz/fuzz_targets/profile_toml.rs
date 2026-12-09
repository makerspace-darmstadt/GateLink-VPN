// SPDX-License-Identifier: GPL-3.0-or-later
//! A shared profile file: the `type` key and the TOML parse into the checked types, and from a profile that loads,
//! everything the app does with it before connecting: Save's sparse TOML must load back to the same profile (and never
//! gets a `type`), and its backend request must survive its JSON trip to the helper. A file of another type never
//! loads.
#![no_main]

use gatelinkvpn_core::config::{self, Config, Kind, Vpn};
use gatelinkvpn_core::protocol::{BackendRequest, ClientAuth};
use gatelinkvpn_core::session;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static CFG: OnceLock<Config> = OnceLock::new();

fuzz_target!(|text: &str| {
    let parsed = config::parse_profile(text);
    // the `type` key decides, and nothing else does: what toml sees at the top level
    if let Ok(table) = toml::from_str::<toml::Table>(text) {
        match (table.get("type"), &parsed) {
            (None, Ok(p)) => assert_eq!(p.vpn.kind(), Kind::FortiGateIkev2, "{text:?}"),
            (Some(toml::Value::String(id)), Ok(p)) => {
                assert_eq!(id, "fortigate-ikev2", "{text:?}");
                assert_eq!(p.vpn.kind(), Kind::FortiGateIkev2);
            }
            (Some(_), Ok(_)) => panic!("a type that isn't a known id loaded: {text:?}"),
            (_, Err(e)) => assert!(!e.trim().is_empty(), "an empty error for {text:?}"),
        }
    } else {
        assert!(parsed.is_err(), "not TOML, yet a profile: {text:?}");
    }
    let Ok(p) = parsed else {
        return;
    };
    let file = config::sparse(&p);
    let mut again = config::parse_profile(&file).expect("what Save writes loads again");
    again.id = p.id.clone(); // random per parse, not in the file
    assert_eq!(again, p, "a profile survives Save and load");
    let _ = p.problems();
    let _ = (p.gateway_text(), p.sign_in(), p.vpn.kind());
    let cfg = CFG.get_or_init(Config::default);
    let Vpn::FortiGate(f) = &p.vpn;
    assert!(!file.lines().any(|l| l.starts_with("type = ")), "a type in a FortiGate file:\n{file}");
    let _ = session::client_auth(cfg, f, None);
    if let Ok(req) = session::build_request(cfg, "k", f, ClientAuth::PskOnly) {
        let json = serde_json::to_string(&req).unwrap();
        let back: BackendRequest =
            serde_json::from_str(&json).expect("a built request is a valid request");
        assert_eq!(back, req);
    }
});
