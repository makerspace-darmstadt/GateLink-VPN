//! The file our charon plugin writes from the gateway's configuration attributes: any text gives at most
//! `MAX_NETWORKS` distinct networks, and log lines without control characters.
#![no_main]

use fgipsec_strongswan::attrs;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let nets = attrs::parse(text, &|line| {
        assert!(!line.chars().any(char::is_control), "{line:?}");
    });
    assert!(nets.split_include.len() <= attrs::MAX_NETWORKS);
    assert!(nets.split_include6.len() <= attrs::MAX_NETWORKS);
    for (i, n) in nets.iter().enumerate() {
        assert!(!nets[..i].contains(n));
    }
});
