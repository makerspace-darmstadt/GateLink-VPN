// SPDX-License-Identifier: GPL-3.0-or-later
//! Traffic counters of a network interface, for the app's "Bytes Received / Sent". Any user may read them.

/// Bytes received and sent on `ifname` since it exists, or None if there is no such interface.
pub fn bytes(ifname: &str) -> Option<(u64, u64)> {
    let read = |file: &str| -> Option<u64> {
        std::fs::read_to_string(format!("/sys/class/net/{ifname}/statistics/{file}"))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    Some((read("rx_bytes")?, read("tx_bytes")?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_loopback_interface_has_counters_and_a_missing_one_has_none() {
        assert!(bytes("lo").is_some());
        assert_eq!(bytes("nosuchif99"), None);
    }
}
