// SPDX-License-Identifier: GPL-3.0-or-later
//! DNS on Windows: a rule in the Name Resolution Policy Table (NRPT) sends the names under the profile's
//! domains, or every name when all traffic goes through the VPN, to the VPN's DNS servers. The rule is a
//! registry key the DNS client reads; it is removed when the session ends and, after a crash, at the next start.

use gatelinkvpn_core::net::DnsName;
use std::net::IpAddr;
use winreg::enums::KEY_WRITE;
use winreg::types::ToRegValue;
use winreg::{HKLM, RegKey};

/// Our rule's key. The GUID is ours and fixed, so a rule left behind is found again.
const RULE: &str = "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig\\{5A0E1F7C-2B6D-4E83-9C41-7D3F0A6B8E25}";
/// "use the DNS servers named in the rule"
const GENERIC_DNS: u32 = 0x8;
const RULE_VERSION: u32 = 2;

/// The Windows error number in `e`, as the messages name it.
fn code(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

/// One value of the rule: a number becomes REG_DWORD, text REG_SZ, a list of texts REG_MULTI_SZ.
fn set<T: ToRegValue>(key: &RegKey, name: &str, value: &T) -> Result<(), String> {
    key.set_value(name, value)
        .map_err(|e| format!("registry value {name}: Windows error {}", code(&e)))
}

/// The namespaces of the rule: "." for every name, else each domain with a leading dot (the domain and
/// everything under it).
pub fn namespaces(full: bool, domains: &[DnsName]) -> Vec<String> {
    if full {
        vec![".".into()]
    } else {
        domains.iter().map(|d| format!(".{}", d.as_str())).collect()
    }
}

/// The VPN's DNS rule while it exists; dropping it removes the rule.
pub struct Rule;

impl Rule {
    /// Send lookups for `domains` (with `full`: all lookups) to `servers`. Ok(None): nothing to set up (no
    /// servers, or neither domains nor the whole traffic).
    pub fn set(
        servers: &[IpAddr],
        full: bool,
        domains: &[DnsName],
    ) -> Result<Option<Rule>, String> {
        let names = namespaces(full, domains);
        if servers.is_empty() || names.is_empty() {
            return Ok(None);
        }
        let (key, _) = HKLM
            .create_subkey_with_flags(RULE, KEY_WRITE)
            .map_err(|e| format!("DNS rule: Windows error {}", code(&e)))?;
        let list = servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(";");
        let result = set(&key, "Version", &RULE_VERSION)
            .and_then(|()| set(&key, "Name", &names))
            .and_then(|()| set(&key, "GenericDNSServers", &list))
            .and_then(|()| set(&key, "ConfigOptions", &GENERIC_DNS))
            .and_then(|()| set(&key, "Comment", &"GateLink VPN (removed when the VPN ends)"));
        // closed before the rule may be removed again
        drop(key);
        match result {
            Ok(()) => Ok(Some(Rule)),
            Err(e) => {
                remove();
                Err(e)
            }
        }
    }
}

impl Drop for Rule {
    fn drop(&mut self) {
        remove();
    }
}

/// Remove our rule; true if there was one. Also for a rule a session that died left behind.
pub fn remove() -> bool {
    HKLM.delete_subkey(RULE).is_ok()
}
