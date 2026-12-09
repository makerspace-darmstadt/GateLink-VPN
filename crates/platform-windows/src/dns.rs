// SPDX-License-Identifier: GPL-3.0-or-later
//! DNS on Windows: a rule in the Name Resolution Policy Table (NRPT) sends the names under the profile's
//! domains, or every name when all traffic goes through the VPN, to the VPN's DNS servers. The rule is a
//! registry key the DNS client reads; it is removed when the session ends and, after a crash, at the next start.

use gatelinkvpn_core::net::DnsName;
use std::ffi::OsStr;
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_DWORD, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SZ,
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegSetValueExW,
};

/// Our rule's key. The GUID is ours and fixed, so a rule left behind is found again.
const RULE: &str = "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig\\{5A0E1F7C-2B6D-4E83-9C41-7D3F0A6B8E25}";
/// "use the DNS servers named in the rule"
const GENERIC_DNS: u32 = 0x8;
const RULE_VERSION: u32 = 2;

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn set(key: HKEY, name: &str, kind: u32, data: &[u8]) -> Result<(), String> {
    // SAFETY: an open key, a NUL-terminated name and a buffer with its length
    let rc = unsafe {
        RegSetValueExW(
            key,
            wide(name).as_ptr(),
            0,
            kind,
            data.as_ptr(),
            data.len() as u32,
        )
    };
    (rc == ERROR_SUCCESS)
        .then_some(())
        .ok_or_else(|| format!("registry value {name}: Windows error {rc}"))
}

fn bytes(w: &[u16]) -> Vec<u8> {
    w.iter().flat_map(|c| c.to_le_bytes()).collect()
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
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: a NUL-terminated path and a valid out-pointer; the key is closed below
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                wide(RULE).as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("DNS rule: Windows error {rc}"));
        }
        // REG_MULTI_SZ: each string ends with NUL, the list with one more
        let mut multi: Vec<u16> = names
            .iter()
            .flat_map(|n| OsStr::new(n).encode_wide().chain(Some(0)))
            .collect();
        multi.push(0);
        let list = servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(";");
        let result = set(key, "Version", REG_DWORD, &RULE_VERSION.to_le_bytes())
            .and_then(|()| set(key, "Name", REG_MULTI_SZ, &bytes(&multi)))
            .and_then(|()| set(key, "GenericDNSServers", REG_SZ, &bytes(&wide(&list))))
            .and_then(|()| set(key, "ConfigOptions", REG_DWORD, &GENERIC_DNS.to_le_bytes()))
            .and_then(|()| {
                set(
                    key,
                    "Comment",
                    REG_SZ,
                    &bytes(&wide("GateLink VPN (removed when the VPN ends)")),
                )
            });
        // SAFETY: our key, closed once
        unsafe { RegCloseKey(key) };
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
    // SAFETY: a NUL-terminated path
    let rc = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, wide(RULE).as_ptr()) };
    rc != ERROR_FILE_NOT_FOUND && rc == ERROR_SUCCESS
}
