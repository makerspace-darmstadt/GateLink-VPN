// SPDX-License-Identifier: GPL-3.0-or-later
//! Lab check for the Windows service without the GUI: what the app does when it connects. It sends a request
//! over the service's pipe, prints the events and log lines that come back, pings through the tunnel once it is
//! up and asks the service to disconnect. Run as an ordinary user, from the folder the service's program is in
//! (the service serves programs from there only).
//!
//!   svcclient
//!
//! Settings come from the environment, so secrets stay off the command line:
//!   FGT_GATEWAY, EAP_ID, EAP_SECRET, GW_CERT_NAME, GW_CA_FILE (one PEM certificate)   required
//!   TRANSPORT (udp | tcp), ROUTES=full, DNS_DOMAINS ("a.example,b.example"), PING_TARGET, HOLD (seconds)
//!   PIPE  another pipe than the service's (to see the app refuse one that isn't the system's)

#[cfg(not(windows))]
fn main() {
    eprintln!("svcclient: Windows only");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    if let Err(e) = imp::run() {
        println!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
mod imp {
    use gatelinkvpn_core::protocol::{BackendEvent, BackendRequest};
    use gatelinkvpn_core::session::{Control, Event, Sink};
    use gatelinkvpn_platform_windows::{launcher, pipe};
    use serde_json::json;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    fn var(name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    }

    fn need(name: &str) -> Result<String, String> {
        var(name).ok_or(format!("{name} is not set"))
    }

    fn request() -> Result<BackendRequest, String> {
        let pem = std::fs::read_to_string(need("GW_CA_FILE")?).map_err(|e| e.to_string())?;
        let ca: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let tcp = var("TRANSPORT").as_deref() == Some("tcp");
        let full = var("ROUTES").as_deref() == Some("full");
        let domains: Vec<String> = var("DNS_DOMAINS")
            .map(|d| d.split(',').map(str::to_string).collect())
            .unwrap_or_default();
        let v = json!({
            "gateway": need("FGT_GATEWAY")?,
            "backup_gateways": [],
            "ike_port": if tcp { 4500 } else { 500 },
            "transport": if tcp { "tcp" } else { "udp" },
            "gateway_auth": {"Certificate": {"name": need("GW_CERT_NAME")?, "anchors": {"Pinned": [ca]}}},
            "psk": null,
            "auth": {"Eap": {"identity": {"User": need("EAP_ID")?}, "secret": need("EAP_SECRET")?}},
            "local_id": null,
            "dh_groups": [20],
            "kems": ["ml-kem-1024"],
            "ike_proposals": ["aes256gcm-prfsha384"],
            "esp_proposals": ["aes256gcm-prfsha384"],
            "pfs": true,
            "natt_keepalive": 20,
            "ifname": "gatelinkvpn0",
            "mtu": 1400,
            "routes": if full { json!("Full") } else { json!("Gateway") },
            "block_ipv6": full,
            "ipv6": false,
            "set_dns": full || !domains.is_empty(),
            "dns_domains": domains,
            "ppk": null,
            "verbose": false,
        });
        serde_json::from_value(v).map_err(|e| format!("request: {e}"))
    }

    fn ping(target: &str, size: &str) {
        let ok = std::process::Command::new("ping")
            .args(["-n", "3", "-w", "2000", "-l", size, target])
            .stdout(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        println!(
            "PING {target} size={size}: {}",
            if ok { "ok" } else { "FAILED" }
        );
    }

    pub fn run() -> Result<(), String> {
        let req = request()?;
        let control = Arc::new(Control::default());
        let c = control.clone();
        let send: Sink = Arc::new(move |e| match e {
            Event::Backend(BackendEvent::Connected) => {
                println!("EVENT connected");
                let c = c.clone();
                // not on the thread that reads the service's answers
                std::thread::spawn(move || {
                    if let Some(t) = var("PING_TARGET") {
                        ping(&t, "56");
                        ping(&t, "1300");
                    }
                    if let Some(s) = var("HOLD").and_then(|s| s.parse().ok()) {
                        std::thread::sleep(Duration::from_secs(s));
                    }
                    c.disconnect();
                });
            }
            Event::Backend(b) => println!("EVENT {}", b.to_line()),
            Event::Log(l) => println!("{l}"),
            Event::Error(m) => println!("ERROR {m}"),
            Event::Elevating | Event::Finished => {}
        });
        let name = var("PIPE").unwrap_or_else(|| pipe::NAME.to_string());
        launcher::run_at(&name, &req, &control, &AtomicBool::new(false), send)
    }
}
