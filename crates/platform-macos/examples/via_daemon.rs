// SPDX-License-Identifier: GPL-3.0-or-later
//! Lab check of the helper daemon without the GUI: send one request through the daemon's socket, as the app
//! does, print what comes back, disconnect after HOLD seconds. macOS, as the logged-in user (not root).
//!
//!   FGT_GATEWAY, EAP_ID, EAP_SECRET, GW_CERT_NAME, GW_CA_FILE     required
//!   ROUTES=full, DNS_DOMAINS ("a,b"), TRANSPORT=tcp, FGT_IKE_PORT, HOLD (5)

#[cfg(not(target_os = "macos"))]
fn main() {}

#[cfg(target_os = "macos")]
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

#[cfg(target_os = "macos")]
fn run() -> Result<(), String> {
    use gatelinkvpn_core::engine::HelperLauncher;
    use gatelinkvpn_core::net::{DnsName, Port, Secret, Transport};
    use gatelinkvpn_core::protocol::{
        BackendEvent, CertDer, ClientAuth, EapIdentity, GatewayAuth, Routes, TrustAnchors,
    };
    use gatelinkvpn_core::session::{Control, Event, Sink};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    let var = |n: &str| std::env::var(n).ok().filter(|v| !v.is_empty());
    let need = |n: &str| var(n).ok_or(format!("{n} is not set"));
    let mut req = gatelinkvpn_core::protocol::sample_request();
    req.gateway = need("FGT_GATEWAY")?.parse()?;
    let ca = need("GW_CA_FILE")?;
    let certs: Vec<CertDer> = gatelinkvpn_core::tls::certs_from_blob(
        &std::fs::read(&ca).map_err(|e| format!("{ca}: {e}"))?,
    )
    .into_iter()
    .filter_map(|c| CertDer::new(c.as_ref().to_vec()).ok())
    .collect();
    req.gateway_auth = GatewayAuth::Certificate {
        name: need("GW_CERT_NAME")?.parse()?,
        anchors: TrustAnchors::Pinned(
            certs
                .try_into()
                .map_err(|_| format!("{ca}: no certificate"))?,
        ),
    };
    req.psk = None;
    req.auth = ClientAuth::Eap {
        identity: EapIdentity::User(need("EAP_ID")?.parse()?),
        secret: Secret::new(need("EAP_SECRET")?)?,
    };
    req.transport = match var("TRANSPORT").as_deref() {
        Some("tcp") => Transport::Tcp,
        _ => Transport::Udp,
    };
    req.ike_port = match (var("FGT_IKE_PORT"), req.transport) {
        (Some(p), _) => p.parse()?,
        (None, Transport::Udp) => Port::new(500).expect("nonzero"),
        (None, Transport::Tcp) => Port::new(4500).expect("nonzero"),
    };
    req.routes = if var("ROUTES").as_deref() == Some("full") {
        Routes::Full
    } else {
        Routes::Gateway
    };
    req.ipv6 = false;
    req.dns_domains = var("DNS_DOMAINS")
        .map(|l| DnsName::parse_list(&l))
        .transpose()?
        .unwrap_or_default();
    req.check()?;

    let hold = var("HOLD").and_then(|h| h.parse().ok()).unwrap_or(5);
    let control = Arc::new(Control::default());
    let c = control.clone();
    let send: Sink = Arc::new(move |e| match e {
        Event::Backend(b) => {
            println!("EVENT {}", b.to_line());
            if matches!(b, BackendEvent::Connected) {
                let c = c.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_secs(hold));
                    println!("CLIENT asks to disconnect");
                    c.disconnect();
                });
            }
        }
        Event::Log(l) => println!("{l}"),
        _ => {}
    });
    let launcher = gatelinkvpn_platform_macos::launcher::Daemon;
    if let Some(missing) = launcher.missing_engine() {
        return Err(missing);
    }
    launcher.run(&req, &control, &AtomicBool::new(false), send)
}
