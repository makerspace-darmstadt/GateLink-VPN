// SPDX-License-Identifier: GPL-3.0-or-later
//! Lab check for the engine and the tunnel device without pkexec, systemd and the GUI around them: start charon,
//! negotiate with a real gateway, print what it assigned, optionally bring the tunnel up and ping through it,
//! disconnect. Linux and macOS, as root (it uses /run/fgipsec, on macOS /var/run/fgipsec); Windows, as
//! administrator (C:\ProgramData\fgipsec\run).
//!
//!   probe <charon binary>
//!
//! Settings come from the environment, so secrets stay off the command line:
//!   FGT_GATEWAY                               required
//!   EAP_ID, EAP_SECRET                        sign in with a username and password, or
//!   CLIENT_CERT, CLIENT_KEY (files)           with a certificate (certificate gateway authentication only), or
//!   CLIENT_IMPORT (a .p12 or PEM file), CLIENT_PASSPHRASE   with a certificate imported as the app does it
//!   TRANSPORT (udp | tcp), FGT_IKE_PORT (500; with tcp the gateway's ike-tcp-port, 4500)
//!   GW_CERT_NAME (CN=<gateway>), GW_CA_FILE (system store)   certificate gateway authentication, the default
//!   FGT_PSK                                   pre-shared key instead of a certificate
//!   KEMS ("ml-kem-1024,ml-kem-768"; "" for classical), PROPOSAL (aes256gcm-prfsha384), PFS (1)
//!   FGT_BACKUPS ("a,b")                       backup gateways, tried when the one before doesn't answer
//!   PPK_ID, PPK_SECRET, PPK_REQUIRED (yes)    post-quantum pre-shared key (RFC 8784)
//!   IPV6 (1)                                  ask for an IPv6 address and networks too
//!   PING6_TARGET                              with PING_TARGET: also ping this IPv6 address through the tunnel
//!   PING_TARGET                               set up the tunnel device and ping this address through it
//!   ROUTES (full | "10.0.0.0/8,fd00:10::/64")  all traffic, or only these networks, as the profile's routing
//!                                             choices; unset: the gateway's routes
//!   OWN_DNS ("192.0.2.53,...")                DNS servers of our own instead of the gateway's
//!   HOLD (seconds)                            keep the tunnel up that long after the pings
//!   DNS_DOMAINS ("a.example,b.example")       macOS: set up the VPN's DNS servers for these domains (with
//!                                             ROUTES=full for every name) and print the system's resolvers;
//!                                             Windows: the same as a DNS policy rule, and print the policy
//!   DNS (1)                                   the same with no domains of our own: only those the gateway pushes
//!                                             (they are added to DNS_DOMAINS in any case, as the helper does)
//!   RESOLVE ("host.a.example")                look this name up with the system's resolver while the tunnel is up

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn main() {
    if let Err(e) = probe::run() {
        // "error" in the line: the lab scripts show only lines they know, and this one must be among them
        eprintln!("probe ended with an error: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn main() {
    eprintln!("probe runs on Linux and macOS only");
    std::process::exit(2);
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod probe {
    use fgipsec_core::engine::{Engine, Established, TunnelDevice, TunnelOpts};
    use fgipsec_core::net::{DhGroup, Host, IfName, Kem, Mtu, Port, Secret, Transport};
    use fgipsec_core::protocol::{CertDer, ClientAuth, EapIdentity, GatewayAuth, TrustAnchors};
    #[cfg(target_os = "linux")]
    use fgipsec_platform_linux::tunnel::Tunnel;
    #[cfg(target_os = "macos")]
    use fgipsec_platform_macos::tunnel::Tunnel;
    #[cfg(windows)]
    use fgipsec_platform_windows::tunnel::Tunnel;
    use fgipsec_strongswan::StrongswanEngine;
    use fgipsec_strongswan::charon::{self, ConnParams};
    use std::time::Duration;
    use vec1::Vec1;

    fn var(name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    }

    fn need(name: &str) -> Result<String, String> {
        var(name).ok_or_else(|| format!("{name} is not set"))
    }

    fn params(transport: Transport) -> Result<ConnParams, String> {
        let gateway: Host = need("FGT_GATEWAY")?.parse()?;
        let proposal = var("PROPOSAL")
            .unwrap_or_else(|| "aes256gcm-prfsha384".into())
            .parse()?;
        let kems = match std::env::var("KEMS") {
            Err(_) => Kem::ALL.to_vec(),
            Ok(list) => list
                .split(',')
                .filter(|k| !k.is_empty())
                .map(|k| {
                    serde_json::from_value(serde_json::Value::String(k.into()))
                        .map_err(|e| e.to_string())
                })
                .collect::<Result<_, _>>()?,
        };
        let (gateway_auth, psk) = match var("FGT_PSK") {
            Some(psk) => (GatewayAuth::Psk, Some(Secret::new(psk)?)),
            None => {
                let name = match (var("GW_CERT_NAME"), &gateway) {
                    (Some(n), _) => n.parse()?,
                    (None, Host::Name(n)) => fgipsec_core::net::CertName::for_host(n),
                    (None, Host::Ip(_)) => {
                        return Err("GW_CERT_NAME is needed for an IP address".into());
                    }
                };
                let anchors = match var("GW_CA_FILE") {
                    None => TrustAnchors::System,
                    Some(file) => {
                        let data = std::fs::read(&file).map_err(|e| format!("{file}: {e}"))?;
                        let certs = fgipsec_core::tls::certs_from_blob(&data)
                            .into_iter()
                            .filter_map(|c| CertDer::new(c.as_ref().to_vec()).ok())
                            .collect();
                        TrustAnchors::Pinned(
                            Vec1::try_from_vec(certs)
                                .map_err(|_| format!("{file}: no certificate"))?,
                        )
                    }
                };
                (GatewayAuth::Certificate { name, anchors }, None)
            }
        };
        let ppk = match std::env::var("PPK_ID") {
            Ok(id) if !id.is_empty() => Some(fgipsec_core::protocol::PpkRequest {
                id: id.parse()?,
                secret: Secret::new(std::env::var("PPK_SECRET").unwrap_or_default())
                    .map_err(|_| "PPK_SECRET is empty")?,
                required: std::env::var("PPK_REQUIRED").map_or(true, |v| v != "no"),
            }),
            _ => None,
        };
        let backups = var("FGT_BACKUPS")
            .map(|l| fgipsec_core::net::Host::parse_list(&l))
            .transpose()?
            .unwrap_or_default()
            .into_iter()
            .map(|gateway| fgipsec_core::protocol::BackupGateway {
                gateway,
                cert_name: None,
            })
            .collect();
        Ok(ConnParams {
            ppk,
            backups,
            gateway,
            ike_port: match (var("FGT_IKE_PORT"), transport) {
                (Some(p), _) => p.parse()?,
                (None, Transport::Udp) => Port::new(500).expect("nonzero"),
                (None, Transport::Tcp) => Port::new(4500).expect("nonzero"),
            },
            transport,
            ike_proposals: Vec1::new(proposal),
            dh_groups: Vec1::new(DhGroup::Ecp384),
            kems,
            esp_proposals: Vec1::new(proposal),
            pfs: var("PFS").is_none_or(|v| v != "0"),
            ipv6: var("IPV6").is_none_or(|v| v != "0"),
            local_id: None,
            auth: match var("CLIENT_CERT") {
                None if var("CLIENT_IMPORT").is_some() => {
                    use fgipsec_core::clientcert;
                    let file = need("CLIENT_IMPORT")?;
                    let pem = clientcert::import(
                        file.as_ref(),
                        None,
                        var("CLIENT_PASSPHRASE").as_deref(),
                    )
                    .map_err(|e| format!("{file}: {e:?}"))?;
                    let (cert, key) = clientcert::from_imported(&pem)?;
                    println!(
                        "IMPORTED {}",
                        clientcert::describe(&pem).unwrap_or_default()
                    );
                    ClientAuth::Certificate { cert, key }
                }
                Some(cert) => {
                    let key = need("CLIENT_KEY")?;
                    let (cert, key) = fgipsec_core::clientcert::load(cert.as_ref(), key.as_ref())?;
                    ClientAuth::Certificate { cert, key }
                }
                None => ClientAuth::Eap {
                    identity: EapIdentity::User(need("EAP_ID")?.parse()?),
                    secret: Secret::new(need("EAP_SECRET")?)?,
                },
            },
            gateway_auth,
            psk,
        })
    }

    /// DNS_DOMAINS set, or everything through the tunnel: the cases in which the VPN's DNS servers get used.
    fn wants_dns() -> bool {
        // Linux: only when asked for. There charon's `resolve` plugin hands the servers to the system's resolvconf,
        // or writes them to a file in the run directory when there is none.
        var("DNS_DOMAINS").is_some()
            || var("DNS").is_some()
            || var("OWN_DNS").is_some()
            || (cfg!(any(target_os = "macos", windows)) && var("ROUTES").as_deref() == Some("full"))
    }

    /// Three pings with `size` bytes, two seconds for each answer.
    fn ping(size: &str, target: &str) -> std::process::Command {
        let v6 = target.contains(':');
        let mut c;
        if cfg!(windows) {
            c = std::process::Command::new("ping");
            c.args(["-n", "3", "-w", "2000", "-l", size]);
        } else if cfg!(target_os = "macos") {
            // macOS: a program of its own for IPv6, and no per-answer timeout there
            c = std::process::Command::new(if v6 { "/sbin/ping6" } else { "/sbin/ping" });
            c.args(["-c", "3", "-s", size]);
            if !v6 {
                c.args(["-W", "2000"]);
            }
        } else {
            c = std::process::Command::new("ping");
            c.args(["-c", "3", "-W", "2", "-s", size]);
        }
        c.arg(target);
        c
    }

    /// Address and routes on the tunnel device, then pings with small and large packets.
    fn ping_through(
        est: &Established,
        transport: Transport,
        ifname: IfName,
        target: &str,
    ) -> Result<(), String> {
        // ROUTES=full: everything through the tunnel, as the profile's "All traffic"; a list: "Only these networks"
        let (routes, routes6) = match var("ROUTES").as_deref() {
            None => (None, None),
            Some("full") => (
                Some(vec![fgipsec_core::net::Ipv4Net::ALL]),
                Some(vec![fgipsec_core::net::Ipv6Net::ALL]),
            ),
            Some(list) => {
                let (v4, v6) = fgipsec_core::net::parse_networks(list)?;
                (Some(v4), Some(v6))
            }
        };
        let own_dns = var("OWN_DNS")
            .map(|l| fgipsec_core::config::Network::parse_dns_servers(&l))
            .transpose()?
            .unwrap_or_default();
        let opts = TunnelOpts {
            ifname,
            mtu: Mtu::try_from(1400)?,
            routes,
            routes6,
            block_ipv6: var("ROUTES").as_deref() == Some("full"),
            set_dns: wants_dns(),
            dns_servers: own_dns,
            pushed_dns_domains: true,
            // the profile's domains and the gateway's, as the helper's session merges them
            dns_domains: est.match_domains(
                &var("DNS_DOMAINS")
                    .map(|l| fgipsec_core::net::DnsName::parse_list(&l))
                    .transpose()?
                    .unwrap_or_default(),
            ),
        };
        // what the helper's session does around the device: its warnings, and the profile's DNS servers in the
        // place of the gateway's
        for w in fgipsec_helper::session::override_warnings(est, &opts) {
            println!("{w}");
        }
        let (hosts, hosts6) = est.dns_hosts(&opts);
        println!(
            "DNSROUTES {:?} {:?}",
            hosts.iter().map(ToString::to_string).collect::<Vec<_>>(),
            hosts6.iter().map(ToString::to_string).collect::<Vec<_>>()
        );
        let mut est = est.clone();
        if opts.set_dns && !opts.dns_servers.is_empty() {
            est.dns = opts.dns_servers.clone();
        }
        let est = &est;
        let log = |l: String| eprintln!("tunnel: {l}");
        #[cfg(target_os = "linux")]
        let mut tun = match transport {
            Transport::Udp => Tunnel::create(&opts, &log)?,
            Transport::Tcp => Tunnel::attach(&opts.ifname, &log)?,
        };
        #[cfg(target_os = "macos")]
        let mut tun = {
            let _ = transport;
            Tunnel::attach(&opts.ifname, &log)?
        };
        #[cfg(windows)]
        let mut tun = {
            let _ = transport;
            Tunnel::attach(&log)?
        };
        let result = tun.configure(est, &opts, &log).and_then(|()| {
            for w in fgipsec_helper::session::dns_warnings(est, &opts, tun.routes(), tun.routes6())
            {
                println!("{w}");
            }
            println!(
                "TUNNEL {} routes={:?} routes6={:?}",
                opts.ifname,
                tun.routes(),
                tun.routes6()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            );
            let target6 = var("PING6_TARGET");
            let pings = ["56", "1300"]
                .into_iter()
                .map(|size| (size, target))
                .chain(target6.as_deref().map(|t| ("56", t)))
                .chain(target6.as_deref().map(|t| ("1300", t)));
            if wants_dns() && cfg!(target_os = "macos") {
                // configd rebuilds the resolver list a moment after the entry is added
                std::thread::sleep(Duration::from_secs(2));
                let out = std::process::Command::new("/usr/sbin/scutil")
                    .arg("--dns")
                    .output()
                    .map_err(|e| format!("scutil: {e}"))?;
                let text = String::from_utf8_lossy(&out.stdout);
                // the resolver list up to the scoped section: where our entry shows
                let shown = text.split("DNS configuration (for scoped").next();
                println!("RESOLVERS\n{}", shown.unwrap_or_default().trim_end());
            }
            if wants_dns() && cfg!(windows) {
                let out = std::process::Command::new("netsh")
                    .args(["namespace", "show", "effectivepolicy"])
                    .output()
                    .map_err(|e| format!("netsh: {e}"))?;
                println!(
                    "RESOLVERS\n{}",
                    String::from_utf8_lossy(&out.stdout).trim_end()
                );
            }
            if let Some(name) = var("RESOLVE") {
                use std::net::ToSocketAddrs;
                match (name.as_str(), 0).to_socket_addrs() {
                    Ok(a) => println!(
                        "RESOLVE {name}: {:?}",
                        a.map(|a| a.ip().to_string()).collect::<Vec<_>>()
                    ),
                    Err(e) => println!("RESOLVE {name}: FAILED ({e})"),
                }
            }
            for (size, target) in pings {
                let ok = ping(size, target)
                    .stdout(std::process::Stdio::null())
                    .status()
                    .map_err(|e| format!("ping: {e}"))?
                    .success();
                println!(
                    "PING {target} size={size}: {}",
                    if ok { "ok" } else { "FAILED" }
                );
                if !ok {
                    return Err(format!("no answer from {target} through the tunnel"));
                }
            }
            if let Some(s) = var("HOLD").and_then(|s| s.parse().ok()) {
                std::thread::sleep(Duration::from_secs(s));
            }
            Ok(())
        });
        tun.down(&log);
        result
    }

    pub fn run() -> Result<(), String> {
        let binary = std::env::args()
            .nth(1)
            .ok_or("usage: probe <charon binary>")?;
        let transport = match var("TRANSPORT").as_deref() {
            None | Some("udp") => Transport::Udp,
            Some("tcp") => Transport::Tcp,
            Some(t) => return Err(format!("TRANSPORT {t}: udp or tcp")),
        };
        let params = params(transport)?;
        #[cfg(target_os = "linux")]
        let ifname: IfName = match transport {
            Transport::Udp => "fgprobe0".parse()?,
            Transport::Tcp => charon::next_tun_name()?,
        };
        #[cfg(target_os = "macos")]
        let _lock = {
            let lock = charon::lock()?;
            let stale = charon::kill_stale();
            let routes = fgipsec_platform_macos::route::purge();
            println!("CLEANUP stale charon={stale} routes={routes}");
            lock
        };
        #[cfg(windows)]
        let _lock = {
            let lock = charon::lock()?;
            let stale = fgipsec_strongswan::charon::kill_stale();
            let routes = fgipsec_platform_windows::route::purge();
            let dns = fgipsec_platform_windows::dns::remove();
            println!("CLEANUP stale charon={stale} routes={routes} dns rule={dns}");
            lock
        };
        // Linux: the name the DNS servers are given to resolvconf under, as the helper does; none with servers of
        // our own, which charon then doesn't ask for
        #[cfg(target_os = "linux")]
        let dns_name = (wants_dns() && var("OWN_DNS").is_none())
            .then(|| charon::resolvconf_name(&ifname, charon::resolvconf_target().as_deref()));
        #[cfg(not(target_os = "linux"))]
        let dns_name = wants_dns().then(|| "fgattr".to_string());
        let conf = charon::write_config(&charon::config_for(
            &binary,
            20,
            var("VERBOSE").is_some(),
            dns_name.as_deref(),
            transport,
        ))?;
        let mut engine =
            StrongswanEngine::start(&binary, &conf, params, false, |l| eprintln!("{l}"))?;
        #[cfg(any(target_os = "macos", windows))]
        let ifname: IfName = engine.tun_name(Duration::from_secs(5))?;
        let mut result = engine.connect(&std::sync::atomic::AtomicBool::new(false), &|l| {
            eprintln!("{l}")
        });
        if let Ok(est) = &result {
            println!(
                "ESTABLISHED transport={transport} gateway={} vip={} remote_ts={:?} split_include={:?}",
                est.gateway,
                est.vip,
                est.remote_ts
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                est.split_include
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            );
            println!(
                "DNS {:?} domains={:?}",
                est.dns,
                est.dns_domains
                    .iter()
                    .map(|d| d.as_str())
                    .collect::<Vec<_>>()
            );
            println!(
                "IPV6 vip={:?} remote_ts={:?} split_include={:?}",
                est.v6.vip,
                est.v6
                    .remote_ts
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                est.v6
                    .split_include
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            );
            engine.watch()?;
            if let Some(target) = var("PING_TARGET")
                && let Err(e) = ping_through(est, transport, ifname, &target)
            {
                result = Err(e);
            }
            println!(
                "ended within 2 s: {:?}",
                engine.ended(Duration::from_secs(2))
            );
        }
        engine.disconnect();
        engine.stop(Duration::from_secs(5));
        result.map(drop)
    }
}
