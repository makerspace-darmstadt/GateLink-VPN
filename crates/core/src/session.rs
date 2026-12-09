// SPDX-License-Identifier: GPL-3.0-or-later
//! The unprivileged side of a connection: check the settings, do the SAML login in-process (browser plus a local
//! callback listener), then hand the request to the privileged helper through the system's `HelperLauncher`.
//!
//!   * the request (settings + PSK + one-time token) goes to the helper as one JSON line, never on argv;
//!   * afterwards the channel is a control channel: "disconnect" or EOF (app closed/crashed) => teardown;
//!   * progress comes back as `@@{json}` lines, other lines are log output (see `protocol`).

use crate::config::{
    self, Config, FortiGate, GatewayAuthMethod, Profile, RouteMode, UserAuth, Vpn,
};
use crate::engine::HelperLauncher;
use crate::net::{Host, Port, Secret};
use crate::protocol::{
    BackendEvent, BackendRequest, BackupGateway, CertDer, ClientAuth, EapIdentity, GatewayAuth,
    PpkRequest, Routes, TrustAnchors,
};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use vec1::Vec1;

pub enum Event {
    Log(String),
    /// progress, from SAML or from the privileged helper
    Backend(BackendEvent),
    Elevating,
    Error(String),
    Finished,
}

/// Where a session's events go. The app also wakes its UI in it.
pub type Sink = Arc<dyn Fn(Event) + Send + Sync>;

/// The helper's control channel while it runs: a line "disconnect" asks it to tear down, closing it does too.
#[derive(Default)]
pub struct Control {
    channel: Mutex<Option<Box<dyn Write + Send>>>,
}

impl Control {
    /// The helper runs and listens on `channel`.
    pub fn attach(&self, channel: Box<dyn Write + Send>) {
        *self.channel.lock().unwrap() = Some(channel);
    }

    /// Close the channel: the helper tears down, whatever it was doing.
    pub fn detach(&self) {
        self.channel.lock().unwrap().take();
    }

    /// Ask the helper to disconnect, if it runs.
    pub fn disconnect(&self) {
        if let Some(c) = self.channel.lock().unwrap().as_mut() {
            let _ = c.write_all(b"disconnect\n");
            let _ = c.flush();
        }
    }
}

pub struct Session {
    control: Arc<Control>,
    cancel: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Session {
    pub fn start(
        cfg: &Config,
        profile: &Profile,
        launcher: Arc<dyn HelperLauncher>,
        send: Sink,
    ) -> Session {
        let control = Arc::new(Control::default());
        let cancel = Arc::new(AtomicBool::new(false));
        let (cfg, profile) = (cfg.clone(), profile.clone());
        let (ct, cn) = (control.clone(), cancel.clone());
        let thread = std::thread::spawn(move || {
            if let Err(e) = run(&cfg, &profile, launcher.as_ref(), &ct, &cn, send.clone()) {
                send(Event::Error(e));
            }
            send(Event::Finished);
        });
        Session {
            control,
            cancel,
            thread: Some(thread),
        }
    }

    pub fn disconnect(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        self.control.disconnect();
    }

    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(|t| t.is_finished())
    }

    pub fn shutdown(mut self, timeout: Duration) {
        self.disconnect();
        let t0 = Instant::now();
        while !self.is_finished() && t0.elapsed() < timeout {
            std::thread::sleep(Duration::from_millis(50));
        }
        self.control.detach(); // EOF => the helper tears down regardless
        if let Some(t) = self.thread.take()
            && t.is_finished()
        {
            let _ = t.join();
        }
    }
}

/// "error: can't connect without {what}", with why it's needed and where to enter it (see `diag`).
fn missing(what: &str, why: &str, help: &str) -> String {
    crate::diag("error", &format!("can't connect without {what}"), why, help)
}

fn no_token() -> String {
    crate::diag(
        "error",
        "the SSO login gave no token",
        "the login page finished without handing one over",
        "connect again and sign in once more",
    )
}

/// How FortiGate connection `p` authenticates: SSO -> (UID, SAML token), EAP login -> (username, password),
/// certificate -> the files' contents read here as the user, else PSK only.
pub fn client_auth(
    cfg: &Config,
    p: &FortiGate,
    sso_token: Option<Secret>,
) -> Result<ClientAuth, String> {
    let missing = || {
        missing(
            "a username and password",
            "with SSO off, this connection signs in with them",
            "enter them under Sign-in, or turn on Single Sign On",
        )
    };
    match (p.sso.enabled, p.auth.mode) {
        (true, _) => Ok(ClientAuth::Eap {
            identity: EapIdentity::Uid(cfg.uid),
            secret: sso_token.ok_or_else(no_token)?,
        }),
        (false, UserAuth::Eap) => {
            let identity = EapIdentity::User(p.auth.username.clone().ok_or_else(missing)?);
            let secret = Secret::new(p.auth.password.clone()).map_err(|_| missing())?;
            Ok(ClientAuth::Eap { identity, secret })
        }
        (false, UserAuth::None) => Ok(ClientAuth::PskOnly),
        (false, UserAuth::Certificate) => {
            let none = || {
                self::missing(
                    "the certificate and its private key",
                    "this connection signs in with a certificate",
                    "choose the certificate's file under Sign-in",
                )
            };
            let cert = p.auth.cert_file.as_ref().ok_or_else(none)?;
            let key = p.auth.key_file.as_ref().map(|f| f.as_path());
            let (cert, key) =
                crate::clientcert::load_to_connect(cert.as_path(), key, &p.auth.cert_passphrase)?;
            Ok(ClientAuth::Certificate { cert, key })
        }
    }
}

/// The backend request for FortiGate connection `p` with pre-shared key `psk`. The settings' types already guarantee
/// valid values; this refuses what's missing.
pub fn build_request(
    cfg: &Config,
    psk: &str,
    p: &FortiGate,
    auth: ClientAuth,
) -> Result<BackendRequest, String> {
    let proposals = |v: &[crate::net::Proposal], phase: &str| {
        Vec1::try_from_vec(v.to_vec()).map_err(|_| {
            missing(
                &format!("a {phase} proposal"),
                "it says which encryption the gateway may choose",
                &format!("select one under Advanced → {phase}"),
            )
        })
    };
    let custom_dns = p.network.dns_mode == config::DnsMode::Custom;
    let routes = match p.network.route_mode {
        RouteMode::Gateway => Routes::Gateway,
        RouteMode::Full => Routes::Full,
        RouteMode::Custom => {
            if p.network.custom_routes.is_empty() && p.network.custom_routes6.is_empty() {
                return Err(missing(
                    "a network to route",
                    "routing is set to only listed networks, and the list is empty",
                    "enter one under Advanced → Network, or choose another routing option",
                ));
            }
            Routes::Custom {
                v4: p.network.custom_routes.clone(),
                v6: p.network.custom_routes6.clone(),
            }
        }
    };
    Ok(BackendRequest {
        gateway: p.gateway.clone().ok_or_else(|| {
            missing(
                "a remote gateway",
                "it's the FortiGate's address",
                "enter it under Connection → Remote Gateway",
            )
        })?,
        backup_gateways: backup_gateways(p)?,
        ike_port: p.contact_port(),
        transport: p.ike.transport,
        gateway_auth: gateway_auth(p)?,
        psk: if p.needs_psk() {
            Some(Secret::new(psk.to_string()).map_err(|_| {
                missing(
                    "a pre-shared key",
                    "the FortiGate proves who it is with it, also when you sign in with SSO. Ask your administrator for it",
                    "enter it under Connection → Pre-shared Key",
                )
            })?)
        } else {
            None
        },
        auth,
        local_id: p.ike.local_id.clone(),
        dh_groups: Vec1::try_from_vec(p.ike.dh_groups.clone()).map_err(|_| {
            missing(
                "a DH group",
                "Phase 1 needs one for the key exchange",
                "select one under Advanced → Phase 1",
            )
        })?,
        kems: p.ike.kems.clone(),
        ike_proposals: proposals(&p.ike.proposals, "Phase 1")?,
        esp_proposals: proposals(&p.esp.proposals, "Phase 2")?,
        pfs: p.esp.pfs,
        natt_keepalive: p.ike.natt_keepalive,
        ifname: p.network.ifname.clone(),
        mtu: p.network.mtu,
        routes,
        block_ipv6: p.network.block_ipv6,
        ipv6: p.network.ipv6,
        set_dns: p.network.set_dns(),
        // what is typed in under Custom counts only while Custom is chosen
        dns_servers: if custom_dns {
            p.network.dns_servers.clone()
        } else {
            Vec::new()
        },
        dns_domains: if custom_dns {
            p.network.dns_domains.clone()
        } else {
            Vec::new()
        },
        pushed_dns_domains: p.network.dns_mode == config::DnsMode::Gateway,
        ppk: ppk(p)?,
        verbose: cfg.verbose,
    })
}

/// The post-quantum pre-shared key, when the profile uses one; Err when its identity or the key is missing.
fn ppk(p: &FortiGate) -> Result<Option<PpkRequest>, String> {
    if !p.ppk.enabled {
        return Ok(None);
    }
    let why = "the connection is set to use one, and the gateway expects it";
    Ok(Some(PpkRequest {
        id: p.ppk.id.clone().ok_or_else(|| {
            missing(
                "the identity of the post-quantum pre-shared key",
                why,
                "enter it under Advanced → Phase 1 → PPK Identity",
            )
        })?,
        secret: Secret::new(p.ppk.secret.clone()).map_err(|_| {
            missing(
                "a post-quantum pre-shared key",
                why,
                "enter it under Advanced → Phase 1 → Post-quantum Pre-shared Key, or turn it off there",
            )
        })?,
        required: p.ppk.required,
    }))
}

/// The profile's backup gateways as the helper needs them: with the name on each one's certificate when the
/// gateways prove themselves with one.
fn backup_gateways(p: &FortiGate) -> Result<Vec<BackupGateway>, String> {
    let cert = p.gateway_auth.method == GatewayAuthMethod::Certificate;
    p.gateways()
        .into_iter()
        .skip(1)
        .map(|gateway| {
            let cert_name = if cert {
                Some(p.cert_name_for(&gateway).ok_or_else(|| {
                    missing(
                        "the name on the gateways' certificate",
                        &format!("the backup gateway {gateway} is an IP address, so the name can't be taken from it"),
                        "enter it under Connection → Certificate Name",
                    )
                })?)
            } else {
                None
            };
            Ok(BackupGateway { gateway, cert_name })
        })
        .collect()
}

/// How long a gateway gets to accept a connection on its SSO port before the next one is tried.
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// Whether `gateway` accepts a TCP connection on `port`; Err says why not.
fn tcp_probe(gateway: &Host, port: Port) -> Result<(), String> {
    use std::net::{TcpStream, ToSocketAddrs};
    let addrs: Vec<_> = (gateway.to_string(), port.get())
        .to_socket_addrs()
        .map_err(|e| format!("its name can't be resolved ({e})"))?
        .take(4)
        .collect();
    let mut last = "its name has no address".to_string();
    for a in addrs {
        match TcpStream::connect_timeout(&a, PROBE_TIMEOUT) {
            Ok(_) => return Ok(()),
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

/// The first of `gateways` that `probe` finds reachable, as its index. The SSO login is good for one gateway only,
/// so the choice is made before it. Err when none answers.
fn pick_gateway(
    gateways: &[Host],
    port: Port,
    probe: &dyn Fn(&Host) -> Result<(), String>,
    cancel: &AtomicBool,
    log: &dyn Fn(String),
) -> Result<usize, String> {
    for (i, g) in gateways.iter().enumerate() {
        if cancel.load(Ordering::SeqCst) {
            return Ok(0);
        }
        match probe(g) {
            Ok(()) => {
                if i > 0 {
                    log(format!("using the backup gateway {g}"));
                }
                return Ok(i);
            }
            Err(_) if cancel.load(Ordering::SeqCst) => return Ok(0),
            Err(e) => log(format!(
                "{g} doesn't answer on the SSO port {}: {e}",
                port.get()
            )),
        }
    }
    let tried = gateways
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    Err(crate::diag(
        "error",
        "none of the gateways answers",
        &format!("tried {tried} on the SSO port {}", port.get()),
        "check the network connection, Connection → Remote Gateway and Advanced → VPN Settings → Backup Gateways",
    ))
}

/// The largest CA file read: a bundle of a few certificates is some kB, a whole system store about 250 kB.
const MAX_CA_FILE: u64 = 1024 * 1024;

/// How the gateway proves who it is: the pre-shared key, or a certificate with the expected name and the CA
/// certificates it may chain to. A CA file is read here, as the user, so the helper never opens a path it was given.
fn gateway_auth(p: &FortiGate) -> Result<GatewayAuth, String> {
    if p.gateway_auth.method == GatewayAuthMethod::Psk {
        if !p.sso.enabled && p.auth.mode == UserAuth::Certificate {
            return Err(crate::diag(
                "error",
                "can't sign in with a certificate to a gateway that uses the pre-shared key",
                config::CLIENT_CERT_NEEDS_GATEWAY_CERT,
                "choose Certificate under Connection → Gateway Authentication, or another sign-in under Sign-in",
            ));
        }
        return Ok(GatewayAuth::Psk);
    }
    if !p.sso.enabled && p.auth.mode == UserAuth::None {
        return Err(crate::diag(
            "error",
            "can't connect with a gateway certificate and no sign-in",
            config::CERT_NEEDS_USER,
            "choose a sign-in under Sign-in, or Pre-shared Key under Connection → Gateway Authentication",
        ));
    }
    let name = p.cert_name().ok_or_else(|| {
        missing(
            "the name on the gateway's certificate",
            "the gateway is an IP address, so the name can't be taken from it",
            "enter it under Connection → Certificate Name",
        )
    })?;
    let anchors = match &p.gateway_auth.ca_file {
        None => TrustAnchors::System,
        Some(file) => {
            let unusable = |why: &str| {
                crate::diag(
                    "error",
                    "the CA certificate file can't be used",
                    &format!("{file}: {why}"),
                    "choose a PEM or DER file with the CA's certificate under Connection → CA Certificate File, or \
                     clear the field to use the system's certificates",
                )
            };
            let mut data = Vec::new();
            std::fs::File::open(file.as_path())
                .and_then(|f| {
                    std::io::Read::read_to_end(
                        &mut std::io::Read::take(f, MAX_CA_FILE + 1),
                        &mut data,
                    )
                })
                .map_err(|e| unusable(&e.to_string()))?;
            if data.len() as u64 > MAX_CA_FILE {
                return Err(unusable("it's larger than 1 MiB"));
            }
            let certs: Vec<CertDer> = crate::tls::certs_from_blob(&data)
                .into_iter()
                .filter_map(|c| CertDer::new(c.as_ref().to_vec()).ok())
                .collect();
            TrustAnchors::Pinned(
                Vec1::try_from_vec(certs).map_err(|_| unusable("it holds no certificate"))?,
            )
        }
    };
    Ok(GatewayAuth::Certificate { name, anchors })
}

/// Everything that would make the connection fail after the SSO login and the password prompt: all settings, the
/// PSK, and username + password without SSO. Only the SSO token can't be checked yet.
fn preflight(cfg: &Config, psk: &str, p: &FortiGate) -> Result<(), String> {
    build_request(cfg, psk, p, ClientAuth::PskOnly)?;
    if !p.sso.enabled {
        client_auth(cfg, p, None)?;
    }
    Ok(())
}

fn run(
    cfg: &Config,
    p: &Profile,
    launcher: &dyn HelperLauncher,
    control: &Control,
    cancel: &Arc<AtomicBool>,
    send: Sink,
) -> Result<(), String> {
    match &p.vpn {
        Vpn::FortiGate(f) => run_fortigate(cfg, &p.psk, f, launcher, control, cancel, send),
    }
}

fn run_fortigate(
    cfg: &Config,
    psk: &str,
    p: &FortiGate,
    launcher: &dyn HelperLauncher,
    control: &Control,
    cancel: &Arc<AtomicBool>,
    send: Sink,
) -> Result<(), String> {
    if let Some(why) = launcher.missing_engine() {
        return Err(why);
    }
    preflight(cfg, psk, p)?;

    // ---- 1. SAML, unprivileged, in-process (SSO profiles only) ----
    // an SSO token is good for the gateway that issued it: with backups, find one that answers first. Without
    // SSO the helper goes through the list itself.
    let mut chosen = None;
    let sso_token = if p.sso.enabled {
        let gateways = p.gateways();
        let i = if gateways.len() > 1 {
            let s = send.clone();
            pick_gateway(
                &gateways,
                p.sso.port,
                // in the background, so Cancel doesn't wait for a gateway that is silent
                &|g| {
                    let (g, port) = (g.clone(), p.sso.port);
                    crate::saml::in_background(cancel, move || tcp_probe(&g, port))
                        .unwrap_or_else(|_| Err("cancelled".into()))
                },
                cancel,
                &move |m| s(Event::Log(m)),
            )?
        } else {
            0
        };
        if cancel.load(Ordering::SeqCst) {
            return Ok(());
        }
        chosen = Some(i);
        Some(sso_login(cfg, p, &gateways[i], cancel, send.clone())?)
    } else {
        None
    };
    if cancel.load(Ordering::SeqCst) {
        return Ok(());
    }
    let sso_token = sso_token
        .map(|t| Secret::new(t).map_err(|_| no_token()))
        .transpose()?;
    let mut req = build_request(cfg, psk, p, client_auth(cfg, p, sso_token)?)?;
    if let Some(i) = chosen {
        req.use_only(i);
    }

    // ---- 2. IKE + tunnel in the privileged helper ----
    launcher.run(&req, control, cancel, send)
}

/// SAML login; Err("") on user cancel.
fn sso_login(
    cfg: &Config,
    p: &FortiGate,
    gateway: &Host,
    cancel: &Arc<AtomicBool>,
    send: Sink,
) -> Result<String, String> {
    send(Event::Backend(BackendEvent::SamlStart));
    let s2 = send.clone();
    let log: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |m| s2(Event::Log(m)));
    let s3 = send.clone();
    let res = crate::saml::login(
        &crate::saml::SamlParams {
            gateway: gateway.clone(),
            port: p.sso.port,
            uid: cfg.uid,
            verify_cert: p.sso.verify_cert,
            open_browser: p.sso.open_browser,
            timeout: Duration::from_secs(p.sso.timeout.get().into()),
        },
        cancel,
        log,
        &move |url| {
            s3(Event::Backend(BackendEvent::SamlUrl {
                url: url.to_string(),
            }))
        },
    );
    let saml = match res {
        Err(e) if cancel.load(Ordering::SeqCst) => {
            send(Event::Log(format!("SAML: {e}")));
            return Ok(String::new());
        }
        r => r?,
    };
    send(Event::Backend(BackendEvent::SamlOk {
        username: saml.username,
    }));
    Ok(saml.token)
}

/// How long the helper gets to end a session after it was asked to, before the app stops waiting for it.
pub const TEARDOWN_PATIENCE: Duration = Duration::from_secs(20);
/// The same for a helper that hasn't said anything yet: it may not have started at all.
const SILENT_PATIENCE: Duration = Duration::from_secs(2);

/// How forwarding the helper's output ended.
#[derive(Debug, PartialEq)]
pub enum Pumped {
    /// the helper closed its output: the session is over
    Ended,
    /// nothing came within the time given for the first line
    NoAnswer,
    /// the user asked to stop, and the helper didn't end in time. Closing the control channel makes it tear down
    /// on its own.
    Abandoned,
}

/// Forward the helper's lines from `output` to `send` until the helper closes it. Never waits forever: with
/// `first_within`, a helper that says nothing for that long counts as not running, and once `cancel` is set the
/// helper has `TEARDOWN_PATIENCE` to finish. The launcher then closes the control channel.
pub fn pump(
    output: impl std::io::Read + Send + 'static,
    first_within: Option<Duration>,
    cancel: &AtomicBool,
    send: &Sink,
) -> Pumped {
    pump_with(output, first_within, TEARDOWN_PATIENCE, cancel, send)
}

fn pump_with(
    output: impl std::io::Read + Send + 'static,
    first_within: Option<Duration>,
    teardown: Duration,
    cancel: &AtomicBool,
    send: &Sink,
) -> Pumped {
    use std::io::BufRead;
    use std::sync::mpsc::RecvTimeoutError;
    let (tx, rx) = std::sync::mpsc::channel();
    // reading blocks: on its own thread, which ends with the helper's output
    std::thread::spawn(move || {
        let mut output = std::io::BufReader::new(output);
        let mut line = Vec::new();
        loop {
            line.clear();
            match output.read_until(b'\n', &mut line) {
                Ok(n) if n > 0 => {
                    let l = String::from_utf8_lossy(&line);
                    if tx
                        .send(l.trim_end_matches(['\n', '\r']).to_owned())
                        .is_err()
                    {
                        return;
                    }
                }
                _ => return,
            }
        }
    });
    let started = Instant::now();
    let mut heard = false;
    let mut asked: Option<Instant> = None;
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(line) => {
                heard = true;
                send(stdout_event(line));
            }
            Err(RecvTimeoutError::Disconnected) => return Pumped::Ended,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if cancel.load(Ordering::SeqCst) {
            let since = *asked.get_or_insert_with(Instant::now);
            if since.elapsed()
                > if heard {
                    teardown
                } else {
                    SILENT_PATIENCE.min(teardown)
                }
            {
                return Pumped::Abandoned;
            }
        } else if !heard && first_within.is_some_and(|t| started.elapsed() > t) {
            return Pumped::NoAnswer;
        }
    }
}

/// What a launcher logs when it stopped waiting for the helper (`Pumped::Abandoned`).
pub fn abandoned_note() -> String {
    "the VPN helper didn't finish in time; the app stopped waiting, the helper ends the session on its own".into()
}

/// What a line from the helper means for the app: a status event, or a log line. An `@@` line that doesn't parse is
/// logged as an error, so a backend/GUI mismatch shows up instead of being ignored.
pub fn stdout_event(line: String) -> Event {
    match BackendEvent::from_line(&line) {
        Some(Ok(ev)) => Event::Backend(ev),
        Some(Err(e)) => Event::Log(format!("ERROR: {e}")),
        None => Event::Log(line),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> (Config, Profile) {
        let cfg = Config::default();
        let mut p = cfg.profiles[0].clone();
        p.fg().gateway = Some("vpn.example.com".parse().unwrap());
        p.fg().gateway_auth.method = GatewayAuthMethod::Psk;
        p.fg().sso.enabled = true;
        p.psk = "k".into();
        (cfg, p)
    }

    /// A helper's output that stays open: what was written to it, then silence.
    fn open_output(said: &[u8]) -> (std::io::PipeReader, std::io::PipeWriter) {
        let (r, mut w) = std::io::pipe().unwrap();
        w.write_all(said).unwrap();
        (r, w)
    }

    fn logged() -> (Sink, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let l = lines.clone();
        let sink: Sink = Arc::new(move |e| {
            if let Event::Log(m) = e {
                l.lock().unwrap().push(m);
            }
        });
        (sink, lines)
    }

    #[test]
    fn a_helper_that_never_says_anything_isnt_waited_for() {
        let (r, _open) = open_output(b"");
        let (sink, _) = logged();
        let t = Some(Duration::from_millis(300));
        let never = AtomicBool::new(false);
        assert_eq!(pump(r, t, &never, &sink), Pumped::NoAnswer);
        // one that spoke has all the time it needs, until it closes its output
        let (r, open) = open_output(b"[*] started\n");
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(600));
            drop(open);
        });
        let (sink, lines) = logged();
        assert_eq!(pump(r, t, &never, &sink), Pumped::Ended);
        closer.join().unwrap();
        assert_eq!(*lines.lock().unwrap(), ["[*] started"]);
    }

    #[test]
    fn after_cancel_a_helper_that_doesnt_end_is_left_behind() {
        let (r, _open) = open_output(b"[*] started\n");
        let (sink, lines) = logged();
        let cancel = AtomicBool::new(true);
        let t0 = Instant::now();
        let ended = pump_with(r, None, Duration::from_millis(400), &cancel, &sink);
        assert_eq!(ended, Pumped::Abandoned);
        assert!(
            t0.elapsed() >= Duration::from_millis(400),
            "it had its time"
        );
        assert_eq!(lines.lock().unwrap().len(), 1, "what it said came through");
    }

    #[test]
    fn cancel_doesnt_go_on_to_the_next_gateway() {
        let cancel = AtomicBool::new(false);
        let gateways: Vec<Host> = vec!["a.example".parse().unwrap(), "b.example".parse().unwrap()];
        let asked = std::cell::Cell::new(0);
        let said = std::cell::RefCell::new(Vec::new());
        let r = pick_gateway(
            &gateways,
            Port::try_from(443).unwrap(),
            &|_| {
                asked.set(asked.get() + 1);
                cancel.store(true, Ordering::SeqCst);
                Err("cancelled".into())
            },
            &cancel,
            &|m| said.borrow_mut().push(m),
        );
        assert_eq!((r, asked.get()), (Ok(0), 1), "no second gateway, no error");
        assert!(said.borrow().is_empty(), "{said:?}");
    }

    #[test]
    fn a_ppk_goes_into_the_request_only_when_the_profile_uses_one() {
        let (cfg, mut p) = profile();
        let req =
            |p: &Profile| build_request(&cfg, &p.psk, p.fortigate().unwrap(), ClientAuth::PskOnly);
        assert_eq!(req(&p).unwrap().ppk, None);
        p.fg().ppk.secret = "quantum".into();
        assert_eq!(
            req(&p).unwrap().ppk,
            None,
            "a stored key of a PPK turned off isn't sent"
        );
        p.fg().ppk.enabled = true;
        assert!(
            req(&p)
                .unwrap_err()
                .contains("identity of the post-quantum pre-shared key")
        );
        p.fg().ppk.id = Some("office-ppk".parse().unwrap());
        let k = req(&p).unwrap().ppk.unwrap();
        assert_eq!(
            (k.id.to_string().as_str(), k.secret.expose(), k.required),
            ("office-ppk", "quantum", true)
        );
        p.fg().ppk.secret.clear();
        let e = req(&p).unwrap_err();
        assert!(
            e.contains("can't connect without a post-quantum pre-shared key"),
            "{e}"
        );
        assert_eq!(
            crate::diag::Diag::parse(&e).and_then(|d| d.fix()),
            None,
            "not mistaken for the PSK"
        );
    }

    #[test]
    fn backup_gateways_go_to_the_helper_each_with_its_certificate_name() {
        let (cfg, mut p) = profile();
        let req =
            |p: &Profile| build_request(&cfg, &p.psk, p.fortigate().unwrap(), ClientAuth::PskOnly);
        p.fg().backup_gateways = vec![
            "vpn2.example.com".parse().unwrap(),
            "vpn.example.com".parse().unwrap(),
            "192.0.2.9".parse().unwrap(),
        ];
        let r = req(&p).unwrap();
        let hosts: Vec<String> = r
            .backup_gateways
            .iter()
            .map(|b| b.gateway.to_string())
            .collect();
        assert_eq!(
            hosts,
            ["vpn2.example.com", "192.0.2.9"],
            "the gateway itself isn't its own backup"
        );
        assert!(
            r.backup_gateways.iter().all(|b| b.cert_name.is_none()),
            "PSK: no names"
        );

        p.fg().gateway_auth.method = GatewayAuthMethod::Certificate;
        p.fg().auth.mode = UserAuth::Eap;
        let e = req(&p).unwrap_err();
        assert!(
            e.contains("the backup gateway 192.0.2.9 is an IP address"),
            "{e}"
        );
        p.fg().backup_gateways.pop();
        let mut r = req(&p).unwrap();
        assert_eq!(
            r.backup_gateways[0]
                .cert_name
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("CN=vpn2.example.com")
        );
        // what the SSO login chose is the only gateway left, under its own name
        r.use_only(1);
        assert_eq!(r.gateway.to_string(), "vpn2.example.com");
        assert!(r.backup_gateways.is_empty());
        assert!(
            matches!(&r.gateway_auth, GatewayAuth::Certificate { name, .. } if name.to_string() == "CN=vpn2.example.com")
        );
        let mut r = req(&p).unwrap();
        r.use_only(0);
        assert_eq!(r.gateway.to_string(), "vpn.example.com");
        assert!(r.backup_gateways.is_empty());
    }

    #[test]
    fn the_first_gateway_that_answers_is_picked_for_the_sso_login() {
        let hosts: Vec<Host> = ["a.example.com", "b.example.com", "c.example.com"]
            .iter()
            .map(|h| h.parse().unwrap())
            .collect();
        let port = Port::new(10443).unwrap();
        let cancel = AtomicBool::new(false);
        let log = std::sync::Mutex::new(Vec::new());
        let pick = |up: &[&str]| {
            pick_gateway(
                &hosts,
                port,
                &|g| {
                    if up.contains(&g.to_string().as_str()) {
                        Ok(())
                    } else {
                        Err("connection refused".into())
                    }
                },
                &cancel,
                &|m| log.lock().unwrap().push(m),
            )
        };
        assert_eq!(pick(&["a.example.com", "b.example.com"]), Ok(0));
        assert!(
            log.lock().unwrap().is_empty(),
            "the first answers: nothing to say"
        );
        assert_eq!(pick(&["c.example.com"]), Ok(2));
        assert_eq!(
            *log.lock().unwrap(),
            [
                "a.example.com doesn't answer on the SSO port 10443: connection refused",
                "b.example.com doesn't answer on the SSO port 10443: connection refused",
                "using the backup gateway c.example.com",
            ]
        );
        let e = pick(&[]).unwrap_err();
        assert!(
            e.starts_with("error: none of the gateways answers\n"),
            "{e}"
        );
        assert!(
            e.contains("tried a.example.com, b.example.com, c.example.com on the SSO port 10443"),
            "{e}"
        );
    }

    #[test]
    fn missing_value_help_names_the_fields_as_labelled() {
        use crate::diag::{Diag, Fix};
        let (cfg, mut p) = profile();
        p.fg().gateway = None;
        let e = preflight(&cfg, &p.psk, p.fortigate().unwrap()).unwrap_err();
        assert!(e.contains("help: enter it under Connection → Remote Gateway"));
        assert_eq!(
            Diag::parse(&e).and_then(|d| d.fix()),
            Some(Fix::Gateway),
            "the banner offers to go there"
        );
        let (cfg, mut p) = profile();
        p.psk.clear();
        let e = preflight(&cfg, &p.psk, p.fortigate().unwrap()).unwrap_err();
        assert!(
            e.contains("Ask your administrator for it")
                && e.contains("help: enter it under Connection → Pre-shared Key"),
            "{e}"
        );
        assert_eq!(Diag::parse(&e).and_then(|d| d.fix()), Some(Fix::Psk));
        let (cfg, mut p) = profile();
        p.fg().sso.enabled = false;
        assert_eq!(
            Diag::parse(&preflight(&cfg, &p.psk, p.fortigate().unwrap()).unwrap_err())
                .and_then(|d| d.fix()),
            Some(Fix::Credentials)
        );
    }

    /// A public CA certificate (ISRG Root X2).
    const TEST_CA: &str = include_str!("../testdata/isrg-root-x2.pem");

    fn token() -> Secret {
        Secret::new("tok".into()).unwrap()
    }

    #[test]
    fn request_from_a_normal_profile() {
        let (cfg, p) = profile();
        let r = build_request(
            &cfg,
            &p.psk,
            p.fortigate().unwrap(),
            client_auth(&cfg, p.fortigate().unwrap(), Some(token())).unwrap(),
        )
        .unwrap();
        assert_eq!(
            r.auth,
            ClientAuth::Eap {
                identity: EapIdentity::Uid(cfg.uid),
                secret: token()
            },
            "SSO: the FortiClient UID is the EAP identity"
        );
        assert_eq!(
            crate::net::ike_proposals(&r.ike_proposals, &r.dh_groups, &r.kems),
            [
                "aes256gcm16-prfsha384-ecp384-ke1_mlkem1024",
                "aes256gcm16-prfsha384-ecp384-ke1_mlkem768"
            ],
            "a new connection offers ML-KEM and nothing without it"
        );
        assert_eq!(
            crate::net::esp_proposals(&r.esp_proposals, r.pfs.then_some((&r.dh_groups, &r.kems))),
            [
                "aes256gcm16-ecp384-ke1_mlkem1024",
                "aes256gcm16-ecp384-ke1_mlkem768"
            ]
        );
        assert_eq!(r.routes, Routes::Gateway);
    }

    #[test]
    fn a_gateway_certificate_needs_a_name_trust_and_a_sign_in() {
        let cfg = Config::default();
        let mut p = cfg.profiles[0].clone();
        assert_eq!(
            p.fg().gateway_auth.method,
            GatewayAuthMethod::Certificate,
            "what a new connection starts with"
        );
        p.fg().gateway = Some("vpn.example.com".parse().unwrap());
        let r = build_request(&cfg, "", p.fortigate().unwrap(), ClientAuth::PskOnly).unwrap();
        assert_eq!(
            r.gateway_auth,
            GatewayAuth::Certificate {
                name: "CN=vpn.example.com".parse().unwrap(),
                anchors: TrustAnchors::System
            },
            "the name follows the gateway, trust is the system's"
        );
        assert_eq!(r.psk, None, "no pre-shared key is asked for or sent");
        p.fg().gateway_auth.cert_name = Some("C=DE, CN=fw1".parse().unwrap());
        let r = build_request(&cfg, "", p.fortigate().unwrap(), ClientAuth::PskOnly).unwrap();
        assert!(
            matches!(r.gateway_auth, GatewayAuth::Certificate { name, .. } if name.to_string() == "C=DE, CN=fw1")
        );

        // an address has no name to expect
        p.fg().gateway_auth.cert_name = None;
        p.fg().gateway = Some("192.0.2.1".parse().unwrap());
        let e = build_request(&cfg, "", p.fortigate().unwrap(), ClientAuth::PskOnly).unwrap_err();
        assert!(
            e.starts_with("error: can't connect without the name on the gateway's certificate\n"),
            "{e}"
        );
        assert_eq!(p.problems(), [config::CERT_NEEDS_NAME]);

        // without a sign-in the client would have nothing to prove itself with
        p.fg().gateway = Some("vpn.example.com".parse().unwrap());
        p.fg().sso.enabled = false;
        p.fg().auth.mode = UserAuth::None;
        let e = build_request(&cfg, "k", p.fortigate().unwrap(), ClientAuth::PskOnly).unwrap_err();
        assert!(
            e.starts_with("error: can't connect with a gateway certificate and no sign-in\n"),
            "{e}"
        );
        assert_eq!(p.problems(), [config::CERT_NEEDS_USER]);
    }

    #[test]
    fn a_ca_file_pins_the_trust_to_its_certificates() {
        let cfg = Config::default();
        let mut p = cfg.profiles[0].clone();
        p.fg().gateway = Some("vpn.example.com".parse().unwrap());
        let file =
            std::env::temp_dir().join(format!("gatelinkvpn-ca-test-{}.pem", std::process::id()));
        let set = |p: &mut Profile| {
            p.fg().gateway_auth.ca_file = Some(file.to_str().unwrap().parse().unwrap())
        };
        set(&mut p);
        let e = build_request(&cfg, "", p.fortigate().unwrap(), ClientAuth::PskOnly).unwrap_err();
        assert!(
            e.starts_with("error: the CA certificate file can't be used\n"),
            "missing file: {e}"
        );
        std::fs::write(
            &file,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let e = build_request(&cfg, "", p.fortigate().unwrap(), ClientAuth::PskOnly).unwrap_err();
        assert!(e.contains("it holds no certificate"), "{e}");
        std::fs::write(&file, TEST_CA).unwrap();
        let r = build_request(&cfg, "", p.fortigate().unwrap(), ClientAuth::PskOnly).unwrap();
        let GatewayAuth::Certificate {
            anchors: TrustAnchors::Pinned(certs),
            ..
        } = r.gateway_auth
        else {
            panic!("pinned")
        };
        assert_eq!(certs.len(), 1);
        // and it survives the trip to the helper
        let json = serde_json::to_string(&certs).unwrap();
        assert_eq!(
            serde_json::from_str::<Vec<CertDer>>(&json).unwrap(),
            certs.to_vec()
        );
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn username_login_and_psk_only() {
        let (cfg, mut p) = profile();
        p.fg().sso.enabled = false;
        assert!(
            client_auth(&cfg, p.fortigate().unwrap(), None)
                .unwrap_err()
                .starts_with("error: can't connect without a username and password\n")
        );
        p.fg().auth.username = Some("jane".parse().unwrap());
        assert!(
            client_auth(&cfg, p.fortigate().unwrap(), None)
                .unwrap_err()
                .starts_with("error: can't connect without a username and password\n"),
            "no password"
        );
        p.fg().auth.password = "pw".into();
        assert_eq!(
            client_auth(&cfg, p.fortigate().unwrap(), None).unwrap(),
            ClientAuth::Eap {
                identity: EapIdentity::User("jane".parse().unwrap()),
                secret: Secret::new("pw".into()).unwrap()
            }
        );
        p.fg().auth.mode = UserAuth::None;
        assert_eq!(
            client_auth(&cfg, p.fortigate().unwrap(), None).unwrap(),
            ClientAuth::PskOnly
        );
    }

    #[test]
    fn a_certificate_sign_in_reads_the_files() {
        let (cfg, mut p) = profile();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/client");
        let file = |name: &str| Some(dir.join(name).to_str().unwrap().parse().unwrap());
        p.fg().sso.enabled = false;
        p.fg().gateway_auth.method = GatewayAuthMethod::Certificate;
        p.fg().auth.mode = UserAuth::Certificate;
        assert!(!p.fortigate().unwrap().has_client_cert());
        assert!(
            client_auth(&cfg, p.fortigate().unwrap(), None)
                .unwrap_err()
                .starts_with("error: can't connect without the certificate and its private key\n"),
            "no file"
        );
        p.fg().auth.cert_file = file("ec.pem");
        let e = client_auth(&cfg, p.fortigate().unwrap(), None).unwrap_err();
        assert!(e.contains("it holds no private key"), "no key file: {e}");
        p.fg().auth.key_file = file("ec.key");
        assert_eq!(p.problems(), [] as [&str; 0]);
        assert_eq!(p.sign_in(), "certificate");
        assert!(!p.fortigate().unwrap().needs_psk());
        let auth = client_auth(&cfg, p.fortigate().unwrap(), None).unwrap();
        assert!(matches!(auth, ClientAuth::Certificate { .. }), "{auth:?}");
        let r = build_request(&cfg, "", p.fortigate().unwrap(), auth).unwrap();
        assert_eq!((r.check(), r.psk), (Ok(()), None));
        // FortiOS has one authmethod for both sides
        p.fg().gateway_auth.method = GatewayAuthMethod::Psk;
        assert_eq!(p.problems(), [config::CLIENT_CERT_NEEDS_GATEWAY_CERT]);
        let e = build_request(&cfg, "k", p.fortigate().unwrap(), ClientAuth::PskOnly).unwrap_err();
        assert!(
            e.starts_with("error: can't sign in with a certificate to a gateway that uses the pre-shared key\n"),
            "{e}"
        );
        // with SSO on, the certificate settings don't count
        p.fg().sso.enabled = true;
        assert_eq!(p.problems(), [] as [&str; 0]);
        // one file with both, under the passphrase the keychain keeps
        p.fg().sso.enabled = false;
        p.fg().gateway_auth.method = GatewayAuthMethod::Certificate;
        p.fg().auth.cert_file = file("rsa-legacy.p12");
        p.fg().auth.key_file = None;
        assert!(client_auth(&cfg, p.fortigate().unwrap(), None).is_err());
        p.fg().auth.cert_passphrase = "test".into();
        let ClientAuth::Certificate { cert, .. } =
            client_auth(&cfg, p.fortigate().unwrap(), None).unwrap()
        else {
            panic!("a certificate sign-in")
        };
        let (_, c) = x509_parser::parse_x509_certificate(cert.as_der()).unwrap();
        assert_eq!(c.subject().to_string(), "CN=rsa test");
        p.fg().auth.cert_passphrase = "wrong".into();
        assert!(client_auth(&cfg, p.fortigate().unwrap(), None).is_err());
    }

    #[test]
    fn incomplete_profiles_are_refused_before_the_helper_starts() {
        let (cfg, p) = profile();
        let bad = |f: &dyn Fn(&mut Profile)| {
            let mut q = p.clone();
            f(&mut q);
            build_request(&cfg, &q.psk, q.fortigate().unwrap(), ClientAuth::PskOnly).unwrap_err()
        };
        // like the app's other errors: a headline, then what's wrong and what to do (see `diag`)
        let refused = |e: String, headline: &str| {
            assert!(
                e.starts_with(&format!("error: {headline}\n  note: ")) && e.contains("\n  help: "),
                "{e}"
            )
        };
        refused(
            bad(&|q| q.fg().gateway = None),
            "can't connect without a remote gateway",
        );
        refused(
            bad(&|q| q.psk.clear()),
            "can't connect without a pre-shared key",
        );
        refused(
            bad(&|q| q.fg().ike.proposals.clear()),
            "can't connect without a Phase 1 proposal",
        );
        refused(
            bad(&|q| q.fg().ike.dh_groups.clear()),
            "can't connect without a DH group",
        );
        refused(
            bad(&|q| q.fg().esp.proposals.clear()),
            "can't connect without a Phase 2 proposal",
        );
        let e = bad(&|q| {
            q.fg().network.route_mode = RouteMode::Custom;
            q.fg().network.custom_routes.clear();
        });
        refused(e, "can't connect without a network to route");
    }

    #[test]
    fn preflight_refuses_what_would_fail_after_the_sso_login() {
        let (cfg, mut p) = profile();
        assert_eq!(preflight(&cfg, &p.psk, p.fortigate().unwrap()), Ok(()));
        p.psk.clear();
        assert!(
            preflight(&cfg, &p.psk, p.fortigate().unwrap())
                .unwrap_err()
                .starts_with("error: can't connect without a pre-shared key\n")
        );
        let (cfg, mut p) = profile();
        p.fg().sso.enabled = false;
        assert!(
            preflight(&cfg, &p.psk, p.fortigate().unwrap())
                .unwrap_err()
                .starts_with("error: can't connect without a username and password\n")
        );
    }

    #[test]
    fn routes_follow_the_routing_choice() {
        let (cfg, mut p) = profile();
        p.fg().network.route_mode = RouteMode::Full;
        assert_eq!(
            build_request(&cfg, &p.psk, p.fortigate().unwrap(), ClientAuth::PskOnly)
                .unwrap()
                .routes,
            Routes::Full
        );
        p.fg().network.route_mode = RouteMode::Custom;
        p.fg().network.custom_routes = vec!["10.0.0.0/8".parse().unwrap()];
        assert_eq!(
            build_request(&cfg, &p.psk, p.fortigate().unwrap(), ClientAuth::PskOnly)
                .unwrap()
                .routes,
            Routes::Custom {
                v4: vec!["10.0.0.0/8".parse().unwrap()],
                v6: vec![]
            }
        );
        // IPv6 networks alone are a list too
        p.fg().network.custom_routes.clear();
        p.fg().network.custom_routes6 = vec!["fd00:10::/64".parse().unwrap()];
        assert_eq!(
            build_request(&cfg, &p.psk, p.fortigate().unwrap(), ClientAuth::PskOnly)
                .unwrap()
                .routes,
            Routes::Custom {
                v4: vec![],
                v6: vec!["fd00:10::/64".parse().unwrap()]
            }
        );
    }

    #[test]
    fn unreadable_status_lines_are_logged_as_errors() {
        assert!(matches!(
            stdout_event("@@{\"event\":\"connected\"}".into()),
            Event::Backend(BackendEvent::Connected)
        ));
        assert!(matches!(stdout_event("[*] hello".into()), Event::Log(l) if l == "[*] hello"));
        assert!(
            matches!(stdout_event("@@{\"event\":\"tunnel_up\",\"dns\":[]}".into()), Event::Log(l) if l.starts_with("ERROR: unreadable status line"))
        );
    }
}
