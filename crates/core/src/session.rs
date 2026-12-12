// SPDX-License-Identifier: GPL-3.0-or-later
//! The unprivileged side of a connection: check the settings, do the SAML login in-process (browser plus a local
//! callback listener), then hand the request to the privileged helper through the system's `HelperLauncher`.
//!
//!   * the request (settings + PSK + one-time token) goes to the helper as one JSON line, never on argv;
//!   * afterwards the channel is a control channel: "disconnect" or EOF (app closed/crashed) => teardown;
//!   * progress comes back as `@@{json}` lines, other lines are log output (see `protocol`).

use crate::config::{self, Config, FortiGate, GatewayAuthMethod, Profile, RouteMode, UserAuth};
use crate::diag::{ConnectError, Fix};
use crate::engine::HelperLauncher;
use crate::net::{Host, Secret};
use crate::protocol::{
    BackendEvent, BackendRequest, CertDer, ClientAuth, EapIdentity, GatewayAuth, PpkRequest,
    Routes, TrustAnchors,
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
    Error(ConnectError),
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

/// `inner` behind a thread of its own: writing to the result never blocks, the thread passes it on in order, and
/// dropping it closes `inner` once everything before is through. For a pipe whose other end reads late, such as
/// a helper behind a password prompt. A write that fails ends the thread; the caller learns of it from the
/// helper's exit.
pub fn queued(mut inner: impl Write + Send + 'static) -> impl Write + Send + 'static {
    struct Queued(std::sync::mpsc::Sender<Vec<u8>>);
    impl Write for Queued {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .send(buf.to_vec())
                .map_err(|_| std::io::ErrorKind::BrokenPipe)?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        for chunk in rx {
            if inner
                .write_all(&chunk)
                .and_then(|()| inner.flush())
                .is_err()
            {
                return;
            }
        }
    });
    Queued(tx)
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

/// How connection `p` authenticates: SSO -> (UID, SAML token), EAP login -> (username, password),
/// certificate -> the files' contents read here as the user, else PSK only.
pub fn client_auth(
    cfg: &Config,
    p: &FortiGate,
    sso_token: Option<Secret>,
) -> Result<ClientAuth, ConnectError> {
    let missing = || ConnectError::Missing(Fix::Credentials);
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

/// The backend request for connection `p` with pre-shared key `psk`. The settings' types already guarantee valid
/// values; this refuses what's missing.
pub fn build_request(
    cfg: &Config,
    psk: &str,
    p: &FortiGate,
    auth: ClientAuth,
) -> Result<BackendRequest, ConnectError> {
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
                )
                .into());
            }
            Routes::Custom {
                v4: p.network.custom_routes.clone(),
                v6: p.network.custom_routes6.clone(),
            }
        }
    };
    Ok(BackendRequest {
        gateway: p
            .gateway
            .clone()
            .ok_or(ConnectError::Missing(Fix::Gateway))?,
        ike_port: p.contact_port(),
        transport: p.ike.transport,
        gateway_auth: gateway_auth(p)?,
        psk: if p.needs_psk() {
            Some(Secret::new(psk.to_string()).map_err(|_| ConnectError::Missing(Fix::Psk))?)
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
/// PSK, and username + password without SSO. Only the SSO token can't be checked yet. Returns the gateway.
fn preflight(cfg: &Config, psk: &str, p: &FortiGate) -> Result<Host, ConnectError> {
    let req = build_request(cfg, psk, p, ClientAuth::PskOnly)?;
    if !p.sso.enabled {
        client_auth(cfg, p, None)?;
    }
    Ok(req.gateway)
}

fn run(
    cfg: &Config,
    p: &Profile,
    launcher: &dyn HelperLauncher,
    control: &Control,
    cancel: &Arc<AtomicBool>,
    send: Sink,
) -> Result<(), ConnectError> {
    if let Some(why) = launcher.missing_engine() {
        return Err(why.into());
    }
    let (psk, p) = (&p.psk, &p.fortigate);
    let gateway = preflight(cfg, psk, p)?;

    // ---- 1. SAML, unprivileged, in-process (SSO profiles only) ----
    let sso_token = if p.sso.enabled {
        Some(sso_login(cfg, p, &gateway, cancel, send.clone())?)
    } else {
        None
    };
    if cancel.load(Ordering::SeqCst) {
        return Ok(());
    }
    let sso_token = sso_token
        .map(|t| Secret::new(t).map_err(|_| no_token()))
        .transpose()?;
    let req = build_request(cfg, psk, p, client_auth(cfg, p, sso_token)?)?;

    // ---- 2. IKE + tunnel in the privileged helper ----
    Ok(launcher.run(&req, control, cancel, send)?)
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

    #[test]
    fn a_queued_writer_never_blocks_and_closes_after_the_last_write() {
        use std::sync::mpsc::{Receiver, Sender, channel};
        /// A pipe nobody reads yet: each write waits for a `go`.
        struct Slow {
            go: Receiver<()>,
            out: Arc<Mutex<Vec<u8>>>,
            closed: Sender<()>,
        }
        impl Write for Slow {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.go.recv().map_err(|_| std::io::ErrorKind::BrokenPipe)?;
                self.out.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl Drop for Slow {
            fn drop(&mut self) {
                let _ = self.closed.send(());
            }
        }
        let (go_tx, go) = channel();
        let (closed, was_closed) = channel();
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut w = queued(Slow {
            go,
            out: out.clone(),
            closed,
        });
        // both return although nothing is read yet
        w.write_all(b"request\n").unwrap();
        w.write_all(b"disconnect\n").unwrap();
        drop(w);
        assert!(was_closed.try_recv().is_err(), "open until all is written");
        go_tx.send(()).unwrap();
        go_tx.send(()).unwrap();
        was_closed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(*out.lock().unwrap(), b"request\ndisconnect\n");
    }

    fn profile() -> (Config, Profile) {
        let cfg = Config::default();
        let mut p = cfg.profiles[0].clone();
        p.fortigate.gateway = Some("vpn.example.com".parse().unwrap());
        p.fortigate.gateway_auth.method = GatewayAuthMethod::Psk;
        p.fortigate.sso.enabled = true;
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
    fn a_ppk_goes_into_the_request_only_when_the_profile_uses_one() {
        let (cfg, mut p) = profile();
        let req = |p: &Profile| build_request(&cfg, &p.psk, &p.fortigate, ClientAuth::PskOnly);
        assert_eq!(req(&p).unwrap().ppk, None);
        p.fortigate.ppk.secret = "quantum".into();
        assert_eq!(
            req(&p).unwrap().ppk,
            None,
            "a stored key of a PPK turned off isn't sent"
        );
        p.fortigate.ppk.enabled = true;
        assert!(
            req(&p)
                .unwrap_err()
                .to_string()
                .contains("identity of the post-quantum pre-shared key")
        );
        p.fortigate.ppk.id = Some("office-ppk".parse().unwrap());
        let k = req(&p).unwrap().ppk.unwrap();
        assert_eq!(
            (k.id.to_string().as_str(), k.secret.expose(), k.required),
            ("office-ppk", "quantum", true)
        );
        p.fortigate.ppk.secret.clear();
        let e = req(&p).unwrap_err();
        assert!(
            e.to_string()
                .contains("can't connect without a post-quantum pre-shared key"),
            "{e}"
        );
        assert!(
            !matches!(e, ConnectError::Missing(_)),
            "not mistaken for the PSK"
        );
    }

    #[test]
    fn a_missing_value_names_its_field_for_the_banners_button() {
        let (cfg, mut p) = profile();
        p.fortigate.gateway = None;
        let e = preflight(&cfg, &p.psk, &p.fortigate).unwrap_err();
        assert_eq!(e, ConnectError::Missing(Fix::Gateway));
        assert!(
            e.to_string()
                .contains("help: enter it under Connection → Remote Gateway")
        );
        let (cfg, mut p) = profile();
        p.psk.clear();
        let e = preflight(&cfg, &p.psk, &p.fortigate).unwrap_err();
        assert_eq!(e, ConnectError::Missing(Fix::Psk));
        let e = e.to_string();
        assert!(
            e.contains("Ask your administrator for it")
                && e.contains("help: enter it under Connection → Pre-shared Key"),
            "{e}"
        );
        let (cfg, mut p) = profile();
        p.fortigate.sso.enabled = false;
        assert_eq!(
            preflight(&cfg, &p.psk, &p.fortigate).unwrap_err(),
            ConnectError::Missing(Fix::Credentials)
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
            &p.fortigate,
            client_auth(&cfg, &p.fortigate, Some(token())).unwrap(),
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
            p.fortigate.gateway_auth.method,
            GatewayAuthMethod::Certificate,
            "what a new connection starts with"
        );
        p.fortigate.gateway = Some("vpn.example.com".parse().unwrap());
        let r = build_request(&cfg, "", &p.fortigate, ClientAuth::PskOnly).unwrap();
        assert_eq!(
            r.gateway_auth,
            GatewayAuth::Certificate {
                name: "CN=vpn.example.com".parse().unwrap(),
                anchors: TrustAnchors::System
            },
            "the name follows the gateway, trust is the system's"
        );
        assert_eq!(r.psk, None, "no pre-shared key is asked for or sent");
        p.fortigate.gateway_auth.cert_name = Some("C=DE, CN=fw1".parse().unwrap());
        let r = build_request(&cfg, "", &p.fortigate, ClientAuth::PskOnly).unwrap();
        assert!(
            matches!(r.gateway_auth, GatewayAuth::Certificate { name, .. } if name.to_string() == "C=DE, CN=fw1")
        );

        // an address has no name to expect
        p.fortigate.gateway_auth.cert_name = None;
        p.fortigate.gateway = Some("192.0.2.1".parse().unwrap());
        let e = build_request(&cfg, "", &p.fortigate, ClientAuth::PskOnly)
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("error: can't connect without the name on the gateway's certificate\n"),
            "{e}"
        );
        assert_eq!(p.problems(), [config::CERT_NEEDS_NAME]);

        // without a sign-in the client would have nothing to prove itself with
        p.fortigate.gateway = Some("vpn.example.com".parse().unwrap());
        p.fortigate.sso.enabled = false;
        p.fortigate.auth.mode = UserAuth::None;
        let e = build_request(&cfg, "k", &p.fortigate, ClientAuth::PskOnly)
            .unwrap_err()
            .to_string();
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
        p.fortigate.gateway = Some("vpn.example.com".parse().unwrap());
        let file =
            std::env::temp_dir().join(format!("gatelinkvpn-ca-test-{}.pem", std::process::id()));
        let set = |p: &mut Profile| {
            p.fortigate.gateway_auth.ca_file = Some(file.to_str().unwrap().parse().unwrap())
        };
        set(&mut p);
        let e = build_request(&cfg, "", &p.fortigate, ClientAuth::PskOnly)
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("error: the CA certificate file can't be used\n"),
            "missing file: {e}"
        );
        std::fs::write(
            &file,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let e = build_request(&cfg, "", &p.fortigate, ClientAuth::PskOnly)
            .unwrap_err()
            .to_string();
        assert!(e.contains("it holds no certificate"), "{e}");
        std::fs::write(&file, TEST_CA).unwrap();
        let r = build_request(&cfg, "", &p.fortigate, ClientAuth::PskOnly).unwrap();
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
        p.fortigate.sso.enabled = false;
        assert!(
            client_auth(&cfg, &p.fortigate, None)
                .unwrap_err()
                .to_string()
                .starts_with("error: can't connect without a username and password\n")
        );
        p.fortigate.auth.username = Some("jane".parse().unwrap());
        assert!(
            client_auth(&cfg, &p.fortigate, None)
                .unwrap_err()
                .to_string()
                .starts_with("error: can't connect without a username and password\n"),
            "no password"
        );
        p.fortigate.auth.password = "pw".into();
        assert_eq!(
            client_auth(&cfg, &p.fortigate, None).unwrap(),
            ClientAuth::Eap {
                identity: EapIdentity::User("jane".parse().unwrap()),
                secret: Secret::new("pw".into()).unwrap()
            }
        );
        p.fortigate.auth.mode = UserAuth::None;
        assert_eq!(
            client_auth(&cfg, &p.fortigate, None).unwrap(),
            ClientAuth::PskOnly
        );
    }

    #[test]
    fn a_certificate_sign_in_reads_the_files() {
        let (cfg, mut p) = profile();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/client");
        let file = |name: &str| Some(dir.join(name).to_str().unwrap().parse().unwrap());
        p.fortigate.sso.enabled = false;
        p.fortigate.gateway_auth.method = GatewayAuthMethod::Certificate;
        p.fortigate.auth.mode = UserAuth::Certificate;
        assert!(!p.fortigate.has_client_cert());
        assert!(
            client_auth(&cfg, &p.fortigate, None)
                .unwrap_err()
                .to_string()
                .starts_with("error: can't connect without the certificate and its private key\n"),
            "no file"
        );
        p.fortigate.auth.cert_file = file("ec.pem");
        let e = client_auth(&cfg, &p.fortigate, None)
            .unwrap_err()
            .to_string();
        assert!(e.contains("it holds no private key"), "no key file: {e}");
        p.fortigate.auth.key_file = file("ec.key");
        assert_eq!(p.problems(), [] as [&str; 0]);
        assert_eq!(p.sign_in(), "certificate");
        assert!(!p.fortigate.needs_psk());
        let auth = client_auth(&cfg, &p.fortigate, None).unwrap();
        assert!(matches!(auth, ClientAuth::Certificate { .. }), "{auth:?}");
        let r = build_request(&cfg, "", &p.fortigate, auth).unwrap();
        assert_eq!((r.check(), r.psk), (Ok(()), None));
        // FortiOS has one authmethod for both sides
        p.fortigate.gateway_auth.method = GatewayAuthMethod::Psk;
        assert_eq!(p.problems(), [config::CLIENT_CERT_NEEDS_GATEWAY_CERT]);
        let e = build_request(&cfg, "k", &p.fortigate, ClientAuth::PskOnly)
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("error: can't sign in with a certificate to a gateway that uses the pre-shared key\n"),
            "{e}"
        );
        // with SSO on, the certificate settings don't count
        p.fortigate.sso.enabled = true;
        assert_eq!(p.problems(), [] as [&str; 0]);
        // one file with both, under the passphrase the keychain keeps
        p.fortigate.sso.enabled = false;
        p.fortigate.gateway_auth.method = GatewayAuthMethod::Certificate;
        p.fortigate.auth.cert_file = file("rsa-legacy.p12");
        p.fortigate.auth.key_file = None;
        assert!(client_auth(&cfg, &p.fortigate, None).is_err());
        p.fortigate.auth.cert_passphrase = "test".into();
        let ClientAuth::Certificate { cert, .. } = client_auth(&cfg, &p.fortigate, None).unwrap()
        else {
            panic!("a certificate sign-in")
        };
        let (_, c) = x509_parser::parse_x509_certificate(cert.as_der()).unwrap();
        assert_eq!(c.subject().to_string(), "CN=rsa test");
        p.fortigate.auth.cert_passphrase = "wrong".into();
        assert!(client_auth(&cfg, &p.fortigate, None).is_err());
    }

    #[test]
    fn incomplete_profiles_are_refused_before_the_helper_starts() {
        let (cfg, p) = profile();
        let bad = |f: &dyn Fn(&mut Profile)| {
            let mut q = p.clone();
            f(&mut q);
            build_request(&cfg, &q.psk, &q.fortigate, ClientAuth::PskOnly)
                .unwrap_err()
                .to_string()
        };
        // like the app's other errors: a headline, then what's wrong and what to do (see `diag`)
        let refused = |e: String, headline: &str| {
            assert!(
                e.starts_with(&format!("error: {headline}\n  note: ")) && e.contains("\n  help: "),
                "{e}"
            )
        };
        refused(
            bad(&|q| q.fortigate.gateway = None),
            "can't connect without a remote gateway",
        );
        refused(
            bad(&|q| q.psk.clear()),
            "can't connect without a pre-shared key",
        );
        refused(
            bad(&|q| q.fortigate.ike.proposals.clear()),
            "can't connect without a Phase 1 proposal",
        );
        refused(
            bad(&|q| q.fortigate.ike.dh_groups.clear()),
            "can't connect without a DH group",
        );
        refused(
            bad(&|q| q.fortigate.esp.proposals.clear()),
            "can't connect without a Phase 2 proposal",
        );
        let e = bad(&|q| {
            q.fortigate.network.route_mode = RouteMode::Custom;
            q.fortigate.network.custom_routes.clear();
        });
        refused(e, "can't connect without a network to route");
    }

    #[test]
    fn preflight_refuses_what_would_fail_after_the_sso_login() {
        let (cfg, mut p) = profile();
        assert!(preflight(&cfg, &p.psk, &p.fortigate).is_ok());
        p.psk.clear();
        assert!(
            preflight(&cfg, &p.psk, &p.fortigate)
                .unwrap_err()
                .to_string()
                .starts_with("error: can't connect without a pre-shared key\n")
        );
        let (cfg, mut p) = profile();
        p.fortigate.sso.enabled = false;
        assert!(
            preflight(&cfg, &p.psk, &p.fortigate)
                .unwrap_err()
                .to_string()
                .starts_with("error: can't connect without a username and password\n")
        );
    }

    #[test]
    fn routes_follow_the_routing_choice() {
        let (cfg, mut p) = profile();
        p.fortigate.network.route_mode = RouteMode::Full;
        assert_eq!(
            build_request(&cfg, &p.psk, &p.fortigate, ClientAuth::PskOnly)
                .unwrap()
                .routes,
            Routes::Full
        );
        p.fortigate.network.route_mode = RouteMode::Custom;
        p.fortigate.network.custom_routes = vec!["10.0.0.0/8".parse().unwrap()];
        assert_eq!(
            build_request(&cfg, &p.psk, &p.fortigate, ClientAuth::PskOnly)
                .unwrap()
                .routes,
            Routes::Custom {
                v4: vec!["10.0.0.0/8".parse().unwrap()],
                v6: vec![]
            }
        );
        // IPv6 networks alone are a list too
        p.fortigate.network.custom_routes.clear();
        p.fortigate.network.custom_routes6 = vec!["fd00:10::/64".parse().unwrap()];
        assert_eq!(
            build_request(&cfg, &p.psk, &p.fortigate, ClientAuth::PskOnly)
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
