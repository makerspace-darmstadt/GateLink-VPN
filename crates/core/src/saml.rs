// SPDX-License-Identifier: GPL-3.0-or-later
//! SAML SSO for FortiGate IKE (external-browser flow of FortiAuth.dll `GetIpsecSamlDataExternalBrowser`):
//!
//! ```text
//!   POST https://<gw>:<ike_saml_port>/saml_login?   UID=<uid>&REDIRECT_PORT=<p>
//!   -> 303 with a Location header: the FortiGate's start page for this login
//!   -> the browser opens that address, is sent on to the identity provider, and the user logs in there
//!   -> FortiGate redirects the browser to http://127.0.0.1:<p>/?...tokenid=<T>&...&username=<U>
//! ```

use crate::tls::{Answer, PostError};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const DONE_PAGE: &str = "<html><head><title>GateLink VPN</title></head><body style=\"font-family:sans-serif\">\
<h3>✔ Signed in</h3><p>You can close this tab. GateLink VPN continues setting up the connection.</p></body></html>";
const FAILED_PAGE: &str = "<html><head><title>GateLink VPN</title></head><body style=\"font-family:sans-serif\">\
<h3>Sign-in failed</h3><p>You can close this tab. GateLink VPN shows what went wrong.</p></body></html>";

pub struct SamlResult {
    pub username: String,
    pub token: String,
}

/// The value of `key` in the query string `query`, decoded.
pub fn query_param(query: &str, key: &str) -> Option<String> {
    form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

/// The query string of the browser's callback request `req` (the raw HTTP request, at least up to the end of its
/// headers). Err for a request that can't be the browser coming back from the login: anything but a GET of `/`, or one
/// a web page sent itself (a script's fetch or form, an image, a frame) instead of the identity provider's top-level
/// redirect. The FortiGate builds its callback URL, so it can't carry a nonce of ours; these checks keep other pages
/// from slipping in a token of their own.
pub fn callback_query(req: &[u8]) -> Result<String, &'static str> {
    // browsers send about twenty headers
    let mut space = [httparse::EMPTY_HEADER; 100];
    let mut head = httparse::Request::new(&mut space);
    if !matches!(head.parse(req), Ok(httparse::Status::Complete(_))) {
        return Err("not an HTTP request");
    }
    let target = head.path.unwrap_or("");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if head.method != Some("GET") || path != "/" {
        return Err("not a GET of /");
    }
    for h in head.headers.iter() {
        // browsers send Origin with a script's request and a form post, never with a top-level GET navigation
        if h.name.eq_ignore_ascii_case("origin") {
            return Err("sent by a script on a web page");
        }
        // Sec-Fetch-Dest says what the request is for; the identity provider's redirect is a "document"
        if h.name.eq_ignore_ascii_case("sec-fetch-dest")
            && !h.value.trim_ascii().eq_ignore_ascii_case(b"document")
        {
            return Err("not a page navigation");
        }
    }
    Ok(query.to_string())
}

/// The uid of the process that owns the local end `peer` of a TCP connection to `ours`, from /proc/net/tcp. Ok(None)
/// when the connection isn't in the table (already closed, or not IPv4); Err when the table can't be read (no /proc).
#[cfg(target_os = "linux")]
fn peer_uid(
    ours: std::net::SocketAddr,
    peer: std::net::SocketAddr,
) -> std::io::Result<Option<u32>> {
    let addr = |a: std::net::SocketAddr| match a {
        // as the kernel prints it: the address's bytes as one host-order u32, then the port
        std::net::SocketAddr::V4(a) => Some(format!(
            "{:08X}:{:04X}",
            u32::from_ne_bytes(a.ip().octets()),
            a.port()
        )),
        std::net::SocketAddr::V6(_) => None,
    };
    let table = std::fs::read_to_string("/proc/net/tcp")?;
    let (Some(ours), Some(peer)) = (addr(ours), addr(peer)) else {
        return Ok(None);
    };
    Ok(table.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.get(1) == Some(&peer.as_str()) && f.get(2) == Some(&ours.as_str()))
            .then(|| f.get(7)?.parse().ok())?
    }))
}

/// Whether the connection from `peer` to `ours` comes from another user's process. Checked right after accept, while
/// the connection is surely still open: a connection that's gone from the table can't be told apart from another
/// user's that sent its request and reset at once, so it counts as someone else's. Only without /proc/net/tcp is
/// there nothing to check.
#[cfg(target_os = "linux")]
fn from_another_user(ours: std::net::SocketAddr, peer: std::net::SocketAddr) -> bool {
    // SAFETY: geteuid has no preconditions and can't fail.
    let me = unsafe { libc::geteuid() };
    match peer_uid(ours, peer) {
        Ok(Some(uid)) => uid != me,
        Ok(None) => true,
        Err(_) => false,
    }
}

/// macOS and Windows: not checked yet (it needs the connection's owning process from the system's TCP table and
/// that process's user). Until then another user's process on the same computer could answer the callback first;
/// the sign-in account is still compared with the one the connection used before (`SsoUsers`).
#[cfg(not(target_os = "linux"))]
fn from_another_user(_ours: std::net::SocketAddr, _peer: std::net::SocketAddr) -> bool {
    false
}

pub struct SamlParams {
    pub gateway: crate::net::Host,
    pub port: crate::net::Port,
    /// 32 hex digits, so it goes into the form body as is
    pub uid: crate::net::ClientUid,
    pub verify_cert: bool,
    pub open_browser: bool,
    pub timeout: Duration,
}

const CHECK_PORT: &str = "check the SSO port (FortiGate `auth-ike-saml-port`)";

fn port_error(p: &SamlParams, cause: &str, help: &str) -> String {
    crate::diag(
        "error",
        &format!("no SSO login page at {}:{}", p.gateway, p.port),
        cause,
        help,
    )
}

/// What to do about a request to the SSO port that failed. A certificate that isn't accepted is the FortiGate's to
/// put right.
fn post_help(e: &PostError) -> &'static str {
    match e {
        PostError::Certificate(rustls::CertificateError::UnknownIssuer) => {
            "the FortiGate's certificate can't be traced to a trusted CA. Often the FortiGate sends only its own \
             certificate: ask its administrator to install the whole chain, with the intermediate CA's certificate"
        }
        PostError::Certificate(_) => {
            "the FortiGate's certificate isn't trusted by this system: ask its administrator for a trusted \
             certificate"
        }
        PostError::Other(_) => CHECK_PORT,
    }
}

/// Why waiting for a background request ended without its answer.
pub enum Waited {
    Cancelled,
    /// the thread ended without sending (it panicked)
    Gone,
}

/// Run `f` on another thread and wait for it, so Cancel works while the gateway is slow or silent. An abandoned request
/// ends at its own connect/read timeout.
pub fn in_background<T: Send + 'static>(
    cancel: &AtomicBool,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Waited> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err(Waited::Cancelled);
        }
        match rx.recv_timeout(Duration::from_millis(150)) {
            Ok(r) => return Ok(r),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Err(Waited::Gone),
        }
    }
}

/// Where the FortiGate's answer to `/saml_login?` sends the browser: the Location header of its redirect
/// (FortiOS 8.0 answers 303).
pub fn start_from_answer(a: &Answer) -> Option<&str> {
    a.header("location")
        .filter(|v| !v.is_empty() && (300..400).contains(&a.status))
}

/// `url` if the browser may open it: https only, so an answer like `file:///…` never reaches the system's opener.
pub fn browser_url(url: &str) -> Result<String, String> {
    if url.starts_with("https://") {
        Ok(url.into())
    } else {
        Err(format!(
            "the login page address isn't https ({})",
            url.chars().take(40).collect::<String>()
        ))
    }
}

/// `on_url` is called with the IdP start URL (for display / manual opening).
pub fn login(
    p: &SamlParams,
    cancel: &AtomicBool,
    log: Arc<dyn Fn(String) + Send + Sync>,
    on_url: &dyn Fn(&str),
) -> Result<SamlResult, String> {
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("callback listener: {e}"))?;
    let rport = listener
        .local_addr()
        .map_err(|e| format!("callback listener: {e}"))?
        .port();

    log(format!(
        "SAML: POST https://{}:{}/saml_login? (UID={}, REDIRECT_PORT={rport})",
        p.gateway, p.port, p.uid
    ));
    let body = format!("UID={}&REDIRECT_PORT={rport}", p.uid);
    // in the background, so Cancel works while the gateway is slow or silent; an abandoned request ends at
    // its own connect/read timeout
    let (gateway, port, verify) = (p.gateway.to_string(), p.port.get(), p.verify_cert);
    let answer = in_background(cancel, move || {
        let headers = [
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("User-Agent", "FortiClient Windows"),
        ];
        crate::tls::https_post(
            &gateway,
            port,
            "/saml_login?",
            &headers,
            body.as_bytes(),
            verify,
        )
    });
    let answer = match answer {
        Err(Waited::Cancelled) => return Err("cancelled".into()),
        Err(Waited::Gone) => {
            return Err(port_error(
                p,
                "the request ended without an answer",
                CHECK_PORT,
            ));
        }
        Ok(r) => r.map_err(|e| port_error(p, &e.to_string(), post_help(&e)))?,
    };
    let start = start_from_answer(&answer).ok_or_else(|| {
        port_error(
            p,
            &format!(
                "the answer isn't a FortiGate SSO redirect (HTTP status {})",
                answer.status
            ),
            CHECK_PORT,
        )
    })?;
    let url = match start.starts_with('/') {
        true => format!("https://{}:{}{start}", p.gateway, p.port),
        false => start.to_owned(),
    };
    let url = browser_url(&url).map_err(|e| port_error(p, &e, CHECK_PORT))?;
    log(format!("SAML: login page: {url}"));
    on_url(&url);
    if p.open_browser {
        open_browser(&url, &*log);
    }
    log(format!(
        "SAML: waiting up to {}s for the browser to return to http://127.0.0.1:{rport}/",
        p.timeout.as_secs()
    ));

    let res = wait_for_callback(&listener, p.timeout, cancel, &*log, |query| {
        let token = query_param(query, "tokenid").filter(|t| !t.is_empty())?;
        Some(Ok((
            token,
            query_param(query, "username").unwrap_or_default(),
        )))
    })?;
    let (token, username) = res;
    log(format!(
        "SAML: success, username={username}, tokenid=<{} chars>",
        token.len()
    ));
    Ok(SamlResult { username, token })
}

/// Open `url` in the browser. GATELINKVPN_BROWSER names a program to run instead of the system's browser (a specific browser, or a test harness).
pub fn open_browser(url: &str, log: &dyn Fn(String)) {
    let opened = match std::env::var("GATELINKVPN_BROWSER") {
        Ok(program) => std::process::Command::new(&program)
            .arg(url)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map(drop)
            .map_err(|e| format!("could not run {program} ({e})")),
        Err(_) => {
            opener::open_browser(url).map_err(|e| format!("could not open the browser ({e})"))
        }
    };
    if let Err(e) = opened {
        log(format!("{e}; open the URL manually"));
    }
}

/// Wait up to `timeout` for the browser to come back to `listener`. Each callback's query goes to `take`; the first
/// it returns Some for ends the wait with that result, and the browser gets the "signed in" or the "sign-in failed"
/// page. Other requests get a 404, and connections from another user's process or that aren't the browser's redirect
/// are ignored.
pub fn wait_for_callback<T>(
    listener: &TcpListener,
    timeout: Duration,
    cancel: &AtomicBool,
    log: &dyn Fn(String),
    mut take: impl FnMut(&str) -> Option<Result<T, String>>,
) -> Result<T, String> {
    let local = listener
        .local_addr()
        .map_err(|e| format!("callback listener: {e}"))?;
    listener.set_nonblocking(true).ok();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cancel.load(Ordering::SeqCst) {
            return Err("cancelled".into());
        }
        let (mut s, peer) = match listener.accept() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(150));
                continue;
            }
            Err(e) => return Err(format!("callback listener: {e}")),
        };
        // only the browser of the user running the app may hand over the token, not another user's process;
        // checked before reading, so such a connection is dropped at once and can't stall the real callback
        if from_another_user(local, peer) {
            log(
                "sign-in: ignored a connection on the callback port (from another user's process)"
                    .into(),
            );
            continue;
        }
        s.set_nonblocking(false).ok();
        s.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let mut req = Vec::new();
        let mut buf = [0u8; 4096];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 65536 {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        }
        let query = match callback_query(&req) {
            Ok(q) => q,
            Err(why) => {
                log(format!(
                    "sign-in: ignored a request on the callback port ({why})"
                ));
                let _ = s.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                continue;
            }
        };
        let got = take(&query);
        let page = |p: &str| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{p}",
                p.len()
            )
        };
        let resp = match &got {
            Some(Ok(_)) => page(DONE_PAGE),
            Some(Err(_)) => page(FAILED_PAGE),
            None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        };
        let _ = s.write_all(resp.as_bytes());
        if let Some(r) = got {
            return r;
        }
    }
    Err("SSO login timed out".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_browsers_redirect_is_a_callback() {
        let ok = b"GET /?tokenid=t%2B1&username=jane HTTP/1.1\r\nHost: 127.0.0.1:5000\r\nSec-Fetch-Dest: document\r\n\r\n";
        assert_eq!(
            callback_query(ok).as_deref(),
            Ok("tokenid=t%2B1&username=jane")
        );
        // no Sec-Fetch headers at all (an older browser): still the redirect
        assert!(callback_query(b"GET /?tokenid=t HTTP/1.1\r\n\r\n").is_ok());
        for bad in [
            &b"POST /?tokenid=t HTTP/1.1\r\n\r\n"[..],
            b"GET /other?tokenid=t HTTP/1.1\r\n\r\n",
            b"GET /?tokenid=t HTTP/1.1\r\nOrigin: https://evil.example\r\n\r\n",
            b"GET /?tokenid=t HTTP/1.1\r\nsec-fetch-dest: image\r\n\r\n",
            b"GET /?tokenid=t HTTP/1.1\r\nSec-Fetch-Dest: iframe\r\n\r\n",
            // not a whole request head, and not HTTP at all
            b"GET /?tokenid=t HTTP/1.1\r\nHost: x\r\n",
            b"GET /?tokenid=t\r\n\r\n",
            b"\x16\x03\x01\x02\x00\x01\x00\r\n\r\n",
            b"",
        ] {
            assert!(
                callback_query(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    // the check reads /proc/net/tcp: Linux only so far, other systems skip it (see `from_another_user`)
    #[cfg(target_os = "linux")]
    #[test]
    fn the_peer_of_a_local_connection_is_this_user() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (_s, peer) = l.accept().unwrap();
        assert_eq!(peer, c.local_addr().unwrap());
        // SAFETY: geteuid has no preconditions and can't fail.
        let me = unsafe { libc::geteuid() };
        let ours = l.local_addr().unwrap();
        assert_eq!(peer_uid(ours, peer).unwrap(), Some(me));
        assert!(!from_another_user(ours, peer));
        // a connection that's no longer in the table (sent its request and reset) can't be shown to be ours
        let gone: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert_eq!(peer_uid(ours, gone).unwrap(), None);
        assert!(from_another_user(ours, gone));
    }

    #[test]
    fn query_values_are_decoded() {
        let q = "tokenid=ab%2Fc&realm=&username=a%40b+c";
        assert_eq!(query_param(q, "username").as_deref(), Some("a@b c"));
        assert_eq!(query_param(q, "tokenid").as_deref(), Some("ab/c"));
        assert_eq!(query_param(q, "realm").as_deref(), Some(""));
        assert_eq!(query_param(q, "other"), None);
        // a percent sign that starts no escape stays, also before a multi-byte character
        assert_eq!(
            query_param("t=a%2Fb%zz%a\u{e9}", "t").as_deref(),
            Some("a/b%zz%a\u{e9}")
        );
    }

    fn params(port: u16) -> SamlParams {
        SamlParams {
            gateway: "127.0.0.1".parse().unwrap(),
            port: crate::net::Port::new(port).unwrap(),
            uid: "0123456789ABCDEF0123456789ABCDEF".parse().unwrap(),
            verify_cert: false,
            open_browser: false,
            timeout: Duration::from_secs(5),
        }
    }

    fn quiet() -> Arc<dyn Fn(String) + Send + Sync> {
        Arc::new(|_| {})
    }

    fn assert_port_error(e: &str, port: u16) {
        assert!(
            e.starts_with(&format!(
                "error: no SSO login page at 127.0.0.1:{port}\n  note: "
            )),
            "{e}"
        );
        assert!(
            e.contains("\n  help: check the SSO port (FortiGate `auth-ike-saml-port`)"),
            "{e}"
        );
    }

    #[test]
    fn a_certificate_that_isnt_accepted_is_the_administrators_to_put_right() {
        use rustls::CertificateError::{Expired, UnknownIssuer};
        // a certificate whose issuer isn't in the chain the server sent
        let chain = post_help(&PostError::Certificate(UnknownIssuer));
        assert!(chain.contains("install the whole chain"), "{chain}");
        let other = post_help(&PostError::Certificate(Expired));
        assert!(
            !other.contains("whole chain") && other.contains("isn't trusted"),
            "{other}"
        );
        for help in [chain, other] {
            assert!(!help.contains("turn off"), "the check stays on: {help}");
        }
        assert_eq!(post_help(&PostError::Other("refused".into())), CHECK_PORT);
    }

    #[test]
    fn refused_port_explains_itself() {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port(); // closed again
        let e = login(&params(port), &AtomicBool::new(false), quiet(), &|_| {})
            .err()
            .unwrap();
        assert_port_error(&e, port);
    }

    #[test]
    fn non_tls_answer_explains_itself() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            }
        });
        let e = login(&params(port), &AtomicBool::new(false), quiet(), &|_| {})
            .err()
            .unwrap();
        assert_port_error(&e, port);
    }

    #[test]
    fn cancel_returns_while_gateway_hangs() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap(); // connects, but never answers the TLS handshake
        let port = l.local_addr().unwrap().port();
        let cancel = Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            c.store(true, Ordering::SeqCst);
        });
        let t0 = Instant::now();
        let r = login(&params(port), &cancel, quiet(), &|_| {});
        assert_eq!(r.err().as_deref(), Some("cancelled"));
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "took {:?}",
            t0.elapsed()
        );
        drop(l);
    }

    fn answer(status: u16, headers: &[(&str, &str)]) -> Answer {
        Answer {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn a_redirect_answer_gives_its_location() {
        // FortiOS 8.0.3
        let a = answer(303, &[("Server", "x"), ("location", "/saml?abc123")]);
        assert_eq!(start_from_answer(&a), Some("/saml?abc123"));
        // a redirect without a target is not an answer
        assert_eq!(start_from_answer(&answer(303, &[("Server", "x")])), None);
        assert_eq!(start_from_answer(&answer(303, &[("Location", "")])), None);
        // a Location header on an answer that isn't a redirect is ignored
        assert_eq!(
            start_from_answer(&answer(200, &[("Location", "/other")])),
            None
        );
        assert_eq!(start_from_answer(&answer(404, &[])), None);
    }

    #[test]
    fn only_https_pages_are_opened_in_the_browser() {
        assert!(browser_url("https://vpn.example.com:10443/saml?x=1").is_ok());
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://vpn.example.com/saml",
            "-x",
            "",
        ] {
            assert!(browser_url(bad).is_err(), "{bad:?}");
        }
    }
}
