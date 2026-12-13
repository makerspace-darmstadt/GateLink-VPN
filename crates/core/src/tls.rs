// SPDX-License-Identifier: GPL-3.0-or-later
//! The HTTPS request to the FortiGate's SSO port, made with ureq on rustls and the system's CA store, and the
//! reading of certificate files.
//!
//! The server's certificate is checked as it is sent: a FortiGate that sends only its own certificate and not the
//! intermediate CA's is refused, where a browser would download the missing one.

use rustls::pki_types::CertificateDer;
use std::sync::Arc;
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);

/// Largest head of an answer. The FortiGate's is a few hundred bytes; the cap keeps a hostile server from filling
/// memory.
const MAX_HEAD: usize = 64 * 1024;

/// TLS cryptography from aws-lc-rs: it offers the hybrid post-quantum key exchange X25519MLKEM768 first, and the
/// classical ones for servers that don't know it.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// The head of a server's answer to one request. Bodies aren't read: the FortiGate's answer says all it has to in
/// its status and its Location header.
#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    /// values that are text, without surrounding blanks
    pub headers: Vec<(String, String)>,
}

impl Answer {
    /// The value of the first header `name` (any case).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Why a request got no answer.
#[derive(Debug, thiserror::Error)]
pub enum PostError {
    /// the server's certificate was refused
    #[error("invalid server certificate: {0}")]
    Certificate(rustls::CertificateError),
    #[error("{0}")]
    Other(String),
}

impl From<ureq::Error> for PostError {
    fn from(e: ureq::Error) -> Self {
        // rustls' error comes as it is, or inside the I/O error of the read that met it
        let tls = match &e {
            ureq::Error::Rustls(e) => Some(e),
            ureq::Error::Io(e) => e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()),
            _ => None,
        };
        match tls {
            Some(rustls::Error::InvalidCertificate(why)) => PostError::Certificate(why.clone()),
            _ => PostError::Other(e.to_string()),
        }
    }
}

/// The client for one request: no redirects followed, no proxy from the environment, every status an answer.
/// `verify`: check the server's certificate against the system's CA store; without it any certificate is accepted
/// (FortiClient's default on the SAML port). `https_only` is off only in tests, which have no TLS server.
fn agent(verify: bool, https_only: bool) -> Result<ureq::Agent, String> {
    use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
    // the provider goes in through an API that ureq may change in a minor version; Cargo.lock pins the version
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider());
    let tls = if verify {
        let certs: Vec<Certificate<'static>> = rustls_native_certs::load_native_certs()
            .certs
            .iter()
            .map(|c| Certificate::from_der(c.as_ref()).to_owned())
            .collect();
        if certs.is_empty() {
            return Err("no system CA certificates found".into());
        }
        tls.root_certs(RootCerts::new_with_certs(&certs))
    } else {
        tls.disable_verification(true)
    };
    Ok(ureq::Agent::config_builder()
        .tls_config(tls.build())
        .https_only(https_only)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .max_idle_connections(0)
        .max_response_header_size(MAX_HEAD)
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_recv_response(Some(ANSWER_TIMEOUT))
        .build()
        .into())
}

/// POST `body` to `url` and give back the head of the answer.
fn post(
    agent: &ureq::Agent,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Answer, PostError> {
    // Every header name as written here, which ureq keeps only for a header given this way; otherwise it writes
    // them in lower case. The FortiGate's SSO port (FortiOS 8.0) doesn't know `host` and `content-length`: without
    // a Host it names itself by its IP address in the redirect, where the browser then finds a certificate for
    // another name; without a Content-Length it closes the connection when the body arrives after the head. The
    // caller's headers go the same way, so the request is the one a whole sign-in is known to work with.
    let mut req = agent.post(url);
    for (k, v) in headers {
        req = req.header_raw(k, v.as_bytes());
    }
    let authority = url
        .split_once("://")
        .map_or(url, |(_, rest)| rest)
        .split('/')
        .next()
        .unwrap_or_default();
    let answer = req
        .header_raw("Host", authority.as_bytes())
        .header_raw("Content-Length", body.len().to_string().as_bytes())
        .send(body)?;
    Ok(head(&answer))
}

/// The head of ureq's answer.
fn head(answer: &ureq::http::Response<ureq::Body>) -> Answer {
    Answer {
        status: answer.status().as_u16(),
        headers: answer
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.trim().to_owned())))
            .collect(),
    }
}

/// GET `url` and give back the head of the answer.
fn get(agent: &ureq::Agent, url: &str, user_agent: &str) -> Result<Answer, PostError> {
    let answer = agent.get(url).header("User-Agent", user_agent).call()?;
    Ok(head(&answer))
}

/// HTTPS GET of `url`, the server's certificate checked against the system's CA store; returns the head of the
/// answer. Redirects aren't followed: a 3xx is the answer.
pub fn https_get(url: &str, user_agent: &str) -> Result<Answer, PostError> {
    let agent = agent(true, true).map_err(PostError::Other)?;
    get(&agent, url, user_agent)
}

/// HTTPS POST of `body` to `path` on `host`, a name or an IPv4 address; returns the head of the answer. Redirects aren't followed: a 3xx is the answer.
pub fn https_post(
    host: &str,
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    verify: bool,
) -> Result<Answer, PostError> {
    let agent = agent(verify, true).map_err(PostError::Other)?;
    post(
        &agent,
        &format!("https://{host}:{port}{path}"),
        headers,
        body,
    )
}

/// The system's trusted CA certificates, DER.
pub fn system_anchors() -> Result<Vec<Vec<u8>>, String> {
    let certs = rustls_native_certs::load_native_certs().certs;
    if certs.is_empty() {
        return Err("no system CA certificates found".into());
    }
    Ok(certs.into_iter().map(|c| c.as_ref().to_vec()).collect())
}

/// `data` without the byte order mark some editors put in front of a text file.
pub fn without_bom(data: &[u8]) -> &[u8] {
    data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data)
}

/// The certificates in a PEM file, whatever text stands before and between them; else those in DER or a PKCS#7
/// bundle (.p7c), found by scanning for embedded X.509 SEQUENCE structures.
pub fn certs_from_blob(data: &[u8]) -> Vec<CertificateDer<'static>> {
    use rustls::pki_types::pem::PemObject;
    let pem: Vec<_> = CertificateDer::pem_slice_iter(without_bom(data))
        .filter_map(Result::ok)
        .collect();
    if !pem.is_empty() {
        return pem;
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        if data[i] == 0x30
            && let Ok((rest, _)) = x509_parser::parse_x509_certificate(&data[i..])
        {
            let used = data.len() - i - rest.len();
            out.push(CertificateDer::from(data[i..i + used].to_vec()));
            i += used;
            continue;
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    const FORM: [(&str, &str); 2] = [
        ("Content-Type", "application/x-www-form-urlencoded"),
        ("User-Agent", "FortiClient Windows"),
    ];

    /// Against a real FortiGate, the sign-in's first step:
    /// `LAB_TLS=host:port cargo test -p gatelinkvpn-core lab_tls -- --ignored --nocapture`.
    #[test]
    #[ignore = "needs a server named in LAB_TLS"]
    fn lab_tls_saml_login() {
        let target = std::env::var("LAB_TLS").expect("LAB_TLS=host:port");
        let (host, port) = target.rsplit_once(':').unwrap();
        // LAB_TLS_VERIFY=1: check the server's certificate against the system's CA store too
        let verify = std::env::var_os("LAB_TLS_VERIFY").is_some();
        let body = b"UID=0123456789ABCDEF0123456789ABCDEF&REDIRECT_PORT=50000";
        let r = https_post(
            host,
            port.parse().unwrap(),
            "/saml_login?",
            &FORM,
            body,
            verify,
        );
        // header names only: a Location or a cookie can carry a session's secret. Of the Location, whether it
        // names the gateway as we did (a FortiGate that missed our Host header names itself by its IP address)
        if let Ok(a) = &r {
            let named = a.header("location").is_some_and(|l| {
                l.starts_with('/') || l.starts_with(&format!("https://{target}/"))
            });
            println!("the redirect stays on {target}: {named}");
        }
        println!(
            "{:?}",
            r.map(|a| (
                a.status,
                a.headers
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>()
            ))
        );
    }

    #[test]
    fn the_post_quantum_hybrid_key_exchange_is_offered_first() {
        let p = provider();
        assert_eq!(p.kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
        assert!(
            p.kx_groups
                .iter()
                .any(|g| g.name() == rustls::NamedGroup::X25519),
            "and a classical one, for gateways that don't know it"
        );
    }

    /// A plain-HTTP server for one request: answers with `answer` once the request's head and `body` bytes after
    /// it are in, and gives back what the client sent.
    fn serve(answer: &'static [u8], body: usize) -> (String, std::thread::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let end = req.windows(4).position(|w| w == b"\r\n\r\n");
                if end.is_some_and(|e| req.len() >= e + 4 + body) {
                    break;
                }
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            let _ = s.write_all(answer);
            String::from_utf8_lossy(&req).into()
        });
        (url, t)
    }

    fn plain() -> ureq::Agent {
        agent(false, false).unwrap()
    }

    #[test]
    fn the_post_goes_out_as_the_fortigate_expects_it_and_a_redirect_is_the_answer() {
        // FortiOS 8.0.3 to POST /saml_login?
        let (url, sent) = serve(
            b"HTTP/1.1 303 See Other\r\nLocation:  /saml?abc \r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            5,
        );
        let a = post(&plain(), &format!("{url}/saml_login?"), &FORM, b"UID=1").unwrap();
        assert_eq!((a.status, a.header("LOCATION")), (303, Some("/saml?abc")));
        assert!(a.header("set-cookie").is_none());
        let sent = sent.join().unwrap();
        // the question mark stays in the path
        assert!(sent.starts_with("POST /saml_login? HTTP/1.1\r\n"), "{sent}");
        // the FortiGate knows Host and Content-Length only in this case, and each is there once
        let host = url.strip_prefix("http://").unwrap();
        assert!(sent.contains(&format!("\r\nHost: {host}\r\n")), "{sent}");
        assert!(sent.contains("\r\nContent-Length: 5\r\n"), "{sent}");
        for name in ["\r\nhost:", "\r\ncontent-length:"] {
            assert_eq!(sent.to_ascii_lowercase().matches(name).count(), 1, "{sent}");
        }
        // the caller's headers as it wrote them, once each: no User-Agent of ureq's beside ours
        for header in [
            "\r\nContent-Type: application/x-www-form-urlencoded\r\n",
            "\r\nUser-Agent: FortiClient Windows\r\n",
        ] {
            assert!(sent.contains(header), "{sent}");
            let name = header.split(' ').next().unwrap().to_ascii_lowercase();
            assert_eq!(
                sent.to_ascii_lowercase().matches(&name).count(),
                1,
                "{sent}"
            );
        }
        assert!(sent.ends_with("\r\n\r\nUID=1"), "{sent}");
    }

    #[test]
    fn a_get_is_answered_by_its_redirect() {
        let (url, sent) = serve(
            b"HTTP/1.1 302 Found\r\nLocation: https://example.com/releases/tag/v1.2.3\r\nContent-Length: 0\r\n\r\n",
            0,
        );
        let a = get(
            &plain(),
            &format!("{url}/releases/latest"),
            "gatelinkvpn/1.0",
        )
        .unwrap();
        assert_eq!(
            (a.status, a.header("location")),
            (302, Some("https://example.com/releases/tag/v1.2.3"))
        );
        let sent = sent.join().unwrap().to_ascii_lowercase();
        assert!(
            sent.starts_with("get /releases/latest http/1.1\r\n"),
            "{sent}"
        );
        assert!(
            sent.contains("\r\nuser-agent: gatelinkvpn/1.0\r\n"),
            "{sent}"
        );
    }

    #[test]
    fn an_answer_that_is_cut_off_or_malformed_is_an_error() {
        for bad in [
            &b""[..],
            b"HTTP/1.1 303 See Other\r\nLocat",
            b"HTTP/1.1 303 See Other\r\nLocation: /x\r\n",
            b"garbage\r\n\r\n",
        ] {
            let (url, _) = serve(bad, 0);
            let r = post(&plain(), &url, &[], b"");
            assert!(r.is_err(), "{:?}: {r:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn plain_http_is_refused_outside_tests() {
        let e = post(
            &agent(false, true).unwrap(),
            "http://127.0.0.1:9/",
            &[],
            b"",
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("https only"), "{e}");
    }

    #[test]
    fn a_refused_certificate_is_told_apart_from_other_failures() {
        use rustls::CertificateError::UnknownIssuer;
        let tls = || rustls::Error::InvalidCertificate(UnknownIssuer);
        let wrapped = std::io::Error::new(std::io::ErrorKind::InvalidData, tls());
        for e in [ureq::Error::Rustls(tls()), ureq::Error::Io(wrapped)] {
            let e = PostError::from(e);
            assert!(matches!(e, PostError::Certificate(UnknownIssuer)), "{e:?}");
        }
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        let e = PostError::from(ureq::Error::Io(refused));
        assert!(matches!(e, PostError::Other(_)), "{e:?}");
    }

    #[test]
    fn certificates_are_found_in_pem_with_text_around_them() {
        let pem = include_str!("../testdata/isrg-root-x2.pem");
        let found = |text: String| certs_from_blob(text.as_bytes()).len();
        assert_eq!(found(pem.to_owned()), 1);
        // curl's cacert.pem starts with comments, `openssl pkcs12 -nodes` with the bag's attributes
        assert_eq!(
            found(format!("##\n## Bundle of CA Root Certificates\n\n{pem}")),
            1
        );
        let bag = "Bag Attributes\n    localKeyID: 01 02\nsubject=CN = x\n";
        assert_eq!(found(format!("{bag}{pem}{bag}{pem}")), 2);
        assert_eq!(found(format!("\u{feff}{pem}")), 1, "a byte order mark");
        assert_eq!(found(format!("\n\n{pem}")), 1);
        assert_eq!(found("no certificate here".into()), 0);
        // and DER, as before
        let der = certs_from_blob(pem.as_bytes()).remove(0);
        assert_eq!(certs_from_blob(&der), std::slice::from_ref(&der));
    }
}
