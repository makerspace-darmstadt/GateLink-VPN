// SPDX-License-Identifier: GPL-3.0-or-later
//! Minimal HTTPS client (rustls + system CA store) with browser-like AIA chasing.
//!
//! Some FortiGates send only their leaf certificate. Browsers then download the missing issuer from the
//! certificate's AIA "CA Issuers" URL. We do the same, but the downloaded certificates are only offered to
//! webpki as *untrusted intermediates*: trust still comes exclusively from the system CA store.

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

type Log = Arc<dyn Fn(String) + Send + Sync>;

/// Largest response read from the FortiGate or an AIA URL. Login pages and certificate bundles are a few kB; the cap
/// keeps a hostile server from filling memory.
const MAX_RESPONSE: u64 = 1 << 20;

/// Read `r` to its end, but no more than `MAX_RESPONSE` bytes.
fn read_capped(r: impl Read, buf: &mut Vec<u8>) -> std::io::Result<()> {
    r.take(MAX_RESPONSE + 1).read_to_end(buf)?;
    if buf.len() as u64 > MAX_RESPONSE {
        return Err(std::io::Error::other(format!(
            "response larger than {} kB",
            MAX_RESPONSE / 1024
        )));
    }
    Ok(())
}

/// TLS cryptography from aws-lc-rs: it offers the hybrid post-quantum key exchange X25519MLKEM768 first, and the
/// classical ones for servers that don't know it.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Plain-HTTP GET (AIA URLs are http:// by design), following no redirects.
fn http_get(url: &str) -> Result<Vec<u8>, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("AIA URL is not http://")?;
    let (hostport, path) = rest
        .split_once('/')
        .map(|(h, p)| (h, format!("/{p}")))
        .unwrap_or((rest, "/".into()));
    let addr = if hostport.contains(':') {
        hostport.to_string()
    } else {
        format!("{hostport}:80")
    };
    let host = hostport.split(':').next().unwrap_or(hostport);
    let mut s = TcpStream::connect(&addr).map_err(|e| format!("{addr}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: gatelinkvpn\r\n\r\n"
    )
    .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    read_capped(&mut s, &mut buf).map_err(|e| e.to_string())?;
    let (head, body) = split_http(&buf)?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return Err(format!(
            "AIA fetch {url}: {}",
            head.lines().next().unwrap_or("")
        ));
    }
    Ok(body)
}

pub fn split_http(buf: &[u8]) -> Result<(String, Vec<u8>), String> {
    let pos = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    let head = String::from_utf8_lossy(&buf[..pos]).to_string();
    let mut body = buf[pos + 4..].to_vec();
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body = dechunk(&body);
    }
    Ok((head, body))
}

pub fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(p) = b.windows(2).position(|w| w == b"\r\n") {
        let n = usize::from_str_radix(
            String::from_utf8_lossy(&b[..p])
                .split(';')
                .next()
                .unwrap_or("0")
                .trim(),
            16,
        )
        .unwrap_or(0);
        // checked: a chunk size from the server can be anything, and p + 2 + n overflowed
        let Some(end) = (p + 2)
            .checked_add(n)
            .filter(|&end| n > 0 && end <= b.len())
        else {
            break;
        };
        out.extend_from_slice(&b[p + 2..end]);
        b = &b[(end + 2).min(b.len())..];
    }
    out
}

/// The system's trusted CA certificates, DER.
pub fn system_anchors() -> Result<Vec<Vec<u8>>, String> {
    let certs = rustls_native_certs::load_native_certs().certs;
    if certs.is_empty() {
        return Err("no system CA certificates found".into());
    }
    Ok(certs.into_iter().map(|c| c.as_ref().to_vec()).collect())
}

/// Extract certificates from DER, PEM or a PKCS#7 bundle (.p7c) by scanning for embedded X.509 SEQUENCE structures.
pub fn certs_from_blob(data: &[u8]) -> Vec<CertificateDer<'static>> {
    if data.starts_with(b"-----BEGIN") {
        let text = String::from_utf8_lossy(data);
        return x509_parser::pem::Pem::iter_from_buffer(text.as_bytes())
            .filter_map(Result::ok)
            .filter(|p| p.label == "CERTIFICATE")
            .map(|p| CertificateDer::from(p.contents))
            .collect();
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

pub fn aia_issuer_urls(der: &[u8]) -> Vec<String> {
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(der) else {
        return vec![];
    };
    let mut urls = vec![];
    for ext in cert.extensions() {
        if let ParsedExtension::AuthorityInfoAccess(aia) = ext.parsed_extension() {
            for d in &aia.accessdescs {
                if d.access_method
                    == x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_CA_ISSUERS
                    && let GeneralName::URI(u) = d.access_location
                    && u.starts_with("http://")
                {
                    urls.push(u.to_string());
                }
            }
        }
    }
    urls
}

#[derive(Debug)]
struct AiaVerifier {
    inner: Arc<WebPkiServerVerifier>,
    #[allow(dead_code)]
    log: LogDbg,
}

struct LogDbg(Log);
impl std::fmt::Debug for LogDbg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("log")
    }
}

impl ServerCertVerifier for AiaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        match self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
        {
            Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer)) => {
                // walk AIA (max 3 levels) collecting candidate intermediates
                let mut extra: Vec<CertificateDer<'static>> = vec![];
                let mut cur = end_entity.as_ref().to_vec();
                for _ in 0..3 {
                    let Some(url) = aia_issuer_urls(&cur).into_iter().next() else {
                        break;
                    };
                    let Ok(blob) = http_get(&url) else { break };
                    let certs = certs_from_blob(&blob);
                    let Some(first) = certs.first().cloned() else {
                        break;
                    };
                    extra.extend(certs);
                    cur = first.as_ref().to_vec();
                }
                let mut all: Vec<CertificateDer<'_>> = intermediates.to_vec();
                all.extend(extra.iter().cloned());
                let r = self
                    .inner
                    .verify_server_cert(end_entity, &all, server_name, ocsp, now);
                if r.is_ok() {
                    (self.log.0)(
                        "TLS: server omitted its certificate chain; verified it with the issuer fetched via AIA".into(),
                    );
                }
                r
            }
            r => r,
        }
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Accepts any certificate (FortiClient's default behaviour on the SAML port). Signatures are still checked.
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);
impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn client_config(verify: bool, log: Log) -> Result<Arc<rustls::ClientConfig>, String> {
    let prov = provider();
    let builder = rustls::ClientConfig::builder_with_provider(prov.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    let verifier: Arc<dyn ServerCertVerifier> = if verify {
        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        roots.add_parsable_certificates(native.certs);
        if roots.is_empty() {
            return Err("no system CA certificates found".into());
        }
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), prov.clone())
            .build()
            .map_err(|e| e.to_string())?;
        Arc::new(AiaVerifier {
            inner,
            log: LogDbg(log),
        })
    } else {
        Arc::new(NoVerify(prov))
    };
    Ok(Arc::new(
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    ))
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// TCP connect that gives up after `CONNECT_TIMEOUT` instead of the OS default (minutes).
fn connect(host: &str, port: u16) -> Result<TcpStream, String> {
    let mut last = format!("can't resolve {host}");
    for addr in (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("can't resolve {host}: {e}"))?
    {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(s) => return Ok(s),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                last = format!("connection timed out after {}s", CONNECT_TIMEOUT.as_secs())
            }
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

/// HTTPS POST; returns (status line + headers, body).
pub fn https_post(
    host: &str,
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    verify: bool,
    log: Log,
) -> Result<(String, Vec<u8>), String> {
    https_request("POST", host, port, path, headers, body, verify, log)
}

/// HTTPS GET; returns (status line + headers, body). Redirects aren't followed.
pub fn https_get(
    host: &str,
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    verify: bool,
    log: Log,
) -> Result<(String, Vec<u8>), String> {
    https_request("GET", host, port, path, headers, &[], verify, log)
}

/// What the handshake settled on, for the log: "TLSv1_3, key exchange X25519MLKEM768 (post-quantum hybrid)".
fn negotiated(conn: &rustls::ClientConnection) -> String {
    let version = conn
        .protocol_version()
        .map_or_else(|| "no TLS version".into(), |v| format!("{v:?}"));
    match conn.negotiated_key_exchange_group().map(|g| g.name()) {
        Some(g) => {
            let pq = matches!(
                g,
                rustls::NamedGroup::X25519MLKEM768
                    | rustls::NamedGroup::secp256r1MLKEM768
                    | rustls::NamedGroup::MLKEM768
                    | rustls::NamedGroup::MLKEM1024
            );
            format!(
                "{version}, key exchange {g:?} ({})",
                if pq {
                    "post-quantum hybrid"
                } else {
                    "classical: the server offers no post-quantum one"
                }
            )
        }
        None => format!("{version}, key exchange unknown"),
    }
}

#[allow(clippy::too_many_arguments)]
fn https_request(
    method: &str,
    host: &str,
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    verify: bool,
    log: Log,
) -> Result<(String, Vec<u8>), String> {
    let cfg = client_config(verify, log.clone())?;
    let name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("bad server name {host}: {e}"))?;
    let mut conn = rustls::ClientConnection::new(cfg, name).map_err(|e| e.to_string())?;
    let mut sock = connect(host, port)?;
    sock.set_read_timeout(Some(Duration::from_secs(15))).ok();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req += &format!("{k}: {v}\r\n");
    }
    req += "\r\n";
    tls.write_all(req.as_bytes())
        .map_err(|e| format!("TLS: {e}"))?;
    tls.write_all(body).map_err(|e| format!("TLS: {e}"))?;
    let mut buf = Vec::new();
    match read_capped(&mut tls, &mut buf) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !buf.is_empty() => {} // no close_notify
        Err(e) => return Err(format!("TLS: {e}")),
    }
    log(format!("TLS to {host}:{port}: {}", negotiated(&conn)));
    split_http(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against a real server: `LAB_TLS=host:port cargo test -p gatelinkvpn-core lab_tls -- --ignored --nocapture`.
    #[test]
    #[ignore = "needs a server named in LAB_TLS"]
    fn lab_tls_key_exchange() {
        let target = std::env::var("LAB_TLS").expect("LAB_TLS=host:port");
        let (host, port) = target.rsplit_once(':').unwrap();
        let log: Log = Arc::new(|m| println!("{m}"));
        let r = https_get(host, port.parse().unwrap(), "/", &[], false, log);
        println!(
            "{:?}",
            r.map(|(head, _)| head.lines().next().map(str::to_owned))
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

    #[test]
    fn a_huge_chunk_size_ends_the_body() {
        // found by the http_response fuzzer: a chunk size near usize::MAX overflowed the bounds check and panicked
        let (_, body) = split_http(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nxx\r\n",
        )
        .unwrap();
        assert!(body.is_empty());
        assert_eq!(dechunk(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"), b"abcde");
    }

    #[test]
    fn responses_over_the_cap_are_refused() {
        let mut buf = Vec::new();
        read_capped(&vec![0u8; MAX_RESPONSE as usize][..], &mut buf).unwrap();
        assert_eq!(buf.len() as u64, MAX_RESPONSE);
        let mut buf = Vec::new();
        assert!(read_capped(&vec![0u8; MAX_RESPONSE as usize + 1][..], &mut buf).is_err());
    }
}
