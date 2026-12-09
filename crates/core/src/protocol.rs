// SPDX-License-Identifier: GPL-3.0-or-later
//! The GUI ↔ privileged backend contract. The GUI sends one `BackendRequest` as a JSON line on the backend's stdin;
//! the backend reports progress as `@@{json}` `BackendEvent` lines on stdout. Every field is a checked type and the
//! lists that must not be empty are `Vec1`s, so a malformed or hand-crafted request is rejected while it's parsed,
//! before anything runs as root.

use crate::net::{
    CertName, ClientUid, DhGroup, Host, IfName, Ipv4Net, Keepalive, Kem, LocalId, Mtu, Port,
    Proposal, Secret, Username,
};
use crate::net::{DnsName, Ipv6Net, PpkId, Transport};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn yes() -> bool {
    true
}
use vec1::Vec1;

/// The EAP identity: the FortiClient UID with SSO, the username otherwise.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum EapIdentity {
    Uid(ClientUid),
    User(Username),
}

impl fmt::Display for EapIdentity {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            EapIdentity::Uid(u) => u.fmt(f),
            EapIdentity::User(u) => u.fmt(f),
        }
    }
}

/// An X.509 certificate, DER. In a request it's base64; one that doesn't parse as a certificate is refused.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CertDer(Vec<u8>);

impl CertDer {
    pub fn new(der: Vec<u8>) -> Result<Self, String> {
        match x509_parser::parse_x509_certificate(&der) {
            Ok(([], _)) => Ok(Self(der)),
            _ => Err("Not an X.509 certificate.".into()),
        }
    }

    pub fn as_der(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<String> for CertDer {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let der = data_encoding::BASE64
            .decode(s.as_bytes())
            .map_err(|_| "Not base64.".to_string())?;
        Self::new(der)
    }
}

impl From<CertDer> for String {
    fn from(c: CertDer) -> String {
        data_encoding::BASE64.encode(&c.0)
    }
}

impl fmt::Debug for CertDer {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "CertDer({} bytes)", self.0.len())
    }
}

/// What kind of private key a `PrivateKey` holds: what charon is told when it loads the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyKind {
    /// PKCS#1
    Rsa,
    /// SEC1
    Ecdsa,
    /// PKCS#8, which names the algorithm itself
    Any,
}

/// The largest private key taken, DER: an RSA key of 16384 bits is about 9.5 kB.
pub const MAX_KEY: usize = 16 * 1024;

/// The private key of a client certificate, DER. In a request it's base64. `Debug` prints `<redacted>`, and it is
/// wiped from memory when dropped.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "KeyWire", into = "KeyWire")]
pub struct PrivateKey {
    kind: KeyKind,
    der: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct KeyWire {
    kind: KeyKind,
    der: String,
}

impl PrivateKey {
    /// Refuses what can't be a key: not one DER SEQUENCE, or larger than `MAX_KEY`. charon does the real parsing.
    pub fn new(kind: KeyKind, der: Vec<u8>) -> Result<Self, String> {
        let key = Self { kind, der };
        if key.der.first() != Some(&0x30) || key.der.len() > MAX_KEY {
            return Err("Not a private key.".into());
        }
        Ok(key)
    }

    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    pub fn expose_der(&self) -> &[u8] {
        &self.der
    }
}

impl TryFrom<KeyWire> for PrivateKey {
    type Error = String;
    fn try_from(mut w: KeyWire) -> Result<Self, String> {
        use zeroize::Zeroize;
        let der = data_encoding::BASE64.decode(w.der.as_bytes());
        w.der.zeroize();
        Self::new(w.kind, der.map_err(|_| "Not base64.".to_string())?)
    }
}

impl From<PrivateKey> for KeyWire {
    fn from(k: PrivateKey) -> KeyWire {
        KeyWire {
            kind: k.kind,
            der: data_encoding::BASE64.encode(&k.der),
        }
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.der.zeroize();
    }
}

/// The CA certificates a gateway certificate may chain to.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum TrustAnchors {
    /// the system's trust store, read by the helper
    System,
    /// only these, read by the app from the file the profile names
    Pinned(Vec1<CertDer>),
}

/// How the gateway proves who it is.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum GatewayAuth {
    /// with the pre-shared key
    Psk,
    /// with a certificate that chains to `anchors` and whose subject is `name`
    Certificate {
        name: CertName,
        anchors: TrustAnchors,
    },
}

/// How the client authenticates besides the PSK.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ClientAuth {
    /// EAP with this identity and secret (SSO: UID + SAML token; otherwise username + password)
    Eap {
        identity: EapIdentity,
        secret: Secret,
    },
    /// pre-shared key only, no user authentication
    PskOnly,
    /// with this certificate and its private key, and nothing else (FortiOS: `eap disable`, `peertype peer`);
    /// the gateway shows a certificate too
    Certificate { cert: CertDer, key: PrivateKey },
}

/// Which networks go through the tunnel.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Routes {
    /// the traffic selectors the FortiGate narrows to
    Gateway,
    /// everything
    Full,
    /// only these, each family by its own list: no IPv6 networks, no IPv6 through the tunnel. Both empty routes
    /// nothing; the app refuses to send that.
    Custom {
        v4: Vec<Ipv4Net>,
        #[serde(default)]
        v6: Vec<Ipv6Net>,
    },
}

impl Routes {
    /// The networks to route instead of the gateway's traffic selectors; None: use the traffic selectors.
    pub fn overrides(&self) -> Option<Vec<Ipv4Net>> {
        match self {
            Routes::Gateway => None,
            Routes::Full => Some(vec![Ipv4Net::ALL]),
            Routes::Custom { v4, .. } => Some(v4.clone()),
        }
    }

    /// The same for IPv6, used when the gateway assigned an IPv6 address.
    pub fn overrides6(&self) -> Option<Vec<Ipv6Net>> {
        match self {
            Routes::Gateway => None,
            Routes::Full => Some(vec![Ipv6Net::ALL]),
            Routes::Custom { v6, .. } => Some(v6.clone()),
        }
    }
}

/// What the GUI asks the privileged backend to do.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BackendRequest {
    pub gateway: Host,
    /// tried in this order when the gateway before doesn't answer
    #[serde(default)]
    pub backup_gateways: Vec<BackupGateway>,
    /// the port to reach the gateway's IKE on with `transport`
    pub ike_port: Port,
    #[serde(default)]
    pub transport: Transport,
    pub gateway_auth: GatewayAuth,
    /// needed when the gateway or the client authenticates with it (`needs_psk`)
    pub psk: Option<Secret>,
    pub auth: ClientAuth,
    pub local_id: Option<LocalId>,
    pub dh_groups: Vec1<DhGroup>,
    /// additional post-quantum key exchanges, in the order offered; none: classical only
    pub kems: Vec<Kem>,
    pub ike_proposals: Vec1<Proposal>,
    pub esp_proposals: Vec1<Proposal>,
    /// rekeys do a fresh key exchange
    pub pfs: bool,
    pub natt_keepalive: Keepalive,
    pub ifname: IfName,
    pub mtu: Mtu,
    pub routes: Routes,
    pub block_ipv6: bool,
    /// ask the gateway for an IPv6 address and networks too
    #[serde(default)]
    pub ipv6: bool,
    pub set_dns: bool,
    /// the DNS servers to use instead of the gateway's; empty: the gateway's
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
    #[serde(default)]
    pub dns_domains: Vec<DnsName>,
    /// also use the domains the gateway pushes
    #[serde(default = "yes")]
    pub pushed_dns_domains: bool,
    /// post-quantum pre-shared key (RFC 8784); None: not used
    #[serde(default)]
    pub ppk: Option<PpkRequest>,
    pub verbose: bool,
}

/// Another address of the same VPN, for when the gateway doesn't answer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BackupGateway {
    pub gateway: Host,
    /// the subject of this gateway's certificate; None: as the first gateway's, or no certificate is used
    pub cert_name: Option<CertName>,
}

/// The post-quantum pre-shared key of a connection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PpkRequest {
    pub id: PpkId,
    pub secret: Secret,
    /// fail unless the gateway uses the key too
    pub required: bool,
}

/// Progress, from the in-process SAML login or from the privileged backend.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum BackendEvent {
    SamlStart,
    SamlUrl {
        url: String,
    },
    SamlOk {
        username: String,
    },
    IkeStart {
        gateway: Host,
    },
    Established {
        ip: Ipv4Addr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ip6: Option<Ipv6Addr>,
    },
    TunnelUp {
        ifname: IfName,
        ip: Ipv4Addr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ip6: Option<Ipv6Addr>,
        routes: Vec<Ipv4Net>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        routes6: Vec<Ipv6Net>,
        full_tunnel: bool,
    },
    Connected,
    Disconnecting,
    Disconnected,
    Error {
        message: String,
    },
}

impl BackendRequest {
    /// Whether the pre-shared key is used: by the gateway, or by a client that signs in with nothing else.
    pub fn needs_psk(&self) -> bool {
        self.gateway_auth == GatewayAuth::Psk || self.auth == ClientAuth::PskOnly
    }

    /// Keep only gateway number `i` (0: the first, then the backups): what was signed in to, such as an SSO token,
    /// is good for that gateway alone. An `i` past the list keeps the first.
    pub fn use_only(&mut self, i: usize) {
        let backups = std::mem::take(&mut self.backup_gateways);
        if let Some(b) = i.checked_sub(1).and_then(|n| backups.into_iter().nth(n)) {
            self.gateway = b.gateway;
            if let (GatewayAuth::Certificate { name, .. }, Some(n)) =
                (&mut self.gateway_auth, b.cert_name)
            {
                *name = n;
            }
        }
    }

    /// What the types alone can't rule out: a pre-shared key that's needed and missing, and a client certificate
    /// for a gateway that shows none (FortiOS has one `authmethod` for both sides).
    pub fn check(&self) -> Result<(), String> {
        if self.backup_gateways.len() > Host::MAX_BACKUPS {
            return Err("the request names too many backup gateways".into());
        }
        if self.needs_psk() && self.psk.is_none() {
            return Err("the request has no pre-shared key, and the connection needs one".into());
        }
        if matches!(self.auth, ClientAuth::Certificate { .. })
            && self.gateway_auth == GatewayAuth::Psk
        {
            return Err(
                "the request signs in with a certificate to a gateway that uses the pre-shared key"
                    .into(),
            );
        }
        if self.transport == Transport::Tcp && self.ike_port.get() == 500 {
            return Err("IKE over TCP can't use port 500".into());
        }
        Ok(())
    }
}

impl BackendEvent {
    /// The stdout line for this event.
    pub fn to_line(&self) -> String {
        format!(
            "@@{}",
            serde_json::to_string(self).expect("events serialize")
        )
    }

    /// The event on an `@@` line; None for any other (log) line.
    pub fn from_line(line: &str) -> Option<Result<BackendEvent, String>> {
        line.strip_prefix("@@").map(|j| {
            serde_json::from_str(j)
                .map_err(|e| format!("unreadable status line from the backend: {e}"))
        })
    }
}

/// A valid request for tests, here and in the crates that carry requests.
#[cfg(any(test, feature = "testing"))]
pub fn sample_request() -> BackendRequest {
    use vec1::vec1;
    BackendRequest {
        gateway: "vpn.example.com".parse().unwrap(),
        backup_gateways: vec![],
        ike_port: Port::new(500).unwrap(),
        transport: Transport::Udp,
        gateway_auth: GatewayAuth::Psk,
        psk: Some(Secret::new("psk-secret".into()).unwrap()),
        auth: ClientAuth::Eap {
            identity: EapIdentity::Uid("0123456789ABCDEF0123456789ABCDEF".parse().unwrap()),
            secret: Secret::new("token-secret".into()).unwrap(),
        },
        local_id: None,
        dh_groups: vec1![DhGroup::Ecp384],
        kems: vec![Kem::MlKem1024],
        ike_proposals: vec1!["aes256gcm-prfsha384".parse().unwrap()],
        esp_proposals: vec1!["aes256gcm-prfsha384".parse().unwrap()],
        pfs: true,
        natt_keepalive: Keepalive::try_from(20).unwrap(),
        ifname: "gatelinkvpn0".parse().unwrap(),
        mtu: Mtu::try_from(1400).unwrap(),
        routes: Routes::Custom {
            v4: vec!["10.0.0.0/8".parse().unwrap()],
            v6: vec!["fd00:10::/64".parse().unwrap()],
        },
        block_ipv6: true,
        ipv6: true,
        set_dns: true,
        dns_servers: vec![],
        dns_domains: vec!["corp.example.com".parse().unwrap()],
        pushed_dns_domains: true,
        ppk: None,
        verbose: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tcp_on_port_500_is_refused() {
        let mut r = request();
        assert_eq!(r.check(), Ok(()));
        r.transport = Transport::Tcp;
        assert!(r.check().is_err());
        r.ike_port = Port::new(4500).unwrap();
        assert_eq!(r.check(), Ok(()));
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["transport"], "tcp");
    }

    fn request() -> BackendRequest {
        sample_request()
    }

    #[test]
    fn requests_round_trip() {
        let r = request();
        let back: BackendRequest =
            serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn malformed_requests_are_rejected_while_parsing() {
        let good = serde_json::to_value(request()).unwrap();
        let rejected = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v = good.clone();
            f(&mut v);
            serde_json::from_value::<BackendRequest>(v).is_err()
        };
        assert!(!rejected(&|_| {}));
        assert!(rejected(&|v| v["ike_proposals"] = json!([])));
        assert!(rejected(&|v| v["esp_proposals"] = json!([])));
        assert!(rejected(&|v| v["dh_groups"] = json!([])));
        assert!(rejected(&|v| v["routes"] = json!({"Custom": []})));
        assert!(
            rejected(&|v| v["auth"] = json!({"Eap": {"secret": "tok"}})),
            "a secret without an identity"
        );
        assert!(
            rejected(
                &|v| v["auth"] = json!({"Eap": {"identity": {"Uid": "0123456789ABCDEF0123456789ABCDEF"}, "secret": ""}})
            ),
            "empty secret"
        );
        assert!(rejected(&|v| v["psk"] = json!("")));
        assert!(rejected(&|v| v["ifname"] = json!("-x")));
        assert!(rejected(&|v| v["kems"] = json!(["ml-kem-512"])));
        assert!(
            rejected(&|v| v["gateway_auth"] =
                json!({"Certificate": {"name": "vpn.example.com", "anchors": "System"}})),
            "a certificate name that isn't a subject"
        );
        assert!(
            rejected(
                &|v| v["gateway_auth"] = json!({"Certificate": {"name": "CN=vpn.example.com", "anchors": {"Pinned": ["AAAA"]}}})
            ),
            "a trust anchor that isn't a certificate"
        );
        assert!(
            rejected(
                &|v| v["gateway_auth"] = json!({"Certificate": {"name": "CN=vpn.example.com", "anchors": {"Pinned": []}}})
            ),
            "pinned to nothing"
        );
        assert!(!rejected(
            &|v| v["gateway_auth"] =
                json!({"Certificate": {"name": "CN=vpn.example.com", "anchors": "System"}})
        ));
    }

    #[test]
    fn a_request_that_needs_a_missing_psk_is_refused() {
        let mut r = request();
        assert_eq!(r.check(), Ok(()));
        r.psk = None;
        assert!(r.check().is_err(), "the gateway authenticates with it");
        r.gateway_auth = GatewayAuth::Certificate {
            name: "CN=vpn.example.com".parse().unwrap(),
            anchors: TrustAnchors::System,
        };
        assert_eq!(r.check(), Ok(()), "certificate and EAP: no key");
        r.auth = ClientAuth::PskOnly;
        assert!(r.check().is_err(), "the client authenticates with it");
    }

    fn key() -> PrivateKey {
        PrivateKey::new(KeyKind::Ecdsa, vec![0x30, 0x03, 0x02, 0x01, 0x2a]).unwrap()
    }

    #[test]
    fn a_private_key_round_trips_and_stays_out_of_debug_output() {
        let json = serde_json::to_string(&key()).unwrap();
        assert_eq!(json, r#"{"kind":"Ecdsa","der":"MAMCASo="}"#);
        assert_eq!(serde_json::from_str::<PrivateKey>(&json).unwrap(), key());
        assert_eq!(format!("{:?}", key()), "<redacted>");
        for bad in [
            r#"{"kind":"Ecdsa","der":"not base64"}"#,
            r#"{"kind":"Ecdsa","der":""}"#,
            r#"{"kind":"Ecdsa","der":"AAAA"}"#,
            r#"{"kind":"Dsa","der":"MAMCASo="}"#,
        ] {
            assert!(serde_json::from_str::<PrivateKey>(bad).is_err(), "{bad}");
        }
        assert!(PrivateKey::new(KeyKind::Any, vec![0x30; MAX_KEY + 1]).is_err());
    }

    #[test]
    fn a_certificate_sign_in_needs_a_gateway_with_a_certificate() {
        let pem = include_bytes!("../testdata/client/ec.der");
        let mut r = request();
        r.auth = ClientAuth::Certificate {
            cert: CertDer::new(pem.to_vec()).unwrap(),
            key: key(),
        };
        assert!(r.check().is_err(), "the gateway uses the pre-shared key");
        r.gateway_auth = GatewayAuth::Certificate {
            name: "CN=vpn.example.com".parse().unwrap(),
            anchors: TrustAnchors::System,
        };
        r.psk = None;
        assert_eq!(r.check(), Ok(()), "certificates on both sides: no key");
        let back: BackendRequest =
            serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn secrets_stay_out_of_debug_output() {
        let s = format!("{:?}", request());
        assert!(
            !s.contains("psk-secret") && !s.contains("token-secret"),
            "{s}"
        );
    }

    #[test]
    fn routes_overrides() {
        assert_eq!(Routes::Gateway.overrides(), None);
        assert_eq!(Routes::Full.overrides(), Some(vec![Ipv4Net::ALL]));
        assert_eq!(Routes::Gateway.overrides6(), None);
        assert_eq!(Routes::Full.overrides6(), Some(vec![Ipv6Net::ALL]));
        let custom = Routes::Custom {
            v4: vec!["10.0.0.0/8".parse().unwrap()],
            v6: vec!["fd00:10::/64".parse().unwrap()],
        };
        assert_eq!(
            custom.overrides(),
            Some(vec!["10.0.0.0/8".parse().unwrap()])
        );
        assert_eq!(
            custom.overrides6(),
            Some(vec!["fd00:10::/64".parse().unwrap()])
        );
        // all IPv4 in a list says nothing about IPv6
        let all4 = Routes::Custom {
            v4: vec![Ipv4Net::ALL],
            v6: vec![],
        };
        assert_eq!(all4.overrides6(), Some(vec![]));
        // a request without the IPv6 list is one with none
        let r: Routes = serde_json::from_str(r#"{"Custom":{"v4":["10.0.0.0/8"]}}"#).unwrap();
        assert_eq!(r.overrides6(), Some(vec![]));
    }

    #[test]
    fn events_round_trip_as_lines() {
        let all = [
            BackendEvent::SamlStart,
            BackendEvent::SamlUrl {
                url: "https://idp.example/login".into(),
            },
            BackendEvent::SamlOk {
                username: "jane".into(),
            },
            BackendEvent::IkeStart {
                gateway: "vpn.example.com".parse().unwrap(),
            },
            BackendEvent::Established {
                ip6: None,
                ip: Ipv4Addr::new(10, 98, 0, 2),
            },
            BackendEvent::TunnelUp {
                ip6: Some("fd00:1::2".parse().unwrap()),
                routes6: vec!["fd00:2::/64".parse().unwrap()],
                ifname: "gatelinkvpn0".parse().unwrap(),
                ip: Ipv4Addr::new(10, 98, 0, 2),
                routes: vec![Ipv4Net::ALL],
                full_tunnel: true,
            },
            BackendEvent::Connected,
            BackendEvent::Disconnecting,
            BackendEvent::Disconnected,
            BackendEvent::Error {
                message: "no answer".into(),
            },
        ];
        for ev in all {
            assert_eq!(BackendEvent::from_line(&ev.to_line()), Some(Ok(ev.clone())));
        }
        assert_eq!(
            BackendEvent::Connected.to_line(),
            "@@{\"event\":\"connected\"}"
        );
        assert!(BackendEvent::from_line("[*] a log line").is_none());
        assert!(
            BackendEvent::from_line("@@{\"event\":\"dns\"}")
                .unwrap()
                .unwrap_err()
                .starts_with("unreadable status line from the backend")
        );
    }
}
