// SPDX-License-Identifier: GPL-3.0-or-later
//! Settings, written when the user clicks Save (paths in `Paths`):
//! - `config.toml`: app settings; `profiles/<name>.toml`: one per connection, shareable by copying the file.
//!   Both only hold values that differ from the default.
//! - state.json in the XDG state dir: profile ids (the keyring key), selection, log panel. App-only.
//!
//! The PSK and password are not in these files: they live in the Secret Service (see keyring.rs).
//!
//! Every setting has a checked type (net.rs): a file with a bad value is reported and not loaded.

use crate::net::{
    CertName, ClientUid, Description, DhGroup, Encryption, FilePath, Hash, Host, IfName, Ipv4Net,
    Keepalive, Kem, LocalId, LoginTimeout, Mtu, Port, ProfileName, Proposal, Username,
};
use crate::net::{DnsName, Ipv6Net, PpkId, Transport};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// A new profile's xfrm interface.
pub const DEFAULT_IFNAME: &str = "gatelinkvpn0";

/// Groups shown by the official client but not implemented here (rendered disabled).
pub const DH_UNSUPPORTED: [u16; 8] = [1, 2, 5, 15, 16, 17, 18, 31];

/// What `Profile::problems` reports; the editor shows the same text in place.
pub const NO_P1_PROPOSAL: &str = "Select at least one Phase 1 proposal.";
pub const NO_DH_GROUP: &str = "Select at least one DH group.";
pub const NO_P2_PROPOSAL: &str = "Select at least one Phase 2 proposal.";
pub const NO_ROUTES: &str = "Enter at least one network, or choose another routing option.";
pub const ROUTES_NEED_IPV6: &str =
    "The IPv6 networks are not routed while IPv6 is turned off below.";
pub const CERT_NEEDS_USER: &str = "A gateway that proves itself with a certificate needs a sign-in: turn on Single Sign On or username and password, or switch the gateway to a pre-shared key.";
pub const TCP_PORT_500: &str = "The TCP port can't be 500: that port is for IKE over UDP.";
pub const TOO_MANY_BACKUPS: &str = "At most 4 backup gateways.";
pub const PPK_NEEDS_ID: &str =
    "The post-quantum pre-shared key needs its identity: the gateway finds the key by it.";
pub const CERT_NEEDS_NAME: &str = "A gateway is an IP address, but a certificate names a host: enter the gateway's name instead, or use a pre-shared key.";

pub const CLIENT_CERT_NEEDS_GATEWAY_CERT: &str = "A certificate sign-in needs a gateway that proves itself with a certificate too: choose Certificate under Gateway Authentication, or another sign-in.";
/// Shown in the form, not among `problems`: like a missing password, a missing certificate stops a connect, not a
/// save.
pub const CLIENT_CERT_NEEDED: &str =
    "Choose your certificate's file, and its private key's file if the key isn't in the same one.";

const RNG_FAILED: &str = "the system random number generator works";

/// User authentication when SSO is disabled.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
pub enum UserAuth {
    /// EAP (MSCHAPv2/GTC) with username + password - FortiClient's IKEv2 default
    Eap,
    /// No user authentication: the client authenticates with the pre-shared key only
    None,
    /// A certificate and its private key, and nothing else (FortiOS: `eap disable`, `peertype peer`)
    Certificate,
}

/// How the gateway proves who it is.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
pub enum GatewayAuthMethod {
    /// With its certificate (FortiOS `authmethod signature`), checked against trusted CAs and the expected name.
    Certificate,
    /// With a key every user of the gateway knows: anyone who has it can pose as the gateway.
    Psk,
}

/// A set of algorithms that belong together. A profile is on a preset when its settings equal it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoPreset {
    /// CNSA 2.0: AES-256-GCM, SHA-384, ECP-384 with ML-KEM-1024 and nothing weaker
    Cnsa2,
    /// As CNSA 2.0, and ML-KEM-768 for gateways set to that
    QuantumSafe,
    /// No post-quantum key exchange: what FortiClient offers by default. Recorded traffic can be decrypted once a
    /// large quantum computer exists.
    Classical,
}

impl CryptoPreset {
    pub const ALL: [CryptoPreset; 3] = [Self::QuantumSafe, Self::Cnsa2, Self::Classical];

    pub fn name(self) -> &'static str {
        match self {
            Self::Cnsa2 => "CNSA 2.0",
            Self::QuantumSafe => "Quantum-safe",
            Self::Classical => "Classical",
        }
    }

    pub fn summary(self) -> &'static str {
        match self {
            Self::Cnsa2 => "AES-256-GCM, SHA-384, ECP-384 with ML-KEM-1024 only",
            Self::QuantumSafe => "AES-256-GCM, SHA-384, ECP-384 with ML-KEM-1024 or ML-KEM-768",
            Self::Classical => "AES-256-GCM or AES-256-CBC, ECP-384, no post-quantum key exchange",
        }
    }

    fn kems(self) -> Vec<Kem> {
        match self {
            Self::Cnsa2 => vec![Kem::MlKem1024],
            Self::QuantumSafe => vec![Kem::MlKem1024, Kem::MlKem768],
            Self::Classical => vec![],
        }
    }

    fn proposals(self) -> Vec<Proposal> {
        let gcm = Proposal {
            enc: Encryption::Aes256Gcm,
            hash: Hash::Sha384,
        };
        match self {
            Self::Cnsa2 | Self::QuantumSafe => vec![gcm],
            Self::Classical => vec![
                gcm,
                Proposal {
                    enc: Encryption::Aes256,
                    hash: Hash::Sha256,
                },
            ],
        }
    }

    /// Set `p`'s algorithms to this preset. Ports, identities and the gateway's authentication stay.
    pub fn apply(self, p: &mut FortiGate) {
        p.ike.proposals = self.proposals();
        p.ike.dh_groups = vec![DhGroup::Ecp384];
        p.ike.kems = self.kems();
        p.esp.proposals = self.proposals();
        p.esp.pfs = true;
    }

    /// The preset `p`'s algorithms equal, if any.
    pub fn of(p: &FortiGate) -> Option<CryptoPreset> {
        Self::ALL.into_iter().find(|preset| {
            p.ike.proposals == preset.proposals()
                && p.ike.dh_groups == [DhGroup::Ecp384]
                && p.ike.kems == preset.kems()
                && p.esp.proposals == preset.proposals()
                && p.esp.pfs
        })
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
pub enum RouteMode {
    /// Use split networks / traffic selectors pushed by the FortiGate (full tunnel if it pushes 0.0.0.0/0)
    Gateway,
    /// Force everything through the VPN
    Full,
    /// Only the networks listed in `custom_routes` and `custom_routes6`
    Custom,
}

/// Which DNS servers answer, and for which names, while the VPN is up.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
pub enum DnsMode {
    /// The servers and the domains the FortiGate pushes
    Gateway,
    /// The servers in `dns_servers` (none listed: the FortiGate's) for the domains in `dns_domains`; the domains the
    /// FortiGate pushes aren't used
    Custom,
    /// The system's DNS settings stay as they are
    Off,
}

/// A connection: `profiles/<name>.toml` holds everything except id, name and secrets, in the same sections. Read by
/// `parse_profile`.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Profile {
    /// stable key for this profile's keyring items (see keyring.rs); stored in state.json, not in the profile file
    #[serde(skip)]
    pub id: String,
    /// the profile file's name without `.toml`
    #[serde(skip)]
    pub name: ProfileName,
    pub description: Description,
    /// the FortiGate's pre-shared key; stored in the system's secret store, never in the profile file (see
    /// keyring.rs)
    #[serde(skip)]
    pub psk: String,
    /// the connection's type and its settings
    #[serde(flatten)]
    pub vpn: Vpn,
}

/// What a connection connects to, and over what. Each type brings its own settings, editor and connect path; the
/// sign-in method is a setting within the type. This client has one type; the `type` key in a profile file stays, so
/// a file written for another type is refused instead of read as a FortiGate connection.
/// In `Kind::ALL` order: the New Connection dialog indexes by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// FortiGate, IPsec IKEv2 on strongSwan
    FortiGateIkev2,
}

impl Kind {
    /// In the order the New Connection dialog lists them.
    pub const ALL: [Kind; 1] = [Kind::FortiGateIkev2];

    /// The `type` key in a profile file.
    fn id(self) -> &'static str {
        match self {
            Kind::FortiGateIkev2 => "fortigate-ikev2",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::FortiGateIkev2 => "FortiGate",
        }
    }

    /// The protocol and how you sign in, under the name in the New Connection dialog.
    pub fn summary(self) -> &'static str {
        match self {
            Kind::FortiGateIkev2 => "IPsec IKEv2 · SSO, password or PSK",
        }
    }
}

/// A connection's type-specific settings (see `Kind`). In a profile file a `type` key may name the type; Save writes
/// none (see `parse_profile`).
#[derive(Clone, Debug, PartialEq)]
pub enum Vpn {
    FortiGate(FortiGate),
}

impl Vpn {
    pub fn kind(&self) -> Kind {
        match self {
            Vpn::FortiGate(_) => Kind::FortiGateIkev2,
        }
    }
}

impl Default for Vpn {
    fn default() -> Self {
        Vpn::FortiGate(FortiGate::default())
    }
}

impl Serialize for Vpn {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Vpn::FortiGate(f) => f.serialize(s),
        }
    }
}

/// A FortiGate connection's settings (`Kind::FortiGateIkev2`), in FortiClient's sections.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct FortiGate {
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "empty_as_none"
    )]
    pub gateway: Option<Host>,
    /// tried in this order when the gateway before doesn't answer; they share every other setting
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub backup_gateways: Vec<Host>,
    /// how the gateway proves who it is
    pub gateway_auth: GatewayAuth,
    /// Single Sign On
    pub sso: Sso,
    /// user authentication when SSO is off
    pub auth: Auth,
    /// VPN settings, phase 1
    pub ike: Ike,
    /// phase 2
    pub esp: Esp,
    /// post-quantum pre-shared key
    pub ppk: Ppk,
    pub network: Network,
}

/// A post-quantum pre-shared key (RFC 8784, FortiOS `ppk`): a second secret mixed into the keys, so the connection
/// stays confidential even if the key exchange is broken later.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Ppk {
    pub enabled: bool,
    /// which key the gateway should use (`ppk-identity`)
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "empty_as_none"
    )]
    pub id: Option<PpkId>,
    /// refuse a gateway that doesn't use the key (`ppk require`); off: also connect without it (`ppk allow`)
    pub required: bool,
    /// stored in the system's secret store, never in the profile file
    #[serde(skip)]
    pub secret: String,
}

impl Default for Ppk {
    fn default() -> Self {
        Self {
            enabled: false,
            id: None,
            required: true,
            secret: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct GatewayAuth {
    pub method: GatewayAuthMethod,
    /// the subject of the gateway's certificate; None: `CN=<gateway>`
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "empty_as_none"
    )]
    pub cert_name: Option<CertName>,
    /// a file with the CA certificates to trust (PEM); None: the system's trust store
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "empty_as_none"
    )]
    pub ca_file: Option<FilePath>,
}

impl Default for GatewayAuth {
    fn default() -> Self {
        Self {
            method: GatewayAuthMethod::Certificate,
            cert_name: None,
            ca_file: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Sso {
    pub enabled: bool,
    pub port: Port,
    pub open_browser: bool,
    pub verify_cert: bool,
    pub timeout: LoginTimeout,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Auth {
    pub mode: UserAuth,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "empty_as_none"
    )]
    pub username: Option<Username>,
    /// stored in the Secret Service only if `save_password`, never in the profile file
    #[serde(skip)]
    pub password: String,
    pub save_password: bool,
    /// the certificate to sign in with, with `UserAuth::Certificate`: PEM or DER, or a .p12/.pfx file with its key.
    /// The file stays where it is and is read at every connect
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "empty_as_none"
    )]
    pub cert_file: Option<FilePath>,
    /// its private key (PEM or DER), when the certificate's file doesn't hold it: read at every connect too
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "empty_as_none"
    )]
    pub key_file: Option<FilePath>,
    /// the passphrase of the certificate's file or of the key, if it has one. Kept in the system's keychain, never
    /// in the profile file
    #[serde(skip)]
    pub cert_passphrase: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Ike {
    pub port: Port,
    pub transport: Transport,
    /// the FortiGate's `ike-tcp-port`, used with TCP transport
    pub tcp_port: Port,
    pub proposals: Vec<Proposal>,
    pub dh_groups: Vec<DhGroup>,
    /// post-quantum key exchanges offered in addition to the DH group, strongest first; none: classical only
    pub kems: Vec<Kem>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "empty_as_none"
    )]
    pub local_id: Option<LocalId>,
    pub natt_keepalive: Keepalive,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Esp {
    pub proposals: Vec<Proposal>,
    /// a fresh key exchange on every rekey, with Phase 1's DH groups and ML-KEMs (FortiOS `pfs enable`)
    pub pfs: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(from = "NetworkFile")]
pub struct Network {
    pub route_mode: RouteMode,
    pub custom_routes: Vec<Ipv4Net>,
    /// the IPv6 networks of the same list; routed when the gateway assigned an IPv6 address
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub custom_routes6: Vec<Ipv6Net>,
    pub block_ipv6: bool,
    /// take an IPv6 address and IPv6 networks from the gateway when it offers them
    pub ipv6: bool,
    pub dns_mode: DnsMode,
    /// `DnsMode::Custom`: the DNS servers to ask instead of the FortiGate's; empty: the FortiGate's
    #[serde(rename = "custom_dns_servers", skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<IpAddr>,
    /// `DnsMode::Custom`: names looked up through the VPN's DNS servers and used to complete short names
    #[serde(rename = "custom_dns_domains", skip_serializing_if = "Vec::is_empty")]
    pub dns_domains: Vec<DnsName>,
    pub ifname: IfName,
    pub mtu: Mtu,
}

impl Network {
    /// At most this many DNS servers of one's own.
    pub const MAX_DNS_SERVERS: usize = 4;

    /// The VPN changes the system's DNS settings.
    pub fn set_dns(&self) -> bool {
        self.dns_mode != DnsMode::Off
    }

    /// DNS servers separated by commas, spaces or line breaks, without repeats. An error names its line (1-based).
    pub fn parse_dns_servers(text: &str) -> Result<Vec<IpAddr>, String> {
        let mut out: Vec<IpAddr> = Vec::new();
        for (i, line) in text.lines().enumerate() {
            for item in line
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|r| !r.is_empty())
            {
                let ip: IpAddr = item.parse().map_err(|_| {
                    format!("Line {}: expected an IP address, not \"{item}\".", i + 1)
                })?;
                if ip.is_unspecified() || ip.is_multicast() {
                    return Err(format!("Line {}: {ip} is no DNS server.", i + 1));
                }
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        if out.len() > Self::MAX_DNS_SERVERS {
            return Err(format!("At most {} DNS servers.", Self::MAX_DNS_SERVERS));
        }
        Ok(out)
    }
}

/// `[network]` as it is read: what `Network` holds, and the keys of files written before `dns_mode` existed.
#[derive(Deserialize)]
#[serde(default)]
struct NetworkFile {
    route_mode: RouteMode,
    #[serde(deserialize_with = "routes_compat")]
    custom_routes: Vec<Ipv4Net>,
    custom_routes6: Vec<Ipv6Net>,
    block_ipv6: bool,
    ipv6: bool,
    dns_mode: Option<DnsMode>,
    custom_dns_servers: Vec<IpAddr>,
    custom_dns_domains: Vec<DnsName>,
    /// before `dns_mode`: false is `DnsMode::Off`
    set_dns: Option<bool>,
    /// before `dns_mode`: domains used on top of the FortiGate's, now `DnsMode::Custom` with them
    dns_domains: Vec<DnsName>,
    ifname: IfName,
    mtu: Mtu,
}

impl Default for NetworkFile {
    fn default() -> Self {
        let d = Network::default();
        Self {
            route_mode: d.route_mode,
            custom_routes: d.custom_routes,
            custom_routes6: d.custom_routes6,
            block_ipv6: d.block_ipv6,
            ipv6: d.ipv6,
            dns_mode: None,
            custom_dns_servers: Vec::new(),
            custom_dns_domains: Vec::new(),
            set_dns: None,
            dns_domains: Vec::new(),
            ifname: d.ifname,
            mtu: d.mtu,
        }
    }
}

impl From<NetworkFile> for Network {
    fn from(f: NetworkFile) -> Self {
        let old_domains = !f.dns_domains.is_empty();
        let dns_mode = f.dns_mode.unwrap_or(match f.set_dns {
            Some(false) => DnsMode::Off,
            _ if old_domains => DnsMode::Custom,
            _ => DnsMode::Gateway,
        });
        Network {
            route_mode: f.route_mode,
            custom_routes: f.custom_routes,
            custom_routes6: f.custom_routes6,
            block_ipv6: f.block_ipv6,
            ipv6: f.ipv6,
            dns_mode,
            dns_servers: f.custom_dns_servers,
            dns_domains: if f.custom_dns_domains.is_empty() {
                f.dns_domains
            } else {
                f.custom_dns_domains
            },
            ifname: f.ifname,
            mtu: f.mtu,
        }
    }
}

/// `custom_routes` is an array of networks. Files written before that hold one string separated by commas or
/// spaces; those are still read (and written back as an array by the next Save).
fn routes_compat<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Ipv4Net>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        List(Vec<String>),
        Text(String),
    }
    let routes = match Raw::deserialize(d)? {
        Raw::List(v) => v
            .iter()
            .map(|s| s.parse())
            .collect::<Result<Vec<_>, String>>(),
        Raw::Text(s) => Ipv4Net::parse_list(&s),
    };
    routes.map_err(serde::de::Error::custom)
}

/// An optional text setting. Older versions wrote a cleared field as `""`: an empty (or blank) string is not set.
fn empty_as_none<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: TryFrom<String, Error = String>,
{
    match Option::<String>::deserialize(d)? {
        Some(s) if !s.trim().is_empty() => {
            T::try_from(s).map(Some).map_err(serde::de::Error::custom)
        }
        _ => Ok(None),
    }
}

/// FortiClient's defaults: AES128-SHA1 and AES256-SHA256.
/// New connections start on the quantum-safe preset.
fn default_proposals() -> Vec<Proposal> {
    CryptoPreset::QuantumSafe.proposals()
}

impl Default for Profile {
    fn default() -> Self {
        Self::new(Vpn::default())
    }
}

impl Default for Sso {
    fn default() -> Self {
        Self {
            enabled: false,
            port: Port::new(443).expect("nonzero"),
            open_browser: true,
            verify_cert: true,
            timeout: LoginTimeout::try_from(300).expect("in range"),
        }
    }
}

impl Default for Auth {
    fn default() -> Self {
        Self {
            mode: UserAuth::Eap,
            username: None,
            password: String::new(),
            save_password: false,
            cert_file: None,
            key_file: None,
            cert_passphrase: String::new(),
        }
    }
}

impl Default for Ike {
    fn default() -> Self {
        Self {
            port: Port::new(500).expect("nonzero"),
            transport: Transport::Udp,
            tcp_port: Port::new(4500).expect("nonzero"),
            proposals: default_proposals(),
            dh_groups: vec![DhGroup::Ecp384],
            kems: CryptoPreset::QuantumSafe.kems(),
            local_id: None,
            natt_keepalive: Keepalive::try_from(20).expect("in range"),
        }
    }
}

impl Default for Esp {
    fn default() -> Self {
        Self {
            proposals: default_proposals(),
            pfs: true,
        }
    }
}

impl Default for Network {
    fn default() -> Self {
        Self {
            route_mode: RouteMode::Gateway,
            custom_routes: Vec::new(),
            custom_routes6: Vec::new(),
            block_ipv6: true,
            ipv6: true,
            dns_mode: DnsMode::Gateway,
            dns_servers: Vec::new(),
            dns_domains: Vec::new(),
            ifname: DEFAULT_IFNAME.parse().expect("valid interface name"),
            mtu: Mtu::try_from(1400).expect("in range"),
        }
    }
}

impl Profile {
    /// A new connection with these settings, under the default name.
    pub fn new(vpn: Vpn) -> Self {
        Self {
            id: new_uid(),
            name: ProfileName::default(),
            description: Description::default(),
            psk: String::new(),
            vpn,
        }
    }

    /// Whether nothing was entered yet: the connection every start without a saved one begins with.
    pub fn is_blank(&self) -> bool {
        *self
            == Self {
                id: self.id.clone(),
                ..Self::default()
            }
    }

    /// The FortiGate settings, if it's a FortiGate connection.
    pub fn fortigate(&self) -> Option<&FortiGate> {
        match &self.vpn {
            Vpn::FortiGate(f) => Some(f),
        }
    }

    /// Tests set FortiGate settings a lot.
    #[cfg(any(test, feature = "testing"))]
    pub fn fg(&mut self) -> &mut FortiGate {
        match &mut self.vpn {
            Vpn::FortiGate(f) => f,
        }
    }

    /// The gateway for messages and the connection list, empty if it has none yet.
    pub fn gateway_text(&self) -> String {
        match &self.vpn {
            Vpn::FortiGate(f) => f
                .gateway
                .as_ref()
                .map_or_else(String::new, ToString::to_string),
        }
    }

    /// How it signs in, for the status card.
    pub fn sign_in(&self) -> &'static str {
        match &self.vpn {
            Vpn::FortiGate(f) if f.sso.enabled => "SSO",
            Vpn::FortiGate(f) if f.auth.mode == UserAuth::Eap => "username and password",
            Vpn::FortiGate(f) if f.auth.mode == UserAuth::Certificate => "certificate",
            Vpn::FortiGate(_) => "pre-shared key only",
        }
    }

    /// Copy under a new id, so it doesn't share keyring items with the original.
    pub fn duplicate(&self) -> Self {
        Self {
            id: new_uid(),
            name: self.name.with_suffix(" (copy)"),
            ..self.clone()
        }
    }

    /// What must be fixed before this profile can be saved or used, beyond what its field types already guarantee.
    pub fn problems(&self) -> Vec<&'static str> {
        self.fortigate()
            .map(FortiGate::problems)
            .unwrap_or_default()
    }
}

impl FortiGate {
    /// Whether a certificate sign-in has its certificate file. The key is in it, or in `key_file`.
    pub fn has_client_cert(&self) -> bool {
        self.auth.cert_file.is_some()
    }

    /// Whether a pre-shared key is used: by the gateway, or by a client that signs in with nothing else.
    pub fn needs_psk(&self) -> bool {
        self.gateway_auth.method == GatewayAuthMethod::Psk
            || (!self.sso.enabled && self.auth.mode == UserAuth::None)
    }

    /// The port IKE goes to with the chosen transport.
    pub fn contact_port(&self) -> Port {
        match self.ike.transport {
            Transport::Udp => self.ike.port,
            Transport::Tcp => self.ike.tcp_port,
        }
    }

    /// The name the gateway's certificate must carry: the one entered, or `CN=<gateway>` for a host name.
    pub fn cert_name(&self) -> Option<CertName> {
        self.gateway.as_ref().and_then(|g| self.cert_name_for(g))
    }

    /// `cert_name` for `gateway`, the profile's gateway or one of its backups.
    pub fn cert_name_for(&self, gateway: &Host) -> Option<CertName> {
        self.gateway_auth.cert_name.clone().or(match gateway {
            Host::Name(n) => Some(CertName::for_host(n)),
            Host::Ip(_) => None,
        })
    }

    /// The gateway and its backups, in the order they are tried, each once. Empty without a gateway.
    pub fn gateways(&self) -> Vec<Host> {
        let mut all: Vec<Host> = Vec::new();
        for g in self.gateway.iter().chain(&self.backup_gateways) {
            if !all.contains(g) {
                all.push(g.clone());
            }
        }
        if self.gateway.is_none() {
            all.clear();
        }
        all
    }

    fn problems(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.ike.proposals.is_empty() {
            v.push(NO_P1_PROPOSAL);
        }
        if self.ike.dh_groups.is_empty() {
            v.push(NO_DH_GROUP);
        }
        if self.esp.proposals.is_empty() {
            v.push(NO_P2_PROPOSAL);
        }
        if self.network.route_mode == RouteMode::Custom
            && self.network.custom_routes.is_empty()
            && self.network.custom_routes6.is_empty()
        {
            v.push(NO_ROUTES);
        }
        if self.ppk.enabled && self.ppk.id.is_none() {
            v.push(PPK_NEEDS_ID);
        }
        if self.backup_gateways.len() > Host::MAX_BACKUPS {
            v.push(TOO_MANY_BACKUPS);
        }
        if self.ike.transport == Transport::Tcp && self.ike.tcp_port.get() == 500 {
            v.push(TCP_PORT_500);
        }
        if !self.sso.enabled
            && self.auth.mode == UserAuth::Certificate
            && self.gateway_auth.method == GatewayAuthMethod::Psk
        {
            v.push(CLIENT_CERT_NEEDS_GATEWAY_CERT);
        }
        if self.gateway_auth.method == GatewayAuthMethod::Certificate {
            if !self.sso.enabled && self.auth.mode == UserAuth::None {
                v.push(CERT_NEEDS_USER);
            }
            if self.gateway_auth.cert_name.is_none()
                && self
                    .gateway
                    .iter()
                    .chain(&self.backup_gateways)
                    .any(|g| matches!(g, Host::Ip(_)))
            {
                v.push(CERT_NEEDS_NAME);
            }
        }
        v
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub profiles: Vec<Profile>,
    pub selected: usize,
    /// FortiClient installation UID presented to the FortiGate (SAML UID + EAP identity)
    pub uid: ClientUid,
    pub verbose: bool,
    /// show "connected" and "connection lost" as notifications of the system while the window isn't in front
    pub notifications: bool,
    pub show_log: bool,
    /// profile files that couldn't be parsed: name -> id; Save leaves them alone
    pub unreadable: BTreeMap<String, String>,
    /// keyring ids whose profile file is gone; Save deletes their keyring items
    pub orphans: Vec<String>,
    /// ids of profiles whose file is in an older format (e.g. `custom_routes = ""`); Save rewrites them
    pub outdated: HashSet<String>,
    /// problems `load` found, shown at startup
    pub load_errors: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            profiles: vec![Profile::default()],
            selected: 0,
            uid: ClientUid::generate().expect(RNG_FAILED),
            verbose: false,
            notifications: true,
            show_log: false,
            unreadable: BTreeMap::new(),
            orphans: Vec::new(),
            outdated: HashSet::new(),
            load_errors: Vec::new(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(default)]
struct AppFile {
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "empty_as_none"
    )]
    uid: Option<ClientUid>,
    verbose: bool,
    notifications: bool,
}

impl Default for AppFile {
    fn default() -> Self {
        Self {
            uid: None,
            verbose: false,
            notifications: true,
        }
    }
}

/// state.json
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct StateFile {
    /// profile name -> id
    ids: BTreeMap<String, String>,
    orphans: Vec<String>,
    /// name of the selected profile
    selected: String,
    show_log: bool,
}

/// A fresh random id (profile keyring keys). Panics only if the OS random number generator fails, instead of
/// silently handing out a fixed id.
pub fn new_uid() -> String {
    ClientUid::generate().expect(RNG_FAILED).to_string()
}

/// Where the files live: the XDG dirs in the app, temp dirs in tests.
#[derive(Clone, Debug)]
pub struct Paths {
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
}

/// An XDG base dir: `value` if it's an absolute path (the spec says to ignore anything else), else `$HOME/fallback`.
fn xdg_dir(
    value: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
    fallback: &str,
) -> PathBuf {
    value
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(home.unwrap_or_default()).join(fallback))
}

impl Paths {
    pub fn from_env() -> Self {
        // Windows: the roaming application data folder for settings, the local one for state; the XDG
        // variables still win when set (tests use them)
        #[cfg(windows)]
        let (home, config, state) = (
            None,
            std::env::var_os("APPDATA").map(PathBuf::from),
            std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
        );
        #[cfg(not(windows))]
        let (home, config, state) = (std::env::var_os("HOME"), None::<PathBuf>, None::<PathBuf>);
        let dir = |var: &str, fallback: &str, own: Option<PathBuf>| match std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            Some(p) => p,
            None => own.unwrap_or_else(|| xdg_dir(None, home.clone(), fallback)),
        };
        Self {
            config_dir: dir("XDG_CONFIG_HOME", ".config", config).join("gatelinkvpn"),
            state_dir: dir("XDG_STATE_HOME", ".local/state", state).join("gatelinkvpn"),
        }
    }
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }
    pub fn profiles_dir(&self) -> PathBuf {
        self.config_dir.join("profiles")
    }
    pub fn profile_file(&self, name: &str) -> PathBuf {
        self.profiles_dir().join(format!("{name}.toml"))
    }
    pub fn state_file(&self) -> PathBuf {
        self.state_dir.join("state.json")
    }
    /// The account each connection last signed in with over SSO, by profile id (see `SsoUsers`).
    pub fn sso_users_file(&self) -> PathBuf {
        self.state_dir.join("sso-users.json")
    }
}

/// The account each connection last signed in with over SSO, by profile id. The FortiGate's callback can't be tied to
/// the login GateLink VPN started (the FortiGate builds the URL), so a forged one would sign you in as someone else; a
/// change of account is shown as a warning. Its own file: it changes on every login, not on Save.
#[derive(Default, Debug, PartialEq, Serialize, Deserialize)]
pub struct SsoUsers(BTreeMap<String, String>);

impl SsoUsers {
    /// Missing or unreadable: empty, so the next login just records its account.
    pub fn load(paths: &Paths) -> Self {
        std::fs::read_to_string(paths.sso_users_file())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// Record that profile `id` signed in as `user`; returns the account it used before, if that was another one.
    pub fn record(&mut self, id: &str, user: &str) -> Option<String> {
        let before = self.0.insert(id.to_string(), user.to_string());
        before.filter(|b| b != user)
    }

    #[cfg(any(test, feature = "testing"))]
    pub fn get(&self, id: &str) -> Option<&str> {
        self.0.get(id).map(String::as_str)
    }

    pub fn save(&self, paths: &Paths) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self).expect("a map of strings serializes");
        write_private(&paths.sso_users_file(), json.as_bytes())
    }
}

pub fn config_path() -> PathBuf {
    Paths::from_env().config_file()
}

/// TOML of `v` without the keys whose value equals the default, at any depth, and without tables left empty.
pub fn sparse<T: Serialize + Default>(v: &T) -> String {
    fn prune(t: &mut toml::Table, d: &toml::Table) {
        t.retain(|k, v| match (v, d.get(k)) {
            (toml::Value::Table(t), Some(toml::Value::Table(d))) => {
                prune(t, d);
                !t.is_empty()
            }
            (v, d) => d != Some(v),
        });
    }
    let mut t = toml::Table::try_from(v).expect("settings serialize to a TOML table");
    prune(
        &mut t,
        &toml::Table::try_from(T::default()).expect("settings serialize to a TOML table"),
    );
    toml::to_string(&t).expect("a TOML table serializes")
}

/// Whether the file at `path` holds `p` in another form than Save writes now (an older format, such as
/// `custom_routes = ""`, or defaults written out). Comments and key order don't count: those files are left alone.
fn is_outdated(path: &Path, p: &Profile) -> bool {
    let table = |s: &str| toml::from_str::<toml::Table>(s).ok();
    std::fs::read_to_string(path).is_ok_and(|text| table(&text) != table(&sparse(p)))
}

/// A profile file's settings; id and name are left for the caller. The `type` key picks the type, then the type's
/// settings are read from the whole text, so an error names the line and key as toml reports them.
pub fn parse_profile(s: &str) -> Result<Profile, String> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Common {
        description: Description,
        r#type: Option<String>,
    }
    let err = |e: toml::de::Error| e.to_string();
    // the whole file first: reading into the structs skips keys they don't know, values and all, so a broken value
    // there (an integer too large, say) would otherwise pass unseen
    toml::from_str::<toml::Table>(s).map_err(err)?;
    let common: Common = toml::from_str(s).map_err(err)?;
    let kind = match common.r#type.as_deref() {
        None => Kind::FortiGateIkev2,
        Some(id) => Kind::ALL
            .into_iter()
            .find(|k| k.id() == id)
            .ok_or_else(|| {
                format!(
                    "Unknown connection type {id:?}. GateLink VPN knows {}.",
                    Kind::ALL.map(Kind::id).join(", ")
                )
            })?,
    };
    let vpn = match kind {
        Kind::FortiGateIkev2 => Vpn::FortiGate(toml::from_str(s).map_err(err)?),
    };
    Ok(Profile {
        description: common.description,
        ..Profile::new(vpn)
    })
}

/// `e` with every line cut at 200 characters: the TOML parser quotes the offending line, which can be megabytes long.
fn shorten(e: &str) -> String {
    let line = |l: &str| {
        if l.chars().count() > 200 {
            format!("{}…", l.chars().take(200).collect::<String>())
        } else {
            l.to_string()
        }
    };
    e.trim_end()
        .lines()
        .map(line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Parse the file at `path`. Missing: None. Unreadable or invalid: None plus a message with `help`.
fn read<T>(
    path: &Path,
    parse: impl FnOnce(&str) -> Result<T, String>,
    help: &str,
    errors: &mut Vec<String>,
) -> Option<T> {
    let parsed = match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        r => r.map_err(|e| e.to_string()).and_then(|s| parse(&s)),
    };
    parsed
        .map_err(|e| {
            errors.push(crate::diag(
                "error",
                &format!("{} couldn't be read", path.display()),
                &shorten(&e),
                help,
            ))
        })
        .ok()
}

/// Atomic write with 0600 permissions, in a 0700 directory. On Windows the files are in the user's own
/// application data folder, which other users can't read as it is.
fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    let run = || -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
            #[cfg(unix)]
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        {
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create(true).truncate(true);
            #[cfg(unix)]
            o.mode(0o600);
            let mut f = o.open(&tmp)?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        std::fs::rename(tmp, path)
    };
    run().map_err(|e| format!("{}: {e}", path.display()))
}

impl Config {
    /// One message per profile whose name can't be saved as a file; Save refuses while there are any.
    pub fn name_errors(&self) -> Vec<String> {
        self.profiles
            .iter()
            .zip(self.name_problems())
            .filter_map(|(p, why)| {
                why.map(|why| {
                    crate::diag(
                        "error",
                        &format!("connection \"{}\" can't be saved", p.name),
                        why,
                        "choose another name and click Save",
                    )
                })
            })
            .collect()
    }

    /// Per profile: why its name can't be saved, if it can't (the per-name rules are in `ProfileName`).
    pub fn name_problems(&self) -> Vec<Option<&'static str>> {
        (0..self.profiles.len())
            .map(|i| self.name_problem(i))
            .collect()
    }

    /// Why profile `i`'s name can't be saved: an earlier profile has it, or an unreadable file does.
    pub fn name_problem(&self, i: usize) -> Option<&'static str> {
        let name = &self.profiles[i].name;
        (self.profiles[..i].iter().any(|p| &p.name == name))
            .then_some("Another connection already has this name.")
            .or_else(|| {
                self.unreadable
                    .contains_key(name.as_str())
                    .then_some("A connection file with this name couldn't be read.")
            })
    }

    /// `base`, or `base 2`, `base 3`, ...: the first name no profile (or unreadable file) uses.
    pub fn unique_name(&self, base: &ProfileName) -> ProfileName {
        let taken = |n: &ProfileName| {
            self.profiles.iter().any(|p| &p.name == n) || self.unreadable.contains_key(n.as_str())
        };
        if !taken(base) {
            return base.clone();
        }
        (2..)
            .map(|i| base.with_suffix(&format!(" {i}")))
            .find(|n| !taken(n))
            .expect("a free name")
    }

    pub fn load() -> Self {
        Self::load_from(&Paths::from_env())
    }

    pub fn load_from(paths: &Paths) -> Self {
        let mut errors = Vec::new();
        let app: AppFile = read(
            &paths.config_file(),
            |s| toml::from_str(s).map_err(|e| e.to_string()),
            "fix the file, or click Save to replace it with the settings shown",
            &mut errors,
        )
        .unwrap_or_default();
        let state: StateFile = read(
            &paths.state_file(),
            |s| serde_json::from_str(s).map_err(|e| e.to_string()),
            "it's rewritten on the next Save; saved PSKs and passwords must be entered again",
            &mut errors,
        )
        .unwrap_or_default();

        // a dir that can't be listed (missing included) says nothing about which profiles are gone
        let listing = std::fs::read_dir(paths.profiles_dir());
        let listed = listing.is_ok();
        match &listing {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                let dir = paths.profiles_dir().display().to_string();
                errors.push(crate::diag(
                    "error",
                    &format!("{dir} couldn't be read"),
                    &e.to_string(),
                    "fix its permissions and restart",
                ));
            }
            _ => {}
        }
        let mut files: Vec<PathBuf> = listing
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .collect();
        files.sort();
        let mut profiles = Vec::new();
        let mut unreadable = BTreeMap::new();
        let mut outdated = HashSet::new();
        for path in files {
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()).map(str::to_owned) else {
                continue;
            };
            let id = state.ids.get(&stem).cloned().unwrap_or_else(new_uid);
            let name = match stem.parse::<ProfileName>() {
                Ok(n) => n,
                Err(why) => {
                    errors.push(crate::diag(
                        "error",
                        &format!("{} couldn't be read", path.display()),
                        &why,
                        "rename the file; until then Save leaves it alone",
                    ));
                    unreadable.insert(stem, id);
                    continue;
                }
            };
            let help = "fix the file; until then Save leaves it alone";
            match read(&path, parse_profile, help, &mut errors) {
                Some(p) => {
                    if is_outdated(&path, &p) {
                        outdated.insert(id.clone());
                    }
                    profiles.push(Profile { id, name, ..p })
                }
                None => {
                    unreadable.insert(stem, id);
                }
            }
        }
        profiles.sort_by(|a, b| a.name.cmp(&b.name));

        // ids whose file is gone (deleted or renamed by hand): Save removes their keyring items
        let in_use: HashSet<&String> = profiles
            .iter()
            .map(|p| &p.id)
            .chain(unreadable.values())
            .collect();
        let gone = state
            .ids
            .iter()
            .filter(|_| listed)
            .filter(|(n, _)| {
                !profiles.iter().any(|p| p.name.as_str() == n.as_str())
                    && !unreadable.contains_key(*n)
            })
            .map(|(_, id)| id);
        let mut orphans: Vec<String> = state
            .orphans
            .iter()
            .chain(gone)
            .filter(|id| !in_use.contains(id))
            .cloned()
            .collect();
        orphans.sort();
        orphans.dedup();

        if profiles.is_empty() {
            profiles.push(Profile::default());
        }
        let selected = profiles
            .iter()
            .position(|p| p.name.as_str() == state.selected)
            .unwrap_or(0);
        Config {
            profiles,
            selected,
            uid: app
                .uid
                .unwrap_or_else(|| ClientUid::generate().expect(RNG_FAILED)),
            verbose: app.verbose,
            notifications: app.notifications,
            show_log: state.show_log,
            unreadable,
            orphans,
            outdated,
            load_errors: errors,
        }
    }

    /// Give profiles with an empty or already used id (hand-edited config) a fresh one,
    /// so no two profiles share keyring items.
    pub fn dedupe_ids(&mut self) {
        let mut seen = std::collections::HashSet::new();
        for p in &mut self.profiles {
            if p.id.is_empty() || !seen.insert(p.id.clone()) {
                p.id = new_uid();
                seen.insert(p.id.clone());
            }
        }
    }

    /// Same settings, ignoring view state (`selected`, `show_log`), load bookkeeping and passwords that aren't saved.
    pub fn settings_eq(&self, other: &Config) -> bool {
        fn norm(c: &Config) -> Config {
            let mut c = c.clone();
            c.selected = 0;
            c.show_log = false;
            c.unreadable.clear();
            c.orphans.clear();
            c.outdated.clear();
            c.load_errors.clear();
            for p in &mut c.profiles {
                let Vpn::FortiGate(f) = &mut p.vpn;
                if !f.auth.save_password {
                    f.auth.password.clear();
                }
            }
            c
        }
        norm(self) == norm(other)
    }

    pub fn save(&self, saved: &Config) -> Result<(), String> {
        self.save_to(&Paths::from_env(), saved)
    }

    /// Write the profile files, state.json and config.toml, then delete the files of names in `saved` (the last saved
    /// state) that no profile uses any more (renamed or removed). A profile unchanged since `saved` whose file exists
    /// isn't rewritten, so hand edits to it are kept. In this order an interrupted Save leaves at worst an extra
    /// profile file, never state.json mapping an id to a name whose file is gone. Errors name the failing path.
    pub fn save_to(&self, paths: &Paths, saved: &Config) -> Result<(), String> {
        for p in &self.profiles {
            let path = paths.profile_file(p.name.as_str());
            if !(saved.profiles.contains(p) && path.exists()) || self.outdated.contains(&p.id) {
                write_private(&path, sparse(p).as_bytes())?;
            }
        }
        let state = StateFile {
            ids: self
                .profiles
                .iter()
                .map(|p| (p.name.to_string(), p.id.clone()))
                .chain(self.unreadable.clone())
                .collect(),
            orphans: self.orphans.clone(),
            selected: self
                .profiles
                .get(self.selected)
                .map(|p| p.name.to_string())
                .unwrap_or_default(),
            show_log: self.show_log,
        };
        write_private(
            &paths.state_file(),
            serde_json::to_string_pretty(&state)
                .expect("state serializes")
                .as_bytes(),
        )?;
        let app = AppFile {
            uid: Some(self.uid),
            verbose: self.verbose,
            notifications: self.notifications,
        };
        write_private(&paths.config_file(), sparse(&app).as_bytes())?;
        for o in saved
            .profiles
            .iter()
            .filter(|o| !self.profiles.iter().any(|p| p.name == o.name))
        {
            let path = paths.profile_file(o.name.as_str());
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(format!("{}: {e}", path.display()));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_gateways_are_kept_in_order_and_only_written_when_there_are_any() {
        let mut f = FortiGate::default();
        assert!(!toml::to_string(&f).unwrap().contains("backup_gateways"));
        assert!(
            f.gateways().is_empty(),
            "no gateway: backups alone are nothing to try"
        );
        f.backup_gateways =
            Host::parse_list("vpn2.example.com, 192.0.2.9\nvpn2.example.com").unwrap();
        assert!(f.gateways().is_empty());
        f.gateway = Some("vpn.example.com".parse().unwrap());
        let all: Vec<String> = f.gateways().iter().map(ToString::to_string).collect();
        assert_eq!(all, ["vpn.example.com", "vpn2.example.com", "192.0.2.9"]);
        let text = toml::to_string(&f).unwrap();
        assert!(
            text.contains("backup_gateways = [\"vpn2.example.com\", \"192.0.2.9\"]"),
            "{text}"
        );
        assert_eq!(
            toml::from_str::<FortiGate>(&text).unwrap().backup_gateways,
            f.backup_gateways
        );

        // a backup that is an IP address needs the certificate's name, as the gateway does
        f.auth.mode = UserAuth::Eap;
        assert!(f.problems().contains(&CERT_NEEDS_NAME));
        f.gateway_auth.cert_name = Some("CN=vpn.example.com".parse().unwrap());
        assert!(!f.problems().contains(&CERT_NEEDS_NAME));

        assert!(
            Host::parse_list("a b c d e")
                .unwrap_err()
                .contains("At most 4")
        );
        assert!(
            Host::parse_list("a\nb c!")
                .unwrap_err()
                .starts_with("Line 2: ")
        );
    }

    #[test]
    fn a_ppk_keeps_its_identity_in_the_file_and_its_key_out_of_it() {
        let mut k = Ppk {
            enabled: true,
            id: Some("office-ppk".parse().unwrap()),
            required: false,
            secret: "quantum-secret".into(),
        };
        let text = toml::to_string(&k).unwrap();
        assert!(
            text.contains("office-ppk") && !text.contains("quantum"),
            "{text}"
        );
        k.secret.clear();
        assert_eq!(toml::from_str::<Ppk>(&text).unwrap(), k);
        assert_eq!(toml::from_str::<Ppk>("").unwrap(), Ppk::default());
        assert!(Ppk::default().required, "a new key is required by default");

        let mut f = FortiGate::default();
        f.ppk.enabled = true;
        assert!(f.problems().contains(&PPK_NEEDS_ID));
        f.ppk.id = Some("office-ppk".parse().unwrap());
        assert!(!f.problems().contains(&PPK_NEEDS_ID));
        assert!("a\u{e4}".parse::<PpkId>().is_err() && "".parse::<PpkId>().is_err());
    }

    #[test]
    fn tcp_transport_uses_its_own_port() {
        let mut f = FortiGate::default();
        assert_eq!(f.ike.transport, Transport::Udp);
        assert_eq!(f.contact_port().get(), 500);
        f.ike.transport = Transport::Tcp;
        assert_eq!(f.contact_port().get(), 4500);
        assert!(!f.problems().contains(&TCP_PORT_500));
        f.ike.tcp_port = Port::new(500).unwrap();
        assert!(f.problems().contains(&TCP_PORT_500));
        f.ike.transport = Transport::Udp;
        assert!(!f.problems().contains(&TCP_PORT_500), "unused with UDP");
        let text = toml::to_string(&Ike {
            transport: Transport::Tcp,
            ..Ike::default()
        })
        .unwrap();
        assert!(
            text.contains("transport = \"tcp\"") && text.contains("tcp_port = 4500"),
            "{text}"
        );
        // files written before the setting existed
        assert_eq!(
            toml::from_str::<Ike>("port = 500").unwrap().transport,
            Transport::Udp
        );
    }

    #[test]
    fn dns_domains_are_written_only_when_set() {
        let mut n = Network::default();
        assert!(!toml::to_string(&n).unwrap().contains("dns_domains"));
        n.dns_mode = DnsMode::Custom;
        n.dns_domains = vec!["corp.example.com".parse().unwrap()];
        n.dns_servers = vec!["10.0.0.53".parse().unwrap()];
        let text = toml::to_string(&n).unwrap();
        assert!(
            text.contains("custom_dns_domains = [\"corp.example.com\"]")
                && text.contains("custom_dns_servers = [\"10.0.0.53\"]")
                && text.contains("dns_mode = \"Custom\""),
            "{text}"
        );
        assert_eq!(toml::from_str::<Network>(&text).unwrap(), n);
        assert!(toml::from_str::<Network>("custom_dns_domains = [\"not a name\"]").is_err());
    }

    #[test]
    fn dns_settings_of_older_files_are_still_read() {
        let read = |text: &str| toml::from_str::<Network>(text).unwrap();
        assert_eq!(read("").dns_mode, DnsMode::Gateway);
        assert_eq!(read("set_dns = true").dns_mode, DnsMode::Gateway);
        assert_eq!(read("set_dns = false").dns_mode, DnsMode::Off);
        // domains of one's own used to come on top of the FortiGate's: the nearest now is Custom with them
        let n = read("dns_domains = [\"corp.example.com\"]");
        assert_eq!(n.dns_mode, DnsMode::Custom);
        assert_eq!(n.dns_domains, ["corp.example.com".parse().unwrap()]);
        let off = read("set_dns = false\ndns_domains = [\"corp.example.com\"]");
        assert_eq!(off.dns_mode, DnsMode::Off);
        assert_eq!(
            off.dns_domains.len(),
            1,
            "kept for when DNS is turned on again"
        );
        // a file of today: the mode decides, whatever else is in it
        let kept = read("dns_mode = \"Gateway\"\ncustom_dns_domains = [\"corp.example.com\"]");
        assert_eq!(kept.dns_mode, DnsMode::Gateway);
        // and what Save writes for an old file has none of the old keys
        let text = toml::to_string(&n).unwrap();
        assert!(
            !text.contains("set_dns") && !text.contains("\ndns_domains"),
            "{text}"
        );
    }

    #[test]
    fn dns_servers_are_a_short_list_of_addresses() {
        let p = Network::parse_dns_servers;
        assert_eq!(
            p("10.0.0.53, fd00::53\n10.0.0.53").unwrap(),
            [
                "10.0.0.53".parse::<IpAddr>().unwrap(),
                "fd00::53".parse().unwrap()
            ]
        );
        assert!(p("").unwrap().is_empty());
        assert_eq!(
            p("10.0.0.53\ndns.example.com").unwrap_err(),
            "Line 2: expected an IP address, not \"dns.example.com\"."
        );
        assert_eq!(
            p("0.0.0.0").unwrap_err(),
            "Line 1: 0.0.0.0 is no DNS server."
        );
        assert_eq!(
            p("10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4 10.0.0.5").unwrap_err(),
            "At most 4 DNS servers."
        );
    }
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Temp config + state dirs, removed on drop.
    #[test]
    fn sso_users_report_a_changed_account() {
        let t = Tmp::new();
        let mut u = SsoUsers::load(&t.paths);
        assert_eq!(u.record("a", "jane"), None);
        assert_eq!(u.record("a", "jane"), None);
        assert_eq!(u.record("b", "bob"), None, "per connection");
        assert_eq!(u.record("a", "mallory"), Some("jane".into()));
        u.save(&t.paths).unwrap();
        assert_eq!(SsoUsers::load(&t.paths), u);
        std::fs::write(t.paths.sso_users_file(), "not json").unwrap();
        assert_eq!(
            SsoUsers::load(&t.paths),
            SsoUsers::default(),
            "unreadable: start over"
        );
    }

    struct Tmp {
        dir: PathBuf,
        paths: Paths,
    }

    impl Tmp {
        fn new() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "gatelinkvpn-cfg-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = std::fs::remove_dir_all(&dir);
            Self {
                paths: Paths {
                    config_dir: dir.join("config"),
                    state_dir: dir.join("state"),
                },
                dir,
            }
        }

        fn files(&self) -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(self.paths.profiles_dir())
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            v.sort();
            v
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn profile(name: &str) -> Profile {
        Profile {
            name: name.into(),
            ..Profile::default()
        }
    }

    #[test]
    fn defaults_write_empty_files() {
        assert_eq!(sparse(&Profile::default()), "");
        assert_eq!(sparse(&AppFile::default()), "");
    }

    #[test]
    fn profile_file_has_no_secrets_id_or_name() {
        let mut p = profile("Office");
        p.psk = "topsecret".into();
        p.fg().auth.password = "hunter2".into();
        p.fg().auth.save_password = true;
        assert_eq!(sparse(&p), "[auth]\nsave_password = true\n");
    }

    #[test]
    #[cfg(unix)]
    fn files_are_private() {
        let t = Tmp::new();
        let c = Config::default();
        c.save_to(&t.paths, &c).unwrap();
        for f in [
            t.paths.config_file(),
            t.paths.profile_file("New connection"),
            t.paths.state_file(),
        ] {
            assert_eq!(
                std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o600,
                "{}",
                f.display()
            );
        }
        assert_eq!(
            std::fs::metadata(t.paths.profiles_dir())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn rename_and_remove_delete_old_files_but_a_swap_deletes_nothing() {
        let t = Tmp::new();
        let saved = Config {
            profiles: vec![profile("A"), profile("B"), profile("C")],
            ..Config::default()
        };
        saved.save_to(&t.paths, &saved).unwrap();
        let mut c = saved.clone();
        c.profiles[0].name = "B".into();
        c.profiles[1].name = "A".into(); // swap A and B
        c.profiles[2].name = "D".into(); // rename C
        c.save_to(&t.paths, &saved).unwrap();
        assert_eq!(t.files(), ["A.toml", "B.toml", "D.toml"]);
        let mut gone = c.clone();
        gone.profiles.remove(0);
        gone.save_to(&t.paths, &c).unwrap();
        assert_eq!(t.files(), ["A.toml", "D.toml"]);
        let l = Config::load_from(&t.paths);
        assert_eq!(
            l.profiles
                .iter()
                .find(|p| p.name.as_str() == "A")
                .unwrap()
                .id,
            saved.profiles[1].id,
            "id follows the profile, not the name"
        );
    }

    #[test]
    fn unreadable_profile_file_is_reported_and_kept() {
        let t = Tmp::new();
        let c = Config::default();
        c.save_to(&t.paths, &c).unwrap();
        std::fs::write(t.paths.profile_file("Broken"), "gateway = [").unwrap();
        let l = Config::load_from(&t.paths);
        assert_eq!(l.profiles.len(), 1);
        assert!(l.unreadable.contains_key("Broken"));
        assert_eq!(l.load_errors.len(), 1);
        assert!(
            l.load_errors[0].contains("Broken.toml couldn't be read"),
            "{}",
            l.load_errors[0]
        );
        l.save_to(&t.paths, &l).unwrap();
        assert_eq!(
            std::fs::read_to_string(t.paths.profile_file("Broken")).unwrap(),
            "gateway = ["
        );
        assert_eq!(
            Config::load_from(&t.paths).unreadable["Broken"],
            l.unreadable["Broken"],
            "its id is kept"
        );
    }

    #[test]
    fn vanished_and_renamed_files_leave_orphan_ids() {
        let t = Tmp::new();
        let c = Config {
            profiles: vec![profile("A"), profile("B"), profile("C")],
            ..Config::default()
        };
        c.save_to(&t.paths, &c).unwrap();
        std::fs::remove_file(t.paths.profile_file("A")).unwrap();
        std::fs::rename(t.paths.profile_file("B"), t.paths.profile_file("B2")).unwrap();
        let l = Config::load_from(&t.paths);
        let mut want = vec![c.profiles[0].id.clone(), c.profiles[1].id.clone()];
        want.sort();
        assert_eq!(l.orphans, want);
        let b2 = l.profiles.iter().find(|p| p.name.as_str() == "B2").unwrap();
        assert_ne!(
            b2.id, c.profiles[1].id,
            "a hand-renamed file gets a fresh id"
        );
        l.save_to(&t.paths, &l).unwrap();
        assert_eq!(
            Config::load_from(&t.paths).orphans,
            want,
            "orphans persist until the keyring is cleaned"
        );
    }

    #[test]
    fn missing_profiles_dir_leaves_no_orphans_from_state_ids() {
        let t = Tmp::new();
        let (id, orphan) = (new_uid(), new_uid());
        std::fs::create_dir_all(&t.paths.state_dir).unwrap();
        std::fs::write(
            t.paths.state_file(),
            format!(r#"{{"ids":{{"Office":"{id}"}},"orphans":["{orphan}"]}}"#),
        )
        .unwrap();
        let l = Config::load_from(&t.paths);
        assert_eq!(
            l.orphans,
            std::slice::from_ref(&orphan),
            "only the recorded orphans"
        );
        assert!(l.load_errors.is_empty(), "{:?}", l.load_errors);
        std::fs::create_dir_all(&t.paths.config_dir).unwrap();
        std::fs::write(t.paths.profiles_dir(), "").unwrap(); // a file: listing fails with something other than NotFound
        let l = Config::load_from(&t.paths);
        assert_eq!(l.orphans, [orphan]);
        assert_eq!(l.load_errors.len(), 1);
        assert!(
            l.load_errors[0].contains("profiles couldn't be read"),
            "{}",
            l.load_errors[0]
        );
    }

    #[test]
    fn failed_save_during_rename_keeps_the_old_file() {
        let t = Tmp::new();
        let saved = Config {
            profiles: vec![profile("A")],
            ..Config::default()
        };
        saved.save_to(&t.paths, &saved).unwrap();
        let mut c = saved.clone();
        c.profiles[0].name = "B".into();
        let mut tmp = t.paths.state_file().into_os_string();
        tmp.push(".tmp");
        std::fs::create_dir(tmp).unwrap(); // blocks the state.json write
        let err = c.save_to(&t.paths, &saved).unwrap_err();
        assert!(err.contains("state.json"), "{err}");
        assert!(
            t.paths.profile_file("A").exists(),
            "the old file stays until state.json maps the id to the new name"
        );
    }

    #[test]
    fn xdg_dir_ignores_empty_and_relative_values() {
        let home = Some(std::ffi::OsString::from("/home/u"));
        let dir = |v: Option<&str>| xdg_dir(v.map(Into::into), home.clone(), ".config");
        // what is absolute and how the parts are joined differs on Windows
        let abs = if cfg!(windows) { r"C:\x" } else { "/x" };
        let fallback = PathBuf::from("/home/u").join(".config");
        assert_eq!(dir(Some(abs)), PathBuf::from(abs));
        assert_eq!(dir(None), fallback);
        assert_eq!(dir(Some("")), fallback);
        assert_eq!(dir(Some("rel")), fallback);
    }

    #[test]
    fn dedupe_ids_gives_duplicates_and_empty_ids_a_fresh_id() {
        let mut c = Config::default();
        c.profiles.push(c.profiles[0].clone());
        c.profiles.push(Profile {
            id: String::new(),
            ..Profile::default()
        });
        let first = c.profiles[0].id.clone();
        c.dedupe_ids();
        assert_eq!(c.profiles[0].id, first, "first owner keeps its id");
        assert_ne!(c.profiles[1].id, first);
        assert_eq!(c.profiles[2].id.len(), 32);
        assert_ne!(c.profiles[1].id, c.profiles[2].id);
    }

    #[test]
    fn changed_profile_fields_round_trip() {
        let mut p = profile("Office");
        p.fg().gateway = Some("vpn.example.com".parse().unwrap());
        p.fg().sso.port = Port::new(10443).unwrap();
        p.fg().auth.mode = UserAuth::Certificate;
        p.fg().auth.cert_file = Some("/home/jane/vpn/jane.pem".parse().unwrap());
        p.fg().auth.key_file = Some("/home/jane/vpn/jane.key".parse().unwrap());
        p.fg().ike.proposals = vec!["aes256-sha512".parse().unwrap()];
        p.fg().ike.dh_groups = vec![DhGroup::Ecp384, DhGroup::Ecp521];
        p.fg().esp.proposals = vec![
            "aes192-sha384".parse().unwrap(),
            "aes128-sha1".parse().unwrap(),
        ];
        p.fg().network.route_mode = RouteMode::Custom;
        p.fg().network.custom_routes = vec![
            "10.0.0.0/8".parse().unwrap(),
            "192.168.10.0/24".parse().unwrap(),
        ];
        p.fg().network.mtu = Mtu::try_from(1300).unwrap();
        let s = sparse(&p);
        assert!(
            s.contains("gateway = \"vpn.example.com\"")
                && s.contains("proposals = [\"aes256-sha512\"]")
                && s.contains("dh_groups = [20, 21]"),
            "{s}"
        );
        assert!(s.contains("[network]\nroute_mode = \"Custom\"\ncustom_routes = [\"10.0.0.0/8\", \"192.168.10.0/24\"]\nmtu = 1300\n"), "keys in Profile order: {s}");
        assert!(
            !s.contains("port = 500")
                && !s.contains("ifname")
                && !s.contains("local_id")
                && !s.contains("username"),
            "defaults are left out: {s}"
        );
        let back = parse_profile(&s).unwrap();
        assert_eq!(
            Profile {
                id: p.id.clone(),
                name: p.name.clone(),
                ..back
            },
            p
        );
    }

    #[test]
    fn only_changed_keys_and_their_sections_are_written() {
        let mut p = profile("Office");
        p.fg().sso.port = Port::new(10443).unwrap();
        assert_eq!(sparse(&p), "[sso]\nport = 10443\n");
        p.fg().gateway = Some("vpn.example.com".parse().unwrap());
        assert_eq!(
            sparse(&p),
            "gateway = \"vpn.example.com\"\n\n[sso]\nport = 10443\n"
        );
        p.fg().auth.username = Some("jane".parse().unwrap());
        p.description = "Office".into();
        assert_eq!(
            sparse(&p),
            "description = \"Office\"\ngateway = \"vpn.example.com\"\n\n[sso]\nport = 10443\n\n[auth]\nusername = \"jane\"\n",
            "struct order"
        );
    }

    #[test]
    fn presets_set_the_algorithms_and_are_recognised() {
        let mut f = FortiGate::default();
        assert_eq!(
            CryptoPreset::of(&f),
            Some(CryptoPreset::QuantumSafe),
            "a new connection"
        );
        for preset in CryptoPreset::ALL {
            preset.apply(&mut f);
            assert_eq!(CryptoPreset::of(&f), Some(preset));
        }
        CryptoPreset::Cnsa2.apply(&mut f);
        assert_eq!(f.ike.kems, [Kem::MlKem1024]);
        assert_eq!(f.ike.proposals, [Proposal::default()]);
        CryptoPreset::Classical.apply(&mut f);
        assert!(f.ike.kems.is_empty());
        f.esp.pfs = false;
        assert_eq!(CryptoPreset::of(&f), None, "changed by hand: custom");
    }

    #[test]
    fn the_psk_is_only_needed_when_something_authenticates_with_it() {
        let mut f = FortiGate::default();
        assert!(!f.needs_psk(), "certificate and SSO");
        f.gateway_auth.method = GatewayAuthMethod::Psk;
        assert!(f.needs_psk());
        f.gateway_auth.method = GatewayAuthMethod::Certificate;
        f.sso.enabled = false;
        assert!(!f.needs_psk(), "certificate and username");
        f.auth.mode = UserAuth::None;
        assert!(f.needs_psk());
    }

    #[test]
    fn documented_example_parses() {
        let s = "description = \"Office\"\ngateway = \"vpn.example.com\"\n\n\
                 [gateway_auth]\nmethod = \"Certificate\"\ncert_name = \"C=DE, CN=fw1\"\nca_file = \"/etc/ssl/office-ca.pem\"\n\n\
                 [sso]\nport = 10443\nverify_cert = false\n\n\
                 [auth]\nmode = \"Eap\"\nusername = \"jane\"\n\n\
                 [ike]\nproposals = [\"aes256gcm-prfsha384\", \"aes256-sha256\"]\ndh_groups = [20]\nkems = [\"ml-kem-1024\"]\n\n\
                 [esp]\nproposals = [\"aes256gcm\"]\npfs = false\n\n\
                 [network]\nroute_mode = \"Custom\"\ncustom_routes = [\"10.0.0.0/8\"]\nmtu = 1400\n";
        let p = parse_profile(s).unwrap();
        let want = Profile {
            description: "Office".into(),
            ..Profile::new(Vpn::FortiGate(FortiGate {
                ppk: Ppk::default(),
                backup_gateways: vec![],
                gateway: Some("vpn.example.com".parse().unwrap()),
                sso: Sso {
                    port: Port::new(10443).unwrap(),
                    verify_cert: false,
                    ..Sso::default()
                },
                gateway_auth: GatewayAuth {
                    method: GatewayAuthMethod::Certificate,
                    cert_name: Some("C=DE, CN=fw1".parse().unwrap()),
                    ca_file: Some("/etc/ssl/office-ca.pem".parse().unwrap()),
                },
                auth: Auth {
                    username: Some("jane".parse().unwrap()),
                    ..Auth::default()
                },
                ike: Ike {
                    proposals: vec![
                        Proposal::default(),
                        Proposal {
                            enc: Encryption::Aes256,
                            hash: Hash::Sha256,
                        },
                    ],
                    kems: vec![Kem::MlKem1024],
                    ..Ike::default()
                },
                esp: Esp {
                    proposals: vec![Proposal::default()],
                    pfs: false,
                },
                network: Network {
                    route_mode: RouteMode::Custom,
                    custom_routes: vec!["10.0.0.0/8".parse().unwrap()],
                    ..Network::default()
                },
            }))
        };
        assert_eq!(
            Profile {
                id: want.id.clone(),
                name: want.name.clone(),
                ..p
            },
            want
        );
    }

    #[test]
    fn old_profile_files_still_load() {
        // written by the version before typed settings: custom_routes was one string
        let s = "[ike]\nnatt_keepalive = 20\n\n[sso]\ntimeout = 300\n\n[network]\nroute_mode = \"Custom\"\ncustom_routes = \"10.0.0.0/8, 192.168.10.0/24\"\n";
        let p = parse_profile(s).unwrap();
        assert_eq!(
            p.fortigate().unwrap().network.custom_routes,
            [
                "10.0.0.0/8".parse::<Ipv4Net>().unwrap(),
                "192.168.10.0/24".parse().unwrap()
            ]
        );
        assert_eq!(
            (
                p.fortigate().unwrap().ike.natt_keepalive.get(),
                p.fortigate().unwrap().sso.timeout.get()
            ),
            (20, 300)
        );
        assert!(
            sparse(&p).contains("custom_routes = [\"10.0.0.0/8\", \"192.168.10.0/24\"]"),
            "Save writes the array"
        );
    }

    #[test]
    fn a_bad_value_makes_the_profile_unreadable_and_says_which() {
        for (file, field) in [
            ("[network]\nifname = \"x;y\"\n", "Use 1 to 15 letters"),
            (
                "[network]\ncustom_routes = [\"10.1.2.3/16\"]\n",
                "Did you mean 10.1.0.0/16?",
            ),
            (
                "[network]\ncustom_routes = \"10.0.0.0/8, nonsense\"\n",
                "Line 1: Expected a network",
            ),
            ("gateway = \"a b\"\n", "Expected a host name"),
            ("[ike]\nport = 0\n", "Port must be 1 to 65535."),
            ("[ike]\ndh_groups = [5]\n", "DH group 5"),
            ("[auth]\nusername = \"jané\"\n", "EAP-MSCHAPv2"),
            ("[network]\nmtu = 9000\n", "MTU must be 576 to 1500."),
        ] {
            let e = parse_profile(file).unwrap_err();
            assert!(e.contains(field), "{file:?}: {e}");
        }
    }

    #[test]
    fn profile_problems_name_what_is_missing() {
        let mut p = profile("Office");
        assert!(p.problems().is_empty());
        p.fg().ike.proposals.clear();
        p.fg().ike.dh_groups.clear();
        p.fg().esp.proposals.clear();
        p.fg().network.route_mode = RouteMode::Custom;
        assert_eq!(
            p.problems(),
            [NO_P1_PROPOSAL, NO_DH_GROUP, NO_P2_PROPOSAL, NO_ROUTES]
        );
    }

    #[test]
    fn bad_proposal_is_a_parse_error_naming_it() {
        let err =
            parse_profile("[esp]\nproposals = [\"aes128-sha1\", \"aes128sha1\"]\n").unwrap_err();
        assert!(err.contains("\"aes128sha1\""), "{err}");
        assert!(parse_profile("[ike]\nproposals = [\"-sha1\"]\n").is_err());
        let err = parse_profile("[ike]\nproposals = [\"foo-bar\"]\n").unwrap_err();
        assert!(
            err.contains("\"foo-bar\"")
                && err.contains("aes128, aes192, aes256")
                && err.contains("sha1, sha256, sha384, sha512"),
            "{err}"
        );
        assert_eq!(
            parse_profile("[esp]\nproposals = [\"AES256-Sha384\"]\n")
                .unwrap()
                .fortigate()
                .unwrap()
                .esp
                .proposals,
            ["aes256-sha384".parse::<Proposal>().unwrap()]
        );
    }

    #[test]
    fn the_type_key_picks_the_connection_type() {
        // FortiGate files from before there were other types have no `type`, and Save keeps writing none
        let p = parse_profile("gateway = \"vpn.example.com\"\n").unwrap();
        assert_eq!(p.vpn.kind(), Kind::FortiGateIkev2);
        assert!(!sparse(&p).contains("type"), "{}", sparse(&p));
        assert_eq!(
            parse_profile("type = \"fortigate-ikev2\"\n")
                .unwrap()
                .vpn
                .kind(),
            Kind::FortiGateIkev2
        );
        let e = parse_profile("type = \"wireguard\"\n").unwrap_err();
        assert!(
            e.contains(
                "Unknown connection type \"wireguard\". GateLink VPN knows fortigate-ikev2."
            ),
            "{e}"
        );
        assert!(parse_profile("type = 1\n").unwrap_err().contains("type"));
        // a file for a type this client doesn't have (Archway's Azure VPN) isn't read as a FortiGate connection
        let e =
            parse_profile("type = \"azure-openvpn\"\ngateway = \"vpn.example.com\"\n").unwrap_err();
        assert!(
            e.contains("Unknown connection type \"azure-openvpn\""),
            "{e}"
        );
    }

    #[test]
    fn an_error_names_the_line_and_key() {
        let e = parse_profile("description = \"x\"\n\n[network]\nifname = \"a b\"\n").unwrap_err();
        assert!(
            e.contains("line 4") && e.contains("ifname") && e.contains("Use 1 to 15 letters"),
            "{e}"
        );
    }

    #[test]
    fn a_file_that_is_not_toml_is_refused_even_in_a_key_nobody_reads() {
        // found by the profile_toml fuzzer: an unknown key's value was skipped without being checked
        assert!(parse_profile("t=997199999999997199976").is_err());
    }

    #[test]
    fn unknown_keys_are_ignored() {
        let p = parse_profile(
            "gateway = \"g\"\nfuture_option = 1\n[sso]\nport = 8443\nfuture_option = 2\n[future_section]\nx = 1\n",
        )
        .unwrap();
        assert_eq!(
            (
                p.fortigate().unwrap().gateway.clone().unwrap().to_string(),
                p.fortigate().unwrap().sso.port.get()
            ),
            ("g".to_string(), 8443)
        );
    }

    #[test]
    fn empty_dirs_load_one_default_profile() {
        let t = Tmp::new();
        let c = Config::load_from(&t.paths);
        assert_eq!(c.profiles.len(), 1);
        assert_eq!(c.uid.to_string().len(), 32);
        assert!(c.load_errors.is_empty() && c.orphans.is_empty() && c.unreadable.is_empty());
    }

    #[test]
    fn save_then_load_keeps_settings_ids_and_selection() {
        let t = Tmp::new();
        let mut c = Config {
            profiles: vec![profile("B"), profile("A")],
            ..Config::default()
        };
        c.profiles[0].fg().gateway = Some("b.example".parse().unwrap());
        c.selected = 0; // "B"
        c.show_log = false;
        c.verbose = true;
        c.save_to(&t.paths, &Config::default()).unwrap();
        let l = Config::load_from(&t.paths);
        assert_eq!(
            l.profiles
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            ["A", "B"],
            "sorted by name"
        );
        assert_eq!(l.selected, 1, "selection follows the name");
        assert_eq!(l.profiles[1], c.profiles[0]);
        assert_eq!(l.profiles[0], c.profiles[1]);
        assert_eq!((l.uid, l.verbose, l.show_log), (c.uid, true, false));
    }

    #[test]
    fn bad_config_toml_gives_defaults_and_a_message() {
        let t = Tmp::new();
        std::fs::create_dir_all(&t.paths.config_dir).unwrap();
        std::fs::write(t.paths.config_file(), "uid = ").unwrap();
        let l = Config::load_from(&t.paths);
        assert_eq!(l.uid.to_string().len(), 32);
        assert_eq!(l.load_errors.len(), 1);
        assert!(
            l.load_errors[0].contains("config.toml couldn't be read"),
            "{}",
            l.load_errors[0]
        );
    }

    #[test]
    fn a_malformed_uid_is_reported_not_silently_replaced() {
        let t = Tmp::new();
        std::fs::create_dir_all(&t.paths.config_dir).unwrap();
        std::fs::write(t.paths.config_file(), "uid = \"x&REDIRECT_PORT=1\"\n").unwrap();
        let l = Config::load_from(&t.paths);
        assert_eq!(l.load_errors.len(), 1);
        assert!(
            l.load_errors[0].contains("The client UID must be 32 hexadecimal characters."),
            "{}",
            l.load_errors[0]
        );
    }

    #[test]
    fn profile_file_with_an_unusable_name_is_reported_and_kept() {
        let t = Tmp::new();
        std::fs::create_dir_all(t.paths.profiles_dir()).unwrap();
        std::fs::write(t.paths.profiles_dir().join(".hidden.toml"), "").unwrap();
        let l = Config::load_from(&t.paths);
        assert!(l.unreadable.contains_key(".hidden"));
        assert!(
            l.load_errors
                .iter()
                .any(|e| e.contains("Name cannot start with a '.'.")),
            "{:?}",
            l.load_errors
        );
    }

    #[test]
    fn save_leaves_unchanged_profile_files_alone() {
        let t = Tmp::new();
        let saved = Config {
            profiles: vec![profile("A"), profile("B")],
            ..Config::default()
        };
        saved.save_to(&t.paths, &saved).unwrap();
        std::fs::write(t.paths.profile_file("A"), "# hand-written\n").unwrap();
        let mut c = saved.clone();
        c.profiles[1].fg().gateway = Some("b.example".parse().unwrap());
        c.save_to(&t.paths, &saved).unwrap();
        assert_eq!(
            std::fs::read_to_string(t.paths.profile_file("A")).unwrap(),
            "# hand-written\n"
        );
        assert_eq!(
            std::fs::read_to_string(t.paths.profile_file("B")).unwrap(),
            "gateway = \"b.example\"\n"
        );
    }

    #[test]
    fn duplicate_gets_new_id() {
        let p = Profile {
            name: "Office".into(),
            psk: "k".into(),
            ..Profile::default()
        };
        let d = p.duplicate();
        assert_ne!(d.id, p.id);
        assert_eq!(d.name.as_str(), "Office (copy)");
        assert_eq!(d.psk, "k");
    }

    #[test]
    fn settings_eq_ignores_view_state_and_unsaved_password() {
        let mut a = Config::default();
        a.profiles.push(Profile::default());
        let mut b = a.clone();
        b.selected = 1;
        b.show_log = !a.show_log;
        b.orphans = vec![new_uid()];
        b.profiles[0].fg().auth.password = "typed".into(); // save_password is off
        assert!(a.settings_eq(&b));

        let mut saved = a.clone();
        saved.profiles[0].fg().auth.save_password = true;
        let mut typed = saved.clone();
        typed.profiles[0].fg().auth.password = "typed".into();
        assert!(!saved.settings_eq(&typed));

        let mut c = a.clone();
        c.profiles[1].fg().gateway = Some("vpn.example.com".parse().unwrap());
        assert!(!a.settings_eq(&c));
    }

    #[test]
    fn name_errors_report_clashing_and_unreadable_names() {
        let mut c = Config {
            profiles: ["Office", "Office", "Broken", "fine"].map(profile).to_vec(),
            ..Config::default()
        };
        c.unreadable.insert("Broken".into(), new_uid());
        let errors = c.name_errors();
        assert_eq!(errors.len(), 2, "{errors:#?}");
        assert_eq!(
            errors[0],
            "error: connection \"Office\" can't be saved\n  note: Another connection already has this name.\n  help: choose another name and click Save"
        );
        assert!(errors[1].contains("A connection file with this name couldn't be read."));
        assert_eq!(
            c.name_problems(),
            [
                None,
                Some("Another connection already has this name."),
                Some("A connection file with this name couldn't be read."),
                None
            ]
        );
    }

    #[test]
    fn unique_name_appends_the_first_free_number() {
        let mut c = Config::default(); // "New connection"
        c.unreadable.insert("Broken".into(), new_uid());
        assert_eq!(c.unique_name(&"Office".into()).as_str(), "Office");
        assert_eq!(
            c.unique_name(&"New connection".into()).as_str(),
            "New connection 2"
        );
        assert_eq!(c.unique_name(&"Broken".into()).as_str(), "Broken 2");
        c.profiles.push(profile("New connection 2"));
        assert_eq!(
            c.unique_name(&"New connection".into()).as_str(),
            "New connection 3"
        );
        let long: ProfileName = "x".repeat(100).parse().unwrap();
        c.profiles.push(Profile {
            name: long.clone(),
            ..Profile::default()
        });
        assert!(
            c.unique_name(&long).as_str().ends_with("x 2"),
            "shortened to fit"
        );
    }

    #[test]
    fn padded_username_and_local_id_from_older_files_load() {
        // older versions wrote what was typed and trimmed it when connecting
        let p = parse_profile(
            "[auth]\nusername = \"jane \"\n\n[ike]\nlocal_id = \" client.example.com \"\n",
        )
        .unwrap();
        assert_eq!(
            p.fortigate()
                .unwrap()
                .auth
                .username
                .clone()
                .unwrap()
                .to_string(),
            "jane"
        );
        assert_eq!(
            p.fortigate()
                .unwrap()
                .ike
                .local_id
                .clone()
                .unwrap()
                .to_string(),
            "client.example.com"
        );
    }

    #[test]
    fn lowercase_uid_in_config_toml_is_kept() {
        let t = Tmp::new();
        std::fs::create_dir_all(&t.paths.config_dir).unwrap();
        std::fs::write(
            t.paths.config_file(),
            "uid = \"0123456789abcdef0123456789abcdef\"\n",
        )
        .unwrap();
        let l = Config::load_from(&t.paths);
        assert!(l.load_errors.is_empty(), "{:?}", l.load_errors);
        assert_eq!(
            l.uid.to_string(),
            "0123456789abcdef0123456789abcdef",
            "sent as written: same device for the FortiGate"
        );
    }

    #[test]
    fn a_huge_bad_line_gives_a_short_message() {
        let t = Tmp::new();
        std::fs::create_dir_all(t.paths.profiles_dir()).unwrap();
        std::fs::write(
            t.paths.profile_file("big"),
            format!("description = \"{}\"\n", "a".repeat(5_000_000)),
        )
        .unwrap();
        std::fs::write(
            t.paths.profile_file("bigroute"),
            format!("[network]\ncustom_routes = \"{}\"\n", "1".repeat(1_000_000)),
        )
        .unwrap();
        let l = Config::load_from(&t.paths);
        assert_eq!(l.load_errors.len(), 2);
        for e in &l.load_errors {
            assert!(e.len() < 2000, "{} bytes", e.len());
        }
    }

    #[test]
    fn empty_strings_from_older_files_mean_not_set() {
        // older versions wrote a cleared text field as ""
        let p = parse_profile(
            "gateway = \"\"\n\n[auth]\nusername = \"\"\n\n[ike]\nlocal_id = \"  \"\n",
        )
        .unwrap();
        assert_eq!(
            (
                p.fortigate().unwrap().gateway.clone(),
                p.fortigate().unwrap().auth.username.clone(),
                p.fortigate().unwrap().ike.local_id.clone()
            ),
            (None, None, None)
        );
        let t = Tmp::new();
        std::fs::create_dir_all(&t.paths.config_dir).unwrap();
        std::fs::write(t.paths.config_file(), "uid = \"\"\n").unwrap();
        let l = Config::load_from(&t.paths);
        assert!(l.load_errors.is_empty(), "{:?}", l.load_errors);
        assert_eq!(
            l.uid.to_string().len(),
            32,
            "an empty uid gets a new one, as before"
        );
    }

    #[test]
    fn files_in_an_older_format_are_rewritten_by_the_next_save() {
        let t = Tmp::new();
        std::fs::create_dir_all(t.paths.profiles_dir()).unwrap();
        // what the version before typed settings wrote
        std::fs::write(
            t.paths.profile_file("Old"),
            "gateway = \"vpn.example.com\"\n\n[auth]\nusername = \"\"\n\n[network]\ncustom_routes = \"\"\n",
        )
        .unwrap();
        // current format, with a hand-written comment: left alone
        std::fs::write(
            t.paths.profile_file("Current"),
            "# mine\ngateway = \"vpn.example.com\"\n",
        )
        .unwrap();
        let l = Config::load_from(&t.paths);
        assert!(l.load_errors.is_empty(), "{:?}", l.load_errors);
        let old = l
            .profiles
            .iter()
            .find(|p| p.name.as_str() == "Old")
            .unwrap();
        assert_eq!(l.outdated.iter().collect::<Vec<_>>(), [&old.id]);
        l.save_to(&t.paths, &l).unwrap();
        assert_eq!(
            std::fs::read_to_string(t.paths.profile_file("Old")).unwrap(),
            "gateway = \"vpn.example.com\"\n"
        );
        assert_eq!(
            std::fs::read_to_string(t.paths.profile_file("Current")).unwrap(),
            "# mine\ngateway = \"vpn.example.com\"\n"
        );
        assert!(Config::load_from(&t.paths).outdated.is_empty());
    }

    #[test]
    fn an_old_log_file_setting_is_ignored() {
        // the log-file option is gone; a config.toml that still has it loads, and the next Save drops the key
        let t = Tmp::new();
        std::fs::create_dir_all(&t.paths.config_dir).unwrap();
        std::fs::write(
            t.paths.config_file(),
            "uid = \"0123456789ABCDEF0123456789ABCDEF\"\nlog_file = \"~/gatelinkvpn.log\"\n",
        )
        .unwrap();
        let l = Config::load_from(&t.paths);
        assert!(l.load_errors.is_empty(), "{:?}", l.load_errors);
        l.save_to(&t.paths, &l).unwrap();
        assert_eq!(
            std::fs::read_to_string(t.paths.config_file()).unwrap(),
            "uid = \"0123456789ABCDEF0123456789ABCDEF\"\n"
        );
    }
}
