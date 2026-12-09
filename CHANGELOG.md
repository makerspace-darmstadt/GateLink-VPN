# Changes

## Unreleased

- **The project is now called GateLink VPN** (before: FG IPsec Client). The program, the packages, the settings
  folder and the keychain entries carry the new name.
- Coming from 0.4.0 or earlier: the Linux packages and the Windows installer replace the old version. On macOS,
  move the old app to the Trash yourself. Connections are not carried over: export them in the old version and
  import them in the new one, and enter passwords and keys again.

## 0.4.0 (2026-12-09)

### New

- **Sign in with a certificate.** A third sign-in next to single sign-on and username: you choose a `.p12`/`.pfx`
  file, or the certificate's and the key's PEM or DER files. The files stay where they are and are read at
  every connect; a passphrase is asked for once and kept in the system's keychain. RSA, ECDSA, Ed25519 and
  ML-DSA keys. The gateway has to show a certificate too.
- **ML-DSA certificates.** Signing in with one, and a gateway that shows one, worked in lab runs against
  FortiOS 8.0.3 with `digital-signature-auth enable` on the gateway. A few runs, not broad testing.
- **IPv6 networks in your own list of routes.** IPv4 and IPv6 each follow their own list; `0.0.0.0/0` no longer
  stands for all IPv6 as well.
- **The gateway's DNS servers stay reachable** when the routed networks leave them out: they get a route of
  their own through the tunnel.
- **Warnings in the log** when a connection asks for more than the gateway carries: networks outside what the
  gateway allows, IPv6 networks without an IPv6 address, DNS servers outside the routed networks.
- **Windows:** IPv6 inside the tunnel, the IPv6 block for connections that send everything through the VPN,
  and a gateway behind NAT64.
- **Linux:** everything through the VPN also works with a gateway behind NAT64.

### Changed

- strongSwan 6.2.0.
- IKE messages of up to 32000 bytes are accepted, which large certificates and ML-DSA signatures need.
- Windows refuses to connect at once when IPv6 cannot be blocked, instead of failing later.

### Left out on purpose

- Connecting automatically at login and reconnecting on its own.
- One-time codes or push (FortiToken) inside the VPN login. A second factor at the identity provider works.
- Certificates whose key stays in the system's certificate store, a keychain or on a smart card.

### Known limits

- A certificate cannot be combined with a username or single sign-on.
- Windows is tested with an administrator's account; an ordinary user with the firewall on is not tested yet.
