# Changes

<!-- One line per paragraph and per list item in this file: a version's section becomes the text of its GitHub
     release, where a line break inside a paragraph would show. -->

## 0.1.0 (2026-12-10)

The first release. GateLink VPN connects Linux, macOS and Windows to a FortiGate IPsec dial-up VPN (IKEv2, FortiOS 8). The [README](https://github.com/makerspace-darmstadt/GateLink-VPN#readme) has the details, including what the gateway needs.

### What it does

- You sign in through your browser with single sign-on (SAML), with a username and password, with a certificate, or with a pre-shared key alone.
- The gateway proves who it is with a certificate, checked against the system's trust store or a CA file you pick, or with a pre-shared key.
- The key exchange is post-quantum by default: ML-KEM-1024 or ML-KEM-768 together with ECP-384 (RFC 9370). There is a CNSA 2.0 preset and a classical one for gateways without ML-KEM, and you can set every algorithm by hand. A post-quantum pre-shared key (RFC 8784) can be added.
- If the gateway doesn't offer what a connection asks for, the connection fails. It is never quietly weakened.
- IPsec runs over UDP with NAT traversal, or over TCP (RFC 9329) where UDP is blocked. IPv6 works inside the tunnel, and an IPv4 gateway can be reached from an IPv6-only network.
- Routes and DNS come from the gateway, or you send everything through the VPN, or you list your own.
- You can keep any number of connections, each with backup gateways, and share one as a file that holds no secrets.
- The app has a tray icon and notifications. Passwords and keys are kept in the system's keychain, never in a file.

### Packages

- Linux: `.deb` and `.rpm` for x86-64 and ARM64
- macOS: a signed and notarized disk image for Apple silicon and Intel
- Windows: a signed installer for x64

`SHA256SUMS` lists the checksums of all files. To check that a package was built by this repository's release workflow, run `gh attestation verify <file> --repo makerspace-darmstadt/GateLink-VPN`.

### Left out on purpose

- Connecting automatically at login and reconnecting on its own.
- One-time codes or push (FortiToken) inside the VPN login. A second factor at the identity provider works.
- Certificates whose key stays in the system's certificate store, a keychain or on a smart card.

### Known limits

- A certificate cannot be combined with a username or single sign-on.
- ML-DSA certificates worked in a few lab runs against FortiOS 8.0.3 (`digital-signature-auth enable` on the gateway); that is not broad testing.
- Windows is tested with an administrator's account; an ordinary user with the firewall on is not tested yet.
- Sending everything through the VPN from an IPv6-only network is built on Linux and Windows but not yet tested there.
