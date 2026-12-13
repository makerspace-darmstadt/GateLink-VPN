<p align="center">
  <img src="crates/gui/assets/gatelinkvpn-256.png" width="112" height="112" alt="GateLink VPN icon">
</p>

<h1 align="center">GateLink VPN</h1>

<p align="center">
  An open-source desktop VPN client for FortiGate IPsec dial-up gateways.<br>
  Linux, macOS and Windows. VPN only, no endpoint agent, no telemetry, no account.
</p>

<p align="center">
  <img alt="Linux, macOS, Windows" src="https://img.shields.io/badge/Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-native-2f7bf5?style=flat-square">
  <img alt="Written in Rust" src="https://img.shields.io/badge/written%20in-Rust-b7410e?style=flat-square&logo=rust">
  <img alt="Licence: GPL-3.0-or-later" src="https://img.shields.io/badge/licence-GPL--3.0--or--later-3a3a3a?style=flat-square">
  <img alt="Status: early" src="https://img.shields.io/badge/status-early-d69e2e?style=flat-square">
</p>

<p align="center">
  <a href="#usage">Usage</a> ·
  <a href="#features">Features</a> ·
  <a href="#current-limitations">Limitations</a> ·
  <a href="#for-administrators">Administrators</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#build-it-yourself">Build</a>
</p>

<p align="center">
  <img src="assets/screenshots/main-window.jpg" width="820" alt="The GateLink VPN window on macOS: two connections on the left, the selected one with its Connect button and settings on the right">
</p>

GateLink VPN is an OpenSource implementation of a VPN client aiming at general IPSec compatibility, but offering FortiGate specific features such as Single Sign On using your organizations settings.

Since Fortinet has stopped the development of their VPN only client, this Open Source option provides a reliable alternative with modern crypto standards. Most authentication methods the FortiGate offers are supported (including password, certificate, and Single Sign On), and there are no tracking features. It is a VPN client and nothing more.

It is an independent project, not made, endorsed or supported by Fortinet. FortiGate, FortiOS and FortiClient
are trademarks of Fortinet, Inc.

## Usage

### Supported systems

| | |
|---|---|
| Linux | Debian 12 or later, Ubuntu 24.04 or later, Fedora, RHEL 10, Arch Linux, Manjaro; x86-64 or ARM64 (Arch Linux and Manjaro: x86-64); a desktop with polkit |
| macOS | macOS 14 or later, Apple silicon or Intel |
| Windows | Windows 11 64bit |
| Gateway | FortiGate with FortiOS 8.0 or later, IPsec dial-up with IKEv2 |

The VPN client is Code Signed on Windows and Apple notarized for macOS.

### Download

Download the package for your system from the
[releases page](https://github.com/makerspace-darmstadt/GateLink-VPN/releases):

| System | Package |
|---|---|
| Linux | The `.deb` or `.rpm` for your processor, or the `.pkg.tar.zst` for Arch Linux and Manjaro, installed with your package manager (`sudo pacman -U <file>` there). |
| macOS | Open the `.dmg` and drag the app to Applications. On first start macOS asks you to allow its background helper. |
| Windows | Run the `.msi`. |

The macOS app is signed and notarized, the Windows installer is signed. Each release comes with a `SHA256SUMS`
file, and `gh attestation verify <file> --repo makerspace-darmstadt/GateLink-VPN` shows that a package was built
from this repository by its release workflow.

### Quick start

1. Start the app and choose **New Connection**, or **Import Connection…** if your administrator gave you a file.
2. Enter the gateway's address and how it proves its identity (certificate or pre-shared key).
3. Choose how you sign in: Single Sign On, username and password, a certificate, or the pre-shared key alone.
4. **Connect.** With single sign-on your browser opens; the app continues when you are signed in.

Encryption, transport, routing and DNS are under **Advanced**. A new connection starts on the Quantum-safe
preset; for a gateway without post-quantum key exchange, switch to Classical there.

## Features

GateLink VPN is a VPN client for IPsec with IKEv2, over UDP or over TCP. For now it is tailored to FortiGate
gateways and tested only against them.

### Linux, macOS and Windows

The same app runs on all three, installed from a package made for the system. The versions are listed under
[supported systems](#supported-systems).

- A native window with a light and a dark look, a tray icon with Connect and Disconnect, and notifications when
  a connection comes up or ends.
- A badge when a newer version is out: the app asks github.com when it starts and every few hours; a click on
  the badge opens the download page. Nothing is downloaded or installed by itself; the check can be switched off in
  the settings.
- Passwords, keys and a certificate file's passphrase live in the system's keychain (Secret Service, macOS
  Keychain, Windows Credential Manager), never in a file.
- A status card with the connection's state and the bytes sent and received.
- A log panel that shows what the app and the VPN engine are doing, with a verbose mode for troubleshooting.
  Error messages say what to check.

### Quantum-safe encryption

A new connection combines a classical key exchange with ML-KEM, a post-quantum one (RFC 9370). Traffic that
someone records today stays protected if a quantum computer breaks the classical part later.

There are three presets, and every algorithm can also be set by hand.

| Preset | What it offers |
|---|---|
| Quantum-safe (default) | AES-256-GCM, SHA-384, ECP-384 with ML-KEM-1024 or ML-KEM-768 |
| CNSA 2.0 | The same with ML-KEM-1024 only |
| Classical | AES-256-GCM or AES-256-CBC with ECP-384, no post-quantum key exchange |

<p align="center">
  <img src="assets/screenshots/encryption.jpg" width="560" alt="The advanced settings of a connection: IKEv2 over TCP, the Quantum-safe preset, and phase 1 with ML-KEM">
</p>

- Classical is for gateways without ML-KEM, and the app says what you give up when you choose it.
- By hand you can pick AES-128, 192 or 256 in CBC mode, AES-128 or 256 in GCM mode, SHA-1 to SHA-512, and the
  DH groups 14, 19, 20 and 21, for phase 1 and phase 2 separately.
- A post-quantum pre-shared key (RFC 8784) can be added to either kind of exchange, as optional or as required.
- Perfect forward secrecy is on by default: every rekey does a fresh key exchange.
- If the gateway doesn't offer what the connection asks for, the connection fails. It is never quietly weakened.

### Sign-in

| Method | What happens |
|---|---|
| Single sign-on (SAML) | Your browser opens the login page of your identity provider and the app connects once you are signed in. Tested with Keycloak. |
| Username and password | The classic sign-in over EAP, as FortiClient does it for IKEv2. The password can be kept in the system's keychain or asked for each time. |
| Certificate | You prove who you are with a certificate and its private key instead of a password. Choose a `.p12`/`.pfx` file, or the certificate's and the key's PEM or DER files. The files stay where they are and are read at every connect; a passphrase is asked for once and kept in the system's keychain. RSA, ECDSA and Ed25519 keys; ML-DSA keys are alpha. The gateway has to show a certificate too. |
| Pre-shared key only | No user sign-in; the shared key is all the gateway asks for. |

<p align="center">
  <img src="assets/screenshots/sign-in.jpg" width="560" alt="The sign-in settings of a connection with single sign-on switched on">
</p>

With single sign-on you can also copy the login link instead of having the browser opened, and the app warns you
when a connection signs in with a different account than last time.

The gateway proves who it is as well, with a certificate or with a pre-shared key. A certificate is checked
against the system's trust store, or against a CA file you pick, and has to carry the gateway's name. Anyone
who knows the pre-shared key can pose as the gateway, so the certificate is the better choice where you have
one.

### Transport

- IPsec over UDP with NAT traversal, or over a single TCP connection (RFC 9329) on a port of your choice where
  UDP is blocked.
- An IPv4 gateway can be reached from an IPv6-only network with NAT64. Sending everything through the VPN on
  such a network is built on Linux and Windows but not yet tested there.
- IPv6 inside the tunnel when the gateway offers it.
- The IKE, NAT-T, TCP and sign-on ports can all be changed, as can the MTU and the keepalive interval.

### Routing and DNS

You decide what goes through the tunnel: the networks the gateway announces, everything, or a list of your own
with IPv4 and IPv6 networks. The gateway still decides what it carries. When your choice asks for more than
that, the log says which networks get no answer.

DNS has the same three choices: the gateway's servers and domains, your own servers and domains, or the
system's DNS left alone. With a split tunnel only the names of the VPN's domains are asked there. The
gateway's DNS servers stay reachable when the routed networks leave them out: they get a route of their own.

### Connections

- Any number of connections.
- Duplicate a connection, or share it as a file. The file holds no secrets; the receiver imports it and adds
  their own credentials.
- Connections are plain TOML files in your settings folder, so they can also be written or deployed by hand.

## Current Limitations

0.1.0 is the first release. It works against FortiOS 8.0 in our lab, but expect rough edges. It does not do
the following:

- SSL VPN, IKEv1, or any FortiClient feature beyond the IPsec VPN (endpoint compliance, ZTNA, EMS).
- One-time codes or push (FortiToken) as a second factor inside the VPN login. Left out on purpose: FortiOS
  asks for them in a way only FortiClient speaks. A second factor at your identity provider works.
- A certificate together with a username and password or single sign-on, and certificates whose key stays in
  the system's certificate store or on a smart card: certificate and key have to be in files you choose.
- Connecting automatically at login, or reconnecting on its own. Left out on purpose: you connect, and you
  connect again.
- Post-quantum authentication as something to rely on. ML-DSA certificates are alpha and untested. The key
  exchange is quantum-safe without them.
- Windows as an ordinary user with the firewall on: not tested yet. It is tested with an administrator's
  account.

## For administrators

Nothing has to be installed on the FortiGate: the client connects to an ordinary IKEv2 dial-up tunnel with
mode config. A new connection uses the Quantum-safe preset, so phase 1 and phase 2 need ML-KEM (`addke1`) next
to `dhgrp 20`. Without it, users switch the connection to Classical.

Reference configurations from our lab (FortiOS 8.0.3) are in [`examples/fortigate/`](examples/fortigate/):
[`dial-up.conf`](examples/fortigate/dial-up.conf) for the tunnel with username or single sign-on,
[`client-certificate.conf`](examples/fortigate/client-certificate.conf) for certificate sign-in, and
[`options.conf`](examples/fortigate/options.conf) for TCP, DNS domains, a post-quantum pre-shared key and IPv6.

## How it works

The app does not implement IPsec itself. It builds on existing, proven open-source components:
[strongSwan](https://www.strongswan.org/) does IKEv2 and the encryption, [OpenSSL](https://www.openssl.org/)
supplies the cryptography, and [Wintun](https://www.wintun.net/) is the tunnel device on Windows. Our own code
is the part around them: the window, the sign-in, the helper, and a few additions to strongSwan for what a
FortiGate needs (IPsec over TCP, and the routes and DNS settings the gateway hands out).

- The window you see runs without special rights.
- A small helper with system rights sets up the tunnel, routes and DNS. It takes only checked requests from the
  app, runs no shell, and removes everything again when the connection ends or the app goes away.
- On macOS and Windows the helper checks the signature of the app that talks to it.

## Build it yourself

You need Rust (the version in `rust-toolchain.toml`) and Docker; for the Linux packages also
[Task](https://taskfile.dev), for the macOS app a Mac with Xcode's command line tools.

```bash
cargo test --workspace               # tests on your machine
task linux                           # .deb, .rpm and the Arch package, built in containers
sh packaging/macos/build-engine.sh   # macOS: OpenSSL and strongSwan, once
sh packaging/macos/bundle.sh         # macOS: the app, signed ad hoc
sh packaging/windows/build.sh        # the Windows installer, unsigned, cross-built in a container
```

The results land in `dist/`. An app signed ad hoc is enough to look at, but macOS won't let it register its
helper, so it cannot connect; that takes a Developer ID (`IDENTITY`, see the top of the script). The Windows
build expects the official Wintun archive unpacked in `third_party/wintun/`; the script's first lines say which
one. Released packages are built and signed by GitHub from a version tag, as [`RELEASING.md`](RELEASING.md)
describes.

## Feedback

Problems, security problems included, and wishes go to the
[issue tracker](https://github.com/makerspace-darmstadt/GateLink-VPN/issues). If something fails, the log panel
in the app has the details; please include it. It is written to leave out passwords and keys, but it does show
your gateway's address and your user name. What changed in each version is in [`CHANGELOG.md`](CHANGELOG.md).

## Licence

GateLink VPN is free software under the [GNU General Public License, version 3 or later](LICENSE). The
packages include the open-source components named above and others, each under its own licence. The details are
in [`NOTICE.md`](NOTICE.md) and [`THIRD-PARTY-NOTICES.txt`](THIRD-PARTY-NOTICES.txt); the source of everything
in a package is published with each release.
