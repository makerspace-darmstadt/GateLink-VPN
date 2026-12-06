# FG IPsec Client

A desktop VPN client for FortiGate IPsec dial-up gateways, for Linux, macOS and Windows. It signs you in
through your organisation's single sign-on, protects the key exchange against future quantum computers, and
does nothing else: no endpoint agent, no telemetry, no account.

> **Status: early.** Version 0.3 is being tested by a small group. It works against FortiOS 8.0 in our lab, but
> expect rough edges, and read [what is missing](#what-it-does-not-do-yet) first.

FG IPsec Client is an independent open-source project. It is not made, endorsed or supported by Fortinet.
FortiGate, FortiOS and FortiClient are trademarks of Fortinet, Inc.

## What it does

- **Single sign-on.** Opens your browser for the SAML login of your identity provider (tested with Keycloak)
  and connects once you are signed in. Username and password, or a pre-shared key alone, work too.
- **Post-quantum key exchange.** Combines a classical exchange with ML-KEM-768 or ML-KEM-1024 (RFC 9370), and
  can add a post-quantum pre-shared key (RFC 8784). If the gateway doesn't offer what the connection asks
  for, the connection fails; it is never quietly weakened.
- **Modern defaults.** IKEv2 only, AES-256-GCM, and the gateway can prove its identity with a certificate
  instead of a shared key.
- **Works on restrictive networks.** IPsec over UDP, or over TCP on a port of your choice where UDP is blocked.
- **You decide what goes through the tunnel.** Use the networks the gateway announces, send everything, or
  list your own. The same for DNS: the gateway's servers and domains, your own, or none.
- **Several connections and backup gateways.** Share a connection as a file; the receiver imports it and adds
  their own credentials.
- **Fits the desktop.** Tray icon, notifications, and secrets kept in the system's keychain (Secret Service,
  macOS Keychain, Windows Credential Manager), never in a file.

## What you need

| | |
|---|---|
| Gateway | FortiGate with FortiOS 8.0 or later, IPsec dial-up with IKEv2 |
| Linux | Debian 12 or later, Ubuntu 24.04 or later, Fedora, RHEL 10; x86-64 or ARM64; a desktop with polkit |
| macOS | macOS 14 or later, Apple silicon or Intel |
| Windows | Windows 11, x86-64 |

The gateway side is your administrator's part. The configuration of our lab gateway is in
[`spikes/fortigate-lab.conf`](spikes/fortigate-lab.conf) as a starting point.

## Install

Download the package for your system from the releases:

- **Linux:** the `.deb` or `.rpm` for your processor, installed with your package manager.
- **macOS:** open the `.dmg` and drag the app to Applications. On first start macOS asks you to allow its
  background helper.
- **Windows:** run the `.msi`.

Each release comes with a `SHA256SUMS` file. The macOS app is signed and notarized, the Windows installer is
signed.

## Use

1. Start the app and choose **New Connection**, or **Import Connection…** if your administrator gave you a file.
2. Enter the gateway's address and how it proves its identity (pre-shared key or certificate).
3. Choose how you sign in: Single Sign On, or username and password.
4. **Connect.** With single sign-on your browser opens; the app continues when you are signed in.

Encryption, transport, routing and DNS are under **Advanced**; the defaults fit a gateway set up for
post-quantum key exchange. The log panel shows what the app and the VPN engine are doing, and error messages
say what to check.

## What it does not do (yet)

- SSL VPN, IKEv1, or any FortiClient feature beyond the IPsec VPN (endpoint compliance, ZTNA, EMS).
- One-time codes (FortiToken) as a second factor inside the VPN login. A second factor at your identity
  provider works, because that happens in the browser.
- Connecting automatically at login, or reconnecting on its own.
- IPv6 inside the tunnel on Windows.
- Post-quantum authentication: the key exchange is quantum-safe, the gateway's proof of identity is classical,
  because FortiOS offers nothing else for dial-up yet.

## How it works

The app does not implement IPsec itself. Each package carries its own copy of
[strongSwan](https://www.strongswan.org/), which does IKEv2 and the encryption, with a few additions of ours
for what a FortiGate needs. The window you see runs without special rights; a small helper with system rights
sets up the tunnel, routes and DNS, takes only checked requests from the app, and removes everything again
when the connection ends or the app goes away.

The design, the decisions behind it and what was tested where are in [`docs/design.md`](docs/design.md).

## Build it yourself

You need Rust (the version in `rust-toolchain.toml`), Docker, and [Task](https://taskfile.dev).

```bash
cargo test --workspace     # tests on your machine
task linux                 # .deb and .rpm, built in a container
task macos                 # the macOS app and disk image (on a Mac)
task windows               # the Windows installer, cross-built in a container
```

The results land in `dist/`. Signing settings and the whole release procedure are described at the top of
[`Taskfile.yml`](Taskfile.yml).

## Feedback

This is the time when reports help most. If something fails, the log panel in the app has the details; please
include it. It is written to leave out passwords and keys, but it does show your gateway's address and your
user name.

## Licence

FG IPsec Client is free software under the [GNU General Public License, version 3 or later](LICENSE).

It is derived from [Archway VPN](https://github.com/TeaDrinkingProgrammer/archway-vpn) by Stijn van Houwelingen and Wilco van Beijnum (MIT),
and its packages include strongSwan, OpenSSL and other components under their own licences. The details are
in [`NOTICE.md`](NOTICE.md) and [`THIRD-PARTY-NOTICES.txt`](THIRD-PARTY-NOTICES.txt); the source of everything
in a package is published with each release.
