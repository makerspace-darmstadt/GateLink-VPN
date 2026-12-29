# Changes

<!-- One line per paragraph and per list item in this file: a version's section becomes the text of its GitHub
     release, where a line break inside a paragraph would show. -->

## 0.2.3 (2026-12-29)

### Fixed

- Linux, security: a crafted D-Bus message from another program could cut the app off from D-Bus, which it needs for setting up the connection, for the tray icon and for notifications. The D-Bus library (zbus) is updated to a version with the fix ([RUSTSEC-2026-0724](https://rustsec.org/advisories/RUSTSEC-2026-0724)). macOS and Windows are not affected.

## 0.2.2 (2026-12-13)

### Added

- The app tells you when a newer version is out: a small badge beside the app's version, which is now shown under the list of connections, and a notification of the system while the window isn't in front. A click on the badge opens the download page. The app asks github.com when it starts and every few hours, in the background, and sends nothing but its own version. Nothing is downloaded or installed by itself. Settings → Updates switches the check off and has a Check Now button.

## 0.2.1 (2026-12-12)

### Fixed

- Single sign-on: the browser opens the FortiGate's login page under the gateway's name again. In 0.2.0 it was sent to the FortiGate's IP address, where the certificate doesn't fit, and the login ended with "SSO login timed out".

## 0.2.0 (2026-12-12)

### Added

- A package for Arch Linux and Manjaro (`.pkg.tar.zst`, x86-64): install it with `sudo pacman -U <file>`. pacman then names the optional packages that hand the VPN's DNS servers to the system (`systemd-resolvconf` or `openresolv`).
- macOS: while the background helper still has to be allowed, the window shows a notice with a button that opens Login Items. The helper is registered when the app starts, not at the first connect.

### Fixed

- A split tunnel whose networks include the gateway's own address no longer cuts the connection off: the gateway keeps its route outside the tunnel, as it already did when everything went through the VPN.
- Renaming a connection by changing only upper and lower case ("Office" to "office") no longer deletes it on macOS and Windows. Two connections can no longer have names that differ only in case.
- Certificate and key files in PEM format are accepted when they start with other text, such as the "Bag Attributes" lines OpenSSL writes, or with a byte order mark.
- A connection name can no longer contain what Windows refuses in a file name (`\ : * ? " < > |`, and names such as `CON` or `NUL`), on any system, so a connection file works everywhere. A connection that has such a name is reported when the app starts; rename its file in the settings folder.
- Deleting a connection while another one was connecting could crash the app. The window and the tray now always name the connection that is in use.
- When strongSwan refuses a connection's settings, the message shows its reason. Before, it always said the post-quantum key exchange was missing.
- Linux: closing the password prompt is reported as a cancelled authorization, not as "Broken pipe", and Cancel works while the prompt is open with a large CA file.
- A certificate name in a connection file can have a comma inside a value, written `\,` (`O=Acme\, Inc., CN=vpn.example.com`).
- An answer from strongSwan that arrived in pieces could be misread.
- Windows: Connect no longer fails with "a VPN session is already running" when another program, such as a virus scanner, has the session's lock file open.

### Changed

- When the certificate on the FortiGate's SSO port isn't trusted, the message says what the administrator has to put right. It no longer suggests turning the check off.
- New Connection asks for the name and the gateway directly, without a list of connection types.
- Scrolling with the mouse wheel uses the toolkit's own smoothing: the same distance per notch, a shorter glide.

### Removed

- Single sign-on: fetching a certificate the FortiGate left out of its chain. The FortiGate's SSO port has to send its whole chain.
- Backup gateways. A connection has one gateway; `backup_gateways` in a connection file is ignored.
- Linux: the DNS settings for a system strongSwan older than 5.9.9.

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
