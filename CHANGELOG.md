# Changes

## Unreleased

The first release as **GateLink VPN**. The project was called FG IPsec Client before, in test versions up to
0.4.0 that were handed to a small group.

What the client does is described in the [README](README.md#features): sign-in through single sign-on, with a
username and password, with a certificate or with a pre-shared key; post-quantum and classical key exchange;
IPsec over UDP or TCP; routing and DNS as the gateway announces them or as you set them.

### Coming from FG IPsec Client

- The Linux packages and the Windows installer replace the old version. On macOS, move the old app to the
  Trash yourself.
- Connections are not carried over, because the settings folder and the keychain entries have a new name:
  export them in the old version and import them in the new one, then enter passwords and keys again.

### Left out on purpose

- Connecting automatically at login and reconnecting on its own.
- One-time codes or push (FortiToken) inside the VPN login. A second factor at the identity provider works.
- Certificates whose key stays in the system's certificate store, a keychain or on a smart card.

### Known limits

- A certificate cannot be combined with a username or single sign-on.
- ML-DSA certificates worked in a few lab runs against FortiOS 8.0.3 (`digital-signature-auth enable` on the
  gateway); that is not broad testing.
- Windows is tested with an administrator's account; an ordinary user with the firewall on is not tested yet.
