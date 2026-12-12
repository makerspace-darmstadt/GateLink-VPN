# Linux packages

One package, `gatelinkvpn`, as deb, rpm and Arch package. It holds the app (`/usr/bin/gatelinkvpn`), the strongSwan it ships
(`/usr/lib/gatelinkvpn`: charon, its libraries and plugins, built by `third_party/strongswan/build-linux.sh`), the
desktop entry, the icon and the polkit action for the helper.

What goes in and what it depends on is in `crates/gui/Cargo.toml` (`[package.metadata.deb]` and
`[package.metadata.generate-rpm]`) and, for Arch, in `arch/PKGBUILD`.

## Build

From the repository root, in the Debian 12 Rust image (the oldest glibc and OpenSSL the packages then need):

```bash
docker run --rm -v "$PWD:/src" -w /src rust:1.96.0-bookworm sh -c 'cargo install --locked cargo-deb@3.8.0 cargo-generate-rpm@0.21.0 && sh packaging/linux/build.sh'
```

The Arch package is made from that build, in an Arch container (it compiles nothing, so it has the same binaries):

```bash
docker run --rm -v "$PWD:/src" -w /src archlinux:latest sh packaging/linux/build-arch.sh
```

Where Docker emulates the processor (x86_64 on an ARM Mac: `--platform linux/amd64` on every command here), pacman's
download sandbox does not start: add `-e PACMAN_DISABLE_SANDBOX=1` to the Arch commands.

The packages and `SHA256SUMS` land in `dist/`; `task linux` runs all of this for both processors. On GitHub they are built for a release, from a version tag, and in a rehearsal started by hand (the `release` workflow).

## Check

`install-test.sh` installs the package in a fresh container and checks that dependencies resolve, every shipped
binary finds its libraries, the app and charon start, charon loads all plugins the helper asks for, and the polkit
action is there:

```bash
docker run --rm --cap-add NET_ADMIN --device /dev/net/tun -v "$PWD:/src:ro" -w /src debian:13-slim sh packaging/linux/install-test.sh
```

The same with `archlinux:latest` for the Arch package and a Fedora image for the rpm. It does not start a desktop
session or a VPN connection.

## Where the packages run

Built against glibc 2.36 and OpenSSL 3.0: Debian 12 and 13, Ubuntu 24.04 and later, Fedora, RHEL 10 and its
rebuilds, Arch and Manjaro (with OpenSSL 3 from `openssl-3` where `openssl` is OpenSSL 4). Not RHEL 9 (glibc 2.34): that needs a second build on an older base.

## Files

| File | What |
|---|---|
| `build.sh` | builds strongSwan and the app, then the deb and the rpm |
| `build-arch.sh` | the Arch package from that build |
| `arch/PKGBUILD` | what the Arch package holds and depends on |
| `install-test.sh` | the check above |
| `de.makerspace-darmstadt.gatelinkvpn.helper.policy` | polkit action for `pkexec /usr/bin/gatelinkvpn`: an administrator's password every time |
