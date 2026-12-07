# strongSwan additions

C code this project adds to strongSwan. None of it is IKE or ESP; see `docs/design.md`, "C code we own".

| Path | What | State |
|---|---|---|
| `plugins/fgattr/` | requests the split-include networks (INTERNAL_IP4_SUBNET, and INTERNAL_IP6_SUBNET on connections that ask for an IPv6 address) and the split-DNS domains (INTERNAL_DNS_DOMAIN) and writes the answers to a file for the helper; with `dns = yes` also the DNS servers (INTERNAL_IP4_DNS, INTERNAL_IP6_DNS) | in use on Linux and macOS (`dns = yes` on macOS only) |
| `plugins/socket-tcpencap/` | carries IKE and ESP in one TCP stream (RFC 9329); needs `kernel-libipsec` | in use on Linux and macOS for TCP profiles |
| `patches/0001-…` | `kernel-libipsec`: setting `install_routes = no`, so the helper owns the routes | applied by the build |
| `patches/0002-…` | plugin loader: setting `plugin_dir`, so a strongSwan that was moved (the macOS app bundle) finds its plugins | applied by the build; set on macOS only |
| `build-linux.sh` | builds the pinned strongSwan with the patches and plugins into `/usr/lib/fgipsec` | used by the test image and the packages (`packaging/linux`) |
| `build-macos.sh` | the same for macOS into `target/strongswan-macos/root` (or a prefix given as argument; `ARCH` picks the processor), with `kernel-pfroute` and `kernel-libipsec`; uses the OpenSSL from `../openssl/build-macos.sh` if built, else Homebrew's | development, lab tests and the app bundle (`packaging/macos/bundle.sh`) |
| `../openssl/build-macos.sh` | builds the pinned OpenSSL 3.5 (libcrypto and the legacy module) for macOS 14 and later into `target/openssl-macos/<arch>` (`ARCH`: arm64 or x86_64) | the app bundle |
| `Dockerfile` | test image `fgipsec-engine` from that build | lab tests |

Build the test image from the repository root:

```bash
docker build -f third_party/strongswan/Dockerfile -t fgipsec-engine third_party/strongswan
```

Our plugins are compiled with warnings as errors against the configured source tree. The tarball's SHA-256 is pinned
in the `Dockerfile`; it is the checksum of the file from download.strongswan.org and equals the digest GitHub
lists for the release. The release's PGP signature has not been verified yet.

## fgattr file format

One line per attribute the gateway answered: the type as a decimal number, a space, the value in hex.
`13 c0a8b300ffffff00` is the network 192.168.179.0/24, `3 c0a8b201` the DNS server 192.168.178.1,
`25 6578616d706c652e636f6d` the DNS domain `example.com` (the name's characters; values up to 254 bytes, the other
types up to 64). The file (`<daemon>.plugins.fgattr.file`) is created with
mode 0600 and appended to; the helper removes it before each connection attempt and reads it with
`crates/strongswan/src/attrs.rs`.
