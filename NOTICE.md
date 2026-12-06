# Licence and notices

FG IPsec Client
Copyright (C) 2026 Daniel Herrmann

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General
Public License as published by the Free Software Foundation, either version 3 of the License, or (at your
option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the
implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License
in the file `LICENSE` for more details.

## Where the code comes from

FG IPsec Client is derived from Archway VPN (https://github.com/TeaDrinkingProgrammer/archway-vpn), Copyright (c) 2026 Stijn van Houwelingen and Wilco van Beijnum,
which is offered under the MIT licence or the Apache License 2.0. It is used here under the MIT licence; that
notice and its terms are in `LICENSES/Archway-MIT.txt` and apply to the parts taken from Archway VPN.

## Code for strongSwan

The files under `third_party/strongswan/` (two plugins, two patches, the Wintun device for Windows and the
build changes) are compiled into strongSwan. They are licensed under the GNU General Public License version 2
or (at your option) any later version, like strongSwan itself, so they can be offered to that project.

## What the packages contain besides this program

| Part | Licence | Source |
|---|---|---|
| strongSwan 6.1.0, with the changes above | GPL-2.0-or-later | https://download.strongswan.org/ and `third_party/strongswan/` |
| OpenSSL 3.5 (macOS and Windows packages) | Apache-2.0 | https://github.com/openssl/openssl/releases |
| Wintun (Windows package, unmodified `wintun.dll`) | WireGuard LLC's licence for prebuilt binaries | https://www.wintun.net/ |
| IBM Plex Sans and Mono, Noto Emoji | SIL Open Font License 1.1 | `crates/gui/assets/fonts/` |
| Lucide icons | ISC | `crates/gui/assets/fonts/` |
| Rust libraries | MIT, Apache-2.0, BSD, ISC, Zlib, Unicode and similar | `THIRD-PARTY-NOTICES.txt` lists each with its licence and notices |

strongSwan together with OpenSSL is distributed under the GNU General Public License version 3 or later. The
licence texts of these parts are in every package, next to this file.

## Source code

Every release is published with its sources next to the packages: `fgipsec-<version>-source.tar.gz` (this
program, the changes to strongSwan and the scripts that build the packages, `packaging/` and `third_party/`),
and the strongSwan and OpenSSL releases it was built from. The Rust libraries are named with version and
checksum in `Cargo.lock` in that archive.
