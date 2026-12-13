// SPDX-License-Identifier: GPL-3.0-or-later
//! The portable part of the client: checked settings types (`net`), profiles (`config`), secrets (`keyring`), the
//! SAML login (`saml`, `tls`), the certificate to sign in with (`clientcert`), the GUI ↔ helper contract
//! (`protocol`), the unprivileged side of a connection (`session`), the seams the per-system crates fill in
//! (`engine`) and the look for a newer version (`update`).

pub mod clientcert;
pub mod config;
pub mod diag;
pub mod engine;
pub mod keyring;
pub mod net;
pub mod protocol;
pub mod saml;
pub mod session;
pub mod tls;
pub mod update;

/// rustc-style message: `<level>: <headline>` plus a `note` (the cause) and a `help` (what now) line.
pub fn diag(level: &str, headline: &str, note: &str, help: &str) -> String {
    diag::Diag::new(level, headline, note, help).to_string()
}
