// SPDX-License-Identifier: GPL-3.0-or-later
//! macOS plumbing. In the privileged helper: address, routes and the IPv6 block on the utun device the engine does
//! ESP on (`tunnel`, `route`), the VPN's DNS servers (`dns`), and who may talk to the helper (`peer`). In the app:
//! how it reaches the helper (`launcher`).
#![cfg(target_os = "macos")]

pub mod dns;
pub mod launcher;
pub mod peer;
pub mod route;
pub mod service;
pub mod stats;
pub mod tunnel;
