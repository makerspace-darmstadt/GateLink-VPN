// SPDX-License-Identifier: GPL-3.0-or-later
//! What the helper does on Windows around the engine: strongSwan's charon does ESP itself on a Wintun adapter
//! it creates and puts the virtual address on it; this crate adds the routes (`route`), the DNS rules (`dns`)
//! and the quick refusal of blocked IPv6 (`block`), and ties them to the session (`tunnel`). `pipe` is the channel between the app and the service, `launcher`
//! the app's side of it.
#![cfg(windows)]

pub mod block;
pub mod dns;
pub mod launcher;
pub mod pipe;
pub mod route;
pub mod stats;
pub mod tunnel;
