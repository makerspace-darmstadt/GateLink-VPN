//! What the helper does on Windows around the engine: strongSwan's charon does ESP itself on a Wintun adapter
//! it creates and puts the virtual address on it; this crate adds the routes (`route`), the DNS rules (`dns`)
//! and ties both to the session (`tunnel`).
#![cfg(windows)]

pub mod dns;
pub mod route;
pub mod tunnel;
