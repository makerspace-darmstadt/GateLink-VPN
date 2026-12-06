// SPDX-License-Identifier: GPL-3.0-or-later
//! The strongSwan engine: a private charon for one session (`charon`), driven over its VICI socket (`vici`).
//! `StrongswanEngine` is what the helper uses, on Linux, macOS and Windows.

pub mod attrs;
pub mod charon;
mod engine;
pub mod vici;
#[cfg(windows)]
pub mod winsys;

pub use engine::StrongswanEngine;
