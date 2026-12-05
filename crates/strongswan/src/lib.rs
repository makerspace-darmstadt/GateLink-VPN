//! The strongSwan engine: a private charon for one session (`charon`), driven over its VICI socket (`vici`).
//! `StrongswanEngine` is what the helper uses. Linux and macOS; Windows gets its own charon lifecycle.

pub mod attrs;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod charon;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod engine;
#[cfg(unix)]
pub mod vici;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use engine::StrongswanEngine;
