// SPDX-License-Identifier: GPL-3.0-or-later
//! The privileged side of a connection. It reads one `BackendRequest` as a JSON line on stdin, then treats stdin as a
//! control channel ("disconnect" or EOF => teardown), and reports progress as `@@{json}` lines on stdout; other lines
//! are log output (see `gatelinkvpn_core::protocol`).
//!
//! `session` is the part every system shares, written against the engine and tunnel traits. `linux` and `macos` are
//! what each system does around it. Linux: `pkexec <app> --backend` runs it as root, it starts a private charon, and
//! once the tunnel is up it drops to the user with CAP_NET_ADMIN. macOS: a LaunchDaemon (`daemon`) takes the app's
//! connection on a socket and runs the session as its child, as root for the whole session, because removing routes
//! at the end needs root there. Windows: a service (`service`) does the same on a named pipe.

#[cfg(target_os = "macos")]
mod daemon;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod entry;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod service;
pub mod session;
#[cfg(windows)]
pub mod windows;

/// Entry point for `gatelinkvpn --backend`, run as root (Linux: via pkexec).
#[cfg(target_os = "linux")]
pub fn privileged_main() -> i32 {
    entry::privileged_main(linux::run_privileged)
}

/// Entry point for `gatelinkvpn --backend`, run as root.
#[cfg(target_os = "macos")]
pub fn privileged_main() -> i32 {
    entry::privileged_main(macos::run_privileged)
}

#[cfg(target_os = "macos")]
pub use daemon::daemon_main;

/// Entry point for `gatelinkvpn --backend`, started by the service.
#[cfg(windows)]
pub fn privileged_main() -> i32 {
    entry::privileged_main(windows::run_privileged)
}

#[cfg(windows)]
pub use service::service_main;
