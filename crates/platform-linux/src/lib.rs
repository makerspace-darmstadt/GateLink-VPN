// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux plumbing: the xfrm interface, routes and DNS routing (`tunnel`, `netlink`, `resolved`), cleanup if the
//! helper dies (`systemd`), the privilege drop (`privdrop`) and the way the app starts the helper (`launcher`).
#![cfg(target_os = "linux")]

pub mod launcher;
pub mod netlink;
pub mod privdrop;
pub mod resolved;
pub mod stats;
pub mod systemd;
pub mod tunnel;
