// SPDX-License-Identifier: GPL-3.0-or-later
//! Traffic counters of the engine's Wintun adapter, for the app's "Bytes Received / Sent". Any user may read
//! them.

use crate::route;
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};

/// Bytes received and sent on the adapter since it exists (it is new with every connection), or None while
/// there is none.
pub fn bytes() -> Option<(u64, u64)> {
    let luid = route::adapter()?;
    // SAFETY: plain data, all zero is valid
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceLuid = luid.raw();
    // SAFETY: a row with the adapter set
    if unsafe { GetIfEntry2(&mut row) } != NO_ERROR {
        return None;
    }
    Some((row.InOctets, row.OutOctets))
}
