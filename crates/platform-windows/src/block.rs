// SPDX-License-Identifier: GPL-3.0-or-later
//! Refusing IPv6 at once while it is blocked. The block itself is two routes that send all IPv6 into the Wintun
//! adapter, where nothing carries it (tunnel.rs); alone they make a program wait for its connect timeout. A
//! filter in the Windows Filtering Platform refuses every IPv6 connection that would leave through the adapter,
//! so the program gets an error immediately and can go on with IPv4. The filter lives in a dynamic session:
//! Windows removes it when the session is closed or this process ends, so there is nothing to clean up after a
//! crash.

use crate::route::Luid;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_MATCH_EQUAL, FWP_UINT64, FWPM_CONDITION_IP_LOCAL_INTERFACE,
    FWPM_FILTER_CONDITION0, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

/// The filter while it exists; dropping it removes the filter.
pub struct Refuse6 {
    engine: HANDLE,
}

// SAFETY: the handle is a session with the filter engine, usable from any thread
unsafe impl Send for Refuse6 {}

impl Refuse6 {
    /// Refuse every IPv6 connection whose way out is the adapter `luid`.
    pub fn set(luid: Luid) -> Result<Refuse6, String> {
        // SAFETY: plain data, all zero is valid
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        let mut name: Vec<u16> = "FG IPsec Client: IPv6 is blocked while the VPN is up\0"
            .encode_utf16()
            .collect();
        session.displayData.name = name.as_mut_ptr();
        let mut engine: HANDLE = std::ptr::null_mut();
        // SAFETY: the local engine, a valid session and out-pointer; the handle is closed in `drop`
        let rc = unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_DEFAULT as u32,
                std::ptr::null(),
                &session,
                &mut engine,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("opening the filter engine: Windows error {rc:#x}"));
        }
        // from here on dropping `refuse` closes the session
        let refuse = Refuse6 { engine };
        let mut adapter = luid.value();
        // SAFETY: plain data, all zero is valid
        let mut condition: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        condition.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
        condition.matchType = FWP_MATCH_EQUAL;
        condition.conditionValue.r#type = FWP_UINT64;
        condition.conditionValue.Anonymous.uint64 = &mut adapter;
        // SAFETY: plain data, all zero is valid: the default sublayer and a weight Windows chooses
        let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        filter.displayData.name = name.as_mut_ptr();
        filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
        filter.action.r#type = FWP_ACTION_BLOCK;
        filter.numFilterConditions = 1;
        filter.filterCondition = &mut condition;
        // SAFETY: an open engine and a filter whose pointers (name, condition, adapter) live until the call returns
        let rc = unsafe {
            FwpmFilterAdd0(
                refuse.engine,
                &filter,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("adding the filter: Windows error {rc:#x}"));
        }
        Ok(refuse)
    }
}

impl Drop for Refuse6 {
    fn drop(&mut self) {
        // SAFETY: our handle, closed once; the dynamic session takes its filter along
        unsafe { FwpmEngineClose0(self.engine) };
    }
}
