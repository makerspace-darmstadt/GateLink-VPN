// SPDX-License-Identifier: GPL-3.0-or-later
//! Traffic counters of a network interface, for the app's "Bytes Received / Sent". Any user may read them.

use std::ffi::CString;

/// Bytes received and sent on `ifname` since it exists, or None if there is no such interface.
pub fn bytes(ifname: &str) -> Option<(u64, u64)> {
    let name = CString::new(ifname).ok()?;
    // SAFETY: a NUL-terminated name
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return None;
    }
    // the interface list in its second form, which has 64-bit counters, for this interface only
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        0,
        libc::NET_RT_IFLIST2,
        index as libc::c_int,
    ];
    let mut len = 0usize;
    // SAFETY: a valid name of six numbers; no buffer: asks for the size
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    // SAFETY: a buffer of `len` bytes; the kernel writes at most that and sets `len` to what it wrote
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    let buf = &buf[..len.min(buf.len())];
    let mut at = 0;
    // a row of messages, each starting with its length and type
    while at + std::mem::size_of::<libc::if_msghdr>() <= buf.len() {
        // SAFETY: that many bytes are there; read unaligned, as plain data
        let head: libc::if_msghdr = unsafe { std::ptr::read_unaligned(buf[at..].as_ptr().cast()) };
        let size = usize::from(head.ifm_msglen);
        if size == 0 {
            break;
        }
        if i32::from(head.ifm_type) == libc::RTM_IFINFO2
            && at + std::mem::size_of::<libc::if_msghdr2>() <= buf.len()
        {
            // SAFETY: as above, for the longer form this type of message has
            let m: libc::if_msghdr2 =
                unsafe { std::ptr::read_unaligned(buf[at..].as_ptr().cast()) };
            if u32::from(m.ifm_index) == index {
                return Some((m.ifm_data.ifi_ibytes, m.ifm_data.ifi_obytes));
            }
        }
        at += size;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_loopback_interface_has_counters_and_a_missing_one_has_none() {
        assert!(bytes("lo0").is_some());
        assert_eq!(bytes("nosuchif99"), None);
        assert_eq!(bytes("bad\0name"), None);
    }
}
