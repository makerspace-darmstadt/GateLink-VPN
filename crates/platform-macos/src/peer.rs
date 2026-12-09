// SPDX-License-Identifier: GPL-3.0-or-later
//! Who is on the other end of the helper's socket. The daemon runs as root and takes requests from a socket any
//! local process can open, so before it does anything it checks the peer: it must run as the user logged in at
//! the console, and in a release build it must be this app, signed by the same team (checked by the system from
//! the peer's audit token, which can't be reused by another process the way a pid can).

use core_foundation::base::TCFType;
use core_foundation::data::CFData;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::string::{CFString, CFStringRef};
use std::ffi::c_void;
use std::os::fd::RawFd;
use std::os::unix::fs::MetadataExt;

/// The socket the daemon listens on. Outside the run directory, which only root may enter.
pub const SOCKET: &str = "/var/run/gatelinkvpn.sock";
/// The app's code signing identifier.
pub const APP_ID: &str = "de.makerspace-darmstadt.gatelinkvpn";
/// The Apple developer team that signs release builds; unset in development builds, which then check the user
/// only and say so in the log.
pub const TEAM_ID: Option<&str> = option_env!("GATELINKVPN_TEAM_ID");

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecGuestAttributeAudit: CFStringRef;
    fn SecCodeCopyGuestWithAttributes(
        host: *const c_void,
        attributes: CFDictionaryRef,
        flags: u32,
        guest: *mut *const c_void,
    ) -> i32;
    fn SecRequirementCreateWithString(
        text: CFStringRef,
        flags: u32,
        requirement: *mut *const c_void,
    ) -> i32;
    fn SecCodeCheckValidity(code: *const c_void, flags: u32, requirement: *const c_void) -> i32;
}

unsafe extern "C" {
    fn CFRelease(cf: *const c_void);
}

/// The user id of the process at the other end of the unix socket `fd`.
pub fn uid(fd: RawFd) -> Result<u32, String> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: getpeereid writes the two ids through valid pointers; the result is checked
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(format!(
            "peer of the socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(uid)
}

/// The user logged in at the console: the owner of /dev/console (root when nobody is).
pub fn console_uid() -> Result<u32, String> {
    std::fs::metadata("/dev/console")
        .map(|m| m.uid())
        .map_err(|e| format!("/dev/console: {e}"))
}

/// The peer's audit token: identifies the process itself, not a pid that could belong to another one by now.
fn audit_token(fd: RawFd) -> Result<[u8; 32], String> {
    let mut token = [0u8; 32];
    let mut len = token.len() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into our buffer; result and length are checked
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            token.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if r != 0 || len as usize != token.len() {
        return Err(format!("peer token: {}", std::io::Error::last_os_error()));
    }
    Ok(token)
}

/// What the peer's code signature must satisfy: Apple's Developer ID chain, our team, our identifier.
/// `team` is checked to be a team id, so nothing else can get into the requirement text.
fn requirement(team: &str) -> Result<String, String> {
    if team.len() != 10
        || !team
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Err("the team id this build was made with is malformed".into());
    }
    Ok(format!(
        "anchor apple generic and identifier \"{APP_ID}\" and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
         and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"{team}\""
    ))
}

/// Whether the process behind `token` is validly signed and satisfies `requirement`.
fn signed_by(token: &[u8; 32], requirement: &str) -> Result<(), String> {
    let data = CFData::from_buffer(token);
    // SAFETY: the constant is a valid CFString owned by the Security framework
    let key = unsafe { CFString::wrap_under_get_rule(kSecGuestAttributeAudit) };
    let attrs = CFDictionary::from_CFType_pairs(&[(key, data)]);
    let text = CFString::new(requirement);
    let (mut code, mut req) = (std::ptr::null(), std::ptr::null());
    // SAFETY: valid CF objects in, out-pointers to our locals; every result is checked and every object that was
    // returned is released once
    unsafe {
        let mut status = SecCodeCopyGuestWithAttributes(
            std::ptr::null(),
            attrs.as_concrete_TypeRef(),
            0,
            &mut code,
        );
        if status == 0 {
            status = SecRequirementCreateWithString(text.as_concrete_TypeRef(), 0, &mut req);
        }
        if status == 0 {
            status = SecCodeCheckValidity(code, 0, req);
        }
        if !code.is_null() {
            CFRelease(code);
        }
        if !req.is_null() {
            CFRelease(req);
        }
        if status == 0 {
            Ok(())
        } else {
            Err(format!("code signature check failed (status {status})"))
        }
    }
}

/// Check the client on `fd` for the daemon. Ok carries a note for the log.
pub fn check_client(fd: RawFd, team: Option<&str>) -> Result<String, String> {
    let (peer, console) = (uid(fd)?, console_uid()?);
    if peer != console {
        return Err(format!(
            "user {peer} isn't the user logged in at this Mac ({console})"
        ));
    }
    match team {
        Some(team) => {
            signed_by(&audit_token(fd)?, &requirement(team)?)
                .map_err(|e| format!("the caller isn't this app: {e}"))?;
            Ok(format!("request from user {peer}, app signature checked"))
        }
        None => Ok(format!(
            "request from user {peer}; development build: the caller's signature is NOT checked"
        )),
    }
}

/// Check the daemon on `fd` for the app: only root's process gets the request with its secrets.
pub fn check_daemon(fd: RawFd) -> Result<(), String> {
    match uid(fd)? {
        0 => Ok(()),
        u => Err(format!(
            "the helper socket belongs to user {u}, not to the system; not sending anything to it"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn the_peer_of_a_socket_pair_is_this_user() {
        let (a, _b) = UnixStream::pair().unwrap();
        // SAFETY: getuid has no preconditions
        assert_eq!(uid(a.as_raw_fd()), Ok(unsafe { libc::getuid() }));
        assert!(
            check_daemon(a.as_raw_fd()).is_err(),
            "tests don't run as root"
        );
    }

    #[test]
    fn a_development_build_checks_the_user_and_says_what_it_skips() {
        let (a, _b) = UnixStream::pair().unwrap();
        // on a build machine nobody may be at the console: then the check must refuse, not pass
        // SAFETY: getuid has no preconditions
        let at_console = console_uid() == Ok(unsafe { libc::getuid() });
        match check_client(a.as_raw_fd(), None) {
            Ok(note) => assert!(at_console && note.contains("NOT checked"), "{note}"),
            Err(e) => assert!(!at_console, "{e}"),
        }
    }

    #[test]
    fn a_process_not_signed_by_the_team_is_refused() {
        // this test binary: signed ad hoc by the linker at most
        let (a, _b) = UnixStream::pair().unwrap();
        let token = audit_token(a.as_raw_fd()).unwrap();
        let e = signed_by(&token, &requirement("ABCDE12345").unwrap()).unwrap_err();
        assert!(e.contains("signature"), "{e}");
    }

    #[test]
    fn only_a_team_id_gets_into_the_requirement() {
        assert!(
            requirement("ABCDE12345")
                .unwrap()
                .contains("subject.OU] = \"ABCDE12345\"")
        );
        for bad in [
            "",
            "abcde12345",
            "ABCDE1234",
            "ABCDE12345\" or anchor apple",
            "ABCDE1234\"",
        ] {
            assert!(requirement(bad).is_err(), "{bad}");
        }
    }
}
