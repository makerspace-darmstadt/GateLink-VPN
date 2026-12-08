// SPDX-License-Identifier: GPL-3.0-or-later
//! The Windows secret store: generic credentials in the user's Credential Manager ("Windows Credentials"). One
//! per profile and kind, found by its target name; the comment is the label the app gives it.
//!
//! Windows encrypts them for the user's account. Any program the user runs can read them, as with every
//! credential in Credential Manager.

use super::{Kind, SecretStore};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, GetLastError};
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};

const SERVICE: &str = "FG IPsec Client";
/// What Windows takes as one credential's secret (CRED_MAX_CREDENTIAL_BLOB_SIZE).
const MAX: usize = 5 * 512;
/// A longer secret (a certificate with its key) goes into this many credentials at most: the first under the
/// plain name, the next under `<name>/1`, and so on. A part that is `MAX` long says another one follows.
const PARTS: usize = 8;

pub struct CredentialStore;

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn target(profile_id: &str, kind: Kind, part: usize) -> Vec<u16> {
    let name = format!("{SERVICE}/{profile_id}/{}", kind.attr());
    match part {
        0 => wide(&name),
        n => wide(&format!("{name}/{n}")),
    }
}

fn last(what: &str) -> String {
    // SAFETY: no preconditions
    format!("Credential Manager: {what}: Windows error {}", unsafe {
        GetLastError()
    })
}

fn delete(target: &[u16]) -> Result<(), String> {
    // SAFETY: a NUL-terminated name
    if unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) } != 0 {
        return Ok(());
    }
    // SAFETY: no preconditions
    match unsafe { GetLastError() } {
        ERROR_NOT_FOUND => Ok(()),
        _ => Err(last("deleting")),
    }
}

/// One credential's secret; None when there is no such credential.
fn read(target: &[u16]) -> Result<Option<Vec<u8>>, String> {
    let mut cred: *mut CREDENTIALW = std::ptr::null_mut();
    // SAFETY: a NUL-terminated name and a valid out-pointer; the result is freed below
    if unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred) } == 0 {
        // SAFETY: no preconditions
        return match unsafe { GetLastError() } {
            ERROR_NOT_FOUND => Ok(None),
            _ => Err(last("reading")),
        };
    }
    // SAFETY: Windows returned a credential whose blob is `CredentialBlobSize` bytes; copied before the free
    let bytes = unsafe {
        let c = &*cred;
        let b = if c.CredentialBlob.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize).to_vec()
        };
        CredFree(cred.cast());
        b
    };
    Ok(Some(bytes))
}

fn write(target: &mut [u16], label: &str, secret: &[u8]) -> Result<(), String> {
    let mut comment = wide(label);
    let mut user = wide(SERVICE);
    // SAFETY: plain data, all zero is valid
    let mut c: CREDENTIALW = unsafe { std::mem::zeroed() };
    c.Type = CRED_TYPE_GENERIC;
    c.TargetName = target.as_mut_ptr();
    c.Comment = comment.as_mut_ptr();
    c.UserName = user.as_mut_ptr();
    c.CredentialBlobSize = secret.len() as u32;
    c.CredentialBlob = secret.as_ptr().cast_mut();
    // on this PC only: not carried to other PCs with a roaming profile
    c.Persist = CRED_PERSIST_LOCAL_MACHINE;
    // SAFETY: every pointer in the structure outlives the call; Windows copies and doesn't write to them
    if unsafe { CredWriteW(&c, 0) } == 0 {
        return Err(last("saving"));
    }
    Ok(())
}

fn delete_all(profile_id: &str, kind: Kind) -> Result<(), String> {
    (0..PARTS).try_for_each(|part| delete(&target(profile_id, kind, part)))
}

impl SecretStore for CredentialStore {
    fn get(&self, profile_id: &str, kind: Kind) -> Result<Option<String>, String> {
        let mut bytes = Vec::new();
        for part in 0..PARTS {
            match read(&target(profile_id, kind, part))? {
                None if part == 0 => return Ok(None),
                None => break,
                Some(b) => {
                    let full = b.len() == MAX;
                    bytes.extend(b);
                    if !full {
                        break;
                    }
                }
            }
        }
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| "the credential isn't text".into())
    }

    fn set(&self, profile_id: &str, kind: Kind, label: &str, secret: &str) -> Result<(), String> {
        if secret.len() > MAX * PARTS {
            return Err(format!(
                "Credential Manager takes {} bytes at most, this has {}",
                MAX * PARTS,
                secret.len()
            ));
        }
        // replace: no part of an older, longer secret stays behind
        delete_all(profile_id, kind)?;
        for (part, chunk) in secret.as_bytes().chunks(MAX).enumerate() {
            write(&mut target(profile_id, kind, part), label, chunk)?;
        }
        Ok(())
    }

    fn delete_profile(&self, profile_id: &str) -> Result<(), String> {
        Kind::ALL
            .into_iter()
            .try_for_each(|k| delete_all(profile_id, k))
    }
}
