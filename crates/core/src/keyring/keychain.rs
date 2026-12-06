// SPDX-License-Identifier: GPL-3.0-or-later
//! The macOS secret store: generic password items in the user's login keychain. One item per profile and kind,
//! found by service and account; the label is what Keychain Access shows.
//!
//! macOS ties an item to the app that made it: a signed app reads its own items without a prompt, another
//! program asking for them makes macOS ask the user. An unsigned development build counts as a new app after
//! every rebuild, so there macOS asks again.

use super::{Kind, SecretStore};
use security_framework::passwords::{
    PasswordOptions, delete_generic_password, get_generic_password, set_generic_password_options,
};

const SERVICE: &str = "FG IPsec Client";
/// errSecItemNotFound
const NOT_FOUND: i32 = -25300;
/// errSecUserCanceled: the user said no to macOS's question
const CANCELLED: i32 = -128;
/// errSecInvalidOwnerEdit: the item belongs to another program (one signed differently, such as a development
/// build), which may be allowed to read it but not to replace or delete it
const NOT_OWNER: i32 = -25244;

pub struct KeychainStore;

fn account(profile_id: &str, kind: Kind) -> String {
    format!("{profile_id}/{}", kind.attr())
}

fn explain(e: security_framework::base::Error) -> String {
    match e.code() {
        CANCELLED => "access to the keychain item was denied".into(),
        NOT_OWNER => format!(
            "the keychain item was made by another version of this app and can't be changed by this one. \
             Delete the \"{SERVICE}\" items in Keychain Access, then save again"
        ),
        _ => format!("keychain: {e}"),
    }
}

fn delete(account: &str) -> Result<(), String> {
    match delete_generic_password(SERVICE, account) {
        Ok(()) => Ok(()),
        Err(e) if e.code() == NOT_FOUND => Ok(()),
        Err(e) => Err(explain(e)),
    }
}

impl SecretStore for KeychainStore {
    fn get(&self, profile_id: &str, kind: Kind) -> Result<Option<String>, String> {
        match get_generic_password(SERVICE, &account(profile_id, kind)) {
            Ok(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| "the keychain item isn't text".into()),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(e) => Err(explain(e)),
        }
    }

    fn set(&self, profile_id: &str, kind: Kind, label: &str, secret: &str) -> Result<(), String> {
        let account = account(profile_id, kind);
        // replace instead of update: the label follows a renamed profile, and no old value stays on a failure
        // halfway that would look like the new one
        delete(&account)?;
        if secret.is_empty() {
            return Ok(());
        }
        let mut o = PasswordOptions::new_generic_password(SERVICE, &account);
        o.set_label(label);
        set_generic_password_options(secret.as_bytes(), o).map_err(explain)
    }

    fn delete_profile(&self, profile_id: &str) -> Result<(), String> {
        [Kind::Psk, Kind::Password, Kind::Ppk]
            .into_iter()
            .try_for_each(|k| delete(&account(profile_id, k)))
    }
}
