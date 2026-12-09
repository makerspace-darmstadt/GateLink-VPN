// SPDX-License-Identifier: GPL-3.0-or-later
//! The Linux secret store: the session's Secret Service.

use super::{Kind, SecretStore, Unavailable};
use secret_service::blocking::{Collection, SecretService};
use secret_service::{EncryptionType, Error};
use std::collections::HashMap;

/// The session's Secret Service (GNOME Keyring, KWallet, KeePassXC), default collection.
pub struct SecretServiceStore {
    ss: SecretService<'static>,
}

pub(super) fn attrs(profile_id: &str, kind: Option<Kind>) -> HashMap<&str, &str> {
    let mut a = HashMap::from([("application", "gatelinkvpn"), ("profile", profile_id)]);
    if let Some(k) = kind {
        a.insert("kind", k.attr());
    }
    a
}

impl SecretServiceStore {
    /// Connect and unlock the default collection; this may show the system unlock prompt.
    pub fn connect() -> Result<Self, Unavailable> {
        let ss = SecretService::connect(EncryptionType::Dh)
            .map_err(|e| Unavailable::NoService(e.to_string()))?;
        let store = Self { ss };
        store.collection().map_err(|e| match e {
            Error::Prompt | Error::PromptDisconnected | Error::Locked => Unavailable::Locked,
            Error::NoResult => Unavailable::NoDefault,
            e => Unavailable::NoService(e.to_string()),
        })?;
        Ok(store)
    }

    /// The default collection, unlocked (prompts if it was locked again since connect).
    pub(super) fn collection(&self) -> Result<Collection<'_>, Error> {
        let c = self.ss.get_default_collection()?;
        if c.is_locked()? {
            c.unlock()?;
        }
        Ok(c)
    }
}

impl SecretStore for SecretServiceStore {
    fn get(&self, profile_id: &str, kind: Kind) -> Result<Option<String>, String> {
        let run = || -> Result<Option<String>, Error> {
            let c = self.collection()?;
            let Some(item) = c
                .search_items(attrs(profile_id, Some(kind)))?
                .into_iter()
                .next()
            else {
                return Ok(None);
            };
            Ok(Some(
                String::from_utf8_lossy(&item.get_secret()?).into_owned(),
            ))
        };
        run().map_err(|e| e.to_string())
    }

    fn set(&self, profile_id: &str, kind: Kind, label: &str, secret: &str) -> Result<(), String> {
        let run = || -> Result<(), Error> {
            let c = self.collection()?;
            if secret.is_empty() {
                for item in c.search_items(attrs(profile_id, Some(kind)))? {
                    item.delete()?;
                }
            } else {
                let items = c.search_items(attrs(profile_id, Some(kind)))?;
                match items.split_first() {
                    // update in place: KWallet keeps the old label when create_item replaces an item
                    Some((item, extra)) => {
                        item.set_label(label)?;
                        item.set_secret(secret.as_bytes(), "text/plain")?;
                        for e in extra {
                            e.delete()?;
                        }
                    }
                    None => {
                        c.create_item(
                            label,
                            attrs(profile_id, Some(kind)),
                            secret.as_bytes(),
                            false,
                            "text/plain",
                        )?;
                    }
                }
            }
            Ok(())
        };
        run().map_err(|e| e.to_string())
    }

    fn delete_profile(&self, profile_id: &str) -> Result<(), String> {
        let run = || -> Result<(), Error> {
            let c = self.collection()?;
            for item in c.search_items(attrs(profile_id, None))? {
                item.delete()?;
            }
            Ok(())
        };
        run().map_err(|e| e.to_string())
    }
}
