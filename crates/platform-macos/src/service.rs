// SPDX-License-Identifier: GPL-3.0-or-later
//! Registering the helper daemon with the system from inside the app bundle (ServiceManagement, macOS 13 and
//! later): the bundle carries the LaunchDaemon's property list in Contents/Library/LaunchDaemons, and the user
//! allows it once in System Settings → General → Login Items & Extensions. No installer and no password prompt
//! of our own.

use objc2_foundation::{NSFileManager, NSString, NSURL};
use objc2_service_management::{SMAppService, SMAppServiceStatus};

/// The property list's file name in the bundle.
pub const PLIST: &str = "de.makerspace-darmstadt.gatelinkvpn.helper.plist";

/// Where the helper stands with the system.
#[derive(Debug, PartialEq)]
pub enum State {
    Enabled,
    /// registered; the user has to allow it in System Settings
    NeedsApproval,
    /// not registered, or this program isn't running from an app bundle that carries the helper
    Missing(String),
}

fn service() -> objc2::rc::Retained<SMAppService> {
    // SAFETY: a plain class method that takes a string and returns a new object
    unsafe { SMAppService::daemonServiceWithPlistName(&NSString::from_str(PLIST)) }
}

/// Whether this program runs from an app bundle that carries the helper's property list.
pub fn bundled() -> bool {
    std::env::current_exe().is_ok_and(|exe| {
        exe.parent()
            .and_then(|macos| macos.parent())
            .is_some_and(|contents| contents.join("Library/LaunchDaemons").join(PLIST).is_file())
    })
}

/// Register the helper if it isn't, and say where it stands. Safe to call again.
pub fn ensure() -> State {
    if !bundled() {
        return State::Missing(
            "this copy of the app isn't an app bundle with the helper inside".into(),
        );
    }
    let s = service();
    // SAFETY: property read on a live object
    let mut status = unsafe { s.status() };
    if status != SMAppServiceStatus::Enabled && status != SMAppServiceStatus::RequiresApproval {
        // SAFETY: method call on a live object; the error, if any, is an owned NSError
        if let Err(e) = unsafe { s.registerAndReturnError() } {
            // registering a helper that needs approval reports an error and leaves it in that state
            // SAFETY: as above
            status = unsafe { s.status() };
            if status != SMAppServiceStatus::RequiresApproval {
                return State::Missing(e.localizedDescription().to_string());
            }
        } else {
            // SAFETY: as above
            status = unsafe { s.status() };
        }
    }
    if status == SMAppServiceStatus::Enabled {
        State::Enabled
    } else if status == SMAppServiceStatus::RequiresApproval {
        State::NeedsApproval
    } else {
        State::Missing("the system didn't accept the helper".into())
    }
}

/// Whether the helper is registered and still waits for the user to allow it. Registers nothing.
pub fn approval_pending() -> bool {
    // SAFETY: property read on a live object
    bundled() && unsafe { service().status() } == SMAppServiceStatus::RequiresApproval
}

/// Register the helper anew: for one that macOS reports as enabled and that can't be reached. Seen with a socket
/// file that something else left in the helper's place, and reported after the app bundle was replaced by
/// another version; `ensure` alone leaves such a helper as it is.
///
/// macOS refuses a registration right after it removed one ("Job is not allowed to bootstrap", for longer than
/// two seconds on macOS 27; a later one is accepted at once), so this tries for a while. `Missing` after that
/// can mean "not yet".
pub fn reregister() -> State {
    // SAFETY: method call on a live object. A failure here shows in the registration that follows
    let _ = unsafe { service().unregisterAndReturnError() };
    let t0 = std::time::Instant::now();
    loop {
        match ensure() {
            State::Missing(_) if t0.elapsed() < std::time::Duration::from_secs(10) => {
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            state => return state,
        }
    }
}

/// Take the helper out of the system again (for an uninstall).
pub fn remove() -> Result<(), String> {
    // SAFETY: method call on a live object
    unsafe { service().unregisterAndReturnError() }
        .map_err(|e| e.localizedDescription().to_string())
}

/// The app bundle `exe` is the program of (`<bundle>/Contents/MacOS/<program>`).
fn bundle_of(exe: &std::path::Path) -> Option<&std::path::Path> {
    exe.parent()?.parent()?.parent()
}

/// Move the app bundle this program runs from to the user's Trash (the last step of an uninstall).
pub fn trash_app() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let bundle = bundle_of(&exe)
        .and_then(|b| b.to_str())
        .ok_or("the app's place isn't known")?;
    let url = NSURL::fileURLWithPath(&NSString::from_str(bundle));
    NSFileManager::defaultManager()
        .trashItemAtURL_resultingItemURL_error(&url, None)
        .map_err(|e| e.localizedDescription().to_string())
}

/// Whether the program file `exe` is in a Trash folder: the user's (`~/.Trash`) or another volume's
/// (`/Volumes/<name>/.Trashes/<uid>`).
pub fn in_trash(exe: &std::path::Path) -> bool {
    exe.components()
        .any(|c| matches!(c.as_os_str().to_str(), Some(".Trash" | ".Trashes")))
}

/// Open System Settings where the user allows the helper.
pub fn open_settings() {
    // SAFETY: a class method without arguments
    unsafe { SMAppService::openSystemSettingsLoginItems() };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn an_app_in_a_trash_folder_is_recognised() {
        for p in [
            "/Users/a/.Trash/GateLink VPN.app/Contents/MacOS/gatelinkvpn",
            "/Volumes/Data/.Trashes/501/GateLink VPN.app/Contents/MacOS/gatelinkvpn",
        ] {
            assert!(in_trash(Path::new(p)), "{p}");
        }
        for p in [
            "/Applications/GateLink VPN.app/Contents/MacOS/gatelinkvpn",
            "/Users/a/Trash/GateLink VPN.app/Contents/MacOS/gatelinkvpn",
        ] {
            assert!(!in_trash(Path::new(p)), "{p}");
        }
        assert_eq!(
            bundle_of(Path::new("/Applications/X.app/Contents/MacOS/gatelinkvpn")),
            Some(Path::new("/Applications/X.app"))
        );
    }
}
