//! Registering the helper daemon with the system from inside the app bundle (ServiceManagement, macOS 13 and
//! later): the bundle carries the LaunchDaemon's property list in Contents/Library/LaunchDaemons, and the user
//! allows it once in System Settings → General → Login Items & Extensions. No installer and no password prompt
//! of our own.

use objc2_foundation::NSString;
use objc2_service_management::{SMAppService, SMAppServiceStatus};

/// The property list's file name in the bundle.
pub const PLIST: &str = "org.fgipsec.helper.plist";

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

/// Take the helper out of the system again (for an uninstall).
pub fn remove() -> Result<(), String> {
    // SAFETY: method call on a live object
    unsafe { service().unregisterAndReturnError() }
        .map_err(|e| e.localizedDescription().to_string())
}

/// Open System Settings where the user allows the helper.
pub fn open_settings() {
    // SAFETY: a class method without arguments
    unsafe { SMAppService::openSystemSettingsLoginItems() };
}
