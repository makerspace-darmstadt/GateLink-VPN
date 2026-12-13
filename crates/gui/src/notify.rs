// SPDX-License-Identifier: GPL-3.0-or-later
//! Notifications of the system: "connected", "disconnected", "connection lost". Sent from the session's own
//! thread, so they come even when the window isn't being drawn (minimized, on another desktop), and only while
//! the window isn't in front: there the same is on screen already.

use gatelinkvpn_core::diag;
use gatelinkvpn_core::protocol::BackendEvent;
use gatelinkvpn_core::session::Event;
use std::sync::atomic::{AtomicBool, Ordering};

/// The app's identity to the notification service: the bundle id on macOS, the id the installer registers on
/// Windows (packaging/windows/gatelinkvpn.wxs).
#[cfg(any(target_os = "macos", windows))]
const APP_ID: &str = "de.makerspace-darmstadt.gatelinkvpn";

/// What one connection attempt has to say.
pub struct Notifier {
    /// the connection's name
    name: String,
    enabled: bool,
    connected: AtomicBool,
    /// an error was reported: the end that follows it isn't news
    failed: AtomicBool,
}

impl Notifier {
    pub fn new(name: String, enabled: bool) -> Self {
        Self {
            name,
            enabled,
            connected: AtomicBool::new(false),
            failed: AtomicBool::new(false),
        }
    }

    /// The notification for `ev`, as (title, text). Keeps track of where the connection is.
    pub fn notice(&self, ev: &Event) -> Option<(String, String)> {
        let failure = |message: &str| {
            if self.failed.swap(true, Ordering::SeqCst) {
                return None;
            }
            let title = if self.connected.swap(false, Ordering::SeqCst) {
                "Connection lost"
            } else {
                "Couldn't connect"
            };
            let why = diag::Diag::parse(message).map_or_else(
                || message.lines().next().unwrap_or_default().to_owned(),
                |d| d.headline,
            );
            Some((
                title.to_owned(),
                format!("{}: {}", self.name, diag::sentence(&why)),
            ))
        };
        match ev {
            Event::Backend(BackendEvent::Connected) => {
                self.connected.store(true, Ordering::SeqCst);
                Some(("Connected".to_owned(), self.name.clone()))
            }
            Event::Error(e) => failure(&e.to_string()),
            Event::Backend(BackendEvent::Error { message }) => failure(message),
            Event::Finished => {
                let was_up = self.connected.swap(false, Ordering::SeqCst);
                (was_up && !self.failed.load(Ordering::SeqCst))
                    .then(|| ("Disconnected".to_owned(), self.name.clone()))
            }
            _ => None,
        }
    }

    /// Follow `ev`, and tell the user unless the window is in front (`focused`) or they turned this off.
    pub fn on(&self, ev: &Event, focused: bool) {
        if let Some((title, text)) = self.notice(ev)
            && self.enabled
            && !focused
        {
            show(title, text);
        }
    }
}

/// Hand a notification to the system. Never waits and never fails loudly: a system without a notification
/// service just shows none.
pub(crate) fn show(title: String, text: String) {
    std::thread::spawn(move || {
        let mut n = notify_rust::Notification::new();
        n.summary(&title).body(&text);
        #[cfg(all(unix, not(target_os = "macos")))]
        n.appname("GateLink VPN").icon("gatelinkvpn");
        #[cfg(windows)]
        n.app_id(APP_ID);
        #[cfg(target_os = "macos")]
        {
            // once per process; outside the app bundle there is nothing to name, and the system's default stays
            static NAMED: std::sync::Once = std::sync::Once::new();
            NAMED.call_once(|| {
                let _ = notify_rust::set_application(APP_ID);
            });
        }
        if let Err(e) = n.show() {
            log::warn!("notification not shown: {e}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n() -> Notifier {
        Notifier::new("Office".into(), true)
    }

    #[test]
    fn coming_up_and_going_down_are_told_once_each() {
        let n = n();
        assert_eq!(n.notice(&Event::Elevating), None);
        assert_eq!(
            n.notice(&Event::Backend(BackendEvent::Connected)),
            Some(("Connected".into(), "Office".into()))
        );
        assert_eq!(
            n.notice(&Event::Finished),
            Some(("Disconnected".into(), "Office".into()))
        );
        assert_eq!(n.notice(&Event::Finished), None);
    }

    #[test]
    fn an_attempt_that_never_came_up_ends_silently_unless_it_failed() {
        assert_eq!(n().notice(&Event::Finished), None, "cancelled");
        let n = n();
        let e = "error: the gateway didn't answer\n  note: n\n  help: h";
        assert_eq!(
            n.notice(&Event::Error(e.to_owned().into())),
            Some((
                "Couldn't connect".into(),
                "Office: The gateway didn't answer.".into()
            ))
        );
        assert_eq!(
            n.notice(&Event::Error("more".to_owned().into())),
            None,
            "one is enough"
        );
        assert_eq!(n.notice(&Event::Finished), None);
    }

    #[test]
    fn an_error_while_up_is_a_lost_connection() {
        let n = n();
        n.notice(&Event::Backend(BackendEvent::Connected));
        let lost = n.notice(&Event::Backend(BackendEvent::Error {
            message: "the gateway stopped answering".into(),
        }));
        assert_eq!(
            lost,
            Some((
                "Connection lost".into(),
                "Office: The gateway stopped answering.".into()
            ))
        );
        assert_eq!(n.notice(&Event::Finished), None, "said already");
    }
}
