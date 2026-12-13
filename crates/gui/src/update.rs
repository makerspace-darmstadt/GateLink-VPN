// SPDX-License-Identifier: GPL-3.0-or-later
//! The look for a newer version, on a thread of its own: once when the app starts and then every few hours while
//! it runs, so the window never waits for the network. What it finds is kept here for the window to show, and
//! told as a notification of the system while the window isn't in front. Nothing is downloaded or installed (see
//! `gatelinkvpn_core::update`).

use crate::notify;
use eframe::egui;
use gatelinkvpn_core::update::{self, Release};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Between two looks. A release is no emergency, and an app left running for days still hears of it the same day.
const EVERY: Duration = Duration::from_secs(6 * 60 * 60);

/// How the last look went.
#[derive(Clone, Debug, PartialEq)]
pub enum Status {
    /// none yet
    Unknown,
    Checking,
    /// this is the latest version
    Latest,
    Available(Release),
    /// why GitHub couldn't be asked
    Failed(String),
}

#[derive(Default)]
struct Found {
    checking: bool,
    /// the newer release, once one was seen; a later look that fails doesn't take it back
    release: Option<Release>,
    /// the last look's failure
    error: Option<String>,
    /// a look has come back
    looked: bool,
}

struct Shared {
    /// the setting "check for new versions"
    enabled: AtomicBool,
    /// the setting "notifications"
    notify: AtomicBool,
    found: Mutex<Found>,
}

impl Shared {
    fn found(&self) -> std::sync::MutexGuard<'_, Found> {
        self.found.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The thread that looks, and what it found.
pub struct Updates {
    shared: Arc<Shared>,
    /// wakes the thread before its time; `true`: look even though the setting is off (Check Now)
    wake: Sender<bool>,
}

impl Updates {
    /// Start looking: now, if `enabled`, and every few hours from then on.
    pub fn start(ctx: &egui::Context, enabled: bool, notify: bool) -> Self {
        Self::start_with(ctx, enabled, notify, EVERY, update::check)
    }

    fn start_with(
        ctx: &egui::Context,
        enabled: bool,
        notify: bool,
        every: Duration,
        check: impl Fn() -> Result<Option<Release>, String> + Send + 'static,
    ) -> Self {
        let shared = Arc::new(Shared {
            enabled: AtomicBool::new(enabled),
            notify: AtomicBool::new(notify),
            found: Mutex::default(),
        });
        let (wake, woken) = channel();
        let (theirs, ctx) = (shared.clone(), ctx.clone());
        // without the thread there are no update notices; the app works as before
        if let Err(e) = std::thread::Builder::new()
            .name("updates".into())
            .spawn(move || run(&theirs, &woken, &ctx, every, check))
        {
            log::warn!("the update check couldn't be started: {e}");
        }
        Self { shared, wake }
    }

    /// For tests of the window: a look that has come back with `release`, and no thread.
    #[cfg(test)]
    pub(crate) fn found(release: Option<Release>) -> Self {
        let found = Found {
            release,
            looked: true,
            ..Found::default()
        };
        Self {
            shared: Arc::new(Shared {
                enabled: AtomicBool::new(true),
                notify: AtomicBool::new(false),
                found: Mutex::new(found),
            }),
            wake: channel().0,
        }
    }

    /// Follow the settings. Switching the check on looks right away.
    pub fn set(&self, enabled: bool, notify: bool) {
        self.shared.notify.store(notify, Ordering::SeqCst);
        if enabled && !self.shared.enabled.swap(enabled, Ordering::SeqCst) {
            let _ = self.wake.send(false);
        }
        self.shared.enabled.store(enabled, Ordering::SeqCst);
    }

    /// Check Now button.
    pub fn check_now(&self) {
        let _ = self.wake.send(true);
    }

    /// The newer release, when there is one.
    pub fn available(&self) -> Option<Release> {
        self.shared.found().release.clone()
    }

    pub fn status(&self) -> Status {
        let f = self.shared.found();
        match (&f.release, &f.error) {
            _ if f.checking => Status::Checking,
            (_, Some(e)) => Status::Failed(e.clone()),
            (Some(r), None) => Status::Available(r.clone()),
            (None, None) if f.looked => Status::Latest,
            (None, None) => Status::Unknown,
        }
    }
}

/// The thread: look, wait, look again, until the app (the other end of `woken`) is gone.
fn run(
    shared: &Shared,
    woken: &Receiver<bool>,
    ctx: &egui::Context,
    every: Duration,
    check: impl Fn() -> Result<Option<Release>, String>,
) {
    let mut forced = false;
    loop {
        if forced || shared.enabled.load(Ordering::SeqCst) {
            look(shared, ctx, &check);
        }
        forced = match woken.recv_timeout(every) {
            Ok(forced) => forced,
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        // several wake-ups that queued up during a look are one
        while let Ok(more) = woken.try_recv() {
            forced |= more;
        }
    }
}

fn look(shared: &Shared, ctx: &egui::Context, check: impl Fn() -> Result<Option<Release>, String>) {
    shared.found().checking = true;
    ctx.request_repaint();
    let result = check();
    let news = {
        let mut f = shared.found();
        f.checking = false;
        f.looked = true;
        match result {
            Ok(release) => {
                f.error = None;
                // told once per version, not at every look
                let news = release.clone().filter(|r| f.release.as_ref() != Some(r));
                f.release = release;
                news
            }
            Err(e) => {
                log::warn!("update check: {e}");
                f.error = Some(e);
                None
            }
        }
    };
    if let Some(r) = news
        && shared.notify.load(Ordering::SeqCst)
        && !ctx.input(|i| i.focused)
    {
        let (title, text) = notice(&r);
        notify::show(title, text);
    }
    ctx.request_repaint();
}

/// The notification for a newer release, as (title, text).
fn notice(r: &Release) -> (String, String) {
    (
        "Update available".to_owned(),
        format!("GateLink VPN {} is out. Open the app to get it.", r.version),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use gatelinkvpn_core::update::Version;
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;

    const LONG: Duration = Duration::from_secs(3600);

    /// Wait until `done` holds; a look runs on its own thread.
    fn eventually(what: &str, done: impl Fn() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(10), "never: {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn release() -> Release {
        Release {
            version: Version(9, 0, 0),
        }
    }

    // `notify` is off in all of these: a test has no desktop to notify

    #[test]
    fn a_newer_release_is_found_at_the_start_without_being_asked() {
        let u = Updates::start_with(&egui::Context::default(), true, false, LONG, || {
            Ok(Some(release()))
        });
        eventually("found", || u.available().is_some());
        assert_eq!(u.status(), Status::Available(release()));
    }

    #[test]
    fn it_looks_again_and_again_while_the_app_runs() {
        let looks = Arc::new(AtomicUsize::new(0));
        let count = looks.clone();
        let u = Updates::start_with(
            &egui::Context::default(),
            true,
            false,
            Duration::from_millis(5),
            move || {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            },
        );
        eventually("three looks", || looks.load(Ordering::SeqCst) >= 3);
        assert_eq!(u.status(), Status::Latest);
    }

    #[test]
    fn switched_off_it_looks_only_when_asked_or_switched_on() {
        let looks = Arc::new(AtomicUsize::new(0));
        let count = looks.clone();
        let u = Updates::start_with(
            &egui::Context::default(),
            false,
            false,
            Duration::from_millis(5),
            move || {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            },
        );
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(looks.load(Ordering::SeqCst), 0);
        assert_eq!(u.status(), Status::Unknown);
        u.check_now();
        eventually("the look that was asked for", || {
            u.status() == Status::Latest
        });
        assert_eq!(looks.load(Ordering::SeqCst), 1);
        u.set(true, false);
        eventually("looks once switched on", || {
            looks.load(Ordering::SeqCst) >= 3
        });
    }

    #[test]
    fn a_failed_look_says_why_and_keeps_what_was_found_before() {
        let fail = Arc::new(AtomicBool::new(false));
        let failing = fail.clone();
        let u = Updates::start_with(&egui::Context::default(), true, false, LONG, move || {
            if failing.load(Ordering::SeqCst) {
                Err("no network".into())
            } else {
                Ok(Some(release()))
            }
        });
        eventually("found", || u.available().is_some());
        fail.store(true, Ordering::SeqCst);
        u.check_now();
        eventually("failed", || {
            u.status() == Status::Failed("no network".into())
        });
        assert_eq!(u.available(), Some(release()));
    }

    #[test]
    fn the_notification_names_the_version() {
        assert_eq!(
            notice(&release()),
            (
                "Update available".into(),
                "GateLink VPN 9.0.0 is out. Open the app to get it.".into()
            )
        );
    }
}
