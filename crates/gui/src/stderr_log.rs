// SPDX-License-Identifier: GPL-3.0-or-later
//! What the window toolkit and its backends (eframe, egui_glow, winit, glutin) and our own tray and
//! notification code report through the `log` crate, printed to the terminal the app was started from.
//! Warnings and errors by default; `RUST_LOG=info`, `debug` or `trace` shows more, `off` nothing.

use log::{LevelFilter, Log, Metadata, Record};

struct Stderr;

impl Log for Stderr {
    fn enabled(&self, m: &Metadata) -> bool {
        m.level() <= log::max_level()
    }

    fn log(&self, r: &Record) {
        if self.enabled(r.metadata()) {
            eprintln!("[{} {}] {}", r.level(), r.target(), r.args());
        }
    }

    fn flush(&self) {}
}

/// The level `RUST_LOG` names; anything else, a list of modules included, means the default.
fn level(var: Option<&str>) -> LevelFilter {
    var.and_then(|v| v.trim().parse().ok())
        .unwrap_or(LevelFilter::Warn)
}

pub fn init() {
    // a second call, or another logger set first, changes nothing
    if log::set_logger(&Stderr).is_ok() {
        log::set_max_level(level(std::env::var("RUST_LOG").ok().as_deref()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_log_names_a_level() {
        assert_eq!(level(None), LevelFilter::Warn);
        assert_eq!(level(Some("debug")), LevelFilter::Debug);
        assert_eq!(level(Some(" INFO ")), LevelFilter::Info);
        assert_eq!(level(Some("off")), LevelFilter::Off);
        assert_eq!(level(Some("winit=debug")), LevelFilter::Warn);
    }
}
