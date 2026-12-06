// SPDX-License-Identifier: GPL-3.0-or-later
//! The icon in the menu bar (macOS), the notification area (Windows) or the system tray (Linux, where the desktop
//! has one: a StatusNotifierItem over D-Bus). It shows whether the VPN is up, and its menu opens the window,
//! connects or disconnects the selected connection, and quits.
//!
//! The menu only sends a [`Command`]; the app acts on it in its next frame, like on a click in the window.

use eframe::egui;
use std::sync::mpsc::{Receiver, channel};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Command {
    /// bring the window to the front
    Show,
    /// connect the selected connection, or disconnect / cancel the running one
    Toggle,
    /// ask whether to remove the app from this Mac
    #[cfg(target_os = "macos")]
    Uninstall,
    Quit,
}

/// What the icon and its menu show.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Status {
    /// the first, inactive menu line and the tooltip: "Office: Connected"
    pub line: String,
    /// the menu item that connects or disconnects: "Connect Office", "Disconnect"
    pub action: String,
    /// the tunnel is up
    pub up: bool,
}

const SHOW: &str = "show";
const TOGGLE: &str = "toggle";
const QUIT: &str = "quit";
#[cfg(target_os = "macos")]
const UNINSTALL: &str = "uninstall";
#[cfg(target_os = "macos")]
const UNINSTALL_TEXT: &str = "Uninstall FG IPsec Client…";

pub struct Tray {
    icon: TrayIcon,
    line: MenuItem,
    action: MenuItem,
    commands: Receiver<Command>,
    shown: Status,
    /// the menu in the menu bar; it lives as long as this
    #[cfg(target_os = "macos")]
    _app_menu: Option<Menu>,
}

/// The app's menu in the menu bar, in place of the one the window library sets up: the same entries, and
/// Uninstall where people look for it.
#[cfg(target_os = "macos")]
fn app_menu() -> Option<Menu> {
    use tray_icon::menu::Submenu;
    let app = Submenu::with_items(
        "FG IPsec Client",
        true,
        &[
            &PredefinedMenuItem::about(Some("About FG IPsec Client"), None),
            &PredefinedMenuItem::separator(),
            &MenuItem::with_id(UNINSTALL, UNINSTALL_TEXT, true, None),
            &PredefinedMenuItem::separator(),
            &PredefinedMenuItem::services(None),
            &PredefinedMenuItem::separator(),
            &PredefinedMenuItem::hide(Some("Hide FG IPsec Client")),
            &PredefinedMenuItem::hide_others(None),
            &PredefinedMenuItem::show_all(None),
            &PredefinedMenuItem::separator(),
            &PredefinedMenuItem::quit(Some("Quit FG IPsec Client")),
        ],
    )
    .ok()?;
    let menu = Menu::with_items(&[&app]).ok()?;
    menu.init_for_nsapp();
    Some(menu)
}

impl Tray {
    /// Put the icon up. Call on the main thread, once the event loop runs. None where there is no tray to put
    /// it in (a Linux desktop without one, no session bus): the app works without.
    pub fn new(ctx: &egui::Context) -> Option<Self> {
        let line = MenuItem::new("FG IPsec Client", false, None);
        let action = MenuItem::with_id(TOGGLE, "Connect", true, None);
        let menu = Menu::new();
        menu.append_items(&[
            &line,
            &PredefinedMenuItem::separator(),
            &action,
            &MenuItem::with_id(SHOW, "Open FG IPsec Client", true, None),
            &PredefinedMenuItem::separator(),
        ])
        .ok()?;
        #[cfg(target_os = "macos")]
        menu.append(&MenuItem::with_id(UNINSTALL, UNINSTALL_TEXT, true, None))
            .ok()?;
        menu.append(&MenuItem::with_id(QUIT, "Quit", true, None))
            .ok()?;
        let builder = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("FG IPsec Client");
        // macOS draws menu bar icons in one colour that fits the bar (a "template")
        #[cfg(target_os = "macos")]
        let builder = builder.with_icon_templated(image(false)?);
        #[cfg(not(target_os = "macos"))]
        let builder = builder.with_icon(image(false)?);
        let icon = builder
            // Windows and Linux: a left click opens the window, the menu is on the right button
            .with_menu_on_left_click(cfg!(target_os = "macos"))
            .build()
            .inspect_err(|e| log::warn!("no tray icon: {e}"))
            .ok()?;

        log::info!("tray icon is up");
        let (tx, commands) = channel();
        let send = {
            let ctx = ctx.clone();
            move |c: Command| {
                let _ = tx.send(c);
                ctx.request_repaint();
            }
        };
        MenuEvent::set_event_handler(Some(std::sync::Arc::new({
            let send = send.clone();
            move |e: MenuEvent| match e.id.0.as_str() {
                SHOW => send(Command::Show),
                TOGGLE => send(Command::Toggle),
                #[cfg(target_os = "macos")]
                UNINSTALL => send(Command::Uninstall),
                QUIT => send(Command::Quit),
                _ => {}
            }
        })));
        TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
            if !cfg!(target_os = "macos")
                && let TrayIconEvent::Click {
                    button: tray_icon::MouseButton::Left,
                    button_state: tray_icon::MouseButtonState::Up,
                    ..
                } = e
            {
                send(Command::Show);
            }
        }));
        Some(Self {
            icon,
            line,
            action,
            commands,
            shown: Status::default(),
            #[cfg(target_os = "macos")]
            _app_menu: app_menu(),
        })
    }

    /// Show `status`; does nothing while it is what's shown.
    pub fn set(&mut self, status: &Status) {
        if *status == self.shown {
            return;
        }
        self.line.set_text(&status.line);
        self.action.set_text(&status.action);
        let _ = self.icon.set_tooltip(Some(&status.line));
        if status.up != self.shown.up || self.shown == Status::default() {
            #[cfg(target_os = "macos")]
            let _ = self.icon.set_icon_templated(image(status.up));
            #[cfg(not(target_os = "macos"))]
            let _ = self.icon.set_icon(image(status.up));
        }
        self.shown = status.clone();
    }

    /// The next thing chosen in the menu.
    pub fn command(&self) -> Option<Command> {
        self.commands.try_recv().ok()
    }
}

/// The icon for a tunnel that is `up` or not.
fn image(up: bool) -> Option<Icon> {
    let app =
        eframe::icon_data::from_png_bytes(include_bytes!("../assets/fgipsec-256.png")).ok()?;
    let px = Pixels {
        rgba: app.rgba,
        width: app.width as usize,
        height: app.height as usize,
    };
    // a template: only the transparency counts
    let px = if cfg!(target_os = "macos") {
        px.glyph(if up { 1.0 } else { 0.45 })
    } else if up {
        px.shrink(4)
    } else {
        px.shrink(4).grey()
    };
    Icon::from_rgba(px.rgba, px.width as u32, px.height as u32).ok()
}

/// An image, 4 bytes (red, green, blue, opacity) a pixel.
struct Pixels {
    rgba: Vec<u8>,
    width: usize,
    height: usize,
}

impl Pixels {
    /// `factor` times smaller in each direction: every pixel the mean of a square of the original's.
    fn shrink(&self, factor: usize) -> Pixels {
        let (width, height) = (self.width / factor, self.height / factor);
        let mut rgba = Vec::with_capacity(width * height * 4);
        for y in 0..height {
            for x in 0..width {
                // weighted by opacity, so the transparent corners don't darken the edge
                let (mut sum, mut alpha) = ([0usize; 3], 0usize);
                for dy in 0..factor {
                    for dx in 0..factor {
                        let i = ((y * factor + dy) * self.width + x * factor + dx) * 4;
                        let a = usize::from(self.rgba[i + 3]);
                        for (s, c) in sum.iter_mut().zip(&self.rgba[i..i + 3]) {
                            *s += usize::from(*c) * a;
                        }
                        alpha += a;
                    }
                }
                for s in sum {
                    rgba.push(s.checked_div(alpha).unwrap_or(0) as u8);
                }
                rgba.push((alpha / (factor * factor)) as u8);
            }
        }
        Pixels {
            rgba,
            width,
            height,
        }
    }

    /// Without colour: the icon of a VPN that is down.
    fn grey(mut self) -> Pixels {
        for p in self.rgba.chunks_exact_mut(4) {
            let l = (u32::from(p[0]) * 3 + u32::from(p[1]) * 6 + u32::from(p[2])) / 10;
            // towards the middle: grey on grey would lose the arches
            let l = (96 + l * 5 / 8).min(255) as u8;
            p[..3].fill(l);
        }
        self
    }

    /// The white drawing on the app icon alone, black on transparent, cut to its own size and `strength` (0 to
    /// 1) opaque: what is white becomes visible, the coloured background doesn't.
    fn glyph(&self, strength: f32) -> Pixels {
        let opacity: Vec<u8> = self
            .rgba
            .chunks_exact(4)
            .map(|p| {
                let colour = *p[..3].iter().min().expect("three channels");
                let white = f32::from(colour.saturating_sub(BACKGROUND_MIN))
                    / f32::from(255 - BACKGROUND_MIN);
                (white * f32::from(p[3])) as u8
            })
            .collect();
        let seen = |x: usize, y: usize| opacity[y * self.width + x] > 8;
        let xs: Vec<usize> = (0..self.width)
            .filter(|&x| (0..self.height).any(|y| seen(x, y)))
            .collect();
        let ys: Vec<usize> = (0..self.height)
            .filter(|&y| (0..self.width).any(|x| seen(x, y)))
            .collect();
        let (Some(&x0), Some(&x1), Some(&y0), Some(&y1)) =
            (xs.first(), xs.last(), ys.first(), ys.last())
        else {
            return Pixels {
                rgba: vec![0; 4],
                width: 1,
                height: 1,
            };
        };
        let mut rgba = Vec::with_capacity((x1 - x0 + 1) * (y1 - y0 + 1) * 4);
        for y in y0..=y1 {
            for x in x0..=x1 {
                let o = f32::from(opacity[y * self.width + x]) * strength;
                rgba.extend([0, 0, 0, o as u8]);
            }
        }
        Pixels {
            rgba,
            width: x1 - x0 + 1,
            height: y1 - y0 + 1,
        }
    }
}

/// The smallest colour channel of the app icon's blue (#1c71d8): what is brighter than this in every channel is
/// the white drawing.
const BACKGROUND_MIN: u8 = 0x1c;

#[cfg(test)]
mod tests {
    use super::*;

    fn app_icon() -> Pixels {
        let i =
            eframe::icon_data::from_png_bytes(include_bytes!("../assets/fgipsec-256.png")).unwrap();
        Pixels {
            rgba: i.rgba,
            width: i.width as usize,
            height: i.height as usize,
        }
    }

    #[test]
    fn the_small_icon_keeps_its_colour_and_its_transparent_corners() {
        let s = app_icon().shrink(4);
        assert_eq!((s.width, s.height, s.rgba.len()), (64, 64, 64 * 64 * 4));
        assert_eq!(s.rgba[3], 0, "the corner is outside the rounded square");
        // left of the arches, inside the square: the background blue
        let i = (32 * 64 + 8) * 4;
        assert_eq!(s.rgba[i..i + 4], [0x1c, 0x71, 0xd8, 255]);
        let g = s.grey();
        assert_eq!(g.rgba[i], g.rgba[i + 1]);
        assert_eq!(g.rgba[i + 1], g.rgba[i + 2]);
        assert_eq!(g.rgba[i + 3], 255);
    }

    #[test]
    fn the_menu_bar_glyph_is_the_arches_without_the_square() {
        let g = app_icon().glyph(1.0);
        // the arches span a bit more than half of the icon
        assert!((120..200).contains(&g.width), "{}", g.width);
        assert!((120..200).contains(&g.height), "{}", g.height);
        assert!(g.rgba.chunks_exact(4).all(|p| p[..3] == [0, 0, 0]));
        let opaque = g.rgba.chunks_exact(4).filter(|p| p[3] > 200).count();
        let clear = g.rgba.chunks_exact(4).filter(|p| p[3] < 20).count();
        assert!(opaque > 1000 && clear > 1000, "{opaque} {clear}");
        let dim = app_icon().glyph(0.45);
        assert_eq!((dim.width, dim.height), (g.width, g.height));
        assert!(dim.rgba.chunks_exact(4).all(|p| p[3] <= 115));
    }
}
