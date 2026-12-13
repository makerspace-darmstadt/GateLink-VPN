// SPDX-License-Identifier: GPL-3.0-or-later
//! App tests without a window: Save, unsaved tracking, startup and the close dialog.
//! They use an in-memory keyring and temp config/state dirs, one test at a time (Paths::from_env() reads XDG_*).

use super::*;
use crate::keyring::testing::MemoryStore;
use crate::keyring::{Kind, SecretStore, Unavailable};
use egui::accesskit::{Action, ActionRequest, Role};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

static ENV: Mutex<()> = Mutex::new(());

/// Fresh XDG_CONFIG_HOME for one test; holds the lock until dropped.
struct TempConfig {
    dir: std::path::PathBuf,
    _lock: MutexGuard<'static, ()>,
}

impl TempConfig {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("gatelinkvpn-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // SAFETY: tests touching the environment hold ENV
        unsafe {
            std::env::set_var("XDG_CONFIG_HOME", &dir);
            std::env::set_var("XDG_STATE_HOME", dir.join("state"));
        }
        Self { dir, _lock: lock }
    }
}

impl Drop for TempConfig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn app_with(store: &MemoryStore) -> App {
    App::with_keyring(Config::load(), Ok(Box::new(store.clone())))
}

/// As `app_with`, with a connection somebody already worked on: the editor is shown, not the first start's welcome.
fn app_with_connection(store: &MemoryStore) -> App {
    let mut app = app_with(store);
    app.cfg.profiles[0].description = "the office".parse().unwrap();
    app.saved = app.cfg.clone();
    app
}

/// config.toml plus every profile file.
fn file() -> String {
    let paths = Paths::from_env();
    let mut s = std::fs::read_to_string(paths.config_file()).unwrap_or_default();
    for e in std::fs::read_dir(paths.profiles_dir())
        .into_iter()
        .flatten()
        .flatten()
    {
        s += &std::fs::read_to_string(e.path()).unwrap_or_default();
    }
    s
}

#[test]
fn first_start_writes_config_and_is_clean() {
    let _t = TempConfig::new();
    let app = app_with(&MemoryStore::default());
    let paths = Paths::from_env();
    assert!(
        paths.config_file().exists()
            && paths.profile_file("New connection").exists()
            && paths.state_file().exists()
    );
    assert!(!app.unsaved());
    assert!(app.save_error.is_none() && app.keyring_warning.is_none());
}

#[test]
fn save_puts_psk_in_keyring_not_in_file() {
    let _t = TempConfig::new();
    let store = MemoryStore::default();
    let mut app = app_with(&store);
    app.cfg.profiles[0].psk = "s3cret".into();
    assert!(app.unsaved());
    app.save();
    assert!(!app.unsaved() && app.save_error.is_none());
    assert_eq!(
        store
            .get(&app.cfg.profiles[0].id, Kind::Psk)
            .unwrap()
            .as_deref(),
        Some("s3cret")
    );
    assert!(!file().contains("s3cret"));
}

#[cfg(target_os = "macos")]
#[test]
fn uninstall_deletes_saved_secrets_keeps_files_and_waits_for_a_disconnect() {
    let _t = TempConfig::new();
    let store = MemoryStore::default();
    let mut app = app_with(&store);
    app.cfg.profiles[0].psk = "s3cret".into();
    app.save();
    let id = app.cfg.profiles[0].id.clone();
    let before = file();

    // "Cancel" changes nothing
    app.confirm_uninstall = true;
    app.uninstall(false);
    assert!(!app.confirm_uninstall && app.uninstalled.is_none());
    assert!(store.get(&id, Kind::Psk).unwrap().is_some());

    // not while a connection is up
    app.state = State::Connected;
    app.uninstall(true);
    assert!(app.uninstalled.is_none());
    assert!(
        app.settings_error
            .as_deref()
            .is_some_and(|e| e.contains("disconnect first"))
    );
    assert!(store.get(&id, Kind::Psk).unwrap().is_some());

    app.state = State::Idle;
    app.uninstall(true);
    assert_eq!(store.get(&id, Kind::Psk).unwrap(), None);
    assert!(app.settings_error.is_none());
    assert!(
        app.uninstalled
            .as_deref()
            .is_some_and(|m| m.contains("Trash"))
    );
    assert_eq!(file(), before, "the connections' files stay");
}

#[test]
fn restart_fills_secrets() {
    let _t = TempConfig::new();
    let store = MemoryStore::default();
    let mut app = app_with(&store);
    app.cfg.profiles[0].psk = "s3cret".into();
    app.save();
    let app = app_with(&store);
    assert_eq!(app.cfg.profiles[0].psk, "s3cret");
    assert!(!app.unsaved());
}

#[test]
fn rename_moves_the_file_and_keeps_the_secrets() {
    let _t = TempConfig::new();
    let store = MemoryStore::default();
    let mut app = app_with(&store);
    app.cfg.profiles[0].psk = "k".into();
    app.save();
    app.cfg.profiles[0].name = "Home".into();
    app.save();
    let paths = Paths::from_env();
    assert!(!paths.profile_file("New connection").exists() && paths.profile_file("Home").exists());
    let app = app_with(&store);
    assert_eq!(
        (
            app.cfg.profiles[0].name.as_str(),
            app.cfg.profiles[0].psk.as_str()
        ),
        ("Home", "k")
    );
    assert!(!app.unsaved());
}

#[test]
fn duplicate_name_blocks_save() {
    let _t = TempConfig::new();
    let store = MemoryStore::default();
    let mut app = app_with(&store);
    app.cfg.profiles.push(Profile::default()); // same name as the first
    app.cfg.profiles[1].psk = "k".into();
    app.save();
    let err = app.save_error.as_deref().unwrap();
    assert!(
        err.starts_with(
            "error: connection \"New connection\" can't be saved\n  note: Another connection already has this name."
        ),
        "{err}"
    );
    assert!(app.unsaved());
    assert_eq!(
        store.get(&app.cfg.profiles[1].id, Kind::Psk).unwrap(),
        None,
        "nothing saved"
    );
}

#[test]
fn secrets_of_a_vanished_profile_file_are_deleted_on_save() {
    let _t = TempConfig::new();
    let store = MemoryStore::default();
    let mut app = app_with(&store);
    app.cfg.profiles.push(Profile {
        name: "Gone".into(),
        psk: "k".into(),
        ..Profile::default()
    });
    app.save();
    let gone = app.cfg.profiles[1].id.clone();
    assert_eq!(store.get(&gone, Kind::Psk).unwrap().as_deref(), Some("k"));
    std::fs::remove_file(Paths::from_env().profile_file("Gone")).unwrap();
    let mut app = app_with(&store);
    assert!(!app.unsaved(), "an orphan alone isn't an unsaved change");
    app.cfg.profiles[0].description = "x".into();
    app.save();
    assert_eq!(store.get(&gone, Kind::Psk).unwrap(), None);
    assert!(app.cfg.orphans.is_empty());
}

#[test]
fn first_start_without_config_dir_keeps_secrets_named_in_state() {
    let _t = TempConfig::new();
    let store = MemoryStore::default();
    let id = "A".repeat(32);
    store.set(&id, Kind::Psk, "l", "k").unwrap();
    let paths = Paths::from_env();
    std::fs::create_dir_all(&paths.state_dir).unwrap();
    std::fs::write(
        paths.state_file(),
        format!(r#"{{"ids":{{"Office":"{id}"}}}}"#),
    )
    .unwrap();
    let app = app_with(&store); // first start: also saves
    assert!(app.save_error.is_none(), "{:?}", app.save_error);
    assert_eq!(store.get(&id, Kind::Psk).unwrap().as_deref(), Some("k"));
}

#[test]
fn bad_profile_file_is_reported_at_startup_and_left_alone() {
    let _t = TempConfig::new();
    let paths = Paths::from_env();
    std::fs::create_dir_all(paths.profiles_dir()).unwrap();
    std::fs::write(paths.profile_file("Broken"), "gateway = [").unwrap();
    let mut app = app_with(&MemoryStore::default()); // first start: also saves
    let err = app.save_error.clone().unwrap_or_default();
    assert!(
        err.starts_with("error: ") && err.contains("Broken.toml couldn't be read"),
        "{err}"
    );
    app.cfg.profiles[0].description = "x".into();
    app.save();
    assert_eq!(
        std::fs::read_to_string(paths.profile_file("Broken")).unwrap(),
        "gateway = ["
    );
}

#[test]
fn view_state_and_unsaved_password_are_not_changes() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.cfg.profiles.push(Profile {
        name: "Second".into(),
        ..Profile::default()
    });
    app.save();
    app.cfg.selected = 1;
    app.cfg.show_log = !app.cfg.show_log;
    app.cfg.profiles[0].fortigate.auth.password = "typed".into(); // "Save password" is off
    assert!(!app.unsaved());
}

#[test]
fn duplicate_ids_in_state_are_fixed_and_saved_separately() {
    let _t = TempConfig::new();
    let store = MemoryStore::default();
    let id = "A".repeat(32);
    store.set(&id, Kind::Psk, "l", "k").unwrap();
    let paths = Paths::from_env();
    std::fs::create_dir_all(paths.profiles_dir()).unwrap();
    std::fs::create_dir_all(&paths.state_dir).unwrap();
    std::fs::write(paths.config_file(), "").unwrap(); // not a first start
    std::fs::write(paths.profile_file("A"), "").unwrap();
    std::fs::write(paths.profile_file("B"), "").unwrap();
    std::fs::write(
        paths.state_file(),
        format!(r#"{{"ids":{{"A":"{id}","B":"{id}"}}}}"#),
    )
    .unwrap();
    let mut app = app_with(&store);
    let new_id = app.cfg.profiles[1].id.clone();
    assert_ne!(new_id, id);
    assert!(app.unsaved());
    app.save();
    assert_eq!(store.get(&new_id, Kind::Psk).unwrap().as_deref(), Some("k"));
}

#[test]
fn unwritable_config_shows_error_and_leaves_keyring_alone() {
    let _t = TempConfig::new();
    let store = MemoryStore::default();
    let mut app = app_with(&store);
    let mut tmp = Paths::from_env()
        .profile_file("New connection")
        .into_os_string();
    tmp.push(".tmp");
    std::fs::create_dir(tmp).unwrap(); // blocks the atomic write
    app.cfg.profiles[0].psk = "k".into();
    app.save();
    assert!(
        app.save_error
            .as_deref()
            .unwrap()
            .starts_with("error: the settings couldn't be saved\n  note: ")
    );
    assert!(app.unsaved());
    assert_eq!(store.get(&app.cfg.profiles[0].id, Kind::Psk).unwrap(), None);
}

#[test]
fn keyring_failure_shows_error_but_saves_the_file() {
    let _t = TempConfig::new();
    let store = MemoryStore {
        fail: Some(Kind::Psk),
        ..Default::default()
    };
    let mut app = app_with(&store);
    app.cfg.profiles[0].psk = "k".into();
    app.cfg.profiles[0].description = "kept".into();
    app.save();
    assert!(
        app.save_error
            .as_deref()
            .unwrap()
            .starts_with("error: the PSK couldn't be saved to the keyring")
    );
    assert!(app.unsaved());
    assert!(file().contains("kept"));
}

#[test]
fn without_keyring_warns_and_saves_file_only() {
    let _t = TempConfig::new();
    let mut app = App::with_keyring(Config::load(), Err(Unavailable::NoService("test".into())));
    assert!(
        app.keyring_warning
            .as_deref()
            .unwrap()
            .starts_with("warning: the PSK and password can't be saved")
    );
    app.cfg.profiles[0].psk = "memonly".into();
    app.save();
    assert!(app.save_error.is_none() && !app.unsaved());
    assert!(!file().contains("memonly"));
}

// ---- close dialog, driven through egui's AccessKit tree ----

/// Headless egui frames running only `close_guard`.
struct Frames {
    ctx: egui::Context,
    tree: Vec<(egui::accesskit::NodeId, egui::accesskit::Node)>,
    tree_id: egui::accesskit::TreeId,
}

impl Frames {
    fn new() -> Self {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        Self {
            ctx,
            tree: vec![],
            tree_id: egui::accesskit::TreeId::ROOT,
        }
    }

    /// One frame; returns the viewport commands it sent.
    fn run(
        &mut self,
        app: &mut App,
        close: bool,
        events: Vec<egui::Event>,
    ) -> Vec<egui::ViewportCommand> {
        let mut input = egui::RawInput {
            events,
            ..Default::default()
        };
        if close {
            input
                .viewports
                .entry(egui::ViewportId::ROOT)
                .or_default()
                .events
                .push(egui::ViewportEvent::Close);
        }
        let mut out = self
            .ctx
            .run_ui(input, |ui| app.close_guard(&ui.ctx().clone()));
        if let Some(u) = out.platform_output.accesskit_update.take() {
            self.tree = u.nodes;
            self.tree_id = u.tree_id;
        }
        let cmds = out
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .map(|o| o.commands.clone())
            .unwrap_or_default();
        out.drop_without_applying_deltas();
        cmds
    }

    /// Visible texts: button/window labels and label values.
    fn texts(&self) -> impl Iterator<Item = &str> {
        self.tree
            .iter()
            .filter_map(|(_, n)| n.label().or(n.value()))
    }

    fn has(&self, text: &str) -> bool {
        self.texts().any(|t| t == text)
    }

    /// Click the button `label`; returns the commands of that frame.
    fn click(&mut self, app: &mut App, label: &str) -> Vec<egui::ViewportCommand> {
        let (id, _) = self
            .tree
            .iter()
            .find(|(_, n)| n.role() == Role::Button && n.label() == Some(label))
            .expect(label);
        let req = ActionRequest {
            action: Action::Click,
            target_tree: self.tree_id,
            target_node: *id,
            data: None,
        };
        self.run(app, false, vec![egui::Event::AccessKitActionRequest(req)])
    }
}

const DIALOG: &str = "Save your changes before closing?";

#[test]
fn close_without_changes_goes_through() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    let mut f = Frames::new();
    assert!(
        !f.run(&mut app, true, vec![])
            .contains(&egui::ViewportCommand::CancelClose)
    );
    assert!(!app.confirm_close);
}

#[test]
fn close_with_changes_asks_and_cancel_keeps_them() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.cfg.profiles[0].description = "dirty".into();
    let mut f = Frames::new();
    assert!(
        f.run(&mut app, true, vec![])
            .contains(&egui::ViewportCommand::CancelClose)
    );
    f.run(&mut app, false, vec![]);
    assert!(f.has(DIALOG));
    f.click(&mut app, "Cancel");
    f.run(&mut app, false, vec![]);
    assert!(!f.has(DIALOG) && app.unsaved());
}

#[test]
fn close_dialog_discard_closes_without_saving() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.cfg.profiles[0].description = "dirty".into();
    let mut f = Frames::new();
    f.run(&mut app, true, vec![]);
    f.run(&mut app, false, vec![]);
    assert!(
        f.click(&mut app, "Discard")
            .contains(&egui::ViewportCommand::Close)
    );
    assert!(!file().contains("dirty"));
    assert!(
        !f.run(&mut app, true, vec![])
            .contains(&egui::ViewportCommand::CancelClose),
        "next close goes through"
    );
}

#[test]
fn close_dialog_save_saves_and_closes() {
    let _t = TempConfig::new();
    let store = MemoryStore::default();
    let mut app = app_with(&store);
    app.cfg.profiles[0].psk = "k".into();
    let mut f = Frames::new();
    f.run(&mut app, true, vec![]);
    f.run(&mut app, false, vec![]);
    assert!(
        f.click(&mut app, "Save")
            .contains(&egui::ViewportCommand::Close)
    );
    assert_eq!(
        store
            .get(&app.cfg.profiles[0].id, Kind::Psk)
            .unwrap()
            .as_deref(),
        Some("k")
    );
}

#[test]
fn close_dialog_save_failure_keeps_dialog_open_with_error() {
    let _t = TempConfig::new();
    let store = MemoryStore {
        fail: Some(Kind::Psk),
        ..Default::default()
    };
    let mut app = app_with(&store);
    app.cfg.profiles[0].psk = "k".into();
    let mut f = Frames::new();
    f.run(&mut app, true, vec![]);
    f.run(&mut app, false, vec![]);
    assert!(
        !f.click(&mut app, "Save")
            .contains(&egui::ViewportCommand::Close)
    );
    f.run(&mut app, false, vec![]);
    assert!(f.has(DIALOG));
    assert!(
        f.texts()
            .any(|t| t.starts_with("error: the PSK couldn't be saved"))
    );
}

// ---- whole window ----

/// One frame of the full app; returns the texts and what was copied to the clipboard.
fn app_frame(
    ctx: &egui::Context,
    app: &mut App,
    events: Vec<egui::Event>,
) -> (
    Vec<(egui::accesskit::NodeId, egui::accesskit::Node)>,
    Vec<String>,
) {
    let mut ef = eframe::Frame::_new_kittest();
    let mut out = ctx.run_ui(
        egui::RawInput {
            events,
            ..Default::default()
        },
        |ui| eframe::App::ui(app, ui, &mut ef),
    );
    let nodes = out
        .platform_output
        .accesskit_update
        .take()
        .map(|u| u.nodes)
        .unwrap_or_default();
    let copied = out
        .platform_output
        .commands
        .iter()
        .filter_map(|c| match c {
            egui::OutputCommand::CopyText(t) => Some(t.clone()),
            _ => None,
        })
        .collect();
    out.drop_without_applying_deltas();
    (nodes, copied)
}

fn button<'a>(
    nodes: &'a [(egui::accesskit::NodeId, egui::accesskit::Node)],
    label: &str,
) -> Option<&'a egui::accesskit::Node> {
    nodes
        .iter()
        .map(|(_, n)| n)
        .find(|n| n.role() == Role::Button && n.label() == Some(label))
}

fn click_event(
    nodes: &[(egui::accesskit::NodeId, egui::accesskit::Node)],
    label: &str,
) -> egui::Event {
    let (id, _) = nodes
        .iter()
        .find(|(_, n)| n.role() == Role::Button && n.label() == Some(label))
        .expect(label);
    egui::Event::AccessKitActionRequest(ActionRequest {
        action: Action::Click,
        target_tree: egui::accesskit::TreeId::ROOT,
        target_node: *id,
        data: None,
    })
}

#[test]
fn save_button_says_what_state_you_are_in() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(label_shown(&nodes, "All changes saved"));
    assert!(button(&nodes, "Save Changes").is_none());
    app.cfg.profiles[0].description = "dirty".into();
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(button(&nodes, "Save Changes").is_some());
}

#[test]
fn ctrl_s_saves() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.cfg.profiles[0].description = "dirty".into();
    let ctx = egui::Context::default();
    let ctrl_s = egui::Event::Key {
        key: egui::Key::S,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::COMMAND,
    };
    app_frame(&ctx, &mut app, vec![ctrl_s]);
    assert!(!app.unsaved());
    assert!(file().contains("dirty"));
}

#[test]
fn login_link_can_be_copied() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.state = State::Authenticating;
    app.info.saml_url = "https://idp.example/login".into();
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(button(&nodes, "Open Login Page").is_some());
    let (_, copied) = app_frame(&ctx, &mut app, vec![click_event(&nodes, "Copy Link")]);
    assert_eq!(copied, ["https://idp.example/login"]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(button(&nodes, "Copied").is_some());
}

#[test]
fn password_prompt_is_explained_while_elevating() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    let explained = |nodes: &[(egui::accesskit::NodeId, egui::accesskit::Node)]| {
        nodes
            .iter()
            .filter_map(|(_, n)| n.value())
            .any(|t| t.contains("needs administrator rights"))
    };
    app_frame(&ctx, &mut app, vec![]);
    assert!(!explained(&app_frame(&ctx, &mut app, vec![]).0));
    app.state = State::Elevating;
    assert!(explained(&app_frame(&ctx, &mut app, vec![]).0));
}

#[test]
fn finished_sso_login_asks_for_attention() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.state = State::Authenticating;
    let ctx = egui::Context::default();
    let frame = |app: &mut App| {
        let mut ef = eframe::Frame::_new_kittest();
        let out = ctx.run_ui(Default::default(), |ui| eframe::App::ui(app, ui, &mut ef));
        let cmds = out
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .map(|o| o.commands.clone())
            .unwrap_or_default();
        out.drop_without_applying_deltas();
        cmds
    };
    let attention =
        egui::ViewportCommand::RequestUserAttention(egui::UserAttentionType::Informational);
    assert!(!frame(&mut app).contains(&attention));
    app.tx
        .send(Event::Backend(BackendEvent::SamlOk {
            username: "u".into(),
        }))
        .unwrap();
    assert!(frame(&mut app).contains(&attention));
    assert!(!frame(&mut app).contains(&attention), "only once");
}

// ---- settings window and sharing ----

#[test]
fn regenerate_uid_asks_first() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    let uid = app.cfg.uid;
    app.ask_regenerate_uid();
    assert!(app.confirm_regen);
    assert_eq!(app.cfg.uid, uid);
    app.regenerate_uid(false);
    assert!(!app.confirm_regen);
    assert_eq!(app.cfg.uid, uid);
    assert!(!app.unsaved());
    app.ask_regenerate_uid();
    app.regenerate_uid(true);
    assert!(!app.confirm_regen);
    assert_ne!(app.cfg.uid, uid);
    assert!(app.unsaved());
}

/// Fonts::has_glyphs can't be used: it reports every NotoEmoji char as missing, because that face also holds the
/// replacement glyph. Look the chars up in the fonts' character maps instead.
#[test]
fn text_glyphs_exist_in_the_app_fonts() {
    let ctx = egui::Context::default();
    for _ in 0..2 {
        // fonts first, then the style that uses them
        ctx.run_ui(Default::default(), |ui| theme::install(ui.ctx()))
            .drop_without_applying_deltas();
    }
    let has = |family: egui::FontFamily, c: char| {
        ctx.fonts_mut(|f| f.characters(&family).contains_key(&c))
    };
    let proportional = |c| has(egui::FontFamily::Proportional, c);
    assert!(!proportional('漢'), "the check must catch a missing glyph");
    for text in [
        "Browse…",
        "Connected · 01:02:05",
        "Delete “Office”?",
        "⚠ Fix the fields",
        "—",
        "Büro Utrecht 😀",
    ] {
        assert!(text.chars().all(proportional), "{text}");
    }
    let icons = egui::FontFamily::Name("icons".into());
    // only lucide.ttf: a glyph missing there would be drawn by the fallback as ◻
    let lucide = |c: char| {
        ctx.fonts_mut(|f| {
            f.characters(&icons)
                .get(&c)
                .is_some_and(|fonts| fonts.iter().any(|f| f == "lucide"))
        })
    };
    for (name, glyph) in theme::icon::ALL {
        assert!(glyph.chars().all(lucide), "{name} isn't in lucide.ttf");
    }
}

#[test]
fn log_is_closed_until_asked_for() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(button(&nodes, "Close log").is_none());
    app_frame(&ctx, &mut app, vec![click_event(&nodes, "Log")]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    app_frame(&ctx, &mut app, vec![click_event(&nodes, "Close log")]);
    assert!(!app.cfg.show_log);
}

#[test]
fn settings_is_a_page_with_a_way_back() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    app_frame(&ctx, &mut app, vec![click_event(&nodes, "Settings")]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(button(&nodes, "Regenerate").is_some());
    assert!(
        button(&nodes, "Connect").is_none(),
        "the page replaces the connection view"
    );
    app_frame(&ctx, &mut app, vec![click_event(&nodes, "Back")]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(button(&nodes, "Connect").is_some());
}

#[test]
fn the_version_is_under_the_connections_with_a_badge_for_a_newer_one() {
    use gatelinkvpn_core::update::{Release, Version};
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    let version = format!("Version {}", env!("CARGO_PKG_VERSION"));
    assert!(label_shown(&nodes, &version));
    assert!(!label_shown(&nodes, "99.0.0 available"), "nothing found");

    app.updates = Some(update::Updates::found(Some(Release {
        version: Version(99, 0, 0),
    })));
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(label_shown(&nodes, &version));
    assert!(label_shown(&nodes, "99.0.0 available"));
    assert!(button(&nodes, "Connect").is_some());
    assert!(!app.unsaved());
}

#[test]
fn the_update_check_can_be_switched_off_and_stays_off() {
    let _t = TempConfig::new();
    let store = MemoryStore::default();
    let mut app = app_with_connection(&store);
    assert!(app.cfg.check_updates, "on unless switched off");
    assert!(!file().contains("check_updates"), "{}", file());
    app.cfg.check_updates = false;
    assert!(app.unsaved());
    app.save();
    assert!(file().contains("check_updates = false"), "{}", file());
    assert!(!app_with(&store).cfg.check_updates);
}

#[test]
fn connection_buttons_duplicate() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(
        button(&nodes, "Delete").is_none(),
        "the only connection can't be deleted"
    );
    app_frame(&ctx, &mut app, vec![click_event(&nodes, "Duplicate")]);
    assert_eq!(app.cfg.profiles.len(), 2);
    assert_eq!(app.cfg.selected, 1, "the copy is selected");
}

// ---- drafts and problems ----

/// Type an invalid gateway into profile `i` (what the editor does when the text doesn't parse).
fn type_bad_gateway(app: &mut App, i: usize) {
    let key = (
        DraftOwner::Profile(app.cfg.profiles[i].id.clone()),
        Field::Gateway,
    );
    app.drafts.edit_opt(
        key,
        "vpn example".into(),
        &mut app.cfg.profiles[i].fortigate.gateway,
    );
}

fn label_shown(nodes: &[(egui::accesskit::NodeId, egui::accesskit::Node)], text: &str) -> bool {
    nodes
        .iter()
        .any(|(_, n)| n.label() == Some(text) || n.value() == Some(text))
}

#[test]
fn invalid_draft_blocks_save_and_ctrl_s() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.cfg.profiles[0].description = "dirty".into();
    type_bad_gateway(&mut app, 0);
    assert!(app.unsaved());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    let ctrl_s = egui::Event::Key {
        key: egui::Key::S,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::COMMAND,
    };
    app_frame(&ctx, &mut app, vec![ctrl_s]);
    assert!(!file().contains("dirty"), "nothing saved");
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(button(&nodes, "Save Changes").unwrap().is_disabled());
    assert!(
        button(&nodes, "Connect").unwrap().is_disabled(),
        "the selected profile has the problem"
    );
    assert!(label_shown(
        &nodes,
        "⚠ Expected a host name or IPv4 address, not \"vpn example\"."
    ));
    let key = (
        DraftOwner::Profile(app.cfg.profiles[0].id.clone()),
        Field::Gateway,
    );
    assert_eq!(
        app.drafts.text(&key),
        Some("vpn example"),
        "what was typed is kept"
    );
    app.save();
    assert!(
        app.save_error
            .as_deref()
            .unwrap()
            .contains("Remote Gateway: Expected a host name"),
        "{:?}",
        app.save_error
    );
}

#[test]
fn invalid_draft_on_another_profile_is_marked() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.cfg.profiles.push(Profile {
        name: "Second".into(),
        ..Profile::default()
    });
    type_bad_gateway(&mut app, 0);
    app.cfg.selected = 1;
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(
        label_shown(&nodes, "⚠ New connection"),
        "the profile with the problem is marked"
    );
    assert!(label_shown(&nodes, "Second"));
    assert!(button(&nodes, "Save Changes").unwrap().is_disabled());
    assert!(
        !button(&nodes, "Connect").unwrap().is_disabled(),
        "the selected profile is fine"
    );
}

#[test]
fn deleting_a_profile_drops_its_drafts() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.cfg.profiles.push(Profile {
        name: "Second".into(),
        ..Profile::default()
    });
    type_bad_gateway(&mut app, 1);
    app.cfg.selected = 1;
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    app_frame(&ctx, &mut app, vec![click_event(&nodes, "Delete")]); // the row's button; the next frame asks
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert_eq!(app.cfg.profiles.len(), 2, "not before it's confirmed");
    app_frame(
        &ctx,
        &mut app,
        vec![click_event(&nodes, "Delete Connection")],
    );
    assert_eq!(app.cfg.profiles.len(), 1);
    assert!(!app.drafts.has_errors() && app.problems().is_empty());
}

#[test]
fn empty_custom_routes_block_save() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.cfg.profiles[0].fortigate.network.route_mode = RouteMode::Custom;
    assert_eq!(
        app.problems()
            .iter()
            .map(|p| p.message.as_str())
            .collect::<Vec<_>>(),
        [config::NO_ROUTES]
    );
    app.save();
    assert!(
        app.save_error
            .as_deref()
            .unwrap()
            .contains(config::NO_ROUTES),
        "{:?}",
        app.save_error
    );
    assert!(!file().contains("Custom"));
}

#[test]
fn close_dialog_cannot_save_with_problems() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    type_bad_gateway(&mut app, 0);
    let mut f = Frames::new();
    assert!(
        f.run(&mut app, true, vec![])
            .contains(&egui::ViewportCommand::CancelClose),
        "invalid text counts as a change"
    );
    f.run(&mut app, false, vec![]);
    assert!(f.has(DIALOG));
    let save = f
        .tree
        .iter()
        .find(|(_, n)| n.role() == Role::Button && n.label() == Some("Save"))
        .unwrap();
    assert!(save.1.is_disabled());
    assert!(
        f.click(&mut app, "Discard")
            .contains(&egui::ViewportCommand::Close)
    );
}

#[test]
fn another_sso_account_than_last_time_is_a_warning() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.state = State::Authenticating;
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    // texts on screen after a frame (the first frame only lays out)
    let texts = |app: &mut App| {
        app_frame(&ctx, app, vec![]);
        app_frame(&ctx, app, vec![])
            .0
            .iter()
            .filter_map(|(_, n)| n.label().or(n.value()).map(str::to_owned))
            .collect::<Vec<_>>()
    };
    let ok = |u: &str| BackendEvent::SamlOk { username: u.into() };
    app.on_backend(ok("jane"));
    assert_eq!(
        app.info.previous_user, None,
        "the first login only records the account"
    );
    app.info = TunnelInfo::default();
    app.on_backend(ok("jane"));
    assert_eq!(app.info.previous_user, None);
    let shown = texts(&mut app);
    assert!(
        shown.iter().any(|t| t.ends_with("Signed in as jane")),
        "{shown:?}"
    );
    assert!(!shown.iter().any(|t| t.starts_with("Last time")));
    // a forged callback signs in with the attacker's account
    app.info = TunnelInfo::default();
    app.on_backend(ok("mallory"));
    assert_eq!(app.info.previous_user.as_deref(), Some("jane"));
    assert!(
        app.log
            .iter()
            .any(|l| l.contains("signed in as mallory, last time as jane"))
    );
    let shown = texts(&mut app);
    assert!(
        shown.iter().any(|t| t == "Signed in as mallory."),
        "{shown:?}"
    );
    assert!(
        shown
            .iter()
            .any(|t| t.starts_with("Last time this connection signed in as jane."))
    );
    // remembered across restarts
    let again = app_with(&MemoryStore::default());
    let id = &again.cfg.profiles[0].id;
    assert_eq!(SsoUsers::load(&Paths::from_env()).get(id), Some("mallory"));
}

#[test]
fn backend_events_drive_the_status() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.state = State::Elevating;
    app.on_backend(BackendEvent::IkeStart {
        gateway: "vpn.example.com".parse().unwrap(),
    });
    assert_eq!(app.state, State::Negotiating);
    let ip = Ipv4Addr::new(10, 98, 0, 2);
    app.on_backend(BackendEvent::TunnelUp {
        ifname: "gatelinkvpn0".parse().unwrap(),
        ip,
        ip6: Some("fd00:98::2".parse().unwrap()),
        routes: vec!["10.10.0.0/16".parse().unwrap()],
        routes6: vec!["fd00:10::/64".parse().unwrap()],
        full_tunnel: false,
    });
    assert_eq!(
        app.info.ip6.map(|a| a.to_string()).as_deref(),
        Some("fd00:98::2")
    );
    assert_eq!(app.info.routes6.len(), 1);
    assert_eq!(
        (app.info.ip, app.info.routes.len(), app.info.full_tunnel),
        (Some(ip), 1, false)
    );
    app.on_backend(BackendEvent::Connected);
    assert_eq!(app.state, State::Connected);
    let logged = app.log.len();
    app.on_backend(BackendEvent::Error {
        message: "no answer".into(),
    });
    assert_eq!(app.log.len(), logged, "the backend logged it already");
    assert_eq!(
        app.error.map(|e| e.to_string()).as_deref(),
        Some("error: couldn't connect\n  note: no answer\n  help: the log has the details"),
        "shown like the app's other errors"
    );
}

#[test]
fn problems_in_hidden_fields_are_listed_on_screen() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    // the Settings window is closed: the UID field and its warning aren't visible
    app.drafts
        .edit((DraftOwner::App, Field::Uid), "x".into(), &mut app.cfg.uid);
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(label_shown(
        &nodes,
        "⚠ Settings: Client UID: The client UID must be 32 hexadecimal characters."
    ));
    assert!(button(&nodes, "Connect").unwrap().is_disabled());
}

#[test]
fn a_field_the_mode_does_not_use_does_not_block() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    let key = (
        DraftOwner::Profile(app.cfg.profiles[0].id.clone()),
        Field::Username,
    );
    app.drafts.edit_opt(
        key.clone(),
        "jané".into(),
        &mut app.cfg.profiles[0].fortigate.auth.username,
    );
    app.cfg.profiles[0].fortigate.sso.enabled = true;
    assert!(app.problems().is_empty(), "SSO doesn't use the username");
    app.cfg.profiles[0].fortigate.sso.enabled = false;
    assert_eq!(
        app.problems().len(),
        1,
        "it counts again once the username is used"
    );
    assert_eq!(
        app.drafts.text(&key),
        Some("jané"),
        "what was typed is kept"
    );
}

// ---- typing character by character ----

/// One frame; returns the nodes and the focused node.
fn frame_focus(
    ctx: &egui::Context,
    app: &mut App,
    events: Vec<egui::Event>,
) -> (
    Vec<(egui::accesskit::NodeId, egui::accesskit::Node)>,
    Option<egui::accesskit::NodeId>,
) {
    let mut ef = eframe::Frame::_new_kittest();
    let mut out = ctx.run_ui(
        egui::RawInput {
            events,
            ..Default::default()
        },
        |ui| eframe::App::ui(app, ui, &mut ef),
    );
    let u = out.platform_output.accesskit_update.take().unwrap();
    out.drop_without_applying_deltas();
    (u.nodes, Some(u.focus))
}

fn field_node(
    nodes: &[(egui::accesskit::NodeId, egui::accesskit::Node)],
    f: Field,
) -> (egui::accesskit::NodeId, egui::accesskit::Node) {
    nodes
        .iter()
        .find(|(_, n)| {
            matches!(n.role(), Role::TextInput | Role::MultilineTextInput)
                && n.label() == Some(f.label())
        })
        .cloned()
        .unwrap_or_else(|| panic!("no field {}", f.label()))
}

/// Focus field `f` and type `text` one character per frame; after each frame the field must still have the focus.
fn type_slowly(
    ctx: &egui::Context,
    app: &mut App,
    f: Field,
    text: &str,
) -> Vec<(egui::accesskit::NodeId, egui::accesskit::Node)> {
    let (nodes, _) = frame_focus(ctx, app, vec![]);
    let (id, _) = field_node(&nodes, f);
    let focus = egui::Event::AccessKitActionRequest(ActionRequest {
        action: Action::Focus,
        target_tree: egui::accesskit::TreeId::ROOT,
        target_node: id,
        data: None,
    });
    frame_focus(ctx, app, vec![focus]);
    let mut nodes = vec![];
    let mut typed = String::new();
    for c in text.chars() {
        typed.push(c);
        let (n, focused) = frame_focus(ctx, app, vec![egui::Event::Text(c.to_string())]);
        let (now, _) = field_node(&n, f);
        assert_eq!(
            focused,
            Some(now),
            "{} lost the focus after typing {typed:?}",
            f.label()
        );
        nodes = n;
    }
    nodes
}

/// The middle of what `n` covers on screen.
fn centre(n: &egui::accesskit::Node) -> egui::Pos2 {
    let b = n.bounds().unwrap();
    egui::pos2(((b.x0 + b.x1) / 2.0) as f32, ((b.y0 + b.y1) / 2.0) as f32)
}

#[test]
fn a_field_can_be_copied_from_its_right_click_menu() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    frame_focus(&ctx, &mut app, vec![]);
    let nodes = type_slowly(&ctx, &mut app, Field::Gateway, "vpn.example.com");
    let pos = centre(&field_node(&nodes, Field::Gateway).1);
    let select_all = egui::Event::Key {
        key: egui::Key::A,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::COMMAND,
    };
    let press = |pos, button, pressed| egui::Event::PointerButton {
        pos,
        button,
        pressed,
        modifiers: Default::default(),
    };
    let right = egui::PointerButton::Secondary;
    app_frame(&ctx, &mut app, vec![select_all]);
    app_frame(
        &ctx,
        &mut app,
        vec![egui::Event::PointerMoved(pos), press(pos, right, true)],
    );
    app_frame(&ctx, &mut app, vec![press(pos, right, false)]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(button(&nodes, "Cut").is_some() && button(&nodes, "Paste").is_some());
    // a mouse click, not an AccessKit one: only that drops the selection, https://github.com/emilk/egui/issues/8763
    let pos = centre(button(&nodes, "Copy").unwrap());
    let left = egui::PointerButton::Primary;
    app_frame(
        &ctx,
        &mut app,
        vec![egui::Event::PointerMoved(pos), press(pos, left, true)],
    );
    app_frame(&ctx, &mut app, vec![press(pos, left, false)]);
    // the window answers RequestCopy with a Copy event
    let (_, copied) = app_frame(&ctx, &mut app, vec![egui::Event::Copy]);
    assert_eq!(copied, ["vpn.example.com"]);
}

#[test]
fn typing_an_invalid_gateway_keeps_focus_and_the_label_above_the_field() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    frame_focus(&ctx, &mut app, vec![]);
    type_slowly(&ctx, &mut app, Field::Gateway, "vpn example");
    let (nodes, _) = frame_focus(&ctx, &mut app, vec![]);
    let (_, field) = field_node(&nodes, Field::Gateway);
    assert_eq!(field.value(), Some("vpn example"));
    let label = nodes
        .iter()
        .find(|(_, n)| n.role() == Role::Label && n.value() == Some("Remote Gateway"))
        .unwrap()
        .1
        .clone();
    let lb = label.bounds().unwrap();
    let fb = field.bounds().unwrap();
    assert!(
        lb.y1 <= fb.y0 && fb.y0 - lb.y1 < 12.0 && (lb.x0 - fb.x0).abs() < 1.0,
        "label at {lb:?} isn't right above the field at {fb:?}"
    );
}

#[test]
fn typing_a_custom_route_is_not_reformatted_halfway() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.cfg.profiles[0].fortigate.network.route_mode = RouteMode::Custom;
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    frame_focus(&ctx, &mut app, vec![]);
    let (nodes, _) = frame_focus(&ctx, &mut app, vec![]);
    let net = nodes
        .iter()
        .find(|(_, n)| n.role() == Role::Button && n.label() == Some("Network"))
        .unwrap()
        .0;
    frame_focus(
        &ctx,
        &mut app,
        vec![egui::Event::AccessKitActionRequest(ActionRequest {
            action: Action::Click,
            target_tree: egui::accesskit::TreeId::ROOT,
            target_node: net,
            data: None,
        })],
    );
    type_slowly(&ctx, &mut app, Field::CustomRoutes, "10.0.0.0/8");
    assert_eq!(
        app.cfg.profiles[0].fortigate.network.custom_routes,
        ["10.0.0.0/8".parse::<net::Ipv4Net>().unwrap()]
    );
    // the same field takes IPv6 networks; they go to their own list
    type_slowly(&ctx, &mut app, Field::CustomRoutes, ",fd00:10::/64");
    let n = &app.cfg.profiles[0].fortigate.network;
    assert_eq!(n.custom_routes.len(), 1);
    assert_eq!(
        n.custom_routes6,
        ["fd00:10::/64".parse::<net::Ipv6Net>().unwrap()]
    );
}

#[test]
fn window_icon_decodes() {
    let icon =
        eframe::icon_data::from_png_bytes(include_bytes!("../assets/gatelinkvpn-256.png")).unwrap();
    assert_eq!((icon.width, icon.height), (256, 256));
}

#[test]
fn theme_installs_before_the_first_frame() {
    // what main() does in eframe's creation callback, before any frame has run
    let ctx = egui::Context::default();
    theme::install(&ctx);
    ctx.run_ui(Default::default(), |ui| theme::install(ui.ctx()))
        .drop_without_applying_deltas();
}

#[test]
fn a_problem_does_not_move_the_page() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    // two connections: the selected row shows all three buttons (Duplicate, Share, Delete)
    app.cfg.profiles.push(Profile {
        name: "Second".into(),
        ..Profile::default()
    });
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    // fonts, then style: the layout is final from the third frame on
    app_frame(&ctx, &mut app, vec![]);
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    let before = field_node(&nodes, Field::Gateway).1.bounds();
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert_eq!(
        field_node(&nodes, Field::Gateway).1.bounds(),
        before,
        "the layout is stable without changes"
    );
    // the Settings page is closed: the problem only shows in the status card
    app.drafts
        .edit((DraftOwner::App, Field::Uid), "x".into(), &mut app.cfg.uid);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(label_shown(
        &nodes,
        "⚠ Settings: Client UID: The client UID must be 32 hexadecimal characters."
    ));
    assert_eq!(field_node(&nodes, Field::Gateway).1.bounds(), before);
}

#[test]
fn hovering_a_button_does_not_move_the_others() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.cfg.profiles.push(Profile {
        name: "Second".into(),
        ..Profile::default()
    });
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    for _ in 0..3 {
        app_frame(&ctx, &mut app, vec![]);
    }
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    let bounds = |nodes: &[(egui::accesskit::NodeId, egui::accesskit::Node)], label: &str| {
        button(nodes, label).and_then(|n| n.bounds()).unwrap()
    };
    // frameless buttons: top bar, the selected row's buttons
    for (hover, watch) in [
        ("Settings", "Log"),
        ("Log", "Settings"),
        ("Delete", "Duplicate"),
        ("Duplicate", "Share"),
    ] {
        let (h, w) = (bounds(&nodes, hover), bounds(&nodes, watch));
        let at = egui::pos2(((h.x0 + h.x1) / 2.0) as f32, ((h.y0 + h.y1) / 2.0) as f32);
        app_frame(&ctx, &mut app, vec![egui::Event::PointerMoved(at)]);
        let (hovered, _) = app_frame(&ctx, &mut app, vec![]);
        assert_eq!(bounds(&hovered, watch), w, "hovering {hover} moved {watch}");
        assert_eq!(bounds(&hovered, hover), h, "hovering {hover} resized it");
    }
}

#[test]
fn a_field_warning_does_not_move_what_is_below() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    for _ in 0..3 {
        app_frame(&ctx, &mut app, vec![]);
    }
    let below = |nodes: &[(egui::accesskit::NodeId, egui::accesskit::Node)]| {
        nodes
            .iter()
            .find(|(_, n)| n.label() == Some("Override System Trust Store"))
            .and_then(|(_, n)| n.bounds())
            .unwrap()
    };
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    let before = below(&nodes);
    type_bad_gateway(&mut app, 0);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(label_shown(
        &nodes,
        "⚠ Expected a host name or IPv4 address, not \"vpn example\"."
    ));
    assert_eq!(below(&nodes), before);
}

#[test]
fn the_log_draws_only_the_lines_in_view() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.push_log("error: first\n  note: second".into());
    assert_eq!(
        app.log[app.log.len() - 2..],
        ["error: first", "  note: second"],
        "one row per line"
    );
    for i in 0..3000 {
        app.push_log(format!("line {i}"));
    }
    app.cfg.show_log = true;
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    for _ in 0..3 {
        app_frame(&ctx, &mut app, vec![]);
    }
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    let drawn = nodes
        .iter()
        .filter(|(_, n)| n.value().is_some_and(|v| v.starts_with("line ")))
        .count();
    assert!(drawn > 0 && drawn < 100, "{drawn} log lines laid out");
}

#[test]
fn fix_button_focuses_the_field_and_clears_on_another_connection() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    app.add_profile(Profile::default());
    let f = &mut app.cfg.profiles[0].fortigate;
    f.gateway_auth.method = GatewayAuthMethod::Psk;
    app.cfg.selected = 0;
    app.error = Some(ConnectError::Missing(diag::Fix::Psk));
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    frame_focus(&ctx, &mut app, vec![]);
    let (nodes, _) = frame_focus(&ctx, &mut app, vec![]);
    assert!(label_shown(
        &nodes,
        "Can't connect without a pre-shared key"
    ));
    frame_focus(
        &ctx,
        &mut app,
        vec![click_event(&nodes, "Enter Pre-shared Key")],
    );
    let (nodes, focus) = frame_focus(&ctx, &mut app, vec![]);
    assert!(app.error.is_none(), "the banner closes");
    assert_eq!(app.fix_focus, Some(diag::Fix::Psk));
    let psk = nodes
        .iter()
        .find(|(_, n)| n.role() == Role::PasswordInput && n.label() == Some("Pre-shared Key"))
        .unwrap()
        .0;
    assert_eq!(focus, Some(psk), "the pre-shared key field has the focus");
    assert!(label_shown(
        &nodes,
        "Enter it here, then Save and connect again."
    ));
    let second = app.cfg.profiles[1].name.to_string();
    let row = nodes
        .iter()
        .find(|(_, n)| {
            n.label() == Some(second.as_str()) && !matches!(n.role(), Role::Label | Role::TextInput)
        })
        .expect("second row")
        .0;
    let click = egui::Event::AccessKitActionRequest(ActionRequest {
        action: Action::Click,
        target_tree: egui::accesskit::TreeId::ROOT,
        target_node: row,
        data: None,
    });
    frame_focus(&ctx, &mut app, vec![click]);
    assert_eq!(app.cfg.selected, 1);
    assert_eq!(app.fix_focus, None, "another connection clears the pointer");
}

#[test]
fn long_names_truncate_without_moving_the_buttons() {
    let _t = TempConfig::new();
    let connect_rect = |name: &str| {
        let mut app = app_with(&MemoryStore::default());
        app.cfg.profiles[0].name = name.parse().unwrap();
        app.cfg.profiles[0].fortigate.gateway = Some("vpn.example.com".parse().unwrap());
        app.cfg.profiles[0].psk = "k".into();
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let (nodes, _) = sized_frames(&mut app, &ctx, egui::vec2(900.0, 700.0), 3, vec![]);
        let b = |label: &str| {
            button(&nodes, label)
                .unwrap_or_else(|| panic!("{label}"))
                .bounds()
                .unwrap()
        };
        (b("Connect"), b("Duplicate"))
    };
    let short = connect_rect("Office");
    let long = connect_rect("Very long connection name that keeps going on and on");
    assert_eq!(
        short, long,
        "Connect and the row buttons stay where they are"
    );
}

/// Frames of the full app in a `w`×`h` window; the last frame's nodes and focus.
fn sized_frames(
    app: &mut App,
    ctx: &egui::Context,
    size: egui::Vec2,
    n: usize,
    mut events: Vec<egui::Event>,
) -> (
    Vec<(egui::accesskit::NodeId, egui::accesskit::Node)>,
    egui::accesskit::NodeId,
) {
    let mut ef = eframe::Frame::_new_kittest();
    let mut last = (vec![], egui::accesskit::NodeId(0));
    for _ in 0..n {
        // a quarter second per frame, so animations (scrolling) finish
        let time = Some(ctx.input(|i| i.time) + 0.25);
        let input = egui::RawInput {
            time,
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            events: std::mem::take(&mut events),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| eframe::App::ui(app, ui, &mut ef));
        if let Some(u) = out.platform_output.accesskit_update.take() {
            last = (u.nodes, u.focus);
        }
        out.drop_without_applying_deltas();
    }
    last
}

#[test]
fn the_connection_in_use_is_known_by_its_id_when_the_list_changes() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    app.add_profile(Profile::default());
    app.add_profile(Profile::default());
    let (name, id) = {
        let p = &app.cfg.profiles[1];
        (p.name.to_string(), p.id.clone())
    };
    // as Connect does, for the one in the middle
    app.profile_connected = Some(id);
    app.state = State::Connected;
    app.since = Some(Instant::now());
    // the one before it goes: its place in the list moves, the status stays with it
    app.cfg.profiles.remove(0);
    app.cfg.selected = 1;
    assert_eq!(app.tray_status().line, format!("{name}: Connected"));
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(label_shown(&nodes, &name), "the status card names it");
    // it goes itself, the last in the list by now: the selected one stands in, and nothing is out of range
    app.cfg.profiles.remove(0);
    app.cfg.selected = 0;
    let other = app.cfg.profiles[0].name.to_string();
    assert_eq!(app.tray_status().line, format!("{other}: Connected"));
    app_frame(&ctx, &mut app, vec![]);
}

#[test]
fn a_delete_confirmation_left_open_closes_when_a_connection_starts() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    app.add_profile(Profile::default());
    app.confirm_delete = true;
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(button(&nodes, "Delete Connection").is_some());
    // Connect from the tray, behind the dialog
    app.profile_connected = Some(app.cfg.profiles[app.cfg.selected].id.clone());
    app.state = State::Elevating;
    app_frame(
        &ctx,
        &mut app,
        vec![click_event(&nodes, "Delete Connection")],
    );
    assert!(!app.confirm_delete);
    assert_eq!(app.cfg.profiles.len(), 2, "the connection in use stays");
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(button(&nodes, "Delete Connection").is_none());
}

#[test]
fn stat_cards_fit_the_default_window() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.state = State::Connected;
    app.since = Some(Instant::now());
    app.info.ip = Some("10.212.134.200".parse().unwrap());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    let (nodes, _) = sized_frames(&mut app, &ctx, egui::vec2(1000.0, 760.0), 3, vec![]);
    let sent = nodes
        .iter()
        .find(|(_, n)| n.value() == Some("Bytes Sent"))
        .expect("Bytes Sent")
        .1
        .bounds()
        .unwrap();
    let copy = button(&nodes, "Copy IP Address")
        .expect("copy button")
        .bounds()
        .unwrap();
    let ip = nodes
        .iter()
        .find(|(_, n)| n.value() == Some("10.212.134.200"))
        .expect("ip")
        .1
        .bounds()
        .unwrap();
    assert!(
        sent.x1 <= 1000.0 - 24.0 && copy.x1 <= 1000.0 - 24.0 && ip.x1 <= copy.x0,
        "a stat card runs off the window: {sent:?} {copy:?}"
    );
}

#[test]
fn fix_button_scrolls_the_field_into_view() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    app.cfg.profiles[0].fortigate.sso.enabled = false;
    app.cfg.show_log = true;
    app.error = Some(ConnectError::Missing(diag::Fix::Credentials));
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    let size = egui::vec2(760.0, 520.0);
    let (nodes, _) = sized_frames(&mut app, &ctx, size, 3, vec![]);
    let (nodes, focus) = sized_frames(
        &mut app,
        &ctx,
        size,
        4,
        vec![click_event(&nodes, "Enter Username and Password")],
    );
    let field = nodes
        .iter()
        .find(|(id, _)| *id == focus)
        .expect("focused node")
        .1
        .bounds()
        .unwrap();
    assert!(
        field.y0 >= 0.0 && field.y1 <= 520.0 - 210.0,
        "the username field is out of view: {field:?}"
    );
}

#[test]
fn the_title_edits_the_name_and_shows_what_is_typed() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    frame_focus(&ctx, &mut app, vec![]);
    let (nodes, _) = frame_focus(&ctx, &mut app, vec![]);
    let title = nodes
        .iter()
        .find(|(_, n)| n.role() == Role::TextInput && n.label() == Some("Connection Name"))
        .expect("an editable title")
        .0;
    let focus = egui::Event::AccessKitActionRequest(ActionRequest {
        action: Action::Focus,
        target_tree: egui::accesskit::TreeId::ROOT,
        target_node: title,
        data: None,
    });
    frame_focus(&ctx, &mut app, vec![focus]);
    frame_focus(&ctx, &mut app, vec![egui::Event::Text("X".into())]);
    assert_eq!(app.cfg.profiles[0].name.as_str(), "New connectionX");
    // an empty name doesn't parse: the field keeps the text, and so does the title
    let key = (
        DraftOwner::Profile(app.cfg.profiles[0].id.clone()),
        Field::Name,
    );
    app.drafts
        .edit(key, String::new(), &mut app.cfg.profiles[0].name);
    let (nodes, _) = frame_focus(&ctx, &mut app, vec![]);
    let title = nodes
        .iter()
        .find(|(_, n)| n.label() == Some("Connection Name"))
        .unwrap()
        .1
        .clone();
    assert_eq!(
        title.value(),
        Some(""),
        "the title shows the empty name, not the last valid one"
    );
    let old = |s: Option<&str>| s.is_some_and(|s| s.contains("New connectionX"));
    assert!(
        !nodes.iter().any(|(_, n)| old(n.label()) || old(n.value())),
        "nothing still shows the old name"
    );
    assert!(
        label_shown(&nodes, "⚠ Unnamed connection"),
        "the list row says it has no name"
    );
}

/// How soon the app asks to be drawn again after a frame in `state`.
fn repaint_delay_in(state: State) -> std::time::Duration {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.state = state;
    app.connect_started = Some(Instant::now());
    let ctx = egui::Context::default();
    let mut ef = eframe::Frame::_new_kittest();
    let mut delay = std::time::Duration::MAX;
    for _ in 0..4 {
        let out = ctx.run_ui(Default::default(), |ui| {
            eframe::App::ui(&mut app, ui, &mut ef)
        });
        delay = out
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .map_or(std::time::Duration::MAX, |v| v.repaint_delay);
        out.drop_without_applying_deltas();
    }
    delay
}

#[test]
fn waiting_for_the_browser_login_does_not_animate() {
    // minutes can pass while the user signs in: a still icon, the window redrawn once a second for the timers
    assert!(repaint_delay_in(State::Authenticating) >= std::time::Duration::from_millis(900));
    // short waits keep the spinner
    assert!(repaint_delay_in(State::Negotiating) <= std::time::Duration::from_millis(50));
}

#[test]
fn name_and_description_are_edited_in_one_place_the_status_card() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    frame_focus(&ctx, &mut app, vec![]);
    let (nodes, _) = frame_focus(&ctx, &mut app, vec![]);
    let card = nodes
        .iter()
        .find(|(_, n)| n.role() == Role::Label && n.value() == Some("Connection"))
        .expect("Connection card")
        .1
        .bounds()
        .unwrap();
    for f in [Field::Name, Field::Description] {
        let editors: Vec<_> = nodes
            .iter()
            .filter(|(_, n)| n.role() == Role::TextInput && n.label() == Some(f.label()))
            .collect();
        assert_eq!(editors.len(), 1, "one editor for {}", f.label());
        assert!(
            editors[0].1.bounds().unwrap().y1 < card.y0,
            "{} is edited in the status card",
            f.label()
        );
    }
}

/// What the launcher says when the IKE engine isn't installed. What's installed differs per machine, so the tests
/// set it.
fn no_engine() -> String {
    crate::diag(
        "error",
        "strongSwan isn't installed",
        "FortiGate connections run on it",
        "install it and connect again",
    )
}

#[test]
fn new_connection_adds_one_and_is_blocked_while_the_engine_is_missing() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    app_frame(&ctx, &mut app, vec![click_event(&nodes, "New Connection")]);
    let nc = app.new_connection.as_mut().expect("the dialog is open");
    nc.missing = None;
    nc.gateway = "vpn.example.com".into();
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    let n = app.cfg.profiles.len();
    app_frame(&ctx, &mut app, vec![click_event(&nodes, "Add Connection")]);
    assert!(app.new_connection.is_none(), "added: the dialog closes");
    assert_eq!(app.cfg.profiles.len(), n + 1);
    let added = &app.cfg.profiles[app.cfg.selected];
    assert_eq!(added.gateway_text(), "vpn.example.com");

    // without strongSwan: the note says so and Add Connection can't be clicked
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    app_frame(&ctx, &mut app, vec![click_event(&nodes, "New Connection")]);
    let nc = app.new_connection.as_mut().unwrap();
    nc.missing = Some(no_engine());
    nc.gateway = "vpn2.example.com".into();
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(button(&nodes, "Add Connection").unwrap().is_disabled());
    let n = app.cfg.profiles.len();
    app_frame(&ctx, &mut app, vec![click_event(&nodes, "Add Connection")]);
    assert_eq!(app.cfg.profiles.len(), n, "nothing added");
    assert!(app.new_connection.is_some());
}

#[test]
fn new_connection_fits_the_smallest_window() {
    let _t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    app.new_connection = Some(NewConnection::open(app.launcher.as_ref()));
    let nc = app.new_connection.as_mut().unwrap();
    // the tallest form: with the missing-engine note
    nc.missing = Some(no_engine());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    let size = egui::vec2(760.0, 520.0); // the window's minimum (main.rs)
    let (nodes, _) = sized_frames(&mut app, &ctx, size, 3, vec![]);
    for label in ["Close", "Cancel", "Add Connection"] {
        let b = button(&nodes, label)
            .unwrap_or_else(|| panic!("{label} shown"))
            .bounds()
            .unwrap();
        assert!(
            b.x0 >= 0.0 && b.y0 >= 0.0 && b.x1 <= 760.0 && b.y1 <= 520.0,
            "{label} inside the window: {b:?}"
        );
    }
}

/// The labels of the fields and choices the editor shows for `app`'s selected connection.
fn editor_labels(app: &mut App) -> Vec<String> {
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    for _ in 0..3 {
        app_frame(&ctx, app, vec![]);
    }
    let (nodes, _) = app_frame(&ctx, app, vec![]);
    nodes
        .iter()
        .filter_map(|(_, n)| n.label().map(str::to_owned))
        .collect()
}

/// The test certificates of `gatelinkvpn_core::clientcert`.
fn client_file(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../core/testdata/client")
        .join(name)
}

#[test]
fn a_certificate_sign_in_asks_for_its_files() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    // plain text isn't among the labels: the buttons stand for the rows
    let buttons = |app: &mut App, label: &str| {
        let labels = editor_labels(app);
        assert!(labels.iter().any(|l| l == "Certificate"), "{labels:?}");
        labels.iter().filter(|l| *l == label).count()
    };
    app.cfg.profiles[0].fortigate.sso.enabled = false;
    assert_eq!(buttons(&mut app, "Choose…"), 0);
    app.cfg.profiles[0].fortigate.auth.mode = UserAuth::Certificate;
    assert_eq!(buttons(&mut app, "Choose…"), 1, "the certificate's file");
    assert_eq!(buttons(&mut app, "Import…"), 0, "nothing is imported");
    assert!(!app.cfg.profiles[0].fortigate.has_client_cert());
    let id = app.cfg.profiles[0].id.clone();
    let path = |f: &Option<net::FilePath>| f.as_ref().map(|f| f.as_path().to_path_buf());
    // no file, or one that can't be used: nothing changes
    app.picked(Pick::ClientCert(id.clone()), None);
    app.picked(Pick::ClientCert(id.clone()), Some(client_file("other.key")));
    assert!(
        app.cert_choice_error
            .as_deref()
            .is_some_and(|e| e.contains("holds no certificate")),
        "{:?}",
        app.cert_choice_error
    );
    assert!(!app.cfg.profiles[0].fortigate.has_client_cert());
    // a certificate alone: the key's file is asked for next, and only both are taken
    app.picked(Pick::ClientCert(id.clone()), Some(client_file("ec.pem")));
    let next = Pick::ClientKeyOf(id.clone(), client_file("ec.pem"));
    assert_eq!(
        app.next_pick.take(),
        Some(next.clone()),
        "shown on the next frame"
    );
    assert!(app.cert_choice_error.is_none());
    assert!(!app.cfg.profiles[0].fortigate.has_client_cert());
    app.picked(next, Some(client_file("ec.key")));
    let auth = app.cfg.profiles[0].fortigate.auth.clone();
    assert_eq!(path(&auth.cert_file), Some(client_file("ec.pem")));
    assert_eq!(path(&auth.key_file), Some(client_file("ec.key")));
    assert!(auth.cert_passphrase.is_empty());
    assert_eq!(app.cfg.profiles[0].problems(), [] as [&str; 0]);
    assert_eq!(buttons(&mut app, "Choose…"), 2, "the key has its row now");
    // another key for the same certificate: one that doesn't belong changes nothing
    app.picked(Pick::ClientKey(id.clone()), Some(client_file("other.key")));
    assert!(app.cert_choice_error.is_some());
    assert_eq!(
        path(&app.cfg.profiles[0].fortigate.auth.key_file),
        Some(client_file("ec.key"))
    );
    app.picked(
        Pick::ClientKey(id.clone()),
        Some(client_file("ec-sec1.key")),
    );
    assert_eq!(
        path(&app.cfg.profiles[0].fortigate.auth.key_file),
        Some(client_file("ec-sec1.key"))
    );
    // one file with both: the key's row goes
    app.picked(Pick::ClientCert(id), Some(client_file("bundle.pem")));
    let auth = app.cfg.profiles[0].fortigate.auth.clone();
    assert_eq!(path(&auth.cert_file), Some(client_file("bundle.pem")));
    assert_eq!(auth.key_file, None);
    assert_eq!(buttons(&mut app, "Choose…"), 1);
}

#[test]
fn a_protected_certificate_file_stays_where_it_is_and_its_passphrase_is_kept() {
    let _t = TempConfig::new();
    let store = MemoryStore::default();
    let mut app = app_with_connection(&store);
    let id = app.cfg.profiles[0].id.clone();
    app.cfg.profiles[0].fortigate.sso.enabled = false;
    app.cfg.profiles[0].fortigate.auth.mode = UserAuth::Certificate;
    let auth = |app: &App| app.cfg.profiles[0].fortigate.auth.clone();

    // the key has a passphrase: the dialog opens, and stays open after a wrong one
    app.picked(Pick::ClientCert(id.clone()), Some(client_file("ec.pem")));
    let next = app.next_pick.take().expect("the key's file is asked for");
    app.picked(next, Some(client_file("encrypted.key")));
    let labels = editor_labels(&mut app);
    assert!(labels.iter().any(|l| l == "Passphrase"), "{labels:?}");
    let mut job = app.cert_choice.take().unwrap();
    assert_eq!(job.protected(), "encrypted.key");
    job.passphrase = "wrong".into();
    app.choose_cert(job, Some("wrong"));
    assert!(app.cert_choice.as_ref().is_some_and(|j| j.wrong));
    assert!(auth(&app).cert_file.is_none(), "nothing is taken yet");
    let job = app.cert_choice.take().unwrap();
    app.choose_cert(job, Some("test"));
    assert!(app.cert_choice.is_none() && app.cert_choice_error.is_none());
    assert_eq!(auth(&app).cert_passphrase, "test");
    assert!(auth(&app).key_file.is_some());

    // Save puts the passphrase into the keyring; the profile's file has the paths and nothing of the files
    app.save();
    assert_eq!(
        store.get(&id, Kind::CertPassphrase).unwrap().as_deref(),
        Some("test")
    );
    let saved = file();
    assert!(saved.contains("encrypted.key"), "{saved}");
    assert!(
        !saved.contains("BEGIN") && !saved.contains("passphrase"),
        "{saved}"
    );
    // and the next start reads it back
    let again = app_with(&store);
    assert_eq!(auth(&again).cert_passphrase, "test");

    // a .p12 file brings both
    app.picked(
        Pick::ClientCert(id.clone()),
        Some(client_file("rsa-legacy.p12")),
    );
    assert!(
        auth(&app).key_file.is_some(),
        "unchanged until the passphrase fits"
    );
    let job = app.cert_choice.take().expect("it has a passphrase");
    app.choose_cert(job, Some("test"));
    let now = auth(&app);
    assert!(
        now.cert_file
            .is_some_and(|f| f.as_path() == client_file("rsa-legacy.p12"))
    );
    assert_eq!((now.key_file, now.cert_passphrase.as_str()), (None, "test"));
    // one without a passphrase: the one kept goes with the next Save
    app.picked(
        Pick::ClientCert(id.clone()),
        Some(client_file("ec-nopass.p12")),
    );
    assert!(auth(&app).cert_passphrase.is_empty());
    app.save();
    assert_eq!(store.get(&id, Kind::CertPassphrase).unwrap(), None);
}

#[test]
fn the_gateway_authentication_decides_which_fields_are_shown() {
    let _t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    let has = |labels: &[String], l: &str| labels.iter().any(|x| x == l);
    let labels = editor_labels(&mut app);
    assert!(has(&labels, "Override System Trust Store"));
    assert!(
        !has(&labels, "Certificate Name"),
        "the name on the certificate is the gateway's"
    );
    assert!(
        !has(&labels, "Choose…"),
        "no file to choose while the system's trust store is used"
    );
    assert!(
        !has(&labels, "Pre-shared Key"),
        "no key to enter with a certificate and a user login"
    );
    let ca = std::path::PathBuf::from("/etc/ssl/office-ca.pem");
    let id = app.cfg.profiles[0].id.clone();
    app.picked(Pick::Ca(id.clone()), None);
    assert_eq!(
        app.cfg.profiles[0].fortigate.gateway_auth.ca_file, None,
        "a closed dialog changes nothing"
    );
    app.picked(Pick::Ca(id), Some(ca.clone()));
    assert_eq!(
        app.cfg.profiles[0]
            .fortigate
            .gateway_auth
            .ca_file
            .as_ref()
            .map(|f| f.as_path().to_owned()),
        Some(ca)
    );
    let labels = editor_labels(&mut app);
    assert!(has(&labels, "Choose…"));
    let f = &mut app.cfg.profiles[0].fortigate;
    f.gateway_auth.method = GatewayAuthMethod::Psk;
    let labels = editor_labels(&mut app);
    assert!(has(&labels, "Pre-shared Key"));
    assert!(!has(&labels, "Override System Trust Store") && !has(&labels, "Choose…"));
}

#[test]
fn the_first_start_offers_new_and_import_instead_of_an_empty_form() {
    let t = TempConfig::new();
    let mut app = app_with(&MemoryStore::default());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(button(&nodes, "New Connection").is_some());
    assert!(button(&nodes, "Import Connection…").is_some());
    assert!(button(&nodes, "Connect").is_none(), "no empty connection");
    assert!(
        !nodes.iter().any(|(_, n)| n.role() == Role::TextInput),
        "no empty form"
    );
    app_frame(&ctx, &mut app, vec![click_event(&nodes, "New Connection")]);
    assert!(app.new_connection.is_some(), "the dialog is open");
    app.new_connection = None;

    // the first connection takes the empty one's place, and the window is the usual one from then on
    let shared = t.dir.join("Office.toml");
    std::fs::create_dir_all(&t.dir).unwrap();
    std::fs::write(&shared, "gateway = \"vpn.example.com\"\n").unwrap();
    app.import_profile(&shared);
    assert_eq!(app.cfg.profiles.len(), 1);
    assert_eq!(app.cfg.profiles[0].name.as_str(), "Office");
    app_frame(&ctx, &mut app, vec![]);
    let (nodes, _) = app_frame(&ctx, &mut app, vec![]);
    assert!(button(&nodes, "Connect").is_some());
    app.save();
    assert!(app.save_error.is_none(), "{:?}", app.save_error);
    assert!(file().contains("vpn.example.com"));
}

#[test]
fn a_connection_file_is_imported_as_a_new_connection() {
    let t = TempConfig::new();
    let mut app = app_with_connection(&MemoryStore::default());
    let before = app.cfg.profiles.len();
    let dir = t.dir.join("shared");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("Office.toml");
    std::fs::write(
        &file,
        "gateway = \"vpn.example.com\"\n\n[sso]\nenabled = true\nport = 10443\n",
    )
    .unwrap();
    app.picked(Pick::Import, Some(file.clone()));
    assert_eq!(app.share_error, None);
    assert_eq!(app.cfg.profiles.len(), before + 1);
    assert_eq!(app.cfg.selected, before, "the new connection is selected");
    let p = &app.cfg.profiles[before];
    assert_eq!(p.name.as_str(), "Office", "named after the file");
    assert_eq!(p.gateway_text(), "vpn.example.com");
    assert!(p.fortigate.sso.enabled);
    assert!(app.unsaved(), "nothing is written until Save");
    // the same file again: another connection, under another name and id
    app.picked(Pick::Import, Some(file));
    assert_eq!(app.cfg.profiles.len(), before + 2);
    assert_ne!(app.cfg.profiles[before + 1].name.as_str(), "Office");
    assert_ne!(app.cfg.profiles[before + 1].id, app.cfg.profiles[before].id);

    // not a connection file: nothing is added, and the app says why
    let bad = dir.join("notes.toml");
    std::fs::write(&bad, "gateway = \"vpn example\"\n").unwrap();
    app.picked(Pick::Import, Some(bad));
    assert_eq!(app.cfg.profiles.len(), before + 2);
    assert!(
        app.share_error
            .as_deref()
            .is_some_and(|e| e.contains("couldn't be imported")),
        "{:?}",
        app.share_error
    );
    app.picked(Pick::Import, Some(dir.join("missing.toml")));
    assert_eq!(app.cfg.profiles.len(), before + 2);
}

#[test]
fn tcp_transport_swaps_the_port_field_and_frees_the_unused_ones() {
    let mut p = Profile::default();
    assert!(Field::IkePort.in_use(&p) && Field::IfName.in_use(&p) && !Field::TcpPort.in_use(&p));
    let f = &mut p.fortigate;
    f.ike.transport = net::Transport::Tcp;
    assert!(!Field::IkePort.in_use(&p) && !Field::IfName.in_use(&p) && Field::TcpPort.in_use(&p));
}

#[test]
fn the_ppk_identity_counts_only_while_the_ppk_is_on() {
    let mut p = Profile::default();
    assert!(!Field::PpkId.in_use(&p));
    let f = &mut p.fortigate;
    f.ppk.enabled = true;
    assert!(Field::PpkId.in_use(&p));
    assert!(p.problems().contains(&config::PPK_NEEDS_ID));
}
