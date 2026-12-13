// SPDX-License-Identifier: GPL-3.0-or-later
//! gatelinkvpn - FortiGate IPsec (IKEv2) + SAML SSO client, egui front-end.
//! The connection logic is in the workspace's other crates: settings, SAML and the session in `gatelinkvpn-core`, the
//! strongSwan engine in `gatelinkvpn-strongswan`, the system's plumbing in `gatelinkvpn-platform-*`.
//! On Linux the same binary is the privileged helper: `pkexec gatelinkvpn --backend` (see `gatelinkvpn-helper`).
// Windows: a release build is a window program, without a console window behind it
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod form;
mod notify;
mod picker;
mod stderr_log;
mod theme;
mod tray;
mod update;
mod view;

#[cfg(test)]
mod app_tests;

use eframe::egui::{self, RichText};
use form::{DraftOwner, Field};
use gatelinkvpn_core::config::*;
use gatelinkvpn_core::diag::ConnectError;
use gatelinkvpn_core::engine::HelperLauncher;
use gatelinkvpn_core::net::{ClientUid, IfName, Ipv4Net, ProfileName};
use gatelinkvpn_core::protocol::BackendEvent;
use gatelinkvpn_core::session::{Event, Session};
use gatelinkvpn_core::{config, diag, keyring, net};
use picker::Pick;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Instant;

/// How this system starts the privileged helper: `pkexec` on Linux.
#[cfg(target_os = "linux")]
fn launcher() -> Arc<dyn HelperLauncher> {
    Arc::new(gatelinkvpn_platform_linux::launcher::Pkexec)
}

/// The helper daemon behind its socket on macOS.
#[cfg(target_os = "macos")]
fn launcher() -> Arc<dyn HelperLauncher> {
    Arc::new(gatelinkvpn_platform_macos::launcher::Daemon)
}

/// The service behind its named pipe on Windows.
#[cfg(windows)]
fn launcher() -> Arc<dyn HelperLauncher> {
    Arc::new(gatelinkvpn_platform_windows::launcher::Service)
}

/// Any other system: the app starts, edits and saves connections, and says why it can't connect.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn launcher() -> Arc<dyn HelperLauncher> {
    struct NotYet;
    impl HelperLauncher for NotYet {
        fn missing_engine(&self) -> Option<String> {
            Some(diag(
                "error",
                "this version can't connect on this system yet",
                "there is no helper for this system",
                "use the Linux, macOS or Windows version",
            ))
        }
        fn run(
            &self,
            _: &gatelinkvpn_core::protocol::BackendRequest,
            _: &gatelinkvpn_core::session::Control,
            _: &std::sync::atomic::AtomicBool,
            _: gatelinkvpn_core::session::Sink,
        ) -> Result<(), String> {
            Err(self.missing_engine().expect("always missing"))
        }
    }
    Arc::new(NotYet)
}

const UID_HELP: &str = "Identifies this installation to the FortiGate, like the UID FortiClient generates at install. The app sends it with the SSO login and uses it as the EAP identity. The FortiGate may track devices by it, so only regenerate it if this setup was copied from another machine. Shared connection files don't include it.";
const SHARE_HELP: &str = "Shows this connection's file in your file manager. Send the file to a colleague, who adds it with Import Connection. The PSK and password aren't in the file.";
const IMPORT_HELP: &str = "Adds a connection from a file somebody shared with you. The PSK and password aren't in such a file: enter them afterwards.";
/// More than any connection file holds; a larger file is something else.
const IMPORT_MAX: u64 = 256 * 1024;

const FIX_FIRST: &str = "Fix the fields marked ⚠ first.";

/// Something the user must fix before Save (and, when it's the selected profile's or the app settings', Connect).
struct Problem {
    owner: DraftOwner,
    message: String,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum State {
    Idle,
    Authenticating,
    Elevating,
    Negotiating,
    Connected,
    Disconnecting,
}

impl State {
    fn label(self) -> &'static str {
        match self {
            State::Idle => "Disconnected",
            State::Authenticating => "Waiting for SSO login in your browser…",
            State::Elevating => "Waiting for root authorization…",
            State::Negotiating => "Negotiating IKEv2…",
            State::Connected => "Connected",
            State::Disconnecting => "Disconnecting…",
        }
    }
}

/// Certificate files being chosen: which, for which connection, and the passphrase being typed. They are checked
/// before the connection takes them; the files themselves stay where they are.
pub(crate) struct CertChoice {
    id: String,
    file: std::path::PathBuf,
    key_file: Option<std::path::PathBuf>,
    pub(crate) passphrase: String,
    /// the passphrase tried last didn't fit
    pub(crate) wrong: bool,
}

impl CertChoice {
    fn new(id: String, file: std::path::PathBuf, key_file: Option<std::path::PathBuf>) -> Self {
        Self {
            id,
            file,
            key_file,
            passphrase: String::new(),
            wrong: false,
        }
    }

    /// The file the passphrase is for, by its name.
    pub(crate) fn protected(&self) -> String {
        let file = self.key_file.as_ref().unwrap_or(&self.file);
        file.file_name().map_or_else(
            || file.display().to_string(),
            |n| n.to_string_lossy().into(),
        )
    }
}

impl Drop for CertChoice {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.passphrase);
    }
}

#[derive(Default, Clone)]
struct TunnelInfo {
    username: String,
    /// the SSO account this connection signed in with last time, when it was another one than `username`
    previous_user: Option<String>,
    ip: Option<Ipv4Addr>,
    ip6: Option<std::net::Ipv6Addr>,
    /// the tunnel interface, once it's up
    ifname: Option<IfName>,
    routes: Vec<Ipv4Net>,
    routes6: Vec<crate::net::Ipv6Net>,
    full_tunnel: bool,
    saml_url: String,
}

struct App {
    cfg: Config,
    saved: Config,
    /// text typed into fields that differs from the typed value (see form.rs)
    drafts: form::Drafts,
    save_error: Option<String>,
    /// None: no Secret Service this session, secrets stay in memory (see `keyring_warning`)
    keyring: Option<Box<dyn keyring::SecretStore>>,
    keyring_warning: Option<String>,
    /// "Unsaved changes" dialog is open
    confirm_close: bool,
    /// the user chose Save or Discard; let the next close request through
    allow_close: bool,
    state: State,
    session: Option<Session>,
    launcher: Arc<dyn HelperLauncher>,
    /// the id of the connection that is connecting or connected, or was last; None before the first Connect.
    /// An id, not a place in the list: the list can change while the connection is up
    profile_connected: Option<String>,
    tx: Sender<Event>,
    rx: Receiver<Event>,
    log: Vec<String>,
    error: Option<ConnectError>,
    info: TunnelInfo,
    /// the account each connection last signed in with over SSO
    sso_users: SsoUsers,
    since: Option<Instant>,
    /// when Connect was clicked; drives the "no answer yet" notice
    connect_started: Option<Instant>,
    /// the field a connect error's fix button pointed at; it keeps a ring until the next Connect or another
    /// connection is selected
    fix_focus: Option<diag::Fix>,
    /// scroll to the field `fix_focus` names on the next frame
    fix_scroll: bool,
    /// SSO login finished in the browser: flash the taskbar entry once (Wayland won't let us raise the window)
    want_attention: bool,
    show_settings: bool,
    /// "Regenerate client UID?" dialog is open
    confirm_regen: bool,
    /// Open folder failed; shown on the settings page until the next success
    settings_error: Option<String>,
    /// "Remove from this Mac?" dialog is open
    #[cfg(target_os = "macos")]
    confirm_uninstall: bool,
    /// what the uninstall did, shown on the settings page
    #[cfg(target_os = "macos")]
    uninstalled: Option<String>,
    /// when the helper's approval in System Settings was last looked at
    #[cfg(target_os = "macos")]
    helper_checked: Instant,
    share_error: Option<String>,
    /// certificate files that wait for their passphrase
    cert_choice: Option<CertChoice>,
    cert_choice_error: Option<String>,
    /// the file dialog to show next: an import that needs the key's file too
    next_pick: Option<Pick>,
    confirm_delete: bool,
    stats: (u64, u64),
    stats_at: Option<Instant>,
    new_connection: Option<NewConnection>,
    /// the system's file dialog, for the CA file and for importing a connection
    file_dialog: picker::FileDialog,
    /// the icon in the menu bar or tray; None in tests and where the desktop has no place for one
    tray: Option<tray::Tray>,
    /// the look for a newer version; None in tests
    updates: Option<update::Updates>,
}

/// The open New Connection dialog: the connection's first settings.
struct NewConnection {
    /// why this system can't connect (`HelperLauncher::missing_engine`); checked when the dialog opened
    missing: Option<String>,
    /// what's typed
    name: String,
    gateway: String,
}

impl NewConnection {
    fn open(launcher: &dyn HelperLauncher) -> Self {
        Self {
            missing: launcher.missing_engine(),
            name: ProfileName::default().to_string(),
            gateway: String::new(),
        }
    }

    /// Why a connection can't be added here: the VPN engine's missing, as a sentence.
    fn blocked(&self) -> Option<String> {
        self.missing
            .as_deref()
            .and_then(diag::Diag::parse)
            .map(|d| diag::sentence(&d.headline))
    }

    /// The connection typed in, or why it can't be added.
    fn profile(&self) -> Result<Profile, String> {
        let name = self.name.parse::<ProfileName>()?;
        let gateway = match self.gateway.trim() {
            "" => None,
            g => Some(g.parse::<net::Host>()?),
        };
        Ok(Profile {
            name,
            fortigate: FortiGate {
                gateway,
                ..FortiGate::default()
            },
            ..Profile::default()
        })
    }
}

impl App {
    fn new() -> Self {
        Self::with_keyring(Config::load(), keyring::system_store())
    }

    fn with_keyring(
        mut cfg: Config,
        keyring: Result<Box<dyn keyring::SecretStore>, keyring::Unavailable>,
    ) -> Self {
        let (keyring, keyring_warning) = match keyring {
            Ok(s) => (Some(s), None),
            Err(u) => (None, Some(u.message())),
        };
        let mut startup_errors = std::mem::take(&mut cfg.load_errors);
        startup_errors.extend(
            keyring
                .as_deref()
                .map(|s| keyring::fill(s, &mut cfg))
                .unwrap_or_default(),
        );
        let saved = cfg.clone();
        cfg.dedupe_ids(); // after `saved`: a profile that got a new id is unsaved, Save stores its secrets under it
        let (tx, rx) = channel();
        let mut app = App {
            saved,
            cfg,
            drafts: form::Drafts::default(),
            save_error: None,
            keyring,
            keyring_warning,
            confirm_close: false,
            allow_close: false,
            state: State::Idle,
            session: None,
            launcher: launcher(),
            profile_connected: None,
            tx,
            rx,
            log: Vec::new(),
            error: None,
            info: TunnelInfo::default(),
            sso_users: SsoUsers::load(&Paths::from_env()),
            since: None,
            connect_started: None,
            fix_focus: None,
            fix_scroll: false,
            want_attention: false,
            show_settings: false,
            confirm_regen: false,
            settings_error: None,
            #[cfg(target_os = "macos")]
            confirm_uninstall: false,
            #[cfg(target_os = "macos")]
            uninstalled: None,
            #[cfg(target_os = "macos")]
            helper_checked: Instant::now(),
            share_error: None,
            cert_choice: None,
            cert_choice_error: None,
            next_pick: None,
            confirm_delete: false,
            stats: (0, 0),
            stats_at: None,
            new_connection: None,
            file_dialog: picker::FileDialog::default(),
            tray: None,
            updates: None,
        };
        if !config_path().exists() {
            app.save(); // writes the generated UID on first start
        }
        // after the first-start save, which would clear them
        startup_errors.extend(app.save_error.take());
        app.save_error = (!startup_errors.is_empty()).then(|| startup_errors.join("\n"));
        app
    }

    /// Changed settings, or text in a field that doesn't parse (valid text is already in `cfg`).
    fn unsaved(&self) -> bool {
        !self.cfg.settings_eq(&self.saved) || !self.draft_problems().is_empty()
    }

    /// Text that doesn't parse, in fields that are in use (see `Field::in_use`).
    fn draft_problems(&self) -> Vec<Problem> {
        self.drafts
            .errors()
            .filter(|((owner, field), _)| match owner {
                DraftOwner::Profile(id) => self
                    .cfg
                    .profiles
                    .iter()
                    .find(|p| &p.id == id)
                    .is_none_or(|p| field.in_use(p)),
                DraftOwner::App => true,
            })
            .map(|((owner, field), e)| Problem {
                owner: owner.clone(),
                message: format!("{}: {e}", field.label()),
            })
            .collect()
    }

    /// Everything that blocks Save: text that doesn't parse, profile problems, clashing names.
    fn problems(&self) -> Vec<Problem> {
        let mut v = self.draft_problems();
        for (p, why) in self.cfg.profiles.iter().zip(self.cfg.name_problems()) {
            let owner = DraftOwner::Profile(p.id.clone());
            v.extend(why.map(|w| Problem {
                owner: owner.clone(),
                message: format!("{}: {w}", Field::Name.label()),
            }));
            v.extend(p.problems().into_iter().map(|m| Problem {
                owner: owner.clone(),
                message: m.into(),
            }));
        }
        v
    }

    /// Connect needs the selected profile and the app settings to be fine; other profiles don't matter.
    fn blocks_connect(&self, problems: &[Problem]) -> bool {
        let selected = DraftOwner::Profile(self.cfg.profiles[self.cfg.selected].id.clone());
        problems
            .iter()
            .any(|p| p.owner == selected || p.owner == DraftOwner::App)
    }

    /// Save button: write the settings files, then bring the keyring in line with them.
    fn save(&mut self) {
        let name_errors = self.cfg.name_errors();
        if !name_errors.is_empty() {
            self.save_error = Some(name_errors.join("\n"));
            return;
        }
        let problems = self.problems();
        if !problems.is_empty() {
            let list = problems
                .iter()
                .map(|p| p.message.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            self.save_error = Some(diag(
                "error",
                "the settings can't be saved",
                &list,
                "fix the fields marked ⚠ and click Save",
            ));
            return;
        }
        if let Err(e) = self.cfg.save(&self.saved) {
            self.save_error = Some(diag(
                "error",
                "the settings couldn't be saved",
                &e,
                &format!(
                    "check that {} is writable and click Save to try again",
                    Paths::from_env().config_dir.display()
                ),
            ));
            return;
        }
        self.save_error = None;
        self.share_error = None; // the file it was about may have changed
        match self.keyring.as_deref() {
            Some(store) => {
                let ops = keyring::plan(&self.saved, &self.cfg);
                let (next, errors) = keyring::apply(store, &ops, &self.saved, &self.cfg);
                self.saved = next;
                self.cfg.orphans = self.saved.orphans.clone();
                if !errors.is_empty() {
                    self.save_error = Some(errors.join("\n"));
                }
            }
            None => self.saved = self.cfg.clone(),
        }
    }

    /// Ask before closing with unsaved changes.
    fn close_guard(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close && self.unsaved() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.confirm_close = true;
        }
        if !self.confirm_close {
            return;
        }
        egui::Window::new("Unsaved changes")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label("Save your changes before closing?");
                if let Some(e) = &self.save_error {
                    ui.label(
                        RichText::new(e)
                            .monospace()
                            .color(ui.visuals().error_fg_color),
                    );
                }
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(self.problems().is_empty(), egui::Button::new("Save"))
                        .on_disabled_hover_text(FIX_FIRST)
                        .clicked()
                    {
                        self.save();
                        // on failure the dialog stays open with the error; Discard still closes
                        if !self.unsaved() {
                            self.confirm_close = false;
                            self.allow_close = true;
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    }
                    if ui.button("Discard").clicked() {
                        self.confirm_close = false;
                        self.allow_close = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    if ui.button("Cancel").clicked() {
                        self.confirm_close = false;
                    }
                });
            });
    }

    /// Regenerate button: ask first, the FortiGate will see a new device.
    fn ask_regenerate_uid(&mut self) {
        self.confirm_regen = true;
    }

    /// Answer to "Regenerate client UID?". The new UID is stored on Save, like any other change.
    fn regenerate_uid(&mut self, confirmed: bool) {
        if confirmed {
            match ClientUid::generate() {
                Ok(u) => {
                    self.cfg.uid = u;
                    self.drafts.remove(&(DraftOwner::App, Field::Uid));
                }
                Err(e) => {
                    self.settings_error = Some(diag(
                        "error",
                        "a new client UID couldn't be generated",
                        &e,
                        "try again",
                    ))
                }
            }
        }
        self.confirm_regen = false;
    }

    /// Answer to "Remove from this Mac?": take the helper out of the system and the saved secrets out of the
    /// keychain. The connections' files stay (the message says where); the app itself goes to the Trash by
    /// the user's hand. Nothing is removed while a connection is up.
    #[cfg(target_os = "macos")]
    fn uninstall(&mut self, confirmed: bool) {
        self.confirm_uninstall = false;
        if !confirmed {
            return;
        }
        if self.busy() {
            self.settings_error = Some(diag(
                "error",
                "nothing was removed",
                "a connection is still up",
                "disconnect first, then try again",
            ));
            return;
        }
        let mut failed = Vec::new();
        // a copy that isn't the app bundle (a development build) registered nothing
        if gatelinkvpn_platform_macos::service::bundled()
            && let Err(e) = gatelinkvpn_platform_macos::service::remove()
        {
            failed.push(format!("the VPN helper: {e}"));
        }
        if let Some(store) = &self.keyring {
            // secrets are stored under the ids of saved profiles; unsaved ones have none
            for p in self.saved.profiles.iter().chain(&self.cfg.profiles) {
                if let Err(e) = store.delete_profile(&p.id) {
                    failed.push(format!("saved secrets of “{}”: {e}", p.name));
                }
            }
        }
        failed.dedup();
        if failed.is_empty() {
            self.settings_error = None;
            // the last step, where this is the app bundle: without it the helper could be registered again
            let app = if !gatelinkvpn_platform_macos::service::bundled() {
                "Quit the app now and move it to the Trash.".to_owned()
            } else {
                match gatelinkvpn_platform_macos::service::trash_app() {
                    Ok(()) => "The app is in the Trash now; quit it.".to_owned(),
                    Err(e) => format!(
                        "The app couldn't be moved to the Trash ({e}): quit it and move it there yourself."
                    ),
                }
            };
            self.uninstalled = Some(format!(
                "The VPN helper and the saved passwords are removed. {app} Your connections stay in {}; delete \
                 that folder too if you don't want them back.",
                Paths::from_env().config_dir.display()
            ));
        } else {
            self.settings_error = Some(diag(
                "error",
                "not everything could be removed",
                &failed.join("; "),
                "try again; saved passwords can also be deleted in Keychain Access (search for “GateLink VPN”)",
            ));
        }
    }

    /// Open folder button.
    fn open_from_settings(&mut self, path: &Path, headline: &str) {
        self.settings_error = opener::open(path).err().map(|e| {
            diag(
                "error",
                headline,
                &e.to_string(),
                &format!("open it yourself: {}", path.display()),
            )
        });
    }

    /// Open the page of `release` in the browser: its packages and what changed.
    fn open_release(&self, release: &gatelinkvpn_core::update::Release) -> Option<String> {
        let page = release.page();
        opener::open_browser(&page).err().map(|e| {
            diag(
                "error",
                "the download page couldn't be opened",
                &e.to_string(),
                &format!("open it yourself: {page}"),
            )
        })
    }

    /// Share button: show the selected profile's file in the file manager.
    fn share_profile(&mut self) {
        let file =
            Paths::from_env().profile_file(self.cfg.profiles[self.cfg.selected].name.as_str());
        self.share_error = opener::reveal(&file).err().map(|e| {
            diag(
                "error",
                "the connection file couldn't be shown",
                &e.to_string(),
                &format!("open it yourself: {}", file.display()),
            )
        });
    }

    fn push_log(&mut self, line: String) {
        // one row per line: the log panel draws only the rows in view, which needs them all the same height
        self.log.extend(line.lines().map(str::to_owned));
        if self.log.len() > 5000 {
            self.log.drain(..1000);
        }
    }

    /// The file dialog answered: use the file for what it was chosen for.
    fn picked(&mut self, pick: Pick, file: Option<std::path::PathBuf>) {
        let Some(file) = file else {
            return;
        };
        let id = match &pick {
            Pick::Import => return self.import_profile(&file),
            Pick::ClientCert(id) => {
                return self.choose_cert(CertChoice::new(id.clone(), file, None), None);
            }
            Pick::ClientKeyOf(id, cert) => {
                let job = CertChoice::new(id.clone(), cert.clone(), Some(file));
                return self.choose_cert(job, None);
            }
            Pick::ClientKey(id) => {
                // the key of the certificate file the connection has
                let profile = self.cfg.profiles.iter().find(|p| &p.id == id);
                let cert = profile
                    .and_then(|p| p.fortigate.auth.cert_file.as_ref())
                    .map(|c| c.as_path().to_path_buf());
                return match cert {
                    Some(cert) => {
                        self.choose_cert(CertChoice::new(id.clone(), cert, Some(file)), None)
                    }
                    None => self.next_pick = Some(Pick::ClientCert(id.clone())),
                };
            }
            Pick::Ca(id) => id,
        };
        let chosen = file.to_string_lossy().parse::<net::FilePath>();
        let profile = self.cfg.profiles.iter_mut().find(|p| &p.id == id);
        if let (Ok(path), Some(p)) = (chosen, profile) {
            p.fortigate.gateway_auth.ca_file = Some(path);
        }
    }

    /// Check the certificate files `job` names, with `passphrase` if one was asked for, and give them to their
    /// connection: the paths, and the passphrase for the keychain. The files stay where they are and are read
    /// again at every connect. What is still needed is asked for next: the key's file, or the passphrase. Files
    /// that can't be used change nothing. Nothing is written until Save.
    fn choose_cert(&mut self, mut job: CertChoice, passphrase: Option<&str>) {
        use gatelinkvpn_core::clientcert::{self, LoadError};
        self.cert_choice_error = None;
        match clientcert::load(&job.file, job.key_file.as_deref(), passphrase) {
            Ok(_) => {
                let path = |f: &Path| f.to_string_lossy().parse::<net::FilePath>();
                let profile = self.cfg.profiles.iter_mut().find(|p| p.id == job.id);
                let key = job.key_file.as_deref().map(path).transpose();
                if let (Ok(cert), Ok(key), Some(p)) = (path(&job.file), key, profile) {
                    let f = &mut p.fortigate;
                    f.auth.cert_file = Some(cert);
                    f.auth.key_file = key;
                    zeroize::Zeroize::zeroize(&mut f.auth.cert_passphrase);
                    f.auth.cert_passphrase = passphrase.unwrap_or_default().into();
                }
            }
            Err(LoadError::NeedsKey) => {
                self.next_pick = Some(Pick::ClientKeyOf(job.id.clone(), job.file.clone()));
            }
            Err(LoadError::NeedsPassphrase) => self.cert_choice = Some(job),
            Err(LoadError::WrongPassphrase) => {
                job.wrong = true;
                self.cert_choice = Some(job);
            }
            Err(LoadError::Failed(e)) => self.cert_choice_error = Some(e),
        }
    }

    /// Add the connection in `file` (one made by Share, or written by hand) as a new one. Nothing is written
    /// until Save.
    fn import_profile(&mut self, file: &Path) {
        let read = || -> Result<Profile, String> {
            let size = std::fs::metadata(file).map_err(|e| e.to_string())?.len();
            if size > IMPORT_MAX {
                return Err("this isn't a connection file: it is too large".into());
            }
            let text = std::fs::read_to_string(file).map_err(|e| e.to_string())?;
            let mut p = config::parse_profile(&text)?;
            // the file's name is the connection's name, as in the profiles folder
            p.name = file
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse().ok())
                .unwrap_or_default();
            p.id = config::new_uid();
            Ok(p)
        };
        match read() {
            Ok(p) => {
                self.share_error = None;
                self.add_profile(p);
            }
            Err(e) => {
                self.share_error = Some(diag(
                    "error",
                    "the connection couldn't be imported",
                    &e,
                    &format!(
                        "choose a connection file (.toml) that Share made; this was {}",
                        file.display()
                    ),
                ));
            }
        }
    }

    /// Nothing is set up yet: the only connection is the empty one a start without a saved one begins with. The
    /// window then offers to add or import one (`welcome`) in place of the list and an empty form.
    fn first_start(&self) -> bool {
        !self.busy() && matches!(self.cfg.profiles.as_slice(), [p] if p.is_blank())
    }

    /// Add `p` under a name no other connection has, and select it. The first one takes the empty one's place.
    fn add_profile(&mut self, mut p: Profile) {
        if self.first_start() {
            self.drafts = form::Drafts::default();
            self.cfg.profiles.clear();
        }
        p.name = self.cfg.unique_name(&p.name);
        self.cfg.profiles.push(p);
        self.cfg.selected = self.cfg.profiles.len() - 1;
    }

    fn busy(&self) -> bool {
        self.state != State::Idle
    }

    /// The connection the status is about: the one connecting or connected while there is one, else the selected
    /// one (also when the one in use is no longer in the list).
    fn current(&self) -> &Profile {
        let id = self.profile_connected.as_ref().filter(|_| self.busy());
        id.and_then(|id| self.cfg.profiles.iter().find(|p| &p.id == id))
            .unwrap_or(&self.cfg.profiles[self.cfg.selected])
    }

    fn connect(&mut self, ctx: &egui::Context) {
        self.error = None;
        self.fix_focus = None;
        self.info = TunnelInfo::default();
        self.since = None;
        self.connect_started = Some(Instant::now());
        let p = self.cfg.profiles[self.cfg.selected].clone();
        self.profile_connected = Some(p.id.clone());
        self.push_log(format!(
            "=== connecting \"{}\" ({}) ===",
            p.name,
            p.gateway_text()
        ));
        // without SSO there is no browser step: go straight to the root prompt
        self.state = if p.fortigate.sso.enabled {
            State::Authenticating
        } else {
            State::Elevating
        };
        let (tx, ctx) = (self.tx.clone(), ctx.clone());
        // tests have no desktop to notify
        let notifier =
            notify::Notifier::new(p.name.to_string(), self.cfg.notifications && !cfg!(test));
        let send = Arc::new(move |e: Event| {
            notifier.on(&e, ctx.input(|i| i.focused));
            let _ = tx.send(e);
            ctx.request_repaint();
        });
        self.session = Some(Session::start(&self.cfg, &p, self.launcher.clone(), send));
    }

    fn disconnect(&mut self) {
        if let Some(s) = &self.session {
            s.disconnect();
            self.state = State::Disconnecting;
        }
    }

    /// What the tray icon and its menu say now.
    fn tray_status(&self) -> tray::Status {
        let p = self.current();
        tray::Status {
            line: format!("{}: {}", p.name, self.state.label()),
            action: match self.state {
                State::Idle => format!("Connect {}", p.name),
                State::Connected => "Disconnect".into(),
                State::Disconnecting => "Disconnecting…".into(),
                _ => "Cancel".into(),
            },
            up: self.state == State::Connected,
        }
    }

    /// Something chosen in the tray icon's menu.
    fn on_tray(&mut self, command: tray::Command, ctx: &egui::Context, problems: &[Problem]) {
        let show = |ctx: &egui::Context| {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        };
        match command {
            tray::Command::Show => show(ctx),
            tray::Command::Toggle => match self.state {
                // what blocks Connect is marked in the window
                State::Idle if self.blocks_connect(problems) => show(ctx),
                State::Idle => self.connect(ctx),
                State::Disconnecting => {}
                _ => self.disconnect(),
            },
            // the question, and the settings page behind it: what was removed, or why not, is shown there
            #[cfg(target_os = "macos")]
            tray::Command::Uninstall => {
                show(ctx);
                self.show_settings = true;
                self.confirm_uninstall = true;
            }
            // through the "unsaved changes" question, like the window's close button
            tray::Command::Quit => {
                show(ctx);
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    fn handle_events(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                Event::Log(l) => self.push_log(l),
                Event::Elevating => self.progress(State::Elevating),
                Event::Error(e) => {
                    self.push_log(format!("ERROR: {e}"));
                    if self.error.is_none() {
                        self.error = Some(shown(e));
                    }
                }
                Event::Finished => {
                    self.state = State::Idle;
                    self.session = None;
                    self.since = None;
                    self.push_log("=== disconnected ===".into());
                }
                Event::Backend(ev) => self.on_backend(ev),
            }
        }
    }

    /// The connection got as far as `state`. Once the user asked to disconnect, it stays "Disconnecting" until
    /// the session ends: what the helper reports on its way there isn't a step forward.
    fn progress(&mut self, state: State) {
        if self.state != State::Disconnecting {
            self.state = state;
        }
    }

    fn on_backend(&mut self, ev: BackendEvent) {
        match ev {
            BackendEvent::SamlUrl { url } => self.info.saml_url = url,
            BackendEvent::SamlOk { username } => {
                if !username.is_empty() {
                    let id = self.current().id.clone();
                    self.info.previous_user = self.sso_users.record(&id, &username);
                    if let Some(before) = &self.info.previous_user {
                        self.push_log(format!(
                            "warning: signed in as {username}, last time as {before}"
                        ));
                    }
                    if let Err(e) = self.sso_users.save(&Paths::from_env()) {
                        self.push_log(format!("warning: the SSO account couldn't be saved: {e}"));
                    }
                }
                self.info.username = username;
                self.want_attention = true;
                // the browser's part is over; the helper's follows
                self.progress(State::Negotiating);
            }
            BackendEvent::IkeStart { .. } => self.progress(State::Negotiating),
            BackendEvent::TunnelUp {
                ifname,
                ip,
                ip6,
                routes,
                routes6,
                full_tunnel,
            } => {
                self.info.ip = Some(ip);
                self.info.ip6 = ip6;
                self.info.routes6 = routes6;
                self.info.ifname = Some(ifname);
                self.info.routes = routes;
                self.info.full_tunnel = full_tunnel;
            }
            BackendEvent::Connected => {
                self.progress(State::Connected);
                self.since = Some(Instant::now());
            }
            BackendEvent::Disconnecting => self.state = State::Disconnecting,
            // the backend logged it already
            BackendEvent::Error { message } => self.error = Some(shown(message.into())),
            // nothing to show: the state already says it, or Finished follows
            BackendEvent::SamlStart
            | BackendEvent::Established { .. }
            | BackendEvent::Disconnected => {}
        }
    }

    fn read_stats(&mut self) {
        if self.state != State::Connected {
            return;
        }
        if self.stats_at.is_none_or(|t| t.elapsed().as_millis() > 900) {
            let Some(ifn) = &self.info.ifname else {
                return;
            };
            // an interface that is gone for a moment keeps the last numbers
            if let Some(now) = interface_bytes(ifn) {
                self.stats = now;
            }
            self.stats_at = Some(Instant::now());
        }
    }
}

/// Bytes received and sent on the tunnel's interface so far.
fn interface_bytes(ifname: &IfName) -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        gatelinkvpn_platform_linux::stats::bytes(&ifname.to_string())
    }
    #[cfg(target_os = "macos")]
    {
        gatelinkvpn_platform_macos::stats::bytes(&ifname.to_string())
    }
    // one adapter with a fixed identity, whatever the connection calls it
    #[cfg(windows)]
    {
        let _ = ifname;
        gatelinkvpn_platform_windows::stats::bytes()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = ifname;
        None
    }
}

/// A connect error as the app shows errors (see `diag`): text that isn't in that form yet becomes its note.
fn shown(e: ConnectError) -> ConnectError {
    match e {
        ConnectError::Other(text) if !text.starts_with("error: ") => ConnectError::Other(diag(
            "error",
            "couldn't connect",
            &text,
            "the log has the details",
        )),
        e => e,
    }
}

#[cfg(target_os = "macos")]
impl App {
    /// While the helper waits to be allowed in System Settings: look every two seconds whether it is, so the
    /// notice in the window goes away by itself.
    fn watch_helper_approval(&mut self, ctx: &egui::Context) {
        use gatelinkvpn_platform_macos::launcher;
        const EVERY: std::time::Duration = std::time::Duration::from_secs(2);
        if !launcher::awaits_approval() {
            return;
        }
        if self.helper_checked.elapsed() >= EVERY {
            self.helper_checked = Instant::now();
            launcher::recheck_approval();
        }
        ctx.request_repaint_after(EVERY);
    }
}

impl eframe::App for App {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = root.ctx().clone();
        self.handle_events();
        if let Some(pick) = self.next_pick.take() {
            self.file_dialog.open(pick, root.ctx());
        }
        if let Some((pick, file)) = self.file_dialog.answer() {
            self.picked(pick, file);
        }
        let problems = self.problems();
        while let Some(c) = self.tray.as_ref().and_then(tray::Tray::command) {
            self.on_tray(c, &ctx, &problems);
        }
        let status = self.tray_status();
        if let Some(t) = &mut self.tray {
            t.set(&status);
        }
        if std::mem::take(&mut self.want_attention) {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                egui::UserAttentionType::Informational,
            ));
        }
        if let Some(u) = &self.updates {
            u.set(self.cfg.check_updates, self.cfg.notifications);
        }
        self.read_stats();
        if self.busy() {
            ctx.request_repaint_after(std::time::Duration::from_secs(1));
        }
        #[cfg(target_os = "macos")]
        self.watch_helper_approval(&ctx);
        let save_key = egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::S);
        if ctx.input_mut(|i| i.consume_shortcut(&save_key)) && self.unsaved() && problems.is_empty()
        {
            self.save();
        }

        theme::install(&ctx);
        self.top_bar(root, &problems, &save_key);
        if !self.first_start() {
            self.connection_list(root, &problems);
        }
        self.log_drawer(root);
        self.main_view(root, &problems);
        self.dialogs(&ctx);
        self.close_guard(&ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(s) = self.session.take() {
            s.shutdown(std::time::Duration::from_secs(8));
        }
    }
}

/// The window's icon. On macOS the Dock shows the app bundle's own icon (drawn on the macOS icon grid); an
/// empty icon tells eframe to leave that alone.
fn window_icon() -> egui::IconData {
    if cfg!(target_os = "macos") {
        egui::IconData::default()
    } else {
        eframe::icon_data::from_png_bytes(include_bytes!("../assets/gatelinkvpn-256.png"))
            .expect("valid icon png")
    }
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--version" | "-V") => {
            println!("gatelinkvpn {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        Some("--backend") => std::process::exit(gatelinkvpn_helper::privileged_main()),
        #[cfg(windows)]
        Some("--service") => std::process::exit(gatelinkvpn_helper::service_main()),
        #[cfg(target_os = "macos")]
        Some("--daemon") => std::process::exit(gatelinkvpn_helper::daemon_main()),
        _ => {}
    }
    // the helper's registration: the window says now that it has to be allowed, not in the middle of the first
    // connection
    #[cfg(target_os = "macos")]
    std::thread::spawn(gatelinkvpn_platform_macos::launcher::register_early);
    // RUST_LOG=info/debug shows renderer / windowing backend diagnostics (eframe, egui_glow, winit, glutin)
    stderr_log::init();
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("GateLink VPN")
            .with_app_id("gatelinkvpn")
            // X11 shows this; Wayland takes the icon from the installed gatelinkvpn.desktop (matched by app id)
            .with_icon(window_icon())
            .with_inner_size([1000.0, 760.0])
            .with_min_inner_size([760.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(
        "GateLink VPN",
        opts,
        Box::new(|cc| {
            theme::install(&cc.egui_ctx);
            let mut app = App::new();
            app.tray = tray::Tray::new(&cc.egui_ctx);
            // on its own thread: the window is up before GitHub has answered, or without an answer
            app.updates = Some(update::Updates::start(
                &cc.egui_ctx,
                app.cfg.check_updates,
                app.cfg.notifications,
            ));
            Ok(Box::new(app))
        }),
    )
}
