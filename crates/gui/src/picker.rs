// SPDX-License-Identifier: GPL-3.0-or-later
//! The system's "open file" dialog. One at a time; the answer comes back on a channel that the app looks at on
//! every frame, so the window keeps drawing while the dialog is open (where the system allows that).

use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};

/// What a file is being chosen for.
#[derive(Clone, Debug, PartialEq)]
pub enum Pick {
    /// the CA certificate file of the connection with this id
    Ca(String),
    /// the certificate the connection with this id signs in with
    ClientCert(String),
    /// that certificate's private key
    ClientKey(String),
    /// a certificate to import for the connection with this id: a .p12 file, or PEM or DER
    ClientImport(String),
    /// the private key that belongs to the certificate file just chosen for that connection
    ClientImportKey(String, PathBuf),
    /// a connection file to import
    Import,
}

impl Pick {
    fn dialog(&self) -> rfd::FileDialog {
        match self {
            Pick::Ca(_) => rfd::FileDialog::new()
                .set_title("CA Certificate File")
                .add_filter("Certificates (PEM)", &["pem", "crt", "cer"])
                .add_filter("All files", &["*"]),
            Pick::ClientCert(_) => rfd::FileDialog::new()
                .set_title("Certificate File")
                .add_filter("Certificates (PEM, DER)", &["pem", "crt", "cer", "der"])
                .add_filter("All files", &["*"]),
            Pick::ClientKey(_) => rfd::FileDialog::new()
                .set_title("Private Key File")
                .add_filter("Private keys (PEM, DER)", &["pem", "key", "der"])
                .add_filter("All files", &["*"]),
            Pick::ClientImport(_) => rfd::FileDialog::new()
                .set_title("Import Certificate")
                .add_filter(
                    "Certificates (PKCS#12, PEM, DER)",
                    &["p12", "pfx", "pem", "crt", "cer", "der"],
                )
                .add_filter("All files", &["*"]),
            Pick::ClientImportKey(..) => rfd::FileDialog::new()
                .set_title("The Certificate's Private Key")
                .add_filter("Private keys (PEM, DER)", &["pem", "key", "der"])
                .add_filter("All files", &["*"]),
            Pick::Import => rfd::FileDialog::new()
                .set_title("Import Connection")
                .add_filter("Connection files", &["toml"]),
        }
    }
}

#[derive(Default)]
pub struct FileDialog {
    open: Option<(Pick, Receiver<Option<PathBuf>>)>,
}

impl FileDialog {
    /// Show the dialog for `pick`, unless one is open already.
    pub fn open(&mut self, pick: Pick, ctx: &egui::Context) {
        if self.open.is_some() {
            return;
        }
        let (tx, rx) = channel();
        let dialog = pick.dialog();
        let ctx = ctx.clone();
        let run = move || {
            let _ = tx.send(dialog.pick_file());
            ctx.request_repaint();
        };
        // macOS shows dialogs from the main thread only; there the window waits for the answer
        if cfg!(target_os = "macos") {
            run();
        } else {
            std::thread::spawn(run);
        }
        self.open = Some((pick, rx));
    }

    /// The answer, once: what was asked for, and the file (None: the user closed the dialog).
    pub fn answer(&mut self) -> Option<(Pick, Option<PathBuf>)> {
        let (_, rx) = self.open.as_ref()?;
        match rx.try_recv() {
            Ok(file) => self.open.take().map(|(pick, _)| (pick, file)),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            // the dialog's thread ended without an answer
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.open.take().map(|(pick, _)| (pick, None))
            }
        }
    }
}
