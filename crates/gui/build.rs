// SPDX-License-Identifier: GPL-3.0-or-later
//! Windows only: give the program its icon, its version details and its manifest (packaging/windows), compiled
//! with the toolchain's resource compiler and linked in. Other systems: nothing.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/windows");
    let (icon, manifest) = (
        dir.join("gatelinkvpn.ico"),
        dir.join("gatelinkvpn.manifest"),
    );
    println!("cargo:rerun-if-changed={}", icon.display());
    println!("cargo:rerun-if-changed={}", manifest.display());
    println!("cargo:rerun-if-env-changed=WINDRES");
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("set by cargo"));
    let version = env!("CARGO_PKG_VERSION");
    let mut n = version
        .split(['.', '-'])
        .map(|p| p.parse::<u16>().unwrap_or(0));
    let commas = format!(
        "{},{},{},0",
        n.next().unwrap_or(0),
        n.next().unwrap_or(0),
        n.next().unwrap_or(0)
    );
    // forward slashes: the resource compiler reads a backslash in a quoted path as an escape
    let path = |p: &Path| p.display().to_string().replace('\\', "/");
    let rc = format!(
        r#"1 ICON "{icon}"
1 24 "{manifest}"
1 VERSIONINFO
FILEVERSION {commas}
PRODUCTVERSION {commas}
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "FileDescription", "GateLink VPN"
      VALUE "ProductName", "GateLink VPN"
      VALUE "FileVersion", "{version}"
      VALUE "ProductVersion", "{version}"
      VALUE "OriginalFilename", "gatelinkvpn.exe"
      VALUE "LegalCopyright", "Daniel Herrmann and the Archway VPN authors. GPL-3.0-or-later"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#,
        icon = path(&icon),
        manifest = path(&manifest),
    );
    let (rc_file, object) = (out.join("gatelinkvpn.rc"), out.join("gatelinkvpn-res.o"));
    std::fs::write(&rc_file, rc).expect("writing the resource script");
    let windres =
        std::env::var("WINDRES").unwrap_or_else(|_| "x86_64-w64-mingw32-windres".to_string());
    let done = Command::new(&windres)
        .arg(&rc_file)
        .args(["-O", "coff", "-o"])
        .arg(&object)
        .status();
    match done {
        Ok(s) if s.success() => println!("cargo:rustc-link-arg-bins={}", object.display()),
        // a build without the resource compiler still gives a working program, without icon and version
        other => println!(
            "cargo:warning=no icon and version in the program: {windres} failed ({other:?}); set WINDRES"
        ),
    }
}
