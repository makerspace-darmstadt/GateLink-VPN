// SPDX-License-Identifier: GPL-3.0-or-later
//! A private strongSwan charon for one session: our own config and VICI socket under /run/gatelinkvpn (macOS:
//! /var/run/gatelinkvpn), random IKE ports, no routes or addresses of its own (the helper does those on the tunnel
//! device), and a plugin allowlist. Secrets never go into the config file; they're loaded over VICI.
//!
//! Linux: the kernel does ESP (`kernel-netlink`, our xfrm interface) unless the transport is TCP. macOS: charon
//! always does ESP itself on a utun device (`kernel-libipsec`), as on Linux with TCP. Windows: the same on a
//! Wintun adapter; there charon also puts the virtual address on the adapter (our change to `kernel-iph`), and
//! the run directory is `C:\ProgramData\gatelinkvpn\run`, open to the system and administrators only.

use crate::vici::{Cmd, Empty, EventName, Status, Vici};
use gatelinkvpn_core::engine::{Established, Established6, IF_ID};
use gatelinkvpn_core::net::Transport;
use gatelinkvpn_core::net::{
    self, DhGroup, Host, IfName, Ipv4Net, Ipv6Net, Kem, LocalId, Port, Proposal, Secret,
};
use gatelinkvpn_core::protocol::{
    BackendRequest, BackupGateway, ClientAuth, GatewayAuth, PpkRequest, TrustAnchors,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use vec1::Vec1;

#[cfg(target_os = "linux")]
pub const RUN_DIR: &str = "/run/gatelinkvpn";
/// Short on purpose: macOS limits unix socket paths to 103 bytes.
#[cfg(target_os = "macos")]
pub const RUN_DIR: &str = "/var/run/gatelinkvpn";
/// With forward slashes: strongSwan's configuration and the socket address take them, and so does Windows.
#[cfg(windows)]
pub const RUN_DIR: &str = "C:/ProgramData/gatelinkvpn/run";

/// Where the `fgattr` plugin writes what the gateway pushed (`attrs`).
pub fn attrs_path() -> PathBuf {
    Path::new(RUN_DIR).join("attrs")
}
/// charon, in the order tried: the strongSwan 6 this app ships (ML-KEM), then the system's charon-systemd
/// (Fedora/Arch, Debian/Ubuntu), which can do ML-KEM from strongSwan 6.0 on.
#[cfg(target_os = "linux")]
pub const CHARON_PATHS: &[&str] = &[
    "/usr/lib/gatelinkvpn/charon",
    "/usr/bin/charon-systemd",
    "/usr/sbin/charon-systemd",
];
/// macOS has no system strongSwan: only the one this app installs. strongSwan's paths are compiled in, so this
/// is the prefix it is built for (third_party/strongswan/build-macos.sh).
#[cfg(target_os = "macos")]
pub const CHARON_PATHS: &[&str] = &["/opt/gatelinkvpn/libexec/ipsec/charon"];
/// Windows has no development install: charon is next to the program, in `strongswan\`.
#[cfg(windows)]
pub const CHARON_PATHS: &[&str] = &[];
/// The plugin for addresses and routes of the system, and on Linux for ESP in the kernel.
#[cfg(target_os = "linux")]
const KERNEL: &str = "kernel-netlink";
#[cfg(target_os = "macos")]
const KERNEL: &str = "kernel-pfroute";
#[cfg(windows)]
const KERNEL: &str = "kernel-iph";
/// The plugin with the UDP sockets.
#[cfg(not(windows))]
const SOCKET: &str = "socket-default";
#[cfg(windows)]
const SOCKET: &str = "socket-win";
/// charon's own ESP on a TUN device.
const USERSPACE_ESP: &str = "kernel-libipsec";

/// Whether charon does ESP itself: always on macOS, on Linux only for TCP, where ESP has to pass through charon's
/// socket.
pub fn userspace_esp(transport: Transport) -> bool {
    cfg!(any(target_os = "macos", windows)) || transport == Transport::Tcp
}
/// Plugins we load (plus `resolve` when VPN DNS is wanted); `stats` confirms they loaded. One that an installation
/// doesn't have is skipped by charon with a log line.
#[cfg(not(windows))]
pub const PLUGINS: &[&str] = &[
    "random",
    "nonce",
    "openssl",
    "ml",
    "kdf",
    "pem",
    "pkcs1",
    "pkcs8",
    "x509",
    "pubkey",
    "constraints",
    KERNEL,
    SOCKET,
    "vici",
    "eap-identity",
    "eap-mschapv2",
    "eap-gtc",
    "eap-md5",
];
/// The Windows build: no `random` (OpenSSL supplies random numbers there), and strongSwan's own `md4` and
/// `des` for EAP-MSCHAPv2 instead of OpenSSL's legacy module. They come before `openssl`, which offers both
/// algorithms too and then fails to supply them.
#[cfg(windows)]
pub const PLUGINS: &[&str] = &[
    "nonce",
    "md4",
    "des",
    "openssl",
    "ml",
    "kdf",
    "pem",
    "pkcs1",
    "pkcs8",
    "x509",
    "pubkey",
    "constraints",
    KERNEL,
    SOCKET,
    "vici",
    "eap-identity",
    "eap-mschapv2",
    "eap-gtc",
    "eap-md5",
];
/// Plugins without which a FortiGate SSO connection can't work.
const REQUIRED: [&str; 5] = ["openssl", KERNEL, SOCKET, "vici", "eap-mschapv2"];
/// Our socket plugin for IKE and ESP in one TCP stream (third_party/strongswan/plugins/socket-tcpencap).
pub const TCP_SOCKET: &str = "socket-tcpencap";
/// The Wintun adapter's name on Windows (third_party/strongswan/windows/tun_device_wintun.c creates it).
pub const WINTUN_NAME: &str = "gatelinkvpn";
pub const CONN: &str = "gatelinkvpn";
/// The child SA for IPv6. FortiOS has one address family per Phase 2, so IPv6 gets a child SA of its own.
pub const CHILD6: &str = "gatelinkvpn6";

/// The name the TUN device of a TCP session will get: charon's `kernel-libipsec` asks the kernel for `ipsec%d`,
/// which picks the lowest free number. Predicted before charon starts, because the DNS setup is configured with it;
/// the helper checks afterwards that the device exists.
#[cfg(target_os = "linux")]
pub fn next_tun_name() -> Result<IfName, String> {
    (0..64)
        .map(|n| format!("ipsec{n}"))
        .find(|n| !Path::new("/sys/class/net").join(n).exists())
        .ok_or("no free ipsec<N> interface name")?
        .parse()
}

#[cfg(target_os = "linux")]
pub fn charon_binary() -> Option<&'static str> {
    CHARON_PATHS
        .iter()
        .copied()
        .find(|p| Path::new(p).is_file())
}

/// Where strongSwan is inside the app bundle, seen from the bundle's executable
/// (`Contents/MacOS/<app>` → `Contents/Resources/strongswan`).
#[cfg(target_os = "macos")]
fn bundled_charon(exe: &Path) -> Option<PathBuf> {
    Some(
        exe.parent()?
            .parent()?
            .join("Resources/strongswan/libexec/ipsec/charon"),
    )
}

/// charon: the one in the app bundle this program runs from, else a development install (`CHARON_PATHS`).
#[cfg(target_os = "macos")]
pub fn charon_binary() -> Option<&'static str> {
    static FOUND: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    FOUND
        .get_or_init(|| {
            std::env::current_exe()
                .ok()
                .and_then(|exe| bundled_charon(&exe))
                .filter(|p| p.is_file())
                .and_then(|p| p.to_str().map(str::to_owned))
                .or_else(|| {
                    CHARON_PATHS
                        .iter()
                        .find(|p| Path::new(p).is_file())
                        .map(|p| (*p).to_owned())
                })
        })
        .as_deref()
}

/// charon next to this program: `<program's folder>\strongswan\charon-svc.exe`.
#[cfg(windows)]
pub fn charon_binary() -> Option<&'static str> {
    static FOUND: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    FOUND
        .get_or_init(|| {
            let exe = std::env::current_exe().ok()?;
            let p = exe.parent()?.join("strongswan").join("charon-svc.exe");
            p.is_file().then(|| p.to_str().map(str::to_owned))?
        })
        .as_deref()
}

/// The `plugin_dir` line for a charon that may have been moved from the place it was built for (the app
/// bundle): its plugins are next to it, `libexec/ipsec/charon` → `lib/ipsec/plugins`. The setting is our patch.
/// Empty on Linux, where charon is where it was built for, and for a path that can't be written as a value.
fn plugin_dir_line(binary: &str) -> String {
    let dir = Path::new(binary)
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(|prefix| prefix.join("lib/ipsec/plugins"));
    match dir.as_deref().and_then(Path::to_str) {
        Some(d) if cfg!(target_os = "macos") && !d.contains(['"', '\\', '\n']) => {
            format!("\n    plugin_dir = \"{d}\"")
        }
        _ => String::new(),
    }
}

/// The TUN device named in a line of charon's log, if it is the line that reports creating one. macOS numbers
/// utun devices itself, so this is how the helper learns which one is charon's.
pub fn created_tun(line: &str) -> Option<IfName> {
    // Windows: our Wintun device. charon knows it by its fixed GUID; the name people see is always the same.
    if line.contains("created Wintun adapter ") {
        return WINTUN_NAME.parse().ok();
    }
    let (_, name) = line.split_once("created TUN device: ")?;
    name.trim().parse().ok()
}

/// What to tell the user when charon-systemd isn't installed.
pub fn install_hint() -> String {
    gatelinkvpn_core::diag(
        "error",
        "strongSwan isn't installed",
        "it sets up the IPsec connection",
        if cfg!(target_os = "macos") {
            "reinstall the app, which brings its own strongSwan. From source: build it with \
             third_party/strongswan/build-macos.sh"
        } else if cfg!(windows) {
            "reinstall the app, which brings its own strongSwan in the folder \"strongswan\" next to the program"
        } else {
            "reinstall the gatelinkvpn package, which brings its own strongSwan. From source: build it with \
             third_party/strongswan/build-linux.sh, or install your distribution's strongSwan 6 with charon-systemd"
        },
    )
}

pub fn socket_path() -> PathBuf {
    Path::new(RUN_DIR).join("charon.vici")
}
fn conf_path() -> PathBuf {
    Path::new(RUN_DIR).join("strongswan.conf")
}

/// Create the run directory for the system and administrators only.
#[cfg(windows)]
fn make_run_dir() -> Result<(), String> {
    crate::winsys::private_dir(Path::new(RUN_DIR))
}

/// Create /run/gatelinkvpn (0700, root only).
#[cfg(unix)]
fn make_run_dir() -> Result<(), String> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(RUN_DIR)
        .map_err(|e| format!("{RUN_DIR}: {e}"))
}

/// One VPN session at a time: an exclusive lock held for the backend's lifetime (released by the kernel when it
/// exits, also on a crash).
pub fn lock() -> Result<std::fs::File, String> {
    make_run_dir()?;
    lock_at(&Path::new(RUN_DIR).join("lock"))
}

/// Windows: the file is opened without sharing, so a second open fails while the first is held.
#[cfg(windows)]
fn lock_at(path: &Path) -> Result<std::fs::File, String> {
    use std::os::windows::fs::OpenOptionsExt;
    const SHARING_VIOLATION: i32 = 32;
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .share_mode(0)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(SHARING_VIOLATION) => {
                "a VPN session is already running; disconnect it first".to_string()
            }
            _ => format!("{}: {e}", path.display()),
        })
}

#[cfg(unix)]
fn lock_at(path: &Path) -> Result<std::fs::File, String> {
    use std::os::fd::AsRawFd;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // SAFETY: flock(2) on a file descriptor we own
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("a VPN session is already running; disconnect it first".into());
    }
    Ok(f)
}

/// The name under which the VPN's DNS servers are given to resolvconf(8). systemd-resolved's resolvconf needs the
/// real interface. openresolv and Debian's resolvconf take any record name and order records by it: a `lo.` name
/// sorts first, so the VPN's servers are asked before the LAN's.
pub fn resolvconf_name(ifname: &IfName, resolvconf_target: Option<&Path>) -> String {
    match resolvconf_target
        .and_then(|t| t.file_name())
        .and_then(|n| n.to_str())
    {
        Some("resolvectl") => ifname.to_string(),
        _ => format!("lo.{ifname}"),
    }
}

/// What the system's resolvconf links to (`/usr/bin/resolvectl` for systemd-resolved).
pub fn resolvconf_target() -> Option<PathBuf> {
    [
        "/sbin/resolvconf",
        "/usr/sbin/resolvconf",
        "/usr/bin/resolvconf",
    ]
    .iter()
    .find_map(|p| std::fs::canonicalize(p).ok())
}

/// The private strongswan.conf. No secrets: those go over VICI.
/// With `dns_name` (see `resolvconf_name`), the resolve plugin asks the gateway for DNS servers and hands them to the
/// system's resolvconf(8) under that name; it removes them again when the SA goes down. `iface` is the setting since
/// strongSwan 5.9.9, older versions use `iface_prefix` plus the server address. Without a resolvconf the plugin would
/// write `file` instead, so that points into our run directory, never at /etc/resolv.conf.
///
/// The settings section is named after the daemon: `charon-systemd` reads its own, the plain `charon` reads `charon`.
pub fn config(binary: &str, keepalive_s: u32, verbose: bool, dns_name: Option<&str>) -> String {
    config_for(binary, keepalive_s, verbose, dns_name, Transport::Udp)
}

/// `config` for `transport`. TCP: ESP is done by charon itself on a TUN device (`kernel-libipsec`), because only
/// then it passes through charon's socket, which is our `socket-tcpencap`. The helper still owns address and
/// routes: `install_routes = no` for that plugin is our patch.
///
/// macOS has no `resolve` plugin that fits: with `dns_name` set (any value) our `fgattr` plugin asks for the DNS
/// servers and the helper sets them up.
pub fn config_for(
    binary: &str,
    keepalive_s: u32,
    verbose: bool,
    dns_name: Option<&str>,
    transport: Transport,
) -> String {
    let run = RUN_DIR;
    // strongSwan reads the section named like the program, without ".exe"
    let section = Path::new(binary)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.strip_suffix(".exe").unwrap_or(n))
        .unwrap_or("charon-systemd");
    // Windows: charon puts the virtual address on its Wintun adapter itself
    let install_vip = if cfg!(windows) { "yes" } else { "no" };
    let level = if verbose { 2 } else { 1 };
    let mut plugins = PLUGINS
        .iter()
        .flat_map(|p| match (*p, transport) {
            (KERNEL, t) if userspace_esp(t) => vec![USERSPACE_ESP, KERNEL],
            (SOCKET, Transport::Tcp) => vec![TCP_SOCKET],
            (p, _) => vec![p],
        })
        .collect::<Vec<_>>()
        .join(" ");
    let fgattr_dns = if cfg!(any(target_os = "macos", windows)) && dns_name.is_some() {
        "\n            dns = yes"
    } else {
        ""
    };
    let dns_name = dns_name.filter(|_| cfg!(target_os = "linux"));
    let plugin_dir = plugin_dir_line(binary);
    // ours, in the bundled charon only: a distribution's charon logs that it has no such plugin and goes on
    plugins.push_str(" fgattr");
    let mut resolve = String::new();
    if let Some(n) = dns_name {
        plugins.push_str(" resolve ");
        resolve = format!(
            "        resolve {{\n            file = {run}/resolv.conf\n            resolvconf {{\n                iface = {n}\n                iface_prefix = {n}.\n            }}\n        }}\n"
        );
    }
    format!(
        "{section} {{
    load = {plugins}{plugin_dir}
    port = 0
    port_nat_t = 0
    install_routes = no
    install_virtual_ip = {install_vip}
    keep_alive = {keepalive_s}s
    retransmit_tries = 3
    # the largest IKE message accepted (default 10000): a gateway that proves its identity with ML-DSA sends its
    # certificates and signature in one message, 9 kB with a single ML-DSA-65 certificate, more with a chain
    max_packet = 32000
    filelog {{
        stderr {{
            default = {level}
            # fd watcher, SA checkout/checkin, job queue, and the encoder's field-by-field dump of every message
            # (level 1 keeps one summary line per message): noise even when verbose
            wch = 1
            mgr = 1
            job = 1
            enc = 1
            ike_name = yes
        }}
    }}
    journal {{
        default = -1
    }}
    plugins {{
        vici {{
            socket = unix://{run}/charon.vici
        }}
        fgattr {{
            file = {run}/attrs{fgattr_dns}
        }}
        kernel-libipsec {{
            install_routes = no
        }}
{resolve}    }}
}}
"
    )
}

/// Create /run/gatelinkvpn (0700) and write the config (0600). Returns its path.
pub fn write_config(contents: &str) -> Result<PathBuf, String> {
    make_run_dir()?;
    let path = conf_path();
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    o.mode(0o600);
    let mut f = o
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(contents.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

/// OpenSSL's provider modules when they come with this strongSwan (the macOS app bundle:
/// `libexec/ipsec/charon` → `lib/ipsec/ossl-modules`). EAP-MSCHAPv2 needs MD4 from the "legacy" module; without
/// this, OpenSSL looks for it where it was built for, which another Mac doesn't have and a signed app may not
/// load from.
#[cfg(unix)]
fn openssl_modules(binary: &str) -> Option<PathBuf> {
    let dir = Path::new(binary)
        .parent()?
        .parent()?
        .parent()?
        .join("lib/ipsec/ossl-modules");
    dir.is_dir().then_some(dir)
}

/// Variables naming the system's directories, handed on to charon on Windows.
#[cfg(windows)]
const WINDOWS_DIRS: [&str; 7] = [
    "SystemDrive",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
];

/// Start charon with `conf`. On Linux it gets SIGTERM when this thread exits (PR_SET_PDEATHSIG), so call this from
/// the main thread; macOS has nothing like it, there a charon that outlives the helper is stopped by `kill_stale`
/// at the next start. stderr (its log) is piped for the caller to forward.
#[cfg(windows)]
pub fn spawn(binary: &str, conf: &Path) -> Result<Child, String> {
    // Windows programs need a few variables of the system (Winsock doesn't start without SystemRoot); the DLLs
    // are found next to charon, wintun.dll too
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let mut path = std::ffi::OsString::new();
    if let Some(dir) = Path::new(binary).parent() {
        path.push(dir);
        path.push(";");
    }
    path.push(Path::new(&root).join("System32"));
    let mut cmd = Command::new(binary);
    cmd.env_clear()
        .env("STRONGSWAN_CONF", conf)
        .env("SystemRoot", &root)
        .env("PATH", path)
        .env("windir", &root)
        .env("TEMP", Path::new(&root).join("Temp"))
        .env("TMP", Path::new(&root).join("Temp"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // The first start on a PC installs the Wintun driver from wintun.dll; Windows' driver installation fails
    // ("environment variable not found") without the system's directories.
    for name in WINDOWS_DIRS {
        if let Some(v) = std::env::var_os(name) {
            cmd.env(name, v);
        }
    }
    if let Some(dir) = Path::new(binary).parent() {
        cmd.current_dir(dir);
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("cannot start {binary}: {e}"))?;
    // charon ends with this process, however this process ends
    if let Err(e) = crate::winsys::end_with_us(&child) {
        let mut child = child;
        let _ = child.kill();
        return Err(format!("cannot tie {binary} to the helper: {e}"));
    }
    Ok(child)
}

/// Stop charon. Windows has no SIGTERM, and a service has no console to send Ctrl+C through: the SA was ended
/// over VICI before this is called, and when the process is gone Wintun removes the adapter with its address and
/// routes.
#[cfg(windows)]
pub fn stop(child: &mut Child, _grace: Duration) -> Option<std::process::ExitStatus> {
    let _ = child.kill();
    child.wait().ok()
}

/// Stop a charon left behind: every process that runs our charon's program file. The job charon is started in
/// ends it with the helper, so this finds one only if that failed. Returns how many were stopped.
#[cfg(windows)]
pub fn kill_stale() -> usize {
    charon_binary().map_or(0, |b| crate::winsys::kill_running(Path::new(b)))
}

#[cfg(unix)]
pub fn spawn(binary: &str, conf: &Path) -> Result<Child, String> {
    let mut cmd = Command::new(binary);
    cmd.env_clear()
        .env("STRONGSWAN_CONF", conf)
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(dir) = openssl_modules(binary) {
        cmd.env("OPENSSL_MODULES", dir);
    }
    // SAFETY: only async-signal-safe calls between fork and exec
    #[cfg(target_os = "linux")]
    unsafe {
        cmd.pre_exec(|| {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.spawn()
        .map_err(|e| format!("cannot start {binary}: {e}"))
}

/// Stop charon cleanly: SIGTERM (it then removes its SAs and policies), wait up to `grace`, SIGKILL as a last
/// resort. Returns its exit status if it could be collected.
#[cfg(unix)]
pub fn stop(child: &mut Child, grace: Duration) -> Option<std::process::ExitStatus> {
    // SAFETY: kill(2) on our own child's pid
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let t0 = Instant::now();
    while t0.elapsed() < grace {
        if let Ok(Some(st)) = child.try_wait() {
            return Some(st);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    child.wait().ok()
}

/// Wait until charon's VICI socket accepts connections.
pub fn wait_for_socket(child: &mut Child, timeout: Duration) -> Result<Vici, String> {
    let t0 = Instant::now();
    loop {
        if let Ok(v) = Vici::connect(&socket_path()) {
            return Ok(v);
        }
        if let Ok(Some(st)) = child.try_wait() {
            return Err(format!(
                "charon exited during startup ({st}); see the log above"
            ));
        }
        if t0.elapsed() > timeout {
            return Err(format!(
                "charon didn't open its control socket within {}s; see the log above",
                timeout.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[derive(Deserialize, Default)]
struct Stats {
    #[serde(default)]
    plugins: Vec<String>,
}

/// Check that the plugins we need are loaded (`resolve` too when VPN DNS is wanted).
pub fn check_plugins(v: &mut Vici, dns: bool) -> Result<(), String> {
    check_plugins_for(v, dns, Transport::Udp)
}

fn no_tcp() -> String {
    gatelinkvpn_core::diag(
        "error",
        "this strongSwan can't connect over TCP",
        "TCP transport needs the strongSwan that comes with this app; the system's has no TCP support",
        "install the app's package with its bundled strongSwan, or set Advanced → VPN Settings → Transport to UDP",
    )
}

/// Why `binary` can't do `transport`, before it is started: only the charon this app ships has the plugins for TCP,
/// and a charon told to load a socket plugin it doesn't have exits at startup without saying so in plain words.
pub fn tcp_unsupported(binary: &str, transport: Transport) -> Option<String> {
    // macOS only ever runs the strongSwan this app brings
    (cfg!(target_os = "linux") && transport == Transport::Tcp && binary != CHARON_PATHS[0])
        .then(no_tcp)
}

/// `check_plugins` for `transport`: TCP needs the two plugins only the strongSwan this app ships has.
pub fn check_plugins_for(v: &mut Vici, dns: bool, transport: Transport) -> Result<(), String> {
    let s: Stats = v.request(
        Cmd::Stats,
        &Empty {},
        Duration::from_secs(5),
        &mut |_, _| {},
    )?;
    let tcp = transport == Transport::Tcp;
    let loaded = |p: &str| s.plugins.iter().any(|l| l == p);
    if tcp && !(loaded(USERSPACE_ESP) && loaded(TCP_SOCKET)) {
        return Err(no_tcp());
    }
    let needed = REQUIRED
        .into_iter()
        .filter(|p| !(tcp && *p == SOCKET))
        .chain(userspace_esp(transport).then_some(USERSPACE_ESP))
        .chain((dns && cfg!(target_os = "linux")).then_some("resolve"));
    let missing: Vec<&str> = needed.filter(|p| !loaded(p)).collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "strongSwan is missing plugin(s) {}; install the extra plugins (Debian/Ubuntu: `sudo apt install charon-systemd strongswan-swanctl libstrongswan-standard-plugins libcharon-extra-plugins libcharon-extauth-plugins`)",
            missing.join(", ")
        ))
    }
}

#[derive(Clone, Debug)]
pub struct ConnParams {
    pub gateway: Host,
    /// tried in this order when the gateway before doesn't answer
    pub backups: Vec<BackupGateway>,
    pub ike_port: Port,
    pub transport: Transport,
    pub ike_proposals: Vec1<Proposal>,
    pub dh_groups: Vec1<DhGroup>,
    pub kems: Vec<Kem>,
    pub esp_proposals: Vec1<Proposal>,
    pub pfs: bool,
    /// ask for an IPv6 address and IPv6 networks too
    pub ipv6: bool,
    pub local_id: Option<LocalId>,
    pub auth: ClientAuth,
    pub gateway_auth: GatewayAuth,
    pub psk: Option<Secret>,
    pub ppk: Option<PpkRequest>,
}

impl ConnParams {
    /// These settings for the next backup gateway, which leaves the list; None when there is none left.
    pub fn next_backup(&self) -> Option<ConnParams> {
        let mut p = self.clone();
        if p.backups.is_empty() {
            return None;
        }
        let b = p.backups.remove(0);
        p.gateway = b.gateway;
        if let (GatewayAuth::Certificate { name, .. }, Some(n)) = (&mut p.gateway_auth, b.cert_name)
        {
            *name = n;
        }
        Some(p)
    }

    /// The connection `r` asks for; Err when it needs a pre-shared key and has none.
    pub fn from_request(r: &BackendRequest) -> Result<Self, String> {
        r.check()?;
        Ok(ConnParams {
            gateway: r.gateway.clone(),
            backups: r.backup_gateways.clone(),
            ike_port: r.ike_port,
            transport: r.transport,
            ike_proposals: r.ike_proposals.clone(),
            dh_groups: r.dh_groups.clone(),
            kems: r.kems.clone(),
            esp_proposals: r.esp_proposals.clone(),
            pfs: r.pfs,
            ipv6: r.ipv6,
            local_id: r.local_id.clone(),
            auth: r.auth.clone(),
            gateway_auth: r.gateway_auth.clone(),
            psk: r.psk.clone(),
            ppk: r.ppk.clone(),
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum AuthMethod {
    Eap,
    Psk,
    Pubkey,
}

#[derive(Serialize)]
struct AuthSection<'a> {
    auth: AuthMethod,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    eap_id: Option<String>,
    /// the certificate to sign in with; its private key is loaded with `load-key`
    #[serde(skip_serializing_if = "Vec::is_empty")]
    certs: Vec<Der<'a>>,
}

#[derive(Clone, Serialize)]
struct ChildSection {
    remote_ts: Vec<String>,
    esp_proposals: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    if_id_in: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    if_id_out: Option<String>,
}

#[derive(Serialize)]
struct ConnSection<'a> {
    version: u8,
    remote_addrs: Vec<Host>,
    remote_port: Port,
    encap: bool,
    vips: Vec<IpAddr>,
    proposals: Vec<String>,
    keyingtries: u32,
    /// seconds
    dpd_delay: u32,
    /// seconds; 0: the IKE SA is rekeyed, never authenticated again. A SAML token works once, so a
    /// reauthentication could only fail.
    reauth_time: u32,
    /// which post-quantum pre-shared key (RFC 8784) to mix into the keys
    #[serde(skip_serializing_if = "Option::is_none")]
    ppk_id: Option<String>,
    /// fail when the gateway doesn't use the key
    #[serde(skip_serializing_if = "Option::is_none")]
    ppk_required: Option<bool>,
    local: AuthSection<'a>,
    remote: AuthSection<'a>,
    children: BTreeMap<String, ChildSection>,
}

/// The `load-conn` message for `p`.
pub fn conn_message(p: &ConnParams) -> BTreeMap<String, impl Serialize + '_> {
    let local = match &p.auth {
        ClientAuth::Eap { identity, .. } => AuthSection {
            auth: AuthMethod::Eap,
            id: p.local_id.as_ref().map(ToString::to_string),
            eap_id: Some(identity.to_string()),
            certs: vec![],
        },
        ClientAuth::PskOnly => AuthSection {
            auth: AuthMethod::Psk,
            id: p.local_id.as_ref().map(ToString::to_string),
            eap_id: None,
            certs: vec![],
        },
        // without a local ID charon sends the certificate's subject, which is what FortiOS matches a peer by
        ClientAuth::Certificate { cert, .. } => AuthSection {
            auth: AuthMethod::Pubkey,
            id: p.local_id.as_ref().map(ToString::to_string),
            eap_id: None,
            certs: vec![Der(cert.as_der())],
        },
    };
    let remote = match &p.gateway_auth {
        GatewayAuth::Psk => AuthSection {
            auth: AuthMethod::Psk,
            id: None,
            eap_id: None,
            certs: vec![],
        },
        // FortiOS sends its certificate's subject as its identity; charon accepts the certificate only when it
        // chains to a loaded CA certificate and this is its subject
        GatewayAuth::Certificate { name, .. } => AuthSection {
            auth: AuthMethod::Pubkey,
            id: Some(name.to_string()),
            eap_id: None,
            certs: vec![],
        },
    };
    let pfs = p.pfs.then_some((&p.dh_groups, p.kems.as_slice()));
    let if_id = (!userspace_esp(p.transport)).then(|| format!("{IF_ID:#x}"));
    let child = ChildSection {
        remote_ts: vec![Ipv4Net::ALL.to_string()],
        esp_proposals: net::esp_proposals(&p.esp_proposals, pfs),
        // the xfrm interface's id; charon's own ESP on the TUN device (TCP) has no such thing
        if_id_in: if_id.clone(),
        if_id_out: if_id,
    };
    let conn = ConnSection {
        version: 2,
        remote_addrs: vec![p.gateway.clone()],
        remote_port: p.ike_port,
        encap: true,
        // a gateway without an IPv6 pool just assigns none
        vips: if p.ipv6 {
            vec![Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()]
        } else {
            vec![Ipv4Addr::UNSPECIFIED.into()]
        },
        proposals: net::ike_proposals(&p.ike_proposals, &p.dh_groups, &p.kems),
        keyingtries: 1,
        dpd_delay: 30,
        reauth_time: 0,
        ppk_id: p.ppk.as_ref().map(|k| k.id.to_string()),
        ppk_required: p.ppk.as_ref().map(|k| k.required),
        local,
        remote,
        children: {
            let child6 = p.ipv6.then(|| ChildSection {
                remote_ts: vec![Ipv6Net::ALL.to_string()],
                ..child.clone()
            });
            let mut c = BTreeMap::from([(CONN.to_string(), child)]);
            c.extend(child6.map(|c6| (CHILD6.to_string(), c6)));
            c
        },
    };
    BTreeMap::from([(CONN.to_string(), conn)])
}

/// A CA certificate for `load-cert`. charon trusts what is loaded this way for this session only.
#[derive(Serialize)]
struct CaCert<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    flag: &'static str,
    data: Der<'a>,
}

/// DER as a VICI byte string (a plain slice would go out as a list of numbers).
struct Der<'a>(&'a [u8]);

impl Serialize for Der<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self.0)
    }
}

/// A private key for `load-key`.
#[derive(Serialize)]
struct Key<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    data: Der<'a>,
}

/// Load the private key of the certificate the connection signs in with.
fn load_key(v: &mut Vici, key: &gatelinkvpn_core::protocol::PrivateKey) -> Result<(), String> {
    use gatelinkvpn_core::protocol::KeyKind;
    let key = Key {
        kind: match key.kind() {
            KeyKind::Rsa => "rsa",
            KeyKind::Ecdsa => "ecdsa",
            KeyKind::Any => "any",
        },
        data: Der(key.expose_der()),
    };
    let st: Status = v.request(Cmd::LoadKey, &key, Duration::from_secs(5), &mut |_, _| {})?;
    if st.success {
        Ok(())
    } else {
        Err(gatelinkvpn_core::diag(
            "error",
            "the private key can't be used",
            "strongSwan couldn't read it",
            "choose an RSA or ECDSA key as an unencrypted PEM or DER file under Sign-in → Private Key File",
        ))
    }
}

/// Load the CA certificates the gateway's certificate may chain to. Returns how many charon took: a system store
/// can hold a certificate it can't read, which is skipped.
fn load_anchors(v: &mut Vici, anchors: &TrustAnchors) -> Result<usize, String> {
    let system;
    let certs: Vec<&[u8]> = match anchors {
        TrustAnchors::System => {
            system = gatelinkvpn_core::tls::system_anchors()?;
            system.iter().map(Vec::as_slice).collect()
        }
        TrustAnchors::Pinned(certs) => certs.iter().map(|c| c.as_der()).collect(),
    };
    let mut loaded = 0;
    for data in certs {
        let cert = CaCert {
            kind: "X509",
            flag: "CA",
            data: Der(data),
        };
        let st: Status = v.request(Cmd::LoadCert, &cert, Duration::from_secs(5), &mut |_, _| {})?;
        loaded += usize::from(st.success);
    }
    if loaded == 0 {
        return Err("strongSwan accepted none of the CA certificates".into());
    }
    Ok(loaded)
}

#[derive(Serialize)]
enum SharedKind {
    #[serde(rename = "IKE")]
    Ike,
    #[serde(rename = "EAP")]
    Eap,
    #[serde(rename = "PPK")]
    Ppk,
}

#[derive(Serialize)]
struct Shared<'a> {
    id: &'a str,
    #[serde(rename = "type")]
    kind: SharedKind,
    data: &'a str,
    owners: Vec<String>,
}

#[derive(Serialize)]
struct Initiate<'a> {
    ike: &'a str,
    child: &'a str,
    timeout: u32,
    loglevel: i32,
}

#[derive(Serialize)]
struct Terminate<'a> {
    ike: &'a str,
    timeout: u32,
}

#[derive(Serialize)]
struct ListSas<'a> {
    ike: &'a str,
}

#[derive(Deserialize, Default, Debug)]
struct ChildInfo {
    #[serde(rename = "remote-ts", default)]
    remote_ts: Vec<String>,
}

#[derive(Deserialize, Default, Debug)]
struct IkeInfo {
    #[serde(rename = "remote-host", default)]
    remote_host: String,
    #[serde(rename = "local-vips", default)]
    local_vips: Vec<String>,
    #[serde(rename = "child-sas", default)]
    child_sas: BTreeMap<String, ChildInfo>,
}

#[derive(Deserialize, Default)]
struct LogLine {
    #[serde(default)]
    msg: String,
}

/// Turn charon's log of a failed `initiate` into a message the user can act on (see `diag`).
pub fn explain(log: &[String]) -> String {
    explain_with(log, false, false)
}

const NO_ANSWER: &str = "no answer from the gateway";
const NO_ADDRESS: &str = "the gateway's address wasn't found";

/// Whether `error` (from `connect`) says the gateway couldn't be reached at all, so another address of the same VPN
/// is worth a try. A gateway that answered and refused is not: its backups would refuse too.
pub fn unreachable(error: &str) -> bool {
    [NO_ANSWER, NO_ADDRESS]
        .iter()
        .any(|h| error.starts_with(&format!("error: {h}\n")))
}

/// `explain` for a connection that uses a post-quantum pre-shared key when `ppk`: the gateway names no reason when
/// it refuses a login, so the key is one more thing that may be wrong.
pub fn explain_with(log: &[String], ppk: bool, cert: bool) -> String {
    let has = |s: &str| log.iter().any(|l| l.contains(s));
    let (headline, note, help) = if has("initiate aborted") {
        (
            NO_ADDRESS,
            "its name can't be resolved",
            "check Connection → Remote Gateway and the network connection",
        )
    } else if has("PPK required but peer") {
        (
            "the gateway doesn't use the post-quantum pre-shared key",
            "this connection requires the key, the FortiGate has none set for it",
            "set ppk on the FortiGate, or untick Advanced → Phase 1 → Require the gateway to use it",
        )
    } else if cert
        && (has("AUTHENTICATION_FAILED")
            || log
                .iter()
                .any(|l| l.contains("authentication of") && l.contains("failed")))
    {
        (
            "the gateway refused the certificate",
            if ppk {
                "it doesn't accept the CA that issued the certificate or the certificate's name, or it rejected the \
                 post-quantum pre-shared key or its identity"
            } else {
                "it doesn't accept the CA that issued the certificate, or the certificate's name"
            },
            "ask your administrator which certificate the FortiGate expects, and choose it under Sign-in",
        )
    } else if ppk && has("AUTHENTICATION_FAILED") && !has("EAP-MS-CHAPv2 failed") {
        (
            "the gateway refused the login",
            "it rejected the post-quantum pre-shared key or its identity, the SSO token, or the username and password",
            "check PPK and PPK Identity under Advanced → Phase 1 against the FortiGate's, and sign in again",
        )
    } else if has("constraint check failed: identity") {
        (
            "the gateway's certificate is for another name",
            "it is trusted, but its subject isn't the name this connection expects",
            "check Connection → Certificate Name: it must be the certificate's subject, such as CN=vpn.example.com",
        )
    } else if has("no trusted") && has("public key found") || has("no issuer certificate found") {
        (
            "the gateway's certificate isn't trusted",
            "it doesn't chain to a CA certificate this connection trusts",
            "check Connection → CA Certificate File, or ask your administrator which CA issued it",
        )
    } else if has("no private key found") {
        (
            "the certificate can't be used to sign in",
            "strongSwan has no private key that belongs to it",
            "choose the certificate and the key that were made together under Sign-in",
        )
    } else if has("private key of type") && has("not supported") {
        // RSA and ECDSA have an IKEv2 authentication method of their own; every other key signs with the method
        // of RFC 7427, which the gateway must announce
        (
            "the gateway doesn't take a certificate of this kind",
            "it didn't offer the sign-in method an ML-DSA or Ed25519 certificate needs",
            "ask your administrator to turn on digital signature authentication on the FortiGate (phase 1: set \
             digital-signature-auth enable), or sign in with an RSA or ECDSA certificate",
        )
    } else if has("but MAC mismatched") {
        // the gateway's AUTH payload: it signed with a key other than ours
        (
            "the pre-shared key doesn't match the FortiGate's",
            "the gateway proved who it is with a different key",
            "check the key under Connection → Pre-shared Key",
        )
    } else if has("AUTHENTICATION_FAILED")
        || has("EAP-MS-CHAPv2 failed")
        || log
            .iter()
            .any(|l| l.contains("authentication of") && l.contains("failed"))
    {
        (
            "the gateway refused the login",
            "it rejected the SSO token, the username and password, or the pre-shared key",
            "check the pre-shared key and sign in again",
        )
    } else if has("NO_PROPOSAL_CHOSEN") {
        (
            "the gateway accepts none of this connection's proposals",
            "no Phase 1 or Phase 2 proposal or DH group matched the FortiGate's",
            "compare Advanced → Phase 1 and Phase 2 with the FortiGate's settings",
        )
    } else if has("no acceptable traffic selectors found") {
        // the login worked; seen when charon has no local address to put the assigned one on
        (
            "the tunnel couldn't be set up after the login",
            "the gateway accepted the login, but its networks and this computer's tunnel address didn't match",
            "try another network; if it stays, send the log to your administrator",
        )
    } else if has("TS_UNACCEPTABLE") {
        (
            "the gateway refused the requested networks",
            "it didn't accept the traffic selectors",
            "check Advanced → Network → Routing",
        )
    } else if has("parsed IKE_SA_INIT response")
        && log.iter().any(|l| {
            l.contains("retransmit") && l.contains("message ID") && !l.ends_with("message ID 0")
        })
    {
        // FortiOS drops the sign-in without a word when it expects another kind
        (
            "the gateway stopped answering when the sign-in began",
            "it answered the first message, then nothing came back: the FortiGate does this when it expects another \
             kind of sign-in than this connection uses",
            "check with your administrator whether the FortiGate wants a certificate, username and password, or \
             SSO, and set Sign-in to match; if it matches, try TCP under Advanced → VPN Settings → Transport",
        )
    } else if has("giving up after") || has("retransmit") {
        (
            NO_ANSWER,
            "nothing came back on the IKE port",
            "check the Remote Gateway, and the transport and port under Advanced → VPN Settings",
        )
    } else {
        (
            "the IPsec connection failed",
            "charon gave no reason this app recognises",
            "the log has charon's messages",
        )
    };
    gatelinkvpn_core::diag("error", headline, note, help)
}

/// Load the connection and secrets, initiate, and return what the gateway assigned. Log lines go to `log`.
pub fn connect(
    v: &mut Vici,
    p: &ConnParams,
    stop: &AtomicBool,
    log: &dyn Fn(String),
) -> Result<Established, String> {
    let stop = &|| stop.load(Ordering::SeqCst);
    if let GatewayAuth::Certificate { name, anchors } = &p.gateway_auth {
        let n = load_anchors(v, anchors)?;
        log(format!(
            "the gateway must show a certificate for {name} from one of {n} trusted CA certificate(s)"
        ));
    }
    let st: Status = v.request(
        Cmd::LoadConn,
        &conn_message(p),
        Duration::from_secs(5),
        &mut |_, _| {},
    )?;
    if !st.success && !p.kems.is_empty() {
        return Err(gatelinkvpn_core::diag(
            "error",
            "this strongSwan can't do the post-quantum key exchange",
            "it refused the proposals with ML-KEM, which need strongSwan 6.0 or newer",
            "install this app's own strongSwan package, or choose Classical under Advanced → Phase 1",
        ));
    }
    st.check("loading the connection")?;
    let mut shared = Vec::new();
    if let Some(psk) = &p.psk {
        shared.push(Shared {
            id: "gatelinkvpn-psk",
            kind: SharedKind::Ike,
            data: psk.expose(),
            owners: vec![],
        });
    }
    if let ClientAuth::Eap { identity, secret } = &p.auth {
        shared.push(Shared {
            id: "gatelinkvpn-eap",
            kind: SharedKind::Eap,
            data: secret.expose(),
            owners: vec![identity.to_string()],
        });
    }
    if let Some(k) = &p.ppk {
        shared.push(Shared {
            id: "gatelinkvpn-ppk",
            kind: SharedKind::Ppk,
            data: k.secret.expose(),
            owners: vec![k.id.to_string()],
        });
    }
    for s in &shared {
        let st: Status = v.request(Cmd::LoadShared, s, Duration::from_secs(5), &mut |_, _| {})?;
        st.check("loading the secrets")?;
    }
    if let ClientAuth::Certificate { key, .. } = &p.auth {
        load_key(v, key)?;
        log("signing in with the certificate".into());
    }
    // what an earlier attempt's gateway pushed must not count for this one
    let _ = std::fs::remove_file(attrs_path());
    v.register(EventName::ControlLog)?;
    let mut lines = Vec::new();
    let req = Initiate {
        ike: CONN,
        child: CONN,
        timeout: 30000,
        loglevel: 1,
    };
    // only to explain a failure: charon's stderr (forwarded to the log) already has every line
    let st: Status = v.request_until(
        Cmd::Initiate,
        &req,
        Duration::from_secs(40),
        stop,
        &mut |_, body| {
            if let Ok(l) = serde_vici::from_slice::<LogLine>(body) {
                lines.push(l.msg);
            }
        },
    )?;
    if !st.success {
        return Err(explain_with(
            &lines,
            p.ppk.is_some(),
            matches!(p.auth, ClientAuth::Certificate { .. }),
        ));
    }
    // an SA we can't use (no virtual IP, IPv6 gateway) must not stay up at the gateway
    let mut est = established(v, log).inspect_err(|_| terminate(v))?;
    if est.v6.vip.is_some() {
        // the gateway gave an IPv6 address: its IPv6 Phase 2 is a second child SA
        let req = Initiate {
            ike: CONN,
            child: CHILD6,
            timeout: 15000,
            loglevel: 1,
        };
        let st: Result<Status, String> = v.request_until(
            Cmd::Initiate,
            &req,
            Duration::from_secs(20),
            stop,
            &mut |_, _| {},
        );
        if matches!(&st, Err(e) if e == crate::vici::STOPPED) {
            return Err(crate::vici::STOPPED.into());
        }
        if matches!(st, Ok(Status { success: true, .. })) {
            est = established(v, log).inspect_err(|_| terminate(v))?;
        } else {
            log(
                "IPv6: the gateway gave an address but set up no IPv6 Phase 2; going on with IPv4 only"
                    .into(),
            );
            est.v6 = Established6::default();
        }
    }
    let pushed = crate::attrs::read(&attrs_path(), log);
    est.split_include = pushed.split_include;
    if est.v6.vip.is_some() {
        est.v6.split_include = pushed.split_include6;
    }
    est.dns = pushed.dns;
    if est.dns.is_empty() {
        // Linux: the `resolve` plugin asked for them and has set them up; the helper only checks the routes to them
        est.dns = installed_dns(&lines);
    }
    est.dns_domains = pushed.dns_domains;
    Ok(est)
}

/// The DNS servers that strongSwan's `resolve` plugin says it installed, from charon's log of the connection
/// attempt ("installing DNS server 10.1.2.3 via resolvconf", or "... to `<file>`"), without repeats. A plugin whose
/// attribute another plugin asked for is never shown it, so the log is the only place to learn them.
pub fn installed_dns(lines: &[String]) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for l in lines {
        let ip = l
            .split_once("installing DNS server ")
            .and_then(|(_, rest)| rest.split(' ').next())
            .and_then(|a| a.parse().ok());
        if let Some(ip) = ip
            && !out.contains(&ip)
            && out.len() < 8
        {
            out.push(ip);
        }
    }
    out
}

/// The virtual IP and remote traffic selectors of our SA (`list-sas`).
pub fn established(v: &mut Vici, log: &dyn Fn(String)) -> Result<Established, String> {
    // charon streams list-sas results as list-sa events, only to clients registered for them
    v.register(EventName::ListSa)?;
    let mut found: Option<IkeInfo> = None;
    let _: Empty = v.request(
        Cmd::ListSas,
        &ListSas { ike: CONN },
        Duration::from_secs(5),
        &mut |name, body| {
            if name == EventName::ListSa
                && let Ok(mut m) = serde_vici::from_slice::<BTreeMap<String, IkeInfo>>(body)
            {
                found = m.remove(CONN);
            }
        },
    )?;
    let ike = found.ok_or("the IKE SA vanished right after it came up")?;
    let vip = ike
        .local_vips
        .iter()
        .find_map(|a| a.parse::<Ipv4Addr>().ok())
        .ok_or("the gateway assigned no IPv4 address (Mode Config)")?;
    // IPv6 where the network reaches the gateway through NAT64
    let gateway = ike
        .remote_host
        .parse::<IpAddr>()
        .map_err(|_| format!("gateway address {:?} isn't an IP address", ike.remote_host))?;
    let vip6 = ike
        .local_vips
        .iter()
        .find_map(|a| a.parse::<Ipv6Addr>().ok());
    let mut remote_ts = Vec::new();
    let mut remote_ts6 = Vec::new();
    for t in ike.child_sas.values().flat_map(|c| c.remote_ts.iter()) {
        if let Ok(n) = t.parse::<Ipv4Net>() {
            remote_ts.push(n);
        } else if let Ok(n) = t.parse::<Ipv6Net>() {
            // without an IPv6 address there is nothing to send to them from
            if vip6.is_some() {
                remote_ts6.push(n);
            }
        } else {
            log(format!(
                "ignoring traffic selector {t} (only networks are supported)"
            ));
        }
    }
    Ok(Established {
        gateway,
        vip,
        remote_ts,
        split_include: Vec::new(),
        dns: Vec::new(),
        dns_domains: Vec::new(),
        v6: Established6 {
            vip: vip6,
            remote_ts: remote_ts6,
            split_include: Vec::new(),
        },
    })
}

#[derive(Deserialize, Default)]
struct UpDown {
    #[serde(default)]
    up: bool,
}

/// An `ike-updown` event body that reports the SA going down (the `up` key is only present when it comes up).
pub fn is_down(body: &[u8]) -> bool {
    serde_vici::from_slice::<UpDown>(body)
        .map(|u| !u.up)
        .unwrap_or(false)
}

/// End the SA (best effort; also fine if it's already gone).
pub fn terminate(v: &mut Vici) {
    let _: Result<Status, String> = v.request(
        Cmd::Terminate,
        &Terminate {
            ike: CONN,
            timeout: 5000,
        },
        Duration::from_secs(8),
        &mut |_, _| {},
    );
}

/// Stop a charon left behind by a crashed session. Ours are recognised by the environment we start them with, which
/// no other process (such as the system's strongSwan) has. Waits until they're gone, so a new instance doesn't race
/// them for the control socket. Returns how many were stopped.
#[cfg(target_os = "linux")]
pub fn kill_stale() -> usize {
    let mark = format!("STRONGSWAN_CONF={}", conf_path().display());
    pids_with_env(&mark)
        .into_iter()
        .filter(|&pid| sigterm_and_wait(pid, Duration::from_secs(5)))
        .count()
}

/// Stop a charon left behind by a crashed session: the process named in the pid file charon keeps in our run
/// directory (which only root can write), if it still is a charon. Waits until it's gone, so a new instance
/// doesn't find the old pid file in use. Returns how many were stopped.
#[cfg(target_os = "macos")]
pub fn kill_stale() -> usize {
    let pid_file = Path::new(RUN_DIR).join("charon.pid");
    let pid = std::fs::read_to_string(&pid_file)
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|&pid| pid > 1 && process_name(pid).as_deref() == Some("charon"));
    usize::from(pid.is_some_and(|pid| sigterm_and_wait(pid, Duration::from_secs(5))))
}

/// The file name of the program `pid` runs, or None when there is no such process.
#[cfg(target_os = "macos")]
fn process_name(pid: i32) -> Option<String> {
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: proc_pidpath writes at most the given number of bytes into our buffer
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    let path = std::str::from_utf8(buf.get(..usize::try_from(n).ok().filter(|&n| n > 0)?)?).ok()?;
    Some(Path::new(path).file_name()?.to_str()?.to_owned())
}

/// Processes whose environment contains the exact entry `entry` ("KEY=value").
#[cfg(target_os = "linux")]
fn pids_with_env(entry: &str) -> Vec<i32> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return vec![];
    };
    dir.flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|pid| {
            std::fs::read(format!("/proc/{pid}/environ"))
                .is_ok_and(|env| env.split(|&b| b == 0).any(|kv| kv == entry.as_bytes()))
        })
        .collect()
}

/// Whether `pid` has exited (a zombie counts as exited).
#[cfg(target_os = "linux")]
fn gone(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |s| {
        s.rsplit(") ").next().is_some_and(|r| r.starts_with('Z'))
    })
}

/// Whether `pid` has exited. A charon whose helper died belongs to launchd, which collects it at once, so no
/// zombie stays behind.
#[cfg(target_os = "macos")]
fn gone(pid: i32) -> bool {
    // SAFETY: signal 0 only checks that the process exists
    unsafe { libc::kill(pid, 0) != 0 }
}

/// SIGTERM `pid` and wait until it has exited. False if it couldn't be signalled.
#[cfg(unix)]
fn sigterm_and_wait(pid: i32, grace: Duration) -> bool {
    // SAFETY: plain kill(2)
    if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
        return false;
    }
    let t0 = Instant::now();
    while !gone(pid) && t0.elapsed() < grace {
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn params() -> ConnParams {
        use gatelinkvpn_core::protocol::EapIdentity;
        use vec1::vec1;
        ConnParams {
            gateway: "vpn.example.com".parse().unwrap(),
            backups: vec![],
            ike_port: Port::new(500).unwrap(),
            transport: Transport::Udp,
            ike_proposals: vec1!["aes128-sha1".parse().unwrap()],
            dh_groups: vec1![DhGroup::Ecp384],
            kems: vec![],
            esp_proposals: vec1!["aes128-sha1".parse().unwrap()],
            pfs: false,
            ipv6: false,
            local_id: None,
            auth: ClientAuth::Eap {
                identity: EapIdentity::Uid("0123456789ABCDEF0123456789ABCDEF".parse().unwrap()),
                secret: Secret::new("token-secret".into()).unwrap(),
            },
            gateway_auth: GatewayAuth::Psk,
            psk: Some(Secret::new("psk-secret".into()).unwrap()),
            ppk: None,
        }
    }

    #[test]
    fn a_ppk_is_named_in_the_connection_but_its_secret_is_not() {
        let text = |p: &ConnParams| {
            String::from_utf8_lossy(&serde_vici::to_vec(&conn_message(p)).unwrap()).into_owned()
        };
        let mut p = params();
        assert!(
            !text(&p).contains("ppk"),
            "no PPK: charon isn't told of one"
        );
        p.ppk = Some(PpkRequest {
            id: "office-ppk".parse().unwrap(),
            secret: Secret::new("ppk-secret".into()).unwrap(),
            required: true,
        });
        let t = text(&p);
        assert!(t.contains("ppk_id") && t.contains("office-ppk"), "{t}");
        assert!(t.contains("ppk_required"), "{t}");
        assert!(
            !t.contains("ppk-secret"),
            "the key goes in load-shared only"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn config_has_no_secrets_and_the_right_settings() {
        let c = config("/usr/bin/charon-systemd", 20, false, None);
        for want in [
            "port = 0",
            "port_nat_t = 0",
            "install_routes = no",
            "install_virtual_ip = no",
            "keep_alive = 20s",
            "max_packet = 32000",
            "socket = unix:///run/gatelinkvpn/charon.vici",
            "eap-mschapv2",
        ] {
            assert!(c.contains(want), "missing {want:?} in\n{c}");
        }
        assert!(!c.contains("secret"));
        assert!(
            !c.contains("resolve"),
            "no VPN DNS wanted: no resolve plugin, so charon doesn't even ask for it"
        );
    }

    #[test]
    fn the_settings_section_is_named_after_the_daemon() {
        assert!(
            config("/usr/sbin/charon-systemd", 20, false, None).starts_with("charon-systemd {")
        );
        assert!(config("/usr/lib/gatelinkvpn/charon", 20, false, None).starts_with("charon {"));
        let c = config("/usr/lib/gatelinkvpn/charon", 20, false, None);
        assert!(
            c.contains(" ml ") && c.contains(" x509 "),
            "ML-KEM and certificates:\n{c}"
        );
    }

    #[test]
    fn a_certificate_sign_in_sends_the_certificate_and_loads_its_key() {
        use gatelinkvpn_core::protocol::{CertDer, KeyKind, PrivateKey};
        let der = include_bytes!("../../core/testdata/client/ec.der");
        let mut p = params();
        p.gateway_auth = GatewayAuth::Certificate {
            name: "CN=vpn.example.com".parse().unwrap(),
            anchors: TrustAnchors::System,
        };
        p.psk = None;
        p.auth = ClientAuth::Certificate {
            cert: CertDer::new(der.to_vec()).unwrap(),
            key: PrivateKey::new(KeyKind::Ecdsa, vec![0x30, 0x03, 0x02, 0x01, 0x2a]).unwrap(),
        };
        let bytes = serde_vici::to_vec(&conn_message(&p)).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.contains("certs") && text.contains("alice test"),
            "{text:?}"
        );
        assert!(!text.contains("psk") && !text.contains("eap"), "{text:?}");
        assert!(
            bytes.windows(der.len()).any(|w| w == der),
            "the certificate goes out as one byte string"
        );
        let key = serde_vici::to_vec(&Key {
            kind: "ecdsa",
            data: Der(&[0x30, 0x03, 0x02, 0x01, 0x2a]),
        })
        .unwrap();
        assert!(String::from_utf8_lossy(&key).contains("ecdsa"));
        assert!(
            key.ends_with(&[0, 5, 0x30, 0x03, 0x02, 0x01, 0x2a]),
            "{key:?}"
        );
    }

    #[test]
    fn a_refused_certificate_and_a_silent_gateway_are_explained() {
        let refused = ["received AUTHENTICATION_FAILED notify error".to_string()];
        assert!(
            explain_with(&refused, false, true).contains("the gateway refused the certificate")
        );
        assert!(explain_with(&refused, false, false).contains("the gateway refused the login"));
        let e = explain_with(&refused, true, true);
        assert!(
            e.contains("refused the certificate") && e.contains("post-quantum"),
            "{e}"
        );
        let e = explain(&["private key of type ML_DSA_65 not supported".into()]);
        assert!(e.contains("digital-signature-auth enable"), "{e}");
        let e = explain(&["no private key found for 'CN=alice'".into()]);
        assert!(
            e.contains("the certificate can't be used to sign in"),
            "{e}"
        );
        let silent = [
            "parsed IKE_SA_INIT response 0 [ SA KE No N(NATD_S_IP) N(NATD_D_IP) ]".to_string(),
            "retransmit 1 of request with message ID 2".into(),
        ];
        let e = explain(&silent);
        assert!(
            e.contains("stopped answering when the sign-in began"),
            "{e}"
        );
        assert!(!unreachable(&e), "its backups would do the same");
        assert!(unreachable(&explain(&silent[1..])), "no answer at all");
        let first = [
            silent[0].clone(),
            "retransmit 1 of request with message ID 0".into(),
        ];
        assert!(!explain(&first).contains("stopped answering"));
    }

    #[test]
    fn a_certificate_gateway_is_matched_by_its_subject_and_gets_no_psk() {
        use gatelinkvpn_core::protocol::EapIdentity;
        let mut p = params();
        p.gateway_auth = GatewayAuth::Certificate {
            name: "CN=vpn.example.com".parse().unwrap(),
            anchors: TrustAnchors::System,
        };
        p.psk = None;
        p.kems = vec![Kem::MlKem1024, Kem::MlKem768];
        p.pfs = true;
        p.ike_proposals = vec1::vec1!["aes256gcm-prfsha384".parse().unwrap()];
        p.esp_proposals = p.ike_proposals.clone();
        p.auth = ClientAuth::Eap {
            identity: EapIdentity::Uid("0123456789ABCDEF0123456789ABCDEF".parse().unwrap()),
            secret: Secret::new("token-secret".into()).unwrap(),
        };
        let bytes = serde_vici::to_vec(&conn_message(&p)).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        for want in [
            "pubkey",
            "CN=vpn.example.com",
            "aes256gcm16-prfsha384-ecp384-ke1_mlkem1024",
            "aes256gcm16-prfsha384-ecp384-ke1_mlkem768",
            "aes256gcm16-ecp384-ke1_mlkem1024",
            "reauth_time",
        ] {
            assert!(text.contains(want), "missing {want:?} in {text:?}");
        }
        assert!(!text.contains("psk"), "{text:?}");
        // a certificate goes out as one byte string
        let der = [0x30u8, 0x03, 0x01, 0x02, 0x03];
        let msg = serde_vici::to_vec(&CaCert {
            kind: "X509",
            flag: "CA",
            data: Der(&der),
        })
        .unwrap();
        assert!(msg.windows(der.len()).any(|w| w == der), "{msg:?}");
    }

    #[test]
    fn certificate_failures_say_what_to_check() {
        let e = explain(&[
            "authentication of 'CN=vpn.example.com' with ECDSA-384 signature successful".into(),
            "constraint check failed: identity 'CN=other' (ID_DER_ASN1_DN) required, not matched by 'CN=vpn.example.com' (ID_DER_ASN1_DN)".into(),
        ]);
        assert!(
            e.starts_with("error: the gateway's certificate is for another name\n"),
            "{e}"
        );
        let e = explain(&["no trusted ECDSA public key found for 'CN=vpn.example.com'".into()]);
        assert!(
            e.starts_with("error: the gateway's certificate isn't trusted\n"),
            "{e}"
        );
    }

    #[test]
    fn resolvconf_name_suits_the_implementation() {
        let ifn: IfName = "gatelinkvpn0".parse().unwrap();
        // systemd-resolved's resolvconf needs the real interface
        assert_eq!(
            resolvconf_name(&ifn, Some(Path::new("/usr/bin/resolvectl"))),
            "gatelinkvpn0"
        );
        // openresolv / Debian resolvconf: a lo.* record sorts before the LAN's, so VPN servers are asked first
        assert_eq!(
            resolvconf_name(&ifn, Some(Path::new("/usr/sbin/resolvconf.openresolv"))),
            "lo.gatelinkvpn0"
        );
        assert_eq!(resolvconf_name(&ifn, None), "lo.gatelinkvpn0");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn tcp_needs_the_bundled_charon() {
        assert_eq!(tcp_unsupported(CHARON_PATHS[0], Transport::Tcp), None);
        assert_eq!(
            tcp_unsupported("/usr/sbin/charon-systemd", Transport::Udp),
            None
        );
        let e = tcp_unsupported("/usr/sbin/charon-systemd", Transport::Tcp).unwrap();
        assert!(
            e.starts_with("error: this strongSwan can't connect over TCP\n"),
            "{e}"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn tcp_swaps_the_kernel_esp_and_udp_socket_for_ours() {
        let load = |c: &str| {
            c.lines()
                .find(|l| l.contains("load = "))
                .unwrap()
                .to_owned()
        };
        let udp = load(&config_for(
            "/usr/lib/gatelinkvpn/charon",
            20,
            false,
            None,
            Transport::Udp,
        ));
        assert!(udp.contains(" kernel-netlink socket-default "), "{udp}");
        assert!(!udp.contains("libipsec") && !udp.contains("tcpencap"));
        let c = config_for(
            "/usr/lib/gatelinkvpn/charon",
            20,
            false,
            None,
            Transport::Tcp,
        );
        let tcp = load(&c);
        assert!(
            tcp.contains(" kernel-libipsec kernel-netlink socket-tcpencap "),
            "{tcp}"
        );
        assert!(!tcp.contains("socket-default"));
        // the helper routes, as with the xfrm interface (our patch to kernel-libipsec)
        assert!(c.contains("kernel-libipsec {\n            install_routes = no\n"));
        assert!(c.contains("install_routes = no\n    install_virtual_ip = no\n"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_tcp_connection_has_no_xfrm_interface_id() {
        let text = |p: &ConnParams| {
            String::from_utf8_lossy(&serde_vici::to_vec(&conn_message(p)).unwrap()).into_owned()
        };
        let mut p = params();
        assert!(text(&p).contains("if_id_in"));
        p.transport = Transport::Tcp;
        p.ike_port = Port::new(4500).unwrap();
        let t = text(&p);
        assert!(!t.contains("if_id_in") && !t.contains("if_id_out"), "{t}");
    }

    #[test]
    fn the_dns_servers_the_resolve_plugin_installed_are_read_from_the_log() {
        let lines: Vec<String> = [
            "installing new virtual IP 10.212.134.10",
            "installing DNS server 192.168.179.1 via resolvconf",
            "installing DNS server fd00:179::1 to /run/gatelinkvpn/resolv.conf",
            "installing DNS server 192.168.179.1 via resolvconf",
            "installing DNS server nonsense via resolvconf",
            "adding DNS server failed",
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            installed_dns(&lines),
            [
                "192.168.179.1".parse::<IpAddr>().unwrap(),
                "fd00:179::1".parse().unwrap()
            ]
        );
        assert!(installed_dns(&[]).is_empty());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn config_asks_our_plugin_for_the_split_networks() {
        let c = config("/usr/lib/gatelinkvpn/charon", 20, false, None);
        assert!(c.contains(" fgattr\n"), "loaded last: {c}");
        assert!(c.contains("fgattr {\n            file = /run/gatelinkvpn/attrs\n"));
        assert_eq!(attrs_path(), Path::new("/run/gatelinkvpn/attrs"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn config_hands_dns_to_resolvconf_for_our_interface() {
        let c = config(
            "/usr/bin/charon-systemd",
            20,
            false,
            Some("lo.gatelinkvpn0"),
        );
        // iface for strongSwan >= 5.9.9, iface_prefix (prefix + server address) for older versions
        assert!(
            c.contains(" resolve ")
                && c.contains("iface = lo.gatelinkvpn0")
                && c.contains("iface_prefix = lo.gatelinkvpn0."),
            "{c}"
        );
        // without any resolvconf, the resolve plugin would rewrite this file instead: never /etc/resolv.conf
        assert!(c.contains("file = /run/gatelinkvpn/resolv.conf"), "{c}");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn conn_message_shape() {
        let m = serde_vici::to_vec(&conn_message(&params())).unwrap();
        let s = String::from_utf8_lossy(&m);
        for want in [
            "remote_addrs",
            "vpn.example.com",
            "encap",
            "if_id_in",
            "0x5a17",
            "eap_id",
            "0123456789ABCDEF0123456789ABCDEF",
            "aes128-sha1-ecp384",
        ] {
            assert!(s.contains(want), "missing {want:?}");
        }
        // VICI key/value element: type 3, key length, key, u16 value length, value
        let kv = |k: &str, v: &str| {
            let mut e = vec![3, k.len() as u8];
            e.extend(k.as_bytes());
            e.extend((v.len() as u16).to_be_bytes());
            e.extend(v.as_bytes());
            e
        };
        let has = |needle: Vec<u8>| m.windows(needle.len()).any(|w| w == needle.as_slice());
        for (k, v) in [
            ("version", "2"),
            ("remote_port", "500"),
            ("encap", "yes"),
            ("keyingtries", "1"),
            ("dpd_delay", "30"),
            ("auth", "eap"),
        ] {
            assert!(has(kv(k, v)), "{k} = {v} missing");
        }
        assert!(
            !s.contains("token-secret") && !s.contains("psk-secret"),
            "secrets only go over load-shared"
        );
    }

    #[test]
    fn a_refused_login_names_the_ppk_when_one_is_used() {
        let log = ["received AUTHENTICATION_FAILED notify error".to_string()];
        assert!(!explain(&log).contains("post-quantum"));
        let e = explain_with(&log, true, false);
        assert!(e.contains("PPK Identity under Advanced → Phase 1"), "{e}");
        let e = explain_with(
            &["PPK required but peer does not support PPK".into()],
            true,
            false,
        );
        assert!(
            e.contains("the gateway doesn't use the post-quantum pre-shared key"),
            "{e}"
        );
    }

    #[test]
    fn backups_are_tried_only_when_the_gateway_is_unreachable() {
        let e = |l: &str| explain(&[l.to_string()]);
        assert!(unreachable(&e("giving up after 3 retransmits")));
        assert!(unreachable(&e(
            "unable to resolve vpn.example.com, initiate aborted"
        )));
        assert!(!unreachable(&e(
            "received AUTHENTICATION_FAILED notify error"
        )));
        assert!(!unreachable(&e("received NO_PROPOSAL_CHOSEN notify error")));
        assert!(!unreachable(&e("something else")));

        let mut p = params();
        assert!(p.next_backup().is_none());
        p.gateway_auth = GatewayAuth::Certificate {
            name: "CN=vpn.example.com".parse().unwrap(),
            anchors: TrustAnchors::System,
        };
        p.backups = vec![
            BackupGateway {
                gateway: "vpn2.example.com".parse().unwrap(),
                cert_name: Some("CN=vpn2.example.com".parse().unwrap()),
            },
            BackupGateway {
                gateway: "192.0.2.9".parse().unwrap(),
                cert_name: None,
            },
        ];
        let name = |p: &ConnParams| match &p.gateway_auth {
            GatewayAuth::Certificate { name, .. } => name.to_string(),
            GatewayAuth::Psk => String::new(),
        };
        let b = p.next_backup().unwrap();
        assert_eq!(
            (b.gateway.to_string(), name(&b), b.backups.len()),
            ("vpn2.example.com".into(), "CN=vpn2.example.com".into(), 1)
        );
        let c = b.next_backup().unwrap();
        assert_eq!(c.gateway.to_string(), "192.0.2.9");
        assert_eq!(
            name(&c),
            "CN=vpn2.example.com",
            "no name of its own: the one before stays"
        );
        assert!(c.next_backup().is_none());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn the_install_hint_points_at_the_package_that_brings_strongswan() {
        let h = install_hint();
        assert!(h.contains("reinstall the gatelinkvpn package"), "{h}");
        assert!(h.contains("build-linux.sh"), "and the way from source: {h}");
    }

    #[test]
    fn one_session_at_a_time() {
        let path =
            std::env::temp_dir().join(format!("gatelinkvpn-lock-test-{}", std::process::id()));
        let first = lock_at(&path).unwrap();
        assert_eq!(
            lock_at(&path).unwrap_err(),
            "a VPN session is already running; disconnect it first"
        );
        drop(first);
        // a process another test is starting has a copy of our descriptor, and so the lock, until it execs
        use std::time::{Duration, Instant};
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut again = lock_at(&path);
        while again.is_err() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
            again = lock_at(&path);
        }
        assert!(again.is_ok(), "free again once the holder is gone");
        let _ = std::fs::remove_file(path);
    }

    /// What differs on macOS: charon always does ESP itself, and our plugin fetches the DNS servers.
    #[cfg(target_os = "macos")]
    mod macos {
        use super::super::*;

        #[test]
        fn charon_does_esp_itself_for_both_transports() {
            let udp = config_for("/x/charon", 20, false, None, Transport::Udp);
            assert!(udp.starts_with("charon {"), "{udp}");
            assert!(
                udp.contains(" kernel-libipsec kernel-pfroute socket-default "),
                "{udp}"
            );
            let tcp = config_for("/x/charon", 20, false, None, Transport::Tcp);
            assert!(
                tcp.contains(" kernel-libipsec kernel-pfroute socket-tcpencap "),
                "{tcp}"
            );
            for c in [&udp, &tcp] {
                assert!(!c.contains("netlink"), "{c}");
                assert!(c.contains("install_virtual_ip = no"));
                assert!(c.contains("kernel-libipsec {\n            install_routes = no"));
                assert!(c.contains("socket = unix:///var/run/gatelinkvpn/charon.vici"));
                assert!(!c.contains("dns = yes"), "DNS only when asked for");
            }
            assert_eq!(tcp_unsupported("/x/charon", Transport::Tcp), None);
        }

        #[test]
        fn a_moved_charon_is_told_where_its_plugins_are() {
            let b =
                "/Applications/GateLink VPN.app/Contents/Resources/strongswan/libexec/ipsec/charon";
            let c = config_for(b, 20, false, None, Transport::Udp);
            assert!(
                c.contains(
                    "\n    plugin_dir = \"/Applications/GateLink VPN.app/Contents/Resources/strongswan/lib/ipsec/plugins\"\n"
                ),
                "{c}"
            );
            assert_eq!(plugin_dir_line("/x/a\"b/libexec/ipsec/charon"), "");
            assert_eq!(
                bundled_charon(Path::new("/A/X.app/Contents/MacOS/gatelinkvpn")).unwrap(),
                Path::new("/A/X.app/Contents/Resources/strongswan/libexec/ipsec/charon")
            );
        }

        #[test]
        fn dns_servers_come_through_our_plugin_not_resolve() {
            let c = config_for("/x/charon", 20, false, Some("any"), Transport::Udp);
            assert!(
                c.contains(
                    "fgattr {\n            file = /var/run/gatelinkvpn/attrs\n            dns = yes\n"
                ),
                "{c}"
            );
            assert!(!c.contains("resolve"), "{c}");
        }

        #[test]
        fn the_install_hint_names_the_macos_build() {
            let h = install_hint();
            assert!(
                h.contains("build-macos.sh") && !h.contains("package"),
                "{h}"
            );
        }

        #[test]
        fn a_process_is_known_by_the_program_it_runs() {
            let mut c = Command::new("/bin/sleep").arg("30").spawn().unwrap();
            assert_eq!(process_name(c.id() as i32).as_deref(), Some("sleep"));
            let _ = c.kill();
            let _ = c.wait();
            assert_eq!(process_name(c.id() as i32), None);
        }
    }

    #[test]
    fn openssl_modules_are_used_only_when_they_come_with_charon() {
        let dir = std::env::temp_dir().join(format!("fgom{}", std::process::id()));
        let charon = dir.join("libexec/ipsec/charon");
        assert_eq!(openssl_modules(charon.to_str().unwrap()), None);
        std::fs::create_dir_all(dir.join("lib/ipsec/ossl-modules")).unwrap();
        assert_eq!(
            openssl_modules(charon.to_str().unwrap()),
            Some(dir.join("lib/ipsec/ossl-modules"))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_tun_device_is_read_from_charons_log() {
        assert_eq!(
            created_tun("00[LIB] created TUN device: utun11").map(|n| n.to_string()),
            Some("utun11".into())
        );
        assert_eq!(created_tun("00[LIB] created TUN device: ../x"), None);
        assert_eq!(
            created_tun("00[LIB] created Wintun adapter {F61B5E0C-5A7D-4C3A-9A1E-0C7E5D2B4A11}")
                .map(|n| n.to_string()),
            Some("gatelinkvpn".into())
        );
        assert_eq!(created_tun("15[KNL] interface utun11 appeared"), None);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn finds_our_processes_by_their_environment() {
        let mark = format!("GATELINKVPN_TEST_MARK={}", std::process::id());
        let (k, v) = mark.split_once('=').unwrap();
        let mut c = Command::new("sleep").arg("30").env(k, v).spawn().unwrap();
        // spawn returns mid-exec, before the kernel has filled in /proc/<pid>/environ
        let t0 = Instant::now();
        while pids_with_env(&mark).is_empty() && t0.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(pids_with_env(&mark), [c.id() as i32]);
        let _ = c.kill();
        let _ = c.wait();
        assert!(pids_with_env(&mark).is_empty());
    }

    #[test]
    fn sigterm_and_wait_returns_once_the_process_is_gone() {
        let mut c = Command::new("sleep").arg("30").spawn().unwrap();
        assert!(sigterm_and_wait(c.id() as i32, Duration::from_secs(3)));
        let _ = c.wait();
        assert!(
            !sigterm_and_wait(c.id() as i32, Duration::from_secs(1)),
            "nothing left to signal"
        );
    }

    #[test]
    fn stop_sends_sigterm_and_waits() {
        use std::os::unix::process::ExitStatusExt;
        let mut c = Command::new("sleep").arg("30").spawn().unwrap();
        let t0 = Instant::now();
        let st = stop(&mut c, Duration::from_secs(3));
        assert_eq!(st.and_then(|s| s.signal()), Some(libc::SIGTERM));
        assert!(t0.elapsed() < Duration::from_secs(3));
    }

    /// Fake charon: answers each command in order, records the command names.
    fn fake_charon(
        script: Vec<(&'static str, Vec<Vec<u8>>)>,
    ) -> (Vici, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        let (a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        let h = std::thread::spawn(move || {
            let mut seen = vec![];
            for (_, replies) in script {
                let mut len = [0u8; 4];
                if b.read_exact(&mut len).is_err() {
                    break;
                }
                let mut req = vec![0u8; u32::from_be_bytes(len) as usize];
                b.read_exact(&mut req).unwrap();
                seen.push(
                    crate::vici::decode(&req)
                        .unwrap()
                        .unwrap()
                        .name()
                        .unwrap_or_default()
                        .to_string(),
                );
                for r in replies {
                    b.write_all(&r).unwrap();
                }
            }
            seen
        });
        (Vici::from_stream(a), h)
    }

    #[test]
    fn connect_terminates_an_sa_it_can_not_use() {
        use crate::vici::{EventName, Packet, encode};
        let ok = || {
            encode(&Packet::CmdResponse(
                serde_vici::to_vec(&BTreeMap::from([("success", "yes")])).unwrap(),
            ))
        };
        #[derive(Serialize)]
        struct I {
            #[serde(rename = "remote-host")]
            remote_host: &'static str,
        }
        let ipv6 = serde_vici::to_vec(&BTreeMap::from([(
            CONN,
            I {
                remote_host: "2001:db8::1",
            },
        )]))
        .unwrap();
        let (mut v, h) = fake_charon(vec![
            ("load-conn", vec![ok()]),
            ("load-shared", vec![ok()]),
            ("load-shared", vec![ok()]),
            ("control-log", vec![encode(&Packet::EventConfirm)]),
            ("initiate", vec![ok()]),
            ("list-sa", vec![encode(&Packet::EventConfirm)]),
            (
                "list-sas",
                vec![
                    encode(&Packet::Event {
                        name: EventName::ListSa,
                        body: ipv6.clone(),
                    }),
                    encode(&Packet::CmdResponse(vec![])),
                ],
            ),
            ("terminate", vec![ok()]),
        ]);
        assert!(
            connect(&mut v, &params(), &AtomicBool::new(false), &|_| {}).is_err(),
            "no virtual IP: unusable"
        );
        drop(v);
        assert_eq!(
            h.join().unwrap().last().map(String::as_str),
            Some("terminate"),
            "the SA is ended, not left half up"
        );
    }

    #[test]
    fn updown_events() {
        #[derive(Serialize)]
        struct Sa {
            state: &'static str,
        }
        #[derive(Serialize)]
        struct Up {
            up: &'static str,
            gatelinkvpn: Sa,
        }
        #[derive(Serialize)]
        struct Down {
            gatelinkvpn: Sa,
        }
        assert!(!is_down(
            &serde_vici::to_vec(&Up {
                up: "yes",
                gatelinkvpn: Sa {
                    state: "ESTABLISHED"
                }
            })
            .unwrap()
        ));
        assert!(is_down(
            &serde_vici::to_vec(&Down {
                gatelinkvpn: Sa { state: "DELETING" }
            })
            .unwrap()
        ));
    }

    #[test]
    fn errors_are_explained() {
        // like the app's other errors (see `diag`): a headline, then what's wrong and what to do
        let headline = |log: &[&str]| {
            explain(&log.iter().map(|l| l.to_string()).collect::<Vec<_>>())
                .lines()
                .next()
                .unwrap()
                .to_string()
        };
        assert_eq!(
            headline(&["tried 1 shared key for '192.0.2.8' - '203.0.113.1', but MAC mismatched"]),
            "error: the pre-shared key doesn't match the FortiGate's"
        );
        assert_eq!(
            headline(&["received AUTHENTICATION_FAILED notify error"]),
            "error: the gateway refused the login"
        );
        // a login that worked isn't a refused one because something else failed afterwards
        assert_eq!(
            headline(&[
                "authentication of 'CN=vpn.example.com' with EAP successful",
                "no acceptable traffic selectors found",
                "failed to establish CHILD_SA, keeping IKE_SA",
            ]),
            "error: the tunnel couldn't be set up after the login"
        );
        assert_eq!(
            headline(&["authentication of 'vpn.example.com' with pre-shared key failed"]),
            "error: the gateway refused the login"
        );
        assert_eq!(
            headline(&["received NO_PROPOSAL_CHOSEN notify error"]),
            "error: the gateway accepts none of this connection's proposals"
        );
        assert_eq!(
            headline(&["giving up after 3 retransmits"]),
            "error: no answer from the gateway"
        );
        assert_eq!(
            headline(&["received TS_UNACCEPTABLE notify, no CHILD_SA built"]),
            "error: the gateway refused the requested networks"
        );
        assert_eq!(headline(&[]), "error: the IPsec connection failed");
        assert!(explain(&[]).contains("\n  note: ") && explain(&[]).contains("\n  help: "));
    }

    #[test]
    fn list_sa_event_decodes() {
        // what charon sends: { gatelinkvpn: { local-vips: [10.98.10.1], child-sas: { gatelinkvpn-1: { remote-ts: [0.0.0.0/0] } } } }
        #[derive(Serialize)]
        struct C {
            #[serde(rename = "remote-ts")]
            remote_ts: Vec<&'static str>,
        }
        #[derive(Serialize)]
        struct I {
            state: &'static str,
            #[serde(rename = "remote-host")]
            remote_host: &'static str,
            #[serde(rename = "local-vips")]
            local_vips: Vec<&'static str>,
            #[serde(rename = "child-sas")]
            child_sas: BTreeMap<&'static str, C>,
        }
        let body = serde_vici::to_vec(&BTreeMap::from([(
            CONN,
            I {
                state: "ESTABLISHED",
                remote_host: "192.0.2.1",
                local_vips: vec!["10.98.10.1"],
                child_sas: BTreeMap::from([(
                    "gatelinkvpn-1",
                    C {
                        remote_ts: vec!["10.10.0.0/16", "10.20.0.0/16"],
                    },
                )]),
            },
        )]))
        .unwrap();
        let m: BTreeMap<String, IkeInfo> = serde_vici::from_slice(&body).unwrap();
        let i = &m[CONN];
        assert_eq!(i.local_vips, ["10.98.10.1"]);
        assert_eq!(i.remote_host, "192.0.2.1");
        assert_eq!(
            i.child_sas["gatelinkvpn-1"].remote_ts,
            ["10.10.0.0/16", "10.20.0.0/16"]
        );
    }

    /// Fake charon answering one `list-sas` with a `list-sa` event for `remote_host` with one child SA narrowed to
    /// `remote_ts`.
    fn list_sas_with(
        remote_host: &'static str,
        local_vips: Vec<&'static str>,
        remote_ts: Vec<&'static str>,
        log: &dyn Fn(String),
    ) -> Result<Established, String> {
        use std::io::{Read, Write};
        #[derive(Serialize)]
        struct C {
            #[serde(rename = "remote-ts")]
            remote_ts: Vec<&'static str>,
        }
        #[derive(Serialize)]
        struct I {
            #[serde(rename = "remote-host")]
            remote_host: &'static str,
            #[serde(rename = "local-vips")]
            local_vips: Vec<&'static str>,
            #[serde(rename = "child-sas")]
            child_sas: BTreeMap<&'static str, C>,
        }
        let (a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            fn next(b: &mut std::os::unix::net::UnixStream) -> crate::vici::Packet {
                let mut len = [0u8; 4];
                b.read_exact(&mut len).unwrap();
                let mut req = vec![0u8; u32::from_be_bytes(len) as usize];
                b.read_exact(&mut req).unwrap();
                crate::vici::decode(&req).unwrap().unwrap()
            }
            use crate::vici::{EventName, Packet, encode};
            // like charon: list-sa events only reach clients registered for them
            assert_eq!(
                next(&mut b),
                Packet::EventRegister(EventName::ListSa),
                "register for list-sa first"
            );
            b.write_all(&encode(&Packet::EventConfirm)).unwrap();
            assert_eq!(next(&mut b).name(), Some("list-sas"));
            let child = BTreeMap::from([("gatelinkvpn-1", C { remote_ts })]);
            let ev = serde_vici::to_vec(&BTreeMap::from([(
                CONN,
                I {
                    remote_host,
                    local_vips,
                    child_sas: child,
                },
            )]))
            .unwrap();
            b.write_all(&encode(&Packet::Event {
                name: EventName::ListSa,
                body: ev,
            }))
            .unwrap();
            b.write_all(&encode(&Packet::CmdResponse(vec![]))).unwrap();
        });
        let r = established(&mut Vici::from_stream(a), log);
        server.join().unwrap();
        r
    }

    #[test]
    fn established_reads_gateway_address_and_selectors() {
        let e = list_sas_with(
            "192.0.2.1",
            vec!["10.98.10.1"],
            vec!["10.10.0.0/16"],
            &|_| {},
        )
        .unwrap();
        assert_eq!(
            (e.gateway, e.vip),
            (
                IpAddr::from(Ipv4Addr::new(192, 0, 2, 1)),
                Ipv4Addr::new(10, 98, 10, 1)
            )
        );
        // through NAT64 the gateway has an IPv6 address, the tunnel is the same
        let e = list_sas_with(
            "64:ff9b::c000:201",
            vec!["10.98.10.1"],
            vec!["10.10.0.0/16"],
            &|_| {},
        )
        .unwrap();
        assert_eq!(e.gateway, "64:ff9b::c000:201".parse::<IpAddr>().unwrap());
        assert_eq!(e.remote_ts, ["10.10.0.0/16".parse::<Ipv4Net>().unwrap()]);
    }

    #[test]
    fn an_ipv6_address_brings_its_selectors_along() {
        let e = list_sas_with(
            "192.0.2.1",
            vec!["10.98.10.1", "fd00:98::1"],
            vec!["10.10.0.0/16", "fd00:10::/64", "::/0"],
            &|_| {},
        )
        .unwrap();
        assert_eq!(e.v6.vip, Some("fd00:98::1".parse().unwrap()));
        assert_eq!(
            e.v6.remote_ts,
            ["fd00:10::/64".parse::<Ipv6Net>().unwrap(), Ipv6Net::ALL]
        );
        assert_eq!(e.remote_ts.len(), 1);
        // no IPv6 address: IPv6 selectors are of no use
        let e = list_sas_with("192.0.2.1", vec!["10.98.10.1"], vec!["::/0"], &|_| {}).unwrap();
        assert_eq!(e.v6, Established6::default());
    }

    #[test]
    fn ipv6_is_asked_for_only_when_wanted() {
        let text = |p: &ConnParams| {
            String::from_utf8_lossy(&serde_vici::to_vec(&conn_message(p)).unwrap()).into_owned()
        };
        let mut p = params();
        assert!(!text(&p).contains("::"), "{}", text(&p));
        p.ipv6 = true;
        let t = text(&p);
        assert!(t.contains("::/0") && t.contains("0.0.0.0/0"), "{t}");
    }

    #[test]
    fn a_gateway_address_that_is_none_is_a_clear_error() {
        assert_eq!(
            list_sas_with("%any", vec!["10.98.10.1"], vec![], &|_| {}).unwrap_err(),
            "gateway address \"%any\" isn't an IP address"
        );
    }

    #[test]
    fn unusable_traffic_selectors_are_logged() {
        let seen = std::cell::RefCell::new(Vec::new());
        let e = list_sas_with(
            "192.0.2.1",
            vec!["10.98.10.1"],
            vec!["10.10.0.0/16", "2001:db8::/32", "10.0.0.1-10.0.0.9"],
            &|l| seen.borrow_mut().push(l),
        )
        .unwrap();
        assert_eq!(
            e.remote_ts,
            ["10.10.0.0/16".parse::<Ipv4Net>().unwrap()],
            "the usable one is kept"
        );
        assert_eq!(
            *seen.borrow(),
            ["ignoring traffic selector 10.0.0.1-10.0.0.9 (only networks are supported)"]
        );
    }

    #[test]
    fn control_log_explains_failures_without_doubling_the_log() {
        // charon's stderr already carries these lines; logging them again doubled every one
        use crate::vici::{EventName, Packet, encode};
        let ok = || {
            encode(&Packet::CmdResponse(
                serde_vici::to_vec(&BTreeMap::from([("success", "yes")])).unwrap(),
            ))
        };
        let failed = encode(&Packet::CmdResponse(
            serde_vici::to_vec(&BTreeMap::from([("success", "no")])).unwrap(),
        ));
        let line = encode(&Packet::Event {
            name: EventName::ControlLog,
            body: serde_vici::to_vec(&BTreeMap::from([(
                "msg",
                "received AUTHENTICATION_FAILED notify error",
            )]))
            .unwrap(),
        });
        let (mut v, h) = fake_charon(vec![
            ("load-conn", vec![ok()]),
            ("load-shared", vec![ok()]),
            ("load-shared", vec![ok()]),
            ("control-log", vec![encode(&Packet::EventConfirm)]),
            ("initiate", vec![line, failed]),
        ]);
        let logged = std::cell::RefCell::new(Vec::new());
        let e = connect(&mut v, &params(), &AtomicBool::new(false), &|l| {
            logged.borrow_mut().push(l)
        })
        .unwrap_err();
        drop(v);
        h.join().unwrap();
        assert!(
            e.starts_with("error: the gateway refused the login\n"),
            "{e}"
        );
        assert!(logged.borrow().is_empty(), "{:?}", logged.borrow());
    }

    #[test]
    fn verbose_logging_leaves_out_charon_bookkeeping() {
        // at level 2 the fd watcher, the SA manager's checkout/checkin and the job queue were a quarter of the log
        let c = config("/usr/bin/charon-systemd", 20, true, None);
        assert!(c.contains("default = 2"), "{c}");
        // the encoder at level 2 logs every field of every message; level 1 keeps one summary line per message
        for quiet in ["wch = 1", "mgr = 1", "job = 1", "enc = 1"] {
            assert!(c.contains(quiet), "missing {quiet:?} in\n{c}");
        }
    }
}
