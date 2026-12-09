// SPDX-License-Identifier: GPL-3.0-or-later
//! The Windows system calls the charon lifecycle needs: a directory only the system and administrators can open,
//! a job that ends charon with the helper, and finding a charon left behind.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::process::Child;
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, GetLastError, HANDLE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, IsWellKnownSid,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, QueryFullProcessImageNameW,
    TerminateProcess, WaitForSingleObject,
};

/// Full control for the system and for administrators, inherited by what is created inside, and nothing
/// inherited from the parent directory.
const PRIVATE_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const SDDL_REVISION_1: u32 = 1;
const SYNCHRONIZE: u32 = 0x0010_0000;

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

fn last_error(what: &str) -> String {
    // SAFETY: no preconditions
    format!("{what}: Windows error {}", unsafe { GetLastError() })
}

/// A security descriptor made from `PRIVATE_SDDL`; freed on drop.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn private() -> Result<Self, String> {
        let sddl = wide(OsStr::new(PRIVATE_SDDL));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: a NUL-terminated string and a valid out-pointer; the result is ours to free with LocalFree
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error("security descriptor"));
        }
        Ok(Self(sd))
    }

    fn dacl(&self) -> Result<*mut ACL, String> {
        let (mut present, mut defaulted, mut dacl) = (0, 0, std::ptr::null_mut());
        // SAFETY: a valid descriptor and three valid out-pointers; the list points into the descriptor
        if unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) }
            == 0
            || present == 0
        {
            return Err(last_error("access list"));
        }
        Ok(dacl)
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW, freed once
        unsafe { LocalFree(self.0.cast()) };
    }
}

/// Whether `path` belongs to the system or to the administrators group: only then has no ordinary user been
/// able to set its access list.
fn trusted_owner(path: &[u16]) -> Result<bool, String> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: a NUL-terminated path and valid out-pointers; `owner` points into `sd`, which we free
    let rc = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("owner: Windows error {rc}"));
    }
    // SAFETY: `owner` is a valid SID inside `sd` until LocalFree
    let ok = unsafe {
        let ok = IsWellKnownSid(owner, WinLocalSystemSid) != 0
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0;
        LocalFree(sd.cast());
        ok
    };
    Ok(ok)
}

/// Create `dir` so that only the system and administrators can open it. One that exists already must belong to
/// one of them (else an ordinary user made it first and could change it back at any time); it gets the access
/// list again. The parent must exist.
fn private_dir_one(dir: &Path) -> Result<(), String> {
    let path = wide(dir.as_os_str());
    let sd = Descriptor::private()?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    // SAFETY: a NUL-terminated path and attributes that live across the call
    if unsafe { CreateDirectoryW(path.as_ptr(), &sa) } != 0 {
        return Ok(());
    }
    // SAFETY: no preconditions
    if unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
        return Err(last_error(&dir.display().to_string()));
    }
    if !trusted_owner(&path).map_err(|e| format!("{}: {e}", dir.display()))? {
        return Err(format!(
            "{} exists and doesn't belong to the system: an administrator has to remove it",
            dir.display()
        ));
    }
    // SAFETY: a NUL-terminated path and an access list that lives across the call
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            sd.dacl()?,
            std::ptr::null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("{}: Windows error {rc}", dir.display()));
    }
    Ok(())
}

/// `dir` and its parent (`…\gatelinkvpn\run` under the program data folder), both private as `private_dir_one`
/// makes them.
pub fn private_dir(dir: &Path) -> Result<(), String> {
    if let Some(parent) = dir.parent() {
        private_dir_one(parent)?;
    }
    private_dir_one(dir)
}

struct Job(HANDLE);
// SAFETY: a job handle may be used from any thread
unsafe impl Send for Job {}
// SAFETY: as above
unsafe impl Sync for Job {}

/// Put `child` into a job that Windows ends when this process ends, however it ends: charon never outlives
/// the helper. The job lives as long as this process.
pub fn end_with_us(child: &Child) -> Result<(), String> {
    static JOB: std::sync::OnceLock<Result<Job, String>> = std::sync::OnceLock::new();
    let job = JOB
        .get_or_init(|| {
            // SAFETY: no name, default security; the handle is kept for the life of the process
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() {
                return Err(last_error("job"));
            }
            // SAFETY: plain data, all zero is valid
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: a valid job handle and a structure of the size given
            let ok = unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(last_error("job limits"));
            }
            Ok(Job(job))
        })
        .as_ref()
        .map_err(Clone::clone)?;
    // SAFETY: both handles are valid; the child's is owned by `child`
    if unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle().cast()) } == 0 {
        return Err(last_error("job assignment"));
    }
    Ok(())
}

/// End every process that runs the program file `binary` and wait until each is gone. Returns how many.
pub fn kill_running(binary: &Path) -> usize {
    let Some(name) = binary.file_name() else {
        return 0;
    };
    let name: Vec<u16> = name.encode_wide().collect();
    let want = binary.to_string_lossy().replace('/', "\\").to_lowercase();
    // SAFETY: a snapshot handle we close below
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap as isize == -1 {
        return 0;
    }
    let mut killed = 0;
    // SAFETY: plain data, all zero is valid
    let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: a valid snapshot and an entry with its size set
    let mut more = unsafe { Process32FirstW(snap, &mut e) } != 0;
    while more {
        let len = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(0);
        if e.szExeFile[..len].eq_ignore_ascii_case_wide(&name)
            && end_if_runs(e.th32ProcessID, &want)
        {
            killed += 1;
        }
        // SAFETY: as above
        more = unsafe { Process32NextW(snap, &mut e) } != 0;
    }
    // SAFETY: our handle, closed once
    unsafe { CloseHandle(snap) };
    killed
}

trait WideEq {
    fn eq_ignore_ascii_case_wide(&self, other: &[u16]) -> bool;
}

impl WideEq for [u16] {
    fn eq_ignore_ascii_case_wide(&self, other: &[u16]) -> bool {
        let lower = |c: u16| if (65..=90).contains(&c) { c + 32 } else { c };
        self.len() == other.len() && self.iter().zip(other).all(|(a, b)| lower(*a) == lower(*b))
    }
}

/// End process `pid` if its program file is `want` (lower case, backslashes); true if it was ended.
fn end_if_runs(pid: u32, want: &str) -> bool {
    // SAFETY: a handle we close below
    let h = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
            0,
            pid,
        )
    };
    if h.is_null() {
        return false;
    }
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: a valid handle, a buffer and its length in characters
    let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } != 0;
    let path = String::from_utf16_lossy(&buf[..len as usize]).to_lowercase();
    let mut ended = false;
    if ok && path == want {
        // SAFETY: a valid handle with the right to end and to wait
        unsafe {
            ended = TerminateProcess(h, 1) != 0;
            WaitForSingleObject(h, Duration::from_secs(5).as_millis() as u32);
        }
    }
    // SAFETY: our handle, closed once
    unsafe { CloseHandle(h) };
    ended
}
