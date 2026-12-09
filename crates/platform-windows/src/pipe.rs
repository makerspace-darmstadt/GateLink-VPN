// SPDX-License-Identifier: GPL-3.0-or-later
//! The named pipe between the app and the service. The service creates it for the system, administrators and
//! users logged in at this PC; the app checks that the pipe belongs to the system before it sends anything
//! (any user can create a pipe of a free name and wait for the app to hand over a password).
//!
//! Both ends are opened for overlapped I/O: on an ordinary pipe handle Windows runs one operation at a time, so
//! a thread waiting in a read would hold up every write, and a session reads and writes at once.

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, ERROR_SUCCESS, GENERIC_READ,
    GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FlushFileBuffers,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    WaitForSingleObject,
};

/// The service's pipe.
pub const NAME: &str = r"\\.\pipe\gatelinkvpn-helper";
/// Everything for the system and administrators; reading and writing for users logged in at this PC
/// (interactive), which leaves out services and network logons.
const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
const BUFFER: u32 = 64 * 1024;

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn last() -> u32 {
    // SAFETY: no preconditions
    unsafe { GetLastError() }
}

fn os_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

/// An event for one overlapped operation at a time.
struct Event(HANDLE);

impl Event {
    fn new() -> io::Result<Self> {
        // SAFETY: no name, default security; manual reset, not set
        let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if h.is_null() {
            return Err(os_error(last()));
        }
        Ok(Self(h))
    }

    fn overlapped(&self) -> OVERLAPPED {
        // SAFETY: plain data, all zero is valid
        let mut o: OVERLAPPED = unsafe { std::mem::zeroed() };
        o.hEvent = self.0;
        o
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        // SAFETY: our handle, closed once
        unsafe { CloseHandle(self.0) };
    }
}

/// One end of a connected pipe. Reads and writes may run at the same time, each from one thread.
pub struct Pipe {
    handle: HANDLE,
    server: bool,
    read: Event,
    write: Event,
}

// SAFETY: the handle may be used from any thread; reads use one event and writes another, and each direction
// has one user at a time (see the type's doc)
unsafe impl Send for Pipe {}
// SAFETY: as above
unsafe impl Sync for Pipe {}

impl Pipe {
    fn from_handle(handle: HANDLE, server: bool) -> io::Result<Self> {
        let events = Event::new().and_then(|r| Ok((r, Event::new()?)));
        match events {
            Ok((read, write)) => Ok(Self {
                handle,
                server,
                read,
                write,
            }),
            Err(e) => {
                // SAFETY: our handle, closed once
                unsafe { CloseHandle(handle) };
                Err(e)
            }
        }
    }

    /// Wait for an overlapped operation that was started with `o`.
    fn finish(&self, started: i32, o: &mut OVERLAPPED) -> io::Result<usize> {
        let mut n = 0u32;
        if started == 0 {
            match last() {
                ERROR_IO_PENDING => {}
                e => return Err(os_error(e)),
            }
        }
        // SAFETY: the handle and the structure of the operation just started; waits for its end
        if unsafe { GetOverlappedResult(self.handle, o, &mut n, 1) } == 0 {
            return Err(os_error(last()));
        }
        Ok(n as usize)
    }

    /// Whether a pipe of that name exists, free or busy.
    pub fn exists(name: &str) -> bool {
        let name = wide(name);
        // SAFETY: a NUL-terminated name; waits a millisecond at most
        unsafe { WaitNamedPipeW(name.as_ptr(), 1) != 0 || last() != ERROR_FILE_NOT_FOUND }
    }

    /// The app's end: connect to the pipe `name`. The service on the other end learns who we are and cannot
    /// act in our name.
    pub fn connect(name: &str) -> io::Result<Self> {
        let wname = wide(name);
        let t0 = std::time::Instant::now();
        loop {
            // SAFETY: a NUL-terminated name, no security attributes, no template
            let h = unsafe {
                CreateFileW(
                    wname.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    std::ptr::null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE {
                return Self::from_handle(h, false);
            }
            match last() {
                // the service is between two instances: a new one comes at once
                ERROR_PIPE_BUSY if t0.elapsed() < std::time::Duration::from_secs(3) => {
                    // SAFETY: a NUL-terminated name
                    unsafe { WaitNamedPipeW(wname.as_ptr(), 500) };
                }
                e => return Err(os_error(e)),
            }
        }
    }

    /// Whether the pipe was created by the system or an administrator: the service, not some user's program
    /// that took the name while the service wasn't running.
    pub fn owned_by_system(&self) -> Result<bool, String> {
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: a valid handle and valid out-pointers; `owner` points into `sd`, which we free
        let rc = unsafe {
            GetSecurityInfo(
                self.handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("the pipe's owner: Windows error {rc}"));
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

    /// The program file of the process on the app's end (for the service).
    pub fn client_program(&self) -> Result<PathBuf, String> {
        let mut pid = 0u32;
        // SAFETY: a valid pipe handle and out-pointer
        if unsafe { GetNamedPipeClientProcessId(self.handle, &mut pid) } == 0 {
            return Err(format!("the caller's process: Windows error {}", last()));
        }
        // SAFETY: a handle we close below
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return Err(format!(
                "the caller's process {pid}: Windows error {}",
                last()
            ));
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: a valid handle, a buffer and its length in characters
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } != 0;
        let e = last();
        // SAFETY: our handle, closed once
        unsafe { CloseHandle(h) };
        if !ok {
            return Err(format!("the caller's program: Windows error {e}"));
        }
        Ok(PathBuf::from(String::from_utf16_lossy(
            &buf[..len as usize],
        )))
    }

    /// The service's side, at the end of a session: wait until the app has read everything, then hang up,
    /// which also ends a read that still waits for the app.
    pub fn hang_up(&self) {
        // SAFETY: a valid handle; both calls fail harmlessly when the app is gone already
        unsafe {
            FlushFileBuffers(self.handle);
            CancelIoEx(self.handle, std::ptr::null());
            if self.server {
                DisconnectNamedPipe(self.handle);
            }
        }
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        // SAFETY: our handle, closed once
        unsafe { CloseHandle(self.handle) };
    }
}

impl Read for &Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut o = self.read.overlapped();
        let len = buf.len().min(u32::MAX as usize) as u32;
        // SAFETY: a valid handle, a buffer of `len` bytes and a structure that both outlive the operation,
        // because `finish` waits for its end
        let started = unsafe {
            ReadFile(
                self.handle,
                buf.as_mut_ptr(),
                len,
                std::ptr::null_mut(),
                &mut o,
            )
        };
        match self.finish(started, &mut o) {
            Ok(n) => Ok(n),
            // the other end closed: the end of the stream
            Err(e)
                if [ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED, ERROR_NO_DATA]
                    .contains(&(e.raw_os_error().unwrap_or(0) as u32)) =>
            {
                Ok(0)
            }
            Err(e) => Err(e),
        }
    }
}

impl Write for &Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut o = self.write.overlapped();
        let len = buf.len().min(u32::MAX as usize) as u32;
        // SAFETY: as in `read`
        let started =
            unsafe { WriteFile(self.handle, buf.as_ptr(), len, std::ptr::null_mut(), &mut o) };
        self.finish(started, &mut o)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The service's end: makes one instance of the pipe after another.
pub struct Listener {
    name: Vec<u16>,
    first: bool,
}

impl Listener {
    pub fn new(name: &str) -> Self {
        Self {
            name: wide(name),
            first: true,
        }
    }

    fn instance(&mut self) -> io::Result<HANDLE> {
        let sddl = wide(SDDL);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: a NUL-terminated string and a valid out-pointer; the result is freed below
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(os_error(last()));
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        // the first instance must be the first of that name: a pipe somebody else made first is refused
        let first = if self.first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
        // SAFETY: a NUL-terminated name and attributes that live across the call
        let h = unsafe {
            CreateNamedPipeW(
                self.name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER,
                BUFFER,
                0,
                &sa,
            )
        };
        let e = last();
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW, freed once
        unsafe { LocalFree(sd.cast()) };
        if h == INVALID_HANDLE_VALUE {
            return Err(os_error(e));
        }
        self.first = false;
        Ok(h)
    }

    /// Wait for the next caller; `stop` is asked a few times a second, and None comes back once it says yes.
    pub fn accept(&mut self, stop: &dyn Fn() -> bool) -> io::Result<Option<Pipe>> {
        let pipe = Pipe::from_handle(self.instance()?, true)?;
        let mut o = pipe.read.overlapped();
        // SAFETY: a valid pipe handle and a structure that outlives the operation: we wait for it or cancel it
        // and wait then, before returning
        let started = unsafe { ConnectNamedPipe(pipe.handle, &mut o) };
        if started == 0 {
            match last() {
                ERROR_PIPE_CONNECTED => return Ok(Some(pipe)),
                ERROR_IO_PENDING => {}
                e => return Err(os_error(e)),
            }
        }
        loop {
            // SAFETY: a valid event handle
            if unsafe { WaitForSingleObject(o.hEvent, 250) } == WAIT_OBJECT_0 {
                break;
            }
            if stop() {
                // SAFETY: the operation started above; cancelled, then waited for
                unsafe { CancelIoEx(pipe.handle, &o) };
                let _ = pipe.finish(1, &mut o);
                return Ok(None);
            }
        }
        pipe.finish(1, &mut o)?;
        Ok(Some(pipe))
    }
}
