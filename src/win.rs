//! Windows process enumeration, matching and DLL injection.
//!
//! Mirrors `src/injector/injector.hpp` and `src/common/winraii.hpp` of
//! PragmaTwice/proxinject: the injectee reads its injection port from the named
//! shared memory `PROXINJECT_PORT_IPC_<pid>` and is started by
//! `CreateRemoteThread` on `LoadLibraryW`.

#![cfg(windows)]

use anyhow::{anyhow, bail, Context, Result};
use std::{
    ffi::{c_void, OsStr},
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
};

use windows_sys::Win32::{
    Foundation::{CloseHandle, FALSE, HANDLE, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::{
            Debug::WriteProcessMemory,
            ToolHelp::{
                CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
                TH32CS_SNAPPROCESS,
            },
        },
        LibraryLoader::{GetModuleHandleW, GetProcAddress},
        Memory::{
            CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, VirtualAllocEx, VirtualFreeEx,
            FILE_MAP_ALL_ACCESS, MEMORY_MAPPED_VIEW_ADDRESS, PAGE_READWRITE,
            VIRTUAL_FREE_TYPE, VIRTUAL_ALLOCATION_TYPE,
        },
        Threading::{
            CreateRemoteThread, CreateProcessW, GetExitCodeProcess, IsWow64Process, OpenProcess,
            QueryFullProcessImageNameW, WaitForSingleObject, LPTHREAD_START_ROUTINE,
            PROCESS_ALL_ACCESS, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
            STARTUPINFOW,
        },
    },
};

/// `MEM_COMMIT | MEM_RESERVE`, from `Win32::System::Memory`.
const MEM_COMMIT_RESERVE: u32 = 0x1000 | 0x2000;
/// `MEM_RELEASE`.
const MEM_RELEASE: u32 = 0x8000;
/// `CREATE_NEW_CONSOLE`.
const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
/// `CREATE_NO_WINDOW`.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// `INFINITE`.
const INFINITE_MILLIS: u32 = 0xFFFF_FFFF;

const PROXINJECT_PORT_IPC: &str = "PROXINJECT_PORT_IPC_";

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect()
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

/// Owns a Win32 handle and closes it on drop.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: the handle is owned by this value and closed exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// A running process visible in a toolhelp snapshot.
#[derive(Debug, Clone)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent: u32,
    /// Short file name including the extension, e.g. `Magpie.exe`.
    pub name: String,
}

impl ProcessEntry {
    /// Short file name without the `.exe` extension, as the reference CLI matches it.
    pub fn stem(&self) -> &str {
        let lower = self.name.to_ascii_lowercase();
        if lower.ends_with(".exe") {
            &self.name[..self.name.len() - 4]
        } else {
            &self.name
        }
    }
}

/// Enumerates processes via `CreateToolhelp32Snapshot`.
pub fn snapshot() -> Result<Vec<ProcessEntry>> {
    // SAFETY: the snapshot handle is owned here and closed on every path.
    let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error()).context("CreateToolhelp32Snapshot");
    }
    let handle = OwnedHandle(handle);

    let mut entries = Vec::new();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    // SAFETY: entry has the required dwSize and lives for the whole loop.
    if unsafe { Process32FirstW(handle.0, &mut entry) } != FALSE {
        loop {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            entries.push(ProcessEntry {
                pid: entry.th32ProcessID,
                parent: entry.th32ParentProcessID,
                name: OsStr::from_wide(&entry.szExeFile[..len])
                    .to_string_lossy()
                    .into_owned(),
            });
            // SAFETY: same contract as Process32FirstW.
            if unsafe { Process32NextW(handle.0, &mut entry) } == FALSE {
                break;
            }
        }
    }
    Ok(entries)
}

/// Full image path of a process, if it can be queried.
pub fn image_path(pid: u32) -> Option<PathBuf> {
    // SAFETY: the handle is checked and closed by OwnedHandle.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if handle.is_null() {
        return None;
    }
    let handle = OwnedHandle(handle);
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    // SAFETY: buf has len u16 slots and len points at its capacity.
    if unsafe { QueryFullProcessImageNameW(handle.0, 0, buf.as_mut_ptr(), &mut len) } == FALSE {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(&buf[..len as usize])))
}

/// Direct children of a process, used for `--subprocess`.
pub fn children(pid: u32) -> Result<Vec<u32>> {
    Ok(snapshot()?
        .into_iter()
        .filter(|entry| entry.parent == pid)
        .map(|entry| entry.pid)
        .collect())
}

/// Name of the module to inject, mirroring the reference file layout.
fn injectee_name(is_wow64: bool) -> &'static str {
    if is_wow64 {
        "proxinjectee32.dll"
    } else {
        "proxinjectee.dll"
    }
}

/// Locates the injectee DLL next to the current executable.
pub fn find_injectee(is_wow64: bool) -> Result<PathBuf> {
    let exe = std::env::current_exe().context("locate current executable")?;
    let path = exe.with_file_name(injectee_name(is_wow64));
    if !path.is_file() {
        bail!("missing {} next to the CLI", path.display());
    }
    Ok(path)
}

/// Resolves `LoadLibraryW` in `system_dll` and returns it as a thread routine.
fn load_library_address<S: AsRef<OsStr>>(system_dll: S) -> Result<LPTHREAD_START_ROUTINE> {
    let dll = system_dll.as_ref().to_string_lossy().into_owned();
    let name = wide(&dll);
    // SAFETY: the module name is NUL terminated and owned for the call.
    let module = unsafe { GetModuleHandleW(name.as_ptr()) };
    if module.is_null() {
        return Err(anyhow!("cannot open {dll}"));
    }
    // SAFETY: module is a valid HMODULE and the name is NUL terminated.
    let proc = unsafe { GetProcAddress(module, c"LoadLibraryW".as_ptr().cast()) };
    let proc = proc.ok_or_else(|| anyhow!("cannot resolve LoadLibraryW in {dll}"))?;
    // SAFETY: FARPROC is an extern fn pointer; only its address is used here and
    // the ABI matches LoadLibraryW(LPVOID) -> HMODULE / DWORD.
    Ok(Some(unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, unsafe extern "system" fn(*mut c_void) -> u32>(proc)
    }))
}

/// Reports whether a 64-bit host sees the target as WOW64.
pub fn is_wow64(process: HANDLE) -> Result<bool> {
    let mut flag: windows_sys::Win32::Foundation::BOOL = 0;
    // SAFETY: process is a valid handle and flag outlives the call.
    if unsafe { IsWow64Process(process, &mut flag) } == FALSE {
        return Err(std::io::Error::last_os_error()).context("IsWow64Process");
    }
    Ok(flag != 0)
}

/// Injects `injectee` into `pid` and passes the loopback injection port.
pub fn inject(pid: u32, port: u16) -> Result<()> {
    // SAFETY: the handle is opened for the requested access and closed by OwnedHandle.
    let process = unsafe { OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid) };
    if process.is_null() {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("OpenProcess({pid}), run elevated if the target is higher integrity"));
    }
    let process = OwnedHandle(process);

    let wow64 = is_wow64(process.0).unwrap_or(false);
    let dll = find_injectee(wow64)?;
    let dll_wide = wide_path(&dll);

    // The injectee reads the port from this named mapping during DllMain.
    let mapping_name = wide(&format!("{PROXINJECT_PORT_IPC}{pid}"));
    // SAFETY: a paging-file backed mapping of one u16, closed by OwnedHandle.
    let mapping = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            std::ptr::null(),
            PAGE_READWRITE,
            0,
            std::mem::size_of::<u16>() as u32,
            mapping_name.as_ptr(),
        )
    };
    if mapping.is_null() {
        return Err(std::io::Error::last_os_error()).context("CreateFileMappingW");
    }
    let mapping = OwnedHandle(mapping);

    // SAFETY: mapping is valid, the view covers one u16 and is unmapped on drop.
    let view = unsafe { MapViewOfFile(mapping.0, FILE_MAP_ALL_ACCESS, 0, 0, 0) };
    if view.Value.is_null() {
        return Err(std::io::Error::last_os_error()).context("MapViewOfFile");
    }
    let view = ViewGuard(view);
    // SAFETY: the view is at least size_of::<u16>() bytes and properly aligned.
    unsafe { *(view.0.Value as *mut u16) = port };

    let bytes = dll_wide.len() * std::mem::size_of::<u16>();
    // SAFETY: process is a live handle; the allocation is freed on failure or by the guard.
    let remote = unsafe {
        VirtualAllocEx(
            process.0,
            std::ptr::null(),
            bytes,
            MEM_COMMIT_RESERVE as VIRTUAL_ALLOCATION_TYPE,
            PAGE_READWRITE,
        )
    };
    if remote.is_null() {
        return Err(std::io::Error::last_os_error()).context("VirtualAllocEx");
    }
    let remote = RemoteAlloc { process: process.0, addr: remote };

    // SAFETY: remote points at bytes writable in the target process.
    let written = unsafe {
        WriteProcessMemory(
            process.0,
            remote.addr,
            dll_wide.as_ptr() as *const c_void,
            bytes,
            std::ptr::null_mut(),
        )
    };
    if written == FALSE {
        return Err(std::io::Error::last_os_error()).context("WriteProcessMemory");
    }

    // 32-bit targets on a 64-bit host need the WOW64 `LoadLibraryW`, whose base
    // address is obtained by running `wow64-address-dumper.exe` next to the CLI.
    let load_library = if wow64 {
        wow64_load_library()?
    } else {
        load_library_address("kernel32.dll")?
    };

    // SAFETY: the thread procedure signature is LoadLibraryW(LPVOID) as documented.
    let thread = unsafe {
        CreateRemoteThread(
            process.0,
            std::ptr::null(),
            0,
            load_library,
            remote.addr,
            0,
            std::ptr::null_mut(),
        )
    };
    if thread.is_null() {
        return Err(std::io::Error::last_os_error()).context("CreateRemoteThread");
    }
    let thread = OwnedHandle(thread);
    // SAFETY: thread is a valid handle owned above.
    unsafe { WaitForSingleObject(thread.0, INFINITE_MILLIS) };
    Ok(())
}

/// Resolves the 32-bit `LoadLibraryW` address via the address dumper helper.
fn wow64_load_library() -> Result<LPTHREAD_START_ROUTINE> {
    let dumper = std::env::current_exe()
        .context("locate current executable")?
        .with_file_name("wow64-address-dumper.exe");
    if !dumper.is_file() {
        bail!("cannot inject a 32-bit process without {}", dumper.display());
    }
    let code = run_and_wait(&dumper.to_string_lossy(), CREATE_NO_WINDOW)?;
    if code == 0 {
        bail!("wow64-address-dumper.exe returned no address");
    }
    // SAFETY: the dumper prints the 32-bit LoadLibraryW address as its exit code;
    // only the address is used, with the LPTHREAD_START_ROUTINE calling convention.
    Ok(Some(unsafe {
        std::mem::transmute::<usize, unsafe extern "system" fn(*mut c_void) -> u32>(code as usize)
    }))
}

struct ViewGuard(MEMORY_MAPPED_VIEW_ADDRESS);

impl Drop for ViewGuard {
    fn drop(&mut self) {
        // SAFETY: the view was created by MapViewOfFile and is unmapped once.
        unsafe { UnmapViewOfFile(self.0) };
    }
}

struct RemoteAlloc {
    process: HANDLE,
    addr: *mut c_void,
}

impl Drop for RemoteAlloc {
    fn drop(&mut self) {
        // SAFETY: addr was returned by VirtualAllocEx in this process's target.
        unsafe { VirtualFreeEx(self.process, self.addr, 0, MEM_RELEASE as VIRTUAL_FREE_TYPE) };
    }
}

/// Creates a process from a command line and returns its PID.
pub fn create_process(command: &str, new_console: bool) -> Result<u32> {
    let mut cmd = wide(command);
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let flags = if new_console { CREATE_NEW_CONSOLE } else { 0 };

    // SAFETY: cmd is a mutable NUL terminated buffer that CreateProcessW may modify.
    let ok = unsafe {
        CreateProcessW(
            std::ptr::null(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            FALSE,
            flags,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut info,
        )
    };
    if ok == FALSE {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("create process {command:?}"));
    }

    let _process = OwnedHandle(info.hProcess);
    let _thread = OwnedHandle(info.hThread);
    Ok(info.dwProcessId)
}

/// Runs a process and waits for it, returning its exit code.
pub fn run_and_wait(command: &str, creation_flags: u32) -> Result<i32> {
    let mut cmd = wide(command);
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    // SAFETY: cmd is a mutable NUL terminated buffer.
    let ok = unsafe {
        CreateProcessW(
            std::ptr::null(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            FALSE,
            creation_flags,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut info,
        )
    };
    if ok == FALSE {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("start {command:?}"));
    }
    let process = OwnedHandle(info.hProcess);
    let _thread = OwnedHandle(info.hThread);

    // SAFETY: process is a valid handle owned above.
    unsafe { WaitForSingleObject(process.0, INFINITE_MILLIS) };
    let mut code = 0u32;
    // SAFETY: process is valid and code outlives the call.
    if unsafe { GetExitCodeProcess(process.0, &mut code) } == FALSE {
        return Err(std::io::Error::last_os_error()).context("GetExitCodeProcess");
    }
    Ok(code as i32)
}
