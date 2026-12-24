//! ScanRDP standalone Secure Attention Sequence service.
//!
//! `SendSAS` only honours callers that run as an SCM-registered service (or a
//! signed `uiAccess` binary in a protected location). ScanRDP itself stays
//! portable, so this small binary is installed under `%ProgramData%\ScanRDP`
//! and registered as a service.
//!
//! The service itself runs in Session 0, but `SendSAS` raises the secure
//! desktop on the session of the *calling process* — so calling it directly
//! from Session 0 does nothing visible. To fix that, the service spawns a tiny
//! worker (`--sas`) into the active console session via `CreateProcessAsUserW`
//! on the Winlogon desktop, and that worker is the one that calls `SendSAS`.
//!
//! It deliberately shares no code with the main application: no config
//! directory, no session supervision, no `--server` child process.
//!
//! # Known limitation — Windows Server
//!
//! Verified working on Windows 10 22H2. On Windows Server 2019 the whole chain
//! runs correctly (active console session found, winlogon's token borrowed,
//! worker spawned on the Winlogon desktop, `SendSAS` invoked) yet the secure
//! desktop never appears. Every documented precondition was satisfied and
//! ruled out one by one — `SoftwareSASGeneration` 1 and 3, UAC, secure desktop,
//! `DisableCAD`, SYSTEM identity, correct session, Winlogon desktop, a healthy
//! `sas.dll` — so this is a Server-side restriction rather than a defect here.
//!
//! `SendSAS` returns `VOID`, which is why none of these failures are visible
//! without logging each step. Two untried options remain if Server support is
//! ever needed again: calling `wmsgapi.dll`'s undocumented `WmsgSendMessage`
//! (what `SendSAS` itself does internally, and it at least returns an RPC
//! status), or the `uiAccess` route — manifest flag plus Authenticode signature
//! plus installation under `C:\Program Files\`.

#![windows_subsystem = "windows"]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use windows::core::{w, BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows::Win32::Security::{SECURITY_ATTRIBUTES, TOKEN_ALL_ACCESS};
use windows::Win32::Storage::FileSystem::{ReadFile, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
    TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, NAMED_PIPE_MODE,
    PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};
use windows::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerW, SetServiceStatus, StartServiceCtrlDispatcherW, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, CreateThread, GetExitCodeProcess, OpenProcess, OpenProcessToken,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_ALL_ACCESS,
    PROCESS_INFORMATION, STARTUPINFOW, THREAD_CREATION_FLAGS,
};

const SERVICE_NAME: PCWSTR = w!("ScanRdpSas");
const PIPE_NAME: PCWSTR = w!(r"\\.\pipe\ScanRDP\query_sas");

/// `D:P` protects the DACL from inheritance. `SY` is LocalSystem and `IU` is the
/// interactive logon users, so the portable application can reach the service
/// without being elevated. A SAS only raises the secure desktop; it grants no
/// additional privilege to the caller, so interactive users may request it.
const PIPE_SDDL: PCWSTR = w!("D:P(A;;GA;;;SY)(A;;GA;;;IU)");

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static mut STATUS_HANDLE: *mut c_void = null_mut();

fn log_line(message: &str) {
    let dir = std::env::var("PROGRAMDATA")
        .map(|p| format!(r"{}\ScanRDP", p))
        .unwrap_or_else(|_| r"C:\ProgramData\ScanRDP".to_owned());
    let _ = std::fs::create_dir_all(&dir);
    let path = std::path::Path::new(&dir).join("sas-service.log");
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| {
            use std::io::Write;
            writeln!(f, "[{}] {}", timestamp, message)
        });
}

fn set_status(state: SERVICE_STATUS_CURRENT_STATE) {
    unsafe {
        let mut status: SERVICE_STATUS = zeroed();
        status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
        status.dwCurrentState = state;
        status.dwControlsAccepted = if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        };
        if let Some(handle) = STATUS_HANDLE.as_ref() {
            let _ = SetServiceStatus(SERVICE_STATUS_HANDLE(handle as *const _ as *mut c_void), &status);
        }
    }
}

unsafe extern "system" fn control_handler(control: u32) {
    if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
        STOP_REQUESTED.store(true, Ordering::SeqCst);
        log_line("stop requested");
        // Report STOP_PENDING so SCM knows we are honouring the request instead
        // of leaving the service stuck in RUNNING (which makes `sc delete` fail).
        set_status(SERVICE_STOP_PENDING);
        // Wake the blocked `ConnectNamedPipe` in serve(): connecting to our own
        // pipe lets the loop notice STOP_REQUESTED and exit promptly.
        wake_pipe();
    }
}

/// Open a connection to our own named pipe to break `serve()` out of a blocking
/// `ConnectNamedPipe` when a stop request arrives.
fn wake_pipe() {
    use std::os::windows::fs::OpenOptionsExt;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(0x40000000) // FILE_FLAG_WRITE_THROUGH
        .open(r"\\.\pipe\ScanRDP\query_sas")
    {
        use std::io::Write;
        let _ = f.write_all(&[0u8]);
    }
}

/// Call `sas.dll`'s `SendSAS`. This MUST run inside the target interactive
/// session (see `spawn_worker_in_active_session`), because `SendSAS` raises the
/// secure desktop on the session of the calling process.
///
/// The export returns `VOID`, so there is no success value to read; the
/// observable result is winlogon switching to the secure desktop.
fn send_sas() -> Result<(), String> {
    unsafe {
        let module = LoadLibraryW(w!("sas.dll")).map_err(|e| format!("LoadLibraryW(sas.dll): {e}"))?;
        let symbol = GetProcAddress(module, windows::core::PCSTR(b"SendSAS\0".as_ptr()))
            .ok_or_else(|| "SendSAS export not found".to_owned())?;
        let send: extern "system" fn(BOOL) = std::mem::transmute(symbol);
        send(BOOL(0));
        Ok(())
    }
}

/// Find the PID of `winlogon.exe` running in `session_id`.
///
/// Its token is what we need: it is already SYSTEM *and* already lives in the
/// target session, which is exactly what `SendSAS` requires. Borrowing the
/// service's own token instead would need `SetTokenInformation(TokenSessionId)`,
/// which demands SeTcbPrivilege and is refused with ERROR_ACCESS_DENIED even
/// for LocalSystem. This mirrors the proven `GetLogonPid` path in
/// `src/platform/windows.cc`.
fn find_winlogon_pid(session_id: u32) -> Option<u32> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut found = None;
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let name = String::from_utf16_lossy(
                    &entry.szExeFile[..entry.szExeFile.iter().position(|c| *c == 0).unwrap_or(entry.szExeFile.len())],
                );
                if name.eq_ignore_ascii_case("winlogon.exe") {
                    let mut proc_session = 0u32;
                    if ProcessIdToSessionId(entry.th32ProcessID, &mut proc_session).is_ok()
                        && proc_session == session_id
                    {
                        found = Some(entry.th32ProcessID);
                        break;
                    }
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        found
    }
}

/// Spawn `ScanRDP-sas.exe --sas` into the active console session, on the
/// Winlogon desktop, then wait for it to finish. The worker is the process that
/// actually calls `SendSAS`, so it lands on the user's session instead of the
/// service's Session 0.
fn spawn_worker_in_active_session() -> Result<(), String> {
    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    if session_id == u32::MAX {
        return Err("no active console session".to_owned());
    }

    let winlogon_pid = find_winlogon_pid(session_id)
        .ok_or_else(|| format!("winlogon.exe not found in session {session_id}"))?;

    unsafe {
        // Borrow winlogon.exe's token: SYSTEM identity, already in the target
        // session — no privilege juggling or session re-pointing needed.
        let process = OpenProcess(PROCESS_ALL_ACCESS, false, winlogon_pid)
            .map_err(|e| format!("OpenProcess(winlogon) failed: {}", e.code().0))?;
        let mut token = HANDLE(null_mut());
        let opened = OpenProcessToken(process, TOKEN_ALL_ACCESS, &mut token);
        let _ = CloseHandle(process);
        opened.map_err(|e| format!("OpenProcessToken(winlogon) failed: {}", e.code().0))?;

        // The worker command line: `<exe> --sas`.
        let exe = std::env::current_exe()
            .map_err(|e| format!("current_exe: {e}"))?;
        let exe_str = exe.to_string_lossy().to_string();
        let cmdline = format!("\"{}\" --sas", exe_str);
        let mut cmdline_wide: Vec<u16> = cmdline.encode_utf16().chain(Some(0)).collect();

        // Environment block for the target user (required by CreateProcessAsUser).
        let mut env_block: *mut c_void = null_mut();
        let _ = CreateEnvironmentBlock(&mut env_block, Some(token), false);

        let mut startup: STARTUPINFOW = zeroed();
        startup.cb = size_of::<STARTUPINFOW>() as u32;
        // Winlogon desktop of the target session's window station.
        let desktop = w!("winsta0\\winlogon");
        startup.lpDesktop = PWSTR(desktop.0 as *mut u16);

        let mut proc_info: PROCESS_INFORMATION = zeroed();
        // CreateEnvironmentBlock yields a Unicode block, so CREATE_UNICODE_ENVIRONMENT
        // is mandatory; pairing a Unicode block without the flag is invalid and
        // CreateProcessAsUserW answers ERROR_INVALID_PARAMETER.
        let mut flags = CREATE_NO_WINDOW;
        if env_block != null_mut() {
            flags |= CREATE_UNICODE_ENVIRONMENT;
        }
        let created = CreateProcessAsUserW(
            Some(token),
            None,
            Some(PWSTR(cmdline_wide.as_mut_ptr())),
            None,
            None,
            false,
            flags,
            if env_block != null_mut() { Some(env_block) } else { None },
            None,
            &startup,
            &mut proc_info,
        );
        if env_block != null_mut() {
            let _ = DestroyEnvironmentBlock(env_block);
        }
        let _ = CloseHandle(token);

        if let Err(e) = created {
            return Err(format!("CreateProcessAsUserW failed: {}", e.code().0));
        }
        // The worker runs under the user's token and cannot write to this
        // directory (its ACL only grants SYSTEM/Administrators), so it reports
        // through its exit code instead of the log file.
        let _ = WaitForSingleObject(proc_info.hProcess, 8000);
        let mut exit_code = 0u32;
        let got = GetExitCodeProcess(proc_info.hProcess, &mut exit_code);
        let _ = CloseHandle(proc_info.hThread);
        let _ = CloseHandle(proc_info.hProcess);
        if got.is_err() {
            return Err(format!("GetExitCodeProcess failed: {}", GetLastError().0));
        }
        match exit_code {
            0 => Ok(()),
            1 => Err("worker could not load sas.dll / find SendSAS".to_owned()),
            other => Err(format!("worker exited with code {other}")),
        }
    }
}

fn serve() {
    log_line("service loop started");
    let mut descriptor: windows::Win32::Security::PSECURITY_DESCRIPTOR = windows::Win32::Security::PSECURITY_DESCRIPTOR(null_mut());
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PIPE_SDDL, 1, &mut descriptor as *mut _, None)
    };
    if converted.is_err() {
        log_line("failed to build pipe security descriptor");
        return;
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: BOOL(0),
    };

    while !STOP_REQUESTED.load(Ordering::SeqCst) {
        let pipe = unsafe {
            CreateNamedPipeW(
                PIPE_NAME,
                PIPE_ACCESS_DUPLEX,
                NAMED_PIPE_MODE(
                    PIPE_TYPE_MESSAGE.0 | PIPE_READMODE_MESSAGE.0 | PIPE_WAIT.0 | PIPE_REJECT_REMOTE_CLIENTS.0,
                ),
                PIPE_UNLIMITED_INSTANCES,
                4096,
                4096,
                0,
                Some(&attributes),
            )
        };
        if pipe.is_invalid() {
            log_line(&format!("CreateNamedPipeW failed: {}", unsafe { GetLastError().0 }));
            break;
        }
        match unsafe { ConnectNamedPipe(pipe, None) } {
            Ok(()) => {}
            Err(err) => {
                // ERROR_PIPE_CONNECTED (535) means the client arrived first.
                if err.code().0 as u32 != 535 {
                    unsafe {
                        let _ = CloseHandle(pipe);
                    }
                    if STOP_REQUESTED.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
            }
        }
        let mut buffer = [0u8; 16];
        let mut read = 0u32;
        let ok = unsafe { ReadFile(pipe, Some(&mut buffer), Some(&mut read), None) };
        if STOP_REQUESTED.load(Ordering::SeqCst) {
            // Woken by a stop request; do not act on the wake-up byte.
            unsafe {
                let _ = DisconnectNamedPipe(pipe);
                let _ = CloseHandle(pipe);
            }
            break;
        }
        if ok.is_ok() && read > 0 {
            log_line("SAS requested");
            // Success stays silent; only failures are worth a line in the log.
            if let Err(err) = spawn_worker_in_active_session() {
                log_line(&format!("spawn worker failed: {err}"));
            }
        }
        unsafe {
            let _ = DisconnectNamedPipe(pipe);
            let _ = CloseHandle(pipe);
        }
    }
    unsafe {
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
    }
    log_line("service loop exited");
}

unsafe extern "system" fn pipe_thread(_param: *mut c_void) -> u32 {
    serve();
    0
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows::core::PWSTR) {
    unsafe {
        match RegisterServiceCtrlHandlerW(SERVICE_NAME, Some(control_handler)) {
            Ok(handle) => STATUS_HANDLE = handle.0,
            Err(_) => {
                log_line("RegisterServiceCtrlHandlerW failed");
                return;
            }
        }
    }
    set_status(SERVICE_RUNNING);
    log_line("service running");

    // The pipe loop runs on a worker thread so this thread stays free to answer
    // SCM control requests.
    match unsafe { CreateThread(None, 0, Some(pipe_thread), None, THREAD_CREATION_FLAGS(0), None) } {
        Ok(worker) => unsafe {
            let _ = WaitForSingleObject(worker, 0xFFFFFFFF);
            let _ = CloseHandle(worker);
        },
        Err(_) => serve(),
    }
    set_status(SERVICE_STOPPED);
}

/// Worker mode: run `SendSAS` in the session we were spawned into, then exit.
/// The service starts us with `--sas` via `CreateProcessAsUserW` on the target
/// session's Winlogon desktop, so `SendSAS` raises the secure desktop there.
///
/// `SendSAS` returns `VOID`, so a zero exit code only means the call was made,
/// not that the secure desktop actually appeared.
fn run_worker() -> i32 {
    match send_sas() {
        Ok(()) => 0,
        Err(err) => {
            log_line(&format!("worker: SendSAS failed: {err}"));
            1
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--sas") {
        std::process::exit(run_worker());
    }

    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: windows::core::PWSTR(SERVICE_NAME.0 as *mut u16),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    if let Err(err) = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
        // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT (1063): not started by SCM.
        log_line(&format!("StartServiceCtrlDispatcherW failed: {}", err.code().0));
    }
}
