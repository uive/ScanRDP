//! Management of the standalone SAS (Ctrl + Alt + Del) helper service.
//!
//! The main application stays portable; only this tiny helper is installed, at
//! a fixed path under `%ProgramData%\ScanRDP`. It is the process that calls
//! `SendSAS`, which Windows only honours for an SCM-registered service.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use hbb_common::{bail, log, ResultType};

#[cfg(windows)]
pub const SAS_SERVICE_NAME: &str = "ScanRdpSas";
#[cfg(windows)]
const SAS_SERVICE_EXE: &str = "ScanRDP-sas.exe";
#[cfg(windows)]
const SAS_SERVICE_DISPLAY_NAME: &str = "ScanRDP SAS Service";
#[cfg(windows)]
const SAS_POLICY_KEY: &str =
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
#[cfg(windows)]
const SAS_POLICY_VALUE: &str = "SoftwareSASGeneration";
/// Written next to the helper while it is installed, so that an uninstall in a
/// later process can put the policy back exactly as it was found.
#[cfg(windows)]
const SAS_POLICY_BACKUP: &str = "sas-policy-backup";

/// State of the background install/uninstall task.
///
/// Installing elevates through a UAC prompt and then waits for the helper, so
/// it can take many seconds. Running it on the calling thread freezes the UI,
/// and an async FFI is not an option with flutter_rust_bridge 1.80 (it has no
/// `wrap_async`). The task therefore runs on its own thread and the UI polls
/// `sas_service_task_busy` until it is done.
static TASK_BUSY: AtomicBool = AtomicBool::new(false);
static TASK_ERROR: Mutex<String> = Mutex::new(String::new());

/// Start installing or removing the helper on a background thread.
///
/// Returns as soon as the task is queued. Only one task may run at a time; the
/// caller learns the outcome from `sas_service_task_busy` and
/// `sas_service_task_error`.
pub fn start_sas_service_task(install: bool) -> ResultType<()> {
    if TASK_BUSY.swap(true, Ordering::SeqCst) {
        bail!("another SAS service task is already running");
    }
    if let Ok(mut slot) = TASK_ERROR.lock() {
        slot.clear();
    }
    std::thread::spawn(move || {
        let result = if install {
            install_sas_service()
        } else {
            uninstall_sas_service()
        };
        if let Err(err) = result {
            log::error!("SAS service task failed: {err:#}");
            if let Ok(mut slot) = TASK_ERROR.lock() {
                *slot = format!("{err}");
            }
        }
        TASK_BUSY.store(false, Ordering::SeqCst);
    });
    Ok(())
}

/// Whether a background install/uninstall is still running.
pub fn sas_service_task_busy() -> bool {
    TASK_BUSY.load(Ordering::SeqCst)
}

/// Error of the last finished task; empty when it succeeded.
pub fn sas_service_task_error() -> String {
    TASK_ERROR.lock().map(|slot| slot.clone()).unwrap_or_default()
}

/// `%ProgramData%\ScanRDP`.
#[cfg(windows)]
pub fn sas_service_dir() -> PathBuf {
    let base = std::env::var("PROGRAMDATA").unwrap_or_else(|_| r"C:\ProgramData".to_owned());
    PathBuf::from(base).join("ScanRDP")
}

#[cfg(windows)]
pub fn sas_service_exe_path() -> PathBuf {
    sas_service_dir().join(SAS_SERVICE_EXE)
}

/// The helper as it ships inside the portable package: the packer extracts the
/// whole release directory, so the helper sits next to the running executable.
#[cfg(windows)]
fn bundled_sas_service_path() -> ResultType<PathBuf> {
    let exe = std::env::current_exe()?;
    let dir = exe
        .parent()
        .ok_or_else(|| hbb_common::anyhow::anyhow!("cannot resolve the application directory"))?;
    Ok(dir.join(SAS_SERVICE_EXE))
}

#[cfg(windows)]
fn run_cmd(program: &str, args: &[&str]) -> ResultType<std::process::Output> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let output = std::process::Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    Ok(output)
}

/// Whether the software-SAS policy was set before we touched it, and to what.
#[cfg(windows)]
enum SasPolicy {
    /// The value did not exist; restoring means deleting it again.
    Absent,
    Value(u32),
    /// The key could not be read, so there is nothing safe to restore.
    Unknown,
}

#[cfg(windows)]
fn sas_policy_backup_path() -> PathBuf {
    sas_service_dir().join(SAS_POLICY_BACKUP)
}

#[cfg(windows)]
fn read_sas_policy() -> SasPolicy {
    let output = match run_cmd("reg", &["query", SAS_POLICY_KEY, "/v", SAS_POLICY_VALUE]) {
        Ok(output) => output,
        // `reg` itself could not be started — we learned nothing about the key.
        Err(err) => {
            log::warn!("failed to query {SAS_POLICY_VALUE}: {err}");
            return SasPolicy::Unknown;
        }
    };
    // `reg query` exits non-zero when the value simply is not there.
    if !output.status.success() {
        return SasPolicy::Absent;
    }
    // "    SoftwareSASGeneration    REG_DWORD    0x1"
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        if !line.contains(SAS_POLICY_VALUE) {
            continue;
        }
        if let Some(pos) = line.find("0x") {
            if let Ok(value) = u32::from_str_radix(line[pos + 2..].trim(), 16) {
                return SasPolicy::Value(value);
            }
        }
    }
    log::warn!("could not parse the current {SAS_POLICY_VALUE} from: {text}");
    SasPolicy::Unknown
}

/// Record the current policy value before the install overwrites it.
///
/// The backup is written only when there is none yet: a reinstall would
/// otherwise record our own value as "the original" and restore that on the
/// next uninstall, leaving the machine permanently changed.
#[cfg(windows)]
fn backup_sas_policy() {
    let path = sas_policy_backup_path();
    if path.exists() {
        return;
    }
    let content = match read_sas_policy() {
        SasPolicy::Absent => "absent".to_owned(),
        SasPolicy::Value(value) => format!("value:{value}"),
        // Nothing was learned, so nothing is recorded; the uninstall then
        // leaves the policy alone rather than guessing at a value to remove.
        SasPolicy::Unknown => return,
    };
    if let Err(err) = std::fs::write(&path, content) {
        log::warn!("failed to record the original {SAS_POLICY_VALUE}: {err}");
    }
}

/// Put the policy back the way the backup says it was.
///
/// Must run before the helper directory is removed — the backup lives there.
#[cfg(windows)]
fn restore_sas_policy() {
    let path = sas_policy_backup_path();
    let Ok(content) = std::fs::read_to_string(&path) else {
        log::warn!("no recorded {SAS_POLICY_VALUE} to restore; leaving the policy as it is");
        return;
    };
    match content.trim() {
        "absent" => {
            let _ = run_cmd("reg", &["delete", SAS_POLICY_KEY, "/v", SAS_POLICY_VALUE, "/f"]);
        }
        other => match other.strip_prefix("value:").and_then(|v| v.parse::<u32>().ok()) {
            Some(value) => {
                let _ = run_cmd(
                    "reg",
                    &[
                        "add",
                        SAS_POLICY_KEY,
                        "/v",
                        SAS_POLICY_VALUE,
                        "/t",
                        "REG_DWORD",
                        "/d",
                        &value.to_string(),
                        "/f",
                    ],
                );
            }
            None => {
                log::warn!("unreadable {SAS_POLICY_VALUE} backup {other:?}; leaving the policy as it is");
                return;
            }
        },
    }
    let _ = std::fs::remove_file(&path);
}

/// Service status as the UI needs it: installed, and whether it is running.
///
/// "Installed" is answered by SCM, not by stat-ing the executable. The helper
/// directory's ACL only grants SYSTEM and Administrators (so that no ordinary
/// user can swap the binary and gain SYSTEM on the next start), which means an
/// unelevated UI process cannot stat it and would report "not installed" right
/// after a successful elevated install.
#[cfg(windows)]
pub fn sas_service_status() -> (bool, bool) {
    match run_cmd("sc", &["query", SAS_SERVICE_NAME]) {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout).to_lowercase();
            let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
            // 1060 = the specified service does not exist.
            if !output.status.success() || stderr.contains("1060") {
                return (false, false);
            }
            (true, stdout.contains("running"))
        }
        Err(_) => (false, false),
    }
}

#[cfg(windows)]
fn is_elevated() -> bool {
    crate::platform::is_elevated(None).unwrap_or(false)
}

/// Run the install/uninstall step, elevating first if needed.
///
/// Uses the same helper as the unattended switch: `ShellExecuteExW` with
/// `runas`, waiting for the elevated child so a declined UAC prompt is reported
/// as a failure instead of looking like success.
#[cfg(windows)]
fn with_elevation(argument: &str, action: fn() -> ResultType<()>) -> ResultType<()> {
    if is_elevated() {
        return action();
    }
    let code = crate::platform::run_elevated_wait(argument)?;
    if code != 0 {
        bail!("the elevated helper failed with exit code {code}");
    }
    Ok(())
}

/// Install and start the helper service.
///
/// Requires elevation; the caller is expected to have obtained it already.
#[cfg(windows)]
pub fn install_sas_service() -> ResultType<()> {
    with_elevation("--sas-service-install", install_sas_service_elevated)
}

#[cfg(windows)]
fn install_sas_service_elevated() -> ResultType<()> {
    let source = bundled_sas_service_path()?;
    if !source.is_file() {
        bail!("the SAS helper is missing next to the application: {}", source.display());
    }
    let dir = sas_service_dir();
    std::fs::create_dir_all(&dir)?;
    // Only SYSTEM and Administrators may write here: the service runs as SYSTEM,
    // so a writable directory would let any user replace the binary and gain
    // SYSTEM on the next start.
    let dir_str = dir.to_string_lossy().to_string();
    let icacls = run_cmd(
        "icacls",
        &[
            &dir_str,
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ],
    )?;
    if !icacls.status.success() {
        log::warn!(
            "icacls on {} reported: {}",
            dir_str,
            String::from_utf8_lossy(&icacls.stderr)
        );
    }
    let target = sas_service_exe_path();
    std::fs::copy(&source, &target)?;
    let target_str = target.to_string_lossy().to_string();
    let bin_path = format!("\"{}\"", target_str);

    // Recreate if it already exists so an updated helper actually takes effect.
    let _ = run_cmd("sc", &["stop", SAS_SERVICE_NAME]);
    let _ = run_cmd("sc", &["delete", SAS_SERVICE_NAME]);

    let create = run_cmd(
        "sc",
        &[
            "create",
            SAS_SERVICE_NAME,
            "binpath=",
            &bin_path,
            "start=",
            "auto",
            "DisplayName=",
            SAS_SERVICE_DISPLAY_NAME,
        ],
    )?;
    if !create.status.success() {
        bail!(
            "failed to create the SAS service: {}",
            String::from_utf8_lossy(&create.stderr)
        );
    }

    // `SendSAS` is only honoured when the OS allows software-generated SAS.
    // Server 2019 ships with this policy unset (0), so set it to 1 (Services)
    // or the helper will report success while winlogon ignores the call.
    // The value we are about to overwrite is recorded first, so the uninstall
    // can hand the machine back exactly as it was found.
    backup_sas_policy();
    let sas_policy = run_cmd(
        "reg",
        &[
            "add",
            SAS_POLICY_KEY,
            "/v",
            SAS_POLICY_VALUE,
            "/t",
            "REG_DWORD",
            "/d",
            "1",
            "/f",
        ],
    )?;
    if !sas_policy.status.success() {
        log::warn!(
            "failed to set {SAS_POLICY_VALUE}: {}",
            String::from_utf8_lossy(&sas_policy.stderr)
        );
    }

    let start = run_cmd("sc", &["start", SAS_SERVICE_NAME])?;
    if !start.status.success() {
        bail!(
            "the SAS service was created but did not start: {}",
            String::from_utf8_lossy(&start.stderr)
        );
    }
    log::info!("SAS service installed at {}", target_str);
    Ok(())
}

/// Stop and remove the service, then delete its directory.
#[cfg(windows)]
pub fn uninstall_sas_service() -> ResultType<()> {
    with_elevation("--sas-service-uninstall", uninstall_sas_service_elevated)
}

#[cfg(windows)]
fn uninstall_sas_service_elevated() -> ResultType<()> {
    let _ = run_cmd("sc", &["stop", SAS_SERVICE_NAME]);

    // `sc stop` returns once the stop is *requested*, not when the service has
    // actually left the running state. Deleting too soon fails, so poll the
    // state until it is no longer running (or give up after a short while).
    for _ in 0..20 {
        let query = run_cmd("sc", &["query", SAS_SERVICE_NAME])?;
        let text = String::from_utf8_lossy(&query.stdout).to_lowercase();
        if !text.contains("running") && !text.contains("stop_pending") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    let delete = run_cmd("sc", &["delete", SAS_SERVICE_NAME])?;
    if !delete.status.success() {
        let stderr = String::from_utf8_lossy(&delete.stderr);
        // 1060 = the service does not exist; nothing left to remove.
        // 1072 = the service has been marked for deletion (will disappear
        // after all handles close) — not an error worth failing over.
        if !stderr.contains("1060") && !stderr.contains("1072") {
            bail!("failed to delete the SAS service: {}", stderr);
        }
    }

    // SCM can report the service as stopped while the process is still tearing
    // down and holding its own image, which makes the delete below fail.
    let _ = run_cmd("taskkill", &["/F", "/IM", SAS_SERVICE_EXE]);

    // Hand the software-SAS policy back before the directory goes — the
    // recorded original value lives in there.
    restore_sas_policy();

    let dir = sas_service_dir();
    if dir.is_dir() {
        remove_service_dir(&dir)?;
    }
    log::info!("SAS service uninstalled");
    Ok(())
}

/// Remove the helper's directory.
///
/// Only the executable decides whether the helper counts as uninstalled — that
/// is what `sas_service_status` looks at — so it has to go, with retries while
/// a just-stopped process may still hold it. Anything else left behind (most
/// often `sas-service.log`) is cleaned up on a best-effort basis and must not
/// turn a successful uninstall into a reported failure.
#[cfg(windows)]
fn remove_service_dir(dir: &Path) -> ResultType<()> {
    let exe = sas_service_exe_path();
    for _ in 0..25 {
        if !exe.exists() {
            break;
        }
        let _ = std::fs::remove_file(&exe);
        if exe.exists() {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
    if exe.exists() {
        bail!(
            "the helper executable could not be removed: {}",
            exe.display()
        );
    }

    // Best effort for the rest: a leftover log file is harmless.
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let _ = std::fs::remove_dir_all(&path);
            } else {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    let _ = std::fs::remove_dir(dir);
    if dir.is_dir() {
        log::warn!("SAS service directory still holds files: {}", dir.display());
    }
    Ok(())
}

/// Ask the helper service to raise the secure desktop.
///
/// The pipe carries a single request byte; the service answers by calling
/// `SendSAS`. `SendSAS` itself returns `VOID`, so success here means the request
/// was delivered, not that the desktop visibly switched.
#[cfg(windows)]
pub fn request_sas() -> ResultType<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::io::Write;
    let pipe = r"\\.\pipe\ScanRDP\query_sas";
    let mut stream = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(0x40000000) // FILE_FLAG_WRITE_THROUGH
        .open(pipe)?;
    stream.write_all(&[1u8])?;
    stream.flush()?;
    Ok(())
}

#[cfg(not(windows))]
pub fn request_sas() -> ResultType<()> {
    bail!("SAS is only available on Windows");
}

#[cfg(not(windows))]
fn install_sas_service() -> ResultType<()> {
    bail!("SAS is only available on Windows");
}

#[cfg(not(windows))]
fn uninstall_sas_service() -> ResultType<()> {
    bail!("SAS is only available on Windows");
}

#[cfg(not(windows))]
pub fn sas_service_status() -> (bool, bool) {
    (false, false)
}
