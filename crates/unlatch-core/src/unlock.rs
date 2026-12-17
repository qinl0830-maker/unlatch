use std::collections::HashSet;
use std::ffi::c_void;
use std::path::Path;
use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ACCESS_DENIED,
    GetLastError, HANDLE, HWND,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcess, PROCESS_DUP_HANDLE,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GW_OWNER, GetClassNameW, GetWindow, PostMessageW, WM_CLOSE,
};

use crate::error::{Result, UnlatchError};
use crate::identity::{query_image_path, query_process_start_time};
use crate::model::{
    ConfirmedLock, LockEntry, LockKind, TargetKind, UnlockActionOutcome, UnlockReport, UnlockTier,
};
use crate::path::{eq_path_ci, is_volume_or_share_root};
use crate::privilege::{
    DebugPrivilegeGuard, SafeHandle, is_current_process_elevated, to_wide_null,
};
use crate::process::snapshot_visible_windows;
use crate::safety::{DeletionPlan, denylisted_image_reason, plan_deletion};
use crate::scanner::nt_handles::{lookup_handle_entry, resolve_owned_handle_name};
use crate::scanner::{ScanOptions, scan_target};

const PROCESS_SESSION_INFORMATION: u32 = 24;
const PROCESS_BREAK_ON_TERMINATION: u32 = 29;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[derive(Debug, Clone, Default)]
pub struct UnlockOptions {
    /// Tier 1: Send WM_CLOSE to visible windows of locking processes.
    pub close_windows: bool,
    /// Tier 2: Attempt to close individual remote file handles via DUPLICATE_CLOSE_SOURCE.
    pub close_handles: bool,
    /// Explicit acknowledgement required before Tier 2 handle closing is permitted.
    pub ack_handle_risk: bool,
    /// Tier 3: Terminate remaining locking processes.
    pub terminate_processes: bool,
    /// Allow Tier 3 to terminate every locking process on a whole volume without a PID filter.
    pub allow_volume_kill: bool,
    /// Delete the target file or directory immediately after locks clear.
    pub delete_after_unlock: bool,
    /// Tier 4: Schedule target deletion on next Windows reboot (requires Administrator).
    pub delete_on_reboot: bool,
    /// Optional PID filter; when non-empty, only matching PIDs are targeted by unlock tiers.
    /// Does NOT narrow the full lock check required before deleting a file or folder.
    pub filter_pids: Vec<u32>,
    /// Optional explicit lock identities confirmed by the user (e.g. from a GUI confirmation
    /// dialog). Rescans can only narrow this set: newly appearing processes or unrelated handles
    /// inside the same process are never touched.
    pub confirmed_locks: Option<Vec<ConfirmedLock>>,
}

pub fn unlock_target(target: &str, opts: &UnlockOptions) -> Result<UnlockReport> {
    if opts.close_handles && !opts.ack_handle_risk {
        return Err(UnlatchError::ConfirmationRequired(
            "Closing individual handles inside another process can destabilize or crash the target application. Pass --ack-handle-risk to proceed explicitly."
                .into(),
        ));
    }

    // Decide what a delete would remove before any tier runs, so a refused delete never
    // leaves behind closed windows or killed processes.
    let deletion_plan = if opts.delete_after_unlock || opts.delete_on_reboot {
        Some(plan_deletion(target)?)
    } else {
        None
    };

    // Hold SeDebugPrivilege only for the duration of unlock tiers that open other processes.
    let _debug_guard =
        (opts.close_handles || opts.terminate_processes).then(DebugPrivilegeGuard::acquire);

    let initial_scan = scan_target(target, ScanOptions::default())?;

    let is_volume = initial_scan.target_kind == TargetKind::Volume
        || is_volume_or_share_root(&initial_scan.normalized_dos_path);
    let has_explicit_kill_scope = !opts.filter_pids.is_empty()
        || opts.confirmed_locks.as_ref().is_some_and(|c| {
            let unique_pids: HashSet<u32> = c.iter().map(|l| l.pid).collect();
            unique_pids.len() == 1
        });
    if opts.terminate_processes && is_volume && !has_explicit_kill_scope && !opts.allow_volume_kill
    {
        return Err(UnlatchError::Blocked(format!(
            "refusing to terminate every process holding files on {}: select specific PIDs (--pid) or pass --force-volume-kill",
            initial_scan.normalized_dos_path
        )));
    }

    let mut all_locks = initial_scan.locks;
    let mut last_nt_scan_error = initial_scan.diagnostics.nt_scan_error;
    let initial_lock_count = all_locks.len();

    let mut actions = Vec::new();
    let mut warnings = initial_scan.diagnostics.warnings;

    if let Some(confirmed) = &opts.confirmed_locks
        && !confirmed.is_empty()
        && select_locks_for_action(
            &all_locks,
            opts,
            opts.close_handles && !opts.close_windows && !opts.terminate_processes,
        )
        .is_empty()
        && (opts.close_windows || opts.close_handles || opts.terminate_processes)
    {
        warnings.push(
            "Confirmed lock(s) are no longer present in the latest scan; no process or handle was touched."
                .into(),
        );
    }

    // Tier 1: Graceful window close (WM_CLOSE) of main windows only.
    // PIDs asked to close; Tier 3 will not kill one that is still showing a window afterwards.
    let mut asked_to_close: HashSet<u32> = HashSet::new();
    let tier1_locks = select_locks_for_action(&all_locks, opts, false);
    if opts.close_windows && !tier1_locks.is_empty() {
        let windows = snapshot_visible_windows();
        let pids: HashSet<u32> = tier1_locks.iter().map(|l| l.pid).collect();
        let mut sent_any = false;
        for pid in pids {
            if let Some(win_list) = windows.get(&pid) {
                let name = find_name(&tier1_locks, pid);
                let is_explorer = name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case("explorer.exe"));
                let explorer_titles = if is_explorer {
                    explorer_titles_for(&tier1_locks, pid)
                } else {
                    HashSet::new()
                };
                let mut sent_for_pid = false;
                for w in win_list {
                    let hwnd = w.hwnd as HWND;
                    if let Some(reason) =
                        skip_window_reason(hwnd, is_explorer, &w.title, &explorer_titles)
                    {
                        actions.push(UnlockActionOutcome {
                            tier: UnlockTier::CloseWindows,
                            pid: Some(pid),
                            process_name: name.clone(),
                            handle_value: None,
                            target_path: None,
                            succeeded: false,
                            detail: format!("Skipped window '{}': {reason}.", w.title),
                        });
                        continue;
                    }
                    let ok = unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) } != 0;
                    sent_for_pid |= ok;
                    actions.push(UnlockActionOutcome {
                        tier: UnlockTier::CloseWindows,
                        pid: Some(pid),
                        process_name: name.clone(),
                        handle_value: None,
                        target_path: None,
                        succeeded: ok,
                        detail: if ok {
                            format!("Sent WM_CLOSE to window '{}'", w.title)
                        } else {
                            format!("PostMessageW(WM_CLOSE) failed for window '{}'", w.title)
                        },
                    });
                }
                if sent_for_pid && !is_explorer {
                    asked_to_close.insert(pid);
                }
                sent_any |= sent_for_pid;
            } else {
                actions.push(UnlockActionOutcome {
                    tier: UnlockTier::CloseWindows,
                    pid: Some(pid),
                    process_name: find_name(&tier1_locks, pid),
                    handle_value: None,
                    target_path: None,
                    succeeded: false,
                    detail: "Process has no visible top-level window to close gracefully.".into(),
                });
            }
        }
        if sent_any {
            // Give apps time to finish closing (or to show "Save changes?") instead of a fixed
            // 800 ms; returns early once every asked process has exited.
            wait_for_exit(&asked_to_close, TIER1_GRACE);
            std::thread::sleep(Duration::from_millis(300));
            let rescan = scan_target(target, ScanOptions::default())?;
            last_nt_scan_error = rescan.diagnostics.nt_scan_error;
            all_locks = rescan.locks;
        }
    }

    // Tier 2: Individual remote handle close (opt-in, explicit risk acknowledgement required).
    // When `confirmed_locks` is provided, only the exact confirmed handle slot(s) are closed.
    let tier2_locks = select_locks_for_action(&all_locks, opts, true);
    if opts.close_handles && !tier2_locks.is_empty() {
        let current_pid = unsafe { GetCurrentProcessId() };
        let mut attempted_any = false;
        for lock in &tier2_locks {
            if lock.pid == current_pid || lock.pid == 0 || lock.pid == 4 {
                continue;
            }
            if lock.lock_kind != LockKind::FileHandle {
                actions.push(UnlockActionOutcome {
                    tier: UnlockTier::CloseHandles,
                    pid: Some(lock.pid),
                    process_name: Some(lock.process_name.clone()),
                    handle_value: lock.handle_value,
                    target_path: Some(lock.locked_path.clone()),
                    succeeded: false,
                    detail: match lock.lock_kind {
                        LockKind::LoadedModule => {
                            "Skipped: loaded DLL or mapped executable cannot be unloaded by closing a file handle."
                                .into()
                        }
                        LockKind::RestartManagerProcess => {
                            "Skipped: Restart Manager did not expose a raw handle value; elevate or close the process."
                                .into()
                        }
                        LockKind::KernelOrSystem => {
                            "Skipped: held by the Windows kernel; detach/eject the disk or schedule delete-on-reboot."
                                .into()
                        }
                        LockKind::FileHandle => unreachable!(),
                    },
                });
                continue;
            }
            let Some(raw_handle) = lock.handle_value else {
                continue;
            };
            attempted_any = true;
            match close_remote_handle(lock) {
                Ok(()) => actions.push(UnlockActionOutcome {
                    tier: UnlockTier::CloseHandles,
                    pid: Some(lock.pid),
                    process_name: Some(lock.process_name.clone()),
                    handle_value: Some(raw_handle),
                    target_path: Some(lock.locked_path.clone()),
                    succeeded: true,
                    detail: format!(
                        "Closed remote handle 0x{raw_handle:x} via DUPLICATE_CLOSE_SOURCE."
                    ),
                }),
                Err(err) => actions.push(UnlockActionOutcome {
                    tier: UnlockTier::CloseHandles,
                    pid: Some(lock.pid),
                    process_name: Some(lock.process_name.clone()),
                    handle_value: Some(raw_handle),
                    target_path: Some(lock.locked_path.clone()),
                    succeeded: false,
                    detail: format!("Failed to close remote handle 0x{raw_handle:x}: {err}"),
                }),
            }
        }
        if attempted_any {
            std::thread::sleep(Duration::from_millis(150));
            let rescan = scan_target(target, ScanOptions::default())?;
            last_nt_scan_error = rescan.diagnostics.nt_scan_error;
            all_locks = rescan.locks;
        }
    }

    // Tier 3: Process termination, guarded against critical processes and PID reuse.
    let tier3_locks = select_locks_for_action(&all_locks, opts, false);
    if opts.terminate_processes && !tier3_locks.is_empty() {
        let pids: HashSet<u32> = tier3_locks.iter().map(|l| l.pid).collect();
        let mut killed_any = false;
        let windows_now = if asked_to_close.is_empty() {
            Default::default()
        } else {
            snapshot_visible_windows()
        };
        for pid in pids {
            if asked_to_close.contains(&pid) && windows_now.contains_key(&pid) {
                actions.push(UnlockActionOutcome {
                    tier: UnlockTier::TerminateProcess,
                    pid: Some(pid),
                    process_name: find_name(&tier3_locks, pid),
                    handle_value: None,
                    target_path: None,
                    succeeded: false,
                    detail: format!(
                        "Not terminated: still open {}s after WM_CLOSE and may be asking to save changes. Answer it, or run Kill on its own to force.",
                        TIER1_GRACE.as_secs()
                    ),
                });
                continue;
            }
            let expected_start = tier3_locks
                .iter()
                .find_map(|l| (l.pid == pid).then_some(l.process_start_time).flatten());
            match terminate_pid(pid, expected_start) {
                Ok(()) => {
                    killed_any = true;
                    actions.push(UnlockActionOutcome {
                        tier: UnlockTier::TerminateProcess,
                        pid: Some(pid),
                        process_name: find_name(&tier3_locks, pid),
                        handle_value: None,
                        target_path: None,
                        succeeded: true,
                        detail: "Process terminated.".into(),
                    });
                }
                Err(err) => actions.push(UnlockActionOutcome {
                    tier: UnlockTier::TerminateProcess,
                    pid: Some(pid),
                    process_name: find_name(&tier3_locks, pid),
                    handle_value: None,
                    target_path: None,
                    succeeded: false,
                    detail: format!("Not terminated: {err}"),
                }),
            }
        }
        if killed_any {
            std::thread::sleep(Duration::from_millis(250));
            let rescan = scan_target(target, ScanOptions::default())?;
            last_nt_scan_error = rescan.diagnostics.nt_scan_error;
            all_locks = rescan.locks;
        }
    }

    // Optional immediate deletion: ALWAYS base the decision on an independent, unfiltered full
    // scan of the target so PID/selection filters can never cause partial directory deletion.
    let mut deleted_immediately = false;
    if opts.delete_after_unlock
        && let Some(plan) = &deletion_plan
    {
        if !plan.is_link {
            let full_rescan = scan_target(target, ScanOptions::default())?;
            last_nt_scan_error = full_rescan.diagnostics.nt_scan_error;
            all_locks = full_rescan.locks;
        }
        if !plan.is_link
            && let Some(scan_err) = &last_nt_scan_error
        {
            warnings.push(format!(
                "Skipped immediate deletion of '{}': lock scan failed ({scan_err}).",
                plan.delete_path
            ));
        } else if !plan.is_link && !all_locks.is_empty() {
            warnings.push(format!(
                "Skipped immediate deletion of '{}': {} lock(s) remain.",
                plan.delete_path,
                all_locks.len()
            ));
        } else {
            match execute_deletion(target, plan) {
                Ok(()) => deleted_immediately = true,
                Err(err) => warnings.push(format!(
                    "Immediate deletion failed for '{}': {err}",
                    plan.delete_path
                )),
            }
        }
    }

    // Tier 4: Schedule delete on reboot.
    let mut scheduled_delete_on_reboot = false;
    if opts.delete_on_reboot
        && !deleted_immediately
        && let Some(plan) = &deletion_plan
    {
        match schedule_plan_on_reboot(plan) {
            Ok(count) => {
                scheduled_delete_on_reboot = true;
                actions.push(UnlockActionOutcome {
                    tier: UnlockTier::DeleteOnReboot,
                    pid: None,
                    process_name: None,
                    handle_value: None,
                    target_path: Some(plan.delete_path.clone()),
                    succeeded: true,
                    detail: format!(
                        "Registered {count} path(s) in PendingFileRenameOperations for deletion on next Windows reboot (contents first, then the folder). No junctions or symbolic links were found on the path; replacing a folder on it with a link before rebooting would redirect the delete."
                    ),
                });
            }
            Err(err) => {
                actions.push(UnlockActionOutcome {
                    tier: UnlockTier::DeleteOnReboot,
                    pid: None,
                    process_name: None,
                    handle_value: None,
                    target_path: Some(plan.delete_path.clone()),
                    succeeded: false,
                    detail: format!("Schedule delete on reboot failed: {err}"),
                });
            }
        }
    }

    let deleted_was_link = deletion_plan.as_ref().is_some_and(|p| p.is_link);
    Ok(UnlockReport {
        target: initial_scan.normalized_dos_path,
        deletion_target: deletion_plan.map(|p| p.delete_path),
        deleted_was_link,
        initial_lock_count,
        remaining_lock_count: all_locks.len(),
        actions,
        deleted_immediately,
        scheduled_delete_on_reboot,
        scan_incomplete: last_nt_scan_error.is_some(),
        warnings,
    })
}

/// Deletes exactly what `plan` describes, using the verbatim native path and confirming via
/// `FILE_ID_INFO` / `DeletionPlan` that the target was neither swapped nor aliased.
fn execute_deletion(target: &str, plan: &DeletionPlan) -> Result<()> {
    let current = plan_deletion(target)?;
    if current.native_path != plan.native_path
        || current.is_link != plan.is_link
        || current.is_dir != plan.is_dir
        || current.file_id != plan.file_id
    {
        return Err(UnlatchError::Blocked(format!(
            "target changed during unlock (now '{}' -> '{}'); deletion aborted",
            current.delete_path, current.resolved_path
        )));
    }
    let path = &plan.native_path;
    let res = match (plan.is_link, plan.is_dir) {
        // Removing a directory link or junction with remove_dir never touches its target.
        (true, true) => std::fs::remove_dir(path),
        (true, false) => std::fs::remove_file(path),
        (false, true) => std::fs::remove_dir_all(path),
        (false, false) => std::fs::remove_file(path),
    };
    res.map_err(UnlatchError::from)
}

/// PendingFileRenameOperations is a single registry value; keep it to a sane size.
const MAX_REBOOT_DELETE_ENTRIES: usize = 10_000;

/// Registers everything the plan removes: for a folder, every file and subfolder first
/// (deepest first) and the folder last, because Windows processes the list in order and can
/// only remove empty folders. Returns how many entries were registered.
fn schedule_plan_on_reboot(plan: &DeletionPlan) -> Result<usize> {
    require_elevation()?;
    let root = plan.native_path.as_path();
    ensure_no_reparse_ancestors(root)?;
    let mut entries = Vec::new();
    if plan.is_dir && !plan.is_link {
        collect_bottom_up(root, &mut entries)?;
    }
    entries.push(root.to_path_buf());
    let total = entries.len();
    for (done, path) in entries.iter().enumerate() {
        if let Err(err) = register_delete_on_reboot(path) {
            return Err(UnlatchError::Blocked(format!(
                "registered {done} of {total} entries, then failed on '{}': {err}",
                path.display()
            )));
        }
    }
    Ok(total)
}

fn is_reparse_point(path: &Path) -> std::io::Result<bool> {
    use std::os::windows::fs::MetadataExt;
    Ok(std::fs::symlink_metadata(path)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// The deletion runs at boot as SYSTEM and follows junctions. If a folder above the target is
/// a junction or symlink, the registered path may point somewhere else entirely, so refuse.
/// (A folder swapped for a junction after registration cannot be prevented from here.)
fn ensure_no_reparse_ancestors(path: &Path) -> Result<()> {
    for ancestor in path.ancestors().skip(1) {
        if ancestor.parent().is_none() {
            break; // volume or share root
        }
        if is_reparse_point(ancestor)? {
            return Err(UnlatchError::Blocked(format!(
                "'{}' is a junction or symbolic link; Windows would follow it at boot, so delete-on-reboot is refused",
                ancestor.display()
            )));
        }
    }
    Ok(())
}

/// Collects every entry under `dir`, children before their parent folder. Refuses links inside
/// the folder, which the boot-time delete would follow into their targets.
fn collect_bottom_up(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if is_reparse_point(&path)? {
            return Err(UnlatchError::Blocked(format!(
                "'{}' inside the folder is a junction or symbolic link; remove it first",
                path.display()
            )));
        }
        if path.is_dir() {
            collect_bottom_up(&path, out)?;
        }
        out.push(path);
        if out.len() >= MAX_REBOOT_DELETE_ENTRIES {
            return Err(UnlatchError::Blocked(format!(
                "folder holds more than {MAX_REBOOT_DELETE_ENTRIES} entries; too many to schedule for deletion on reboot"
            )));
        }
    }
    Ok(())
}

/// `\\?\C:\...` or `\\?\UNC\server\share\...`, so paths over MAX_PATH register correctly.
fn verbatim_path(path: &str) -> String {
    if path.starts_with(r"\\?\") {
        path.to_string()
    } else if let Some(rest) = path.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{rest}")
    } else {
        format!(r"\\?\{path}")
    }
}

fn require_elevation() -> Result<()> {
    if is_current_process_elevated() {
        Ok(())
    } else {
        Err(UnlatchError::AccessDenied(
            "Scheduling delete-on-reboot (MoveFileExW MOVEFILE_DELAY_UNTIL_REBOOT) requires Administrator privileges."
                .into(),
        ))
    }
}

fn register_delete_on_reboot(path: &Path) -> Result<()> {
    let wide = to_wide_null(&verbatim_path(&path.to_string_lossy()));
    let ok = unsafe { MoveFileExW(wide.as_ptr(), ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(UnlatchError::win32("MoveFileExW", code));
    }
    Ok(())
}

/// Selects the subset of scanned locks eligible for Tier 1/2/3 actions, strictly narrowing to
/// `opts.filter_pids` and (when supplied) `opts.confirmed_locks`.
pub(crate) fn select_locks_for_action(
    locks: &[LockEntry],
    opts: &UnlockOptions,
    handle_level: bool,
) -> Vec<LockEntry> {
    locks
        .iter()
        .filter(|l| opts.filter_pids.is_empty() || opts.filter_pids.contains(&l.pid))
        .filter(|l| match &opts.confirmed_locks {
            None => true,
            Some(confirmed) => {
                if handle_level {
                    confirmed.iter().any(|c| c.matches_lock(l))
                } else {
                    confirmed.iter().any(|c| c.matches_process(l))
                }
            }
        })
        .cloned()
        .collect()
}

/// How long Tier 1 waits for closed apps to exit before later tiers act.
const TIER1_GRACE: Duration = Duration::from_secs(10);

/// Desktop and taskbar windows: sending WM_CLOSE to Progman opens the shutdown dialog.
const SHELL_WINDOW_CLASSES: &[&str] = &[
    "Progman",
    "WorkerW",
    "Shell_TrayWnd",
    "Shell_SecondaryTrayWnd",
];

fn window_class(hwnd: HWND) -> String {
    let mut buf = [0u16; 256];
    let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    String::from_utf16_lossy(&buf[..len.max(0) as usize])
}

/// Why WM_CLOSE must not be sent to this window, or `None` if it is a main window that may be
/// closed. Explorer folder windows are closed only when their title names a folder on a locked
/// path, so unrelated Explorer windows (and the desktop) stay open.
fn skip_window_reason(
    hwnd: HWND,
    is_explorer: bool,
    title: &str,
    explorer_titles: &HashSet<String>,
) -> Option<&'static str> {
    let class = window_class(hwnd);
    if SHELL_WINDOW_CLASSES
        .iter()
        .any(|c| class.eq_ignore_ascii_case(c))
    {
        return Some("desktop or taskbar shell window");
    }
    if !unsafe { GetWindow(hwnd, GW_OWNER) }.is_null() {
        return Some("owned dialog or popup, not a main window");
    }
    if is_explorer {
        if !class.eq_ignore_ascii_case("CabinetWClass") {
            return Some("Explorer window that is not a folder window");
        }
        if !explorer_title_matches(title, explorer_titles) {
            return Some("Explorer folder window that does not show the locked location");
        }
    }
    None
}

/// Explorer titles are "<folder>" or "<folder> - File Explorer" (localized suffix, e.g.
/// "<folder> - 文件资源管理器"); match the folder part against the locked locations.
fn explorer_title_matches(title: &str, explorer_titles: &HashSet<String>) -> bool {
    let full = title.trim().to_lowercase();
    if explorer_titles.contains(&full) {
        return true;
    }
    full.rsplit_once(" - ")
        .is_some_and(|(folder, _suffix)| explorer_titles.contains(folder.trim()))
}

/// Lower-cased folder names and full paths of every locked path held by `pid` and their parent
/// folders, i.e. the titles an Explorer window showing that location can have.
fn explorer_titles_for(locks: &[LockEntry], pid: u32) -> HashSet<String> {
    let mut titles = HashSet::new();
    for lock in locks.iter().filter(|l| l.pid == pid) {
        for ancestor in Path::new(&lock.locked_path).ancestors() {
            if ancestor.parent().is_none() {
                break; // drive roots are titled "Label (E:)", never matched by path
            }
            titles.insert(ancestor.to_string_lossy().to_lowercase());
            if let Some(name) = ancestor.file_name() {
                titles.insert(name.to_string_lossy().to_lowercase());
            }
        }
    }
    titles
}

/// Waits until every process in `pids` has exited or `grace` has elapsed.
fn wait_for_exit(pids: &HashSet<u32>, grace: Duration) {
    let deadline = std::time::Instant::now() + grace;
    let handles: Vec<SafeHandle> = pids
        .iter()
        .filter_map(|&pid| {
            SafeHandle::from_raw(unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) })
        })
        .collect();
    for handle in handles {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        unsafe {
            WaitForSingleObject(handle.raw(), remaining.as_millis() as u32);
        }
    }
}

fn find_name(locks: &[LockEntry], pid: u32) -> Option<String> {
    locks
        .iter()
        .find(|l| l.pid == pid)
        .map(|l| l.process_name.clone())
}

/// Fail-closed verification that the live handle table slot still holds the exact kernel object
/// and type recorded at scan time. Refuses whenever object identity was hidden (`None` or `0`).
pub(crate) fn verify_kernel_handle_identity(
    expected_object: Option<u64>,
    expected_type: Option<u16>,
    actual: Option<(usize, u16)>,
    pid: u32,
    handle_value: usize,
) -> Result<()> {
    let Some(exp_obj) = expected_object.filter(|&o| o != 0) else {
        return Err(UnlatchError::Blocked(format!(
            "handle 0x{handle_value:x} in PID {pid} has no verifiable kernel object address (Windows hides kernel addresses without Administrator privileges); elevate and rescan before closing"
        )));
    };
    let Some(exp_type) = expected_type else {
        return Err(UnlatchError::Blocked(format!(
            "handle 0x{handle_value:x} in PID {pid} has no recorded object type; refusing to close"
        )));
    };
    let Some((actual_obj, actual_type)) = actual else {
        return Err(UnlatchError::Blocked(format!(
            "handle 0x{handle_value:x} is no longer open in PID {pid}"
        )));
    };
    if actual_type != exp_type {
        return Err(UnlatchError::Blocked(format!(
            "handle 0x{handle_value:x} now refers to a different kind of object"
        )));
    }
    if actual_obj == 0 {
        return Err(UnlatchError::Blocked(format!(
            "live kernel object address for handle 0x{handle_value:x} in PID {pid} is hidden; refusing to close without verifiable object identity"
        )));
    }
    if actual_obj as u64 != exp_obj {
        return Err(UnlatchError::Blocked(format!(
            "handle 0x{handle_value:x} was reused for a different kernel object since the scan"
        )));
    }
    Ok(())
}

/// Closes the scanned handle inside its owner process, but only after re-verifying, right
/// before the close, that the PID still names the same process, the handle slot still holds the
/// exact same kernel object and type, and the handle still resolves to the locked path. Any
/// check that cannot be performed refuses the close.
pub fn close_remote_handle(lock: &LockEntry) -> Result<()> {
    let pid = lock.pid;
    let Some(handle_value) = lock.handle_value else {
        return Err(UnlatchError::Blocked(
            "no raw handle value was recorded".into(),
        ));
    };
    let Some(expected_start) = lock.process_start_time else {
        return Err(UnlatchError::Blocked(format!(
            "PID {pid}: process identity was not recorded at scan time"
        )));
    };
    let Some(expected_name) = lock.nt_path.as_deref() else {
        return Err(UnlatchError::Blocked(
            "no NT path was recorded for this handle".into(),
        ));
    };
    // Fail fast before opening the remote process when object identity was hidden at scan time.
    if lock.kernel_object.filter(|&o| o != 0).is_none() || lock.object_type_index.is_none() {
        verify_kernel_handle_identity(
            lock.kernel_object,
            lock.object_type_index,
            None,
            pid,
            handle_value,
        )?;
    }

    let raw_proc = unsafe {
        OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    };
    let Some(proc_guard) = SafeHandle::from_raw(raw_proc) else {
        let code = unsafe { GetLastError() };
        if code == ERROR_ACCESS_DENIED {
            return Err(UnlatchError::AccessDenied(format!(
                "OpenProcess(PROCESS_DUP_HANDLE) denied for PID {pid} (elevated or PPL process)"
            )));
        }
        return Err(UnlatchError::win32("OpenProcess", code));
    };

    // 1. Same process: PID not recycled since the scan.
    if query_process_start_time(proc_guard.raw()) != Some(expected_start) {
        return Err(UnlatchError::Blocked(format!(
            "PID {pid} is no longer the scanned process (PID reused or identity unreadable)"
        )));
    }

    // 2. Same slot, same kernel object and type (fails closed when hidden or changed).
    let actual_entry = lookup_handle_entry(pid, handle_value)?;
    verify_kernel_handle_identity(
        lock.kernel_object,
        lock.object_type_index,
        actual_entry,
        pid,
        handle_value,
    )?;

    // 3. Same name: duplicate it locally and re-read its NT path.
    let mut local: HANDLE = ptr::null_mut();
    let dup_ok = unsafe {
        DuplicateHandle(
            proc_guard.raw(),
            handle_value as HANDLE,
            GetCurrentProcess(),
            &mut local,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if dup_ok == 0 || local.is_null() {
        let code = unsafe { GetLastError() };
        return Err(UnlatchError::win32("DuplicateHandle(verify)", code));
    }
    match resolve_owned_handle_name(local) {
        Ok(Some(name)) if eq_path_ci(&name, expected_name) => {}
        Ok(Some(name)) => {
            return Err(UnlatchError::Blocked(format!(
                "handle 0x{handle_value:x} now refers to '{name}', not the locked path"
            )));
        }
        Ok(None) => {
            return Err(UnlatchError::Blocked(format!(
                "handle 0x{handle_value:x} no longer refers to a named disk file"
            )));
        }
        Err(()) => {
            return Err(UnlatchError::Blocked(format!(
                "timed out re-reading the name of handle 0x{handle_value:x}; not closing it"
            )));
        }
    }

    let ok = unsafe {
        DuplicateHandle(
            proc_guard.raw(),
            handle_value as HANDLE,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            0,
            DUPLICATE_CLOSE_SOURCE,
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(UnlatchError::win32(
            "DuplicateHandle(DUPLICATE_CLOSE_SOURCE)",
            code,
        ));
    }
    Ok(())
}

/// Terminates `pid` only if it is still the same process that was scanned (matching creation
/// time) and it is not a critical Windows process. Fails closed whenever either check cannot
/// be performed.
pub fn terminate_pid(pid: u32, expected_start_time: Option<u64>) -> Result<()> {
    let current_pid = unsafe { GetCurrentProcessId() };
    if pid == 0 || pid == 4 || pid == current_pid {
        return Err(UnlatchError::Blocked(
            "refused to terminate the System/Idle process or unlatch itself".into(),
        ));
    }
    let Some(expected) = expected_start_time else {
        return Err(UnlatchError::Blocked(format!(
            "PID {pid}: process identity was not recorded at scan time; rescan elevated and retry"
        )));
    };

    let raw_proc = unsafe {
        OpenProcess(
            PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_INFORMATION,
            0,
            pid,
        )
    };
    let Some(proc_guard) = SafeHandle::from_raw(raw_proc) else {
        let code = unsafe { GetLastError() };
        return Err(UnlatchError::win32("OpenProcess(PROCESS_TERMINATE)", code));
    };

    match query_process_start_time(proc_guard.raw()) {
        Some(actual) if actual == expected => {}
        Some(_) => {
            return Err(UnlatchError::Blocked(format!(
                "PID {pid} now belongs to a different process (PID was reused since the scan)"
            )));
        }
        None => {
            return Err(UnlatchError::Blocked(format!(
                "PID {pid}: cannot verify process identity"
            )));
        }
    }

    if let Some(reason) = critical_process_reason(proc_guard.raw()) {
        return Err(UnlatchError::Blocked(format!("PID {pid}: {reason}")));
    }

    let ok = unsafe { TerminateProcess(proc_guard.raw(), 1) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(UnlatchError::win32("TerminateProcess", code));
    }
    unsafe {
        WaitForSingleObject(proc_guard.raw(), 3000);
    }
    Ok(())
}

/// Returns why terminating this process is refused. Fails closed: if a property cannot be
/// read, the process is treated as critical.
fn critical_process_reason(process: HANDLE) -> Option<String> {
    let mut break_on_termination = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            PROCESS_BREAK_ON_TERMINATION,
            (&mut break_on_termination as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            ptr::null_mut(),
        )
    };
    if status < 0 {
        return Some(format!(
            "cannot read the critical-process flag (NTSTATUS 0x{:08x})",
            status as u32
        ));
    }
    if break_on_termination != 0 {
        return Some("marked as a critical process; terminating it would crash Windows".into());
    }

    let mut session_id = 0u32;
    let session_status = unsafe {
        NtQueryInformationProcess(
            process,
            PROCESS_SESSION_INFORMATION,
            (&mut session_id as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            ptr::null_mut(),
        )
    };
    let session = (session_status >= 0).then_some(session_id);

    let Some(image) = query_image_path(process) else {
        return Some("cannot read the process image name".into());
    };
    denylisted_image_reason(&image, session)
}

/// Schedules one path for deletion at the next boot, refusing paths reached through a
/// junction or symlink. Folders must be empty; use `unlock_target` with `delete_on_reboot` to
/// schedule a whole folder tree.
pub fn schedule_delete_on_reboot(dos_path: &str) -> Result<()> {
    require_elevation()?;
    let path = Path::new(dos_path);
    ensure_no_reparse_ancestors(path)?;
    register_delete_on_reboot(path)
}

#[cfg(test)]
mod window_filter_tests {
    use super::*;

    #[test]
    fn explorer_windows_match_only_locked_locations() {
        let titles: HashSet<String> = [
            r"d:\work\project-shell",
            "project-shell",
            r"d:\work",
            "work",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert!(explorer_title_matches(
            "project-shell - 文件资源管理器",
            &titles
        ));
        assert!(explorer_title_matches(
            "project-shell - File Explorer",
            &titles
        ));
        assert!(explorer_title_matches(r"D:\work\project-shell", &titles));
        assert!(!explorer_title_matches(
            "Downloads - File Explorer",
            &titles
        ));
        assert!(!explorer_title_matches("Program Manager", &titles));
    }
}

#[cfg(test)]
mod reboot_delete_tests {
    use super::*;
    use std::process::Command;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("unlatch_{tag}_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn junction(link: &Path, target: &Path) {
        let ok = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .expect("mklink")
            .status
            .success();
        assert!(ok, "mklink /J failed");
    }

    #[test]
    fn long_paths_get_verbatim_prefixes() {
        assert_eq!(verbatim_path(r"C:\a\b"), r"\\?\C:\a\b");
        assert_eq!(verbatim_path(r"\\srv\share\x"), r"\\?\UNC\srv\share\x");
        assert_eq!(verbatim_path(r"\\?\C:\a"), r"\\?\C:\a");
    }

    #[test]
    fn folder_contents_are_listed_before_their_folder() {
        let root = temp_dir("order");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub").join("f.txt"), b"x").unwrap();
        std::fs::write(root.join("top.txt"), b"x").unwrap();

        let mut entries = Vec::new();
        collect_bottom_up(&root, &mut entries).unwrap();
        let pos = |p: &Path| entries.iter().position(|e| e == p).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(pos(&root.join("sub").join("f.txt")) < pos(&root.join("sub")));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn links_on_or_inside_the_path_are_refused() {
        let base = temp_dir("links");
        let real = base.join("real");
        std::fs::create_dir_all(real.join("inner")).unwrap();
        std::fs::write(real.join("inner").join("f.txt"), b"x").unwrap();

        // A target reached through a junction.
        let via = base.join("via");
        junction(&via, &real);
        assert!(ensure_no_reparse_ancestors(&via.join("inner").join("f.txt")).is_err());
        assert!(ensure_no_reparse_ancestors(&real.join("inner").join("f.txt")).is_ok());

        // A junction inside the folder being scheduled.
        let tree = base.join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        junction(&tree.join("link"), &real);
        let mut entries = Vec::new();
        assert!(collect_bottom_up(&tree, &mut entries).is_err());

        let _ = std::fs::remove_dir(tree.join("link"));
        let _ = std::fs::remove_dir(&via);
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod audit_security_tests {
    use super::*;
    use crate::model::{ProcessAccess, ScanEngine};

    fn sample_lock(pid: u32, start: u64, handle: usize, obj: Option<u64>) -> LockEntry {
        LockEntry {
            pid,
            process_name: "app.exe".into(),
            exe_path: None,
            access: ProcessAccess::Full,
            is_elevated: Some(false),
            has_visible_window: false,
            window_titles: Vec::new(),
            lock_kind: LockKind::FileHandle,
            detected_by: ScanEngine::NtHandleTable,
            handle_value: Some(handle),
            granted_access: Some(0x12019f),
            locked_path: r"C:\Temp\demo.txt".into(),
            nt_path: Some(r"\Device\HarddiskVolume1\Temp\demo.txt".into()),
            can_attempt_handle_close: obj.is_some(),
            process_start_time: Some(start),
            kernel_object: obj,
            object_type_index: Some(42),
            note: None,
        }
    }

    #[test]
    fn kernel_handle_identity_fails_closed_when_hidden_or_changed() {
        // Missing / zero expected kernel object must always fail closed.
        assert!(
            verify_kernel_handle_identity(None, Some(42), Some((0x1234, 42)), 10, 0x8).is_err()
        );
        assert!(
            verify_kernel_handle_identity(Some(0), Some(42), Some((0x1234, 42)), 10, 0x8).is_err()
        );
        // Missing object type or closed handle slot must fail closed.
        assert!(
            verify_kernel_handle_identity(Some(0x1234), None, Some((0x1234, 42)), 10, 0x8).is_err()
        );
        assert!(verify_kernel_handle_identity(Some(0x1234), Some(42), None, 10, 0x8).is_err());
        // Live hidden object address (0) must fail closed.
        assert!(
            verify_kernel_handle_identity(Some(0x1234), Some(42), Some((0, 42)), 10, 0x8).is_err()
        );
        // Reopened handle with a new FILE_OBJECT or different type must fail closed.
        assert!(
            verify_kernel_handle_identity(Some(0x1234), Some(42), Some((0x5678, 42)), 10, 0x8)
                .is_err()
        );
        assert!(
            verify_kernel_handle_identity(Some(0x1234), Some(42), Some((0x1234, 99)), 10, 0x8)
                .is_err()
        );
        // Exact match succeeds.
        assert!(
            verify_kernel_handle_identity(Some(0x1234), Some(42), Some((0x1234, 42)), 10, 0x8)
                .is_ok()
        );
    }

    #[test]
    fn confirmed_locks_narrow_to_single_handle_and_ignore_new_processes() {
        let h1 = sample_lock(100, 5000, 0x10, Some(0xaaa1));
        let h2 = sample_lock(100, 5000, 0x20, Some(0xaaa2));
        let other_pid = sample_lock(200, 6000, 0x30, Some(0xbbb1));
        let all = vec![h1.clone(), h2.clone(), other_pid.clone()];

        // User confirmed ONLY handle 0x10 inside PID 100.
        let opts = UnlockOptions {
            close_handles: true,
            ack_handle_risk: true,
            confirmed_locks: Some(vec![ConfirmedLock::of(&h1)]),
            ..Default::default()
        };
        let handle_selected = select_locks_for_action(&all, &opts, true);
        assert_eq!(handle_selected.len(), 1);
        assert_eq!(handle_selected[0].handle_value, Some(0x10));
        assert_eq!(handle_selected[0].kernel_object, Some(0xaaa1));

        // Process-level tiers match PID 100 (same start time) and never touch newly arrived PID 200.
        let proc_selected = select_locks_for_action(&all, &opts, false);
        assert!(proc_selected.iter().all(|l| l.pid == 100));

        // Reused PID 100 with a different start time must NOT match.
        let reused_pid = sample_lock(100, 9999, 0x10, Some(0xaaa1));
        assert!(select_locks_for_action(&[reused_pid], &opts, true).is_empty());
        assert!(
            select_locks_for_action(&[sample_lock(100, 9999, 0x10, Some(0xaaa1))], &opts, false)
                .is_empty()
        );
    }

    #[test]
    fn execute_deletion_refuses_when_file_was_replaced_after_planning() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("unlatch_swap_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("victim.txt");
        let replacement = dir.join("replacement.txt");
        std::fs::write(&file, b"original").unwrap();

        let plan = plan_deletion(&file.to_string_lossy()).expect("plan failed");
        assert!(
            plan.file_id.is_some(),
            "expected NTFS/ReFS file id on temp volume"
        );

        // Replace `file` with a different file object (new FileId).
        std::fs::write(&replacement, b"do not delete me").unwrap();
        std::fs::remove_file(&file).unwrap();
        std::fs::rename(&replacement, &file).unwrap();

        let err = execute_deletion(&file.to_string_lossy(), &plan)
            .expect_err("execute_deletion must refuse when FileId changed");
        assert!(matches!(err, UnlatchError::Blocked(_)));
        assert_eq!(std::fs::read(&file).unwrap(), b"do not delete me");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
