pub mod nt_handles;
pub mod restart_manager;

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use crate::error::Result;
use crate::identity::process_start_time;
use crate::model::{
    LockEntry, LockKind, ProcessAccess, ScanDiagnostics, ScanEngine, ScanReport, TargetKind,
};
use crate::path::{DosDeviceMap, ResolvedTarget};
use crate::privilege::{DebugPrivilegeGuard, is_current_process_elevated};
use crate::process::{ProcessMeta, inspect_process, snapshot_visible_windows};
use crate::vdisk::{attached_physical_path, looks_like_virtual_disk};

const SYSTEM_PID: u32 = 4;
const KERNEL_LOCK_NOTE: &str = "Held by the Windows kernel (System). No user-mode unlock releases it: detach/eject the virtual disk, stop the owning service, or schedule delete-on-reboot.";

#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    /// Always run deep NT handle table enumeration even for single files.
    /// Directories and volumes always require deep enumeration automatically.
    pub deep: bool,
    /// Also inspect loaded DLL and executable modules across processes.
    pub include_loaded_modules: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            deep: true,
            include_loaded_modules: true,
        }
    }
}

pub fn scan_target(input_target: &str, opts: ScanOptions) -> Result<ScanReport> {
    let start = Instant::now();
    let is_elevated = is_current_process_elevated();
    let debug_guard = DebugPrivilegeGuard::acquire();
    let debug_privilege_enabled = debug_guard.is_enabled();

    let dos_map = DosDeviceMap::snapshot();
    let resolved = ResolvedTarget::resolve(input_target, &dos_map)?;
    let visible_windows = snapshot_visible_windows();
    let mut proc_cache: HashMap<u32, ProcessMeta> = HashMap::new();
    let mut warnings = Vec::new();

    if !is_elevated {
        warnings.push(
            "Running without Administrator privileges: elevated and system processes may be invisible."
                .into(),
        );
    }

    let mut locks: Vec<LockEntry> = Vec::new();
    let mut seen_pids_with_nt_handle: HashSet<u32> = HashSet::new();

    // Engine 1: Deep NT kernel handle enumeration (required for directories/volumes, and needed to
    // obtain exact raw handle values for individual handle release).
    let run_nt = opts.deep || resolved.kind != TargetKind::File;
    let mut nt_stats = nt_handles::NtScanStats::default();
    if run_nt {
        match nt_handles::scan_nt_handles(&resolved, &dos_map) {
            Ok((nt_hits, stats)) => {
                nt_stats = stats;
                for hit in nt_hits {
                    seen_pids_with_nt_handle.insert(hit.pid);
                    let meta = proc_cache
                        .entry(hit.pid)
                        .or_insert_with(|| inspect_process(hit.pid, &visible_windows));
                    let is_kernel = hit.pid == SYSTEM_PID;
                    let can_close = !is_kernel && meta.access == ProcessAccess::Full;
                    let note = if is_kernel {
                        Some(KERNEL_LOCK_NOTE.into())
                    } else if !can_close {
                        Some("Process handle access is restricted (likely elevated or PPL).".into())
                    } else {
                        None
                    };
                    locks.push(LockEntry {
                        pid: hit.pid,
                        process_name: meta.name.clone(),
                        exe_path: meta.exe_path.clone(),
                        access: meta.access,
                        is_elevated: meta.is_elevated,
                        has_visible_window: !meta.window_titles.is_empty(),
                        window_titles: meta.window_titles.clone(),
                        lock_kind: if is_kernel {
                            LockKind::KernelOrSystem
                        } else {
                            LockKind::FileHandle
                        },
                        detected_by: ScanEngine::NtHandleTable,
                        handle_value: Some(hit.handle_value),
                        granted_access: Some(hit.granted_access),
                        locked_path: hit.dos_path,
                        nt_path: Some(hit.nt_path),
                        can_attempt_handle_close: can_close,
                        process_start_time: None,
                        kernel_object: (hit.object_address != 0)
                            .then_some(hit.object_address as u64),
                        object_type_index: Some(hit.object_type_index),
                        note,
                    });
                }
            }
            Err(err) => {
                warnings.push(format!("NT handle scan failed: {err}"));
            }
        }
    }

    // Engine 2: Windows Restart Manager fast path for single files (catches processes even when
    // handle duplication was denied on a non-elevated session).
    let mut restart_manager_used = false;
    if resolved.kind == TargetKind::File {
        restart_manager_used = true;
        match restart_manager::query_single_file(&resolved.dos_path) {
            Ok(rm_hits) => {
                for hit in rm_hits {
                    if seen_pids_with_nt_handle.contains(&hit.pid) {
                        continue;
                    }
                    let meta = proc_cache
                        .entry(hit.pid)
                        .or_insert_with(|| inspect_process(hit.pid, &visible_windows));
                    let name = if meta.name.starts_with("PID ") && !hit.app_name.is_empty() {
                        hit.app_name.clone()
                    } else {
                        meta.name.clone()
                    };
                    locks.push(LockEntry {
                        pid: hit.pid,
                        process_name: name,
                        exe_path: meta.exe_path.clone(),
                        access: meta.access,
                        is_elevated: meta.is_elevated,
                        has_visible_window: !meta.window_titles.is_empty(),
                        window_titles: meta.window_titles.clone(),
                        lock_kind: LockKind::RestartManagerProcess,
                        detected_by: ScanEngine::RestartManager,
                        handle_value: None,
                        granted_access: None,
                        locked_path: resolved.dos_path.clone(),
                        nt_path: resolved.nt_path.clone(),
                        can_attempt_handle_close: false,
                        process_start_time: None,
                        kernel_object: None,
                        object_type_index: None,
                        note: Some(
                            "Detected via Restart Manager without a raw file handle; run elevated or close/terminate the process."
                                .into(),
                        ),
                    });
                }
            }
            Err(err) => {
                warnings.push(format!("Restart Manager query skipped or failed: {err}"));
            }
        }
    }

    // Engine 3: Loaded DLL / mapped executable module detection.
    let mut module_sensitive_skips = 0usize;
    if opts.include_loaded_modules {
        let (module_hits, skipped) = nt_handles::scan_loaded_modules(&resolved);
        module_sensitive_skips = skipped;
        for mod_hit in module_hits {
            let meta = proc_cache
                .entry(mod_hit.pid)
                .or_insert_with(|| inspect_process(mod_hit.pid, &visible_windows));
            locks.push(LockEntry {
                pid: mod_hit.pid,
                process_name: meta.name.clone(),
                exe_path: meta.exe_path.clone(),
                access: meta.access,
                is_elevated: meta.is_elevated,
                has_visible_window: !meta.window_titles.is_empty(),
                window_titles: meta.window_titles.clone(),
                lock_kind: LockKind::LoadedModule,
                detected_by: ScanEngine::ModuleList,
                handle_value: None,
                granted_access: None,
                locked_path: mod_hit.module_dos_path,
                nt_path: None,
                can_attempt_handle_close: false,
                process_start_time: None,
                kernel_object: None,
                object_type_index: None,
                note: Some(
                    "Loaded DLL or executable module: closing a file handle cannot unload it. Close/terminate the process or schedule delete-on-reboot."
                        .into(),
                ),
            });
        }
    }

    // Engine 4: an attached VHD/VHDX/ISO is held open by the kernel's virtual disk driver.
    // Reading System's handles needs SeDebugPrivilege, so ask the virtual disk service directly.
    if resolved.kind == TargetKind::File
        && looks_like_virtual_disk(&resolved.dos_path)
        && !locks
            .iter()
            .any(|l| l.lock_kind == LockKind::KernelOrSystem)
        && let Some(physical) = attached_physical_path(&resolved.dos_path)
    {
        locks.push(LockEntry {
            pid: SYSTEM_PID,
            process_name: "System (virtual disk driver)".into(),
            exe_path: None,
            access: ProcessAccess::ProtectedOrDenied,
            is_elevated: None,
            has_visible_window: false,
            window_titles: Vec::new(),
            lock_kind: LockKind::KernelOrSystem,
            detected_by: ScanEngine::NtHandleTable,
            handle_value: None,
            granted_access: None,
            locked_path: resolved.dos_path.clone(),
            nt_path: resolved.nt_path.clone(),
            can_attempt_handle_close: false,
            process_start_time: None,
            kernel_object: None,
            object_type_index: None,
            note: Some(format!(
                "Attached as {physical}. Eject/detach that virtual disk first (Drives tab or `unlatch eject`)."
            )),
        });
    }

    // Record each locking process's creation time so later actions can detect PID reuse.
    let mut start_times: HashMap<u32, Option<u64>> = HashMap::new();
    for lock in &mut locks {
        lock.process_start_time = *start_times
            .entry(lock.pid)
            .or_insert_with(|| process_start_time(lock.pid));
    }

    locks.sort_by(|a, b| {
        a.pid
            .cmp(&b.pid)
            .then_with(|| a.locked_path.cmp(&b.locked_path))
            .then_with(|| a.handle_value.cmp(&b.handle_value))
    });

    if nt_stats.nt_handles_skipped_timeout() > 0 {
        warnings.push(format!(
            "Skipped {} stalled handle(s) after timeout to avoid deadlock; a lock behind them may be missed.",
            nt_stats.nt_handles_skipped_timeout()
        ));
    }
    if nt_stats.handles_abandoned > 0 {
        warnings.push(format!(
            "{} handle name query(ies) never returned; unlatch may itself keep a duplicate of such a handle open until it exits.",
            nt_stats.handles_abandoned
        ));
    }
    let sensitive_skips = nt_stats
        .processes_skipped_sensitive
        .max(module_sensitive_skips);
    if sensitive_skips > 0 {
        warnings.push(format!(
            "Did not inspect {sensitive_skips} protected or credential-isolation process(es) (PPL, LSASS); locks they hold are not listed."
        ));
    }

    Ok(ScanReport {
        input_target: resolved.raw_input,
        normalized_dos_path: resolved.dos_path,
        normalized_nt_path: resolved.nt_path,
        target_kind: resolved.kind,
        locks,
        diagnostics: ScanDiagnostics {
            is_elevated,
            debug_privilege_enabled,
            restart_manager_used,
            nt_handles_inspected: nt_stats.handles_inspected,
            nt_handles_skipped_timeout: nt_stats.handles_skipped_timeout,
            processes_access_denied: nt_stats.processes_access_denied,
            processes_skipped_sensitive: sensitive_skips,
            elapsed_ms: start.elapsed().as_millis(),
            warnings,
        },
    })
}

trait TimeoutCount {
    fn nt_handles_skipped_timeout(&self) -> usize;
}

impl TimeoutCount for nt_handles::NtScanStats {
    fn nt_handles_skipped_timeout(&self) -> usize {
        self.handles_skipped_timeout
    }
}
