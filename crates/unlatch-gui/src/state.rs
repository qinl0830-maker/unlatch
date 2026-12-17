use std::sync::{Arc, Mutex};

use unlatch_core::model::{
    ConfirmedLock, EjectReport, LockEntry, RuntimeStatus, ScanReport, TargetKind, UnlockReport,
    VolumeInfo,
};
use unlatch_core::path::{
    is_drive_root, is_volume_or_share_root, normalize_dos_path, normalize_drive_shorthand,
};

use crate::theme::Theme;

pub const WM_APP_WORKER_DONE: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 1;
pub const WM_APP_TRAY: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Locks,
    Drives,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiAction {
    SwitchTab(ActiveTab),
    Elevate,
    MinimizeToTray,
    PickFile,
    PickFolder,
    RescanTarget,
    SelectLock(Option<usize>),
    Tier1CloseWindows,
    Tier2CloseHandles,
    Tier3KillProcess,
    DeleteTarget,
    DeleteOnReboot,
    RefreshDrives,
    ToggleShowInternal,
    ScanDrive(String),
    EjectDrive(String),
}

#[derive(Debug, Clone)]
pub struct HitRegion {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub action: UiAction,
    pub enabled: bool,
}

impl HitRegion {
    pub fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.left && x <= self.right && y >= self.top && y <= self.bottom
    }
}

#[derive(Debug)]
pub enum WorkerEvent {
    Scan {
        result: Result<ScanReport, String>,
        preserve_status: bool,
    },
    Unlock(Result<UnlockReport, String>),
    Drives(Vec<VolumeInfo>),
    Eject {
        drive: String,
        from_tray: bool,
        result: Result<EjectReport, String>,
    },
}

/// Identity of a lock row that survives rescans: the same process instance (PID plus start
/// time), the same handle, kernel object, and path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockKey {
    pub pid: u32,
    pub process_start_time: Option<u64>,
    pub handle_value: Option<usize>,
    pub kernel_object: Option<u64>,
    pub object_type_index: Option<u16>,
    pub locked_path: String,
}

impl LockKey {
    pub fn of(lock: &LockEntry) -> Self {
        Self {
            pid: lock.pid,
            process_start_time: lock.process_start_time,
            handle_value: lock.handle_value,
            kernel_object: lock.kernel_object,
            object_type_index: lock.object_type_index,
            locked_path: lock.locked_path.clone(),
        }
    }
}

pub struct AppState {
    pub theme: Theme,
    pub dpi: u32,
    pub runtime: RuntimeStatus,
    pub tab: ActiveTab,
    pub target_path: Option<String>,
    pub scan_report: Option<ScanReport>,
    /// Row index of the selection in the current report, for drawing only.
    pub selected_lock_idx: Option<usize>,
    /// What the user actually selected; actions resolve this against the latest report.
    pub selected_lock_key: Option<LockKey>,
    /// True when the user had selected a specific lock that disappeared on rescan; kept explicit
    /// so actions refuse instead of silently falling through to every lock.
    pub selection_stale: bool,
    pub drives: Vec<VolumeInfo>,
    pub show_internal_drives: bool,
    pub busy: bool,
    pub busy_label: String,
    pub status_line: String,
    pub status_is_error: bool,
    pub scroll_locks: i32,
    pub scroll_drives: i32,
    pub max_scroll_locks: i32,
    pub max_scroll_drives: i32,
    pub hover_action: Option<UiAction>,
    pub hits: Vec<HitRegion>,
    pub exiting: bool,
    /// Number of user-visible jobs in flight. `busy` is true while this is non-zero, so a
    /// background refresh finishing can no longer re-enable buttons during an unlock.
    pub blocking_jobs: u32,
    /// Finished worker results, each tagged with whether it came from a blocking job.
    pub pending_events: Arc<Mutex<Vec<(bool, WorkerEvent)>>>,
}

impl AppState {
    pub fn new(initial_target: Option<String>) -> Self {
        let runtime = unlatch_core::runtime_status();
        let status_line = if runtime.is_elevated {
            "Ready (Administrator). Drop any locked file or folder, or switch to USB & VHDX Drives."
                .into()
        } else {
            "Ready (Standard User). Drop a file/folder or click Elevate to inspect admin & system locks."
                .into()
        };

        Self {
            theme: Theme::system(),
            dpi: 96,
            runtime,
            tab: ActiveTab::Locks,
            target_path: initial_target,
            scan_report: None,
            selected_lock_idx: None,
            selected_lock_key: None,
            selection_stale: false,
            drives: Vec::new(),
            show_internal_drives: false,
            busy: false,
            busy_label: String::new(),
            status_line,
            status_is_error: false,
            scroll_locks: 0,
            scroll_drives: 0,
            max_scroll_locks: 0,
            max_scroll_drives: 0,
            hover_action: None,
            hits: Vec::new(),
            exiting: false,
            blocking_jobs: 0,
            pending_events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Starts a user-visible job: buttons stay disabled until every such job has finished.
    pub fn begin_job(&mut self, label: String) {
        self.blocking_jobs += 1;
        self.busy = true;
        self.busy_label = label;
        self.status_is_error = false;
        self.status_line = self.busy_label.clone();
    }

    /// Records that one job finished; only blocking jobs count down the busy state.
    pub fn end_job(&mut self, blocking: bool) {
        if blocking {
            self.blocking_jobs = self.blocking_jobs.saturating_sub(1);
        }
        self.busy = self.blocking_jobs > 0;
        if !self.busy {
            self.busy_label.clear();
        }
    }

    pub fn scale(&self, px: i32) -> i32 {
        (px * self.dpi as i32 + 48) / 96
    }

    /// True when the current target is a whole drive or share root (including aliases such as
    /// `D:\.`, `D:\foo\..`, or junctions resolving to a drive root), where deleting the target or
    /// killing every locking process is never offered.
    pub fn target_is_volume(&self) -> bool {
        if self
            .scan_report
            .as_ref()
            .is_some_and(|r| r.target_kind == TargetKind::Volume)
        {
            return true;
        }
        let Some(raw) = self.target_path.as_deref() else {
            return false;
        };
        let trimmed = raw.trim().trim_matches('"');
        let norm = if trimmed.starts_with(r"\\?\") {
            trimmed.to_string()
        } else {
            normalize_drive_shorthand(trimmed)
        };
        if is_drive_root(&norm) || is_volume_or_share_root(&norm) {
            return true;
        }
        if let Ok(canon) = std::fs::canonicalize(&norm) {
            let dos = normalize_dos_path(&canon.to_string_lossy());
            return is_volume_or_share_root(&dos);
        }
        false
    }

    /// Selects the row at `idx` of the current report (or clears the selection).
    pub fn select_lock(&mut self, idx: Option<usize>) {
        let lock = idx.and_then(|i| self.scan_report.as_ref()?.locks.get(i));
        self.selected_lock_key = lock.map(LockKey::of);
        self.selected_lock_idx = lock.and(idx);
        self.selection_stale = false;
    }

    pub fn clear_selection(&mut self) {
        self.selected_lock_key = None;
        self.selected_lock_idx = None;
        self.selection_stale = false;
    }

    /// Clears the current target path, scan report, selection, and scroll offset
    /// (used after a target is deleted or no longer exists on disk).
    pub fn clear_target(&mut self) {
        self.target_path = None;
        self.scan_report = None;
        self.clear_selection();
        self.scroll_locks = 0;
        self.max_scroll_locks = 0;
    }

    /// Installs a new report and preserves the exact selected lock if still present.
    /// If the user's selected lock disappeared, marks `selection_stale = true` rather than
    /// silently reverting to "all locks".
    pub fn set_scan_report(&mut self, report: ScanReport) {
        if let Some(key) = &self.selected_lock_key {
            self.selected_lock_idx = report.locks.iter().position(|l| LockKey::of(l) == *key);
            self.selection_stale = self.selected_lock_idx.is_none();
        } else {
            self.selected_lock_idx = None;
            self.selection_stale = false;
        }
        self.scan_report = Some(report);
    }

    /// Resolves the exact confirmed lock snapshot to act on (`(locks, is_single_selection)`).
    /// Fails closed whenever a previously selected lock disappeared on rescan so an action can
    /// never silently widen to another handle or every process.
    pub fn confirmed_action_locks(
        &self,
    ) -> Result<(Vec<LockEntry>, Vec<ConfirmedLock>, bool), String> {
        let Some(report) = &self.scan_report else {
            return Ok((Vec::new(), Vec::new(), false));
        };
        if let Some(key) = &self.selected_lock_key {
            if let Some(lock) = report.locks.iter().find(|l| LockKey::of(l) == *key) {
                return Ok((vec![lock.clone()], vec![ConfirmedLock::of(lock)], true));
            }
            return Err(format!(
                "The selected lock (PID {}) is no longer in the latest scan. Select another row or click Rescan to clear the selection.",
                key.pid
            ));
        }
        let entries = report.locks.clone();
        let confirmed = entries.iter().map(ConfirmedLock::of).collect();
        Ok((entries, confirmed, false))
    }

    pub fn drain_events(&self) -> Vec<(bool, WorkerEvent)> {
        if let Ok(mut q) = self.pending_events.lock() {
            std::mem::take(&mut *q)
        } else {
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_target_resets_path_report_and_selection() {
        let mut st = AppState::new(Some(r"C:\Temp\demo.csv".into()));
        st.scroll_locks = 120;
        st.max_scroll_locks = 300;
        st.selected_lock_idx = Some(0);
        st.selected_lock_key = Some(LockKey {
            pid: 1234,
            process_start_time: Some(42),
            handle_value: Some(0x10),
            kernel_object: Some(0xdead_beef),
            object_type_index: Some(42),
            locked_path: r"C:\Temp\demo.csv".into(),
        });

        st.clear_target();

        assert!(st.target_path.is_none());
        assert!(st.scan_report.is_none());
        assert!(st.selected_lock_idx.is_none());
        assert!(st.selected_lock_key.is_none());
        assert!(!st.selection_stale);
        assert_eq!(st.scroll_locks, 0);
        assert_eq!(st.max_scroll_locks, 0);
    }

    #[test]
    fn disappearing_selection_stays_stale_instead_of_widening_to_all() {
        use unlatch_core::model::{LockKind, ProcessAccess, ScanDiagnostics, ScanEngine};

        let mut st = AppState::new(Some(r"C:\Temp\demo.csv".into()));
        let make_lock = |pid: u32, handle: usize| LockEntry {
            pid,
            process_name: format!("app{pid}.exe"),
            exe_path: None,
            access: ProcessAccess::Full,
            is_elevated: Some(false),
            has_visible_window: false,
            window_titles: Vec::new(),
            lock_kind: LockKind::FileHandle,
            detected_by: ScanEngine::NtHandleTable,
            handle_value: Some(handle),
            granted_access: Some(0),
            locked_path: r"C:\Temp\demo.csv".into(),
            nt_path: Some(r"\Device\HarddiskVolume3\Temp\demo.csv".into()),
            can_attempt_handle_close: true,
            process_start_time: Some(100 + pid as u64),
            kernel_object: Some(0x1000 + handle as u64),
            object_type_index: Some(42),
            note: None,
        };
        let make_report = |locks: Vec<LockEntry>| ScanReport {
            input_target: r"C:\Temp\demo.csv".into(),
            normalized_dos_path: r"C:\Temp\demo.csv".into(),
            normalized_nt_path: Some(r"\Device\HarddiskVolume3\Temp\demo.csv".into()),
            target_kind: TargetKind::File,
            locks,
            diagnostics: ScanDiagnostics {
                is_elevated: true,
                debug_privilege_enabled: true,
                restart_manager_used: false,
                nt_handles_inspected: 10,
                nt_handles_skipped_timeout: 0,
                processes_access_denied: 0,
                processes_skipped_sensitive: 0,
                nt_scan_error: None,
                elapsed_ms: 1,
                warnings: Vec::new(),
            },
        };

        st.set_scan_report(make_report(vec![make_lock(10, 0x10), make_lock(20, 0x20)]));
        st.select_lock(Some(0));
        let (entries, confirmed, single) = st.confirmed_action_locks().unwrap();
        assert!(single);
        assert_eq!(entries.len(), 1);
        assert_eq!(confirmed[0].handle_value, Some(0x10));

        // Selected lock disappears on rescan while PID 20 remains.
        st.set_scan_report(make_report(vec![make_lock(20, 0x20)]));
        assert!(st.selection_stale);
        assert!(
            st.confirmed_action_locks().is_err(),
            "missing selection must refuse instead of widening to PID 20"
        );
    }
}
