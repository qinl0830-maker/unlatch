use std::sync::{Arc, Mutex};

use unlatch_core::model::{
    EjectReport, LockEntry, RuntimeStatus, ScanReport, TargetKind, UnlockReport, VolumeInfo,
};
use unlatch_core::path::{is_drive_root, normalize_drive_shorthand};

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
    Scan(Result<ScanReport, String>),
    Unlock(Result<UnlockReport, String>),
    Drives(Vec<VolumeInfo>),
    Eject {
        drive: String,
        from_tray: bool,
        result: Result<EjectReport, String>,
    },
}

/// Identity of a lock row that survives rescans: the same process instance (PID plus start
/// time), the same handle and the same path. A list index does not: after a rescan it can
/// point at a different process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockKey {
    pub pid: u32,
    pub process_start_time: Option<u64>,
    pub handle_value: Option<usize>,
    pub locked_path: String,
}

impl LockKey {
    pub fn of(lock: &LockEntry) -> Self {
        Self {
            pid: lock.pid,
            process_start_time: lock.process_start_time,
            handle_value: lock.handle_value,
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

    /// True when the current target is a whole drive (e.g. `E:\`), where deleting the target or
    /// killing every locking process is never offered.
    pub fn target_is_volume(&self) -> bool {
        if self
            .scan_report
            .as_ref()
            .is_some_and(|r| r.target_kind == TargetKind::Volume)
        {
            return true;
        }
        self.target_path
            .as_deref()
            .is_some_and(|t| is_drive_root(&normalize_drive_shorthand(t.trim().trim_matches('"'))))
    }

    /// Selects the row at `idx` of the current report (or clears the selection).
    pub fn select_lock(&mut self, idx: Option<usize>) {
        let lock = idx.and_then(|i| self.scan_report.as_ref()?.locks.get(i));
        self.selected_lock_key = lock.map(LockKey::of);
        self.selected_lock_idx = lock.and(idx);
    }

    pub fn clear_selection(&mut self) {
        self.selected_lock_key = None;
        self.selected_lock_idx = None;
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

    /// Installs a new report and keeps the selection only if that exact lock is still in it.
    pub fn set_scan_report(&mut self, report: ScanReport) {
        self.selected_lock_idx = self
            .selected_lock_key
            .as_ref()
            .and_then(|key| report.locks.iter().position(|l| LockKey::of(l) == *key));
        if self.selected_lock_idx.is_none() {
            self.selected_lock_key = None;
        }
        self.scan_report = Some(report);
    }

    /// PIDs an action should be limited to: the selected lock's PID, or none (= all locks).
    /// Errors when a selection exists but that lock is no longer in the latest report, so an
    /// action can never silently fall through to a different process or to every process.
    pub fn selected_pids(&self) -> Result<Vec<u32>, String> {
        let Some(key) = &self.selected_lock_key else {
            return Ok(Vec::new());
        };
        let present = self
            .scan_report
            .as_ref()
            .is_some_and(|r| r.locks.iter().any(|l| LockKey::of(l) == *key));
        if present {
            Ok(vec![key.pid])
        } else {
            Err(format!(
                "The selected lock (PID {}) is no longer in the latest scan. Select it again.",
                key.pid
            ))
        }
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
            locked_path: r"C:\Temp\demo.csv".into(),
        });

        st.clear_target();

        assert!(st.target_path.is_none());
        assert!(st.scan_report.is_none());
        assert!(st.selected_lock_idx.is_none());
        assert!(st.selected_lock_key.is_none());
        assert_eq!(st.scroll_locks, 0);
        assert_eq!(st.max_scroll_locks, 0);
    }
}
