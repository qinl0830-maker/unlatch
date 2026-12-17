use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    File,
    Directory,
    Volume,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockKind {
    /// Open OS file or directory handle that can potentially be closed via DuplicateHandle.
    FileHandle,
    /// Process holding a file lock reported by Windows Restart Manager without a raw handle value.
    RestartManagerProcess,
    /// Loaded DLL or memory-mapped executable module; closing a file handle cannot unload it.
    LoadedModule,
    /// Held by the Windows kernel (System process), e.g. an attached VHDX or the page file.
    /// No user-mode action releases it; detach/eject the disk or reboot instead.
    KernelOrSystem,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanEngine {
    RestartManager,
    NtHandleTable,
    ModuleList,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessAccess {
    Full,
    QueryOnly,
    ProtectedOrDenied,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockEntry {
    pub pid: u32,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub access: ProcessAccess,
    pub is_elevated: Option<bool>,
    pub has_visible_window: bool,
    pub window_titles: Vec<String>,
    pub lock_kind: LockKind,
    pub detected_by: ScanEngine,
    /// Raw handle numeric value in the remote process when discovered via NT handle table.
    pub handle_value: Option<usize>,
    /// Granted access bitmask on the remote handle when available.
    pub granted_access: Option<u32>,
    /// Exact locked DOS path when resolved.
    pub locked_path: String,
    /// Exact NT kernel device path when resolved.
    pub nt_path: Option<String>,
    /// Whether attempting individual handle closure is technically viable for this entry.
    pub can_attempt_handle_close: bool,
    /// Process creation time (FILETIME as u64) captured at scan time; used to detect PID reuse
    /// before any destructive action targets this PID.
    #[serde(default)]
    pub process_start_time: Option<u64>,
    /// Kernel object address behind `handle_value` at scan time. `None` when Windows hides
    /// kernel addresses from this caller; used to detect handle-value reuse before closing.
    #[serde(default)]
    pub kernel_object: Option<u64>,
    /// Kernel object type index behind `handle_value` at scan time.
    #[serde(default)]
    pub object_type_index: Option<u16>,
    pub note: Option<String>,
}

/// Concrete lock identity confirmed by the user before a destructive Tier 1/2/3 action runs.
/// When supplied to `UnlockOptions::confirmed_locks`, rescans can only narrow this set; newly
/// appearing processes or unrelated handles in the same process are never touched.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConfirmedLock {
    pub pid: u32,
    pub process_start_time: Option<u64>,
    pub handle_value: Option<usize>,
    pub kernel_object: Option<u64>,
    pub object_type_index: Option<u16>,
    pub locked_path: String,
}

impl ConfirmedLock {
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

    /// True if `lock` refers to the exact same process instance, handle identity, and path.
    pub fn matches_lock(&self, lock: &LockEntry) -> bool {
        if self.pid != lock.pid {
            return false;
        }
        // Process start times must both be known and equal so a recycled PID never matches.
        match (self.process_start_time, lock.process_start_time) {
            (Some(a), Some(b)) if a == b => {}
            _ => return false,
        }
        if self.handle_value != lock.handle_value {
            return false;
        }
        if self.object_type_index != lock.object_type_index {
            return false;
        }
        if self.kernel_object != lock.kernel_object {
            return false;
        }
        crate::path::eq_path_ci(&self.locked_path, &lock.locked_path)
    }

    /// True if `lock` belongs to the exact same confirmed process instance (for process-level
    /// actions such as Close Window or Kill Process).
    pub fn matches_process(&self, lock: &LockEntry) -> bool {
        if self.pid != lock.pid {
            return false;
        }
        match (self.process_start_time, lock.process_start_time) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanDiagnostics {
    pub is_elevated: bool,
    pub debug_privilege_enabled: bool,
    pub restart_manager_used: bool,
    pub nt_handles_inspected: usize,
    pub nt_handles_skipped_timeout: usize,
    pub processes_access_denied: usize,
    /// Protected (PP/PPL) and credential-isolation processes deliberately not inspected.
    #[serde(default)]
    pub processes_skipped_sensitive: usize,
    /// Populated when the NT handle table scan failed, so callers can distinguish an uncertain
    /// scan failure from "zero locks found".
    #[serde(default)]
    pub nt_scan_error: Option<String>,
    pub elapsed_ms: u128,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub input_target: String,
    pub normalized_dos_path: String,
    pub normalized_nt_path: Option<String>,
    pub target_kind: TargetKind,
    pub locks: Vec<LockEntry>,
    pub diagnostics: ScanDiagnostics,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlockTier {
    CloseWindows,
    CloseHandles,
    TerminateProcess,
    DeleteOnReboot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockActionOutcome {
    pub tier: UnlockTier,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub handle_value: Option<usize>,
    pub target_path: Option<String>,
    pub succeeded: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockReport {
    pub target: String,
    /// Exact path a delete request removed or would remove (the link itself for links).
    #[serde(default)]
    pub deletion_target: Option<String>,
    /// True when the deleted object was a symlink or junction (target left untouched).
    #[serde(default)]
    pub deleted_was_link: bool,
    pub initial_lock_count: usize,
    pub remaining_lock_count: usize,
    pub actions: Vec<UnlockActionOutcome>,
    pub deleted_immediately: bool,
    pub scheduled_delete_on_reboot: bool,
    /// True when NT handle scanning failed during unlock or pre-delete verification.
    #[serde(default)]
    pub scan_incomplete: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriveKind {
    UsbRemovable,
    UsbFixed,
    VirtualDisk,
    InternalFixed,
    CdRom,
    Network,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbSpeedInfo {
    /// Human-readable negotiated speed label such as "USB 3.2 Gen 2 (10+ Gbps)".
    pub negotiated_label: String,
    /// Nominal maximum throughput in Mbps when known.
    pub negotiated_mbps: Option<u32>,
    /// True when the device supports USB 3.x SuperSpeed but is currently running at USB 2.0 or slower.
    pub bottlenecked_on_slow_port: bool,
    pub usb_port_number: Option<u32>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeInfo {
    pub drive_letter: String,
    pub root_path: String,
    pub label: Option<String>,
    pub filesystem: Option<String>,
    pub nt_device_path: Option<String>,
    pub physical_drive_number: Option<u32>,
    pub bus_type: String,
    pub drive_kind: DriveKind,
    pub removable_media: bool,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub total_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub usb_speed: Option<UsbSpeedInfo>,
    pub ejectable: bool,
    /// Why a USB/virtual volume is nevertheless not ejectable (it holds Windows, the page file,
    /// or shares a physical disk with them, as with Windows To Go or native VHDX boot).
    #[serde(default)]
    pub eject_block_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EjectReport {
    pub drive: String,
    pub drive_kind: DriveKind,
    /// Every lettered volume that goes away with this device: other partitions on the same
    /// disk and other card slots behind the same removable device, including `drive` itself.
    #[serde(default)]
    pub affected_volumes: Vec<String>,
    pub initial_locks: Vec<LockEntry>,
    pub unlock_actions: Vec<UnlockActionOutcome>,
    pub remaining_locks: Vec<LockEntry>,
    pub ejected: bool,
    pub dry_run: bool,
    /// True when lock scanning failed on one or more affected volumes, making readiness uncertain.
    #[serde(default)]
    pub scan_incomplete: bool,
    pub veto_type: Option<String>,
    pub veto_name: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeStatus {
    pub version: String,
    pub is_elevated: bool,
    pub debug_privilege_enabled: bool,
    pub os_arch: String,
    pub capabilities_note: String,
}
