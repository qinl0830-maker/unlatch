mod aligned;
pub mod eject;
pub mod error;
pub mod identity;
pub mod model;
pub mod path;
pub mod privilege;
pub mod process;
pub mod safety;
pub mod scanner;
pub mod unlock;
pub mod vdisk;
pub mod volumes;

use crate::model::RuntimeStatus;
use crate::privilege::{is_current_process_elevated, query_debug_privilege_state};

/// Reports what the process can do. Read-only: never enables SeDebugPrivilege as a side effect
/// (scans and unlocks acquire `DebugPrivilegeGuard` only while running).
pub fn runtime_status() -> RuntimeStatus {
    let is_elevated = is_current_process_elevated();
    let (debug_present, _) = query_debug_privilege_state();
    let debug_privilege_enabled = debug_present;
    let capabilities_note = if is_elevated {
        "Running elevated: can inspect and unlock non-protected processes across sessions, plus schedule delete-on-reboot."
            .to_string()
    } else {
        "Running standard user: can inspect current-user processes and query drive speeds; run elevated to see system/admin locks or schedule delete-on-reboot."
            .to_string()
    };

    RuntimeStatus {
        version: env!("CARGO_PKG_VERSION").to_string(),
        is_elevated,
        debug_privilege_enabled,
        os_arch: std::env::consts::ARCH.to_string(),
        capabilities_note,
    }
}
