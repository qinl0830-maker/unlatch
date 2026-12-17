use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
use windows_sys::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources,
    RmStartSession,
};

use crate::error::{Result, UnlatchError};
use crate::privilege::{from_wide_null_terminated, to_wide_null};

#[derive(Debug, Clone)]
pub struct RmLockHit {
    pub pid: u32,
    /// Original process start time reported directly by Restart Manager (`RM_UNIQUE_PROCESS`).
    pub start_time: Option<u64>,
    pub app_name: String,
    pub service_short_name: String,
}

struct RmSession(u32);

impl Drop for RmSession {
    fn drop(&mut self) {
        unsafe {
            RmEndSession(self.0);
        }
    }
}

/// Fast single-file lock check using Windows Restart Manager.
/// Only intended for individual files; directories and USB volumes must use the NT handle engine.
pub fn query_single_file(dos_file_path: &str) -> Result<Vec<RmLockHit>> {
    let mut session_handle = 0u32;
    let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];

    let rc = unsafe { RmStartSession(&mut session_handle, 0, session_key.as_mut_ptr()) };
    if rc != ERROR_SUCCESS {
        return Err(UnlatchError::win32("RmStartSession", rc));
    }
    let session = RmSession(session_handle);

    let wide_path = to_wide_null(dos_file_path);
    let file_ptrs = [wide_path.as_ptr()];
    let rc = unsafe {
        RmRegisterResources(
            session.0,
            1,
            file_ptrs.as_ptr(),
            0,
            ptr::null(),
            0,
            ptr::null(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(UnlatchError::win32("RmRegisterResources", rc));
    }

    let mut needed = 0u32;
    let mut count = 0u32;
    let mut reboot_reasons = 0u32;
    let mut infos: Vec<RM_PROCESS_INFO> = Vec::new();

    for _ in 0..4 {
        let ptr = if count == 0 {
            ptr::null_mut()
        } else {
            infos.as_mut_ptr()
        };
        let rc = unsafe { RmGetList(session.0, &mut needed, &mut count, ptr, &mut reboot_reasons) };
        if rc == ERROR_MORE_DATA {
            count = needed.saturating_add(4);
            infos = vec![unsafe { std::mem::zeroed() }; count as usize];
            continue;
        }
        if rc != ERROR_SUCCESS {
            return Err(UnlatchError::win32("RmGetList", rc));
        }

        let mut hits = Vec::with_capacity(count as usize);
        for item in infos.iter().take(count as usize) {
            let st = ((item.Process.ProcessStartTime.dwHighDateTime as u64) << 32)
                | (item.Process.ProcessStartTime.dwLowDateTime as u64);
            hits.push(RmLockHit {
                pid: item.Process.dwProcessId,
                start_time: (st != 0).then_some(st),
                app_name: from_wide_null_terminated(&item.strAppName),
                service_short_name: from_wide_null_terminated(&item.strServiceShortName),
            });
        }
        return Ok(hits);
    }

    // The holder list kept growing faster than we could size the buffer. Returning an empty
    // list here would silently report "no locks", so fail instead.
    Err(UnlatchError::win32("RmGetList", ERROR_MORE_DATA))
}
