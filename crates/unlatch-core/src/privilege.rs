use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_SUCCESS, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LUID,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
    SE_DEBUG_NAME, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION,
    TOKEN_PRIVILEGES, TOKEN_QUERY, TokenElevation, TokenPrivileges,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::aligned::AlignedBuf;

/// RAII wrapper around a Win32 HANDLE that automatically calls CloseHandle on drop.
#[derive(Debug)]
pub struct SafeHandle(HANDLE);

unsafe impl Send for SafeHandle {}

impl SafeHandle {
    pub fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for SafeHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn from_wide_null_terminated(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

/// Checks whether the current process token is running with Administrator elevation.
pub fn is_current_process_elevated() -> bool {
    let mut token: HANDLE = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return false;
    }
    let Some(token_guard) = SafeHandle::from_raw(token) else {
        return false;
    };

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token_guard.raw(),
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    ok != 0 && elevation.TokenIsElevated != 0
}

fn lookup_debug_luid() -> Option<LUID> {
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    let ok = unsafe { LookupPrivilegeValueW(ptr::null(), SE_DEBUG_NAME, &mut luid) };
    (ok != 0).then_some(luid)
}

/// Read-only check returning `(present_in_token, currently_enabled)` for `SeDebugPrivilege`.
/// Never modifies the process token.
pub fn query_debug_privilege_state() -> (bool, bool) {
    let Some(target_luid) = lookup_debug_luid() else {
        return (false, false);
    };

    let mut token: HANDLE = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return (false, false);
    }
    let Some(token_guard) = SafeHandle::from_raw(token) else {
        return (false, false);
    };

    let mut ret_len = 0u32;
    unsafe {
        GetTokenInformation(
            token_guard.raw(),
            TokenPrivileges,
            ptr::null_mut(),
            0,
            &mut ret_len,
        );
    }
    if ret_len == 0 || ret_len > 1024 * 1024 {
        return (false, false);
    }

    let mut buf = AlignedBuf::new(ret_len as usize);
    let ok = unsafe {
        GetTokenInformation(
            token_guard.raw(),
            TokenPrivileges,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut ret_len,
        )
    };
    if ok == 0 {
        return (false, false);
    }

    let Some(header) = (unsafe { buf.header::<TOKEN_PRIVILEGES>() }) else {
        return (false, false);
    };
    let count = header.PrivilegeCount as usize;
    let first_offset = std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
    let max_entries =
        buf.len().saturating_sub(first_offset) / std::mem::size_of::<LUID_AND_ATTRIBUTES>();
    let safe_count = count.min(max_entries);

    let entries = unsafe {
        std::slice::from_raw_parts(
            buf.as_bytes().as_ptr().add(first_offset) as *const LUID_AND_ATTRIBUTES,
            safe_count,
        )
    };
    for entry in entries {
        if entry.Luid.LowPart == target_luid.LowPart && entry.Luid.HighPart == target_luid.HighPart
        {
            return (true, (entry.Attributes & SE_PRIVILEGE_ENABLED) != 0);
        }
    }
    (false, false)
}

/// Adjusts `SeDebugPrivilege` on the current process token.
/// Returns `(succeeded, changed_state)` where `changed_state` is true only if Windows actually
/// transitioned the privilege from its previous state.
fn adjust_debug_privilege(enable: bool) -> (bool, bool) {
    let mut token: HANDLE = ptr::null_mut();
    let ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };
    if ok == 0 {
        return (false, false);
    }
    let Some(token_guard) = SafeHandle::from_raw(token) else {
        return (false, false);
    };

    let Some(luid) = lookup_debug_luid() else {
        return (false, false);
    };

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: if enable { SE_PRIVILEGE_ENABLED } else { 0 },
        }],
    };
    let mut prev: TOKEN_PRIVILEGES = unsafe { std::mem::zeroed() };
    let mut ret_len = 0u32;

    let ok = unsafe {
        AdjustTokenPrivileges(
            token_guard.raw(),
            0,
            &tp,
            std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
            &mut prev,
            &mut ret_len,
        )
    };
    if ok == 0 {
        return (false, false);
    }
    let err = unsafe { GetLastError() };
    if err != ERROR_SUCCESS {
        return (false, false);
    }
    // Per Microsoft docs: PreviousState.PrivilegeCount is 0 when the privilege was already in
    // the requested state and no modification occurred.
    (true, prev.PrivilegeCount > 0)
}

/// Best-effort attempt to enable `SeDebugPrivilege` on the current process token.
/// Prefer `DebugPrivilegeGuard::acquire()` so the privilege is disabled once work finishes.
pub fn enable_debug_privilege() -> bool {
    adjust_debug_privilege(true).0
}

/// Best-effort attempt to disable `SeDebugPrivilege` on the current process token.
pub fn disable_debug_privilege() -> bool {
    adjust_debug_privilege(false).0
}

#[derive(Default)]
struct DebugPrivState {
    refcount: usize,
    enabled: bool,
    we_enabled: bool,
}

static DEBUG_PRIV_STATE: Mutex<DebugPrivState> = Mutex::new(DebugPrivState {
    refcount: 0,
    enabled: false,
    we_enabled: false,
});

/// Reference-counted RAII guard that enables `SeDebugPrivilege` only for the lifetime of an
/// active scan or unlock operation, then restores it to disabled when the last guard drops.
pub struct DebugPrivilegeGuard {
    enabled: bool,
}

impl DebugPrivilegeGuard {
    pub fn acquire() -> Self {
        let mut st = DEBUG_PRIV_STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if st.refcount == 0 {
            let (ok, changed) = adjust_debug_privilege(true);
            st.enabled = ok;
            st.we_enabled = ok && changed;
        }
        st.refcount += 1;
        Self {
            enabled: st.enabled,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }
}

impl Drop for DebugPrivilegeGuard {
    fn drop(&mut self) {
        let mut st = DEBUG_PRIV_STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.refcount = st.refcount.saturating_sub(1);
        if st.refcount == 0 {
            if st.we_enabled {
                let _ = adjust_debug_privilege(false);
            }
            st.enabled = false;
            st.we_enabled = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_privilege_guard_nests_and_restores_initial_state() {
        let before = query_debug_privilege_state();
        {
            let g1 = DebugPrivilegeGuard::acquire();
            {
                let g2 = DebugPrivilegeGuard::acquire();
                assert_eq!(g1.is_enabled(), g2.is_enabled());
                if g1.is_enabled() {
                    let during = query_debug_privilege_state();
                    assert!(during.0 && during.1);
                }
            }
            // Still held by g1 until outer scope drops.
            if g1.is_enabled() {
                let still_during = query_debug_privilege_state();
                assert!(still_during.1);
            }
        }
        let after = query_debug_privilege_state();
        assert_eq!(before, after, "guard must restore SeDebugPrivilege state");
    }
}
