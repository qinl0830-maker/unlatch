use std::collections::HashMap;
use std::ptr;

use windows_sys::Win32::Foundation::{HANDLE, HWND, LPARAM};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_DUP_HANDLE, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible,
};
use windows_sys::core::BOOL;

use crate::identity::{query_image_path, sensitive_process_reason};
use crate::model::ProcessAccess;
use crate::privilege::{SafeHandle, from_wide_null_terminated};

#[derive(Debug, Clone)]
pub struct ProcessMeta {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub access: ProcessAccess,
    pub is_elevated: Option<bool>,
    pub window_titles: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct WindowInfo {
    pub hwnd: isize,
    pub title: String,
}

/// Captures all currently visible top-level windows grouped by owning PID in one EnumWindows pass.
pub fn snapshot_visible_windows() -> HashMap<u32, Vec<WindowInfo>> {
    let mut map: HashMap<u32, Vec<WindowInfo>> = HashMap::new();
    let ptr = &mut map as *mut HashMap<u32, Vec<WindowInfo>> as LPARAM;

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        unsafe {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == 0 {
                return 1;
            }
            let len = GetWindowTextLengthW(hwnd);
            if len <= 0 {
                return 1;
            }
            let mut buf = vec![0u16; (len as usize) + 1];
            let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if copied <= 0 {
                return 1;
            }
            let title = from_wide_null_terminated(&buf[..copied as usize]);
            if title.trim().is_empty() {
                return 1;
            }
            let map = &mut *(lparam as *mut HashMap<u32, Vec<WindowInfo>>);
            map.entry(pid).or_default().push(WindowInfo {
                hwnd: hwnd as isize,
                title,
            });
            1
        }
    }

    unsafe {
        EnumWindows(Some(enum_proc), ptr);
    }
    map
}

pub fn inspect_process(pid: u32, windows: &HashMap<u32, Vec<WindowInfo>>) -> ProcessMeta {
    let window_titles = windows
        .get(&pid)
        .map(|w| w.iter().map(|i| i.title.clone()).collect::<Vec<_>>())
        .unwrap_or_default();

    if pid == 4 {
        return ProcessMeta {
            pid,
            name: "System".into(),
            exe_path: None,
            access: ProcessAccess::ProtectedOrDenied,
            is_elevated: Some(true),
            window_titles,
        };
    }

    let (handle_opt, access) = open_for_inspection(pid);
    let Some(handle) = handle_opt else {
        return ProcessMeta {
            pid,
            name: format!("PID {pid}"),
            exe_path: None,
            access: ProcessAccess::ProtectedOrDenied,
            is_elevated: None,
            window_titles,
        };
    };

    let exe_path = query_image_path(handle.raw());
    let name = exe_path
        .as_deref()
        .and_then(|p| std::path::Path::new(p).file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| format!("PID {pid}"));
    let is_elevated = query_process_elevated(handle.raw());

    ProcessMeta {
        pid,
        name,
        exe_path,
        access,
        is_elevated,
        window_titles,
    }
}

fn open_for_inspection(pid: u32) -> (Option<SafeHandle>, ProcessAccess) {
    // H8: Never request PROCESS_DUP_HANDLE on PP/PPL or credential-isolation processes (LSASS).
    // Still allow read-only PROCESS_QUERY_LIMITED_INFORMATION so the name can be displayed.
    if sensitive_process_reason(pid).is_some() {
        let limited = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        return (
            SafeHandle::from_raw(limited),
            ProcessAccess::ProtectedOrDenied,
        );
    }

    let full = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_DUP_HANDLE,
            0,
            pid,
        )
    };
    if let Some(h) = SafeHandle::from_raw(full) {
        return (Some(h), ProcessAccess::Full);
    }

    let limited = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if let Some(h) = SafeHandle::from_raw(limited) {
        return (Some(h), ProcessAccess::QueryOnly);
    }

    let query_info = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid) };
    if let Some(h) = SafeHandle::from_raw(query_info) {
        return (Some(h), ProcessAccess::QueryOnly);
    }

    (None, ProcessAccess::ProtectedOrDenied)
}

fn query_process_elevated(process_handle: HANDLE) -> Option<bool> {
    let mut token: HANDLE = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(process_handle, TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return None;
    }
    let token_guard = SafeHandle::from_raw(token)?;
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token_guard.raw(),
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    if ok == 0 {
        None
    } else {
        Some(elev.TokenIsElevated != 0)
    }
}
