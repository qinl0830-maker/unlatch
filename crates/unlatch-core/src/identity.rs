//! Stable process identity helpers used to detect PID reuse between a scan and an action.

use windows_sys::Win32::Foundation::{FILETIME, HANDLE};
use windows_sys::Win32::System::Threading::{
    GetProcessInformation, GetProcessTimes, OpenProcess, PROCESS_PROTECTION_LEVEL_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROTECTION_LEVEL_NONE, ProcessProtectionLevelInfo,
    QueryFullProcessImageNameW,
};

use crate::privilege::SafeHandle;

/// Creation time of `pid` as a FILETIME packed into u64, or `None` if it cannot be opened.
pub fn process_start_time(pid: u32) -> Option<u64> {
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let handle = SafeHandle::from_raw(raw)?;
    query_process_start_time(handle.raw())
}

/// Creation time is fixed for the life of a process and differs for any later process that
/// reuses the same PID.
pub(crate) fn query_process_start_time(process: HANDLE) -> Option<u64> {
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut creation, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
    let ok = unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    let t = ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64;
    (t != 0).then_some(t)
}

/// Image names whose process memory and handle table are never touched by scans. Reading or
/// duplicating from these is exactly what credential-theft detections (ASR "Block credential
/// stealing from LSASS", EDR LSASS-access rules) alert on.
const NEVER_INSPECT: &[&str] = &["lsass.exe", "lsaiso.exe"];

/// Returns why `pid` must not be opened with PROCESS_VM_READ or PROCESS_DUP_HANDLE, using only
/// PROCESS_QUERY_LIMITED_INFORMATION. Fails closed: an unreadable process is skipped too.
pub fn sensitive_process_reason(pid: u32) -> Option<&'static str> {
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let Some(handle) = SafeHandle::from_raw(raw) else {
        return Some("process cannot be queried");
    };
    let mut info = PROCESS_PROTECTION_LEVEL_INFORMATION { ProtectionLevel: 0 };
    let ok = unsafe {
        GetProcessInformation(
            handle.raw(),
            ProcessProtectionLevelInfo,
            (&mut info as *mut PROCESS_PROTECTION_LEVEL_INFORMATION).cast(),
            std::mem::size_of::<PROCESS_PROTECTION_LEVEL_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Some("protection level cannot be read");
    }
    if info.ProtectionLevel != PROTECTION_LEVEL_NONE {
        return Some("protected process (PP/PPL)");
    }
    let Some(image) = query_image_path(handle.raw()) else {
        return Some("image name cannot be read");
    };
    let name = image.rsplit(['\\', '/']).next().unwrap_or(&image);
    NEVER_INSPECT
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n))
        .then_some("credential-isolation process")
}

/// Full Win32 image path of an opened process, growing the buffer for long paths.
pub(crate) fn query_image_path(process: HANDLE) -> Option<String> {
    let mut cap = 1024usize;
    while cap <= 32 * 1024 {
        let mut buf = vec![0u16; cap];
        let mut size = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut size) };
        if ok != 0 && size > 0 {
            return Some(String::from_utf16_lossy(&buf[..size as usize]));
        }
        cap *= 4;
    }
    None
}
