use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::ptr;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, HMODULE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TYPE_DISK, GetFileType, GetFinalPathNameByHandleW, OPEN_EXISTING,
    VOLUME_NAME_NT,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::System::ProcessStatus::{
    EnumProcessModulesEx, EnumProcesses, GetModuleFileNameExW, LIST_MODULES_ALL,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcess, PROCESS_DUP_HANDLE,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

use crate::aligned::AlignedBuf;
use crate::error::{Result, UnlatchError};
use crate::identity::{query_process_start_time, sensitive_process_reason};
use crate::model::TargetKind;
use crate::path::{DosDeviceMap, ResolvedTarget, normalize_dos_path};
use crate::privilege::{SafeHandle, to_wide_null};

const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
const OBJECT_NAME_INFORMATION: u32 = 1;
const OBJECT_TYPE_INFORMATION: u32 = 2;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
/// Returned (as a warning, so `< 0` as i32) when a name does not fit the buffer.
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
/// UNICODE_STRING lengths are u16 byte counts, so no object name can need more than this.
const MAX_OBJECT_INFO_BYTES: usize = 64 * 1024 + 1024;
/// Long enough that a busy machine does not turn real locks into "timed out" misses.
const HANDLE_RESOLVE_TIMEOUT: Duration = Duration::from_millis(250);
/// Re-verification right before a destructive close can afford to wait longer than a scan.
const VERIFY_RESOLVE_TIMEOUT: Duration = Duration::from_millis(500);
/// How long a stalled query gets to unwind after CancelSynchronousIo before it is abandoned.
const CANCEL_GRACE: Duration = Duration::from_millis(100);
const SYSTEM_PID: u32 = 4;
/// Longest Win32 path (32,767 characters) plus a terminator.
const MAX_WIDE_PATH: usize = 32_768;
/// Process-ID buffer cap for EnumProcesses (4 MiB, comfortably within its u32 byte count).
const MAX_PIDS: usize = 1 << 20;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

/// Leading member of both OBJECT_NAME_INFORMATION and OBJECT_TYPE_INFORMATION.
#[repr(C)]
struct ObjectInfoNameHeader {
    name: UnicodeString,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemHandleTableEntryInfoEx {
    object: *mut c_void,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

#[repr(C)]
struct SystemHandleInformationExHeader {
    number_of_handles: usize,
    reserved: usize,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;

    fn NtQueryObject(
        handle: HANDLE,
        object_information_class: u32,
        object_information: *mut c_void,
        object_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[derive(Debug, Clone)]
pub struct NtHandleHit {
    pub pid: u32,
    /// Creation time captured from the same opened process handle used to duplicate `handle_value`.
    pub process_start_time: Option<u64>,
    pub handle_value: usize,
    pub granted_access: u32,
    pub nt_path: String,
    pub dos_path: String,
    /// Kernel object address (0 when hidden from this caller).
    pub object_address: usize,
    pub object_type_index: u16,
}

#[derive(Debug, Clone)]
pub struct ModuleLockHit {
    pub pid: u32,
    /// Creation time captured from the same opened process handle used to enumerate modules.
    pub process_start_time: Option<u64>,
    pub module_dos_path: String,
}

#[derive(Debug, Default)]
pub struct NtScanStats {
    pub handles_inspected: usize,
    pub handles_skipped_timeout: usize,
    /// Name queries that stayed blocked even after CancelSynchronousIo. Each one parks a worker
    /// thread holding a duplicated handle until the blocked call returns.
    pub handles_abandoned: usize,
    pub processes_access_denied: usize,
    /// Protected (PP/PPL) and credential-isolation processes deliberately not opened.
    pub processes_skipped_sensitive: usize,
}

/// Worker thread that resolves duplicated disk handles via GetFileType + NtQueryObject.
/// A query that exceeds the timeout is interrupted with CancelSynchronousIo; only if it still
/// does not return is the worker abandoned (and counted) and a fresh one spawned.
struct HandleNameResolver {
    tx: Sender<usize>,
    rx: Receiver<Option<String>>,
    thread: JoinHandle<()>,
    timeout: Duration,
    abandoned: usize,
}

impl HandleNameResolver {
    fn spawn(timeout: Duration) -> Self {
        let (req_tx, req_rx) = mpsc::channel::<usize>();
        let (res_tx, res_rx) = mpsc::channel::<Option<String>>();

        let thread = std::thread::spawn(move || {
            let mut buf = AlignedBuf::new(4096);
            while let Ok(raw_handle_addr) = req_rx.recv() {
                let dup_handle = raw_handle_addr as HANDLE;
                let resolved = resolve_disk_handle_name(dup_handle, &mut buf);
                unsafe {
                    CloseHandle(dup_handle);
                }
                if res_tx.send(resolved).is_err() {
                    break;
                }
            }
        });

        Self {
            tx: req_tx,
            rx: res_rx,
            thread,
            timeout,
            abandoned: 0,
        }
    }

    fn respawn(&mut self) {
        let abandoned = self.abandoned;
        *self = Self::spawn(self.timeout);
        self.abandoned = abandoned;
    }

    /// Takes ownership of `dup_handle` (the worker closes it).
    /// Returns `Ok(Some(nt_path))`, `Ok(None)` if not a disk file or unnamed, or `Err(())` when
    /// the query timed out.
    fn resolve(&mut self, dup_handle: HANDLE) -> std::result::Result<Option<String>, ()> {
        if self.tx.send(dup_handle as usize).is_err() {
            self.respawn();
            if self.tx.send(dup_handle as usize).is_err() {
                unsafe {
                    CloseHandle(dup_handle);
                }
                return Err(());
            }
        }
        match self.rx.recv_timeout(self.timeout) {
            Ok(val) => Ok(val),
            Err(RecvTimeoutError::Timeout) => {
                // Interrupt the blocked query so the worker can close the duplicate itself
                // instead of leaking it (and possibly holding the very file being unlocked).
                unsafe {
                    CancelSynchronousIo(self.thread.as_raw_handle() as HANDLE);
                }
                if self.rx.recv_timeout(CANCEL_GRACE).is_err() {
                    self.abandoned += 1;
                    self.respawn();
                }
                Err(())
            }
            Err(RecvTimeoutError::Disconnected) => {
                self.respawn();
                Err(())
            }
        }
    }
}

/// Runs NtQueryObject for an information class whose result starts with a UNICODE_STRING and
/// returns that string. Grows the buffer for both "length mismatch" and "buffer overflow":
/// a long file name comes back as STATUS_BUFFER_OVERFLOW, which must not be read as "no name".
fn query_object_string(handle: HANDLE, class: u32, buf: &mut AlignedBuf) -> Option<String> {
    for _ in 0..4 {
        let mut ret_len = 0u32;
        let status = unsafe {
            NtQueryObject(
                handle,
                class,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut ret_len,
            )
        };
        if matches!(
            status,
            STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_OVERFLOW | STATUS_BUFFER_TOO_SMALL
        ) {
            let wanted = (ret_len as usize)
                .max(buf.len().saturating_mul(2))
                .saturating_add(64);
            if buf.len() >= MAX_OBJECT_INFO_BYTES {
                return None;
            }
            buf.resize(wanted.min(MAX_OBJECT_INFO_BYTES));
            continue;
        }
        if status < 0 {
            return None;
        }
        // SAFETY: on success the buffer starts with a UNICODE_STRING whose buffer points
        // inside `buf` (or is null when the length is zero).
        let header = unsafe { buf.header::<ObjectInfoNameHeader>() }?;
        if header.name.length == 0 || header.name.buffer.is_null() {
            return None;
        }
        let chars = (header.name.length as usize) / 2;
        let slice = unsafe { std::slice::from_raw_parts(header.name.buffer, chars) };
        let text = String::from_utf16_lossy(slice);
        return (!text.is_empty()).then_some(text);
    }
    None
}

fn resolve_disk_handle_name(dup_handle: HANDLE, buf: &mut AlignedBuf) -> Option<String> {
    let ftype = unsafe { GetFileType(dup_handle) };
    if ftype != FILE_TYPE_DISK {
        return None;
    }
    let name = query_object_string(dup_handle, OBJECT_NAME_INFORMATION, buf)?;
    Some(expand_short_names(dup_handle, name))
}

/// NtQueryObject reports the name a file was opened with, which may contain 8.3 short
/// components (`PROGRA~1`) that never match the long target path. GetFinalPathNameByHandleW
/// with FILE_NAME_NORMALIZED returns the long form. It costs an extra file-system query, so it
/// only runs when a short component is possible (8.3 names always contain `~`).
fn expand_short_names(handle: HANDLE, nt_path: String) -> String {
    if !nt_path.contains('~') {
        return nt_path;
    }
    let mut buf = vec![0u16; 1024];
    let len = loop {
        let n = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_NT,
            )
        } as usize;
        if n == 0 {
            return nt_path;
        }
        if n < buf.len() {
            break n;
        }
        if n > MAX_WIDE_PATH {
            return nt_path;
        }
        buf.resize(n + 1, 0);
    };
    let long = String::from_utf16_lossy(&buf[..len]);
    // Keep an alternate-data-stream suffix (`:Zone.Identifier`) if the final path dropped it.
    match stream_suffix(&nt_path) {
        Some(stream) if !long.ends_with(stream) => format!("{long}{stream}"),
        _ => long,
    }
}

fn stream_suffix(nt_path: &str) -> Option<&str> {
    let leaf = nt_path.rsplit('\\').next()?;
    leaf.find(':').map(|i| &leaf[i..])
}

/// Paths of harmless files to open so the `File` object type index can be read back from the
/// handle table. `\\.\NUL` always opens, even when the executable path is too long for the
/// legacy API or the executable has been moved or deleted.
fn sentinel_candidates() -> Vec<String> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        let exe = exe.to_string_lossy().into_owned();
        // `\\?\` lifts the MAX_PATH limit for local paths.
        if exe.as_bytes().get(1) == Some(&b':') {
            candidates.push(format!(r"\\?\{exe}"));
        } else {
            candidates.push(exe);
        }
    }
    let mut sys = [0u16; 260];
    let n = unsafe { GetSystemDirectoryW(sys.as_mut_ptr(), sys.len() as u32) } as usize;
    if n > 0 && n < sys.len() {
        candidates.push(format!(
            r"{}\ntdll.dll",
            String::from_utf16_lossy(&sys[..n])
        ));
    }
    candidates.push(r"\\.\NUL".into());
    candidates
}

/// Opens a handle that is verified (by type name) to be a `File` object, so the scan can learn
/// the exact `ObjectTypeIndex` for files on this Windows build.
fn open_sentinel_file_handle() -> Option<SafeHandle> {
    let mut type_buf = AlignedBuf::new(1024);
    sentinel_candidates().into_iter().find_map(|candidate| {
        let wide = to_wide_null(&candidate);
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0, // metadata-only open avoids sharing conflicts
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        let handle = SafeHandle::from_raw(raw)?;
        let type_name = query_object_string(handle.raw(), OBJECT_TYPE_INFORMATION, &mut type_buf)?;
        (type_name == "File").then_some(handle)
    })
}

/// Upper bound for the handle snapshot (about 26 million handles). Keeps the length within
/// u32, which is what the API takes, and turns a runaway size into an error, not an OOM.
const MAX_HANDLE_INFO_BYTES: usize = 1 << 30;

fn query_extended_handles() -> Result<AlignedBuf> {
    let mut size: usize = 16 * 1024 * 1024;
    let mut buf = AlignedBuf::new(size);

    for _ in 0..8 {
        let mut return_length = 0u32;
        let len = u32::try_from(buf.len()).map_err(|_| {
            UnlatchError::Blocked("system handle table buffer exceeds 4 GiB".into())
        })?;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buf.as_mut_ptr().cast(),
                len,
                &mut return_length,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            if size >= MAX_HANDLE_INFO_BYTES {
                return Err(UnlatchError::Blocked(format!(
                    "system handle table needs more than {} MiB; refusing to grow further",
                    MAX_HANDLE_INFO_BYTES >> 20
                )));
            }
            size = (return_length as usize)
                .max(size.saturating_mul(2))
                .saturating_add(1024 * 1024)
                .min(MAX_HANDLE_INFO_BYTES);
            buf.resize(size);
            continue;
        }
        if status < 0 {
            return Err(UnlatchError::NtStatus {
                api: "NtQuerySystemInformation(SystemExtendedHandleInformation)",
                status: status as u32,
            });
        }
        return Ok(buf);
    }

    Err(UnlatchError::NtStatus {
        api: "NtQuerySystemInformation(SystemExtendedHandleInformation)",
        status: STATUS_INFO_LENGTH_MISMATCH as u32,
    })
}

fn handle_entries(raw_buf: &AlignedBuf) -> &[SystemHandleTableEntryInfoEx] {
    // SAFETY: the buffer was filled by NtQuerySystemInformation and is 8-byte aligned.
    let Some(header) = (unsafe { raw_buf.header::<SystemHandleInformationExHeader>() }) else {
        return &[];
    };
    let header_size = std::mem::size_of::<SystemHandleInformationExHeader>();
    let entry_size = std::mem::size_of::<SystemHandleTableEntryInfoEx>();
    let max_entries = (raw_buf.len().saturating_sub(header_size)) / entry_size;
    let count = header.number_of_handles.min(max_entries);
    unsafe {
        std::slice::from_raw_parts(
            raw_buf.as_bytes().as_ptr().add(header_size) as *const SystemHandleTableEntryInfoEx,
            count,
        )
    }
}

/// Takes a fresh system handle snapshot and returns the kernel object address and type index
/// currently behind `handle_value` in `pid`, or `None` if that handle is no longer open.
pub(crate) fn lookup_handle_entry(pid: u32, handle_value: usize) -> Result<Option<(usize, u16)>> {
    let raw_buf = query_extended_handles()?;
    Ok(handle_entries(&raw_buf)
        .iter()
        .find(|e| e.unique_process_id == pid as usize && e.handle_value == handle_value)
        .map(|e| (e.object as usize, e.object_type_index)))
}

/// Resolves the NT path of a disk-file handle already duplicated into this process, taking
/// ownership of `dup_handle`. `Ok(None)` means it is not a named disk file; `Err(())` means the
/// query stalled (for example on a synchronous pipe) and was abandoned.
pub(crate) fn resolve_owned_handle_name(
    dup_handle: HANDLE,
) -> std::result::Result<Option<String>, ()> {
    HandleNameResolver::spawn(VERIFY_RESOLVE_TIMEOUT).resolve(dup_handle)
}

/// Deep kernel handle table scan matching files, directories, USB volumes, and mounted VHDX volumes.
///
/// Handles owned by the System process (PID 4) are included for file and folder targets, so
/// kernel-held files such as an attached VHDX or the page file are reported instead of silently
/// missed. They are skipped for whole volumes, where the file system's own metadata handles
/// would always look like locks.
///
/// Only handles whose type is `File` are ever duplicated. If that type cannot be identified the
/// scan fails instead of duplicating every handle type (processes, threads, tokens) from other
/// processes.
pub fn scan_nt_handles(
    target: &ResolvedTarget,
    dos_map: &DosDeviceMap,
) -> Result<(Vec<NtHandleHit>, NtScanStats)> {
    let sentinel = open_sentinel_file_handle().ok_or_else(|| {
        UnlatchError::Blocked(
            "could not open a reference file handle to identify the File object type; refusing to duplicate unfiltered handles".into(),
        )
    })?;
    let current_pid = unsafe { GetCurrentProcessId() } as usize;
    let include_system = target.kind != TargetKind::Volume;
    let raw_buf = query_extended_handles()?;
    let entries = handle_entries(&raw_buf);

    // Determine exact kernel ObjectTypeIndex for File objects on this OS build.
    let sentinel_val = sentinel.raw() as usize;
    let file_type_index = entries
        .iter()
        .find(|e| e.unique_process_id == current_pid && e.handle_value == sentinel_val)
        .map(|e| e.object_type_index)
        .ok_or_else(|| {
            UnlatchError::Blocked(
                "reference file handle missing from the system handle snapshot; refusing to duplicate unfiltered handles".into(),
            )
        })?;

    // Drop sentinel before scanning remote processes.
    drop(sentinel);

    // Group candidate file handles by PID so we only call OpenProcess once per process.
    let mut by_pid: HashMap<u32, Vec<(usize, u32, usize, u16)>> = HashMap::new();
    for entry in entries {
        let pid = entry.unique_process_id;
        if pid == 0 || pid == current_pid || (pid == SYSTEM_PID as usize && !include_system) {
            continue;
        }
        if entry.object_type_index != file_type_index {
            continue;
        }
        by_pid.entry(pid as u32).or_default().push((
            entry.handle_value,
            entry.granted_access,
            entry.object as usize,
            entry.object_type_index,
        ));
    }

    let current_proc = unsafe { GetCurrentProcess() };
    let mut resolver = HandleNameResolver::spawn(HANDLE_RESOLVE_TIMEOUT);
    let mut hits = Vec::new();
    let mut stats = NtScanStats::default();

    for (pid, handles) in by_pid {
        if pid != SYSTEM_PID
            && let Some(reason) = sensitive_process_reason(pid)
        {
            if reason == "process cannot be queried" {
                stats.processes_access_denied += 1;
            } else {
                stats.processes_skipped_sensitive += 1;
            }
            continue;
        }
        let proc_raw = unsafe {
            OpenProcess(
                PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        let Some(proc_guard) = SafeHandle::from_raw(proc_raw) else {
            stats.processes_access_denied += 1;
            continue;
        };
        let proc_start_time = query_process_start_time(proc_guard.raw());

        for (handle_val, granted_access, object_address, object_type_index) in handles {
            let mut dup_handle: HANDLE = ptr::null_mut();
            let ok = unsafe {
                DuplicateHandle(
                    proc_guard.raw(),
                    handle_val as HANDLE,
                    current_proc,
                    &mut dup_handle,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if ok == 0 || dup_handle.is_null() {
                continue;
            }

            stats.handles_inspected += 1;
            match resolver.resolve(dup_handle) {
                Ok(Some(nt_path)) => {
                    if target.matches_nt_path(&nt_path) {
                        let dos_path = dos_map
                            .nt_to_dos_path(&nt_path)
                            .unwrap_or_else(|| nt_path.clone());
                        hits.push(NtHandleHit {
                            pid,
                            process_start_time: proc_start_time,
                            handle_value: handle_val,
                            granted_access,
                            nt_path,
                            dos_path,
                            object_address,
                            object_type_index,
                        });
                    }
                }
                Ok(None) => {}
                Err(()) => {
                    stats.handles_skipped_timeout += 1;
                }
            }
        }
    }

    stats.handles_abandoned = resolver.abandoned;
    Ok((hits, stats))
}

/// All modules loaded in `process`, growing the array until it holds every one.
fn enum_modules(process: HANDLE) -> Option<Vec<HMODULE>> {
    let mut modules: Vec<HMODULE> = vec![ptr::null_mut(); 1024];
    for _ in 0..4 {
        let mut needed = 0u32;
        let ok = unsafe {
            EnumProcessModulesEx(
                process,
                modules.as_mut_ptr(),
                (modules.len() * std::mem::size_of::<HMODULE>()) as u32,
                &mut needed,
                LIST_MODULES_ALL,
            )
        };
        if ok == 0 {
            return None;
        }
        let count = (needed as usize) / std::mem::size_of::<HMODULE>();
        if count <= modules.len() {
            modules.truncate(count);
            return Some(modules);
        }
        // Modules were loaded since the last call: retry with headroom.
        modules.resize(count + 64, ptr::null_mut());
    }
    None
}

/// Full module path; grows the buffer instead of accepting a silently truncated name.
fn module_file_name(process: HANDLE, module: HMODULE, buf: &mut Vec<u16>) -> Option<String> {
    loop {
        let len =
            unsafe { GetModuleFileNameExW(process, module, buf.as_mut_ptr(), buf.len() as u32) }
                as usize;
        if len == 0 {
            return None;
        }
        // A result that fills the buffer may have been truncated.
        if len + 1 < buf.len() {
            return Some(String::from_utf16_lossy(&buf[..len]));
        }
        if buf.len() >= MAX_WIDE_PATH {
            return None;
        }
        let grown = (buf.len() * 2).min(MAX_WIDE_PATH);
        buf.resize(grown, 0);
    }
}

/// Detects loaded DLLs or memory-mapped executable modules across accessible processes.
/// These locks CANNOT be released by DuplicateHandle(DUPLICATE_CLOSE_SOURCE).
///
/// Protected and credential-isolation processes (LSASS and friends) are never opened with
/// PROCESS_VM_READ; the returned count says how many were skipped.
pub fn scan_loaded_modules(target: &ResolvedTarget) -> (Vec<ModuleLockHit>, usize) {
    let current_pid = unsafe { GetCurrentProcessId() };
    let mut pids = vec![0u32; 2048];
    let mut bytes_returned = 0u32;

    loop {
        let buf_bytes = (pids.len() * std::mem::size_of::<u32>()) as u32;
        let ok = unsafe { EnumProcesses(pids.as_mut_ptr(), buf_bytes, &mut bytes_returned) };
        if ok == 0 {
            return (Vec::new(), 0);
        }
        if (bytes_returned as usize) < buf_bytes as usize {
            pids.truncate((bytes_returned as usize) / std::mem::size_of::<u32>());
            break;
        }
        // Windows tops out far below a million processes; stop growing (and keep the byte
        // count within u32) instead of looping forever on a misbehaving API.
        if pids.len() >= MAX_PIDS {
            break;
        }
        pids.resize((pids.len() * 2).min(MAX_PIDS), 0);
    }

    let mut hits = Vec::new();
    let mut skipped_sensitive = 0usize;
    let mut seen: HashSet<(u32, String)> = HashSet::new();
    let mut path_buf = vec![0u16; 1024];

    for pid in pids {
        if pid == 0 || pid == SYSTEM_PID || pid == current_pid {
            continue;
        }
        match sensitive_process_reason(pid) {
            None => {}
            Some("process cannot be queried") => continue,
            Some(_) => {
                skipped_sensitive += 1;
                continue;
            }
        }
        let proc_raw = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
        let Some(proc_guard) = SafeHandle::from_raw(proc_raw) else {
            continue;
        };
        let proc_start_time = query_process_start_time(proc_guard.raw());
        let Some(modules) = enum_modules(proc_guard.raw()) else {
            continue;
        };

        for hmod in modules {
            let Some(raw_path) = module_file_name(proc_guard.raw(), hmod, &mut path_buf) else {
                continue;
            };
            let clean = normalize_dos_path(&raw_path);
            if target.matches_dos_path(&clean) {
                let key = (pid, clean.to_lowercase());
                if seen.insert(key) {
                    hits.push(ModuleLockHit {
                        pid,
                        process_start_time: proc_start_time,
                        module_dos_path: clean,
                    });
                }
            }
        }
    }

    (hits, skipped_sensitive)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentinel_is_a_file_object() {
        assert!(open_sentinel_file_handle().is_some());
    }

    #[test]
    fn stream_suffix_is_taken_from_the_leaf_only() {
        assert_eq!(
            stream_suffix(r"\Device\X\a.txt:Zone.Identifier"),
            Some(":Zone.Identifier")
        );
        assert_eq!(stream_suffix(r"\Device\X\a.txt"), None);
    }
}
