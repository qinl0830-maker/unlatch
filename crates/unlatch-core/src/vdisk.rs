//! Virtual disk (VHD / VHDX / ISO) helpers: find the backing file of an attached disk,
//! detect whether a backing file is attached, and detach it.

use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GENERIC_READ, HANDLE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::Storage::Vhd::{
    DETACH_VIRTUAL_DISK_FLAG_NONE, DetachVirtualDisk, GET_STORAGE_DEPENDENCY_FLAG_DISK_HANDLE,
    GetStorageDependencyInformation, GetVirtualDiskPhysicalPath, OPEN_VIRTUAL_DISK_FLAG_NONE,
    OpenVirtualDisk, STORAGE_DEPENDENCY_INFO, STORAGE_DEPENDENCY_INFO_TYPE_2,
    STORAGE_DEPENDENCY_INFO_VERSION_2, VIRTUAL_DISK_ACCESS_DETACH, VIRTUAL_DISK_ACCESS_GET_INFO,
    VIRTUAL_DISK_ACCESS_MASK, VIRTUAL_STORAGE_TYPE,
};

use crate::error::{Result, UnlatchError};
use crate::privilege::{SafeHandle, to_wide_null};

const VIRTUAL_DISK_EXTENSIONS: &[&str] = &["vhd", "vhdx", "vhds", "iso"];

/// True when `path` has a virtual-disk file extension.
pub fn looks_like_virtual_disk(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| {
            VIRTUAL_DISK_EXTENSIONS
                .iter()
                .any(|v| e.eq_ignore_ascii_case(v))
        })
}

fn open_virtual_disk(path: &str, access: VIRTUAL_DISK_ACCESS_MASK) -> Result<SafeHandle> {
    // DeviceId 0 / zero VendorId = "unknown": let the provider detect VHD, VHDX or ISO.
    let storage_type: VIRTUAL_STORAGE_TYPE = unsafe { std::mem::zeroed() };
    let wide = to_wide_null(path);
    let mut handle: HANDLE = ptr::null_mut();
    let err = unsafe {
        OpenVirtualDisk(
            &storage_type,
            wide.as_ptr(),
            access,
            OPEN_VIRTUAL_DISK_FLAG_NONE,
            ptr::null(),
            &mut handle,
        )
    };
    if err != ERROR_SUCCESS {
        return Err(UnlatchError::win32("OpenVirtualDisk", err));
    }
    SafeHandle::from_raw(handle)
        .ok_or_else(|| UnlatchError::win32("OpenVirtualDisk", ERROR_SUCCESS))
}

/// If the virtual disk file at `path` is currently attached, returns the physical disk path
/// Windows assigned to it (for example `\\.\PhysicalDrive3`).
pub fn attached_physical_path(path: &str) -> Option<String> {
    let handle = open_virtual_disk(path, VIRTUAL_DISK_ACCESS_GET_INFO).ok()?;
    let mut buf = vec![0u16; 512];
    for _ in 0..3 {
        let mut size_bytes = (buf.len() * 2) as u32;
        let err =
            unsafe { GetVirtualDiskPhysicalPath(handle.raw(), &mut size_bytes, buf.as_mut_ptr()) };
        if err == ERROR_INSUFFICIENT_BUFFER && (size_bytes as usize) / 2 > buf.len() {
            // Grow to the size reported instead of reading a truncated path.
            buf.resize(((size_bytes as usize) / 2 + 1).min(32 * 1024), 0);
            continue;
        }
        if err != ERROR_SUCCESS {
            return None;
        }
        break;
    }
    let len = buf.iter().position(|&c| c == 0)?;
    let s = String::from_utf16_lossy(&buf[..len]);
    (!s.is_empty()).then_some(s)
}

/// Finds the backing file (VHD/VHDX/ISO) of the attached virtual disk `\\.\PhysicalDrive{n}`.
pub fn backing_file_for_disk(disk_number: u32) -> Result<String> {
    let wide = to_wide_null(&format!(r"\\.\PhysicalDrive{disk_number}"));
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    let Some(disk) = SafeHandle::from_raw(raw) else {
        let code = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        return Err(UnlatchError::win32("CreateFileW(PhysicalDrive)", code));
    };

    // u64 storage keeps the buffer suitably aligned for the pointer-bearing structures.
    let mut buf = vec![0u64; 512];
    for _ in 0..4 {
        let byte_len = (buf.len() * 8) as u32;
        let info = buf.as_mut_ptr() as *mut STORAGE_DEPENDENCY_INFO;
        unsafe {
            (*info).Version = STORAGE_DEPENDENCY_INFO_VERSION_2;
        }
        let mut used = 0u32;
        let err = unsafe {
            GetStorageDependencyInformation(
                disk.raw(),
                GET_STORAGE_DEPENDENCY_FLAG_DISK_HANDLE,
                byte_len,
                info,
                &mut used,
            )
        };
        if err == ERROR_INSUFFICIENT_BUFFER {
            buf.resize((used as usize).div_ceil(8).max(buf.len() * 2), 0);
            continue;
        }
        if err != ERROR_SUCCESS {
            return Err(UnlatchError::win32("GetStorageDependencyInformation", err));
        }
        let count = unsafe { (*info).NumberEntries } as usize;
        // Never read entries past the end of the buffer, whatever the count claims.
        let entries_offset = unsafe {
            (ptr::addr_of!((*info).Anonymous.Version2Entries) as *const u8)
                .offset_from(info as *const u8)
        } as usize;
        let fits = count
            .checked_mul(std::mem::size_of::<STORAGE_DEPENDENCY_INFO_TYPE_2>())
            .and_then(|n| n.checked_add(entries_offset))
            .is_some_and(|end| end <= byte_len as usize);
        if !fits {
            return Err(UnlatchError::win32(
                "GetStorageDependencyInformation",
                ERROR_INSUFFICIENT_BUFFER,
            ));
        }
        let entries = unsafe {
            std::slice::from_raw_parts(
                ptr::addr_of!((*info).Anonymous.Version2Entries)
                    as *const STORAGE_DEPENDENCY_INFO_TYPE_2,
                count,
            )
        };
        // AncestorLevel 1 is the disk itself; higher levels are differencing-disk parents.
        let entry = entries
            .iter()
            .min_by_key(|e| e.AncestorLevel)
            .ok_or_else(|| {
                UnlatchError::NotFound("disk has no virtual-disk backing file".into())
            })?;
        let host = read_pwstr(entry.HostVolumeName);
        let rel = read_pwstr(entry.DependentVolumeRelativePath);
        if host.is_empty() || rel.is_empty() {
            return Err(UnlatchError::NotFound(
                "virtual disk backing file path is unavailable".into(),
            ));
        }
        return Ok(format!(
            "{}\\{}",
            host.trim_end_matches('\\'),
            rel.trim_start_matches('\\')
        ));
    }
    Err(UnlatchError::win32(
        "GetStorageDependencyInformation",
        ERROR_INSUFFICIENT_BUFFER,
    ))
}

/// Detaches the attached virtual disk whose backing file is `path`.
pub fn detach(path: &str) -> Result<()> {
    let handle = open_virtual_disk(path, VIRTUAL_DISK_ACCESS_DETACH)?;
    let err = unsafe { DetachVirtualDisk(handle.raw(), DETACH_VIRTUAL_DISK_FLAG_NONE, 0) };
    if err != ERROR_SUCCESS {
        return Err(UnlatchError::win32("DetachVirtualDisk", err));
    }
    Ok(())
}

fn read_pwstr(p: *mut u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: the pointers in STORAGE_DEPENDENCY_INFO_TYPE_2 are NUL-terminated strings that
    // point into the caller's buffer, which outlives this call.
    unsafe {
        while *p.add(len) != 0 && len < 32 * 1024 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_virtual_disk_extensions() {
        assert!(looks_like_virtual_disk(r"D:\vm\disk.VHDX"));
        assert!(looks_like_virtual_disk(r"\\server\share\image.iso"));
        assert!(!looks_like_virtual_disk(r"D:\vm\disk.vmdk"));
        assert!(!looks_like_virtual_disk(r"D:\vhdx"));
    }
}
