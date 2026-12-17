//! Guard rails for destructive operations: deciding exactly what a delete request removes,
//! refusing volume roots and critical OS locations, preserving verbatim native paths and file IDs,
//! and refusing to terminate critical or re-used processes.

use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    OPEN_EXISTING,
};

use crate::error::{Result, UnlatchError};
use crate::path::{
    eq_path_ci, is_drive_root, is_same_or_descendant_ci, is_volume_or_share_root,
    normalize_drive_shorthand, strip_verbatim_prefix, to_verbatim_path,
};
use crate::privilege::{SafeHandle, to_wide_null};

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

/// Stable NTFS/ReFS/FAT filesystem identity for a specific file, directory, or reparse point,
/// used to confirm that the object deleted after unlock is the exact object planned up front.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileObjectId {
    pub volume_serial: u64,
    pub file_id: [u8; 16],
}

/// Queries the object identity of `native_path` without following symlinks or junctions and
/// without requesting read/write access (so it succeeds even on exclusively locked files).
pub fn query_file_object_id(native_path: &Path) -> Option<FileObjectId> {
    let wide = to_wide_null(&native_path.to_string_lossy());
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0, // metadata-only open works even when exclusively locked
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    let handle = SafeHandle::from_raw(raw)?;

    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle.raw(),
            FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if ok != 0 {
        return Some(FileObjectId {
            volume_serial: info.VolumeSerialNumber,
            file_id: info.FileId.Identifier,
        });
    }

    // Fallback for filesystems (e.g. FAT32 / older exFAT) that do not implement FileIdInfo.
    let mut basic: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(handle.raw(), &mut basic) };
    if ok != 0 {
        let mut id = [0u8; 16];
        id[0..4].copy_from_slice(&basic.nFileIndexLow.to_le_bytes());
        id[4..8].copy_from_slice(&basic.nFileIndexHigh.to_le_bytes());
        return Some(FileObjectId {
            volume_serial: basic.dwVolumeSerialNumber as u64,
            file_id: id,
        });
    }
    None
}

/// The exact object a delete request will remove, resolved once up front so the confirmation
/// shown to the user and the path actually deleted can never diverge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionPlan {
    /// Verbatim `\\?\...` native path passed to all OS deletion/metadata APIs so Windows never
    /// strips trailing dots/spaces or misinterprets reserved device names.
    pub native_path: PathBuf,
    /// Human-readable display path (UI/logs ONLY; never passed to filesystem mutation APIs).
    pub delete_path: String,
    /// Fully resolved display path of the selected object (the link target for links).
    pub resolved_path: String,
    /// Stable filesystem identity of `native_path` at plan time, re-checked right before delete.
    pub file_id: Option<FileObjectId>,
    /// True when the selected path is a symlink, junction, or mount-point folder. Only the link
    /// is removed; whatever it points at is left untouched.
    pub is_link: bool,
    pub is_dir: bool,
}

/// Returns true when a non-verbatim input has a path component ending in `.` or ` ` (excluding
/// `.` and `..`), which standard Win32 path parsing would silently strip and alias to another file.
fn has_non_verbatim_ambiguous_component(path: &str) -> bool {
    if path.starts_with(r"\\?\") {
        return false;
    }
    for comp in path.split(['\\', '/']) {
        if comp.is_empty() || comp == "." || comp == ".." {
            continue;
        }
        if comp.ends_with('.') || comp.ends_with(' ') {
            return true;
        }
    }
    false
}

/// Resolves `input` into a [`DeletionPlan`], or refuses it when it names a volume root,
/// a share root, an ambiguous non-verbatim special path, or a protected Windows location.
pub fn plan_deletion(input: &str) -> Result<DeletionPlan> {
    let unquoted = input.trim_matches(['"', '\r', '\n']);
    if unquoted.trim().is_empty() {
        return Err(UnlatchError::InvalidPath("path is empty".into()));
    }
    let is_verbatim_input = unquoted.starts_with(r"\\?\");
    if !is_verbatim_input && has_non_verbatim_ambiguous_component(unquoted) {
        return Err(UnlatchError::Blocked(format!(
            "refusing ambiguous non-verbatim path '{unquoted}' (trailing dot or space would be stripped by Windows and could hit a sibling file); pass an explicit \\\\?\\ verbatim path"
        )));
    }

    let candidate = if is_verbatim_input {
        unquoted.to_string()
    } else {
        normalize_drive_shorthand(unquoted)
    };
    if is_drive_root(&candidate) || is_volume_or_share_root(&candidate) {
        return Err(UnlatchError::Blocked(format!(
            "refusing to delete the volume root {candidate}"
        )));
    }

    // `absolute` does not follow links, unlike `canonicalize`. Preserve verbatim inputs intact.
    let abs = if is_verbatim_input {
        PathBuf::from(&candidate)
    } else {
        std::path::absolute(&candidate)?
    };
    let abs_verbatim = to_verbatim_path(&abs)?;
    let abs_display = display_path(&abs_verbatim.to_string_lossy());

    let meta = fs::symlink_metadata(&abs_verbatim)
        .map_err(|_| UnlatchError::NotFound(abs_display.clone()))?;
    // `is_symlink` is true for name-surrogate reparse points (symlinks, junctions, mount
    // folders) but false for OneDrive placeholders and other data reparse points.
    let is_link = meta.file_type().is_symlink();

    let (native_path, delete_path, resolved_path, is_dir) = if is_link {
        let resolved = fs::canonicalize(&abs_verbatim)
            .map(|p| display_path(&p.to_string_lossy()))
            .unwrap_or_else(|_| abs_display.clone());
        let is_dir = meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0;
        (abs_verbatim, abs_display, resolved, is_dir)
    } else {
        let canon = fs::canonicalize(&abs_verbatim)?;
        let canon_verbatim = to_verbatim_path(&canon)?;
        let resolved_disp = display_path(&canon_verbatim.to_string_lossy());
        (
            canon_verbatim,
            resolved_disp.clone(),
            resolved_disp,
            meta.is_dir(),
        )
    };

    if is_volume_or_share_root(&delete_path) {
        return Err(UnlatchError::Blocked(format!(
            "refusing to delete the root of a volume or share: {delete_path}"
        )));
    }

    if let Some(reason) = protection_violation(&delete_path, &ProtectedRoots::from_env()) {
        return Err(UnlatchError::Blocked(reason));
    }

    let file_id = query_file_object_id(&native_path);

    Ok(DeletionPlan {
        native_path,
        delete_path,
        resolved_path,
        file_id,
        is_link,
        is_dir,
    })
}

/// Turns a verbatim path back into a plain DOS or UNC path without losing the `\\` UNC prefix.
pub fn display_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    strip_verbatim_prefix(path).to_string()
}

/// Well-known Windows locations that must never be deleted wholesale.
#[derive(Debug, Clone, Default)]
pub struct ProtectedRoots {
    /// `%SystemRoot%`: nothing inside it may be deleted except under `%SystemRoot%\Temp`.
    pub system_root: Option<String>,
    /// Directories that may not be deleted, nor any of their ancestors.
    pub guarded: Vec<String>,
    /// The profiles directory (normally `C:\Users`); every direct child is a profile root.
    pub users_dir: Option<String>,
}

impl ProtectedRoots {
    pub fn from_env() -> Self {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|v| v.trim().trim_end_matches('\\').to_string())
                .filter(|v| !v.is_empty())
        };
        let system_root = var("SystemRoot").or_else(|| var("windir"));
        let mut guarded: Vec<String> = [
            "SystemRoot",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
            "ProgramData",
            "USERPROFILE",
            "PUBLIC",
            "ALLUSERSPROFILE",
        ]
        .iter()
        .filter_map(|n| var(n))
        .collect();
        if let Some(sr) = &system_root {
            guarded.push(sr.clone());
        }
        let users_dir = var("USERPROFILE").and_then(|p| {
            Path::new(&p)
                .parent()
                .map(|parent| parent.to_string_lossy().trim_end_matches('\\').to_string())
        });
        if let Some(u) = &users_dir {
            guarded.push(u.clone());
        }
        Self {
            system_root,
            guarded,
            users_dir,
        }
    }
}

/// Returns why deleting `path` is refused, or `None` when it is allowed.
pub fn protection_violation(path: &str, roots: &ProtectedRoots) -> Option<String> {
    for g in &roots.guarded {
        // Refuse the protected directory itself and every ancestor of it.
        if is_same_or_descendant_ci(g, path) {
            return Some(format!(
                "refusing to delete {path}: it is or contains the protected location {g}"
            ));
        }
    }
    if let Some(users) = &roots.users_dir
        && let Some(parent) = Path::new(path).parent()
        && eq_path_ci(&parent.to_string_lossy(), users)
    {
        return Some(format!("refusing to delete the user profile root {path}"));
    }
    if let Some(sr) = &roots.system_root
        && is_same_or_descendant_ci(path, sr)
        && !is_same_or_descendant_ci(path, &format!("{sr}\\Temp"))
    {
        return Some(format!(
            "refusing to delete {path}: files inside {sr} are protected (only {sr}\\Temp is allowed)"
        ));
    }
    None
}

/// Image names that must never be terminated: killing them bugchecks, logs off, or reboots
/// the machine, or disables protection.
const NEVER_TERMINATE: &[&str] = &[
    "system",
    "registry",
    "memory compression",
    "secure system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "msmpeng.exe",
];

/// Returns why the process with this image path must not be terminated, or `None`.
/// `session_id` is the process's Terminal Services session when known.
pub fn denylisted_image_reason(image_path: &str, session_id: Option<u32>) -> Option<String> {
    let file = image_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(image_path)
        .to_ascii_lowercase();
    if NEVER_TERMINATE.contains(&file.as_str()) {
        return Some(format!("{file} is a critical Windows process"));
    }
    if file == "svchost.exe" && session_id == Some(0) {
        return Some("svchost.exe in session 0 hosts system services".into());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots() -> ProtectedRoots {
        ProtectedRoots {
            system_root: Some(r"C:\Windows".into()),
            guarded: vec![
                r"C:\Windows".into(),
                r"C:\Program Files".into(),
                r"C:\ProgramData".into(),
                r"C:\Users\me".into(),
                r"C:\Users".into(),
            ],
            users_dir: Some(r"C:\Users".into()),
        }
    }

    #[test]
    fn refuses_protected_locations_and_their_ancestors() {
        let r = roots();
        for p in [
            r"C:\Windows",
            r"C:\Windows\System32\drivers\x.sys",
            r"C:\Program Files",
            r"C:\ProgramData",
            r"C:\Users",
            r"C:\Users\me",
            r"C:\Users\bob",
            r"C:\users\ME\",
        ] {
            assert!(
                protection_violation(p, &r).is_some(),
                "expected refusal for {p}"
            );
        }
    }

    #[test]
    fn allows_ordinary_paths() {
        let r = roots();
        for p in [
            r"C:\Windows\Temp\a.tmp",
            r"C:\Program Files\App\locked.dll",
            r"C:\Users\me\proj\build",
            r"D:\data\x.bin",
            r"C:\WindowsApps-old",
        ] {
            assert!(
                protection_violation(p, &r).is_none(),
                "expected allow for {p}"
            );
        }
    }

    #[test]
    fn refuses_volume_roots_without_touching_disk() {
        for p in ["C:", r"C:\", "c", "C:/", r"  E:\  ", r"C:\.", r"\\?\C:\"] {
            assert!(
                matches!(plan_deletion(p), Err(UnlatchError::Blocked(_))),
                "expected volume root refusal for {p:?}"
            );
        }
    }

    #[test]
    fn refuses_ambiguous_non_verbatim_trailing_dot() {
        assert!(matches!(
            plan_deletion(r"C:\Temp\example."),
            Err(UnlatchError::Blocked(_))
        ));
        assert!(matches!(
            plan_deletion(r"C:\Temp\example "),
            Err(UnlatchError::Blocked(_))
        ));
    }

    #[test]
    fn keeps_unc_prefix_when_displaying() {
        assert_eq!(display_path(r"\\?\UNC\srv\share\a"), r"\\srv\share\a");
        assert_eq!(display_path(r"\\?\C:\a"), r"C:\a");
    }

    #[test]
    fn denylists_critical_images() {
        assert!(denylisted_image_reason(r"C:\Windows\System32\winlogon.exe", Some(1)).is_some());
        assert!(denylisted_image_reason(r"C:\Windows\System32\LSASS.EXE", Some(0)).is_some());
        assert!(denylisted_image_reason(r"C:\Windows\System32\svchost.exe", Some(0)).is_some());
        assert!(denylisted_image_reason(r"C:\Windows\System32\svchost.exe", Some(1)).is_none());
        assert!(denylisted_image_reason(r"C:\Tools\notepad.exe", Some(1)).is_none());
    }
}
