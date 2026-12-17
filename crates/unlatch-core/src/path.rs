use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::error::{Result, UnlatchError};
use crate::model::TargetKind;
use crate::privilege::{from_wide_null_terminated, to_wide_null};

use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows_sys::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, QueryDosDeviceW};

/// Bidirectional mapping between DOS drive prefixes ("C:") and NT kernel device paths
/// ("\Device\HarddiskVolume3").
#[derive(Debug, Clone, Default)]
pub struct DosDeviceMap {
    /// Uppercase drive letter with colon ("C:") -> NT device prefix ("\Device\HarddiskVolume3").
    dos_to_nt: HashMap<String, String>,
    /// Pairs of (nt_prefix_lower, nt_prefix_original, dos_drive) sorted longest NT prefix first.
    nt_prefixes: Vec<(String, String, String)>,
}

impl DosDeviceMap {
    pub fn snapshot() -> Self {
        let mut map = HashMap::new();
        for drive in list_logical_drive_letters() {
            if let Some(nt) = query_dos_device(&drive) {
                map.insert(drive, nt);
            }
        }
        Self::from_pairs(map)
    }

    pub fn from_pairs<I>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let mut dos_to_nt = HashMap::new();
        let mut nt_prefixes = Vec::new();
        for (drive, nt) in pairs {
            let norm_drive = drive.trim_end_matches('\\').to_ascii_uppercase();
            let norm_nt = canonical_network_nt(nt.trim_end_matches('\\'));
            if norm_drive.len() == 2 && norm_drive.ends_with(':') && !norm_nt.is_empty() {
                nt_prefixes.push((
                    norm_nt.to_ascii_lowercase(),
                    norm_nt.clone(),
                    norm_drive.clone(),
                ));
                dos_to_nt.insert(norm_drive, norm_nt);
            }
        }
        // Longest prefix first so \Device\HarddiskVolume10 matches before \Device\HarddiskVolume1.
        nt_prefixes.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        Self {
            dos_to_nt,
            nt_prefixes,
        }
    }

    pub fn nt_for_drive(&self, drive_colon: &str) -> Option<&str> {
        let key = drive_colon.trim_end_matches('\\').to_ascii_uppercase();
        self.dos_to_nt.get(&key).map(String::as_str)
    }

    /// Converts a normalized DOS path like `C:\foo\bar.txt` or `E:\` into its NT device path
    /// like `\Device\HarddiskVolume3\foo\bar.txt` or `\Device\HarddiskVolume7`.
    pub fn dos_to_nt_path(&self, dos_path: &str) -> Option<String> {
        let normalized = normalize_dos_path(dos_path);
        let clean = normalized.as_str();
        if is_unc_path(clean) {
            let rest = clean.trim_start_matches('\\').trim_end_matches('\\');
            return (!rest.is_empty()).then(|| format!(r"\Device\Mup\{rest}"));
        }
        let bytes = clean.as_bytes();
        if bytes.len() < 2 || bytes[1] != b':' {
            return None;
        }
        let drive = clean[..2].to_ascii_uppercase();
        let nt_prefix = self.dos_to_nt.get(&drive)?;
        let rest = clean[2..].trim_start_matches('\\');
        if rest.is_empty() {
            Some(nt_prefix.clone())
        } else {
            Some(format!("{nt_prefix}\\{rest}"))
        }
    }

    /// Converts an NT kernel path like `\Device\HarddiskVolume3\foo\bar.txt` back to a DOS path
    /// like `C:\foo\bar.txt`.
    pub fn nt_to_dos_path(&self, nt_path: &str) -> Option<String> {
        let canonical = canonical_network_nt(nt_path);
        let nt_path = canonical.as_str();
        let lower = nt_path.to_ascii_lowercase();
        for (prefix_lower, _prefix_orig, drive) in &self.nt_prefixes {
            if lower == *prefix_lower {
                return Some(format!("{drive}\\"));
            }
            if lower.starts_with(prefix_lower) {
                let tail = &nt_path[prefix_lower.len()..];
                if tail.starts_with('\\') {
                    return Some(format!("{drive}{tail}"));
                }
            }
        }
        // Network path with no mapped drive letter: show it as \\server\share\...
        lower
            .starts_with(r"\device\mup\")
            .then(|| format!(r"\\{}", &nt_path[r"\Device\Mup\".len()..]))
    }
}

/// Normalized scan target ready for both Restart Manager and NT handle matching.
#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    pub raw_input: String,
    /// Verbatim `\\?\...` Win32 path used for all OS metadata/file operations so special names
    /// (trailing dots/spaces, long paths) never alias sibling files.
    pub native_path: PathBuf,
    pub dos_path: String,
    pub nt_path: Option<String>,
    pub kind: TargetKind,
}

impl ResolvedTarget {
    pub fn resolve(input: &str, dos_map: &DosDeviceMap) -> Result<Self> {
        let unquoted = input.trim_matches(['"', '\r', '\n']);
        if unquoted.trim().is_empty() {
            return Err(UnlatchError::InvalidPath("path is empty".into()));
        }

        // Preserve already-verbatim `\\?\...` inputs untouched so Win32 never strips trailing
        // dots or spaces; only normalize drive shorthands for ordinary inputs.
        let candidate = if unquoted.starts_with(r"\\?\") {
            unquoted.to_string()
        } else {
            normalize_drive_shorthand(unquoted)
        };
        let path = Path::new(&candidate);

        let (native_path, dos_norm, is_dir) = match std::fs::canonicalize(path) {
            Ok(canon) => {
                let meta = std::fs::metadata(&canon)?;
                let dos = normalize_dos_path(&canon.to_string_lossy());
                (canon, dos, meta.is_dir())
            }
            Err(err) => {
                // Allow scanning/deleting a dangling symlink or junction without falling back
                // for ordinary missing paths or uncanonicalizable volume aliases.
                let link_meta = std::fs::symlink_metadata(path).ok();
                if let Some(meta) = link_meta
                    && meta.file_type().is_symlink()
                {
                    let abs = if candidate.starts_with(r"\\?\") {
                        PathBuf::from(&candidate)
                    } else {
                        std::path::absolute(path)?
                    };
                    let verbatim = to_verbatim_path(&abs)?;
                    let dos = normalize_dos_path(&verbatim.to_string_lossy());
                    use std::os::windows::fs::MetadataExt;
                    let dir = (meta.file_attributes() & 0x10) != 0;
                    (verbatim, dos, dir)
                } else if err.kind() == std::io::ErrorKind::NotFound {
                    return Err(UnlatchError::NotFound(candidate));
                } else {
                    return Err(UnlatchError::Io(err));
                }
            }
        };

        // Classify volume/share roots AFTER canonicalization so aliases such as `D:\.`,
        // `D:\foo\..`, and junctions pointing at `D:\` are all caught as TargetKind::Volume.
        let is_volume = is_volume_or_share_root(&dos_norm);
        let kind = if is_volume {
            TargetKind::Volume
        } else if is_dir {
            TargetKind::Directory
        } else {
            TargetKind::File
        };

        let dos_path = if kind == TargetKind::Volume {
            if is_drive_root(&dos_norm) {
                dos_norm.to_ascii_uppercase()
            } else {
                dos_norm
            }
        } else {
            dos_norm.trim_end_matches('\\').to_string()
        };

        let nt_path = dos_map.dos_to_nt_path(&dos_path);

        Ok(Self {
            raw_input: input.to_string(),
            native_path,
            dos_path,
            nt_path,
            kind,
        })
    }

    /// Returns true if an observed NT path matches this target with proper path-segment boundaries.
    pub fn matches_nt_path(&self, observed_nt: &str) -> bool {
        let Some(target_nt) = &self.nt_path else {
            return false;
        };
        let observed = canonical_network_nt(observed_nt);
        let observed_nt = observed.as_str();
        self.kind_matches(observed_nt, target_nt)
    }

    fn kind_matches(&self, observed: &str, target: &str) -> bool {
        match self.kind {
            TargetKind::File => is_same_or_stream_ci(observed, target),
            TargetKind::Directory => is_same_stream_or_descendant_ci(observed, target),
            TargetKind::Volume => is_same_or_descendant_ci(observed, target),
        }
    }

    /// Returns true if an observed DOS path matches this target with proper path-segment boundaries.
    pub fn matches_dos_path(&self, observed_dos: &str) -> bool {
        let normalized = normalize_dos_path(observed_dos);
        self.kind_matches(&normalized, &self.dos_path)
    }
}

/// Strips `\\?\` and `\??\` from local paths. Verbatim UNC paths (`\\?\UNC\server\share`) are
/// returned unchanged: dropping only the prefix would yield the relative path `server\share`.
/// Use [`normalize_dos_path`] to get the `\\server\share` form.
pub fn strip_verbatim_prefix(path: &str) -> &str {
    if verbatim_unc_rest(path).is_some() {
        return path;
    }
    if let Some(rest) = path.strip_prefix(r"\\?\") {
        return rest;
    }
    if let Some(rest) = path.strip_prefix(r"\??\") {
        return rest;
    }
    path
}

/// `server\share\...` when `path` is `\\?\UNC\server\share\...` or `\??\UNC\server\share\...`.
fn verbatim_unc_rest(path: &str) -> Option<&str> {
    [r"\\?\UNC\", r"\??\UNC\"].iter().find_map(|prefix| {
        path.get(..prefix.len())
            .filter(|head| head.eq_ignore_ascii_case(prefix))
            .map(|_| &path[prefix.len()..])
    })
}

/// Absolute Win32 path without verbatim prefixes: `\\?\C:\x` -> `C:\x`,
/// `\\?\UNC\server\share\x` -> `\\server\share\x`.
pub fn normalize_dos_path(path: &str) -> String {
    match verbatim_unc_rest(path) {
        Some(rest) => format!(r"\\{rest}"),
        None => strip_verbatim_prefix(path).to_string(),
    }
}

/// True for `\\server\share...` (not the `\\?\` or `\\.\` device namespaces).
pub fn is_unc_path(path: &str) -> bool {
    path.starts_with(r"\\") && !path.starts_with(r"\\?\") && !path.starts_with(r"\\.\")
}

/// Maps every NT spelling of a network path onto `\Device\Mup\server\share\...`:
/// handles opened through a mapped drive appear as
/// `\Device\Mup\;LanmanRedirector\;Z:0000...\server\share\...` and QueryDosDevice reports
/// `\Device\LanmanRedirector\;Z:0000...\server\share`. Non-network paths are returned unchanged.
pub fn canonical_network_nt(nt: &str) -> String {
    const MUP: &str = r"\Device\Mup\";
    const LANMAN: &str = r"\Device\LanmanRedirector\";
    let rest = [MUP, LANMAN].iter().find_map(|prefix| {
        nt.get(..prefix.len())
            .filter(|head| head.eq_ignore_ascii_case(prefix))
            .map(|_| &nt[prefix.len()..])
    });
    let Some(rest) = rest else {
        return nt.to_string();
    };
    let tail: Vec<&str> = rest
        .split('\\')
        .skip_while(|seg| seg.starts_with(';'))
        .collect();
    format!("{MUP}{}", tail.join("\\"))
}

pub fn normalize_drive_shorthand(input: &str) -> String {
    let s = input.trim();
    let bytes = s.as_bytes();
    if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
        return format!("{}:\\", (bytes[0] as char).to_ascii_uppercase());
    }
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return format!("{}:\\", (bytes[0] as char).to_ascii_uppercase());
    }
    if bytes.len() == 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return format!("{}:\\", (bytes[0] as char).to_ascii_uppercase());
    }
    input.replace('/', "\\")
}

pub fn is_drive_root(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

/// True for any local drive root (`D:\`, `D:`) or UNC share root (`\\server\share`,
/// `\\server\share\`), or any path with no parent component.
pub fn is_volume_or_share_root(path: &str) -> bool {
    let norm = normalize_dos_path(path);
    let trimmed = norm.trim_end_matches('\\');
    let b = trimmed.as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return true;
    }
    if is_unc_path(&norm) {
        let parts: Vec<&str> = trimmed
            .trim_start_matches('\\')
            .split('\\')
            .filter(|s| !s.is_empty())
            .collect();
        if parts.len() <= 2 {
            return true;
        }
    }
    Path::new(&norm).parent().is_none()
}

/// Converts an absolute DOS or UNC path into a verbatim `\\?\` path without modifying trailing
/// dots, trailing spaces, or reserved component names.
pub fn to_verbatim_path(path: &Path) -> Result<PathBuf> {
    let s = path.to_string_lossy();
    if s.starts_with(r"\\?\") {
        return Ok(path.to_path_buf());
    }
    if let Some(rest) = s.strip_prefix(r"\\") {
        if rest.is_empty() || rest.starts_with('.') {
            return Err(UnlatchError::InvalidPath(format!(
                "unsupported device path: {s}"
            )));
        }
        return Ok(PathBuf::from(format!(r"\\?\UNC\{rest}")));
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return Ok(PathBuf::from(format!(r"\\?\{s}")));
    }
    Err(UnlatchError::InvalidPath(format!(
        "cannot form verbatim path from '{s}'"
    )))
}

/// Case-insensitive ordinal comparison of UTF-16 code units, the way NTFS compares names:
/// covers Greek, Cyrillic and full-width letters, not just ASCII. The mapping is per code unit,
/// so equal strings always have equal lengths.
fn utf16_eq_ci(a: &[u16], b: &[u16]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if a.is_empty() {
        return true;
    }
    let Ok(len) = i32::try_from(a.len()) else {
        return false;
    };
    unsafe { CompareStringOrdinal(a.as_ptr(), len, b.as_ptr(), len, 1) == CSTR_EQUAL }
}

fn wide_without_trailing_separators(s: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    while wide.last() == Some(&(b'\\' as u16)) {
        wide.pop();
    }
    wide
}

/// True when `candidate` equals `base`, or continues after `base` with one of `boundaries`.
fn matches_at_boundary(candidate: &str, base: &str, boundaries: &[u8]) -> bool {
    let cand = wide_without_trailing_separators(candidate);
    let base = wide_without_trailing_separators(base);
    if base.is_empty() || cand.len() < base.len() || !utf16_eq_ci(&cand[..base.len()], &base) {
        return false;
    }
    match cand.get(base.len()) {
        None => true,
        Some(&next) => boundaries.iter().any(|&b| next == u16::from(b)),
    }
}

pub fn eq_path_ci(a: &str, b: &str) -> bool {
    utf16_eq_ci(
        &wide_without_trailing_separators(a),
        &wide_without_trailing_separators(b),
    )
}

/// Checks whether `candidate` equals `base` or lies strictly inside `base` at a `\` boundary.
/// Prevents `\Device\HarddiskVolume10\foo` from matching `\Device\HarddiskVolume1`
/// and `C:\foobar` from matching `C:\foo`.
pub fn is_same_or_descendant_ci(candidate: &str, base: &str) -> bool {
    matches_at_boundary(candidate, base, b"\\")
}

/// `candidate` is `base` itself or one of its alternate data streams (`base:Zone.Identifier`).
/// An open stream handle blocks deleting the file just like a handle to the main stream.
pub fn is_same_or_stream_ci(candidate: &str, base: &str) -> bool {
    matches_at_boundary(candidate, base, b":")
}

/// Directory match: the directory, a stream on it, or anything beneath it.
pub fn is_same_stream_or_descendant_ci(candidate: &str, base: &str) -> bool {
    matches_at_boundary(candidate, base, b"\\:")
}

pub fn list_logical_drive_letters() -> Vec<String> {
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if len == 0 || len > buf.len() {
        return Vec::new();
    }
    let mut drives = Vec::new();
    for segment in buf[..len].split(|&c| c == 0) {
        if segment.is_empty() {
            continue;
        }
        let s = String::from_utf16_lossy(segment);
        let trimmed = s.trim_end_matches('\\').to_ascii_uppercase();
        if trimmed.len() == 2 && trimmed.ends_with(':') {
            drives.push(trimmed);
        }
    }
    drives
}

pub fn query_dos_device(drive_colon: &str) -> Option<String> {
    let wide_drive = to_wide_null(drive_colon.trim_end_matches('\\'));
    let mut buf = vec![0u16; 1024];
    let count = unsafe { QueryDosDeviceW(wide_drive.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if count == 0 {
        return None;
    }
    let s = from_wide_null_terminated(&buf[..count as usize]);
    if s.is_empty() { None } else { Some(s) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_map() -> DosDeviceMap {
        DosDeviceMap::from_pairs([
            ("C:".into(), r"\Device\HarddiskVolume1".into()),
            ("E:".into(), r"\Device\HarddiskVolume10".into()),
        ])
    }

    #[test]
    fn maps_dos_and_nt_paths_without_prefix_collision() {
        let map = sample_map();
        assert_eq!(
            map.dos_to_nt_path(r"C:\Users\demo\file.txt").as_deref(),
            Some(r"\Device\HarddiskVolume1\Users\demo\file.txt")
        );
        assert_eq!(
            map.dos_to_nt_path(r"E:\").as_deref(),
            Some(r"\Device\HarddiskVolume10")
        );
        // Must match HarddiskVolume10 -> E:, NOT HarddiskVolume1 -> C:
        assert_eq!(
            map.nt_to_dos_path(r"\Device\HarddiskVolume10\report.docx")
                .as_deref(),
            Some(r"E:\report.docx")
        );
        assert_eq!(
            map.nt_to_dos_path(r"\Device\HarddiskVolume10").as_deref(),
            Some(r"E:\")
        );
    }

    #[test]
    fn boundary_matching_rejects_sibling_prefixes() {
        assert!(is_same_or_descendant_ci(r"C:\foo\bar.txt", r"C:\foo"));
        assert!(is_same_or_descendant_ci(r"C:\FOO", r"c:\foo\"));
        assert!(!is_same_or_descendant_ci(r"C:\foobar\a.txt", r"C:\foo"));
        assert!(!is_same_or_descendant_ci(
            r"\Device\HarddiskVolume10\a.txt",
            r"\Device\HarddiskVolume1"
        ));
    }

    #[test]
    fn unc_paths_stay_absolute_and_map_to_mup() {
        assert_eq!(
            normalize_dos_path(r"\\?\UNC\server\share\dir"),
            r"\\server\share\dir"
        );
        assert_eq!(normalize_dos_path(r"\\?\C:\x"), r"C:\x");
        assert_eq!(
            strip_verbatim_prefix(r"\\?\UNC\server\share"),
            r"\\?\UNC\server\share",
            "must never produce the relative path server\\share"
        );

        let map = DosDeviceMap::from_pairs([(
            "Z:".into(),
            r"\Device\LanmanRedirector\;Z:0000000000012345\server\share".into(),
        )]);
        assert_eq!(
            map.dos_to_nt_path(r"\\server\share\dir\a.txt").as_deref(),
            Some(r"\Device\Mup\server\share\dir\a.txt")
        );
        assert_eq!(
            map.dos_to_nt_path(r"Z:\dir").as_deref(),
            Some(r"\Device\Mup\server\share\dir")
        );
        // Handle opened through the mapped drive vs. through the UNC path.
        assert_eq!(
            map.nt_to_dos_path(
                r"\Device\Mup\;LanmanRedirector\;Z:0000000000012345\server\share\dir\a.txt"
            )
            .as_deref(),
            Some(r"Z:\dir\a.txt")
        );
        assert_eq!(
            map.nt_to_dos_path(r"\Device\Mup\other\share\b.txt")
                .as_deref(),
            Some(r"\\other\share\b.txt")
        );

        let target = ResolvedTarget {
            raw_input: String::new(),
            native_path: PathBuf::from(r"\\?\UNC\server\share\dir"),
            dos_path: r"\\server\share\dir".into(),
            nt_path: map.dos_to_nt_path(r"\\server\share\dir"),
            kind: TargetKind::Directory,
        };
        assert!(target.matches_nt_path(
            r"\Device\Mup\;LanmanRedirector\;Z:0000000000012345\server\share\dir\a.txt"
        ));
        assert!(target.matches_nt_path(r"\Device\Mup\server\share\dir\a.txt"));
        assert!(!target.matches_nt_path(r"\Device\Mup\server\share\dir2\a.txt"));
    }

    #[test]
    fn matches_streams_and_unicode_case() {
        let file = ResolvedTarget {
            raw_input: String::new(),
            native_path: PathBuf::from(r"\\?\C:\Данные\Ωmega.txt"),
            dos_path: r"C:\Данные\Ωmega.txt".into(),
            nt_path: Some(r"\Device\HarddiskVolume1\Данные\Ωmega.txt".into()),
            kind: TargetKind::File,
        };
        // Alternate data stream handles block deletion too.
        assert!(file.matches_nt_path(r"\Device\HarddiskVolume1\Данные\Ωmega.txt:Zone.Identifier"));
        // NTFS ignores case beyond ASCII.
        assert!(file.matches_nt_path(r"\Device\HarddiskVolume1\данные\ωMEGA.TXT"));
        assert!(file.matches_dos_path(r"c:\ДАННЫЕ\ΩMEGA.txt"));
        assert!(!file.matches_nt_path(r"\Device\HarddiskVolume1\Данные\Ωmega.txt.bak"));
        assert!(!file.matches_nt_path(r"\Device\HarddiskVolume1\Данные\Ωmega.txt\x"));

        let dir = ResolvedTarget {
            raw_input: String::new(),
            native_path: PathBuf::from(r"\\?\C:\Ｗork"),
            dos_path: r"C:\Ｗork".into(),
            nt_path: Some(r"\Device\HarddiskVolume1\Ｗork".into()),
            kind: TargetKind::Directory,
        };
        assert!(dir.matches_nt_path(r"\Device\HarddiskVolume1\ｗORK\a.txt"));
        assert!(dir.matches_nt_path(r"\Device\HarddiskVolume1\Ｗork:meta"));
        assert!(!dir.matches_nt_path(r"\Device\HarddiskVolume1\Ｗork2\a.txt"));
    }

    #[test]
    fn normalizes_drive_shorthand() {
        assert_eq!(normalize_drive_shorthand("e"), r"E:\");
        assert_eq!(normalize_drive_shorthand("e:"), r"E:\");
        assert_eq!(normalize_drive_shorthand("e:/"), r"E:\");
        assert!(is_drive_root(r"E:\"));
        assert!(!is_drive_root(r"E:\work"));
    }

    #[test]
    fn volume_root_aliases_classify_as_volume() {
        let map = DosDeviceMap::snapshot();
        for alias in [r"C:\", r"C:\.", r"C:\Windows\..", r"\\?\C:\"] {
            let resolved = ResolvedTarget::resolve(alias, &map)
                .unwrap_or_else(|e| panic!("failed to resolve {alias}: {e}"));
            assert_eq!(
                resolved.kind,
                TargetKind::Volume,
                "{alias} must classify as TargetKind::Volume, got {:?}",
                resolved.kind
            );
        }
        assert!(is_volume_or_share_root(r"\\?\C:\"));
        assert!(is_volume_or_share_root(r"\\server\share"));
        assert!(is_volume_or_share_root(r"\\server\share\"));
        assert!(!is_volume_or_share_root(r"\\server\share\sub"));
    }
}
