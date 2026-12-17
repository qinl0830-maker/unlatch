use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Request_Device_EjectW, CR_REMOVE_VETOED, CR_SUCCESS, PNP_VETO_TYPE,
};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, GetLastError};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, FlushFileBuffers, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME, FSCTL_UNLOCK_VOLUME, IOCTL_STORAGE_EJECT_MEDIA,
};

use crate::error::{Result, UnlatchError};
use crate::model::{DriveKind, EjectReport, LockEntry, VolumeInfo};
use crate::path::{DosDeviceMap, list_logical_drive_letters, normalize_drive_shorthand};
use crate::privilege::{SafeHandle, from_wide_null_terminated, to_wide_null};
use crate::scanner::{ScanOptions, scan_target};
use crate::unlock::{UnlockOptions, unlock_target};
use crate::vdisk::{backing_file_for_disk, detach};
use crate::volumes::{
    find_disk_devinst, find_removable_ancestor, inspect_volume, query_storage_device_number,
    removable_node_for_drive,
};

#[derive(Debug, Clone, Default)]
pub struct EjectOptions {
    pub close_windows: bool,
    pub close_handles: bool,
    pub ack_handle_risk: bool,
    pub terminate_processes: bool,
    /// Allow terminating every locking process on the volume (otherwise Tier 3 is refused).
    pub force_volume_kill: bool,
    /// When true, scans volume locks and checks ejectability without actually dismounting or ejecting.
    pub dry_run: bool,
}

pub fn safe_eject_volume(drive_input: &str, opts: &EjectOptions) -> Result<EjectReport> {
    let normalized = normalize_drive_shorthand(drive_input);
    let drive_colon = normalized.trim_end_matches('\\').to_ascii_uppercase();
    if drive_colon.len() != 2 || !drive_colon.ends_with(':') {
        return Err(UnlatchError::InvalidPath(format!(
            "expected a drive letter such as E: or E:\\, got '{drive_input}'"
        )));
    }

    let dos_map = DosDeviceMap::snapshot();
    let Some(vol) = inspect_volume(&drive_colon, &dos_map) else {
        return Err(UnlatchError::NotFound(format!(
            "drive {drive_colon} is not mounted"
        )));
    };

    if let Some(reason) = &vol.eject_block_reason {
        return Err(UnlatchError::Blocked(format!(
            "Refused to eject {drive_colon}: {reason} Ejecting it would crash Windows."
        )));
    }
    if !vol.ejectable {
        return Err(UnlatchError::Blocked(format!(
            "Refused to eject {drive_colon} ({}) because it is classified as {:?}.",
            vol.bus_type, vol.drive_kind
        )));
    }

    // PnP ejects the whole device: every partition on the disk and, for multi-slot card
    // readers, every slot. Validate protection on EVERY affected volume BEFORE scanning or
    // unlocking anything so a protected sibling slot is never disrupted.
    let affected = affected_volumes(&drive_colon, vol.drive_kind, vol.physical_drive_number);
    let mut affected_infos = Vec::with_capacity(affected.len());
    for d in &affected {
        if d.eq_ignore_ascii_case(&drive_colon) {
            affected_infos.push(vol.clone());
        } else if let Some(other_vol) = inspect_volume(d, &dos_map) {
            affected_infos.push(other_vol);
        }
    }
    validate_affected_volumes_ejectable(&drive_colon, &affected_infos)?;

    let also = affected
        .iter()
        .filter(|d| **d != drive_colon)
        .cloned()
        .collect::<Vec<_>>();
    let also_note = if also.is_empty() {
        String::new()
    } else {
        format!(" This also removes {}.", also.join(", "))
    };

    let initial_scan = scan_volumes(&affected)?;
    let initial_locks = initial_scan.locks;
    let mut scan_errors = initial_scan.errors;
    let mut unlock_actions = Vec::new();
    let mut remaining_locks = initial_locks.clone();

    let requested_unlock = opts.close_windows || opts.close_handles || opts.terminate_processes;
    if !remaining_locks.is_empty() && requested_unlock && !opts.dry_run {
        let uopts = UnlockOptions {
            close_windows: opts.close_windows,
            close_handles: opts.close_handles,
            ack_handle_risk: opts.ack_handle_risk,
            terminate_processes: opts.terminate_processes,
            allow_volume_kill: opts.force_volume_kill,
            delete_after_unlock: false,
            delete_on_reboot: false,
            filter_pids: Vec::new(),
            confirmed_locks: None,
        };
        for drive in &affected {
            let ureport = unlock_target(&format!("{drive}\\"), &uopts)?;
            unlock_actions.extend(ureport.actions);
        }
        let post_scan = scan_volumes(&affected)?;
        remaining_locks = post_scan.locks;
        scan_errors = post_scan.errors;
    }

    if !remaining_locks.is_empty() {
        return Ok(EjectReport {
            drive: drive_colon,
            drive_kind: vol.drive_kind,
            affected_volumes: affected,
            initial_locks,
            unlock_actions,
            remaining_locks,
            ejected: false,
            dry_run: opts.dry_run,
            scan_incomplete: !scan_errors.is_empty(),
            veto_type: None,
            veto_name: None,
            message: format!(
                "The device still has open locks. Close locking apps or retry with unlock flags.{also_note}"
            ),
        });
    }

    if !scan_errors.is_empty() {
        return Ok(build_incomplete_scan_report(
            drive_colon,
            vol.drive_kind,
            affected,
            initial_locks,
            unlock_actions,
            opts.dry_run,
            &scan_errors,
            &also_note,
        ));
    }

    if opts.dry_run {
        return Ok(EjectReport {
            drive: drive_colon,
            drive_kind: vol.drive_kind,
            affected_volumes: affected,
            initial_locks,
            unlock_actions,
            remaining_locks,
            ejected: false,
            dry_run: true,
            scan_incomplete: false,
            veto_type: None,
            veto_name: None,
            message: format!(
                "Dry run: no accessible open handles detected on the device's volumes; ready to eject.{also_note} Volumes without a drive letter are not checked."
            ),
        });
    }

    let report = |ejected: bool, message: String, veto: Option<(String, Option<String>)>| {
        let (veto_type, veto_name) = match veto {
            Some((t, n)) => (Some(t), n),
            None => (None, None),
        };
        EjectReport {
            drive: drive_colon.clone(),
            drive_kind: vol.drive_kind,
            affected_volumes: affected.clone(),
            initial_locks: initial_locks.clone(),
            unlock_actions: unlock_actions.clone(),
            remaining_locks: remaining_locks.clone(),
            ejected,
            dry_run: false,
            scan_incomplete: false,
            veto_type,
            veto_name,
            message,
        }
    };

    // Mounted VHD/VHDX/ISO: dismount, then detach the virtual disk itself. Dismounting alone is
    // undone by the next access, and the backing file stays held by the kernel.
    if vol.drive_kind == DriveKind::VirtualDisk {
        let (ejected, message) = eject_virtual_disk(&drive_colon, vol.physical_drive_number);
        return Ok(report(ejected, message, None));
    }

    // USB: ask the PnP manager to eject the nearest removable device node.
    let failure = match vol.physical_drive_number.and_then(find_disk_devinst) {
        None => "Could not locate the drive's PnP device node".to_string(),
        Some(disk_devinst) => {
            let removable_node = find_removable_ancestor(disk_devinst);
            let mut veto_type: PNP_VETO_TYPE = 0;
            let mut veto_buf = [0u16; 512];
            let cr = unsafe {
                CM_Request_Device_EjectW(
                    removable_node,
                    &mut veto_type,
                    veto_buf.as_mut_ptr(),
                    veto_buf.len() as u32,
                    0,
                )
            };
            if cr == CR_SUCCESS {
                return Ok(report(
                    true,
                    "USB device safely ejected via Windows PnP Manager.".into(),
                    None,
                ));
            }
            if cr == CR_REMOVE_VETOED {
                let veto_name = from_wide_null_terminated(&veto_buf);
                return Ok(report(
                    false,
                    "Windows PnP Manager vetoed device ejection. Another process or kernel driver still holds a reference."
                        .into(),
                    Some((
                        format_veto_type(veto_type).into(),
                        (!veto_name.is_empty()).then_some(veto_name),
                    )),
                ));
            }
            format!("Windows PnP Manager could not eject the device (CONFIGRET 0x{cr:x})")
        }
    };

    // PnP did not eject it. Make the data safe, but never claim the device is gone unless
    // removable media was actually ejected.
    let (ejected, message) = match lock_and_dismount_volume(&drive_colon) {
        Ok(volume) => {
            if vol.drive_kind == DriveKind::UsbRemovable && eject_media(&volume).is_ok() {
                (
                    true,
                    format!(
                        "{failure}; the volume was flushed and dismounted and the media was ejected."
                    ),
                )
            } else {
                (
                    false,
                    format!(
                        "{failure}. The volume was flushed and dismounted, but the device was NOT ejected and will remount on next access. Use Windows \"Safely Remove Hardware\" before unplugging."
                    ),
                )
            }
        }
        Err(err) => (
            false,
            format!("{failure}; volume lock/dismount also failed: {err}"),
        ),
    };
    Ok(report(ejected, message, None))
}

/// `drive` plus every other lettered volume that disappears with it: partitions on the same
/// disk, and (for USB) volumes on other disks behind the same removable device node, such as
/// the other slots of a multi-slot card reader.
fn affected_volumes(drive: &str, kind: DriveKind, disk: Option<u32>) -> Vec<String> {
    let our_node = if kind == DriveKind::VirtualDisk {
        None
    } else {
        removable_node_for_drive(drive)
    };
    let mut out = vec![drive.to_string()];
    for other in list_logical_drive_letters() {
        if other.eq_ignore_ascii_case(drive) {
            continue;
        }
        let other_disk = query_storage_device_number(&other);
        let same_disk = disk.is_some() && other_disk == disk;
        let same_device = our_node.is_some()
            && other_disk
                .and_then(find_disk_devinst)
                .map(find_removable_ancestor)
                == our_node;
        if same_disk || same_device {
            out.push(other);
        }
    }
    out
}

struct VolumeScanOutcome {
    locks: Vec<LockEntry>,
    errors: Vec<String>,
}

fn scan_volumes(drives: &[String]) -> Result<VolumeScanOutcome> {
    let mut locks = Vec::new();
    let mut errors = Vec::new();
    for drive in drives {
        let report = scan_target(&format!("{drive}\\"), ScanOptions::default())?;
        if let Some(err) = report.diagnostics.nt_scan_error {
            errors.push(format!("{drive}: {err}"));
        }
        locks.extend(report.locks);
    }
    Ok(VolumeScanOutcome { locks, errors })
}

/// Validates that EVERY volume affected by ejecting `requested_drive` is allowed to be ejected.
/// Called before any unlock action so a protected sibling partition or card-reader slot is never
/// disturbed.
pub(crate) fn validate_affected_volumes_ejectable(
    requested_drive: &str,
    affected_infos: &[VolumeInfo],
) -> Result<()> {
    for vol in affected_infos {
        if let Some(reason) = &vol.eject_block_reason {
            return Err(UnlatchError::Blocked(format!(
                "Refused to eject {requested_drive}: affected volume {} cannot be ejected ({reason}).",
                vol.drive_letter
            )));
        }
        if !vol.ejectable {
            return Err(UnlatchError::Blocked(format!(
                "Refused to eject {requested_drive}: affected volume {} ({}) is classified as {:?} and is not ejectable.",
                vol.drive_letter, vol.bus_type, vol.drive_kind
            )));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_incomplete_scan_report(
    drive: String,
    drive_kind: DriveKind,
    affected_volumes: Vec<String>,
    initial_locks: Vec<LockEntry>,
    unlock_actions: Vec<crate::model::UnlockActionOutcome>,
    dry_run: bool,
    scan_errors: &[String],
    also_note: &str,
) -> EjectReport {
    EjectReport {
        drive,
        drive_kind,
        affected_volumes,
        initial_locks,
        unlock_actions,
        remaining_locks: Vec::new(),
        ejected: false,
        dry_run,
        scan_incomplete: true,
        veto_type: None,
        veto_name: None,
        message: format!(
            "Uncertain: lock scan failed ({}); refusing to report ready or eject.{also_note}",
            scan_errors.join("; ")
        ),
    }
}

/// Dismounts a virtual-disk volume and detaches its VHD/VHDX/ISO. The volume handle stays
/// locked until the detach completes so nothing can remount it in between.
fn eject_virtual_disk(drive_colon: &str, disk_number: Option<u32>) -> (bool, String) {
    let Some(disk_number) = disk_number else {
        return (
            false,
            "Could not determine the virtual disk number; nothing was changed.".into(),
        );
    };
    let backing = match backing_file_for_disk(disk_number) {
        Ok(path) => path,
        Err(err) => {
            return (
                false,
                format!(
                    "Could not find the virtual disk's backing file ({err}); nothing was changed."
                ),
            );
        }
    };
    let volume = match lock_and_dismount_volume(drive_colon) {
        Ok(handle) => handle,
        Err(err) => return (false, format!("Volume lock/dismount failed: {err}")),
    };
    let detached = detach(&backing);
    drop(volume);
    match detached {
        Ok(()) => (
            true,
            format!(
                "Virtual disk dismounted and detached; {backing} is no longer in use by Windows."
            ),
        ),
        Err(err) => (
            false,
            format!(
                "Volume was dismounted, but detaching {backing} failed: {err}. The volume will remount on next access."
            ),
        ),
    }
}

fn eject_media(volume: &SafeHandle) -> Result<()> {
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            volume.raw(),
            IOCTL_STORAGE_EJECT_MEDIA,
            ptr::null(),
            0,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(UnlatchError::win32("IOCTL_STORAGE_EJECT_MEDIA", code));
    }
    Ok(())
}

const LOCK_ATTEMPTS: u32 = 10;
const LOCK_RETRY_DELAY: Duration = Duration::from_millis(500);

/// Flushes, locks and dismounts the volume, returning the locked handle. The lock lasts only as
/// long as the handle, so callers keep it until their follow-up step (detach, eject) is done.
fn lock_and_dismount_volume(drive_colon: &str) -> Result<SafeHandle> {
    let dev_path = format!(r"\\.\{drive_colon}");
    let wide = to_wide_null(&dev_path);
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    let Some(handle) = SafeHandle::from_raw(raw) else {
        let code = unsafe { GetLastError() };
        return Err(UnlatchError::win32("CreateFileW(volume)", code));
    };

    unsafe {
        FlushFileBuffers(handle.raw());
    }

    // Indexers, AV and thumbnailers briefly reopen fresh volumes; retry the lock for ~5 s.
    let mut returned = 0u32;
    let mut attempt = 0;
    loop {
        let locked = unsafe {
            DeviceIoControl(
                handle.raw(),
                FSCTL_LOCK_VOLUME,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if locked != 0 {
            break;
        }
        let code = unsafe { GetLastError() };
        attempt += 1;
        if attempt >= LOCK_ATTEMPTS {
            return Err(UnlatchError::win32("FSCTL_LOCK_VOLUME", code));
        }
        std::thread::sleep(LOCK_RETRY_DELAY);
    }

    let dismounted = unsafe {
        DeviceIoControl(
            handle.raw(),
            FSCTL_DISMOUNT_VOLUME,
            ptr::null(),
            0,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if dismounted == 0 {
        let code = unsafe { GetLastError() };
        unsafe {
            DeviceIoControl(
                handle.raw(),
                FSCTL_UNLOCK_VOLUME,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            );
        }
        return Err(UnlatchError::win32("FSCTL_DISMOUNT_VOLUME", code));
    }

    Ok(handle)
}

fn format_veto_type(v: PNP_VETO_TYPE) -> &'static str {
    match v {
        1 => "PNP_VetoTypeUnknown",
        2 => "PNP_VetoLegacyDevice",
        3 => "PNP_VetoPendingClose",
        4 => "PNP_VetoWindowsApp",
        5 => "PNP_VetoWindowsService",
        6 => "PNP_VetoOutstandingOpen",
        7 => "PNP_VetoDevice",
        8 => "PNP_VetoDriver",
        9 => "PNP_VetoIllegalDeviceRequest",
        10 => "PNP_VetoInsufficientPower",
        11 => "PNP_VetoNonDisableable",
        12 => "PNP_VetoLegacyDriver",
        13 => "PNP_VetoInsufficientRights",
        _ => "PNP_VetoOther",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_volume(drive: &str, ejectable: bool, block_reason: Option<&str>) -> VolumeInfo {
        VolumeInfo {
            drive_letter: drive.into(),
            root_path: format!("{drive}\\"),
            label: None,
            filesystem: Some("NTFS".into()),
            nt_device_path: None,
            physical_drive_number: Some(1),
            bus_type: "USB".into(),
            drive_kind: DriveKind::UsbRemovable,
            removable_media: true,
            vendor: None,
            product: None,
            total_bytes: None,
            free_bytes: None,
            usb_speed: None,
            ejectable,
            eject_block_reason: block_reason.map(str::to_string),
        }
    }

    #[test]
    fn validate_affected_volumes_blocks_if_sibling_slot_is_protected() {
        let vols = vec![
            sample_volume("E:", true, None),
            sample_volume("F:", false, Some("Holds an active Windows page file (F:).")),
        ];
        let err = validate_affected_volumes_ejectable("E:", &vols)
            .expect_err("eject must refuse when any sibling slot is protected");
        assert!(matches!(err, UnlatchError::Blocked(_)));
        assert!(err.to_string().contains("F:"));
    }

    #[test]
    fn incomplete_scan_report_marks_uncertain_not_ready() {
        let rep = build_incomplete_scan_report(
            "E:".into(),
            DriveKind::UsbRemovable,
            vec!["E:".into()],
            Vec::new(),
            Vec::new(),
            true,
            &["E:: SystemExtendedHandleInformation failed".into()],
            "",
        );
        assert!(rep.scan_incomplete);
        assert!(!rep.ejected);
        assert!(
            !rep.message.to_ascii_lowercase().contains("ready to eject"),
            "incomplete scan must never claim ready to eject: {}",
            rep.message
        );
    }
}
