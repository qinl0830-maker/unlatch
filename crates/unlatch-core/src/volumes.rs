use std::collections::HashSet;
use std::ffi::{CStr, c_void};
use std::ptr;

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_DEVCAP_REMOVABLE, CM_DRP_ADDRESS, CM_DRP_CAPABILITIES, CM_DRP_SERVICE,
    CM_Get_DevNode_Registry_PropertyW, CM_Get_Device_IDW, CM_Get_Parent, CR_SUCCESS,
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SP_DEVINFO_DATA, SetupDiDestroyDeviceInfoList,
    SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
};
use windows_sys::Win32::Devices::Usb::{
    GUID_DEVINTERFACE_USB_HUB, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX,
    IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX_V2, USB_NODE_CONNECTION_INFORMATION_EX,
    USB_NODE_CONNECTION_INFORMATION_EX_V2,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDiskFreeSpaceExW, GetDriveTypeW,
    GetVolumeInformationW, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    GUID_DEVINTERFACE_DISK, IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_STORAGE_QUERY_PROPERTY,
    PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR, STORAGE_DEVICE_NUMBER,
    STORAGE_PROPERTY_QUERY, StorageDeviceProperty,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::WindowsProgramming::{
    DRIVE_CDROM, DRIVE_FIXED, DRIVE_REMOTE, DRIVE_REMOVABLE,
};

use crate::aligned::AlignedBuf;
use crate::model::{DriveKind, UsbSpeedInfo, VolumeInfo};
use crate::path::{DosDeviceMap, list_logical_drive_letters};
use crate::privilege::{SafeHandle, from_wide_null_terminated, to_wide_null};

const SYSTEM_PAGEFILE_INFORMATION_CLASS: u32 = 18;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct SystemPageFileInformation {
    next_entry_offset: u32,
    total_size: u32,
    total_in_use: u32,
    peak_usage: u32,
    page_file_name: UnicodeString,
}

/// Lists mounted Windows volumes with bus type, VHDX detection, and real USB link speeds.
/// When `include_internal` is false, returns only USB drives and mounted virtual disks (VHD/VHDX).
pub fn list_volumes(include_internal: bool) -> Vec<VolumeInfo> {
    let dos_map = DosDeviceMap::snapshot();
    let mut results = Vec::new();

    for drive in list_logical_drive_letters() {
        if let Some(vol) = inspect_volume(&drive, &dos_map)
            && (include_internal
                || matches!(
                    vol.drive_kind,
                    DriveKind::UsbRemovable | DriveKind::UsbFixed | DriveKind::VirtualDisk
                ))
        {
            results.push(vol);
        }
    }
    results
}

pub fn inspect_volume(drive_colon: &str, dos_map: &DosDeviceMap) -> Option<VolumeInfo> {
    let drive = drive_colon.trim_end_matches('\\').to_ascii_uppercase();
    if drive.len() != 2 || !drive.ends_with(':') {
        return None;
    }
    let root_path = format!("{drive}\\");
    let wide_root = to_wide_null(&root_path);
    let drive_type = unsafe { GetDriveTypeW(wide_root.as_ptr()) };

    let (label, filesystem) = query_volume_metadata(&wide_root);
    let (total_bytes, free_bytes) = query_disk_space(&wide_root);
    let nt_device_path = dos_map.nt_for_drive(&drive).map(ToOwned::to_owned);

    let storage_meta = query_storage_properties(&drive);
    let physical_drive_number = query_storage_device_number(&drive);

    let (bus_type_id, bus_type_name, removable_media, vendor, product) = match storage_meta {
        Some(m) => (
            m.bus_type_id,
            m.bus_type_name,
            m.removable_media,
            m.vendor,
            m.product,
        ),
        None => (
            0u32,
            "Unknown".to_string(),
            drive_type == DRIVE_REMOVABLE,
            None,
            None,
        ),
    };

    let drive_kind = classify_drive_kind(drive_type, bus_type_id, removable_media);
    let usb_speed = if matches!(drive_kind, DriveKind::UsbRemovable | DriveKind::UsbFixed) {
        physical_drive_number.and_then(query_usb_speed_for_disk_number)
    } else {
        None
    };

    let ejectable_kind = matches!(
        drive_kind,
        DriveKind::UsbRemovable | DriveKind::UsbFixed | DriveKind::VirtualDisk
    );
    let removable_node = if matches!(drive_kind, DriveKind::UsbRemovable | DriveKind::UsbFixed) {
        physical_drive_number
            .and_then(find_disk_devinst)
            .map(find_removable_ancestor)
    } else {
        None
    };
    let eject_block_reason = if ejectable_kind {
        system_disk_reason(&drive, physical_drive_number, removable_node)
    } else {
        None
    };

    Some(VolumeInfo {
        drive_letter: drive,
        root_path,
        label,
        filesystem,
        nt_device_path,
        physical_drive_number,
        bus_type: bus_type_name,
        drive_kind,
        removable_media,
        vendor,
        product,
        total_bytes,
        free_bytes,
        usb_speed,
        ejectable: ejectable_kind && eject_block_reason.is_none(),
        eject_block_reason,
    })
}

/// Drive letters Windows itself depends on: the Windows directory and every active page file.
fn system_critical_drives() -> Vec<(String, &'static str)> {
    let mut drives = Vec::new();
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n >= 2 && n < buf.len() && buf[1] == u16::from(b':') {
        let letter = String::from_utf16_lossy(&buf[..2]).to_ascii_uppercase();
        drives.push((letter, "the Windows installation"));
    }
    for letter in page_file_drives() {
        drives.push((letter, "an active page file"));
    }
    drives
}

/// Drive letters holding a page file, from SystemPageFileInformation (`\??\C:\pagefile.sys`).
fn page_file_drives() -> HashSet<String> {
    let mut drives = HashSet::new();
    let mut buf = AlignedBuf::new(4096);
    let mut ok = false;
    for _ in 0..4 {
        let mut ret_len = 0u32;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PAGEFILE_INFORMATION_CLASS,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut ret_len,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            buf.resize((ret_len as usize).max(buf.len() * 2));
            continue;
        }
        ok = status >= 0 && ret_len > 0;
        break;
    }
    if !ok {
        return drives;
    }

    let base = buf.as_bytes();
    let entry_size = std::mem::size_of::<SystemPageFileInformation>();
    let mut offset = 0usize;
    while offset + entry_size <= base.len() {
        // SAFETY: entries are 8-byte aligned inside an 8-byte aligned buffer, and bounds are
        // checked against the buffer length above.
        let entry = unsafe { &*(base.as_ptr().add(offset) as *const SystemPageFileInformation) };
        let name = &entry.page_file_name;
        if name.length > 0 && !name.buffer.is_null() {
            let chars =
                unsafe { std::slice::from_raw_parts(name.buffer, name.length as usize / 2) };
            let path = String::from_utf16_lossy(chars);
            let path = path.trim_start_matches(r"\??\").trim_start_matches(r"\\?\");
            let bytes = path.as_bytes();
            if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                drives.insert(path[..2].to_ascii_uppercase());
            }
        }
        if entry.next_entry_offset == 0 {
            break;
        }
        offset += entry.next_entry_offset as usize;
    }
    drives
}

/// `Some(reason)` when `drive`, any volume on the same physical disk, or any sibling slot behind
/// the same removable PnP device node holds Windows or an active page file.
fn system_disk_reason(
    drive: &str,
    disk_number: Option<u32>,
    removable_node: Option<u32>,
) -> Option<String> {
    let critical_entries: Vec<(String, &'static str, Option<u32>, Option<u32>)> =
        system_critical_drives()
            .into_iter()
            .map(|(crit, role)| {
                let crit_disk = query_storage_device_number(&crit);
                let crit_node = removable_node.and_then(|_| {
                    crit_disk
                        .and_then(find_disk_devinst)
                        .map(find_removable_ancestor)
                });
                (crit, role, crit_disk, crit_node)
            })
            .collect();
    check_system_disk_protection(drive, disk_number, removable_node, &critical_entries)
}

/// Pure helper checking whether `drive` is directly critical, shares a physical disk with a
/// critical volume, or shares a removable PnP device node (e.g. multi-slot card reader) with one.
pub(crate) fn check_system_disk_protection(
    drive: &str,
    disk_number: Option<u32>,
    removable_node: Option<u32>,
    critical_entries: &[(String, &'static str, Option<u32>, Option<u32>)],
) -> Option<String> {
    for (critical, role, crit_disk, crit_node) in critical_entries {
        if critical.eq_ignore_ascii_case(drive) {
            return Some(format!("{drive} holds {role}."));
        }
        if let (Some(ours), Some(theirs)) = (disk_number, *crit_disk)
            && ours == theirs
        {
            return Some(format!(
                "{drive} is on the same physical disk as {critical}, which holds {role}."
            ));
        }
        if let (Some(our_node), Some(their_node)) = (removable_node, *crit_node)
            && our_node == their_node
        {
            return Some(format!(
                "{drive} shares a removable device with {critical}, which holds {role}."
            ));
        }
    }
    None
}

/// The PnP node that ejecting `drive` would remove (see [`find_removable_ancestor`]).
pub fn removable_node_for_drive(drive_colon: &str) -> Option<u32> {
    query_storage_device_number(drive_colon)
        .and_then(find_disk_devinst)
        .map(find_removable_ancestor)
}

fn classify_drive_kind(drive_type: u32, bus_type: u32, removable: bool) -> DriveKind {
    // STORAGE_BUS_TYPE numeric values from WinIoCtl.h:
    // 7 = BusTypeUsb, 14 = BusTypeVirtual, 15 = BusTypeFileBackedVirtual (VHD/VHDX)
    if bus_type == 14 || bus_type == 15 {
        return DriveKind::VirtualDisk;
    }
    if bus_type == 7 {
        return if removable || drive_type == DRIVE_REMOVABLE {
            DriveKind::UsbRemovable
        } else {
            DriveKind::UsbFixed
        };
    }
    match drive_type {
        DRIVE_REMOVABLE => DriveKind::UsbRemovable,
        DRIVE_FIXED => DriveKind::InternalFixed,
        DRIVE_CDROM => DriveKind::CdRom,
        DRIVE_REMOTE => DriveKind::Network,
        _ => DriveKind::Unknown,
    }
}

fn bus_type_label(bus_type: u32) -> &'static str {
    match bus_type {
        1 => "SCSI",
        2 => "ATAPI",
        3 => "ATA",
        4 => "1394",
        5 => "SSA",
        6 => "Fibre",
        7 => "USB",
        8 => "RAID",
        9 => "iSCSI",
        10 => "SAS",
        11 => "SATA",
        12 => "SD",
        13 => "MMC",
        14 => "Virtual",
        15 => "FileBackedVirtual (VHD/VHDX)",
        16 => "Spaces",
        17 => "NVMe",
        18 => "SCM",
        19 => "UFS",
        _ => "Unknown",
    }
}

fn query_volume_metadata(wide_root: &[u16]) -> (Option<String>, Option<String>) {
    let mut vol_name = [0u16; 261];
    let mut fs_name = [0u16; 261];
    let ok = unsafe {
        GetVolumeInformationW(
            wide_root.as_ptr(),
            vol_name.as_mut_ptr(),
            vol_name.len() as u32,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    if ok == 0 {
        return (None, None);
    }
    let label = from_wide_null_terminated(&vol_name);
    let fs = from_wide_null_terminated(&fs_name);
    (
        if label.is_empty() { None } else { Some(label) },
        if fs.is_empty() { None } else { Some(fs) },
    )
}

fn query_disk_space(wide_root: &[u16]) -> (Option<u64>, Option<u64>) {
    let mut free_avail = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide_root.as_ptr(),
            &mut free_avail,
            &mut total,
            &mut total_free,
        )
    };
    if ok == 0 {
        (None, None)
    } else {
        (Some(total), Some(total_free))
    }
}

struct StorageProps {
    bus_type_id: u32,
    bus_type_name: String,
    removable_media: bool,
    vendor: Option<String>,
    product: Option<String>,
}

fn open_volume_for_ioctl(drive_colon: &str) -> Option<SafeHandle> {
    let path = format!(r"\\.\{drive_colon}");
    let wide = to_wide_null(&path);
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0, // Zero desired access suffices for storage property queries without admin!
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    SafeHandle::from_raw(raw)
}

fn query_storage_properties(drive_colon: &str) -> Option<StorageProps> {
    let handle = open_volume_for_ioctl(drive_colon)?;
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out = AlignedBuf::new(1024);
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle.raw(),
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast(),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            out.as_mut_ptr().cast(),
            out.len() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 || (returned as usize) < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return None;
    }

    // SAFETY: the IOCTL wrote a STORAGE_DEVICE_DESCRIPTOR into this aligned buffer.
    let desc = unsafe { out.header::<STORAGE_DEVICE_DESCRIPTOR>() }?;
    let bus_id = desc.BusType as u32;
    let bytes = &out.as_bytes()[..(returned as usize).min(out.len())];
    let vendor = read_c_string_at(bytes, desc.VendorIdOffset as usize);
    let product = read_c_string_at(bytes, desc.ProductIdOffset as usize);

    Some(StorageProps {
        bus_type_id: bus_id,
        bus_type_name: bus_type_label(bus_id).to_string(),
        removable_media: desc.RemovableMedia != 0,
        vendor,
        product,
    })
}

fn read_c_string_at(buf: &[u8], offset: usize) -> Option<String> {
    if offset == 0 || offset >= buf.len() {
        return None;
    }
    let slice = &buf[offset..];
    let end = slice.iter().position(|&b| b == 0)?;
    let cstr = CStr::from_bytes_with_nul(&slice[..=end]).ok()?;
    let text = cstr.to_string_lossy().trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

pub fn query_storage_device_number(drive_colon: &str) -> Option<u32> {
    let handle = open_volume_for_ioctl(drive_colon)?;
    let mut num: STORAGE_DEVICE_NUMBER = unsafe { std::mem::zeroed() };
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle.raw(),
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            ptr::null(),
            0,
            (&mut num as *mut STORAGE_DEVICE_NUMBER).cast(),
            std::mem::size_of::<STORAGE_DEVICE_NUMBER>() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        None
    } else {
        Some(num.DeviceNumber)
    }
}

/// Fetches an interface's SP_DEVICE_INTERFACE_DETAIL_DATA_W into an aligned buffer.
/// Returns the buffer (which owns the NUL-terminated device path) and the device's DevInst.
fn interface_detail(hdev: isize, iface: &SP_DEVICE_INTERFACE_DATA) -> Option<(AlignedBuf, u32)> {
    let mut required = 0u32;
    unsafe {
        SetupDiGetDeviceInterfaceDetailW(
            hdev,
            iface,
            ptr::null_mut(),
            0,
            &mut required,
            ptr::null_mut(),
        );
    }
    if (required as usize) < std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() {
        return None;
    }
    let mut buf = AlignedBuf::new(required as usize);
    let detail = buf.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W;
    unsafe {
        (*detail).cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
    }
    let mut devinfo: SP_DEVINFO_DATA = unsafe { std::mem::zeroed() };
    devinfo.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;
    let ok = unsafe {
        SetupDiGetDeviceInterfaceDetailW(
            hdev,
            iface,
            detail,
            required,
            ptr::null_mut(),
            &mut devinfo,
        )
    };
    (ok != 0).then_some((buf, devinfo.DevInst))
}

/// Pointer to the NUL-terminated DevicePath inside a buffer from [`interface_detail`].
fn detail_device_path(buf: &mut AlignedBuf) -> *const u16 {
    let detail = buf.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W;
    unsafe { ptr::addr_of!((*detail).DevicePath) as *const u16 }
}

/// Finds the PnP `DevInst` matching a disk `DeviceNumber` via SetupAPI `GUID_DEVINTERFACE_DISK`.
pub fn find_disk_devinst(target_disk_number: u32) -> Option<u32> {
    let hdev = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_DISK,
            ptr::null(),
            ptr::null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if hdev == 0 || hdev == -1 {
        return None;
    }

    let mut found = None;
    let mut index = 0u32;
    loop {
        let mut iface: SP_DEVICE_INTERFACE_DATA = unsafe { std::mem::zeroed() };
        iface.cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
        let ok = unsafe {
            SetupDiEnumDeviceInterfaces(
                hdev,
                ptr::null(),
                &GUID_DEVINTERFACE_DISK,
                index,
                &mut iface,
            )
        };
        if ok == 0 {
            break;
        }
        index += 1;

        let Some((mut detail_buf, devinst)) = interface_detail(hdev, &iface) else {
            continue;
        };
        let path_ptr = detail_device_path(&mut detail_buf);
        let dev_raw = unsafe {
            CreateFileW(
                path_ptr,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        let Some(dev_guard) = SafeHandle::from_raw(dev_raw) else {
            continue;
        };

        let mut num: STORAGE_DEVICE_NUMBER = unsafe { std::mem::zeroed() };
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                dev_guard.raw(),
                IOCTL_STORAGE_GET_DEVICE_NUMBER,
                ptr::null(),
                0,
                (&mut num as *mut STORAGE_DEVICE_NUMBER).cast(),
                std::mem::size_of::<STORAGE_DEVICE_NUMBER>() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok != 0 && num.DeviceNumber == target_disk_number {
            found = Some(devinst);
            break;
        }
    }

    unsafe {
        SetupDiDestroyDeviceInfoList(hdev);
    }
    found
}

/// Walks up the PnP device tree to the *nearest* removable node (normally the USB mass-storage
/// device itself). Stopping at the first match matters: hubs, docks and monitor hubs further up
/// are often flagged removable too, and ejecting them would take every device on them offline.
pub fn find_removable_ancestor(disk_devinst: u32) -> u32 {
    let mut current = disk_devinst;
    for _ in 0..8 {
        let mut caps = 0u32;
        let mut len = std::mem::size_of::<u32>() as u32;
        let cr = unsafe {
            CM_Get_DevNode_Registry_PropertyW(
                current,
                CM_DRP_CAPABILITIES,
                ptr::null_mut(),
                (&mut caps as *mut u32).cast(),
                &mut len,
                0,
            )
        };
        if cr == CR_SUCCESS && (caps & CM_DEVCAP_REMOVABLE) != 0 {
            return current;
        }

        let mut parent = 0u32;
        if unsafe { CM_Get_Parent(&mut parent, current, 0) } != CR_SUCCESS {
            break;
        }
        current = parent;
    }
    // No removable node found: target the disk itself rather than anything above it.
    disk_devinst
}

fn get_devnode_id(devinst: u32) -> Option<String> {
    let mut buf = [0u16; 512];
    let cr = unsafe { CM_Get_Device_IDW(devinst, buf.as_mut_ptr(), buf.len() as u32, 0) };
    if cr != CR_SUCCESS {
        return None;
    }
    let s = from_wide_null_terminated(&buf);
    if s.is_empty() { None } else { Some(s) }
}

fn get_devnode_service(devinst: u32) -> Option<String> {
    let mut buf = [0u16; 256];
    let mut len = (buf.len() * 2) as u32;
    let cr = unsafe {
        CM_Get_DevNode_Registry_PropertyW(
            devinst,
            CM_DRP_SERVICE,
            ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
            0,
        )
    };
    if cr != CR_SUCCESS {
        return None;
    }
    let s = from_wide_null_terminated(&buf);
    if s.is_empty() { None } else { Some(s) }
}

fn get_devnode_address(devinst: u32) -> Option<u32> {
    let mut addr = 0u32;
    let mut len = std::mem::size_of::<u32>() as u32;
    let cr = unsafe {
        CM_Get_DevNode_Registry_PropertyW(
            devinst,
            CM_DRP_ADDRESS,
            ptr::null_mut(),
            (&mut addr as *mut u32).cast(),
            &mut len,
            0,
        )
    };
    if cr == CR_SUCCESS && addr > 0 {
        Some(addr)
    } else {
        None
    }
}

/// Which hub driver runs a hub node; `None` when the node is not a USB hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HubDriver {
    /// `usbhub`: the USB 2.0 hub driver, whose legacy speed report is accurate.
    Usb2,
    /// `USBHUB3`: reports SuperSpeed devices as High-Speed in the legacy structure.
    Usb3,
}

/// Decides by driver (or root-hub ID), not by `USB\VID_` prefix: a composite device's parent
/// node also starts with `USB\VID_` but is not a hub.
fn hub_driver(devinst: u32) -> Option<HubDriver> {
    if let Some(service) = get_devnode_service(devinst) {
        let s = service.to_ascii_lowercase();
        if s == "usbhub3" {
            return Some(HubDriver::Usb3);
        }
        if s.starts_with("usbhub") {
            return Some(HubDriver::Usb2);
        }
    }
    let id = get_devnode_id(devinst)?.to_ascii_uppercase();
    if id.starts_with(r"USB\ROOT_HUB30") {
        Some(HubDriver::Usb3)
    } else if id.starts_with(r"USB\ROOT_HUB") {
        Some(HubDriver::Usb2)
    } else {
        None
    }
}

/// USB device node (not a composite interface `&MI_xx` node) attached directly to a hub port.
fn find_usb_port_device(disk_devinst: u32) -> Option<(u32, u32, HubDriver)> {
    let mut current = disk_devinst;
    for _ in 0..10 {
        let mut parent = 0u32;
        if unsafe { CM_Get_Parent(&mut parent, current, 0) } != CR_SUCCESS {
            return None;
        }
        let cur_id = get_devnode_id(current)
            .unwrap_or_default()
            .to_ascii_uppercase();
        if cur_id.starts_with(r"USB\VID_")
            && !cur_id.contains("&MI_")
            && let Some(driver) = hub_driver(parent)
        {
            return Some((current, parent, driver));
        }
        current = parent;
    }
    None
}

fn find_usb_hub_interface_path(hub_instance_id: &str) -> Option<String> {
    let hdev = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_USB_HUB,
            ptr::null(),
            ptr::null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if hdev == 0 || hdev == -1 {
        return None;
    }

    let mut result = None;
    let mut index = 0u32;
    loop {
        let mut iface: SP_DEVICE_INTERFACE_DATA = unsafe { std::mem::zeroed() };
        iface.cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
        if unsafe {
            SetupDiEnumDeviceInterfaces(
                hdev,
                ptr::null(),
                &GUID_DEVINTERFACE_USB_HUB,
                index,
                &mut iface,
            )
        } == 0
        {
            break;
        }
        index += 1;

        let Some((mut detail_buf, devinst)) = interface_detail(hdev, &iface) else {
            continue;
        };
        if let Some(id) = get_devnode_id(devinst)
            && id.eq_ignore_ascii_case(hub_instance_id)
        {
            let path_ptr = detail_device_path(&mut detail_buf);
            let mut len = 0usize;
            while unsafe { *path_ptr.add(len) } != 0 {
                len += 1;
            }
            let slice = unsafe { std::slice::from_raw_parts(path_ptr, len) };
            result = Some(String::from_utf16_lossy(slice));
            break;
        }
    }

    unsafe {
        SetupDiDestroyDeviceInfoList(hdev);
    }
    result
}

fn legacy_speed_label(speed_code: u8) -> (String, Option<u32>) {
    match speed_code {
        3 => (
            "USB 3.0 / 3.2 Gen 1 (5 Gbps SuperSpeed)".to_string(),
            Some(5_000),
        ),
        2 => ("USB 2.0 (480 Mbps High-Speed)".to_string(), Some(480)),
        1 => ("USB 1.1 (12 Mbps Full-Speed)".to_string(), Some(12)),
        0 => ("USB 1.0 (1.5 Mbps Low-Speed)".to_string(), Some(2)),
        _ => ("USB (speed unavailable)".to_string(), None),
    }
}

/// Queries the actual negotiated USB link speed and detects USB 3.x drives running on slow USB 2.0 ports.
fn query_usb_speed_for_disk_number(disk_number: u32) -> Option<UsbSpeedInfo> {
    let disk_devinst = find_disk_devinst(disk_number)?;
    let (usb_node, hub_node, hub_kind) = find_usb_port_device(disk_devinst)?;
    let port_number = get_devnode_address(usb_node)?;
    let hub_id = get_devnode_id(hub_node)?;
    let hub_path = find_usb_hub_interface_path(&hub_id)?;

    let wide_hub = to_wide_null(&hub_path);
    let hub_raw = unsafe {
        CreateFileW(
            wide_hub.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    let hub_handle = SafeHandle::from_raw(hub_raw)?;

    // Query basic negotiated speed via IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX.
    let mut conn_ex: USB_NODE_CONNECTION_INFORMATION_EX = unsafe { std::mem::zeroed() };
    conn_ex.ConnectionIndex = port_number;
    let mut returned = 0u32;
    let ok_ex = unsafe {
        DeviceIoControl(
            hub_handle.raw(),
            IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX,
            (&mut conn_ex as *mut USB_NODE_CONNECTION_INFORMATION_EX).cast(),
            std::mem::size_of::<USB_NODE_CONNECTION_INFORMATION_EX>() as u32,
            (&mut conn_ex as *mut USB_NODE_CONNECTION_INFORMATION_EX).cast(),
            std::mem::size_of::<USB_NODE_CONNECTION_INFORMATION_EX>() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };

    // V2 carries the SuperSpeed / SuperSpeedPlus operating and capability flags.
    let mut conn_v2: USB_NODE_CONNECTION_INFORMATION_EX_V2 = unsafe { std::mem::zeroed() };
    conn_v2.ConnectionIndex = port_number;
    conn_v2.Length = std::mem::size_of::<USB_NODE_CONNECTION_INFORMATION_EX_V2>() as u32;
    // Ask for all USB 1.1 / 2.0 / 3.0 protocol flags (bitmask 0x07).
    conn_v2.SupportedUsbProtocols.ul = 0x07;
    let mut returned_v2 = 0u32;
    let ok_v2 = unsafe {
        DeviceIoControl(
            hub_handle.raw(),
            IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX_V2,
            (&mut conn_v2 as *mut USB_NODE_CONNECTION_INFORMATION_EX_V2).cast(),
            std::mem::size_of::<USB_NODE_CONNECTION_INFORMATION_EX_V2>() as u32,
            (&mut conn_v2 as *mut USB_NODE_CONNECTION_INFORMATION_EX_V2).cast(),
            std::mem::size_of::<USB_NODE_CONNECTION_INFORMATION_EX_V2>() as u32,
            &mut returned_v2,
            ptr::null_mut(),
        )
    } != 0;

    if ok_ex == 0 && !ok_v2 {
        return None;
    }
    let speed_code = (ok_ex != 0).then_some(conn_ex.Speed);

    // USB_NODE_CONNECTION_INFORMATION_EX_V2_FLAGS bit positions from usbioctl.h:
    // bit 0: DeviceIsOperatingAtSuperSpeedOrHigher
    // bit 1: DeviceIsSuperSpeedCapableOrHigher
    // bit 2: DeviceIsOperatingAtSuperSpeedPlusOrHigher
    // bit 3: DeviceIsSuperSpeedPlusCapableOrHigher
    let flags_v2 = if ok_v2 {
        unsafe { conn_v2.Flags.ul }
    } else {
        0
    };
    let op_ss = (flags_v2 & 0x01) != 0;
    let cap_ss = (flags_v2 & 0x02) != 0;
    let op_ssp = (flags_v2 & 0x04) != 0;
    let cap_ssp = (flags_v2 & 0x08) != 0;

    let (negotiated_label, negotiated_mbps, detail) = if ok_v2 {
        let (label, mbps) = if op_ssp {
            // Gen 2x1, Gen 1x2 and Gen 2x2 all set this flag; the lane/rate split needs the
            // SuperSpeedPlus IOCTL, so report the guaranteed minimum instead of guessing.
            (
                "USB 3.2 SuperSpeed+ (10 Gbps or faster)".to_string(),
                Some(10_000),
            )
        } else if op_ss {
            legacy_speed_label(3)
        } else {
            legacy_speed_label(speed_code.unwrap_or(255))
        };
        let detail = if (cap_ss || cap_ssp) && !(op_ss || op_ssp) {
            "Device supports USB 3.x SuperSpeed but is plugged into a slower USB 2.0 port or cable."
        } else if cap_ssp && !op_ssp && op_ss {
            "Device supports 10+ Gbps SuperSpeed+ but is currently operating at 5 Gbps SuperSpeed."
        } else {
            "Operating at expected negotiated port speed."
        };
        (label, mbps, detail.to_string())
    } else {
        match speed_code {
            // Only the USB 2.0 hub driver reports the legacy speed faithfully; USBHUB3 reports
            // SuperSpeed devices as High-Speed there.
            Some(code) if hub_kind == HubDriver::Usb2 || code == 3 => {
                let (label, mbps) = legacy_speed_label(code);
                (label, mbps, "Operating at expected negotiated port speed.".to_string())
            }
            _ => (
                "Unknown (hub returned only legacy speed data)".to_string(),
                None,
                "The USB 3 hub did not return SuperSpeed details; the legacy value can show SuperSpeed devices as USB 2.0, so no speed is guessed.".to_string(),
            ),
        }
    };

    let bottlenecked = ok_v2 && (cap_ss || cap_ssp) && !(op_ss || op_ssp);

    Some(UsbSpeedInfo {
        negotiated_label,
        negotiated_mbps,
        bottlenecked_on_slow_port: bottlenecked,
        usb_port_number: Some(port_number),
        detail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_drive_is_never_ejectable() {
        let critical = system_critical_drives();
        let (windows_drive, _) = critical
            .first()
            .expect("the Windows directory must be found")
            .clone();
        let reason = system_disk_reason(
            &windows_drive,
            query_storage_device_number(&windows_drive),
            removable_node_for_drive(&windows_drive),
        );
        assert!(reason.is_some(), "{windows_drive} must be refused");
    }

    #[test]
    fn multi_slot_card_reader_sharing_removable_node_blocks_all_slots() {
        let critical = vec![(
            "F:".to_string(),
            "active Windows page file",
            Some(2u32),
            Some(0x1234u32),
        )];
        // E: is on a different physical disk (disk 1), yet shares removable PnP node 0x1234
        // with F: (disk 2), which holds a page file.
        let reason = check_system_disk_protection("E:", Some(1), Some(0x1234), &critical);
        assert!(
            reason.is_some(),
            "sibling slot sharing a removable PnP node with a critical volume must be blocked"
        );
        // Unrelated removable device node 0x9999 on disk 3 is unaffected.
        let ok = check_system_disk_protection("G:", Some(3), Some(0x9999), &critical);
        assert!(ok.is_none());
    }
}
