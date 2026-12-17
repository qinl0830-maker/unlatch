use std::ptr;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{HWND, POINT};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, ChangeWindowMessageFilterEx, CreatePopupMenu, DestroyMenu, GetCursorPos, HICON,
    MF_GRAYED, MF_SEPARATOR, MF_STRING, MSGFLT_ALLOW, PostMessageW, RegisterWindowMessageW,
    SetForegroundWindow, TPM_BOTTOMALIGN, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTALIGN,
    TrackPopupMenu, WM_NULL,
};

use unlatch_core::model::VolumeInfo;
use unlatch_core::privilege::to_wide_null;

use crate::state::WM_APP_TRAY;

const TRAY_UID: u32 = 0x554E_4C54; // "UNLT"
const CMD_OPEN: u32 = 1001;
const CMD_ELEVATE: u32 = 1002;
const CMD_EXIT: u32 = 1003;
const CMD_EJECT_BASE: u32 = 2000;

#[derive(Debug, Clone)]
pub enum TrayCommand {
    OpenWindow,
    Elevate,
    EjectDrive(String),
    Exit,
}

/// Message Explorer broadcasts when the taskbar is (re)created, e.g. after Explorer restarts or
/// when it was not running yet at logon. Every tray icon must be added again when it arrives.
pub fn taskbar_created_message() -> u32 {
    static MSG: OnceLock<u32> = OnceLock::new();
    *MSG.get_or_init(|| {
        let name = to_wide_null("TaskbarCreated");
        unsafe { RegisterWindowMessageW(name.as_ptr()) }
    })
}

pub struct TrayIcon {
    hwnd: HWND,
    hicon: HICON,
    added: bool,
}

impl TrayIcon {
    pub fn add(hwnd: HWND, hicon: HICON) -> Self {
        // An elevated process does not receive the broadcast from medium-integrity Explorer
        // unless it is explicitly allowed through UIPI.
        unsafe {
            ChangeWindowMessageFilterEx(
                hwnd,
                taskbar_created_message(),
                MSGFLT_ALLOW,
                ptr::null_mut(),
            );
        }
        let mut icon = Self {
            hwnd,
            hicon,
            added: false,
        };
        icon.readd();
        icon
    }

    /// (Re-)adds the icon; call again when `taskbar_created_message()` arrives.
    pub fn readd(&mut self) {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_UID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_APP_TRAY;
        nid.hIcon = self.hicon;

        let tip = to_wide_null("unlatch — File Lock & USB Safe Eject");
        let copy_len = tip.len().min(nid.szTip.len());
        nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);

        self.added = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) } != 0;
    }

    /// Swaps the icon (e.g. for one rendered at the current DPI). The caller keeps ownership of
    /// both icons and must not destroy the old one until this returns.
    pub fn set_icon(&mut self, hicon: HICON) {
        self.hicon = hicon;
        if !self.added {
            return;
        }
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_UID;
        nid.uFlags = NIF_ICON;
        nid.hIcon = hicon;
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    /// False when the icon is not in the notification area, so hiding the window would leave
    /// the user no way back to it.
    pub fn is_added(&self) -> bool {
        self.added
    }

    pub fn remove(&mut self) {
        if !self.added {
            return;
        }
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_UID;
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
        self.added = false;
    }
}

impl Drop for TrayIcon {
    fn drop(&mut self) {
        self.remove();
    }
}

pub fn show_tray_menu(
    hwnd: HWND,
    ejectable_drives: &[VolumeInfo],
    is_elevated: bool,
) -> Option<TrayCommand> {
    let menu = unsafe { CreatePopupMenu() };
    if menu.is_null() {
        return None;
    }

    let open_lbl = to_wide_null("Open unlatch");
    unsafe {
        AppendMenuW(menu, MF_STRING, CMD_OPEN as usize, open_lbl.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
    }

    let mut drive_letters: Vec<String> = Vec::new();
    if ejectable_drives.is_empty() {
        let none_lbl = to_wide_null("No USB or VHDX drives mounted");
        unsafe {
            AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, none_lbl.as_ptr());
        }
    } else {
        for (idx, vol) in ejectable_drives.iter().enumerate() {
            let label = vol.label.as_deref().unwrap_or(&vol.bus_type);
            let speed_suffix = vol
                .usb_speed
                .as_ref()
                .map(|s| {
                    if s.bottlenecked_on_slow_port {
                        format!(" · {} [Slow Port!]", s.negotiated_label)
                    } else {
                        format!(" · {}", s.negotiated_label)
                    }
                })
                .unwrap_or_default();
            let text = format!(
                "Safe Eject {} ({}){}",
                vol.drive_letter, label, speed_suffix
            );
            let wide = to_wide_null(&text);
            unsafe {
                AppendMenuW(
                    menu,
                    MF_STRING,
                    (CMD_EJECT_BASE as usize) + idx,
                    wide.as_ptr(),
                );
            }
            drive_letters.push(vol.drive_letter.clone());
        }
    }

    unsafe {
        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
    }

    if !is_elevated {
        let elev_lbl = to_wide_null("Restart as Administrator");
        unsafe {
            AppendMenuW(menu, MF_STRING, CMD_ELEVATE as usize, elev_lbl.as_ptr());
        }
    }

    let exit_lbl = to_wide_null("Exit unlatch");
    unsafe {
        AppendMenuW(menu, MF_STRING, CMD_EXIT as usize, exit_lbl.as_ptr());
    }

    let mut pt = POINT { x: 0, y: 0 };
    unsafe {
        GetCursorPos(&mut pt);
        // Required per Microsoft KB135788 so clicking outside closes the popup menu cleanly.
        SetForegroundWindow(hwnd);
    }

    let cmd = unsafe {
        TrackPopupMenu(
            menu,
            TPM_RIGHTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            hwnd,
            ptr::null(),
        ) as u32
    };

    unsafe {
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
    }

    match cmd {
        0 => None,
        CMD_OPEN => Some(TrayCommand::OpenWindow),
        CMD_ELEVATE => Some(TrayCommand::Elevate),
        CMD_EXIT => Some(TrayCommand::Exit),
        id if id >= CMD_EJECT_BASE => {
            let idx = (id - CMD_EJECT_BASE) as usize;
            drive_letters.get(idx).cloned().map(TrayCommand::EjectDrive)
        }
        _ => None,
    }
}
