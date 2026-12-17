use std::ptr;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Dwm::{
    DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
    DwmSetWindowAttribute,
};
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};

use unlatch_core::privilege::to_wide_null;

/// COLORREF helper using Windows 0x00BBGGRR byte order.
#[inline]
pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub dark: bool,
    pub bg: u32,
    pub surface: u32,
    pub surface_alt: u32,
    pub surface_hover: u32,
    pub surface_selected: u32,
    pub border: u32,
    pub border_accent: u32,
    pub text_primary: u32,
    pub text_secondary: u32,
    pub text_muted: u32,
    pub accent: u32,
    pub accent_hover: u32,
    pub accent_soft: u32,
    pub ok: u32,
    pub ok_soft: u32,
    pub warn: u32,
    pub warn_soft: u32,
    pub danger: u32,
    pub danger_soft: u32,
    pub on_accent: u32,
}

impl Theme {
    pub fn system() -> Self {
        if is_windows_dark_mode() {
            Self::dark_palette()
        } else {
            Self::light_palette()
        }
    }

    pub fn dark_palette() -> Self {
        Self {
            dark: true,
            bg: rgb(18, 21, 28),
            surface: rgb(26, 31, 41),
            surface_alt: rgb(22, 26, 35),
            surface_hover: rgb(35, 42, 56),
            surface_selected: rgb(32, 48, 74),
            border: rgb(46, 54, 70),
            border_accent: rgb(66, 133, 244),
            text_primary: rgb(238, 242, 248),
            text_secondary: rgb(168, 178, 196),
            text_muted: rgb(118, 130, 150),
            accent: rgb(59, 130, 246),
            accent_hover: rgb(37, 99, 235),
            accent_soft: rgb(28, 45, 76),
            ok: rgb(52, 211, 153),
            ok_soft: rgb(20, 56, 46),
            warn: rgb(251, 191, 36),
            warn_soft: rgb(64, 49, 20),
            danger: rgb(248, 113, 113),
            danger_soft: rgb(68, 28, 34),
            on_accent: rgb(255, 255, 255),
        }
    }

    pub fn light_palette() -> Self {
        Self {
            dark: false,
            bg: rgb(244, 246, 250),
            surface: rgb(255, 255, 255),
            surface_alt: rgb(248, 250, 252),
            surface_hover: rgb(237, 242, 249),
            surface_selected: rgb(226, 239, 255),
            border: rgb(216, 223, 234),
            border_accent: rgb(37, 99, 235),
            text_primary: rgb(19, 24, 34),
            text_secondary: rgb(74, 86, 106),
            text_muted: rgb(120, 132, 152),
            accent: rgb(37, 99, 235),
            accent_hover: rgb(29, 78, 216),
            accent_soft: rgb(225, 237, 255),
            ok: rgb(5, 150, 105),
            ok_soft: rgb(218, 246, 236),
            warn: rgb(180, 83, 9),
            warn_soft: rgb(254, 240, 210),
            danger: rgb(220, 38, 38),
            danger_soft: rgb(254, 226, 226),
            on_accent: rgb(255, 255, 255),
        }
    }
}

pub fn is_windows_dark_mode() -> bool {
    let subkey = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let value = to_wide_null("AppsUseLightTheme");
    let mut data: u32 = 1;
    let mut size = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };
    if status == 0 { data == 0 } else { true }
}

pub fn apply_window_chrome(hwnd: HWND, theme: &Theme) {
    let dark_val: i32 = if theme.dark { 1 } else { 0 };
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            (&dark_val as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
        let corner = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            (&corner as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
    }
}
