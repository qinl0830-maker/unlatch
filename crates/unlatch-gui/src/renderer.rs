use std::ptr;

use windows_sys::Win32::Foundation::{HWND, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, CreateCompatibleBitmap,
    CreateCompatibleDC, CreateFontW, DC_BRUSH, DC_PEN, DEFAULT_CHARSET, DEFAULT_PITCH, DT_CENTER,
    DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DeleteDC, DeleteObject,
    DrawTextW, EndPaint, ExcludeClipRect, FW_BOLD, FW_NORMAL, FW_SEMIBOLD, FillRect,
    GetStockObject, HDC, HFONT, IntersectClipRect, OUT_DEFAULT_PRECIS, PAINTSTRUCT, RoundRect,
    SRCCOPY, SelectClipRgn, SelectObject, SetBkMode, SetDCBrushColor, SetDCPenColor, SetTextColor,
    TRANSPARENT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::GetClientRect;

use unlatch_core::model::{LockEntry, LockKind, VolumeInfo};
use unlatch_core::privilege::to_wide_null;

use crate::state::{ActiveTab, AppState, HitRegion, UiAction};
use crate::theme::Theme;

struct Fonts {
    title: HFONT,
    heading: HFONT,
    body: HFONT,
    body_semi: HFONT,
    small: HFONT,
    mono: HFONT,
}

impl Fonts {
    fn create(dpi: u32) -> Self {
        let make = |pt: i32, weight: i32, face: &str| -> HFONT {
            let height = -((pt * dpi as i32) / 72);
            let face_w = to_wide_null(face);
            unsafe {
                CreateFontW(
                    height,
                    0,
                    0,
                    0,
                    weight,
                    0,
                    0,
                    0,
                    DEFAULT_CHARSET as u32,
                    OUT_DEFAULT_PRECIS as u32,
                    CLIP_DEFAULT_PRECIS as u32,
                    CLEARTYPE_QUALITY as u32,
                    DEFAULT_PITCH as u32,
                    face_w.as_ptr(),
                )
            }
        };
        Self {
            title: make(14, FW_BOLD as i32, "Segoe UI"),
            heading: make(11, FW_SEMIBOLD as i32, "Segoe UI"),
            body: make(10, FW_NORMAL as i32, "Segoe UI"),
            body_semi: make(10, FW_SEMIBOLD as i32, "Segoe UI"),
            small: make(9, FW_NORMAL as i32, "Segoe UI"),
            mono: make(9, FW_NORMAL as i32, "Consolas"),
        }
    }
}

thread_local! {
    /// Fonts for the DPI they were last created at. Painting happens dozens of times a second
    /// on hover and scroll; recreating six GDI fonts each time is wasted work.
    static FONT_CACHE: std::cell::RefCell<Option<(u32, std::rc::Rc<Fonts>)>> =
        const { std::cell::RefCell::new(None) };
}

fn fonts_for(dpi: u32) -> std::rc::Rc<Fonts> {
    FONT_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        match cache.as_ref() {
            Some((cached_dpi, fonts)) if *cached_dpi == dpi => fonts.clone(),
            _ => {
                let fonts = std::rc::Rc::new(Fonts::create(dpi));
                // The previous DPI's fonts are deleted when their last Rc goes away.
                *cache = Some((dpi, fonts.clone()));
                fonts
            }
        }
    })
}

impl Drop for Fonts {
    fn drop(&mut self) {
        unsafe {
            DeleteObject(self.title);
            DeleteObject(self.heading);
            DeleteObject(self.body);
            DeleteObject(self.body_semi);
            DeleteObject(self.small);
            DeleteObject(self.mono);
        }
    }
}

pub fn paint_window(hwnd: HWND, state: &mut AppState) {
    let mut ps: PAINTSTRUCT = unsafe { std::mem::zeroed() };
    let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
    if hdc.is_null() {
        return;
    }

    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    unsafe {
        GetClientRect(hwnd, &mut rc);
    }
    let width = (rc.right - rc.left).max(1);
    let height = (rc.bottom - rc.top).max(1);

    // Double-buffered backbuffer prevents all flicker during hover, scroll, and resize.
    let mem_dc = unsafe { CreateCompatibleDC(hdc) };
    let bmp = unsafe { CreateCompatibleBitmap(hdc, width, height) };
    let old_bmp = unsafe { SelectObject(mem_dc, bmp) };
    unsafe {
        SetBkMode(mem_dc, TRANSPARENT as i32);
    }

    let fonts = fonts_for(state.dpi);
    let fonts = &*fonts;
    state.hits.clear();

    let theme = state.theme;
    fill_rect(mem_dc, 0, 0, width, height, theme.bg);

    let header_h = state.scale(56);
    let footer_h = state.scale(34);
    draw_header(mem_dc, width, header_h, state, fonts);

    match state.tab {
        ActiveTab::Locks => {
            draw_locks_tab(mem_dc, width, header_h, height - footer_h, state, fonts);
        }
        ActiveTab::Drives => {
            draw_drives_tab(mem_dc, width, header_h, height - footer_h, state, fonts);
        }
    }

    draw_status_bar(mem_dc, width, height - footer_h, height, state, fonts);

    unsafe {
        BitBlt(hdc, 0, 0, width, height, mem_dc, 0, 0, SRCCOPY);
        SelectObject(mem_dc, old_bmp);
        DeleteObject(bmp);
        DeleteDC(mem_dc);
        EndPaint(hwnd, &ps);
    }
}

fn draw_header(hdc: HDC, width: i32, header_h: i32, state: &mut AppState, fonts: &Fonts) {
    let t = state.theme;
    let dpi = state.dpi;
    let s = move |v: i32| (v * dpi as i32 + 48) / 96;

    fill_rect(hdc, 0, 0, width, header_h, t.surface);
    fill_rect(hdc, 0, header_h - 1, width, header_h, t.border);

    // Brand badge
    let pad = s(16);
    draw_rounded_box(
        hdc,
        pad,
        s(14),
        pad + s(28),
        s(42),
        s(7),
        t.accent,
        t.accent,
    );
    draw_text(
        hdc,
        "U",
        pad,
        s(14),
        pad + s(28),
        s(42),
        fonts.heading,
        t.on_accent,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
    draw_text(
        hdc,
        "unlatch",
        pad + s(36),
        s(12),
        pad + s(130),
        s(44),
        fonts.title,
        t.text_primary,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );

    // Center-left tabs
    let tab_x = pad + s(128);
    let tab_y = s(12);
    let tab_h = s(32);

    let tab1_w = s(126);
    draw_tab_button(
        hdc,
        tab_x,
        tab_y,
        tab_x + tab1_w,
        tab_y + tab_h,
        "Files & Locks",
        state.tab == ActiveTab::Locks,
        UiAction::SwitchTab(ActiveTab::Locks),
        state,
        fonts,
    );

    let tab2_x = tab_x + tab1_w + s(8);
    let tab2_w = s(146);
    draw_tab_button(
        hdc,
        tab2_x,
        tab_y,
        tab2_x + tab2_w,
        tab_y + tab_h,
        "USB & VHDX Drives",
        state.tab == ActiveTab::Drives,
        UiAction::SwitchTab(ActiveTab::Drives),
        state,
        fonts,
    );

    // Right controls: Tray button + Privilege badge
    let tray_w = s(64);
    let tray_r = width - pad;
    let tray_l = tray_r - tray_w;
    draw_button(
        hdc,
        tray_l,
        s(13),
        tray_r,
        s(43),
        "Tray",
        BtnStyle::Subtle,
        true,
        UiAction::MinimizeToTray,
        state,
        fonts,
    );

    if state.runtime.is_elevated {
        let badge_w = s(76);
        let badge_r = tray_l - s(10);
        let badge_l = badge_r - badge_w;
        draw_rounded_box(hdc, badge_l, s(15), badge_r, s(41), s(13), t.ok_soft, t.ok);
        draw_text(
            hdc,
            "Admin",
            badge_l,
            s(15),
            badge_r,
            s(41),
            fonts.small,
            t.ok,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
    } else {
        let elev_w = s(126);
        let elev_r = tray_l - s(10);
        let elev_l = elev_r - elev_w;
        draw_button(
            hdc,
            elev_l,
            s(13),
            elev_r,
            s(43),
            "Elevate (Admin)",
            BtnStyle::Warning,
            true,
            UiAction::Elevate,
            state,
            fonts,
        );
    }
}

fn draw_locks_tab(
    hdc: HDC,
    width: i32,
    top: i32,
    bottom: i32,
    state: &mut AppState,
    fonts: &Fonts,
) {
    let t = state.theme;
    let dpi = state.dpi;
    let s = move |v: i32| (v * dpi as i32 + 48) / 96;
    let pad = s(16);

    // 1. Target & Drag-Drop Card
    let card_top = top + s(14);
    let card_h = s(98);
    let card_bot = card_top + card_h;
    let has_target = state.target_path.is_some();
    draw_rounded_box(
        hdc,
        pad,
        card_top,
        width - pad,
        card_bot,
        s(10),
        t.surface,
        if has_target {
            t.border
        } else {
            t.border_accent
        },
    );

    let target_label = match &state.target_path {
        Some(p) => p.as_str(),
        None => "Drop any locked file or folder here, or pick one to scan",
    };
    draw_text(
        hdc,
        target_label,
        pad + s(16),
        card_top + s(12),
        width - pad - s(16),
        card_top + s(38),
        if has_target {
            fonts.heading
        } else {
            fonts.body
        },
        if has_target {
            t.text_primary
        } else {
            t.text_secondary
        },
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
    );

    let summary_text = if state.busy {
        state.busy_label.clone()
    } else if let Some(rep) = &state.scan_report {
        format!(
            "{} lock(s) · {} ms · {} handles inspected · {:?}{}",
            rep.locks.len(),
            rep.diagnostics.elapsed_ms,
            rep.diagnostics.nt_handles_inspected,
            rep.target_kind,
            if !rep.diagnostics.is_elevated {
                " · Standard User"
            } else {
                ""
            }
        )
    } else {
        "Supports files, full directories, USB drives, and mounted VHDX exchange volumes.".into()
    };

    draw_text(
        hdc,
        &summary_text,
        pad + s(16),
        card_top + s(36),
        width - pad - s(16),
        card_top + s(56),
        fonts.small,
        t.text_muted,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
    );

    // Card buttons (Pick File, Pick Folder, Rescan)
    let btn_y = card_top + s(58);
    let btn_h = s(30);
    let b3_w = s(84);
    let b3_r = width - pad - s(14);
    let b3_l = b3_r - b3_w;
    draw_button(
        hdc,
        b3_l,
        btn_y,
        b3_r,
        btn_y + btn_h,
        "Rescan",
        BtnStyle::Primary,
        has_target && !state.busy,
        UiAction::RescanTarget,
        state,
        fonts,
    );

    let b2_w = s(96);
    let b2_r = b3_l - s(8);
    let b2_l = b2_r - b2_w;
    draw_button(
        hdc,
        b2_l,
        btn_y,
        b2_r,
        btn_y + btn_h,
        "Pick Folder",
        BtnStyle::Subtle,
        !state.busy,
        UiAction::PickFolder,
        state,
        fonts,
    );

    let b1_w = s(88);
    let b1_r = b2_l - s(8);
    let b1_l = b1_r - b1_w;
    draw_button(
        hdc,
        b1_l,
        btn_y,
        b1_r,
        btn_y + btn_h,
        "Pick File",
        BtnStyle::Subtle,
        !state.busy,
        UiAction::PickFile,
        state,
        fonts,
    );

    // 2. Bottom 4-Tier Action Dock
    let dock_h = s(64);
    let dock_top = bottom - dock_h - s(10);
    let dock_bot = bottom - s(10);
    draw_rounded_box(
        hdc,
        pad,
        dock_top,
        width - pad,
        dock_bot,
        s(10),
        t.surface,
        t.border,
    );

    let has_locks = state
        .scan_report
        .as_ref()
        .is_some_and(|r| !r.locks.is_empty());
    let can_act_locks = has_locks && !state.busy;
    let can_act_target = has_target && !state.busy;
    let can_delete_target = can_act_target && !state.target_is_volume();

    let act_y = dock_top + s(15);
    let act_h = s(34);
    let mut x = pad + s(12);
    let gap = s(8);

    let w1 = s(128);
    draw_button(
        hdc,
        x,
        act_y,
        x + w1,
        act_y + act_h,
        "1. Close Window",
        BtnStyle::Subtle,
        can_act_locks,
        UiAction::Tier1CloseWindows,
        state,
        fonts,
    );
    x += w1 + gap;

    let w2 = s(142);
    draw_button(
        hdc,
        x,
        act_y,
        x + w2,
        act_y + act_h,
        "2. Release Handle",
        BtnStyle::Warning,
        can_act_locks,
        UiAction::Tier2CloseHandles,
        state,
        fonts,
    );
    x += w2 + gap;

    let w3 = s(116);
    draw_button(
        hdc,
        x,
        act_y,
        x + w3,
        act_y + act_h,
        "3. Kill Process",
        BtnStyle::Danger,
        can_act_locks,
        UiAction::Tier3KillProcess,
        state,
        fonts,
    );

    // Right side of dock: Delete Now + Delete on Reboot
    let w5 = s(134);
    let x5_r = width - pad - s(12);
    let x5_l = x5_r - w5;
    draw_button(
        hdc,
        x5_l,
        act_y,
        x5_r,
        act_y + act_h,
        "4. Reboot Delete",
        BtnStyle::Subtle,
        can_delete_target,
        UiAction::DeleteOnReboot,
        state,
        fonts,
    );

    let (w4, del_label) = if has_locks {
        (s(126), "Unlock & Delete")
    } else {
        (s(98), "Delete Now")
    };
    let x4_r = x5_l - gap;
    let x4_l = x4_r - w4;
    draw_button(
        hdc,
        x4_l,
        act_y,
        x4_r,
        act_y + act_h,
        del_label,
        BtnStyle::Primary,
        can_delete_target,
        UiAction::DeleteTarget,
        state,
        fonts,
    );

    // 3. Scrollable Lock List Region
    let list_top = card_bot + s(12);
    let list_bot = dock_top - s(12);
    draw_rounded_box(
        hdc,
        pad,
        list_top,
        width - pad,
        list_bot,
        s(10),
        t.surface_alt,
        t.border,
    );

    // Borrow the list out of the state for the duration of the paint instead of cloning every
    // LockEntry (paths, notes, window titles) on each repaint; it is put back below.
    let locks = state
        .scan_report
        .as_mut()
        .map(|r| std::mem::take(&mut r.locks))
        .unwrap_or_default();
    draw_lock_rows(hdc, width, list_top, list_bot, &locks, state, fonts);
    if let Some(report) = state.scan_report.as_mut() {
        report.locks = locks;
    }
}

fn draw_lock_rows(
    hdc: HDC,
    width: i32,
    list_top: i32,
    list_bot: i32,
    locks: &[LockEntry],
    state: &mut AppState,
    fonts: &Fonts,
) {
    let t = state.theme;
    let dpi = state.dpi;
    let s = move |v: i32| (v * dpi as i32 + 48) / 96;
    let pad = s(16);
    let list_h = (list_bot - list_top).max(1);

    if locks.is_empty() {
        state.max_scroll_locks = 0;
        state.scroll_locks = 0;
        let msg = if state.busy {
            "Scanning system handle table and Restart Manager..."
        } else if state.scan_report.is_some() {
            "No accessible locks detected on this target."
        } else {
            "Drag and drop a locked file or folder anywhere on this window to inspect locks."
        };
        draw_text(
            hdc,
            msg,
            pad + s(20),
            list_top,
            width - pad - s(20),
            list_bot,
            fonts.body,
            t.text_muted,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        return;
    }

    let row_h = s(64);
    let row_gap = s(8);
    let inner_pad = s(10);
    let content_h = inner_pad * 2 + (locks.len() as i32) * (row_h + row_gap) - row_gap;
    state.max_scroll_locks = (content_h - list_h).max(0);
    state.scroll_locks = state.scroll_locks.clamp(0, state.max_scroll_locks);

    unsafe {
        IntersectClipRect(hdc, pad + 1, list_top + 1, width - pad - 1, list_bot - 1);
    }

    let mut cur_y = list_top + inner_pad - state.scroll_locks;
    for (idx, lock) in locks.iter().enumerate() {
        let row_bot = cur_y + row_h;
        if row_bot >= list_top && cur_y <= list_bot {
            let selected = state.selected_lock_idx == Some(idx);
            let hovered = state.hover_action == Some(UiAction::SelectLock(Some(idx)));
            let row_bg = if selected {
                t.surface_selected
            } else if hovered {
                t.surface_hover
            } else {
                t.surface
            };
            let row_border = if selected { t.border_accent } else { t.border };

            let rx_l = pad + inner_pad;
            let rx_r = width - pad - inner_pad;
            draw_rounded_box(hdc, rx_l, cur_y, rx_r, row_bot, s(8), row_bg, row_border);

            // Clickable hit region clipped to visible list box
            state.hits.push(HitRegion {
                left: rx_l,
                top: cur_y.max(list_top),
                right: rx_r,
                bottom: row_bot.min(list_bot),
                action: UiAction::SelectLock(if selected { None } else { Some(idx) }),
                enabled: true,
            });

            // Kind badge
            let (badge_txt, b_bg, b_fg) = match lock.lock_kind {
                LockKind::FileHandle => ("HANDLE", t.accent_soft, t.accent),
                LockKind::LoadedModule => ("DLL/MOD", t.warn_soft, t.warn),
                // Restart Manager reports the process, not a handle; it is not a system lock.
                LockKind::RestartManagerProcess => ("RM", t.warn_soft, t.warn),
                LockKind::KernelOrSystem => ("KERNEL", t.danger_soft, t.danger),
            };
            draw_rounded_box(
                hdc,
                rx_l + s(12),
                cur_y + s(11),
                rx_l + s(76),
                cur_y + s(31),
                s(5),
                b_bg,
                b_fg,
            );
            draw_text(
                hdc,
                badge_txt,
                rx_l + s(12),
                cur_y + s(11),
                rx_l + s(76),
                cur_y + s(31),
                fonts.small,
                b_fg,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );

            // Process title + PID + handle
            let handle_tag = lock
                .handle_value
                .map(|h| format!(" · handle 0x{h:x}"))
                .unwrap_or_default();
            let win_tag = lock
                .window_titles
                .first()
                .map(|w| format!(" · [{w}]"))
                .unwrap_or_default();
            let line1 = format!(
                "{}  (PID {}){}{}",
                lock.process_name, lock.pid, handle_tag, win_tag
            );
            draw_text(
                hdc,
                &line1,
                rx_l + s(86),
                cur_y + s(8),
                rx_r - s(14),
                cur_y + s(32),
                fonts.body_semi,
                t.text_primary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
            );

            let line2 = if let Some(note) = &lock.note {
                format!("{}  |  {}", lock.locked_path, note)
            } else {
                lock.locked_path.clone()
            };
            draw_text(
                hdc,
                &line2,
                rx_l + s(12),
                cur_y + s(36),
                rx_r - s(14),
                cur_y + s(56),
                fonts.mono,
                t.text_secondary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
            );
        }
        cur_y += row_h + row_gap;
    }

    // Subtle scrollbar thumb when overflowing
    if state.max_scroll_locks > 0 {
        draw_scrollbar(
            hdc,
            width - pad - s(6),
            list_top + s(4),
            list_bot - s(4),
            state.scroll_locks,
            state.max_scroll_locks,
            list_h,
            content_h,
            &t,
        );
    }

    unsafe {
        SelectClipRgn(hdc, ptr::null_mut());
    }
}

fn draw_drives_tab(
    hdc: HDC,
    width: i32,
    top: i32,
    bottom: i32,
    state: &mut AppState,
    fonts: &Fonts,
) {
    let t = state.theme;
    let dpi = state.dpi;
    let s = move |v: i32| (v * dpi as i32 + 48) / 96;
    let pad = s(16);

    // Top control strip
    let bar_top = top + s(14);
    let bar_h = s(36);
    draw_text(
        hdc,
        "Mounted USB Drives & VHD/VHDX Virtual Disks",
        pad,
        bar_top,
        width - pad - s(280),
        bar_top + bar_h,
        fonts.heading,
        t.text_primary,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );

    let ref_w = s(112);
    let ref_r = width - pad;
    let ref_l = ref_r - ref_w;
    draw_button(
        hdc,
        ref_l,
        bar_top + s(2),
        ref_r,
        bar_top + s(34),
        "Refresh Drives",
        BtnStyle::Primary,
        !state.busy,
        UiAction::RefreshDrives,
        state,
        fonts,
    );

    let tog_w = s(154);
    let tog_r = ref_l - s(8);
    let tog_l = tog_r - tog_w;
    let tog_label = if state.show_internal_drives {
        "Internal Disks: ON"
    } else {
        "Internal Disks: OFF"
    };
    draw_button(
        hdc,
        tog_l,
        bar_top + s(2),
        tog_r,
        bar_top + s(34),
        tog_label,
        BtnStyle::Subtle,
        !state.busy,
        UiAction::ToggleShowInternal,
        state,
        fonts,
    );

    // Scrollable drive cards container
    let list_top = bar_top + bar_h + s(12);
    let list_bot = bottom - s(12);
    draw_rounded_box(
        hdc,
        pad,
        list_top,
        width - pad,
        list_bot,
        s(10),
        t.surface_alt,
        t.border,
    );

    // Same as the lock list: borrow the drives out for this paint instead of cloning them.
    let drives = std::mem::take(&mut state.drives);
    draw_drive_cards(hdc, width, list_top, list_bot, &drives, state, fonts);
    state.drives = drives;
}

fn draw_drive_cards(
    hdc: HDC,
    width: i32,
    list_top: i32,
    list_bot: i32,
    drives: &[VolumeInfo],
    state: &mut AppState,
    fonts: &Fonts,
) {
    let t = state.theme;
    let dpi = state.dpi;
    let s = move |v: i32| (v * dpi as i32 + 48) / 96;
    let pad = s(16);
    let list_h = (list_bot - list_top).max(1);

    if drives.is_empty() {
        state.max_scroll_drives = 0;
        state.scroll_drives = 0;
        let msg = if state.busy {
            "Inspecting mounted volumes and USB link speeds..."
        } else {
            "No USB drives or mounted VHD/VHDX disks found. Plug in a drive or toggle Internal Disks: ON."
        };
        draw_text(
            hdc,
            msg,
            pad + s(20),
            list_top,
            width - pad - s(20),
            list_bot,
            fonts.body,
            t.text_muted,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        return;
    }

    let card_h = s(86);
    let gap = s(10);
    let inner_pad = s(12);
    let content_h = inner_pad * 2 + (drives.len() as i32) * (card_h + gap) - gap;
    state.max_scroll_drives = (content_h - list_h).max(0);
    state.scroll_drives = state.scroll_drives.clamp(0, state.max_scroll_drives);

    unsafe {
        IntersectClipRect(hdc, pad + 1, list_top + 1, width - pad - 1, list_bot - 1);
    }

    // Buttons inside cards are drawn under a clip region, but hit testing knows nothing about
    // it: remember where the card hits start so they can be clipped to the list box below.
    let first_card_hit = state.hits.len();
    let mut cur_y = list_top + inner_pad - state.scroll_drives;
    for vol in drives {
        let card_bot = cur_y + card_h;
        if card_bot >= list_top && cur_y <= list_bot {
            let cx_l = pad + inner_pad;
            let cx_r = width - pad - inner_pad;
            draw_rounded_box(hdc, cx_l, cur_y, cx_r, card_bot, s(9), t.surface, t.border);

            // Drive letter square badge
            let badge_bg = if vol.ejectable {
                t.accent_soft
            } else {
                t.surface_alt
            };
            let badge_fg = if vol.ejectable {
                t.accent
            } else {
                t.text_secondary
            };
            draw_rounded_box(
                hdc,
                cx_l + s(12),
                cur_y + s(15),
                cx_l + s(64),
                cur_y + s(71),
                s(8),
                badge_bg,
                badge_fg,
            );
            draw_text(
                hdc,
                &vol.drive_letter,
                cx_l + s(12),
                cur_y + s(15),
                cx_l + s(64),
                cur_y + s(71),
                fonts.title,
                badge_fg,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );

            // Right-side card buttons
            let b_eject_w = s(96);
            let b_eject_r = cx_r - s(14);
            let b_eject_l = b_eject_r - b_eject_w;
            let b_y = cur_y + s(27);
            let b_h = s(32);

            if vol.ejectable {
                draw_button(
                    hdc,
                    b_eject_l,
                    b_y,
                    b_eject_r,
                    b_y + b_h,
                    "Safe Eject",
                    BtnStyle::Primary,
                    !state.busy,
                    UiAction::EjectDrive(vol.drive_letter.clone()),
                    state,
                    fonts,
                );
            }

            let b_scan_w = s(96);
            let b_scan_r = if vol.ejectable {
                b_eject_l - s(8)
            } else {
                b_eject_r
            };
            let b_scan_l = b_scan_r - b_scan_w;
            draw_button(
                hdc,
                b_scan_l,
                b_y,
                b_scan_r,
                b_y + b_h,
                "Scan Locks",
                BtnStyle::Subtle,
                !state.busy,
                UiAction::ScanDrive(vol.root_path.clone()),
                state,
                fonts,
            );

            let text_l = cx_l + s(76);
            let text_r = b_scan_l - s(12);

            let label = vol.label.as_deref().unwrap_or("Local Volume");
            let fs = vol.filesystem.as_deref().unwrap_or("?");
            let cap = match (vol.total_bytes, vol.free_bytes) {
                (Some(tot), Some(free)) => format!("{} free / {}", fmt_bytes(free), fmt_bytes(tot)),
                _ => "size unavailable".into(),
            };
            let title_line = format!("{label}  ·  {fs}  ·  {cap}");
            draw_text(
                hdc,
                &title_line,
                text_l,
                cur_y + s(11),
                text_r,
                cur_y + s(35),
                fonts.body_semi,
                t.text_primary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
            );

            let hw = format!(
                "{} {}  ·  {}  ·  {}",
                vol.vendor.as_deref().unwrap_or(""),
                vol.product.as_deref().unwrap_or(""),
                vol.bus_type,
                vol.nt_device_path.as_deref().unwrap_or("-")
            );
            draw_text(
                hdc,
                hw.trim(),
                text_l,
                cur_y + s(35),
                text_r,
                cur_y + s(55),
                fonts.small,
                t.text_secondary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
            );

            if let Some(usb) = &vol.usb_speed {
                let speed_color = if usb.bottlenecked_on_slow_port {
                    t.warn
                } else {
                    t.ok
                };
                let speed_txt = if usb.bottlenecked_on_slow_port {
                    format!(
                        "{}  [Slow Port Warning: plug into a USB 3.x port]",
                        usb.negotiated_label
                    )
                } else {
                    usb.negotiated_label.clone()
                };
                draw_text(
                    hdc,
                    &speed_txt,
                    text_l,
                    cur_y + s(57),
                    text_r,
                    cur_y + s(77),
                    fonts.small,
                    speed_color,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
                );
            } else {
                let sub = if vol.ejectable {
                    "Virtual disk / ejectable volume ready for lock inspection"
                } else {
                    "Internal fixed volume (protected from accidental ejection)"
                };
                draw_text(
                    hdc,
                    sub,
                    text_l,
                    cur_y + s(57),
                    text_r,
                    cur_y + s(77),
                    fonts.small,
                    t.text_muted,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
                );
            }
        }
        cur_y += card_h + gap;
    }

    // A half-scrolled card's invisible Safe Eject button must not catch clicks meant for the
    // Refresh Drives button above the list (or anything below it).
    let card_hits = state.hits.split_off(first_card_hit);
    state
        .hits
        .extend(clip_hits_vertically(card_hits, list_top + 1, list_bot - 1));

    if state.max_scroll_drives > 0 {
        draw_scrollbar(
            hdc,
            width - pad - s(6),
            list_top + s(4),
            list_bot - s(4),
            state.scroll_drives,
            state.max_scroll_drives,
            list_h,
            content_h,
            &t,
        );
    }

    unsafe {
        SelectClipRgn(hdc, ptr::null_mut());
        // Keep clip region clean for status bar
        let _ = ExcludeClipRect(hdc, 0, 0, 0, 0);
    }
}

/// Trims hit regions to `[top, bottom]` and drops those left with no visible area.
fn clip_hits_vertically(hits: Vec<HitRegion>, top: i32, bottom: i32) -> Vec<HitRegion> {
    hits.into_iter()
        .filter_map(|mut h| {
            h.top = h.top.max(top);
            h.bottom = h.bottom.min(bottom);
            (h.top < h.bottom).then_some(h)
        })
        .collect()
}

fn draw_status_bar(hdc: HDC, width: i32, top: i32, bottom: i32, state: &AppState, fonts: &Fonts) {
    let t = state.theme;
    let pad = state.scale(16);
    fill_rect(hdc, 0, top, width, bottom, t.surface);
    fill_rect(hdc, 0, top, width, top + 1, t.border);

    let color = if state.status_is_error {
        t.danger
    } else if state.busy {
        t.accent
    } else {
        t.text_secondary
    };
    draw_text(
        hdc,
        &state.status_line,
        pad,
        top + 1,
        width - pad,
        bottom,
        fonts.small,
        color,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
    );
}

#[derive(Clone, Copy)]
enum BtnStyle {
    Primary,
    Subtle,
    Warning,
    Danger,
}

#[allow(clippy::too_many_arguments)]
fn draw_tab_button(
    hdc: HDC,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    label: &str,
    active: bool,
    action: UiAction,
    state: &mut AppState,
    fonts: &Fonts,
) {
    let t = state.theme;
    let hovered = state.hover_action.as_ref() == Some(&action);
    let bg = if active {
        t.accent_soft
    } else if hovered {
        t.surface_hover
    } else {
        t.surface
    };
    let border = if active { t.accent } else { t.surface };
    let fg = if active { t.accent } else { t.text_secondary };

    draw_rounded_box(hdc, left, top, right, bottom, state.scale(7), bg, border);
    draw_text(
        hdc,
        label,
        left,
        top,
        right,
        bottom,
        if active { fonts.body_semi } else { fonts.body },
        fg,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
    state.hits.push(HitRegion {
        left,
        top,
        right,
        bottom,
        action,
        enabled: true,
    });
}

#[allow(clippy::too_many_arguments)]
fn draw_button(
    hdc: HDC,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    label: &str,
    style: BtnStyle,
    enabled: bool,
    action: UiAction,
    state: &mut AppState,
    fonts: &Fonts,
) {
    let t = state.theme;
    let hovered = enabled && state.hover_action.as_ref() == Some(&action);

    let (bg, border, fg) = if !enabled {
        (t.surface_alt, t.border, t.text_muted)
    } else {
        match style {
            BtnStyle::Primary => (
                if hovered { t.accent_hover } else { t.accent },
                t.accent,
                t.on_accent,
            ),
            BtnStyle::Subtle => (
                if hovered {
                    t.surface_hover
                } else {
                    t.surface_alt
                },
                t.border,
                t.text_primary,
            ),
            BtnStyle::Warning => (
                if hovered { t.warn } else { t.warn_soft },
                t.warn,
                if hovered { t.bg } else { t.warn },
            ),
            BtnStyle::Danger => (
                if hovered { t.danger } else { t.danger_soft },
                t.danger,
                if hovered { t.on_accent } else { t.danger },
            ),
        }
    };

    draw_rounded_box(hdc, left, top, right, bottom, state.scale(7), bg, border);
    draw_text(
        hdc,
        label,
        left + state.scale(6),
        top,
        right - state.scale(6),
        bottom,
        fonts.body_semi,
        fg,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    state.hits.push(HitRegion {
        left,
        top,
        right,
        bottom,
        action,
        enabled,
    });
}

#[allow(clippy::too_many_arguments)]
fn draw_scrollbar(
    hdc: HDC,
    x: i32,
    top: i32,
    bottom: i32,
    scroll: i32,
    max_scroll: i32,
    view_h: i32,
    content_h: i32,
    t: &Theme,
) {
    let track_h = (bottom - top).max(1);
    let thumb_h = ((view_h as f64 / content_h as f64) * track_h as f64)
        .round()
        .clamp(24.0, track_h as f64) as i32;
    let thumb_y = top + ((scroll as f64 / max_scroll as f64) * (track_h - thumb_h) as f64) as i32;
    draw_rounded_box(
        hdc,
        x,
        thumb_y,
        x + 4,
        thumb_y + thumb_h,
        2,
        t.border,
        t.border,
    );
}

fn fill_rect(hdc: HDC, left: i32, top: i32, right: i32, bottom: i32, color: u32) {
    let rc = RECT {
        left,
        top,
        right,
        bottom,
    };
    // The stock DC brush takes its colour from SetDCBrushColor: no GDI object per rectangle.
    unsafe {
        SetDCBrushColor(hdc, color);
        FillRect(hdc, &rc, GetStockObject(DC_BRUSH));
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_rounded_box(
    hdc: HDC,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    radius: i32,
    fill: u32,
    border: u32,
) {
    unsafe {
        let old_b = SelectObject(hdc, GetStockObject(DC_BRUSH));
        let old_p = SelectObject(hdc, GetStockObject(DC_PEN));
        SetDCBrushColor(hdc, fill);
        SetDCPenColor(hdc, border);
        RoundRect(hdc, left, top, right, bottom, radius * 2, radius * 2);
        SelectObject(hdc, old_b);
        SelectObject(hdc, old_p);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_text(
    hdc: HDC,
    text: &str,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    font: HFONT,
    color: u32,
    flags: u32,
) {
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    if wide.is_empty() {
        return;
    }
    let mut rc = RECT {
        left,
        top,
        right,
        bottom,
    };
    unsafe {
        let old_font = SelectObject(hdc, font);
        SetTextColor(hdc, color);
        DrawTextW(
            hdc,
            wide.as_mut_ptr(),
            wide.len() as i32,
            &mut rc,
            flags | DT_NOPREFIX,
        );
        SelectObject(hdc, old_font);
    }
}

fn fmt_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(top: i32, bottom: i32) -> HitRegion {
        HitRegion {
            left: 0,
            top,
            right: 100,
            bottom,
            action: UiAction::RefreshDrives,
            enabled: true,
        }
    }

    #[test]
    fn scrolled_out_buttons_lose_their_hit_area() {
        let clipped =
            clip_hits_vertically(vec![hit(80, 112), hit(10, 40), hit(300, 330)], 100, 200);
        assert_eq!(clipped.len(), 1, "fully hidden buttons must be dropped");
        assert_eq!((clipped[0].top, clipped[0].bottom), (100, 112));
        assert!(
            !clipped[0].contains(50, 95),
            "the part above the list must not be clickable"
        );
    }
}
