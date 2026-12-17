#![windows_subsystem = "windows"]

mod dialogs;
mod icon;
mod renderer;
mod state;
mod theme;
mod tray;

use std::cell::{Cell, RefCell};
use std::panic::AssertUnwindSafe;
use std::ptr;
use std::rc::Rc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::WM_MOUSELEAVE;
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForSystem, GetDpiForWindow,
    GetSystemMetricsForDpi, SetProcessDpiAwarenessContext,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent, VK_ESCAPE, VK_F5,
};
use windows_sys::Win32::UI::Shell::{DragAcceptFiles, DragFinish, DragQueryFileW, HDROP};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, ChangeWindowMessageFilterEx, CreateWindowExW,
    DefWindowProcW, DestroyIcon, DestroyWindow, DispatchMessageW, GWLP_USERDATA, GetMessageW,
    GetWindowLongPtrW, HICON, ICON_BIG, ICON_SMALL, IDC_ARROW, IDC_HAND, LoadCursorW, MINMAXINFO,
    MSG, MSGFLT_ALLOW, PostMessageW, PostQuitMessage, RegisterClassExW, SM_CXICON, SM_CXSMICON,
    SW_HIDE, SW_MINIMIZE, SW_RESTORE, SW_SHOW, SWP_NOACTIVATE, SWP_NOZORDER, SendMessageW,
    SetCursor, SetForegroundWindow, SetWindowLongPtrW, SetWindowPos, ShowWindow, TranslateMessage,
    WM_CLOSE, WM_COPYDATA, WM_CREATE, WM_DESTROY, WM_DPICHANGED, WM_DROPFILES, WM_ERASEBKGND,
    WM_GETMINMAXINFO, WM_KEYDOWN, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL,
    WM_NCDESTROY, WM_PAINT, WM_QUERYENDSESSION, WM_RBUTTONUP, WM_SETICON, WM_SETTINGCHANGE,
    WNDCLASSEXW, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

/// Undocumented companion of WM_DROPFILES that carries the drop data across processes.
const WM_COPYGLOBALDATA: u32 = 0x0049;

use unlatch_core::eject::{EjectOptions, safe_eject_volume};
use unlatch_core::model::{ConfirmedLock, LockEntry, LockKind, UnlockTier};
use unlatch_core::privilege::to_wide_null;
use unlatch_core::safety::{DeletionPlan, plan_deletion};
use unlatch_core::scanner::{ScanOptions, scan_target};
use unlatch_core::unlock::{UnlockOptions, unlock_target};
use unlatch_core::volumes::list_volumes;

use crate::dialogs::{
    confirm_warning, pick_file, pick_folder, relaunch_elevated, show_error, show_info,
};
use crate::icon::{create_app_icon, create_app_icon_sized};
use crate::renderer::paint_window;
use crate::state::{ActiveTab, AppState, UiAction, WM_APP_TRAY, WM_APP_WORKER_DONE, WorkerEvent};
use crate::theme::{Theme, apply_window_chrome};
use crate::tray::{TrayCommand, TrayIcon, show_tray_menu, taskbar_created_message};

struct WindowContext {
    state: AppState,
    tray: Option<TrayIcon>,
    hicon: windows_sys::Win32::UI::WindowsAndMessaging::HICON,
    /// (large, small) icons rendered for the current DPI; replaced on WM_DPICHANGED.
    dpi_icons: Option<(HICON, HICON)>,
    tracking_mouse: bool,
}

/// Window-owned state. GWLP_USERDATA holds one strong reference (taken in WM_CREATE and
/// released in WM_NCDESTROY), and every message keeps its own clone while it runs, so the
/// context outlives any handler that re-enters the message loop (MessageBox, file dialogs,
/// TrackPopupMenu). The RefCell guarantees at most one `&mut WindowContext` at a time:
/// messages that arrive while a handler holds it are deferred instead of aliasing it.
struct Shared {
    ctx: RefCell<WindowContext>,
    deferred_worker: Cell<bool>,
    deferred_close: Cell<bool>,
    deferred_theme: Cell<bool>,
    deferred_paint: Cell<bool>,
    deferred_tray: Cell<bool>,
    deferred_dpi: Cell<u32>,
}

fn main() {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32);
    }

    let mut start_in_tray = false;
    let mut initial_target: Option<String> = None;
    let mut after_separator = false;
    for arg in std::env::args().skip(1) {
        if after_separator {
            // Everything after `--` is a path, even one that starts with '-'.
            if initial_target.is_none() {
                initial_target = Some(arg);
            }
        } else if arg == "--" {
            after_separator = true;
        } else if arg == "--tray" {
            start_in_tray = true;
        } else if !arg.starts_with('-') && initial_target.is_none() {
            initial_target = Some(arg);
        }
    }

    let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
    let hicon = create_app_icon();
    let class_name = to_wide_null("UnlatchMainWindowClass");
    let title = to_wide_null("unlatch — File Lock & USB Safe Eject");

    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: hicon,
        hCursor: unsafe { LoadCursorW(ptr::null_mut(), IDC_ARROW) },
        hbrBackground: ptr::null_mut(),
        lpszMenuName: ptr::null(),
        lpszClassName: class_name.as_ptr(),
        hIconSm: hicon,
    };

    if unsafe { RegisterClassExW(&wc) } == 0 {
        unsafe {
            CoUninitialize();
        }
        return;
    }

    let shared = Rc::new(Shared {
        ctx: RefCell::new(WindowContext {
            state: AppState::new(initial_target.clone()),
            tray: None,
            hicon,
            dpi_icons: None,
            tracking_mouse: false,
        }),
        deferred_worker: Cell::new(false),
        deferred_close: Cell::new(false),
        deferred_theme: Cell::new(false),
        deferred_paint: Cell::new(false),
        deferred_tray: Cell::new(false),
        deferred_dpi: Cell::new(0),
    });
    // The window takes its own strong reference in WM_CREATE; `shared` stays owned here.
    let ctx_ptr = Rc::as_ptr(&shared);

    let style = if start_in_tray {
        WS_OVERLAPPEDWINDOW
    } else {
        WS_OVERLAPPEDWINDOW | WS_VISIBLE
    };

    let sys_dpi = unsafe { GetDpiForSystem() }.max(96);
    let init_w = (900 * sys_dpi as i32 + 48) / 96;
    let init_h = (620 * sys_dpi as i32 + 48) / 96;

    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            init_w,
            init_h,
            ptr::null_mut(),
            ptr::null_mut(),
            hinstance,
            ctx_ptr.cast(),
        )
    };

    if hwnd.is_null() {
        unsafe {
            if !hicon.is_null() {
                DestroyIcon(hicon);
            }
            CoUninitialize();
        }
        return;
    }

    {
        let mut ctx_ref = shared.ctx.borrow_mut();
        let dpi = unsafe { GetDpiForWindow(hwnd) };
        if dpi >= 96 {
            ctx_ref.state.dpi = dpi;
        }
        apply_window_chrome(hwnd, &ctx_ref.state.theme);
        unsafe {
            DragAcceptFiles(hwnd, 1);
            // When elevated, UIPI drops drag-and-drop messages from medium-integrity Explorer
            // unless they are explicitly allowed (WM_COPYGLOBALDATA = 0x0049 carries the data).
            for msg in [WM_DROPFILES, WM_COPYDATA, WM_COPYGLOBALDATA] {
                ChangeWindowMessageFilterEx(hwnd, msg, MSGFLT_ALLOW, ptr::null_mut());
            }
        }
        ctx_ref.tray = Some(TrayIcon::add(hwnd, hicon));
        apply_dpi_icons(hwnd, &mut ctx_ref);
        if !tray_visible(&ctx_ref) {
            // Explorer not ready (early logon) or the tray rejected us: never stay invisible.
            // TaskbarCreated will add the icon later.
            show_and_focus(hwnd);
        }

        // Always preload mounted USB & VHDX volumes in the background for tray & Drives tab.
        spawn_refresh_drives(hwnd, &mut ctx_ref.state, false);
        if let Some(target) = initial_target {
            spawn_scan(hwnd, &mut ctx_ref.state, target);
        }
    }
    flush_deferred(hwnd, &shared);

    let mut msg: MSG = unsafe { std::mem::zeroed() };
    unsafe {
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    join_workers();
    unsafe {
        CoUninitialize();
    }
}

/// Returns a new strong reference to the window's state, keeping it alive for the whole
/// message even if the window is destroyed re-entrantly.
fn shared_from_hwnd(hwnd: HWND) -> Option<Rc<Shared>> {
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const Shared;
    if ptr.is_null() {
        return None;
    }
    // SAFETY: a non-null GWLP_USERDATA always holds the strong reference taken in WM_CREATE;
    // it is released only in WM_NCDESTROY on this same thread, after clearing the slot.
    unsafe {
        Rc::increment_strong_count(ptr);
        Some(Rc::from_raw(ptr))
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let cs = lparam as *const windows_sys::Win32::UI::WindowsAndMessaging::CREATESTRUCTW;
        if !cs.is_null() {
            let ptr = unsafe { (*cs).lpCreateParams } as *const Shared;
            if !ptr.is_null() {
                // SAFETY: main() passes Rc::as_ptr of a live Rc<Shared> that outlives CreateWindowExW.
                unsafe {
                    Rc::increment_strong_count(ptr);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize);
                }
            }
        }
        return 0;
    }

    if msg == WM_NCDESTROY {
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const Shared;
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            if !ptr.is_null() {
                // Drops only the window's reference; handlers still on the stack keep theirs.
                drop(Rc::from_raw(ptr));
            }
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
    }

    let Some(shared) = shared_from_hwnd(hwnd) else {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    };

    let result = match msg {
        WM_CLOSE => {
            on_close(hwnd, &shared);
            0
        }
        WM_DESTROY => {
            on_destroy(&shared);
            return 0;
        }
        WM_DPICHANGED => {
            on_dpi_changed(hwnd, &shared, wparam, lparam);
            0
        }
        // Ask Windows to hold a logoff/shutdown while an unlock, delete or eject is running.
        WM_QUERYENDSESSION => (!destructive_job_running()) as LRESULT,
        _ => match shared.ctx.try_borrow_mut() {
            Ok(mut ctx) => handle_message(hwnd, &mut ctx, msg, wparam, lparam),
            Err(_) => defer_reentrant(hwnd, &shared, msg, wparam, lparam),
        },
    };
    flush_deferred(hwnd, &shared);
    result
}

/// Hides to tray, or destroys the window once an exit was requested. Never destroys the
/// window while another handler holds the state; the close is replayed afterwards instead.
fn on_close(hwnd: HWND, shared: &Shared) {
    let (exiting, has_tray, busy_label) = match shared.ctx.try_borrow() {
        Ok(ctx) => (
            ctx.state.exiting,
            tray_visible(&ctx),
            ctx.state.busy_label.clone(),
        ),
        Err(_) => {
            shared.deferred_close.set(true);
            return;
        }
    };
    if (exiting || !has_tray) && !exit_allowed(hwnd, &busy_label) {
        // A destructive job started after the exit was requested (or there is no tray to
        // hide in): stay open. The borrow above is released, so the dialog may re-enter.
        if let Ok(mut ctx) = shared.ctx.try_borrow_mut() {
            ctx.state.exiting = false;
        }
        return;
    }
    unsafe {
        // Without a tray icon a hidden window could never be brought back, so close = exit.
        if exiting || !has_tray {
            DestroyWindow(hwnd);
        } else {
            ShowWindow(hwnd, SW_HIDE);
        }
    }
}

fn tray_visible(ctx: &WindowContext) -> bool {
    ctx.tray.as_ref().is_some_and(TrayIcon::is_added)
}

/// Hides to the tray when the tray icon exists; otherwise only minimizes, so the window stays
/// reachable from the taskbar.
fn hide_to_tray(hwnd: HWND, ctx: &WindowContext) {
    let cmd = if tray_visible(ctx) {
        SW_HIDE
    } else {
        SW_MINIMIZE
    };
    unsafe {
        ShowWindow(hwnd, cmd);
    }
}

/// Re-adds the tray icon after Explorer restarts; shows the window if that still fails.
fn restore_tray_icon(hwnd: HWND, ctx: &mut WindowContext) {
    if let Some(tray) = ctx.tray.as_mut() {
        tray.readd();
    }
    if !tray_visible(ctx) {
        show_and_focus(hwnd);
    }
}

/// Moving to a monitor with another DPI: adopt the new DPI first, then resize to the rectangle
/// Windows suggests. The state borrow is released before SetWindowPos, so the nested
/// WM_GETMINMAXINFO already sees the new DPI and computes the right minimum size.
fn on_dpi_changed(hwnd: HWND, shared: &Shared, wparam: WPARAM, lparam: LPARAM) {
    let new_dpi = (wparam & 0xFFFF) as u32;
    match shared.ctx.try_borrow_mut() {
        Ok(mut ctx) => {
            if new_dpi >= 96 {
                ctx.state.dpi = new_dpi;
                apply_dpi_icons(hwnd, &mut ctx);
            }
        }
        // A modal loop owns the state; flush_deferred applies the DPI afterwards.
        Err(_) => shared.deferred_dpi.set(new_dpi),
    }
    let suggested = lparam as *const RECT;
    if !suggested.is_null() {
        // SAFETY: for WM_DPICHANGED, lParam points to a RECT owned by the caller.
        let rc = unsafe { *suggested };
        unsafe {
            SetWindowPos(
                hwnd,
                ptr::null_mut(),
                rc.left,
                rc.top,
                rc.right - rc.left,
                rc.bottom - rc.top,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }
    invalidate(hwnd);
}

/// Renders the window (large and small) and tray icons at the current DPI and swaps them in.
fn apply_dpi_icons(hwnd: HWND, ctx: &mut WindowContext) {
    let dpi = ctx.state.dpi.max(96);
    let big_px = unsafe { GetSystemMetricsForDpi(SM_CXICON, dpi) };
    let small_px = unsafe { GetSystemMetricsForDpi(SM_CXSMICON, dpi) };
    let big = create_app_icon_sized(if big_px > 0 { big_px } else { 32 });
    let small = create_app_icon_sized(if small_px > 0 { small_px } else { 16 });
    if big.is_null() || small.is_null() {
        unsafe {
            if !big.is_null() {
                DestroyIcon(big);
            }
            if !small.is_null() {
                DestroyIcon(small);
            }
        }
        return;
    }
    unsafe {
        SendMessageW(hwnd, WM_SETICON, ICON_BIG as WPARAM, big as LPARAM);
        SendMessageW(hwnd, WM_SETICON, ICON_SMALL as WPARAM, small as LPARAM);
    }
    if let Some(tray) = ctx.tray.as_mut() {
        tray.set_icon(small);
    }
    // The old icons are no longer referenced by the window or the tray.
    if let Some((old_big, old_small)) = ctx.dpi_icons.replace((big, small)) {
        unsafe {
            DestroyIcon(old_big);
            DestroyIcon(old_small);
        }
    }
}

fn on_destroy(shared: &Shared) {
    // DestroyWindow is only reached from on_close with no outstanding borrow.
    if let Ok(mut ctx) = shared.ctx.try_borrow_mut() {
        if let Some(mut tray) = ctx.tray.take() {
            tray.remove();
        }
        if let Some((big, small)) = ctx.dpi_icons.take() {
            unsafe {
                DestroyIcon(big);
                DestroyIcon(small);
            }
        }
        if !ctx.hicon.is_null() {
            unsafe {
                DestroyIcon(ctx.hicon);
            }
            ctx.hicon = ptr::null_mut();
        }
    }
    unsafe {
        PostQuitMessage(0);
    }
}

/// Handles a message that arrived while another handler is inside a modal loop and owns the
/// state. Work is recorded and replayed by `flush_deferred`; tray clicks and input are dropped.
fn defer_reentrant(
    hwnd: HWND,
    shared: &Shared,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_APP_WORKER_DONE => {
            shared.deferred_worker.set(true);
            0
        }
        WM_SETTINGCHANGE => {
            shared.deferred_theme.set(true);
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_PAINT => {
            // DefWindowProc validates the region; repaint once the state is free again.
            shared.deferred_paint.set(true);
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_ERASEBKGND => 1,
        WM_DROPFILES => {
            unsafe {
                DragFinish(wparam as HDROP);
            }
            0
        }
        m if m == taskbar_created_message() => {
            shared.deferred_tray.set(true);
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Replays work deferred by `defer_reentrant` once no handler holds the state.
fn flush_deferred(hwnd: HWND, shared: &Shared) {
    {
        let Ok(mut ctx) = shared.ctx.try_borrow_mut() else {
            return;
        };
        let dpi = shared.deferred_dpi.replace(0);
        if dpi >= 96 {
            ctx.state.dpi = dpi;
            apply_dpi_icons(hwnd, &mut ctx);
            shared.deferred_paint.set(true);
        }
        if shared.deferred_theme.replace(false) {
            ctx.state.theme = Theme::system();
            apply_window_chrome(hwnd, &ctx.state.theme);
            shared.deferred_paint.set(true);
        }
        if shared.deferred_tray.replace(false) {
            restore_tray_icon(hwnd, &mut ctx);
        }
    }
    if shared.deferred_paint.replace(false) {
        invalidate(hwnd);
    }
    unsafe {
        if shared.deferred_worker.replace(false) {
            PostMessageW(hwnd, WM_APP_WORKER_DONE, 0, 0);
        }
        if shared.deferred_close.replace(false) {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
    }
}

/// Requests a real exit. The window is destroyed later from WM_CLOSE, never from inside a
/// handler that still holds the state.
fn request_exit(hwnd: HWND, state: &mut AppState) {
    if !exit_allowed(hwnd, &state.busy_label) {
        return;
    }
    state.exiting = true;
    unsafe {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
}

/// False (after telling the user) while an unlock, delete or eject is running.
fn exit_allowed(hwnd: HWND, busy_label: &str) -> bool {
    if !destructive_job_running() {
        return true;
    }
    show_info(
        hwnd,
        "Operation in Progress",
        &format!(
            "unlatch is still working and cannot quit until it finishes:\n\n{busy_label}\n\nQuitting now could leave a partly deleted folder or a drive in an unknown state."
        ),
    );
    false
}

fn handle_message(
    hwnd: HWND,
    ctx: &mut WindowContext,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,

        WM_GETMINMAXINFO => {
            let mmi = lparam as *mut MINMAXINFO;
            if !mmi.is_null() {
                unsafe {
                    (*mmi).ptMinTrackSize.x = ctx.state.scale(780);
                    (*mmi).ptMinTrackSize.y = ctx.state.scale(480);
                }
            }
            0
        }

        WM_PAINT => {
            paint_window(hwnd, &mut ctx.state);
            0
        }

        WM_SETTINGCHANGE => {
            ctx.state.theme = Theme::system();
            apply_window_chrome(hwnd, &ctx.state.theme);
            invalidate(hwnd);
            0
        }

        WM_DROPFILES => {
            let hdrop = wparam as HDROP;
            let len = unsafe { DragQueryFileW(hdrop, 0, ptr::null_mut(), 0) };
            if len > 0 {
                let mut buf = vec![0u16; (len as usize) + 1];
                let copied =
                    unsafe { DragQueryFileW(hdrop, 0, buf.as_mut_ptr(), buf.len() as u32) };
                if copied > 0 && !ctx.state.busy {
                    let dropped = String::from_utf16_lossy(&buf[..copied as usize]);
                    ctx.state.tab = ActiveTab::Locks;
                    ctx.state.target_path = Some(dropped.clone());
                    ctx.state.clear_selection();
                    spawn_scan(hwnd, &mut ctx.state, dropped);
                    invalidate(hwnd);
                }
            }
            unsafe {
                DragFinish(hdrop);
            }
            0
        }

        WM_MOUSEMOVE => {
            if !ctx.tracking_mouse {
                let mut tme = TRACKMOUSEEVENT {
                    cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                unsafe {
                    TrackMouseEvent(&mut tme);
                }
                ctx.tracking_mouse = true;
            }
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let hit = ctx
                .state
                .hits
                .iter()
                .rev()
                .find(|h| h.contains(x, y))
                .cloned();
            let new_hover = hit.as_ref().filter(|h| h.enabled).map(|h| h.action.clone());
            let cursor_id = if new_hover.is_some() {
                IDC_HAND
            } else {
                IDC_ARROW
            };
            unsafe {
                SetCursor(LoadCursorW(ptr::null_mut(), cursor_id));
            }
            if ctx.state.hover_action != new_hover {
                ctx.state.hover_action = new_hover;
                invalidate(hwnd);
            }
            0
        }

        WM_MOUSELEAVE => {
            ctx.tracking_mouse = false;
            if ctx.state.hover_action.is_some() {
                ctx.state.hover_action = None;
                invalidate(hwnd);
            }
            0
        }

        WM_LBUTTONUP => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let action = ctx
                .state
                .hits
                .iter()
                .rev()
                .find(|h| h.enabled && h.contains(x, y))
                .map(|h| h.action.clone());
            if let Some(act) = action {
                handle_ui_action(hwnd, ctx, act);
                invalidate(hwnd);
            }
            0
        }

        WM_MOUSEWHEEL => {
            let delta = ((wparam >> 16) & 0xFFFF) as i16 as i32;
            let step = -(delta / 120) * ctx.state.scale(48);
            match ctx.state.tab {
                ActiveTab::Locks => {
                    ctx.state.scroll_locks =
                        (ctx.state.scroll_locks + step).clamp(0, ctx.state.max_scroll_locks);
                }
                ActiveTab::Drives => {
                    ctx.state.scroll_drives =
                        (ctx.state.scroll_drives + step).clamp(0, ctx.state.max_scroll_drives);
                }
            }
            invalidate(hwnd);
            0
        }

        WM_KEYDOWN => {
            let vk = wparam as u16;
            if vk == VK_ESCAPE {
                hide_to_tray(hwnd, ctx);
            } else if vk == VK_F5 && !ctx.state.busy {
                match ctx.state.tab {
                    ActiveTab::Locks => {
                        if let Some(t) = ctx.state.target_path.clone() {
                            spawn_scan(hwnd, &mut ctx.state, t);
                        }
                    }
                    ActiveTab::Drives => {
                        spawn_refresh_drives(hwnd, &mut ctx.state, true);
                    }
                }
                invalidate(hwnd);
            }
            0
        }

        WM_APP_WORKER_DONE => {
            let events = ctx.state.drain_events();
            for (blocking, ev) in events {
                handle_worker_event(hwnd, &mut ctx.state, blocking, ev);
            }
            invalidate(hwnd);
            0
        }

        WM_APP_TRAY => {
            let tray_msg = (lparam & 0xFFFF) as u32;
            match tray_msg {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                    show_and_focus(hwnd);
                    if !ctx.state.busy {
                        spawn_refresh_drives(hwnd, &mut ctx.state, false);
                    }
                }
                WM_RBUTTONUP => {
                    let ejectable: Vec<_> = list_volumes(false)
                        .into_iter()
                        .filter(|v| v.ejectable)
                        .collect();
                    if let Some(cmd) =
                        show_tray_menu(hwnd, &ejectable, ctx.state.runtime.is_elevated)
                    {
                        match cmd {
                            TrayCommand::OpenWindow => show_and_focus(hwnd),
                            TrayCommand::Elevate => {
                                // Check before relaunching, or two instances would end up running.
                                if exit_allowed(hwnd, &ctx.state.busy_label)
                                    && relaunch_elevated(hwnd, ctx.state.target_path.as_deref())
                                {
                                    request_exit(hwnd, &mut ctx.state);
                                }
                            }
                            TrayCommand::EjectDrive(drive) => {
                                if ctx.state.busy {
                                    show_info(
                                        hwnd,
                                        "unlatch Is Busy",
                                        &format!(
                                            "Wait for the current operation to finish, then eject {drive} again.\n\n{}",
                                            ctx.state.busy_label
                                        ),
                                    );
                                } else {
                                    spawn_eject(hwnd, &mut ctx.state, drive, true);
                                }
                            }
                            TrayCommand::Exit => request_exit(hwnd, &mut ctx.state),
                        }
                    }
                }
                _ => {}
            }
            0
        }

        m if m == taskbar_created_message() => {
            restore_tray_icon(hwnd, ctx);
            0
        }

        // WM_CLOSE / WM_DESTROY / WM_NCDESTROY are handled in wnd_proc without a held borrow.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn handle_ui_action(hwnd: HWND, ctx: &mut WindowContext, action: UiAction) {
    match action {
        UiAction::SwitchTab(tab) => {
            ctx.state.tab = tab;
            if tab == ActiveTab::Drives && !ctx.state.busy {
                spawn_refresh_drives(hwnd, &mut ctx.state, true);
            }
        }
        UiAction::MinimizeToTray => hide_to_tray(hwnd, ctx),
        UiAction::Elevate => {
            if exit_allowed(hwnd, &ctx.state.busy_label)
                && relaunch_elevated(hwnd, ctx.state.target_path.as_deref())
            {
                request_exit(hwnd, &mut ctx.state);
            }
        }
        UiAction::PickFile => {
            if let Some(path) = pick_file(hwnd) {
                ctx.state.target_path = Some(path.clone());
                ctx.state.clear_selection();
                spawn_scan(hwnd, &mut ctx.state, path);
            }
        }
        UiAction::PickFolder => {
            if let Some(path) = pick_folder(hwnd) {
                ctx.state.target_path = Some(path.clone());
                ctx.state.clear_selection();
                spawn_scan(hwnd, &mut ctx.state, path);
            }
        }
        UiAction::RescanTarget => {
            if let Some(target) = ctx.state.target_path.clone() {
                spawn_scan(hwnd, &mut ctx.state, target);
            }
        }
        UiAction::SelectLock(idx) => {
            ctx.state.select_lock(idx);
        }
        UiAction::Tier1CloseWindows => {
            if let Some(target) = ctx.state.target_path.clone() {
                let Some((_entries, confirmed, _single)) =
                    confirmed_action_locks_or_warn(hwnd, &ctx.state)
                else {
                    return;
                };
                spawn_unlock(
                    hwnd,
                    &mut ctx.state,
                    target,
                    UnlockOptions {
                        close_windows: true,
                        confirmed_locks: Some(confirmed),
                        ..Default::default()
                    },
                    "Tier 1: sending WM_CLOSE to locking windows...",
                );
            }
        }
        UiAction::Tier2CloseHandles => {
            if let Some(target) = ctx.state.target_path.clone() {
                let Some((entries, _confirmed, _single)) =
                    confirmed_action_locks_or_warn(hwnd, &ctx.state)
                else {
                    return;
                };
                let closable: Vec<&LockEntry> = entries
                    .iter()
                    .filter(|l| l.lock_kind == LockKind::FileHandle && l.can_attempt_handle_close)
                    .collect();
                if closable.is_empty() {
                    let hidden_object = !ctx.state.runtime.is_elevated
                        && entries.iter().any(|l| {
                            l.lock_kind == LockKind::FileHandle && l.kernel_object.is_none()
                        });
                    if hidden_object {
                        prompt_elevate_for_hidden_handles(hwnd, ctx);
                    } else {
                        show_info(
                            hwnd,
                            "Cannot Release Handles",
                            "None of the selected lock(s) can be released by handle closure (for example, loaded DLLs, kernel locks, or elevated/protected processes).\n\nTry '1. Close Window', '3. Kill Process', click 'Elevate (Admin)', or use '4. Reboot Delete'.",
                        );
                    }
                    return;
                }
                let summary = handle_confirmation_text(&closable);
                if confirm_warning(hwnd, "Confirm Individual Handle Release", &summary) {
                    let confirmed: Vec<ConfirmedLock> =
                        closable.iter().map(|l| ConfirmedLock::of(l)).collect();
                    spawn_unlock(
                        hwnd,
                        &mut ctx.state,
                        target,
                        UnlockOptions {
                            close_handles: true,
                            ack_handle_risk: true,
                            confirmed_locks: Some(confirmed),
                            ..Default::default()
                        },
                        "Tier 2: releasing remote file handles...",
                    );
                }
            }
        }
        UiAction::Tier3KillProcess => {
            if let Some(target) = ctx.state.target_path.clone() {
                let Some((entries, confirmed, is_single)) =
                    confirmed_action_locks_or_warn(hwnd, &ctx.state)
                else {
                    return;
                };
                if !is_single && ctx.state.target_is_volume() {
                    show_error(
                        hwnd,
                        "Select a Process First",
                        "Terminating every process that holds files on a whole drive is blocked.\n\nSelect the locking process in the list, then click Kill Process.",
                    );
                    return;
                }
                let summary = kill_confirmation_text(&entries);
                if confirm_warning(hwnd, "Confirm Process Termination", &summary) {
                    spawn_unlock(
                        hwnd,
                        &mut ctx.state,
                        target,
                        UnlockOptions {
                            terminate_processes: true,
                            confirmed_locks: Some(confirmed),
                            ..Default::default()
                        },
                        "Tier 3: terminating locking process(es)...",
                    );
                }
            }
        }
        UiAction::DeleteTarget => {
            if let Some(target) = ctx.state.target_path.clone() {
                let plan = match plan_deletion(&target) {
                    Ok(p) => p,
                    Err(err) => {
                        show_error(hwnd, "Delete Refused", &err.to_string());
                        return;
                    }
                };
                let locks: Vec<LockEntry> = ctx
                    .state
                    .scan_report
                    .as_ref()
                    .map(|r| r.locks.clone())
                    .unwrap_or_default();

                if locks.is_empty() {
                    let msg = deletion_confirmation_text(&plan, false);
                    if confirm_warning(hwnd, "Confirm Delete", &msg) {
                        spawn_unlock(
                            hwnd,
                            &mut ctx.state,
                            target,
                            UnlockOptions {
                                delete_after_unlock: true,
                                ..Default::default()
                            },
                            "Deleting target...",
                        );
                    }
                    return;
                }

                let closable: Vec<&LockEntry> = locks
                    .iter()
                    .filter(|l| l.lock_kind == LockKind::FileHandle && l.can_attempt_handle_close)
                    .collect();
                let non_closable_count = locks.len() - closable.len();

                if closable.is_empty() {
                    let hidden_object = !ctx.state.runtime.is_elevated
                        && locks.iter().any(|l| {
                            l.lock_kind == LockKind::FileHandle && l.kernel_object.is_none()
                        });
                    if hidden_object {
                        prompt_elevate_for_hidden_handles(hwnd, ctx);
                    } else {
                        show_info(
                            hwnd,
                            "Cannot Unlock Handles Automatically",
                            "Current lock(s) are held by a loaded DLL, the Windows kernel, or an elevated/protected process and cannot be cleared by closing file handles.\n\nTry '1. Close Window', '3. Kill Process', click 'Elevate (Admin)', or use '4. Reboot Delete'.",
                        );
                    }
                    return;
                }

                let handle_lines: Vec<String> = closable
                    .iter()
                    .take(8)
                    .map(|l| {
                        let h = l
                            .handle_value
                            .map(|v| format!("0x{v:x}"))
                            .unwrap_or_else(|| "-".into());
                        format!("  • {} (PID {}) handle {h}", l.process_name, l.pid)
                    })
                    .collect();
                let mut handle_list = handle_lines.join("\n");
                if closable.len() > 8 {
                    handle_list.push_str(&format!("\n  … and {} more", closable.len() - 8));
                }
                let mut msg = format!(
                    "{}\n\nThis target currently has {} lock(s).\nunlatch will release only these confirmed file handle(s):\n{}\n\nNote: releasing handles without killing an app can destabilize or crash it, and unlatch will NOT kill any process automatically.",
                    deletion_confirmation_text(&plan, false),
                    locks.len(),
                    handle_list
                );
                if non_closable_count > 0 {
                    msg.push_str(&format!(
                        "\n\nWarning: {non_closable_count} additional lock(s) cannot be closed via handles, so deletion will be skipped if they remain."
                    ));
                }

                if confirm_warning(hwnd, "Confirm Unlock & Delete", &msg) {
                    let confirmed: Vec<ConfirmedLock> =
                        closable.iter().map(|l| ConfirmedLock::of(l)).collect();
                    spawn_unlock(
                        hwnd,
                        &mut ctx.state,
                        target,
                        UnlockOptions {
                            close_handles: true,
                            ack_handle_risk: true,
                            delete_after_unlock: true,
                            confirmed_locks: Some(confirmed),
                            ..Default::default()
                        },
                        "Releasing handles and deleting target...",
                    );
                }
            }
        }
        UiAction::DeleteOnReboot => {
            if let Some(target) = ctx.state.target_path.clone() {
                if !ctx.state.runtime.is_elevated {
                    show_info(
                        hwnd,
                        "Administrator Required",
                        "Scheduling deletion on next reboot writes to Windows PendingFileRenameOperations and requires Administrator privileges.\n\nClick 'Elevate (Admin)' in the top bar first.",
                    );
                    return;
                }
                let plan = match plan_deletion(&target) {
                    Ok(p) => p,
                    Err(err) => {
                        show_error(hwnd, "Delete Refused", &err.to_string());
                        return;
                    }
                };
                let msg = deletion_confirmation_text(&plan, true);
                if confirm_warning(hwnd, "Confirm Delete on Reboot", &msg) {
                    spawn_unlock(
                        hwnd,
                        &mut ctx.state,
                        target,
                        UnlockOptions {
                            delete_on_reboot: true,
                            ..Default::default()
                        },
                        "Tier 4: scheduling delete on reboot...",
                    );
                }
            }
        }
        UiAction::RefreshDrives => {
            spawn_refresh_drives(hwnd, &mut ctx.state, true);
        }
        UiAction::ToggleShowInternal => {
            ctx.state.show_internal_drives = !ctx.state.show_internal_drives;
            spawn_refresh_drives(hwnd, &mut ctx.state, true);
        }
        UiAction::ScanDrive(root) => {
            ctx.state.tab = ActiveTab::Locks;
            ctx.state.target_path = Some(root.clone());
            ctx.state.clear_selection();
            spawn_scan(hwnd, &mut ctx.state, root);
        }
        UiAction::EjectDrive(drive) => {
            spawn_eject(hwnd, &mut ctx.state, drive, false);
        }
    }
}

/// Exact locks to act on (`(entries, confirmed_identities, is_single_selection)`).
/// Returns `None` after warning the user whenever a previously selected lock disappeared,
/// so an action can never silently fall through to another handle or process.
fn confirmed_action_locks_or_warn(
    hwnd: HWND,
    state: &AppState,
) -> Option<(Vec<LockEntry>, Vec<ConfirmedLock>, bool)> {
    match state.confirmed_action_locks() {
        Ok(res) => Some(res),
        Err(msg) => {
            show_error(hwnd, "Selection Changed", &msg);
            None
        }
    }
}

/// Offers to relaunch elevated when handles cannot be closed because Windows hid their kernel
/// object addresses from a standard-user token.
fn prompt_elevate_for_hidden_handles(hwnd: HWND, ctx: &mut WindowContext) {
    let ok = confirm_warning(
        hwnd,
        "Administrator Required for Safe Handle Release",
        "Windows hides kernel handle object addresses from standard-user apps, so unlatch refuses to close handles without verifying their exact kernel identity.\n\nClick Yes to relaunch unlatch as Administrator on this target, or click No and use '1. Close Window' / '3. Kill Process'.",
    );
    if ok
        && exit_allowed(hwnd, &ctx.state.busy_label)
        && relaunch_elevated(hwnd, ctx.state.target_path.as_deref())
    {
        request_exit(hwnd, &mut ctx.state);
    }
}

fn handle_worker_event(hwnd: HWND, state: &mut AppState, blocking: bool, event: WorkerEvent) {
    // Only the job that produced this event is finished; others may still be running.
    state.end_job(blocking);

    match event {
        WorkerEvent::Scan {
            result: Ok(report),
            preserve_status,
        } => {
            if !preserve_status {
                if let Some(nt_err) = &report.diagnostics.nt_scan_error {
                    state.status_is_error = true;
                    state.status_line = format!(
                        "Incomplete scan of {} ({} lock(s) visible): {nt_err}",
                        report.normalized_dos_path,
                        report.locks.len()
                    );
                } else {
                    state.status_is_error = false;
                    state.status_line = format!(
                        "Scanned {} in {} ms: {} lock(s) found.",
                        report.normalized_dos_path,
                        report.diagnostics.elapsed_ms,
                        report.locks.len()
                    );
                }
            }
            state.scroll_locks = 0;
            // Keeps the selection only if that exact lock (same process instance, handle,
            // kernel object, and path) is still present; never silently widens to all locks.
            state.set_scan_report(report);
        }
        WorkerEvent::Scan {
            result: Err(err),
            preserve_status,
        } => {
            if err.starts_with("target not found:") {
                state.clear_target();
                if !preserve_status {
                    state.status_is_error = false;
                    state.status_line = format!("Target no longer exists: {err}");
                }
            } else if !preserve_status {
                state.status_is_error = true;
                state.status_line = format!("Scan failed: {err}");
            }
        }
        WorkerEvent::Unlock(Ok(report)) => {
            state.status_is_error = false;
            let ok_count = report.actions.iter().filter(|a| a.succeeded).count();
            state.status_line = format!(
                "Unlock complete: {} -> {} lock(s), {} action(s) succeeded, deleted={}, reboot_delete={}.",
                report.initial_lock_count,
                report.remaining_lock_count,
                ok_count,
                report.deleted_immediately,
                report.scheduled_delete_on_reboot
            );
            if let Some(w) = report.warnings.iter().find(|w| {
                w.starts_with("Skipped immediate deletion")
                    || w.starts_with("Immediate deletion failed")
                    || w.starts_with("Confirmed lock(s) are no longer present")
            }) {
                state.status_is_error = true;
                state.status_line.push_str(&format!(" {w}"));
            }
            if let Some(refused) = report.actions.iter().find(|a| {
                matches!(
                    a.tier,
                    UnlockTier::TerminateProcess | UnlockTier::CloseHandles
                ) && !a.succeeded
            }) {
                state.status_is_error = true;
                state.status_line.push_str(&format!(" {}", refused.detail));
            }
            if report.deleted_immediately {
                let deleted_path = report
                    .deletion_target
                    .as_deref()
                    .unwrap_or(&report.target)
                    .to_string();
                let was_link = report.deleted_was_link;
                state.clear_target();
                state.status_is_error = false;
                state.status_line = if was_link {
                    format!("Removed link only (real target untouched): {deleted_path}")
                } else {
                    format!("Deleted: {deleted_path}")
                };
            } else if let Some(target) = state.target_path.clone() {
                let preserve = state.status_is_error || !report.warnings.is_empty();
                spawn_scan_with_status(hwnd, state, target, preserve);
            }
        }
        WorkerEvent::Unlock(Err(err)) => {
            state.status_is_error = true;
            state.status_line = format!("Unlock failed: {err}");
            show_error(hwnd, "Unlock Error", &err);
        }
        WorkerEvent::Drives(drives) => {
            state.status_is_error = false;
            if state.tab == ActiveTab::Drives {
                state.status_line = format!("Found {} mounted volume(s).", drives.len());
            }
            state.drives = drives;
        }
        WorkerEvent::Eject {
            drive,
            from_tray,
            result,
        } => match result {
            Ok(rep) if rep.ejected => {
                state.status_is_error = false;
                state.status_line = format!("{} safely ejected: {}", rep.drive, rep.message);
                spawn_refresh_drives(hwnd, state, false);
                if from_tray {
                    show_info(
                        hwnd,
                        "Safe Eject Complete",
                        &format!("{} was safely ejected.\n{}", rep.drive, rep.message),
                    );
                }
            }
            Ok(rep) => {
                state.status_is_error = true;
                let blocking = rep.remaining_locks.len();
                let blocking_drives = collect_blocking_drives(&rep.remaining_locks);
                let drives_note = if blocking_drives.len() > 1 {
                    format!(" across {}", blocking_drives.join(", "))
                } else if let Some(only) = blocking_drives.first()
                    && !only.eq_ignore_ascii_case(&rep.drive)
                {
                    format!(" on {only}")
                } else {
                    String::new()
                };
                state.status_line = if rep.scan_incomplete {
                    format!(
                        "{} eject aborted (incomplete scan): {}",
                        rep.drive, rep.message
                    )
                } else {
                    format!(
                        "{} could not be ejected ({} blocking lock(s){drives_note}): {}",
                        rep.drive, blocking, rep.message
                    )
                };
                // Jump to the actual blocking volume (may be a sibling partition or slot).
                show_and_focus(hwnd);
                state.tab = ActiveTab::Locks;
                let inspect_drive = blocking_drives
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| drive.trim_end_matches('\\').to_string());
                let root = format!("{inspect_drive}\\");
                state.target_path = Some(root.clone());
                state.clear_selection();
                spawn_scan_with_status(hwnd, state, root, true);
            }
            Err(err) => {
                state.status_is_error = true;
                state.status_line = format!("Eject {drive} failed: {err}");
                if from_tray {
                    show_error(hwnd, "Safe Eject Failed", &err);
                }
            }
        },
    }
}

fn collect_blocking_drives(locks: &[LockEntry]) -> Vec<String> {
    let mut drives = Vec::new();
    for lock in locks {
        let bytes = lock.locked_path.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            let d = format!("{}:", (bytes[0] as char).to_ascii_uppercase());
            if !drives.contains(&d) {
                drives.push(d);
            }
        }
    }
    drives
}

/// Every worker thread started by the GUI, so exit can wait for them instead of tearing the
/// process down underneath a running operation.
static WORKERS: Mutex<Vec<JoinHandle<()>>> = Mutex::new(Vec::new());
/// Workers that change the system (unlock tiers, deletes, ejects). Exit is refused while any
/// is running: killing the process mid-way could leave a half-deleted folder or a drive in an
/// unknown state.
static DESTRUCTIVE_JOBS: AtomicUsize = AtomicUsize::new(0);

struct DestructiveJob;

impl DestructiveJob {
    fn start() -> Self {
        DESTRUCTIVE_JOBS.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for DestructiveJob {
    fn drop(&mut self) {
        DESTRUCTIVE_JOBS.fetch_sub(1, Ordering::SeqCst);
    }
}

fn destructive_job_running() -> bool {
    DESTRUCTIVE_JOBS.load(Ordering::SeqCst) > 0
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".into()
    }
}

/// Runs `job` on a tracked worker thread. A panic inside the job is caught and reported via
/// `on_panic` as a normal failure event, so the busy state always ends and the user sees an
/// error instead of a UI that stays "busy" forever.
fn spawn_worker<F, P>(
    hwnd: HWND,
    state: &AppState,
    blocking: bool,
    destructive: bool,
    job: F,
    on_panic: P,
) where
    F: FnOnce() -> WorkerEvent + Send + 'static,
    P: FnOnce(String) -> WorkerEvent + Send + 'static,
{
    let hwnd_val = hwnd as usize;
    let queue = state.pending_events.clone();
    // Counted before the thread starts, so an exit request right after this sees it.
    let guard = destructive.then(DestructiveJob::start);
    let handle = std::thread::spawn(move || {
        let _guard = guard;
        let event = match std::panic::catch_unwind(AssertUnwindSafe(job)) {
            Ok(event) => event,
            Err(payload) => on_panic(format!(
                "internal error (worker panicked): {}",
                panic_message(payload.as_ref())
            )),
        };
        queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((blocking, event));
        unsafe {
            PostMessageW(hwnd_val as HWND, WM_APP_WORKER_DONE, 0, 0);
        }
    });
    let mut workers = WORKERS.lock().unwrap_or_else(|e| e.into_inner());
    workers.retain(|h| !h.is_finished());
    workers.push(handle);
}

/// Called after the message loop ends: waits for destructive work to finish (it was refused
/// an exit, but a session end can still get here), then briefly for read-only scans.
fn join_workers() {
    let deadline = Instant::now() + Duration::from_secs(60);
    while destructive_job_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let handles = std::mem::take(&mut *WORKERS.lock().unwrap_or_else(|e| e.into_inner()));
    let deadline = Instant::now() + Duration::from_secs(2);
    for handle in handles {
        while !handle.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        if handle.is_finished() {
            let _ = handle.join();
        }
        // A scan still running past the deadline is read-only; process exit ends it safely.
    }
}

fn spawn_scan(hwnd: HWND, state: &mut AppState, target: String) {
    spawn_scan_with_status(hwnd, state, target, false);
}

fn spawn_scan_with_status(hwnd: HWND, state: &mut AppState, target: String, preserve_status: bool) {
    let saved_status = preserve_status.then(|| (state.status_line.clone(), state.status_is_error));
    state.begin_job(format!("Scanning {target}..."));
    if let Some((line, is_err)) = saved_status {
        state.status_line = line;
        state.status_is_error = is_err;
    }
    spawn_worker(
        hwnd,
        state,
        true,
        false,
        move || WorkerEvent::Scan {
            result: scan_target(&target, ScanOptions::default()).map_err(|e| e.to_string()),
            preserve_status,
        },
        move |msg| WorkerEvent::Scan {
            result: Err(msg),
            preserve_status,
        },
    );
}

fn spawn_unlock(
    hwnd: HWND,
    state: &mut AppState,
    target: String,
    opts: UnlockOptions,
    label: &str,
) {
    state.begin_job(label.to_string());
    spawn_worker(
        hwnd,
        state,
        true,
        true,
        move || WorkerEvent::Unlock(unlock_target(&target, &opts).map_err(|e| e.to_string())),
        |msg| WorkerEvent::Unlock(Err(msg)),
    );
}

fn spawn_refresh_drives(hwnd: HWND, state: &mut AppState, mark_busy: bool) {
    let show_all = state.show_internal_drives;
    if mark_busy {
        state.begin_job("Scanning mounted volumes & USB speeds...".into());
    }
    spawn_worker(
        hwnd,
        state,
        mark_busy,
        false,
        move || WorkerEvent::Drives(list_volumes(show_all)),
        |_| WorkerEvent::Drives(Vec::new()),
    );
}

fn spawn_eject(hwnd: HWND, state: &mut AppState, drive: String, from_tray: bool) {
    state.begin_job(format!("Checking locks and safely ejecting {drive}..."));
    let panic_drive = drive.clone();
    spawn_worker(
        hwnd,
        state,
        true,
        true,
        move || {
            let result =
                safe_eject_volume(&drive, &EjectOptions::default()).map_err(|e| e.to_string());
            WorkerEvent::Eject {
                drive,
                from_tray,
                result,
            }
        },
        move |msg| WorkerEvent::Eject {
            drive: panic_drive,
            from_tray,
            result: Err(msg),
        },
    );
}

/// Lists every handle that will be released, so the user confirms exact handle scope.
fn handle_confirmation_text(closable: &[&LockEntry]) -> String {
    const MAX_LINES: usize = 12;
    let lines: Vec<String> = closable
        .iter()
        .take(MAX_LINES)
        .map(|lock| {
            let h = lock
                .handle_value
                .map(|v| format!("0x{v:x}"))
                .unwrap_or_else(|| "-".into());
            format!(
                "  • {} (PID {}) · handle {h} · {}",
                lock.process_name, lock.pid, lock.locked_path
            )
        })
        .collect();
    let total = closable.len();
    let mut body = lines.join("\n");
    if total > MAX_LINES {
        body.push_str(&format!("\n  … and {} more", total - MAX_LINES));
    }
    format!(
        "Release {total} confirmed file handle(s)?\n\n{body}\n\nClosing a file handle inside a live process can destabilize or crash that application. Only these exact handles will be touched. Save unsaved work first. Proceed?"
    )
}

/// Lists every process that would be terminated, so the user confirms names, not just PIDs.
fn kill_confirmation_text(entries: &[LockEntry]) -> String {
    const MAX_LINES: usize = 12;
    let mut seen = std::collections::HashSet::new();
    let mut lines = Vec::new();
    for lock in entries {
        if !seen.insert(lock.pid) {
            continue;
        }
        lines.push(format!(
            "  • {} (PID {})  {}",
            lock.process_name,
            lock.pid,
            lock.exe_path.as_deref().unwrap_or("")
        ));
    }
    let total = lines.len();
    let mut body = lines
        .into_iter()
        .take(MAX_LINES)
        .collect::<Vec<_>>()
        .join("\n");
    if total > MAX_LINES {
        body.push_str(&format!("\n  … and {} more", total - MAX_LINES));
    }
    format!(
        "Terminate {total} process(es)?\n\n{body}\n\nAny unsaved data in them will be lost. Critical Windows processes are always skipped."
    )
}

/// Describes exactly what a delete will remove, including when only a link is removed.
fn deletion_confirmation_text(plan: &DeletionPlan, on_reboot: bool) -> String {
    let when = if on_reboot { "on next reboot" } else { "now" };
    if plan.is_link {
        format!(
            "Remove this link {when}:\n{}\n\nIt points to:\n{}\n\nOnly the link is removed; the target and its contents are NOT deleted.",
            plan.delete_path, plan.resolved_path
        )
    } else {
        let kind = if plan.is_dir {
            "folder and everything inside it"
        } else {
            "file"
        };
        let lock_note = if on_reboot {
            ""
        } else {
            "\n\nDeletion is skipped if any lock still remains."
        };
        format!(
            "Permanently delete this {kind} {when}:\n{}{lock_note}\n\nContinue?",
            plan.delete_path
        )
    }
}

fn show_and_focus(hwnd: HWND) {
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        ShowWindow(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
    }
}

fn invalidate(hwnd: HWND) {
    unsafe {
        windows_sys::Win32::Graphics::Gdi::InvalidateRect(hwnd, ptr::null(), 0);
    }
}
