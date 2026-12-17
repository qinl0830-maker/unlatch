use std::ptr;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Shell::{
    BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS, BROWSEINFOW, SHBrowseForFolderW,
    SHGetPathFromIDListW, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    IDYES, MB_DEFBUTTON2, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MB_YESNO,
    MessageBoxW, SW_SHOWNORMAL,
};

use unlatch_core::privilege::{from_wide_null_terminated, to_wide_null};

pub fn pick_file(owner: HWND) -> Option<String> {
    let mut file_buf = vec![0u16; 4096];
    let filter = to_wide_null("All Files (*.*)\0*.*\0");
    let title = to_wide_null("Select a locked file to inspect");

    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let path = from_wide_null_terminated(&file_buf);
    if path.is_empty() { None } else { Some(path) }
}

pub fn pick_folder(owner: HWND) -> Option<String> {
    let title = to_wide_null("Select a folder or drive to scan for locks");
    let mut display_buf = [0u16; 260];

    let mut bi: BROWSEINFOW = unsafe { std::mem::zeroed() };
    bi.hwndOwner = owner;
    bi.pszDisplayName = display_buf.as_mut_ptr();
    bi.lpszTitle = title.as_ptr();
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;

    let pidl = unsafe { SHBrowseForFolderW(&bi) };
    if pidl.is_null() {
        return None;
    }

    let mut path_buf = [0u16; 1024];
    let ok = unsafe { SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) };
    unsafe {
        CoTaskMemFree(pidl.cast());
    }
    if ok == 0 {
        return None;
    }
    let path = from_wide_null_terminated(&path_buf);
    if path.is_empty() { None } else { Some(path) }
}

pub fn confirm_warning(owner: HWND, title: &str, message: &str) -> bool {
    let w_title = to_wide_null(title);
    let w_msg = to_wide_null(message);
    let res = unsafe {
        MessageBoxW(
            owner,
            w_msg.as_ptr(),
            w_title.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        )
    };
    res == IDYES
}

pub fn show_info(owner: HWND, title: &str, message: &str) {
    let w_title = to_wide_null(title);
    let w_msg = to_wide_null(message);
    unsafe {
        MessageBoxW(
            owner,
            w_msg.as_ptr(),
            w_title.as_ptr(),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

pub fn show_error(owner: HWND, title: &str, message: &str) {
    let w_title = to_wide_null(title);
    let w_msg = to_wide_null(message);
    unsafe {
        MessageBoxW(
            owner,
            w_msg.as_ptr(),
            w_title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

/// Quotes one argument so `CommandLineToArgvW` (and Rust's argument parser) gives it back
/// unchanged: backslashes before a quote and at the end are doubled, quotes are escaped.
/// Without this, `E:\` became `"E:\"`, which parses as `E:"`.
pub fn quote_windows_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// Relaunches the current unlatch-gui executable elevated via UAC, passing the current target if any.
pub fn relaunch_elevated(owner: HWND, current_target: Option<&str>) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let verb = to_wide_null("runas");
    let exe_w = to_wide_null(&exe.to_string_lossy());
    // `--` ends option parsing in the elevated instance, so no path can become a flag.
    let params_str = current_target.map(|t| format!("-- {}", quote_windows_arg(t)));
    let params_w = params_str.as_deref().map(to_wide_null);

    let res = unsafe {
        ShellExecuteW(
            owner,
            verb.as_ptr(),
            exe_w.as_ptr(),
            params_w.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    (res as isize) > 32
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

    fn parse(cmdline: &str) -> Vec<String> {
        let wide = to_wide_null(cmdline);
        let mut argc = 0i32;
        let argv = unsafe { CommandLineToArgvW(wide.as_ptr(), &mut argc) };
        assert!(!argv.is_null());
        let args = (0..argc as usize)
            .map(|i| unsafe {
                let p = *argv.add(i);
                let mut len = 0;
                while *p.add(len) != 0 {
                    len += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
            })
            .collect();
        unsafe {
            LocalFree(argv.cast());
        }
        args
    }

    #[test]
    fn quoted_arguments_round_trip() {
        for arg in [
            r"E:\",
            r"C:\Program Files\app\",
            r"D:\a b\c.txt",
            r"\\server\share\",
            r#"odd"name"#,
            r"trail\\",
            "-starts-with-dash",
            "",
        ] {
            let cmdline = format!("unlatch-gui.exe -- {}", quote_windows_arg(arg));
            assert_eq!(
                parse(&cmdline),
                vec!["unlatch-gui.exe", "--", arg],
                "{cmdline}"
            );
        }
    }
}
