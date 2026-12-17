use std::ptr;

use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
    DeleteObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{CreateIconIndirect, HICON, ICONINFO};

/// Procedurally renders a crisp 32x32 ARGB app icon (rounded cobalt badge with an open latch)
/// so the binary stays self-contained with zero external .ico files.
pub fn create_app_icon() -> HICON {
    create_app_icon_sized(32)
}

/// Same artwork rendered at `size` x `size` pixels, for the window and tray icons at the
/// current monitor DPI instead of a 32 px bitmap stretched by Windows.
pub fn create_app_icon_sized(size: i32) -> HICON {
    let size = size.clamp(16, 256);
    let (width, height) = (size, size);
    // Artwork is designed on a 32-unit grid; map each pixel centre onto it.
    let unit = 32.0 / size as f32;

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            biHeight: -height, // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        },
        bmiColors: [unsafe { std::mem::zeroed() }],
    };

    let mut bits_ptr: *mut std::ffi::c_void = ptr::null_mut();
    let hbm_color = unsafe {
        CreateDIBSection(
            ptr::null_mut(),
            &bmi,
            DIB_RGB_COLORS,
            &mut bits_ptr,
            ptr::null_mut(),
            0,
        )
    };
    if hbm_color.is_null() || bits_ptr.is_null() {
        return ptr::null_mut();
    }

    let pixels =
        unsafe { std::slice::from_raw_parts_mut(bits_ptr as *mut u32, (width * height) as usize) };

    for y in 0..height {
        for x in 0..width {
            let fx = (x as f32 + 0.5) * unit;
            let fy = (y as f32 + 0.5) * unit;
            let px = draw_icon_pixel(fx, fy);
            pixels[(y * width + x) as usize] = px;
        }
    }

    // CreateBitmap with null bits leaves the contents undefined. An all-zero AND mask means
    // "draw the colour bitmap" everywhere; the alpha channel provides the real transparency.
    // Monochrome bitmap rows are padded to 16-bit boundaries.
    let mask_stride = (width as usize).div_ceil(16) * 2;
    let mask_bits = vec![0u8; mask_stride * height as usize];
    let hbm_mask = unsafe { CreateBitmap(width, height, 1, 1, mask_bits.as_ptr().cast()) };
    let ii = ICONINFO {
        fIcon: 1,
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: hbm_mask,
        hbmColor: hbm_color,
    };

    let hicon = unsafe { CreateIconIndirect(&ii) };
    unsafe {
        DeleteObject(hbm_color);
        if !hbm_mask.is_null() {
            DeleteObject(hbm_mask);
        }
    }
    hicon
}

#[inline]
fn bgra(r: u8, g: u8, b: u8, a: u8) -> u32 {
    (b as u32) | ((g as u32) << 8) | ((r as u32) << 16) | ((a as u32) << 24)
}

fn draw_icon_pixel(x: f32, y: f32) -> u32 {
    // Rounded square background (2..30, corner radius 7)
    let min_c = 2.0;
    let max_c = 30.0;
    let r = 7.0;
    let cx = x.clamp(min_c + r, max_c - r);
    let cy = y.clamp(min_c + r, max_c - r);
    let dist_bg = ((x - cx).powi(2) + (y - cy).powi(2)).sqrt() - r;
    if dist_bg > 0.6 {
        return 0;
    }

    let bg_alpha = ((0.6 - dist_bg).clamp(0.0, 1.0) * 255.0) as u8;
    // Smooth cobalt gradient from top-left to bottom-right
    let t = ((x + y) / 64.0).clamp(0.0, 1.0);
    let br = (37.0 + t * 22.0) as u8;
    let bg = (99.0 + t * 40.0) as u8;
    let bb = (235.0 + t * 14.0) as u8;

    // Lock body: rounded rectangle (x: 9..23, y: 15..25.5)
    let in_body = (9.0..=23.0).contains(&x) && (15.0..=25.5).contains(&y);
    // Keyhole dot in center of body
    let kh_dist = ((x - 16.0).powi(2) + (y - 19.6).powi(2)).sqrt();
    let in_keyhole = kh_dist <= 1.8 || ((15.1..=16.9).contains(&x) && (19.6..=22.8).contains(&y));

    // Open shackle arc on top (open on the right side to evoke "unlatch"!)
    let sx = x - 16.0;
    let sy = y - 12.2;
    let sr = (sx * sx + sy * sy).sqrt();
    let in_arc = (3.4..=5.8).contains(&sr) && y <= 12.6 && !(x > 18.0 && y > 10.0);
    let in_left_leg = (10.3..=12.7).contains(&x) && (12.0..=15.5).contains(&y);

    if (in_body && !in_keyhole) || in_arc || in_left_leg {
        return bgra(255, 255, 255, bg_alpha);
    }

    bgra(br, bg, bb, bg_alpha)
}
