//! Win32 touches: dark title bar in the theme colors, DPI-change handling,
//! the tray popup's placement and focus, single instance.

use std::sync::OnceLock;
use std::time::Duration;

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM};
use windows::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForMonitor, GetDpiForWindow, MDT_EFFECTIVE_DPI};
use windows::Win32::Graphics::Dwm::{
    DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUNDSMALL, DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITOR_DEFAULTTONULL, MONITOR_DEFAULTTOPRIMARY, MONITORINFO, MonitorFromPoint};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{CreateMutexW, GetCurrentThreadId};
use windows::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumThreadWindows, FindWindowW, GWL_EXSTYLE, GWL_STYLE, GetClassNameW, GetWindowLongW,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_GETDPISCALEDSIZE, GetSystemMetrics, GetWindowLongPtrW, GetWindowRect,
    GetWindowTextW, HWND_TOPMOST, ICON_BIG, ICON_SMALL, SM_CXICON,
    SM_CXSMICON, SW_HIDE, SW_RESTORE, SW_SHOW, SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER, SendMessageW, SetForegroundWindow, SetWindowLongPtrW,
    MINMAXINFO, PostMessageW, RegisterWindowMessageW, SetWindowPos, ShowWindow, WA_INACTIVE, WM_ACTIVATE, WM_DPICHANGED, WM_ENDSESSION,
    WM_GETMINMAXINFO, WM_QUERYENDSESSION, WM_SETICON, WM_STYLECHANGING, STYLESTRUCT, WS_EX_APPWINDOW, WS_EX_TOOLWINDOW, GetClientRect, GetCursorPos,
    SM_CYVIRTUALSCREEN, WM_EXITSIZEMOVE, WM_SETTINGCHANGE, SWP_NOMOVE,
};
use windows::core::{BOOL, PCWSTR, w};

/// The native window behind a Slint window. Slint's handle isn't always
/// available, so fall back to the window with this title on the UI thread.
fn hwnd(window: &slint::Window, title: &str) -> Option<HWND> {
    let handle = window.window_handle();
    if let Ok(h) = handle.window_handle()
        && let RawWindowHandle::Win32(h) = h.as_raw()
    {
        return Some(HWND(h.hwnd.get() as *mut _));
    }
    struct Search<'a> {
        title: &'a str,
        found: HWND,
    }
    unsafe extern "system" fn find(hwnd: HWND, data: LPARAM) -> BOOL {
        let search = unsafe { &mut *(data.0 as *mut Search) };
        let mut buf = [0u16; 128];
        let n = unsafe { GetClassNameW(hwnd, &mut buf) } as usize;
        if String::from_utf16_lossy(&buf[..n]) != "Window Class" {
            return true.into();
        }
        let n = unsafe { GetWindowTextW(hwnd, &mut buf) } as usize;
        if String::from_utf16_lossy(&buf[..n]) == search.title {
            search.found = hwnd;
            return false.into();
        }
        true.into()
    }
    let mut search = Search { title, found: HWND::default() };
    unsafe {
        let _ = EnumThreadWindows(GetCurrentThreadId(), Some(find), LPARAM(&mut search as *mut Search as isize));
    }
    (!search.found.is_invalid()).then_some(search.found)
}

pub const MAIN_TITLE: &str = "Molehill";
pub const MENU_TITLE: &str = "Molehill menu";

/// Runs `f` with the native handle once it exists (shortly after the first show).
pub fn when_ready(window: slint::Weak<impl slint::ComponentHandle + 'static>, title: &'static str, tries: u32, f: fn(HWND)) {
    let Some(ui) = window.upgrade() else { return };
    if let Some(h) = hwnd(ui.window(), title) {
        f(h);
    } else if tries > 0 {
        slint::Timer::single_shot(Duration::from_millis(20), move || when_ready(window, title, tries - 1, f));
    }
}

fn dwm(hwnd: HWND, attr: windows::Win32::Graphics::Dwm::DWMWINDOWATTRIBUTE, value: u32) {
    unsafe {
        let _ = DwmSetWindowAttribute(hwnd, attr, &value as *const u32 as *const _, 4);
    }
}

/// Main window: icon, title bar in the theme colors (COLORREF is 0x00BBGGRR),
/// then to the front.
pub fn style_main(hwnd: HWND) {
    unsafe {
        // Title bar and taskbar icon, in the current state's colour.
        send_icons(hwnd, ICON_TINT.get());
        title_bar(hwnd, DARK.get());
        let _ = SetWindowSubclass(hwnd, Some(main_proc), 1, 0);
        // Close and minimize only, height resizable (the width is fixed by
        // WM_GETMINMAXINFO): winit owns the window styles, so ask it.
        crate::with_app(|app| {
            use slint::winit_030::{WinitWindowAccessor, winit::window::WindowButtons};
            slint::ComponentHandle::window(&app.ui).with_winit_window(|w| {
                w.set_resizable(true);
                w.set_enabled_buttons(WindowButtons::CLOSE | WindowButtons::MINIMIZE);
            });
        });
        place_main_once(hwnd);
        let _ = ShowWindow(hwnd, SW_RESTORE);
        let _ = SetForegroundWindow(hwnd);
    }
}

/// Physical top-left and logical height of the window, as last left.
type Placement = (Option<(i32, i32)>, Option<f64>);

thread_local! {
    // Handed over by the app, so window code never reads its state (the
    // window can be shown while that state is borrowed).
    static DARK: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
    static PLACEMENT: std::cell::Cell<Placement> = const { std::cell::Cell::new((None, None)) };
}

/// The theme the main window's title bar should use.
pub fn set_dark(dark: bool) {
    DARK.set(dark);
}

/// Where the window was left last time (physical top-left, logical height).
pub fn set_saved_placement(pos: Option<(i32, i32)>, height: Option<f64>) {
    PLACEMENT.set((pos, height));
}

/// Title bar and border in the theme's colours (COLORREF is 0x00BBGGRR).
pub fn title_bar(hwnd: HWND, dark: bool) {
    let (caption, border, text) = if dark { (0x001e1616, 0x004d332f, 0x00f5cac0) } else { (0x00e7e2e1, 0x00dac8c4, 0x00bf6037) };
    dwm(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, dark as u32);
    dwm(hwnd, DWMWA_CAPTION_COLOR, caption);
    dwm(hwnd, DWMWA_BORDER_COLOR, border);
    dwm(hwnd, DWMWA_TEXT_COLOR, text);
}

/// The main window's HWND, once it exists.
pub fn main_hwnd(window: &slint::Window) -> Option<HWND> {
    hwnd(window, MAIN_TITLE)
}

/// On the first show: where the user left the window, if that spot is still
/// on a screen, else centred in the work area of the screen under the cursor.
fn place_main_once(hwnd: HWND) {
    static DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if DONE.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let (pos, height) = PLACEMENT.get();
    let height = height.unwrap_or(DEFAULT_HEIGHT).max(MIN_HEIGHT);
    unsafe {
        let monitor_dpi = |m: windows::Win32::Graphics::Gdi::HMONITOR| {
            let (mut x, mut y) = (0u32, 0u32);
            if GetDpiForMonitor(m, MDT_EFFECTIVE_DPI, &mut x, &mut y).is_ok() && x > 0 { x } else { GetDpiForWindow(hwnd) }
        };
        // The saved spot, if the title bar's middle is still on a screen.
        let saved = pos.and_then(|(x, y)| {
            let probe = POINT { x: x + 150, y: y + 12 };
            let m = MonitorFromPoint(probe, MONITOR_DEFAULTTONULL);
            (!m.is_invalid()).then_some((x, y, m))
        });
        let (x, y, dpi) = match saved {
            Some((x, y, m)) => (x, y, monitor_dpi(m)),
            None => {
                // Centred on the screen under the cursor, sized for *its* scale.
                let mut cursor = POINT::default();
                let _ = GetCursorPos(&mut cursor);
                let m = MonitorFromPoint(cursor, MONITOR_DEFAULTTOPRIMARY);
                let dpi = monitor_dpi(m);
                let Some((w, h)) = outer_size(hwnd, dpi, height) else { return };
                let mut info = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
                let work = if GetMonitorInfoW(m, &mut info).as_bool() { info.rcWork } else { RECT { left: 0, top: 0, right: 1920, bottom: 1080 } };
                let h = h.min(work.bottom - work.top);
                (work.left + (work.right - work.left - w) / 2, work.top + (work.bottom - work.top - h) / 2, dpi)
            }
        };
        let Some((w, h)) = outer_size(hwnd, dpi, height) else { return };
        let _ = SetWindowPos(hwnd, None, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
        // Windows doesn't always announce a scale change for a window moved
        // this early, which left the UI laid out for the old scale (content
        // narrower than the window). Settle scale and size explicitly.
        let now = GetDpiForWindow(hwnd);
        crate::with_app(|app| {
            let window = slint::ComponentHandle::window(&app.ui);
            if (window.scale_factor() - now as f32 / 96.0).abs() > 0.01 {
                window.dispatch_event(slint::platform::WindowEvent::ScaleFactorChanged { scale_factor: now as f32 / 96.0 });
            }
        });
        if let Some((w, h)) = outer_size(hwnd, now, height) {
            let _ = SetWindowPos(hwnd, None, 0, 0, w, h, SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOMOVE);
        }
    }
}

/// Tray popup: no taskbar button, small rounded corners, themed border, and
/// it closes itself when it loses focus.
pub fn style_menu(hwnd: HWND) {
    unsafe {
        let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let wanted = tool_window_style(ex as u32) as isize;
        if ex != wanted {
            // Only on the first show: from then on menu_proc keeps the style
            // (winit rewrites it on every show and hide). The taskbar only
            // notices the change across a hide/show, which also wipes the
            // window, and the subclass isn't installed yet, so the hide
            // doesn't close the menu.
            let _ = ShowWindow(hwnd, SW_HIDE);
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, wanted);
            let _ = ShowWindow(hwnd, SW_SHOW);
        }
        dwm(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUNDSMALL.0 as u32);
        dwm(hwnd, DWMWA_BORDER_COLOR, 0x004d332f);
        let _ = SetWindowSubclass(hwnd, Some(menu_proc), 2, 0);
    }
}

/// No taskbar button: a tool window, never an app window.
fn tool_window_style(ex: u32) -> u32 {
    (ex | WS_EX_TOOLWINDOW.0) & !WS_EX_APPWINDOW.0
}

unsafe extern "system" fn menu_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM, _id: usize, _data: usize) -> LRESULT {
    if msg == WM_ACTIVATE && (wp.0 & 0xffff) as u32 == WA_INACTIVE {
        let _ = slint::invoke_from_event_loop(|| crate::with_app(|app| app.hide_menu()));
    }
    if msg == WM_STYLECHANGING && wp.0 as i32 == GWL_EXSTYLE.0 {
        // winit sets its own extended style on every show and hide; keep the
        // menu out of the taskbar without hiding and re-showing it.
        let change = unsafe { &mut *(lp.0 as *mut STYLESTRUCT) };
        change.styleNew = tool_window_style(change.styleNew);
    }
    unsafe { DefSubclassProc(hwnd, msg, wp, lp) }
}

/// Puts the popup next to `cursor` (physical pixels), inside the work area of
/// that monitor, opening away from the taskbar, and gives it focus.
pub fn place_menu(hwnd: HWND, cursor: (i32, i32)) {
    unsafe {
        let mut r = RECT::default();
        let _ = GetWindowRect(hwnd, &mut r);
        let (w, h) = (r.right - r.left, r.bottom - r.top);
        let monitor = MonitorFromPoint(POINT { x: cursor.0, y: cursor.1 }, MONITOR_DEFAULTTONEAREST);
        let mut info = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
        let work = if GetMonitorInfoW(monitor, &mut info).as_bool() { info.rcWork } else { RECT { left: 0, top: 0, right: 1920, bottom: 1080 } };
        let mut x = if cursor.0 + w > work.right { cursor.0 - w } else { cursor.0 };
        let mut y = if cursor.1 + h > work.bottom { cursor.1 - h } else { cursor.1 };
        x = x.clamp(work.left, (work.right - w).max(work.left));
        y = y.clamp(work.top, (work.bottom - h).max(work.top));
        let _ = SetWindowPos(hwnd, Some(HWND_TOPMOST), x, y, 0, 0, SWP_NOSIZE);
        let _ = SetForegroundWindow(hwnd);
    }
}

/// Returns false when another Molehill is already running (and shows it).
pub fn claim_single_instance() -> bool {
    unsafe {
        let mutex = CreateMutexW(None, true, w!("Local\\MolehillApp"));
        if GetLastError() != ERROR_ALREADY_EXISTS {
            // The mutex lives as long as the process.
            std::mem::forget(mutex);
            return true;
        }
        // Showing the window from outside would leave Slint thinking it's
        // still hidden (nothing gets painted); ask the first instance instead.
        if let Ok(hwnd) = FindWindowW(w!("Window Class"), w!("Molehill")) {
            let _ = PostMessageW(Some(hwnd), show_message(), WPARAM(0), LPARAM(0));
        }
        false
    }
}

/// The main window's client width and smallest height, in logical pixels
/// (see ui/app.slint), and its height on first start.
const LOGICAL_WIDTH: f64 = 380.0;
const MIN_HEIGHT: f64 = 420.0;
const DEFAULT_HEIGHT: f64 = 560.0;

/// Sent to the main window by a second Molehill instance: show yourself.
fn show_message() -> u32 {
    static MSG: OnceLock<u32> = OnceLock::new();
    *MSG.get_or_init(|| unsafe { RegisterWindowMessageW(w!("MolehillShow")) })
}

/// The window's client height in logical pixels, right now.
fn logical_height(hwnd: HWND) -> f64 {
    let mut r = RECT::default();
    unsafe {
        let _ = GetClientRect(hwnd, &mut r);
        (r.bottom - r.top) as f64 * 96.0 / GetDpiForWindow(hwnd).max(1) as f64
    }
}

/// Outer window size for the fixed logical width and `height` at `dpi`.
fn outer_size(hwnd: HWND, dpi: u32, height: f64) -> Option<(i32, i32)> {
    let k = dpi as f64 / 96.0;
    let mut rect = RECT { left: 0, top: 0, right: (LOGICAL_WIDTH * k).round() as i32, bottom: (height * k).round() as i32 };
    unsafe {
        let style = WINDOW_STYLE(GetWindowLongW(hwnd, GWL_STYLE) as u32);
        let ex_style = WINDOW_EX_STYLE(GetWindowLongW(hwnd, GWL_EXSTYLE) as u32);
        AdjustWindowRectExForDpi(&mut rect, style, false, ex_style, dpi).ok()?;
    }
    Some((rect.right - rect.left, rect.bottom - rect.top))
}

/// Moves between monitors with different scaling the way Microsoft documents
/// it, instead of winit's way.
///
/// winit's WM_DPICHANGED handler picks its own position (it keeps the cursor
/// ratio, then nudges the window pixel by pixel onto the new monitor). Inside a
/// drag that fights Windows' move loop: the scale flips back and forth, the
/// window grows, sticks on the edge and the cursor jumps. So winit never sees
/// the message: Slint is told the new scale directly, and the window goes
/// exactly where Windows suggests, at the size answered for WM_GETDPISCALEDSIZE.
unsafe extern "system" fn main_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM, _id: usize, _data: usize) -> LRESULT {
    match msg {
        // Keep the logical height across a scale change; width is fixed.
        WM_GETDPISCALEDSIZE => {
            if let Some((w, h)) = outer_size(hwnd, wp.0 as u32, logical_height(hwnd)) {
                unsafe { *(lp.0 as *mut SIZE) = SIZE { cx: w, cy: h } };
                return LRESULT(1);
            }
        }
        // winit keeps min/max limits in pixels of the scale it last saw, and
        // it never sees the scale change below; answer at the window's
        // current scale instead: fixed width, height from MIN_HEIGHT up.
        WM_GETMINMAXINFO => {
            let dpi = unsafe { GetDpiForWindow(hwnd) };
            if let Some((w, h)) = outer_size(hwnd, dpi, MIN_HEIGHT) {
                let info = unsafe { &mut *(lp.0 as *mut MINMAXINFO) };
                info.ptMinTrackSize = POINT { x: w, y: h };
                info.ptMaxTrackSize = POINT { x: w, y: unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(h) };
                return LRESULT(0);
            }
        }
        WM_DPICHANGED => {
            let dpi = (wp.0 & 0xffff) as u32;
            let r = unsafe { *(lp.0 as *const RECT) };
            crate::with_app(|app| {
                let window = slint::ComponentHandle::window(&app.ui);
                window.dispatch_event(slint::platform::WindowEvent::ScaleFactorChanged { scale_factor: dpi as f32 / 96.0 });
            });
            unsafe {
                let _ = SetWindowPos(hwnd, None, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
            }
            return LRESULT(0);
        }
        // The user finished moving or resizing: remember it for next start.
        WM_EXITSIZEMOVE => {
            let mut r = RECT::default();
            unsafe {
                let _ = GetWindowRect(hwnd, &mut r);
            }
            let height = logical_height(hwnd);
            crate::with_app(move |app| app.remember_window((r.left, r.top), height));
        }
        // Windows' light/dark app theme changed.
        WM_SETTINGCHANGE if lp.0 != 0 => {
            let name = unsafe { PCWSTR(lp.0 as *const u16).to_string() }.unwrap_or_default();
            if name == "ImmersiveColorSet" {
                crate::with_app(|app| app.apply_theme());
            }
        }
        // Windows (or the installer, through the Restart Manager) wants us
        // gone; closing the window alone only hides it to the tray.
        WM_QUERYENDSESSION => return LRESULT(1),
        WM_ENDSESSION if wp.0 != 0 => {
            let _ = slint::quit_event_loop();
            return LRESULT(0);
        }
        m if m == show_message() => {
            crate::with_app(|app| app.show());
            return LRESULT(0);
        }
        _ => {}
    }
    unsafe { DefSubclassProc(hwnd, msg, wp, lp) }
}

thread_local! {
    /// The middle arch of the window's icon (title bar, taskbar, Alt+Tab).
    static ICON_TINT: std::cell::Cell<[u8; 3]> = const { std::cell::Cell::new(crate::logo::ACCENT) };
}

/// Recolours the window's icon for the VPN state; cheap when unchanged.
pub fn set_window_icon_tint(window: &slint::Window, tint: [u8; 3]) {
    if ICON_TINT.replace(tint) == tint {
        return;
    }
    if let Some(h) = main_hwnd(window) {
        send_icons(h, tint);
    }
}

fn send_icons(hwnd: HWND, tint: [u8; 3]) {
    use windows::Win32::UI::WindowsAndMessaging::{CreateIcon, DestroyIcon, HICON};
    thread_local! {
        static OLD: std::cell::Cell<[isize; 2]> = const { std::cell::Cell::new([0, 0]) };
    }
    let mut made = [0isize; 2];
    for (n, (kind, metric)) in [(ICON_SMALL, SM_CXSMICON), (ICON_BIG, SM_CXICON)].into_iter().enumerate() {
        let size = unsafe { GetSystemMetrics(metric) }.max(16) as u32;
        let rgba = crate::logo::render_app_icon(size, tint);
        // 32-bit icons carry their alpha in the colour bits (BGRA); the AND
        // mask is then ignored, but must be there.
        let bgra: Vec<u8> = rgba.chunks(4).flat_map(|p| [p[2], p[1], p[0], p[3]]).collect();
        let and_mask = vec![0u8; (size.div_ceil(32) * 4 * size) as usize];
        let Ok(module) = (unsafe { GetModuleHandleW(None) }) else { return };
        if let Ok(icon) = unsafe { CreateIcon(Some(module.into()), size as i32, size as i32, 1, 32, and_mask.as_ptr(), bgra.as_ptr()) } {
            unsafe { SendMessageW(hwnd, WM_SETICON, Some(WPARAM(kind as usize)), Some(LPARAM(icon.0 as isize))) };
            made[n] = icon.0 as isize;
        }
    }
    // Windows doesn't free icons it was handed; free the previous pair.
    for old in OLD.replace(made) {
        if old != 0 {
            let _ = unsafe { DestroyIcon(HICON(old as *mut _)) };
        }
    }
}

/// A small badge on the taskbar button in the state's colour (Windows 11
/// shows the program's own icon on the button, not the window's, so this
/// is the way to show live status there). `None` clears it.
pub fn set_taskbar_badge(window: &slint::Window, badge: Option<([u8; 3], &str)>) {
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows::Win32::UI::Shell::{ITaskbarList3, TaskbarList};
    use windows::Win32::UI::WindowsAndMessaging::{CreateIcon, DestroyIcon};
    thread_local! {
        static TASKBAR: std::cell::OnceCell<Option<ITaskbarList3>> = const { std::cell::OnceCell::new() };
        static LAST: std::cell::Cell<Option<[u8; 3]>> = const { std::cell::Cell::new(None) };
    }
    let key = badge.map(|(c, _)| c);
    let Some(hwnd) = main_hwnd(window) else { return };
    if LAST.get() == key && key.is_some() {
        return;
    }
    TASKBAR.with(|t| {
        let Some(list) = t.get_or_init(|| unsafe {
            let list: Option<ITaskbarList3> = CoCreateInstance(&TaskbarList, None, CLSCTX_INPROC_SERVER).ok();
            list.filter(|l| l.HrInit().is_ok())
        }) else {
            return;
        };
        unsafe {
            match badge {
                None => {
                    let _ = list.SetOverlayIcon(hwnd, windows::Win32::UI::WindowsAndMessaging::HICON::default(), PCWSTR::null());
                }
                Some((tint, label)) => {
                    let size = 16u32;
                    let rgba = crate::logo::render_badge(size, tint);
                    let bgra: Vec<u8> = rgba.chunks(4).flat_map(|p| [p[2], p[1], p[0], p[3]]).collect();
                    let and_mask = vec![0u8; (size.div_ceil(32) * 4 * size) as usize];
                    let Ok(module) = GetModuleHandleW(None) else { return };
                    if let Ok(icon) = CreateIcon(Some(module.into()), size as i32, size as i32, 1, 32, and_mask.as_ptr(), bgra.as_ptr()) {
                        let label: Vec<u16> = label.encode_utf16().chain([0]).collect();
                        let _ = list.SetOverlayIcon(hwnd, icon, PCWSTR(label.as_ptr()));
                        // The taskbar keeps its own copy.
                        let _ = DestroyIcon(icon);
                    }
                }
            }
        }
        LAST.set(key);
    });
}
