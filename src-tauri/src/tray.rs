use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::image::Image;
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::window::Color;
use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder, WindowEvent,
};

pub const TRAY_ID: &str = "bypax-tray";
pub const MAIN_WINDOW_LABEL: &str = "main";
pub const TRAY_POPUP_LABEL: &str = "tray-popup";

const MAIN_LOGICAL_W: f64 = 1180.0;
const MAIN_LOGICAL_H: f64 = 760.0;
const MAIN_MIN_W: f64 = 940.0;
const MAIN_MIN_H: f64 = 620.0;

const POPUP_LOGICAL_W: f64 = 304.0;
const POPUP_LOGICAL_H: f64 = 456.0;

// Keep hidden WebViews warm briefly for 0ms reopen on accidental dismiss, then destroy
// them completely so WebKit / WebView2 child processes exit and release physical RAM.
const MAIN_RECLAIM_IDLE_SECS: u64 = 30;
const TRAY_RECLAIM_IDLE_SECS: u64 = 60;
const TRAY_FOCUS_BOUNCE_GUARD_MS: u64 = 220;

// Canonical surface backgrounds from DESIGN.md (prevents white flash on WebView2 / WKWebView dark theme).
const MAIN_BG_LIGHT: Color = Color(0xF6, 0xF7, 0xF9, 0xFF);
const MAIN_BG_DARK: Color = Color(0x0B, 0x11, 0x20, 0xFF);
const POPUP_BG_LIGHT: Color = Color(0xFF, 0xFF, 0xFF, 0xFF);
const POPUP_BG_DARK: Color = Color(0x16, 0x1B, 0x22, 0xFF);

#[cfg(target_os = "macos")]
const TRAY_COLOR_IDLE: &[u8] = include_bytes!("../icons/tray-color-2x.png");
#[cfg(target_os = "macos")]
const TRAY_COLOR_ACTIVE: &[u8] = include_bytes!("../icons/tray-color-2x-active.png");
#[cfg(target_os = "macos")]
const TRAY_COLOR_WARN: &[u8] = include_bytes!("../icons/tray-color-2x-warn.png");

#[cfg(not(target_os = "macos"))]
const TRAY_COLOR_IDLE: &[u8] = include_bytes!("../icons/tray-color.png");
#[cfg(not(target_os = "macos"))]
const TRAY_COLOR_ACTIVE: &[u8] = include_bytes!("../icons/tray-color-active.png");
#[cfg(not(target_os = "macos"))]
const TRAY_COLOR_WARN: &[u8] = include_bytes!("../icons/tray-color-warn.png");

static MAIN_WINDOW_BUSY: AtomicBool = AtomicBool::new(false);
static TRAY_POPUP_BUSY: AtomicBool = AtomicBool::new(false);
static MAIN_RECLAIM_GEN: AtomicU64 = AtomicU64::new(0);
static TRAY_RECLAIM_GEN: AtomicU64 = AtomicU64::new(0);
static LAST_TRAY_SHOWN_MS: AtomicU64 = AtomicU64::new(0);
static LAST_TRAY_ICON_CODE: AtomicU8 = AtomicU8::new(u8::MAX);
static LAST_TRAY_TOOLTIP: OnceLock<Mutex<String>> = OnceLock::new();

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn encode_icon_state(active: bool, warn: bool) -> u8 {
    if warn {
        2
    } else if active {
        1
    } else {
        0
    }
}

pub fn resolve_theme_is_dark(theme: &str) -> bool {
    match theme.trim().to_ascii_lowercase().as_str() {
        "dark" => true,
        "light" => false,
        _ => is_system_app_dark(),
    }
}

#[cfg(target_os = "windows")]
fn read_personalize_dword(value_name: &str) -> Option<u32> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
        REG_VALUE_TYPE,
    };

    let subkey: Vec<u16> =
        "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0"
            .encode_utf16()
            .collect();
    let val_name: Vec<u16> = format!("{}\0", value_name).encode_utf16().collect();

    unsafe {
        let mut hkey = HKEY::default();
        let status = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        );
        if status.is_err() {
            return None;
        }
        let mut data: u32 = 1;
        let mut data_len = std::mem::size_of::<u32>() as u32;
        let mut reg_type = REG_VALUE_TYPE(0);
        let q = RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(&mut data as *mut u32 as *mut u8),
            Some(&mut data_len),
        );
        let _ = RegCloseKey(hkey);
        if q.is_ok() && reg_type == REG_DWORD {
            Some(data)
        } else {
            None
        }
    }
}

#[cfg(target_os = "windows")]
fn is_system_app_dark() -> bool {
    read_personalize_dword("AppsUseLightTheme")
        .map(|v| v == 0)
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn is_system_app_dark() -> bool {
    std::process::Command::new("defaults")
        .args(["read", "-g", "AppleInterfaceStyle"])
        .output()
        .map(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .eq_ignore_ascii_case("Dark")
        })
        .unwrap_or(false)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn is_system_app_dark() -> bool {
    false
}

fn current_saved_theme_and_locale(app: &AppHandle) -> (String, String) {
    app.try_state::<crate::state::AppState>()
        .and_then(|st| st.store.lock().ok().and_then(|s| s.load_settings().ok()))
        .map(|s| (s.theme, s.locale))
        .unwrap_or_else(|| ("system".to_string(), "zh-CN".to_string()))
}

fn resolve_url_theme_param(theme: &str) -> &'static str {
    if resolve_theme_is_dark(theme) {
        "dark"
    } else {
        "light"
    }
}

fn resolve_url_locale_param(locale: &str) -> &'static str {
    if locale.trim().eq_ignore_ascii_case("en") {
        "en"
    } else {
        "zh-CN"
    }
}

pub fn sync_window_background_colors(app: &AppHandle, theme: &str) {
    let is_dark = resolve_theme_is_dark(theme);
    let main_color = if is_dark { MAIN_BG_DARK } else { MAIN_BG_LIGHT };
    let popup_color = if is_dark {
        POPUP_BG_DARK
    } else {
        POPUP_BG_LIGHT
    };
    if let Some(main_win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = main_win.set_background_color(Some(main_color));
    }
    if let Some(popup_win) = app.get_webview_window(TRAY_POPUP_LABEL) {
        let _ = popup_win.set_background_color(Some(popup_color));
    }
}

fn load_tray_icon(active: bool, warn: bool) -> Option<(Image<'static>, bool)> {
    let bytes = if warn {
        TRAY_COLOR_WARN
    } else if active {
        TRAY_COLOR_ACTIVE
    } else {
        TRAY_COLOR_IDLE
    };
    // Always preserve full rainbow colors (icon_as_template = false on macOS).
    Image::from_bytes(bytes).ok().map(|img| (img, false))
}

pub fn has_visible_window(app: &AppHandle) -> bool {
    let main_vis = app
        .get_webview_window(MAIN_WINDOW_LABEL)
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false);
    if main_vis {
        return true;
    }
    app.get_webview_window(TRAY_POPUP_LABEL)
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false)
}

pub fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let (saved_theme, _) = current_saved_theme_and_locale(app);
    sync_window_background_colors(app, &saved_theme);

    // Do NOT pre-create hidden tray-popup at startup; build it lazily on first right-click
    // and reclaim it after idle hide so idle tray operation runs with zero WebKit/WebView2 processes.
    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("Bypax")
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| match event {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } => {
                hide_tray_popup(tray.app_handle());
                toggle_main_window(tray.app_handle());
            }
            TrayIconEvent::Click {
                button: MouseButton::Right,
                button_state: MouseButtonState::Up,
                position,
                ..
            } => {
                toggle_tray_popup(tray.app_handle(), position);
            }
            _ => {}
        });

    if let Some((icon, as_template)) = load_tray_icon(false, false) {
        builder = builder.icon(icon);
        #[cfg(target_os = "macos")]
        {
            builder = builder.icon_as_template(as_template);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = as_template;
        }
        LAST_TRAY_ICON_CODE.store(encode_icon_state(false, false), Ordering::Relaxed);
    } else if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    if let Ok(mut tip_guard) = LAST_TRAY_TOOLTIP
        .get_or_init(|| Mutex::new(String::new()))
        .lock()
    {
        *tip_guard = "Bypax".to_string();
    }

    builder.build(app)?;
    Ok(())
}

/// Computes DPI-aware tray popover anchor coordinates clamped inside monitor `work_area`.
/// Anchors above click on bottom taskbars (Windows) and below click on top menu bars (macOS).
pub fn compute_tray_popup_position(
    click_pos: PhysicalPosition<f64>,
    work_pos: PhysicalPosition<i32>,
    work_w: u32,
    work_h: u32,
    scale: f64,
    logical_w: f64,
    logical_h: f64,
) -> PhysicalPosition<i32> {
    let safe_scale = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let margin = (10.0 * safe_scale).round() as i32;
    let pop_w = (logical_w * safe_scale).round() as i32;
    let pop_h = (logical_h * safe_scale).round() as i32;

    let min_x = work_pos.x + margin;
    let max_x = (work_pos.x + work_w as i32 - pop_w - margin).max(min_x);
    let desired_x = click_pos.x.round() as i32 - pop_w / 2;
    let x = desired_x.clamp(min_x, max_x);

    let min_y = work_pos.y + margin;
    let max_y = (work_pos.y + work_h as i32 - pop_h - margin).max(min_y);
    let mid_y = work_pos.y + (work_h as i32) / 2;
    let desired_y = if (click_pos.y as i32) >= mid_y {
        max_y.min(click_pos.y.round() as i32 - pop_h - margin)
    } else {
        min_y.max(click_pos.y.round() as i32 + margin)
    };
    let y = desired_y.clamp(min_y, max_y);
    PhysicalPosition::new(x, y)
}

fn position_tray_popup(app: &AppHandle, popup: &WebviewWindow, click_pos: PhysicalPosition<f64>) {
    let monitor = app
        .available_monitors()
        .ok()
        .and_then(|list| {
            list.into_iter().find(|m| {
                let pos = m.position();
                let size = m.size();
                click_pos.x >= pos.x as f64
                    && click_pos.x <= (pos.x + size.width as i32) as f64
                    && click_pos.y >= pos.y as f64
                    && click_pos.y <= (pos.y + size.height as i32) as f64
            })
        })
        .or_else(|| popup.current_monitor().ok().flatten())
        .or_else(|| app.primary_monitor().ok().flatten());

    if let Some(mon) = monitor {
        let work = mon.work_area();
        let pos = compute_tray_popup_position(
            click_pos,
            work.position,
            work.size.width,
            work.size.height,
            mon.scale_factor(),
            POPUP_LOGICAL_W,
            POPUP_LOGICAL_H,
        );
        let _ = popup.set_position(pos);
    }
}

fn build_main_window(app: &AppHandle, visible: bool) -> tauri::Result<WebviewWindow> {
    if let Some(existing) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        return Ok(existing);
    }
    let (saved_theme, saved_locale) = current_saved_theme_and_locale(app);
    let is_dark = resolve_theme_is_dark(&saved_theme);
    let main_bg = if is_dark { MAIN_BG_DARK } else { MAIN_BG_LIGHT };
    let url = format!(
        "index.html?theme={}&lang={}",
        resolve_url_theme_param(&saved_theme),
        resolve_url_locale_param(&saved_locale)
    );

    let win = WebviewWindowBuilder::new(app, MAIN_WINDOW_LABEL, WebviewUrl::App(url.into()))
        .title("Bypax")
        .inner_size(MAIN_LOGICAL_W, MAIN_LOGICAL_H)
        .min_inner_size(MAIN_MIN_W, MAIN_MIN_H)
        .center()
        .decorations(false)
        .transparent(false)
        .shadow(true)
        .background_color(main_bg)
        .visible(visible)
        .build()?;

    Ok(win)
}

/// Synchronously ensures the main window during app `setup()` (before entering steady-state event loop).
pub fn ensure_main_window_on_startup(app: &AppHandle, visible: bool) {
    MAIN_RECLAIM_GEN.fetch_add(1, Ordering::SeqCst);
    if let Ok(win) = build_main_window(app, visible) {
        if visible {
            let _ = win.show();
            let _ = win.set_focus();
        }
    }
}

fn build_tray_popup(app: &AppHandle) -> tauri::Result<WebviewWindow> {
    if let Some(existing) = app.get_webview_window(TRAY_POPUP_LABEL) {
        return Ok(existing);
    }
    let (saved_theme, saved_locale) = current_saved_theme_and_locale(app);
    let is_dark = resolve_theme_is_dark(&saved_theme);
    let popup_bg = if is_dark {
        POPUP_BG_DARK
    } else {
        POPUP_BG_LIGHT
    };
    let url = format!(
        "tray.html?theme={}&lang={}",
        resolve_url_theme_param(&saved_theme),
        resolve_url_locale_param(&saved_locale)
    );

    let popup = WebviewWindowBuilder::new(app, TRAY_POPUP_LABEL, WebviewUrl::App(url.into()))
        .title("Bypax Tray")
        .inner_size(POPUP_LOGICAL_W, POPUP_LOGICAL_H)
        .background_color(popup_bg)
        .resizable(false)
        .decorations(false)
        .shadow(true)
        .always_on_top(true)
        .skip_taskbar(true)
        .visible(false)
        .build()?;

    let handle = app.clone();
    popup.on_window_event(move |event| match event {
        WindowEvent::Focused(false) => {
            let shown_at = LAST_TRAY_SHOWN_MS.load(Ordering::Relaxed);
            if now_epoch_ms().saturating_sub(shown_at) < TRAY_FOCUS_BOUNCE_GUARD_MS {
                return;
            }
            hide_tray_popup(&handle);
        }
        WindowEvent::CloseRequested { api, .. } => {
            api.prevent_close();
            hide_tray_popup(&handle);
        }
        _ => {}
    });

    Ok(popup)
}

fn schedule_window_reclaim(
    app: AppHandle,
    label: &'static str,
    gen_counter: &'static AtomicU64,
    expected_gen: u64,
    idle_secs: u64,
) {
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(idle_secs)).await;
        if gen_counter.load(Ordering::SeqCst) != expected_gen {
            return;
        }
        if let Some(state) = app.try_state::<crate::state::AppState>() {
            if state.is_shutting_down() {
                return;
            }
        }
        if let Some(win) = app.get_webview_window(label) {
            if !win.is_visible().unwrap_or(false) {
                let _ = win.destroy();
            }
        }
    });
}

fn toggle_tray_popup(app: &AppHandle, click_pos: PhysicalPosition<f64>) {
    if let Some(popup) = app.get_webview_window(TRAY_POPUP_LABEL) {
        if popup.is_visible().unwrap_or(false) {
            hide_tray_popup(app);
            return;
        }
        TRAY_RECLAIM_GEN.fetch_add(1, Ordering::SeqCst);
        position_tray_popup(app, &popup, click_pos);
        LAST_TRAY_SHOWN_MS.store(now_epoch_ms(), Ordering::Relaxed);
        let _ = app.emit_to(TRAY_POPUP_LABEL, "bypax-window-visibility", true);
        let _ = app.emit_to(TRAY_POPUP_LABEL, "bypax-tray-opened", ());
        let _ = popup.show();
        let _ = popup.unminimize();
        let _ = popup.set_focus();
        return;
    }

    // Offload lazy creation off the tray callback thread (prevents Windows WebView2 STA deadlock).
    if TRAY_POPUP_BUSY
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        TRAY_RECLAIM_GEN.fetch_add(1, Ordering::SeqCst);
        if let Ok(popup) = build_tray_popup(&handle) {
            position_tray_popup(&handle, &popup, click_pos);
            LAST_TRAY_SHOWN_MS.store(now_epoch_ms(), Ordering::Relaxed);
            let _ = handle.emit_to(TRAY_POPUP_LABEL, "bypax-window-visibility", true);
            let _ = handle.emit_to(TRAY_POPUP_LABEL, "bypax-tray-opened", ());
            let _ = popup.show();
            let _ = popup.unminimize();
            let _ = popup.set_focus();
        }
        TRAY_POPUP_BUSY.store(false, Ordering::SeqCst);
    });
}

pub fn hide_tray_popup(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(TRAY_POPUP_LABEL) {
        let _ = app.emit_to(TRAY_POPUP_LABEL, "bypax-window-visibility", false);
        let _ = w.hide();
        let gen = TRAY_RECLAIM_GEN.fetch_add(1, Ordering::SeqCst) + 1;
        schedule_window_reclaim(
            app.clone(),
            TRAY_POPUP_LABEL,
            &TRAY_RECLAIM_GEN,
            gen,
            TRAY_RECLAIM_IDLE_SECS,
        );
    }
}

pub fn hide_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = app.emit_to(MAIN_WINDOW_LABEL, "bypax-window-visibility", false);
        let _ = win.hide();
        let gen = MAIN_RECLAIM_GEN.fetch_add(1, Ordering::SeqCst) + 1;
        schedule_window_reclaim(
            app.clone(),
            MAIN_WINDOW_LABEL,
            &MAIN_RECLAIM_GEN,
            gen,
            MAIN_RECLAIM_IDLE_SECS,
        );
    }
}

pub fn show_main_window(app: &AppHandle) {
    hide_tray_popup(app);
    MAIN_RECLAIM_GEN.fetch_add(1, Ordering::SeqCst);
    if let Some(win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = app.emit_to(MAIN_WINDOW_LABEL, "bypax-window-visibility", true);
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
        return;
    }

    if MAIN_WINDOW_BUSY
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        MAIN_RECLAIM_GEN.fetch_add(1, Ordering::SeqCst);
        if let Ok(win) = build_main_window(&handle, true) {
            let _ = handle.emit_to(MAIN_WINDOW_LABEL, "bypax-window-visibility", true);
            let _ = win.show();
            let _ = win.unminimize();
            let _ = win.set_focus();
        }
        MAIN_WINDOW_BUSY.store(false, Ordering::SeqCst);
    });
}

pub fn toggle_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let visible = win.is_visible().unwrap_or(false);
        let minimized = win.is_minimized().unwrap_or(false);
        if visible && !minimized {
            hide_main_window(app);
        } else {
            show_main_window(app);
        }
    } else {
        show_main_window(app);
    }
}

pub fn update_tray_tooltip(app: &AppHandle, text: &str) {
    let cache = LAST_TRAY_TOOLTIP.get_or_init(|| Mutex::new(String::new()));
    if let Ok(mut prev) = cache.lock() {
        if prev.as_str() == text {
            return;
        }
        prev.clear();
        prev.push_str(text);
    }
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(text));
    }
}

pub fn update_tray_icon_state(app: &AppHandle, active: bool, warn: bool) {
    let code = encode_icon_state(active, warn);
    if LAST_TRAY_ICON_CODE.load(Ordering::Relaxed) == code {
        return;
    }
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Some((icon, as_template)) = load_tray_icon(active, warn) {
            let _ = tray.set_icon(Some(icon));
            #[cfg(target_os = "macos")]
            {
                let _ = tray.set_icon_as_template(as_template);
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = as_template;
            }
            LAST_TRAY_ICON_CODE.store(code, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_icons_decode_cleanly_for_all_states() {
        assert!(load_tray_icon(false, false).is_some());
        assert!(load_tray_icon(true, false).is_some());
        assert!(load_tray_icon(true, true).is_some());
        assert!(load_tray_icon(false, true).is_some());
        assert_eq!(encode_icon_state(false, false), 0);
        assert_eq!(encode_icon_state(true, false), 1);
        assert_eq!(encode_icon_state(false, true), 2);
        assert_eq!(encode_icon_state(true, true), 2);
    }

    #[test]
    fn tray_popup_position_clamps_for_windows_bottom_and_macos_retina_top() {
        // Windows 1080p 1x bottom-right taskbar click
        let win_pos = compute_tray_popup_position(
            PhysicalPosition::new(1860.0, 1050.0),
            PhysicalPosition::new(0, 0),
            1920,
            1040,
            1.0,
            POPUP_LOGICAL_W,
            POPUP_LOGICAL_H,
        );
        assert!(win_pos.x >= 10 && win_pos.x + 304 <= 1910);
        assert!(win_pos.y >= 10 && win_pos.y + 456 <= 1030);

        // macOS Retina 2x top-right menu bar click
        let mac_pos = compute_tray_popup_position(
            PhysicalPosition::new(2800.0, 44.0),
            PhysicalPosition::new(0, 64),
            3024,
            1896,
            2.0,
            POPUP_LOGICAL_W,
            POPUP_LOGICAL_H,
        );
        assert!(mac_pos.x >= 20 && mac_pos.x + 608 <= 3004);
        assert_eq!(mac_pos.y, 84);

        // Left-edge clamping
        let left_pos = compute_tray_popup_position(
            PhysicalPosition::new(5.0, 30.0),
            PhysicalPosition::new(0, 40),
            1920,
            1040,
            1.0,
            POPUP_LOGICAL_W,
            POPUP_LOGICAL_H,
        );
        assert_eq!(left_pos.x, 10);
        assert_eq!(left_pos.y, 50);
    }
}
