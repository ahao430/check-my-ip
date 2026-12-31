use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::{
    image::Image,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, Runtime, WindowEvent,
};
use tauri_plugin_positioner::{Position, WindowExt};

pub const MAIN_WINDOW_LABEL: &str = "main";
pub const TRAY_ID: &str = "main-tray";

static WINDOW_PINNED: AtomicBool = AtomicBool::new(false);

fn ui_state_path<R: Runtime>(app: &AppHandle<R>) -> Option<PathBuf> {
    app.path()
        .app_data_dir()
        .ok()
        .map(|d| d.join("window_pinned.txt"))
}

pub fn load_pinned_state<R: Runtime>(app: &AppHandle<R>) -> bool {
    let pinned = ui_state_path(app)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim() == "1")
        .unwrap_or(false);
    WINDOW_PINNED.store(pinned, Ordering::Relaxed);
    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = window.set_always_on_top(pinned);
    }
    pinned
}

pub fn is_window_pinned() -> bool {
    WINDOW_PINNED.load(Ordering::Relaxed)
}

#[tauri::command]
pub fn get_window_pinned() -> bool {
    is_window_pinned()
}

#[tauri::command]
pub fn set_window_pinned(app: AppHandle, pinned: bool) -> bool {
    WINDOW_PINNED.store(pinned, Ordering::Relaxed);
    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = window.set_always_on_top(pinned);
        if pinned {
            let _ = window.show();
            let _ = window.unminimize();
            let _ = window.set_focus();
        }
    }
    if let Some(path) = ui_state_path(&app) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, if pinned { "1" } else { "0" });
    }
    let _ = app.emit("window-pinned-changed", pinned);
    pinned
}

#[tauri::command]
pub fn reset_window_position(app: AppHandle) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = window.set_size(tauri::LogicalSize::new(412.0, 640.0));
        let _ = window.move_window(Position::TrayCenter);
        let _ = window.show();
        let _ = window.set_focus();
    }
}

#[tauri::command]
pub fn set_tray_status(
    app: AppHandle,
    title: Option<String>,
    tooltip: Option<String>,
) -> Result<(), String> {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return Ok(());
    };
    if let Some(tip) = tooltip {
        let _ = tray.set_tooltip(Some(tip));
    }
    #[cfg(target_os = "macos")]
    {
        let _ = tray.set_title(title.as_deref());
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = title;
    }
    Ok(())
}

pub fn show_popover<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        // When pinned to desktop, preserve the user's custom dragged position and size
        if !is_window_pinned() {
            let _ = window.move_window(Position::TrayCenter);
        }
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        let _ = app.emit("tray-opened", ());
    }
}

pub fn toggle_popover<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let is_visible = window.is_visible().unwrap_or(false);
        let is_focused = window.is_focused().unwrap_or(false);
        if is_visible && (is_focused || is_window_pinned()) {
            if is_window_pinned() {
                let _ = window.set_focus();
                let _ = app.emit("tray-opened", ());
            } else {
                let _ = window.hide();
            }
        } else {
            show_popover(app);
        }
    }
}

/// Overlay an anti-aliased status indicator dot (with white contrast ring) onto an RGBA icon buffer.
pub fn render_badged_rgba(base_rgba: &[u8], width: u32, height: u32, color: [u8; 3]) -> Vec<u8> {
    let mut out = base_rgba.to_vec();
    if width < 8 || height < 8 || out.len() < (width as usize * height as usize * 4) {
        return out;
    }

    let min_dim = width.min(height) as f32;
    let inner_r = (min_dim * 0.20).max(3.0);
    let ring_w = (min_dim * 0.055).max(1.1);
    let outer_r = inner_r + ring_w;
    let cx = (width as f32) - outer_r - 0.5;
    let cy = (height as f32) - outer_r - 0.5;

    let min_x = ((cx - outer_r - 1.5).floor().max(0.0)) as u32;
    let max_x = ((cx + outer_r + 1.5).ceil().min((width - 1) as f32)) as u32;
    let min_y = ((cy - outer_r - 1.5).floor().max(0.0)) as u32;
    let max_y = ((cy + outer_r + 1.5).ceil().min((height - 1) as f32)) as u32;

    for y in min_y..=max_y {
        for x in min_x..=max_x {
            let dx = (x as f32 + 0.5) - cx;
            let dy = (y as f32 + 0.5) - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            if dist > outer_r + 0.75 {
                continue;
            }

            let outer_cov = (outer_r + 0.5 - dist).clamp(0.0, 1.0);
            let inner_cov = (inner_r + 0.5 - dist).clamp(0.0, 1.0);

            let src_r = (255.0 * (1.0 - inner_cov) + (color[0] as f32) * inner_cov).round();
            let src_g = (255.0 * (1.0 - inner_cov) + (color[1] as f32) * inner_cov).round();
            let src_b = (255.0 * (1.0 - inner_cov) + (color[2] as f32) * inner_cov).round();
            let src_a = outer_cov;

            let idx = ((y * width + x) * 4) as usize;
            let dst_r = out[idx] as f32;
            let dst_g = out[idx + 1] as f32;
            let dst_b = out[idx + 2] as f32;
            let dst_a = (out[idx + 3] as f32) / 255.0;

            let out_a = src_a + dst_a * (1.0 - src_a);
            if out_a > 0.001 {
                out[idx] =
                    (((src_r * src_a + dst_r * dst_a * (1.0 - src_a)) / out_a).clamp(0.0, 255.0))
                        as u8;
                out[idx + 1] =
                    (((src_g * src_a + dst_g * dst_a * (1.0 - src_a)) / out_a).clamp(0.0, 255.0))
                        as u8;
                out[idx + 2] =
                    (((src_b * src_a + dst_b * dst_a * (1.0 - src_a)) / out_a).clamp(0.0, 255.0))
                        as u8;
                out[idx + 3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    }

    out
}

pub fn update_tray_indicator<R: Runtime>(app: &AppHandle<R>, health: &str, tooltip: &str) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let _ = tray.set_tooltip(Some(tooltip));

    #[cfg(target_os = "macos")]
    {
        let marker = match health {
            "danger" => Some("⚠"),
            "warn" => Some("•"),
            _ => None,
        };
        let _ = tray.set_title(marker);
    }

    #[cfg(not(target_os = "macos"))]
    {
        let base = tauri::include_image!("icons/tray-icon.png");
        let dot_color = match health {
            "healthy" => Some([16, 185, 129]),
            "warn" => Some([245, 158, 11]),
            "danger" => Some([239, 68, 68]),
            _ => None,
        };
        if let Some(rgb) = dot_color {
            let rgba = render_badged_rgba(base.rgba(), base.width(), base.height(), rgb);
            let badged = Image::new_owned(rgba, base.width(), base.height());
            let _ = tray.set_icon(Some(badged));
        } else {
            let _ = tray.set_icon(Some(base));
        }
    }
}

pub fn setup_tray<R: Runtime>(app: &tauri::App<R>) -> tauri::Result<()> {
    let toggle_item = MenuItem::with_id(app, "toggle", "显示 / 隐藏面板", true, None::<&str>)?;
    let pin_item = MenuItem::with_id(app, "toggle_pin", "切换桌面置顶常驻", true, None::<&str>)?;
    let refresh_item = MenuItem::with_id(app, "refresh", "立即刷新 IP", true, None::<&str>)?;
    let batch_item = MenuItem::with_id(app, "batch_check", "节点对比与体检", true, None::<&str>)?;
    let update_item = MenuItem::with_id(app, "check_update", "检查更新", true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "退出 Check My IP", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &toggle_item,
            &pin_item,
            &refresh_item,
            &batch_item,
            &update_item,
            &separator,
            &quit_item,
        ],
    )?;

    #[cfg(target_os = "macos")]
    let icon = tauri::include_image!("icons/tray-icon-template.png");
    #[cfg(not(target_os = "macos"))]
    let icon = tauri::include_image!("icons/tray-icon.png");

    let builder = TrayIconBuilder::with_id(TRAY_ID);
    #[cfg(target_os = "macos")]
    let builder = builder.icon_templated(true).icon(icon);
    #[cfg(not(target_os = "macos"))]
    let builder = builder.icon(icon);

    let builder = builder
        .tooltip("Check My IP · 网络哨兵运行中")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "toggle" => toggle_popover(app),
            "toggle_pin" => {
                let next = !is_window_pinned();
                WINDOW_PINNED.store(next, Ordering::Relaxed);
                if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
                    let _ = window.set_always_on_top(next);
                    if next {
                        let _ = window.show();
                        let _ = window.set_focus();
                    }
                }
                if let Some(path) = ui_state_path(app) {
                    if let Some(parent) = path.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = std::fs::write(path, if next { "1" } else { "0" });
                }
                let _ = app.emit("window-pinned-changed", next);
            }
            "refresh" => {
                show_popover(app);
                let _ = app.emit("refresh-ip", ());
            }
            "batch_check" => {
                show_popover(app);
                let _ = app.emit("open-nodes-tab", ());
            }
            "check_update" => {
                show_popover(app);
                let _ = app.emit("check-update", ());
            }
            "quit" => {
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            tauri_plugin_positioner::on_tray_event(tray.app_handle(), &event);
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                toggle_popover(tray.app_handle());
            }
        });

    builder.build(app)?;

    let _ = load_pinned_state(app.handle());

    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let win_handle = window.clone();
        window.on_window_event(move |event| {
            if let WindowEvent::Focused(false) = event {
                // Keep window open when pinned to desktop so users can switch VPN nodes side-by-side
                if !is_window_pinned() {
                    let _ = win_handle.hide();
                }
            }
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_badged_rgba_modifies_bottom_right_corner() {
        let w = 32u32;
        let h = 32u32;
        let base = vec![0u8; (w * h * 4) as usize];
        let out = render_badged_rgba(&base, w, h, [239, 68, 68]);
        assert_eq!(out.len(), base.len());
        assert_eq!(&out[0..4], &[0, 0, 0, 0]);
        let cx = 25usize;
        let cy = 25usize;
        let idx = (cy * (w as usize) + cx) * 4;
        assert!(out[idx] > 200);
        assert!(out[idx + 3] > 200);
    }
}
