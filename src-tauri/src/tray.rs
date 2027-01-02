use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, Runtime, WindowEvent,
};
use tauri_plugin_positioner::{Position, WindowExt};

pub const MAIN_WINDOW_LABEL: &str = "main";
pub const TRAY_ID: &str = "main-tray";

static MONOTONIC_START: OnceLock<Instant> = OnceLock::new();
static LAST_SHOWN_MS: AtomicU64 = AtomicU64::new(0);
static LAST_BLUR_HIDDEN_MS: AtomicU64 = AtomicU64::new(0);
static LAST_TRAY_TITLE: Mutex<Option<String>> = Mutex::new(None);

fn now_ms() -> u64 {
    MONOTONIC_START
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis() as u64
}

fn position_popover<R: Runtime>(window: &tauri::WebviewWindow<R>) {
    #[cfg(target_os = "macos")]
    {
        if window
            .move_window_constrained(Position::TrayBottomCenter)
            .is_err()
        {
            let _ = window.move_window(Position::TopRight);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        if window
            .move_window_constrained(Position::TrayCenter)
            .is_err()
        {
            let _ = window.move_window(Position::BottomRight);
        }
    }
}

pub fn show_popover<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        LAST_SHOWN_MS.store(now_ms(), Ordering::SeqCst);
        position_popover(&window);
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
        let _ = app.emit("tray-opened", ());
    }
}

pub fn toggle_popover_from_tray<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let is_visible = window.is_visible().unwrap_or(false);
        if is_visible {
            let _ = window.hide();
        } else if now_ms().saturating_sub(LAST_BLUR_HIDDEN_MS.load(Ordering::SeqCst)) < 300 {
            // The tray MouseDown just blurred and hid the popover; don't immediately re-open it.
        } else {
            show_popover(app);
        }
    }
}

pub fn toggle_popover<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let is_visible = window.is_visible().unwrap_or(false);
        let is_focused = window.is_focused().unwrap_or(false);
        if is_visible && is_focused {
            let _ = window.hide();
        } else {
            show_popover(app);
        }
    }
}

pub fn setup_tray<R: Runtime>(app: &tauri::App<R>) -> tauri::Result<()> {
    let toggle_item = MenuItem::with_id(app, "toggle", "显示 / 隐藏面板", true, None::<&str>)?;
    let refresh_item = MenuItem::with_id(app, "refresh", "立即刷新 IP", true, None::<&str>)?;
    let update_item = MenuItem::with_id(app, "check_update", "检查更新", true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "退出 Check My IP", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[&toggle_item, &refresh_item, &update_item, &separator, &quit_item],
    )?;

    #[cfg(target_os = "macos")]
    let icon = tauri::include_image!("icons/tray-icon-template.png");
    #[cfg(not(target_os = "macos"))]
    let icon = tauri::include_image!("icons/tray-icon.png");

    let builder = TrayIconBuilder::with_id(TRAY_ID);
    #[cfg(target_os = "macos")]
    let builder = builder.icon_templated(icon);
    #[cfg(not(target_os = "macos"))]
    let builder = builder.icon(icon);

    let builder = builder
        .tooltip("Check My IP")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "toggle" => toggle_popover(app),
            "refresh" => {
                show_popover(app);
                let _ = app.emit("refresh-ip", ());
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
            // Forward tray event to positioner first so Position::Tray* knows tray coordinates.
            tauri_plugin_positioner::on_tray_event(tray.app_handle(), &event);
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                toggle_popover_from_tray(tray.app_handle());
            }
        });

    builder.build(app)?;

    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        #[cfg(target_os = "macos")]
        {
            let _ = window.set_visible_on_all_workspaces(true);
        }
        let win_handle = window.clone();
        window.on_window_event(move |event| {
            if let WindowEvent::Focused(false) = event {
                if now_ms().saturating_sub(LAST_SHOWN_MS.load(Ordering::SeqCst)) < 250 {
                    return;
                }
                if win_handle.is_visible().unwrap_or(false) {
                    LAST_BLUR_HIDDEN_MS.store(now_ms(), Ordering::SeqCst);
                    let _ = win_handle.hide();
                }
            }
        });
    }

    Ok(())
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
    let effective_tip = tooltip.unwrap_or_else(|| "Check My IP".to_string());
    let _ = tray.set_tooltip(Some(effective_tip.clone()));
    #[cfg(target_os = "macos")]
    {
        let title_changed = {
            let mut last = LAST_TRAY_TITLE.lock().unwrap_or_else(|e| e.into_inner());
            if *last != title {
                *last = title.clone();
                true
            } else {
                false
            }
        };
        if title_changed {
            let _ = tray.set_title(title.as_deref());
            // Re-apply tooltip after AppKit finishes resizing the status item button
            // so tray-icon's update_dimensions() syncs the TrayTarget click hit area.
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_millis(150)).await;
                if let Some(t) = app_handle.tray_by_id(TRAY_ID) {
                    let _ = t.set_tooltip(Some(effective_tip));
                }
            });
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = title;
    }
    Ok(())
}
