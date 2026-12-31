mod diagnostics;
mod ip;
mod toolbox;
mod tray;

use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_positioner::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec![]),
        ))
        .plugin(tauri_plugin_notification::init())
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state() == ShortcutState::Pressed {
                        tray::toggle_popover(app);
                    }
                })
                .build(),
        )
        .setup(|app| {
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);

            tray::setup_tray(app)?;

            // Register default hotkey safely; ignore conflicts if another app owns it.
            let _ = app.global_shortcut().register("CommandOrControl+Shift+I");
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            ip::get_ip_info,
            ip::refresh_ip_stream,
            ip::check_tray_light,
            tray::set_tray_status,
            toolbox::check_media_unlock,
            toolbox::measure_node_stability,
            toolbox::test_domain_routing
        ])
        .run(tauri::generate_context!())
        .expect("error while running Check My IP");
}
