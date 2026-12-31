mod batch_check;
mod diagnostics;
mod ip;
mod sentinel;
mod tray;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_positioner::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);

            tray::setup_tray(app)?;
            sentinel::spawn_sentinel(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            ip::get_ip_info,
            sentinel::get_sentinel_status,
            sentinel::update_sentinel_config,
            batch_check::discover_proxy_controller,
            batch_check::run_batch_node_check,
            batch_check::cancel_batch_node_check,
            batch_check::switch_proxy_node,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Check My IP");
}
