mod batch_check;
mod diagnostics;
mod history;
mod ip;
mod sentinel;
mod toolbox;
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

            ip::load_custom_proxy_from_disk(app.handle());
            history::load_node_history_from_disk(app.handle());
            tray::setup_tray(app)?;
            sentinel::spawn_sentinel(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            ip::get_ip_info,
            ip::get_custom_proxy,
            ip::set_custom_proxy,
            tray::get_window_pinned,
            tray::set_window_pinned,
            tray::reset_window_position,
            tray::set_tray_status,
            sentinel::get_sentinel_status,
            sentinel::update_sentinel_config,
            history::get_node_history,
            history::clear_node_history,
            history::remove_node_history_item,
            history::rename_node_history_item,
            batch_check::discover_proxy_controller,
            batch_check::run_batch_node_check,
            batch_check::cancel_batch_node_check,
            batch_check::switch_proxy_node,
            toolbox::check_media_unlock,
            toolbox::measure_node_stability,
            toolbox::test_domain_routing,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Check My IP");
}
