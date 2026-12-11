//! KRYPTON desktop app. The window is a React front end; everything it does
//! goes through the commands in `commands.rs`, which call the same
//! application services as the CLI and the MCP server.

// Release builds on Windows should not open a console window next to the
// app.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod agent;
mod commands;
mod findings;
mod jobs;
mod repeater;
mod roles;
mod rules;
mod state;
mod updates;
mod views;

use tracing_subscriber::EnvFilter;

fn main() {
    let filter = EnvFilter::try_from_env("KRYPTON_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .init();

    let result = tauri::Builder::default()
        .setup(|app| {
            // Release builds made with an updater key carry its settings;
            // other builds simply do not offer updates.
            if updates::configured(app.config()) {
                app.handle()
                    .plugin(tauri_plugin_updater::Builder::new().build())?;
            }
            Ok(())
        })
        .manage(state::AppState::default())
        .invoke_handler(tauri::generate_handler![
            commands::open_project,
            commands::create_project,
            commands::close_project,
            commands::overview,
            commands::list_traffic,
            commands::get_exchange,
            commands::site_map,
            commands::site_map_endpoint,
            commands::rebuild_site_map,
            commands::websocket_messages,
            commands::send_websocket_message,
            commands::get_scope,
            commands::add_scope_rule,
            commands::remove_scope_rule,
            commands::check_url,
            commands::send_request,
            commands::race,
            commands::replay,
            updates::check_for_update,
            updates::install_update,
            rules::rewrite_rules,
            rules::add_rewrite_rule,
            rules::update_rewrite_rule,
            rules::remove_rewrite_rule,
            rules::upstream_proxy,
            rules::set_upstream_proxy,
            repeater::repeater_workspace,
            repeater::new_repeater_tab,
            repeater::save_repeater_tab,
            repeater::close_repeater_tab,
            repeater::open_repeater_tab,
            repeater::delete_repeater_tab,
            repeater::repeater_history,
            repeater::create_repeater_collection,
            repeater::rename_repeater_collection,
            repeater::delete_repeater_collection,
            repeater::variables,
            repeater::set_variable,
            repeater::remove_variable,
            repeater::compare_exchanges,
            repeater::inspect_message,
            repeater::apply_inspector_edit,
            repeater::run_decoder,
            repeater::compare_texts,
            agent::surface_summary,
            agent::test_plans,
            agent::decide_plan,
            agent::hypotheses,
            agent::promote_hypothesis,
            jobs::browse,
            findings::findings,
            findings::mark_finding,
            findings::scan_history,
            findings::report_text,
            findings::export_project,
            findings::merge_project,
            findings::retention_policy,
            findings::set_retention_policy,
            findings::prune_history,
            findings::plugins,
            findings::inspect_plugin,
            findings::install_plugin,
            findings::set_plugin_enabled,
            findings::remove_plugin,
            findings::callback_settings,
            findings::set_callback_settings,
            findings::clear_callback_settings,
            findings::poll_callbacks,
            roles::roles,
            roles::save_role,
            roles::remove_role,
            roles::login_role,
            roles::clear_role,
            roles::reveal_role,
            roles::role_login_from,
            jobs::start_intruder,
            jobs::start_crawl,
            jobs::candidate_requests,
            jobs::start_access_test,
            jobs::start_scan,
            jobs::start_discover,
            jobs::dom_scan,
            jobs::access_matrix,
            jobs::crawl_spec,
            jobs::jobs,
            jobs::job,
            jobs::job_results,
            jobs::control_job,
            jobs::intruder_spec,
            commands::audit_log,
            commands::proxy_status,
            commands::start_proxy,
            commands::stop_proxy,
            commands::create_ca,
            commands::intercept_state,
            commands::set_intercept_enabled,
            commands::set_hold_rules,
            commands::forward_held,
            commands::drop_held,
            commands::mcp_send_policy,
            commands::set_mcp_send_policy,
        ])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("KRYPTON could not start: {e}");
        std::process::exit(1);
    }
}
