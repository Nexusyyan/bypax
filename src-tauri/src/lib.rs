mod commands;
mod ctl_server;
mod state;
mod tray;

use bypax_core::model::CaptureMode;
use bypax_core::updater::{
    cleanup_post_update_artifacts, fetch_text_via_channels, CURRENT_APP_VERSION,
    RESUME_AFTER_UPDATE_ARG, RESUME_APP_PROXY_ARG, RESUME_CORE_ARG, RESUME_SYS_PROXY_ARG,
    RESUME_TUN_ARG,
};
use state::AppState;
use std::sync::Mutex;
use std::time::Duration;
use tauri::{Emitter, Manager, RunEvent, WindowEvent};
use tokio::sync::oneshot;

struct CtlServerGuard(Mutex<Option<oneshot::Sender<()>>>);
struct LogGuard(#[allow(dead_code)] Mutex<Option<tracing_appender::non_blocking::WorkerGuard>>);

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let launch_args: Vec<String> = std::env::args().skip(1).collect();
    let isolated_profile = bypax_core::storage::parse_profile_from_args_or_env(&launch_args);

    let mut builder = tauri::Builder::default();
    if isolated_profile.is_none() {
        // Register single-instance FIRST so any duplicate launch exits in plugin setup
        // BEFORE AppState::initialize() touches SQLite, logs, update results, or NetGuard.
        // Skipped when `--profile <DIR>` / `BYPAX_PROFILE` is set so agents/tests can launch
        // a sandboxed instance alongside a running desktop Bypax session.
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, cwd| {
            let conflict = std::env::current_exe()
                .ok()
                .and_then(|running_exe| detect_instance_path_conflict(&running_exe, &args, &cwd));
            let minimize_to_tray = app
                .try_state::<AppState>()
                .and_then(|st| st.store.lock().ok().and_then(|s| s.load_settings().ok()))
                .map(|s| s.minimize_to_tray)
                .unwrap_or(true);
            if should_show_main_window_on_second_instance(
                &args,
                minimize_to_tray,
                conflict.is_some(),
            ) {
                tray::show_main_window(app);
            }
            if let Some(payload) = conflict {
                if let Some(state) = app.try_state::<AppState>() {
                    state.push_log(
                        "WARN",
                        format!(
                            "single-instance: launch attempted from [{}] while active instance runs from [{}]",
                            payload.attempted_cwd, payload.running_path
                        ),
                    );
                }
                let _ = app.emit("bypax-instance-conflict", payload);
            }
        }));
    }

    let app = builder
        .plugin(tauri_plugin_dialog::init())
        .manage(CtlServerGuard(Mutex::new(None)))
        .manage(LogGuard(Mutex::new(None)))
        .on_window_event(|window, event| {
            if window.label() == tray::MAIN_WINDOW_LABEL {
                match event {
                    WindowEvent::CloseRequested { api, .. } => {
                        let minimize_to_tray = window
                            .app_handle()
                            .try_state::<AppState>()
                            .and_then(|st| st.store.lock().ok().and_then(|s| s.load_settings().ok()))
                            .map(|s| s.minimize_to_tray)
                            .unwrap_or(true);
                        if minimize_to_tray {
                            api.prevent_close();
                            tray::hide_main_window(window.app_handle());
                        } else if let Some(st) = window.app_handle().try_state::<AppState>() {
                            st.mark_shutting_down();
                        }
                    }
                    WindowEvent::Focused(focused) => {
                        tray::on_main_window_focus_changed(window.app_handle(), *focused);
                    }
                    WindowEvent::Resized(_) => {
                        tray::on_main_window_resized(window.app_handle());
                    }
                    _ => {}
                }
            }
        })
        .setup(|app| {
            let app_state = AppState::initialize()?;

            match bypax_core::logging::init_jsonl_tracing(&app_state.paths.logs_dir, None) {
                Ok(guard) => {
                    if let Some(slot) = app.try_state::<LogGuard>() {
                        if let Ok(mut g) = slot.0.lock() {
                            *g = Some(guard);
                        }
                    }
                }
                Err(err) => {
                    eprintln!("bypax: failed to initialize daily JSONL logger: {err}");
                }
            }
            bypax_core::logging::emit_audit_event(
                "gui",
                "app_start",
                &app_state.paths.root_dir.to_string_lossy(),
                if app_state.isolated_profile {
                    "isolated_profile"
                } else {
                    "default_profile"
                },
            );

            app.manage(app_state);

            // Apply saved Light/Dark/System native window background color immediately (R1 anti-white-flash).
            let saved_theme = app
                .try_state::<AppState>()
                .and_then(|st| st.store.lock().ok().and_then(|s| s.load_settings().ok()))
                .map(|s| s.theme)
                .unwrap_or_else(|| "system".to_string());
            tray::sync_window_background_colors(app.handle(), &saved_theme);

            if let Err(err) = tray::setup_tray(app.handle()) {
                tracing::error!(error = %err, "tray setup failed");
                if let Some(st) = app.try_state::<AppState>() {
                    st.push_log("ERROR", format!("tray: setup failed ({err})"));
                }
            }

            // Start Plane 2 Control IPC server (`bypax-ctl-v1` / `bypax-ctl.sock` 0600) for bypax-cli & MCP.
            let ctl_shutdown = ctl_server::spawn_ctl_server(app.handle().clone());
            if let Some(guard) = app.try_state::<CtlServerGuard>() {
                if let Ok(mut slot) = guard.0.lock() {
                    *slot = Some(ctl_shutdown);
                }
            }

            let cli_args: Vec<String> = std::env::args().skip(1).collect();

            // Clean up any leftover updater helper binary, .prev backups, and old staging dirs.
            if let Some(state) = app.try_state::<AppState>() {
                let updates_dir = state.updates_dir.clone();
                let cleanup_args = cli_args.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(500));
                    cleanup_post_update_artifacts(&cleanup_args, &updates_dir);
                });
            }

            // 5-second heartbeat task feeding the elevated helper's GUI lease watchdog.
            let hb_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(5));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    interval.tick().await;
                    let Some(st) = hb_handle.try_state::<AppState>() else {
                        continue;
                    };
                    if st.is_app_exiting() {
                        break;
                    }
                    if st.is_shutting_down() {
                        continue;
                    }
                    if st.send_service_heartbeat().await && !st.is_shutting_down() {
                        tray::emit_state_sync(&hb_handle);
                    }
                }
            });

            // Handle post-update relaunch (`--resume-after-update`) restoring core, system proxy,
            // app proxy, or TUN seamlessly.
            let resumed_after_update = cli_args.iter().any(|a| a == RESUME_AFTER_UPDATE_ARG);
            let resume_core_flag = cli_args.iter().any(|a| a == RESUME_CORE_ARG);
            let resume_sys_proxy_flag = cli_args.iter().any(|a| a == RESUME_SYS_PROXY_ARG);
            let resume_app_proxy_flag = cli_args.iter().any(|a| a == RESUME_APP_PROXY_ARG);
            let resume_tun_flag = cli_args.iter().any(|a| a == RESUME_TUN_ARG);

            // Handle OS login autostart (`--autostart`).
            let launched_via_autostart = cli_args
                .iter()
                .any(|a| a == bypax_core::autostart::AUTOSTART_ARG);
            let minimize_to_tray = app
                .try_state::<AppState>()
                .and_then(|st| st.store.lock().ok().and_then(|s| s.load_settings().ok()))
                .map(|s| s.minimize_to_tray)
                .unwrap_or(true);
            let skip_main_window_on_boot =
                launched_via_autostart && minimize_to_tray && !resumed_after_update;
            if skip_main_window_on_boot {
                #[cfg(target_os = "macos")]
                tray::set_macos_dock_visible(app.handle(), false);
            } else {
                tray::ensure_main_window_on_startup(app.handle(), true);
            }

            if resumed_after_update
                && (resume_core_flag
                    || resume_sys_proxy_flag
                    || resume_app_proxy_flag
                    || resume_tun_flag)
            {
                let resume_handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let Some(st) = resume_handle.try_state::<AppState>() else {
                        return;
                    };
                    let startup_cfg = st.store.lock().ok().and_then(|s| {
                        let settings = s.load_settings().ok()?;
                        let has_nodes = !s.list_nodes().unwrap_or_default().is_empty();
                        Some((settings, has_nodes))
                    });
                    let Some((settings, has_nodes)) = startup_cfg else {
                        return;
                    };
                    if !has_nodes || !st.core_manager.is_installed() {
                        return;
                    }

                    let mut restored_ok = false;
                    if resume_tun_flag {
                        restored_ok = st.apply_capture_mode(CaptureMode::Tun).await.is_ok();
                        if !restored_ok {
                            clear_persisted_capture_flags(&st);
                            if resume_sys_proxy_flag || resume_core_flag {
                                restored_ok = st
                                    .start_local_core_only()
                                    .await
                                    .map(|(_, rep)| rep.ok)
                                    .unwrap_or(false);
                            }
                        }
                    } else if resume_app_proxy_flag {
                        let local_ok = st
                            .start_local_core_only()
                            .await
                            .map(|(_, rep)| rep.ok)
                            .unwrap_or(false);
                        if local_ok && resume_sys_proxy_flag {
                            if let Err(err) = st.arm_system_proxy("127.0.0.1", settings.mixed_port) {
                                tracing::warn!(error = %err, "failed to arm system proxy during update resume");
                                st.push_log(
                                    "WARN",
                                    format!("updater: failed to resume system proxy ({err})"),
                                );
                            }
                        }
                        if st.apply_capture_mode(CaptureMode::Apps).await.is_ok() {
                            restored_ok = true;
                        } else {
                            clear_persisted_capture_flags(&st);
                            restored_ok = local_ok;
                        }
                    } else if resume_core_flag {
                        restored_ok = st
                            .start_local_core_only()
                            .await
                            .map(|(_, rep)| rep.ok)
                            .unwrap_or(false);
                    }

                    if resume_sys_proxy_flag
                        && restored_ok
                        && st.current_capture_mode() != CaptureMode::Tun
                    {
                        if let Err(err) = st.arm_system_proxy("127.0.0.1", settings.mixed_port) {
                            tracing::warn!(error = %err, "failed to arm system proxy after update resume");
                            st.push_log(
                                "WARN",
                                format!("updater: failed to restore system proxy ({err})"),
                            );
                        }
                    }

                    if restored_ok || resume_sys_proxy_flag {
                        st.push_log(
                            "INFO",
                            format!(
                                "updater: resumed state cleanly after update (core={}, sys_proxy={}, app_proxy={}, tun={})",
                                resume_core_flag,
                                resume_sys_proxy_flag,
                                st.app_proxy_active.load(std::sync::atomic::Ordering::Relaxed),
                                st.tun_active.load(std::sync::atomic::Ordering::Relaxed)
                            ),
                        );
                        let active = st.netguard.lock().map(|g| g.is_armed()).unwrap_or(false)
                            || st.current_capture_mode() != CaptureMode::Off;
                        tray::update_tray_icon_state(&resume_handle, active, false);
                        tray::emit_state_sync(&resume_handle);
                    }
                });
            } else {
                // Both `--autostart` and normal manual GUI launch obey the GUI-bound boundary:
                // proxy and capture activate ONLY after GUI opens, restoring saved preferences
                // cleanly (falling back capture to Off if UAC elevation is cancelled).
                if let Some(state) = app.try_state::<AppState>() {
                    let startup_cfg = state.store.lock().ok().and_then(|s| {
                        let settings = s.load_settings().ok()?;
                        let has_nodes = !s.list_nodes().unwrap_or_default().is_empty();
                        Some((settings, has_nodes))
                    });
                    if let Some((settings, has_nodes)) = startup_cfg {
                        let should_restore = settings.auto_start_core
                            || settings.system_proxy_enabled
                            || settings.app_proxy_enabled
                            || settings.tun_enabled;
                        if should_restore && has_nodes && state.core_manager.is_installed() {
                            let start_handle = app.handle().clone();
                            tauri::async_runtime::spawn(async move {
                                let Some(st) = start_handle.try_state::<AppState>() else {
                                    return;
                                };
                                let mut core_ready = false;

                                match select_startup_restore_plan(&settings) {
                                    StartupRestorePlan::Tun => {
                                        match st.apply_capture_mode(CaptureMode::Tun).await {
                                            Ok(_) => {
                                                core_ready = true;
                                            }
                                            Err(err) => {
                                                clear_persisted_capture_flags(&st);
                                                log_startup_capture_fallback(&st, "TUN", &err);
                                                if settings.system_proxy_enabled
                                                    || settings.auto_start_core
                                                {
                                                    core_ready = st
                                                        .start_local_core_only()
                                                        .await
                                                        .map(|(_, rep)| rep.ok)
                                                        .unwrap_or(false);
                                                }
                                            }
                                        }
                                    }
                                    StartupRestorePlan::AppProxy => {
                                        match st.apply_capture_mode(CaptureMode::Apps).await {
                                            Ok(_) => {
                                                core_ready = true;
                                            }
                                            Err(err) => {
                                                clear_persisted_capture_flags(&st);
                                                log_startup_capture_fallback(
                                                    &st,
                                                    "App Proxy",
                                                    &err,
                                                );
                                                if settings.auto_start_core
                                                    || settings.system_proxy_enabled
                                                {
                                                    core_ready = st
                                                        .start_local_core_only()
                                                        .await
                                                        .map(|(_, rep)| rep.ok)
                                                        .unwrap_or(false);
                                                }
                                            }
                                        }
                                    }
                                    StartupRestorePlan::LocalCoreOnly => {
                                        core_ready = st
                                            .start_local_core_only()
                                            .await
                                            .map(|(_, rep)| rep.ok)
                                            .unwrap_or(false);
                                    }
                                    StartupRestorePlan::None => {}
                                }

                                if core_ready
                                    && settings.system_proxy_enabled
                                    && st.current_capture_mode() != CaptureMode::Tun
                                {
                                    if let Err(err) = st.arm_system_proxy_if_unarmed(
                                        "127.0.0.1",
                                        settings.mixed_port,
                                    ) {
                                        tracing::warn!(error = %err, "startup: failed to arm system proxy");
                                        st.push_log(
                                            "WARN",
                                            format!("startup: failed to restore system proxy ({err})"),
                                        );
                                    }
                                }

                                if core_ready {
                                    st.push_log(
                                        "INFO",
                                        if launched_via_autostart {
                                            "startup: auto-started GUI proxy session silently in background"
                                        } else {
                                            "startup: restored saved proxy preferences for GUI session"
                                        },
                                    );
                                }
                                let active =
                                    st.netguard.lock().map(|g| g.is_armed()).unwrap_or(false)
                                        || st.current_capture_mode() != CaptureMode::Off;
                                tray::update_tray_icon_state(&start_handle, active, false);
                                tray::emit_state_sync(&start_handle);
                            });
                        }
                    }
                }
            }

            // Auto-sync missing classic .srs binary rule-sets in the background on startup.
            let srs_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let Some(state) = srs_handle.try_state::<AppState>() else {
                    return;
                };
                let (missing_tags, proxy_port) = {
                    let Ok(store) = state.store.lock() else {
                        return;
                    };
                    let rules = store.list_rules().unwrap_or_default();
                    let settings = store.load_settings().unwrap_or_default();
                    let running = state.is_core_running();
                    let mut tags: Vec<String> = Vec::new();
                    for r in rules.iter().filter(|r| r.enabled) {
                        if let Some(ref tag) = r.rule_set {
                            let clean = tag.trim();
                            if !clean.is_empty()
                                && state.rule_cache.local_srs_path(clean).is_none()
                                && !tags.iter().any(|x| x == clean)
                            {
                                tags.push(clean.to_string());
                            }
                        }
                    }
                    (tags, if running { Some(settings.mixed_port) } else { None })
                };
                if missing_tags.is_empty() {
                    return;
                }
                let statuses = futures::future::join_all(
                    missing_tags
                        .iter()
                        .map(|tag| state.rule_cache.refresh_rule_set_auto(tag, proxy_port)),
                )
                .await;
                let synced = statuses
                    .iter()
                    .filter(|st| st.cached_locally && !st.fallback_mode)
                    .count();
                if synced > 0 && !state.is_shutting_down() {
                    state.push_log(
                        "INFO",
                        format!(
                            "rule-sets: auto-synced {}/{} .srs files",
                            synced,
                            missing_tags.len()
                        ),
                    );
                    if let Err(err) = state.reload_core_if_running_async().await {
                        tracing::warn!(error = %err, "rule-sets: core reload after sync failed");
                        state.push_log(
                            "WARN",
                            format!("rule-sets: reload after auto-sync failed ({err})"),
                        );
                    }
                    if !state.is_shutting_down() {
                        tray::emit_state_sync(&srs_handle);
                    }
                }
            });

            // Background subscription auto-refresh scheduler honoring each group's `auto_update_hours`.
            let sub_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_secs(25)).await;
                let mut interval = tokio::time::interval(Duration::from_secs(15 * 60));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    interval.tick().await;
                    let Some(state) = sub_handle.try_state::<AppState>() else {
                        continue;
                    };
                    if state.is_app_exiting() {
                        break;
                    }
                    if state.is_shutting_down() {
                        continue;
                    }
                    let subs = match state.store.lock() {
                        Ok(s) => s.list_subscriptions().unwrap_or_default(),
                        Err(_) => continue,
                    };
                    let now = chrono::Utc::now();
                    let mut refreshed_any = false;
                    for sub in subs {
                        if sub.auto_update_hours == 0 {
                            continue;
                        }
                        let due = match sub
                            .last_updated
                            .as_deref()
                            .and_then(|ts| chrono::DateTime::parse_from_rfc3339(ts).ok())
                        {
                            Some(last) => {
                                let elapsed =
                                    now.signed_duration_since(last.with_timezone(&chrono::Utc));
                                elapsed >= chrono::Duration::hours(sub.auto_update_hours as i64)
                            }
                            None => true,
                        };
                        if !due {
                            continue;
                        }
                        let proxy_port = state.active_local_proxy_port();
                        let ua = sub
                            .user_agent
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| format!("Bypax/{} sing-box", CURRENT_APP_VERSION));
                        let Ok((body, via)) =
                            fetch_text_via_channels(&sub.url, proxy_port, Some(&ua), None, 20)
                                .await
                        else {
                            continue;
                        };
                        if let Ok(mut store) = state.store.lock() {
                            match store.apply_subscription_payload(&sub, &body) {
                                Ok((updated, _)) => {
                                    state.push_log(
                                        "INFO",
                                        format!(
                                            "subscription: auto-refreshed [{}] ({} nodes via {})",
                                            updated.name, updated.node_count, via
                                        ),
                                    );
                                    refreshed_any = true;
                                }
                                Err(err) => {
                                    state.push_log(
                                        "WARN",
                                        format!(
                                            "subscription: auto-refresh skipped for [{}] ({})",
                                            sub.name, err
                                        ),
                                    );
                                }
                            }
                        }
                    }
                    if refreshed_any && !state.is_shutting_down() {
                        if let Err(err) = state.reload_core_if_running_async().await {
                            tracing::warn!(error = %err, "subscription: core reload after auto-refresh failed");
                            state.push_log(
                                "WARN",
                                format!("subscription: reload after auto-refresh failed ({err})"),
                            );
                        }
                        if !state.is_shutting_down() {
                            tray::emit_state_sync(&sub_handle);
                        }
                    }
                }
            });

            // Single-source adaptive background collector: persists closed core & local App Proxy
            // connections, syncs privileged service logs, keeps tray tooltip/icon updated (with
            // change deduplication), and adapts polling cadence across visible (1s), tray-active
            // transfer (2s), and tray-idle (6s) states.
            let bg_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(1));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut idle_tick_counter: u64 = 0;
                loop {
                    interval.tick().await;
                    let Some(state) = bg_handle.try_state::<AppState>() else {
                        continue;
                    };
                    if state.is_app_exiting() {
                        break;
                    }
                    let running = state.is_core_running();
                    // Fail-open guard: on Windows, if local sing-box dies unexpectedly while
                    // WinDivert App Proxy is capturing, immediately stop capture to prevent a blackhole.
                    if cfg!(target_os = "windows")
                        && state
                            .app_proxy_active
                            .load(std::sync::atomic::Ordering::Relaxed)
                        && !running
                    {
                        state
                            .app_proxy_active
                            .store(false, std::sync::atomic::Ordering::Relaxed);
                        let _ = state
                            .service_request(
                                bypax_ipc::ServiceCommand::StopAppProxy,
                                Duration::from_secs(2),
                            )
                            .await;
                        if state.is_shutting_down() {
                            state.push_log(
                                "INFO",
                                "app-proxy: paused capture during OS session shutdown",
                            );
                            continue;
                        }
                        state.push_log(
                            "WARN",
                            "app-proxy: paused capture because local proxy core stopped unexpectedly",
                        );
                        tray::emit_state_sync(&bg_handle);
                    }

                    if state.is_shutting_down() {
                        continue;
                    }

                    tray::check_idle_hidden_windows(&bg_handle);

                    let any_ui_visible = tray::has_visible_window(&bg_handle);
                    if !any_ui_visible {
                        idle_tick_counter = idle_tick_counter.wrapping_add(1);
                        let traffic_busy = state.last_known_traffic().is_some_and(|t| {
                            t.down_bytes_per_sec.saturating_add(t.up_bytes_per_sec) >= 32 * 1024
                                || t.active_connections > 0
                        });
                        let stride = if running && traffic_busy { 2 } else { 6 };
                        if idle_tick_counter % stride != 1 {
                            continue;
                        }
                    } else {
                        idle_tick_counter = 0;
                    }

                    if state.reconcile_session_netguard_disarm(
                        "netguard snapshot disarmed out-of-band",
                    ) {
                        tray::emit_state_sync(&bg_handle);
                    }

                    let capture = state.current_capture_mode();
                    let has_warn = state
                        .last_service_error
                        .lock()
                        .ok()
                        .and_then(|g| g.as_ref().map(|_| true))
                        .unwrap_or(false);
                    let (sys_proxy, main_node_name) = state
                        .store
                        .lock()
                        .ok()
                        .and_then(|store| {
                            let settings = store.load_settings().ok()?;
                            let active = store.get_main_target_label(&settings);
                            Some((settings.system_proxy_enabled, active))
                        })
                        .unwrap_or((false, String::new()));

                    let takeover_active = sys_proxy || capture != CaptureMode::Off;
                    tray::update_tray_icon_state(&bg_handle, takeover_active, has_warn);

                    let _ = state.collect_live_monitor_snapshot(None).await;

                    if running {
                        let capture_suffix = match capture {
                            CaptureMode::Tun => " [TUN]",
                            CaptureMode::Apps => " [Apps]",
                            CaptureMode::Off => {
                                if sys_proxy {
                                    " [Proxy ON]"
                                } else {
                                    ""
                                }
                            }
                        };
                        let tip = if main_node_name.is_empty() {
                            format!("Bypax - Running{}", capture_suffix)
                        } else {
                            format!("Bypax - {}{}", main_node_name, capture_suffix)
                        };
                        tray::update_tray_tooltip(&bg_handle, &tip);
                    } else {
                        tray::update_tray_tooltip(&bg_handle, "Bypax - Stopped");
                    }
                }
            });

            // Background priority-failover watchdog for custom Fallback outbound groups.
            let fw_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(5));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    interval.tick().await;
                    let Some(state) = fw_handle.try_state::<AppState>() else {
                        continue;
                    };
                    if state.is_app_exiting() {
                        break;
                    }
                    if state.is_shutting_down() || !state.is_core_running() {
                        continue;
                    }
                    let events = state.tick_fallback_groups().await;
                    if !events.is_empty() && !state.is_shutting_down() {
                        tray::emit_state_sync(&fw_handle);
                    }
                }
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_bootstrap_state,
            commands::import_nodes,
            commands::import_subscription,
            commands::refresh_subscription,
            commands::preview_subscription_refresh,
            commands::commit_subscription_refresh,
            commands::cancel_subscription_preview,
            commands::undo_subscription_refresh,
            commands::resolve_legacy_subscription_ownership,
            commands::list_subscription_undos,
            commands::update_subscription,
            commands::delete_subscription,
            commands::save_node,
            commands::batch_assign_routing,
            commands::delete_node,
            commands::select_main_node,
            commands::set_route_mode,
            commands::toggle_system_proxy,
            commands::toggle_tun,
            commands::set_capture_mode,
            commands::list_app_proxy_rules,
            commands::save_app_proxy_rule,
            commands::delete_app_proxy_rule,
            commands::reorder_app_proxy_rules,
            commands::list_app_presets,
            commands::toggle_app_preset,
            commands::test_app_proxy_rule,
            commands::list_running_processes,
            commands::list_installed_apps,
            commands::detect_external_children,
            commands::include_external_child,
            commands::ignore_external_child,
            commands::get_service_status,
            commands::probe_windivert_driver,
            commands::set_windivert_dir,
            commands::service_action,
            commands::open_windows_security,
            commands::get_cli_integration_info,
            commands::save_rule,
            commands::delete_rule,
            commands::list_rule_presets,
            commands::list_rule_sets,
            commands::apply_routing_strategy,
            commands::sync_rule_sets,
            commands::cancel_rule_set_sync,
            commands::run_speed_test,
            commands::cancel_speed_test,
            commands::test_route_target,
            commands::list_route_regression_cases,
            commands::save_route_regression_case,
            commands::delete_route_regression_case,
            commands::run_route_regression_cases,
            commands::save_inbound_port,
            commands::delete_inbound_port,
            commands::update_settings,
            commands::compile_preview,
            commands::run_preflight_check,
            commands::start_core,
            commands::stop_core,
            commands::connect_proxy,
            commands::disconnect_proxy,
            commands::check_core_update,
            commands::download_official_core,
            commands::import_core_binary,
            commands::check_xray_update,
            commands::download_official_xray,
            commands::import_xray_binary,
            commands::uninstall_xray_binary,
            commands::check_app_update,
            commands::download_app_update,
            commands::cancel_app_update,
            commands::get_app_update_state,
            commands::consume_update_result,
            commands::restart_to_update,
            commands::open_external_url,
            commands::save_proxy_chain,
            commands::delete_proxy_chain,
            commands::test_proxy_chain_delay,
            commands::list_groups,
            commands::save_group,
            commands::delete_group,
            commands::select_group_member,
            commands::probe_group_now,
            commands::probe_exit_ip,
            commands::run_batch_real_delay,
            commands::probe_single_exit_ip,
            commands::test_exit_ip_provider,
            commands::get_tray_snapshot,
            commands::get_live_traffic,
            commands::get_live_monitor,
            commands::get_connection_history,
            commands::get_platform_traffic,
            commands::clear_connection_history,
            commands::close_connection,
            commands::close_all_connections,
            commands::open_logs_dir,
            commands::clear_logs,
            commands::restore_netguard_now,
            commands::hide_to_tray,
            commands::show_main_window,
            commands::hide_tray_popup,
            commands::quit_app,
        ])
        .build(tauri::generate_context!())
        .expect("Failed to build Bypax desktop application");

    app.run(|app_handle, event| match event {
        RunEvent::ExitRequested { api, code, .. } => {
            let explicit_exit = code.is_some()
                || app_handle
                    .try_state::<AppState>()
                    .map(|st| st.is_app_exiting())
                    .unwrap_or(true);
            if explicit_exit {
                if let Some(state) = app_handle.try_state::<AppState>() {
                    state.mark_shutting_down();
                }
            } else {
                // Keep Bypax resident in the system tray / menu bar when all WebView windows
                // have been reclaimed to zero memory.
                api.prevent_exit();
            }
        }
        #[cfg(target_os = "macos")]
        RunEvent::Reopen {
            has_visible_windows,
            ..
        } if !has_visible_windows => {
            tray::show_main_window(app_handle);
        }
        RunEvent::Exit => {
            if let Some(state) = app_handle.try_state::<AppState>() {
                state.mark_shutting_down();
            }
            if let Some(guard) = app_handle.try_state::<CtlServerGuard>() {
                if let Ok(mut slot) = guard.0.lock() {
                    if let Some(tx) = slot.take() {
                        let _ = tx.send(());
                    }
                }
            }
            if let Some(state) = app_handle.try_state::<AppState>() {
                state.shutdown_cleanly();
            }
        }
        _ => {}
    });
}

fn clear_persisted_capture_flags(st: &AppState) {
    if let Ok(store) = st.store.lock() {
        if let Ok(mut updated) = store.load_settings() {
            if updated.app_proxy_enabled || updated.tun_enabled {
                updated.app_proxy_enabled = false;
                updated.tun_enabled = false;
                if let Err(err) = store.save_settings(&updated) {
                    tracing::warn!(error = %err, "failed to persist cleared capture flags");
                    st.push_log(
                        "WARN",
                        format!("startup: failed to persist capture fallback settings ({err})"),
                    );
                }
            }
        }
    }
}

fn log_startup_capture_fallback(st: &AppState, label: &str, err: &str) {
    if err.contains("UAC_CANCELLED") {
        st.push_log(
            "INFO",
            format!("startup: {label} elevation cancelled; fell back to capture off"),
        );
    } else {
        st.push_log(
            "WARN",
            format!("startup: {label} auto-restore failed ({err}); fell back to capture off"),
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupRestorePlan {
    Tun,
    AppProxy,
    LocalCoreOnly,
    None,
}

fn select_startup_restore_plan(settings: &bypax_core::model::AppSettings) -> StartupRestorePlan {
    if settings.tun_enabled {
        StartupRestorePlan::Tun
    } else if settings.app_proxy_enabled {
        StartupRestorePlan::AppProxy
    } else if settings.auto_start_core || settings.system_proxy_enabled {
        StartupRestorePlan::LocalCoreOnly
    } else {
        StartupRestorePlan::None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct InstanceConflictPayload {
    running_path: String,
    attempted_cwd: String,
}

fn should_show_main_window_on_second_instance(
    args: &[String],
    minimize_to_tray: bool,
    has_conflict: bool,
) -> bool {
    if has_conflict {
        return true;
    }
    let launched_via_autostart = args
        .iter()
        .any(|a| a == bypax_core::autostart::AUTOSTART_ARG);
    !(launched_via_autostart && minimize_to_tray)
}

fn clean_display_path(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy().to_string();
    #[cfg(target_os = "windows")]
    {
        if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            return stripped.to_string();
        }
    }
    raw
}

fn normalize_dir_for_compare(path: &std::path::Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut s = resolved.to_string_lossy().to_string();
    #[cfg(target_os = "windows")]
    {
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            s = stripped.to_string();
        }
        s = s.replace('/', "\\");
        while s.len() > 3 && s.ends_with('\\') {
            s.pop();
        }
        s.to_ascii_lowercase()
    }
    #[cfg(not(target_os = "windows"))]
    {
        while s.len() > 1 && s.ends_with('/') {
            s.pop();
        }
        s
    }
}

fn is_generic_system_cwd(norm_dir: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        matches!(
            norm_dir,
            "c:\\windows\\system32" | "c:\\windows\\syswow64" | "c:\\windows"
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        norm_dir == "/"
    }
}

fn resolve_attempted_exe_dir(
    args: &[String],
    cwd: &std::path::Path,
) -> Option<std::path::PathBuf> {
    let raw = args.first()?.trim();
    if raw.is_empty() {
        return None;
    }
    let candidate = std::path::Path::new(raw);
    let resolved = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else if candidate.components().count() > 1 {
        cwd.join(candidate)
    } else {
        let in_cwd = cwd.join(candidate);
        if in_cwd.is_file() {
            in_cwd
        } else {
            return None;
        }
    };
    resolved.parent().map(|p| p.to_path_buf())
}

fn detect_instance_path_conflict(
    running_exe: &std::path::Path,
    args: &[String],
    cwd: &str,
) -> Option<InstanceConflictPayload> {
    let running_dir = running_exe.parent()?;
    let norm_running = normalize_dir_for_compare(running_dir);
    let cwd_trimmed = cwd.trim();
    let cwd_path = std::path::Path::new(cwd_trimmed);

    if let Some(attempted_dir) = resolve_attempted_exe_dir(args, cwd_path) {
        let norm_attempted = normalize_dir_for_compare(&attempted_dir);
        if norm_attempted == norm_running {
            return None;
        }
        let reported_cwd = if cwd_trimmed.is_empty() {
            clean_display_path(&attempted_dir)
        } else {
            cwd_trimmed.to_string()
        };
        return Some(InstanceConflictPayload {
            running_path: clean_display_path(running_exe),
            attempted_cwd: reported_cwd,
        });
    }

    if cwd_trimmed.is_empty() {
        return None;
    }

    let norm_cwd = normalize_dir_for_compare(cwd_path);
    if norm_cwd == norm_running {
        return None;
    }

    let exe_name = if cfg!(target_os = "windows") {
        "bypax.exe"
    } else {
        "bypax"
    };
    let cwd_contains_exe = cwd_path.join(exe_name).is_file();
    if !cwd_contains_exe && is_generic_system_cwd(&norm_cwd) {
        return None;
    }

    Some(InstanceConflictPayload {
        running_path: clean_display_path(running_exe),
        attempted_cwd: cwd_trimmed.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bypax_core::model::AppSettings;
    use std::path::PathBuf;

    #[test]
    fn startup_restore_plan_eliminates_double_start_for_app_proxy() {
        let mut s = AppSettings {
            tun_enabled: false,
            app_proxy_enabled: true,
            auto_start_core: true,
            system_proxy_enabled: true,
            ..AppSettings::default()
        };
        assert_eq!(select_startup_restore_plan(&s), StartupRestorePlan::AppProxy);

        s.tun_enabled = true;
        assert_eq!(select_startup_restore_plan(&s), StartupRestorePlan::Tun);

        s.tun_enabled = false;
        s.app_proxy_enabled = false;
        assert_eq!(
            select_startup_restore_plan(&s),
            StartupRestorePlan::LocalCoreOnly
        );

        s.auto_start_core = false;
        s.system_proxy_enabled = false;
        assert_eq!(select_startup_restore_plan(&s), StartupRestorePlan::None);
    }

    #[test]
    fn single_instance_conflict_ignores_same_dir_and_same_binary() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir_a = tmp.path().join("BypaxA");
        let dir_b = tmp.path().join("BypaxB");
        std::fs::create_dir_all(&dir_a).expect("mkdir a");
        std::fs::create_dir_all(&dir_b).expect("mkdir b");
        let exe_name = if cfg!(target_os = "windows") {
            "bypax.exe"
        } else {
            "bypax"
        };
        let exe_a = dir_a.join(exe_name);
        std::fs::write(&exe_a, b"stub").expect("write exe a");

        // Same directory -> no conflict.
        assert_eq!(
            detect_instance_path_conflict(&exe_a, &[], &dir_a.to_string_lossy()),
            None
        );

        // Trailing separator (and case variation on Windows) -> no conflict.
        let mut same_variant = dir_a.to_string_lossy().to_string();
        if cfg!(target_os = "windows") {
            same_variant = format!("{}\\", same_variant.to_ascii_lowercase());
        } else {
            same_variant = format!("{}/", same_variant);
        }
        assert_eq!(detect_instance_path_conflict(&exe_a, &[], &same_variant), None);

        // Same executable launched from another working directory -> no conflict.
        let args_same = vec![exe_a.to_string_lossy().to_string()];
        assert_eq!(
            detect_instance_path_conflict(&exe_a, &args_same, &dir_b.to_string_lossy()),
            None
        );

        // Empty cwd and empty args -> no conflict.
        assert_eq!(detect_instance_path_conflict(&exe_a, &[], "   "), None);
    }

    #[test]
    fn single_instance_conflict_detects_different_folder_and_serializes_payload() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir_a = tmp.path().join("BypaxMain");
        let dir_b = tmp.path().join("BypaxPortable");
        std::fs::create_dir_all(&dir_a).expect("mkdir a");
        std::fs::create_dir_all(&dir_b).expect("mkdir b");
        let exe_name = if cfg!(target_os = "windows") {
            "bypax.exe"
        } else {
            "bypax"
        };
        let exe_a = dir_a.join(exe_name);
        let exe_b = dir_b.join(exe_name);
        std::fs::write(&exe_a, b"stub-a").expect("write exe a");
        std::fs::write(&exe_b, b"stub-b").expect("write exe b");

        let conflict = detect_instance_path_conflict(&exe_a, &[], &dir_b.to_string_lossy())
            .expect("expected conflict for distinct portable dir");
        assert_eq!(conflict.running_path, clean_display_path(&exe_a));
        assert_eq!(conflict.attempted_cwd, dir_b.to_string_lossy());

        let json_val = serde_json::to_value(&conflict).expect("serialize payload");
        assert_eq!(json_val["runningPath"], clean_display_path(&exe_a));
        assert_eq!(json_val["attemptedCwd"], dir_b.to_string_lossy().as_ref());

        // Distinct binary passed in args[0] even from a third cwd -> conflict.
        let dir_c = tmp.path().join("NeutralCwd");
        std::fs::create_dir_all(&dir_c).expect("mkdir c");
        let args_b = vec![exe_b.to_string_lossy().to_string()];
        let conflict_args =
            detect_instance_path_conflict(&exe_a, &args_b, &dir_c.to_string_lossy())
                .expect("expected conflict when args[0] points to another binary");
        assert_eq!(conflict_args.attempted_cwd, dir_c.to_string_lossy());
    }

    #[test]
    fn single_instance_conflict_ignores_generic_system_cwd_without_binary() {
        let running = if cfg!(target_os = "windows") {
            PathBuf::from(r"C:\Program Files\Bypax\bypax.exe")
        } else {
            PathBuf::from("/opt/bypax/bypax")
        };
        let generic_cwd = if cfg!(target_os = "windows") {
            r"C:\Windows\System32"
        } else {
            "/"
        };
        assert_eq!(
            detect_instance_path_conflict(&running, &[], generic_cwd),
            None
        );
    }

    #[test]
    fn second_instance_window_visibility_suppresses_autostart_when_minimized_to_tray() {
        let autostart_args = vec![
            "/Applications/Bypax.app/Contents/MacOS/bypax".to_string(),
            bypax_core::autostart::AUTOSTART_ARG.to_string(),
        ];
        let manual_args = vec!["/Applications/Bypax.app/Contents/MacOS/bypax".to_string()];

        assert!(!should_show_main_window_on_second_instance(
            &autostart_args,
            true,
            false
        ));
        assert!(should_show_main_window_on_second_instance(
            &autostart_args,
            false,
            false
        ));
        assert!(should_show_main_window_on_second_instance(
            &autostart_args,
            true,
            true
        ));
        assert!(should_show_main_window_on_second_instance(
            &manual_args,
            true,
            false
        ));
    }

    #[test]
    fn single_instance_plugin_precedes_app_state_initialize() {
        let src = include_str!("lib.rs");
        let run_fn_start = src.find("pub fn run()").expect("run() definition");
        let run_body = &src[run_fn_start..];
        let single_instance_pos = run_body
            .find("tauri_plugin_single_instance::init")
            .expect("single-instance plugin registration");
        let dialog_pos = run_body
            .find("tauri_plugin_dialog::init")
            .expect("dialog plugin registration");
        let setup_pos = run_body.find(".setup(|app|").expect("app setup closure");
        let init_pos = run_body
            .find("let app_state = AppState::initialize()")
            .expect("AppState::initialize() call");

        assert!(
            single_instance_pos < dialog_pos,
            "tauri_plugin_single_instance must be registered before other plugins"
        );
        assert!(
            single_instance_pos < setup_pos && setup_pos < init_pos,
            "AppState::initialize() must run inside .setup() after single-instance enforcement"
        );
    }
}
