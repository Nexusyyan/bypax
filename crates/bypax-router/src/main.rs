use anyhow::{Context, Result};
use bypax_ipc::{CtlHandler, CtlIpcServer};
use bypax_router::runtime::RouterRuntime;
use bypax_router::server::build_http_router;
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::oneshot;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

fn default_router_runtime_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
        let dir = PathBuf::from(xdg);
        if !dir.as_os_str().is_empty() {
            return dir.join("bypax");
        }
    }
    std::env::temp_dir().join("bypax")
}

fn is_non_loopback_plaintext_bind(addr: &SocketAddr) -> bool {
    !addr.ip().is_loopback()
}

#[derive(Parser, Debug)]
#[command(
    name = "bypax-routerd",
    version,
    about = "Bypax headless OpenWrt/Linux transparent gateway, multi-port router, and Web UI daemon"
)]
struct Args {
    /// Persistent configuration directory (SQLite DB, .srs cache, geo CIDRs, tokens)
    #[arg(long, env = "BYPAX_ROUTER_DATA_DIR", default_value = "/etc/bypax")]
    data_dir: PathBuf,

    /// Volatile runtime directory (tmpfs recommended: active-config.json, cache.db, logs, ctl socket)
    #[arg(long, env = "BYPAX_ROUTER_RUNTIME_DIR")]
    runtime_dir: Option<PathBuf>,

    /// Directory containing built Studio Slate Web UI assets (dist/)
    #[arg(long, env = "BYPAX_ROUTER_WEB_DIR")]
    web_dir: Option<PathBuf>,

    /// HTTP listen address for Web UI, RPC API, and subscription export.
    /// Defaults to 0.0.0.0:8880 for LAN router deployments; bind to a specific LAN/WireGuard IP
    /// or place behind a TLS reverse proxy if reachable from untrusted networks.
    #[arg(long, env = "BYPAX_ROUTER_LISTEN", default_value = "0.0.0.0:8880")]
    listen: String,

    /// Disable kernel nftables management (for shadow/dry-run testing without touching firewall)
    #[arg(long)]
    no_firewall: bool,

    /// Do not auto-start sing-box on boot (wait for explicit start via Web UI or CLI)
    #[arg(long)]
    no_autostart: bool,

    /// Print the persistent API & subscription token paths and exit
    #[arg(long)]
    show_token_paths: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();

    let runtime_dir = args.runtime_dir.unwrap_or_else(default_router_runtime_dir);
    let manage_fw = !args.no_firewall;
    let runtime = RouterRuntime::initialize(args.data_dir.clone(), runtime_dir.clone(), manage_fw)?;

    if args.show_token_paths {
        println!("api_token={}", args.data_dir.join("api.token").display());
        println!("sub_token={}", args.data_dir.join("sub.token").display());
        return Ok(());
    }

    let web_dir = args.web_dir.or_else(|| {
        let default_dir = PathBuf::from("/usr/share/bypax/web");
        if default_dir.is_dir() {
            Some(default_dir)
        } else {
            None
        }
    });

    // Ensure router.web_port reflects the actual bound port in settings for subscription URLs.
    let listen_addr: SocketAddr = args
        .listen
        .parse()
        .with_context(|| format!("invalid --listen address: {}", args.listen))?;
    if is_non_loopback_plaintext_bind(&listen_addr) {
        warn!(
            listen = %listen_addr,
            "bypax-routerd is binding plaintext HTTP on a non-loopback address; restrict access to trusted LAN/VPN interfaces or terminate TLS via a reverse proxy, and authenticate requests with Authorization: Bearer"
        );
    }
    if let Ok(store) = runtime.store.lock() {
        if let Ok(mut s) = store.load_settings() {
            if s.router.web_port != listen_addr.port() {
                s.router.web_port = listen_addr.port();
                let _ = store.save_settings(&s);
            }
        }
    }

    // Start Plane 2 local Unix socket control server for `bypax-cli`.
    let ctl_socket = runtime_dir.join("bypax-ctl.sock");
    let (ipc_tx, ipc_rx) = oneshot::channel();
    let ipc_server = CtlIpcServer::new(
        ctl_socket.to_string_lossy().to_string(),
        Arc::clone(&runtime) as Arc<dyn CtlHandler>,
    );
    let ipc_task = tokio::spawn(async move {
        if let Err(err) = ipc_server.run(ipc_rx).await {
            error!(error = %err, "router Plane 2 IPC server exited");
        }
    });

    let _watchdog = runtime.spawn_watchdog();
    let _geo_sched = runtime.spawn_geo_scheduler();
    let _fw_dns_refresher = runtime.spawn_firewall_dns_refresher();

    if !args.no_autostart && runtime.core_manager.is_installed() {
        match runtime.start_or_reload_transactional(true).await {
            Ok((_, report)) if report.ok => info!("bypax-routerd core started cleanly"),
            Ok((_, report)) => {
                error!(stderr = %report.stderr, "sing-box preflight failed on boot; continuing in Web UI recovery mode")
            }
            Err(err) => {
                error!(error = %err, "failed to auto-start core on boot; continuing in Web UI recovery mode")
            }
        }
    } else if !runtime.core_manager.is_installed() {
        info!("sing-box binary not found yet; waiting for binary installation via Web UI or CLI");
    }

    let app = build_http_router(Arc::clone(&runtime), web_dir);
    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("failed to bind HTTP server on {}", listen_addr))?;
    info!(
        listen = %listen_addr,
        ctl_socket = %ctl_socket.display(),
        manage_firewall = manage_fw,
        "bypax-routerd ready"
    );

    let shutdown_runtime = Arc::clone(&runtime);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            wait_shutdown_signal().await;
            info!("shutdown signal received; executing Fail-Open teardown");
            shutdown_runtime.stop_core_fail_open().await;
        })
        .await?;

    let _ = ipc_tx.send(());
    let _ = ipc_task.await;
    Ok(())
}

async fn wait_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_loopback_plaintext_bind_detection_is_accurate() {
        assert!(!is_non_loopback_plaintext_bind(
            &"127.0.0.1:8880".parse().unwrap()
        ));
        assert!(!is_non_loopback_plaintext_bind(
            &"[::1]:8880".parse().unwrap()
        ));
        assert!(is_non_loopback_plaintext_bind(
            &"0.0.0.0:8880".parse().unwrap()
        ));
        assert!(is_non_loopback_plaintext_bind(
            &"192.168.1.1:8880".parse().unwrap()
        ));
    }

    #[test]
    fn default_router_runtime_dir_ends_with_bypax() {
        let dir = default_router_runtime_dir();
        assert_eq!(dir.file_name().and_then(|s| s.to_str()), Some("bypax"));
    }
}
