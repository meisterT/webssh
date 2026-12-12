use std::sync::Arc;

use clap::Parser;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use webssh::audit::AuditLogger;
use webssh::config::ServerConfig;
use webssh::inventory::InventoryManager;
use webssh::server::{AppState, build_router};
use webssh::session::SessionRegistry;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("webssh=info,tower_http=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let config = Arc::new(ServerConfig::parse());
    let audit = AuditLogger::open(config.audit_log.as_deref())?;

    let inventory = Arc::new(InventoryManager::new(Arc::clone(&config)));
    inventory.refresh_now().await;
    let _inv_watcher = inventory.spawn_watcher();

    let sessions = SessionRegistry::new(Arc::clone(&config), Arc::clone(&inventory), audit.clone());
    let _reaper = sessions.spawn_reaper();

    let state = AppState {
        config: Arc::clone(&config),
        inventory: Arc::clone(&inventory),
        sessions: Arc::clone(&sessions),
        audit,
    };
    let app = build_router(state);

    let listener = TcpListener::bind(config.bind).await?;
    let addr = listener.local_addr()?;

    if config.dev_no_auth {
        tracing::warn!(
            %addr,
            "webssh listening with --dev-no-auth (DO NOT expose publicly without nginx auth)"
        );
    } else {
        tracing::info!(
            %addr,
            header = %config.remote_user_header,
            base_path = %config.base_path,
            "webssh listening (upstream proxy auth enabled)"
        );
    }

    if let Some(n) = config.local {
        tracing::info!("local demo mode active ({n} PTYs): open http://{addr}/terminal/local");
    }

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    tracing::info!("shutting down active fleet rooms");
    sessions.close_all().await;
    Ok(())
}

async fn shutdown_signal() {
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
