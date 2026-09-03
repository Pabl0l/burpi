pub mod handlers;
pub mod test_metrics;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::response::Html;
use axum::routing::get;
use axum::Router;
use parking_lot::RwLock;
use tokio::net::TcpListener;

use crate::shared::storage::ProjectStorage;

/// Shared application state accessible from all handlers.
pub struct AppState {
    pub storage: Arc<ProjectStorage>,
    pub reports_dir: PathBuf,
    pub test_metrics: Arc<RwLock<Option<test_metrics::TestMetrics>>>,
}

/// Starts the Burpi web dashboard server.
pub async fn start_server(
    host: &str,
    port: u16,
    project_dir: &str,
    reports_dir: Option<&str>,
) -> crate::shared::error::BurpResult<()> {
    let storage_path = PathBuf::from(project_dir);
    std::fs::create_dir_all(&storage_path).map_err(|e| {
        crate::shared::error::BurpError::Storage(format!(
            "Cannot create project dir {}: {e}",
            storage_path.display()
        ))
    })?;

    let storage = Arc::new(ProjectStorage::open(&storage_path)?);

    let reports = match reports_dir {
        Some(dir) => PathBuf::from(dir),
        None => {
            let mut p = storage_path.clone();
            p.push("reports");
            p
        }
    };
    std::fs::create_dir_all(&reports).ok();

    // Collect test metrics on startup (runs cargo test + clippy)
    println!("[*] Running tests and collecting metrics...");
    let metrics = test_metrics::collect_test_metrics();
    println!(
        "[+] Tests: {} passed, {} failed, {:.1}% pass rate",
        metrics.summary.passed, metrics.summary.failed, metrics.summary.pass_rate
    );
    println!(
        "[+] Clippy: {} warnings, {} errors",
        metrics.clippy.warnings, metrics.clippy.errors
    );
    let test_metrics = Arc::new(RwLock::new(Some(metrics)));

    let state = Arc::new(AppState {
        storage,
        reports_dir: reports,
        test_metrics,
    });

    let app = Router::new()
        .route("/", get(index_page))
        .route("/api/metrics", get(handlers::get_metrics))
        .route("/api/flows", get(handlers::get_flows))
        .route("/api/flows/{id}", get(handlers::get_flow))
        .route("/api/findings", get(handlers::get_findings))
        .route("/api/reports", get(handlers::list_reports))
        .route("/api/reports/{filename}", get(handlers::get_report))
        .route("/api/changelog", get(handlers::get_changelog))
        .route("/api/test-metrics", get(handlers::get_test_metrics))
        .route(
            "/api/test-metrics/refresh",
            get(handlers::refresh_test_metrics),
        )
        .with_state(state);

    let addr: SocketAddr = format!("{host}:{port}").parse().map_err(|e| {
        crate::shared::error::BurpError::InvalidInput(format!("Invalid address {host}:{port}: {e}"))
    })?;

    println!("\n[+] Burpi Web Dashboard running at http://{addr}\n");

    let listener = TcpListener::bind(addr).await.map_err(|e| {
        crate::shared::error::BurpError::Connection(format!("Cannot bind to {addr}: {e}"))
    })?;

    axum::serve(listener, app)
        .await
        .map_err(|e| crate::shared::error::BurpError::Connection(format!("Server error: {e}")))?;

    Ok(())
}

/// Serves the embedded dashboard HTML.
async fn index_page() -> Html<&'static str> {
    Html(include_str!("static/index.html"))
}
