use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use super::AppState;

#[derive(Serialize)]
pub struct MetricsResponse {
    pub flow_count: usize,
    pub finding_count: usize,
    pub storage_size_bytes: u64,
    pub storage_size_human: String,
    pub uptime_seconds: u64,
    pub server_start: String,
}

static SERVER_START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

fn get_start_time() -> std::time::Instant {
    *SERVER_START.get_or_init(std::time::Instant::now)
}

fn human_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;
    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// GET /api/metrics — Real-time project metrics from storage + JSON reports.
pub async fn get_metrics(
    State(state): State<Arc<AppState>>,
) -> Result<Json<MetricsResponse>, (StatusCode, String)> {
    let elapsed = get_start_time().elapsed().as_secs();
    let size = state.storage.size_on_disk();

    // Count findings from storage + JSON report files
    let mut finding_count = state.storage.finding_count();
    if let Ok(entries) = std::fs::read_dir(&state.reports_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                if let Ok(content) = std::fs::read(&path) {
                    if let Ok(items) = serde_json::from_slice::<Vec<serde_json::Value>>(&content) {
                        finding_count += items.len();
                    }
                }
            }
        }
    }

    Ok(Json(MetricsResponse {
        flow_count: state.storage.flow_count(),
        finding_count,
        storage_size_bytes: size,
        storage_size_human: human_size(size),
        uptime_seconds: elapsed,
        server_start: chrono::Utc::now()
            .checked_sub_signed(chrono::Duration::seconds(elapsed as i64))
            .unwrap_or_else(chrono::Utc::now)
            .to_rfc3339(),
    }))
}

#[derive(Serialize)]
pub struct FlowResponse {
    pub id: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub timestamp: String,
    pub elapsed_ms: Option<u64>,
    pub tags: Vec<String>,
}

/// GET /api/flows — List recent flows from storage.
pub async fn get_flows(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<FlowResponse>>, (StatusCode, String)> {
    let flows = state.storage.list_flows(100).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Storage error: {e}"),
        )
    })?;

    let result: Vec<FlowResponse> = flows
        .iter()
        .map(|f| FlowResponse {
            id: f.id.to_string(),
            method: f.request.method.to_string(),
            url: f.request.url.to_string(),
            status: f.response.as_ref().map(|r| r.status_code),
            timestamp: f.request.timestamp.to_rfc3339(),
            elapsed_ms: f.elapsed_ms,
            tags: f.tags.clone(),
        })
        .collect();

    Ok(Json(result))
}

/// GET /api/flows/:id — Get a single flow by ID.
pub async fn get_flow(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let flow = state.storage.get_flow(&id).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Storage error: {e}"),
        )
    })?;

    match flow {
        Some(f) => {
            let val = serde_json::to_value(&f).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Serialize error: {e}"),
                )
            })?;
            Ok(Json(val))
        }
        None => Err((StatusCode::NOT_FOUND, "Flow not found".into())),
    }
}

#[derive(Serialize)]
pub struct FindingResponse {
    pub id: String,
    pub finding: serde_json::Value,
}

/// GET /api/findings — List all findings from storage + JSON report files.
pub async fn get_findings(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<FindingResponse>>, (StatusCode, String)> {
    let mut result: Vec<FindingResponse> = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();

    // 1. Read from sled storage
    if let Ok(findings) = state.storage.list_findings() {
        for (id, json) in findings {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&json) {
                seen_ids.insert(id.clone());
                result.push(FindingResponse { id, finding: val });
            }
        }
    }

    // 2. Also read from JSON report files in reports directory
    if let Ok(entries) = std::fs::read_dir(&state.reports_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                if let Ok(content) = std::fs::read(&path) {
                    if let Ok(items) = serde_json::from_slice::<Vec<serde_json::Value>>(&content) {
                        for item in items {
                            let id = item
                                .get("id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown")
                                .to_string();
                            if !seen_ids.contains(&id) {
                                seen_ids.insert(id.clone());
                                result.push(FindingResponse { id, finding: item });
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(Json(result))
}

#[derive(Serialize)]
pub struct ReportEntry {
    pub filename: String,
    pub size_bytes: u64,
    pub modified: String,
}

/// GET /api/reports — List report files in the reports directory.
pub async fn list_reports(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<ReportEntry>>, (StatusCode, String)> {
    let dir = &state.reports_dir;
    let mut entries = Vec::new();

    if dir.is_dir() {
        for entry in std::fs::read_dir(dir).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Cannot read reports dir: {e}"),
            )
        })? {
            let entry = entry.map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Dir entry error: {e}"),
                )
            })?;
            let meta = entry.metadata().map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Meta error: {e}"),
                )
            })?;
            if meta.is_file() {
                let name = entry.file_name().to_string_lossy().to_string();
                let modified = meta
                    .modified()
                    .map(|t| {
                        let dt: chrono::DateTime<chrono::Utc> = t.into();
                        dt.to_rfc3339()
                    })
                    .unwrap_or_default();
                entries.push(ReportEntry {
                    filename: name,
                    size_bytes: meta.len(),
                    modified,
                });
            }
        }
    }

    entries.sort_by(|a, b| b.modified.cmp(&a.modified));
    Ok(Json(entries))
}

/// GET /api/reports/:filename — Serve a report file.
pub async fn get_report(
    State(state): State<Arc<AppState>>,
    Path(filename): Path<String>,
) -> Result<String, (StatusCode, String)> {
    // Prevent path traversal
    if filename.contains("..") || filename.contains('/') || filename.contains('\\') {
        return Err((StatusCode::BAD_REQUEST, "Invalid filename".into()));
    }

    let path = state.reports_dir.join(&filename);
    if !path.exists() {
        return Err((StatusCode::NOT_FOUND, "Report not found".into()));
    }

    let content = std::fs::read_to_string(&path).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Cannot read report: {e}"),
        )
    })?;

    Ok(content)
}

#[derive(Serialize, Deserialize)]
pub struct ChangelogEntry {
    pub version: String,
    pub date: String,
    pub sections: Vec<ChangelogSection>,
}

#[derive(Serialize, Deserialize)]
pub struct ChangelogSection {
    pub title: String,
    pub items: Vec<String>,
}

/// GET /api/changelog — Parse releases.md and return structured changelog.
pub async fn get_changelog(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<ChangelogEntry>>, (StatusCode, String)> {
    // Look for releases.md in project root (parent of storage dir)
    let project_root = state.reports_dir.parent().unwrap_or(&state.reports_dir);

    let candidates = [
        project_root.join("releases.md"),
        project_root.join("RELEASES.md"),
        project_root.join("CHANGELOG.md"),
        std::env::current_dir()
            .unwrap_or_default()
            .join("releases.md"),
        std::env::current_dir()
            .unwrap_or_default()
            .join("RELEASES.md"),
        std::env::current_dir()
            .unwrap_or_default()
            .join("CHANGELOG.md"),
    ];

    let mut content = String::new();
    for path in &candidates {
        if path.exists() {
            content = std::fs::read_to_string(path).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Cannot read {}: {e}", path.display()),
                )
            })?;
            break;
        }
    }

    if content.is_empty() {
        return Ok(Json(Vec::new()));
    }

    let entries = parse_changelog(&content);
    Ok(Json(entries))
}

fn parse_changelog(content: &str) -> Vec<ChangelogEntry> {
    let mut entries = Vec::new();
    let mut current_entry: Option<ChangelogEntry> = None;
    let mut current_section: Option<ChangelogSection> = None;

    for line in content.lines() {
        let trimmed = line.trim();

        // Match version headers like: ## [1.1.1] - 2026-08-30
        if trimmed.starts_with("## [") {
            // Save previous entry
            if let Some(mut entry) = current_entry.take() {
                if let Some(section) = current_section.take() {
                    if !section.items.is_empty() {
                        entry.sections.push(section);
                    }
                }
                entries.push(entry);
            }

            if let Some(rest) = trimmed.strip_prefix("## [") {
                if let Some(bracket_end) = rest.find(']') {
                    let version = rest[..bracket_end].to_string();
                    let date = rest[bracket_end..]
                        .trim_start_matches("]")
                        .trim_start_matches(" - ")
                        .trim()
                        .to_string();
                    current_entry = Some(ChangelogEntry {
                        version,
                        date,
                        sections: Vec::new(),
                    });
                }
            }
        }
        // Match section headers like: ### Added, ### Fixed, ### Changed
        else if let Some(title) = trimmed.strip_prefix("### ") {
            if let Some(entry) = current_entry.as_mut() {
                // Save previous section
                if let Some(section) = current_section.take() {
                    if !section.items.is_empty() {
                        entry.sections.push(section);
                    }
                }
                current_section = Some(ChangelogSection {
                    title: title.to_string(),
                    items: Vec::new(),
                });
            }
        }
        // Match list items like: - Something
        else if let Some(item) = trimmed.strip_prefix("- ") {
            if let Some(ref mut section) = current_section {
                section.items.push(item.to_string());
            }
        }
    }

    // Push last entry
    if let Some(mut entry) = current_entry.take() {
        if let Some(section) = current_section.take() {
            if !section.items.is_empty() {
                entry.sections.push(section);
            }
        }
        entries.push(entry);
    }

    entries
}

/// GET /api/test-metrics — Return cached test metrics (collected at startup).
pub async fn get_test_metrics(
    State(state): State<Arc<AppState>>,
) -> Result<Json<super::test_metrics::TestMetrics>, (StatusCode, String)> {
    let metrics = state.test_metrics.read();
    match metrics.as_ref() {
        Some(m) => Ok(Json(m.clone())),
        None => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Test metrics not yet available".into(),
        )),
    }
}

/// GET /api/test-metrics/refresh — Re-run tests and update metrics.
pub async fn refresh_test_metrics(
    State(state): State<Arc<AppState>>,
) -> Result<Json<super::test_metrics::TestMetrics>, (StatusCode, String)> {
    let metrics = super::test_metrics::collect_test_metrics();
    let mut cache = state.test_metrics.write();
    *cache = Some(metrics.clone());
    Ok(Json(metrics))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_changelog_basic() {
        let md = r#"# Changelog

## [1.1.1] - 2026-08-30

### Added
- Feature A
- Feature B

### Fixed
- Bug X

## [1.0.0] - 2026-08-28

### Added
- Initial release
"#;
        let entries = parse_changelog(md);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].version, "1.1.1");
        assert_eq!(entries[0].date, "2026-08-30");
        assert_eq!(entries[0].sections.len(), 2);
        assert_eq!(entries[0].sections[0].title, "Added");
        assert_eq!(entries[0].sections[0].items.len(), 2);
        assert_eq!(entries[0].sections[1].title, "Fixed");
        assert_eq!(entries[0].sections[1].items, vec!["Bug X"]);
        assert_eq!(entries[1].version, "1.0.0");
    }

    #[test]
    fn human_size_formatting() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1536), "1.5 KB");
        assert_eq!(human_size(2_097_152), "2.0 MB");
        assert_eq!(human_size(1_073_741_824), "1.0 GB");
    }

    #[test]
    fn parse_changelog_empty() {
        let entries = parse_changelog("# Just a title\n");
        assert!(entries.is_empty());
    }
}
