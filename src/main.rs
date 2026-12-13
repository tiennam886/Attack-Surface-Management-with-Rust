mod discovery;
mod event_bus;
mod exposure;
mod models;
mod monitoring;
mod nuclei;
mod passive;
mod storage;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{Html, IntoResponse},
    routing::{delete, get, patch, post, put},
    Json, Router,
};
use chrono::Utc;
use models::{
    BaselineRequest, ChangeEvent, ChangeType, DiscoverRequest, EasmState, ExposureScanRequest,
    ImportNucleiTemplateRequest, PipelineRunRequest, RunNucleiScanRequest, ScanPreset,
    ScopeConfig, Severity, UpdateFindingStatusRequest,
};
use storage::JsonStore;
use tower_http::cors::CorsLayer;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

const INDEX_HTML: &str = include_str!("../static/index.html");

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse().unwrap()))
        .init();

    let data_path =
        std::env::var("EASM_DATA_FILE").unwrap_or_else(|_| "data/easm_state.json".to_string());
    let store = JsonStore::load_or_init(&data_path)
        .await
        .expect("Failed to initialize JSON state store");

    let app = Router::new()
        .route("/", get(serve_index))
        .route("/api/state", get(get_state))
        .route("/api/state/save", post(save_state))
        .route("/api/state/reload", post(reload_state))
        .route("/api/state/import", post(import_state))
        .route("/api/scope", put(update_scope))
        .route("/api/pipeline/run", post(run_pipeline))
        .route("/api/discover", post(run_discovery))
        .route("/api/monitoring/baseline", post(create_baseline))
        .route("/api/monitoring/drift", post(run_drift_check))
        .route("/api/exposure/scan", post(run_exposure_scan))
        .route("/api/findings/:id", patch(update_finding_status))
        .route("/api/nuclei/templates", post(import_nuclei_template))
        .route("/api/nuclei/templates/:id", delete(delete_nuclei_template))
        .route("/api/nuclei/scan", post(run_nuclei_scan))
        .layer(CorsLayer::permissive())
        .with_state(store);

    let addr = "0.0.0.0:3000";
    tracing::info!("Rust EASM Web Dashboard listening on http://{addr}");
    tracing::info!("JSON persistence file: {data_path}");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Failed to bind TCP listener");
    axum::serve(listener, app).await.expect("Server error");
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn get_state(State(store): State<JsonStore>) -> impl IntoResponse {
    let guard = store.state.read().await;
    Json(guard.clone())
}

async fn save_state(State(store): State<JsonStore>) -> impl IntoResponse {
    match store.save().await {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "status": "saved" }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
    }
}

async fn reload_state(State(store): State<JsonStore>) -> impl IntoResponse {
    match store.reload().await {
        Ok(state) => (StatusCode::OK, Json(state)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
    }
}

async fn import_state(
    State(store): State<JsonStore>,
    Json(new_state): Json<EasmState>,
) -> impl IntoResponse {
    match store.replace_state(new_state).await {
        Ok(state) => (StatusCode::OK, Json(state)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
    }
}

async fn update_scope(
    State(store): State<JsonStore>,
    Json(scope): Json<ScopeConfig>,
) -> impl IntoResponse {
    if let Err(e) = event_bus::compile_blacklist(&scope.blacklist_patterns) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response();
    }

    {
        let mut state = store.state.write().await;
        state.scope_config = ScopeConfig {
            blacklist_patterns: scope.blacklist_patterns,
            allow_private_ips: scope.allow_private_ips,
            max_depth: scope.max_depth.clamp(1, 3),
        };
    }

    if let Err(e) = store.save().await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response();
    }

    let state = store.state.read().await.clone();
    (StatusCode::OK, Json(state)).into_response()
}

async fn run_pipeline(
    State(store): State<JsonStore>,
    Json(req): Json<PipelineRunRequest>,
) -> impl IntoResponse {
    let effective_scope = {
        let state = store.state.read().await;
        ScopeConfig {
            blacklist_patterns: req
                .blacklist_patterns
                .unwrap_or_else(|| state.scope_config.blacklist_patterns.clone()),
            allow_private_ips: req
                .allow_private_ips
                .unwrap_or(state.scope_config.allow_private_ips),
            max_depth: req.max_depth.unwrap_or(state.scope_config.max_depth).clamp(1, 3),
        }
    };

    let output = match event_bus::run_event_pipeline(
        &req.domain,
        req.preset.clone(),
        req.discovery_mode,
        req.wordlist,
        &effective_scope,
    )
    .await
    {
        Ok(out) => out,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response()
        }
    };

    let now = Utc::now();
    {
        let mut state = store.state.write().await;
        state.scope_config = effective_scope;

        let root = discovery::clean_domain_input(&req.domain);
        if !root.is_empty() && !state.target_domains.contains(&root) {
            state.target_domains.push(root);
        }

        for item in output.assets {
            if let Some(existing) = state.assets.iter_mut().find(|a| a.hostname == item.hostname) {
                existing.ip_addresses = item.ip_addresses;
                existing.dns_records = item.dns_records;
                if !item.open_ports.is_empty() {
                    existing.open_ports = item.open_ports;
                }
                existing.http_status = item.http_status.or(existing.http_status);
                existing.technologies = item.technologies;
                for src in item.discovery_sources {
                    if !existing.discovery_sources.contains(&src) {
                        existing.discovery_sources.push(src);
                    }
                }
                existing.last_seen = now;
                existing.active = true;
            } else {
                state.change_events.insert(
                    0,
                    ChangeEvent {
                        id: Uuid::new_v4().to_string(),
                        timestamp: now,
                        hostname: item.hostname.clone(),
                        change_type: ChangeType::NewAsset,
                        severity: Severity::Medium,
                        summary: format!("Discovered new asset: {}", item.hostname),
                        details: format!("Resolved IPs: {:?}", item.ip_addresses),
                    },
                );
                state.assets.push(item);
            }
        }

        for finding in output.findings.into_iter().rev() {
            state.findings.insert(0, finding);
        }

        let mut record = output.record;
        if req.preset == ScanPreset::FullAudit {
            if let Some(latest_baseline) = state.baselines.first().cloned() {
                let drift_events = monitoring::detect_drift(&latest_baseline, &state.assets);
                record.drift_events_generated = drift_events.len();
                for ev in drift_events.into_iter().rev() {
                    state.change_events.insert(0, ev);
                }
            }
        }

        state.pipeline_runs.insert(0, record);
        if state.pipeline_runs.len() > 25 {
            state.pipeline_runs.truncate(25);
        }
    }

    if let Err(e) = store.save().await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response();
    }

    let state = store.state.read().await.clone();
    (StatusCode::OK, Json(state)).into_response()
}

async fn run_discovery(
    State(store): State<JsonStore>,
    Json(req): Json<DiscoverRequest>,
) -> impl IntoResponse {
    let discovered =
        discovery::discover_domain_assets(&req.domain, req.wordlist, req.discovery_mode).await;
    let now = Utc::now();

    {
        let mut state = store.state.write().await;
        let root = discovery::clean_domain_input(&req.domain);
        if !root.is_empty() && !state.target_domains.contains(&root) {
            state.target_domains.push(root);
        }

        for item in discovered {
            if let Some(existing) = state.assets.iter_mut().find(|a| a.hostname == item.hostname) {
                existing.ip_addresses = item.ip_addresses;
                existing.dns_records = item.dns_records;
                existing.http_status = item.http_status.or(existing.http_status);
                existing.technologies = item.technologies;
                for src in item.discovery_sources {
                    if !existing.discovery_sources.contains(&src) {
                        existing.discovery_sources.push(src);
                    }
                }
                existing.last_seen = now;
                existing.active = true;
            } else {
                state.change_events.insert(
                    0,
                    ChangeEvent {
                        id: Uuid::new_v4().to_string(),
                        timestamp: now,
                        hostname: item.hostname.clone(),
                        change_type: ChangeType::NewAsset,
                        severity: Severity::Medium,
                        summary: format!("Discovered new asset: {}", item.hostname),
                        details: format!("Resolved IPs: {:?}", item.ip_addresses),
                    },
                );
                state.assets.push(item);
            }
        }
    }

    if let Err(e) = store.save().await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response();
    }

    let state = store.state.read().await.clone();
    (StatusCode::OK, Json(state)).into_response()
}

async fn create_baseline(
    State(store): State<JsonStore>,
    Json(req): Json<BaselineRequest>,
) -> impl IntoResponse {
    {
        let mut state = store.state.write().await;
        let snapshot = monitoring::create_baseline_snapshot(&state.assets, req.label);
        state.baselines.insert(0, snapshot);
    }

    if let Err(e) = store.save().await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response();
    }

    let state = store.state.read().await.clone();
    (StatusCode::OK, Json(state)).into_response()
}

async fn run_drift_check(State(store): State<JsonStore>) -> impl IntoResponse {
    {
        let mut state = store.state.write().await;
        let Some(latest_baseline) = state.baselines.first().cloned() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "No baseline snapshot exists. Create a baseline first." })),
            )
                .into_response();
        };

        let events = monitoring::detect_drift(&latest_baseline, &state.assets);
        for ev in events.into_iter().rev() {
            state.change_events.insert(0, ev);
        }
    }

    if let Err(e) = store.save().await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response();
    }

    let state = store.state.read().await.clone();
    (StatusCode::OK, Json(state)).into_response()
}

async fn run_exposure_scan(
    State(store): State<JsonStore>,
    Json(req): Json<ExposureScanRequest>,
) -> impl IntoResponse {
    let (open_ports, new_findings) =
        exposure::scan_asset_exposures(&req.hostname, req.ports).await;

    {
        let mut state = store.state.write().await;
        if let Some(asset) = state.assets.iter_mut().find(|a| a.hostname == req.hostname) {
            asset.open_ports = open_ports;
            asset.last_seen = Utc::now();
        }
        for finding in new_findings.into_iter().rev() {
            state.findings.insert(0, finding);
        }
    }

    if let Err(e) = store.save().await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response();
    }

    let state = store.state.read().await.clone();
    (StatusCode::OK, Json(state)).into_response()
}

async fn update_finding_status(
    State(store): State<JsonStore>,
    Path(id): Path<String>,
    Json(req): Json<UpdateFindingStatusRequest>,
) -> impl IntoResponse {
    {
        let mut state = store.state.write().await;
        if let Some(finding) = state.findings.iter_mut().find(|f| f.id == id) {
            finding.status = req.status;
        } else {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Finding not found" })),
            )
                .into_response();
        }
    }

    if let Err(e) = store.save().await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response();
    }

    let state = store.state.read().await.clone();
    (StatusCode::OK, Json(state)).into_response()
}

async fn import_nuclei_template(
    State(store): State<JsonStore>,
    Json(req): Json<ImportNucleiTemplateRequest>,
) -> impl IntoResponse {
    let parsed = match nuclei::parse_nuclei_yaml(&req.yaml_content) {
        Ok(list) => list,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response()
        }
    };

    let imported_count = parsed.len();
    {
        let mut state = store.state.write().await;
        for tpl in parsed {
            if let Some(existing) = state.nuclei_templates.iter_mut().find(|t| t.id == tpl.id) {
                *existing = tpl;
            } else {
                state.nuclei_templates.insert(0, tpl);
            }
        }
    }

    if let Err(e) = store.save().await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response();
    }

    let state = store.state.read().await.clone();
    (
        StatusCode::OK,
        Json(serde_json::json!({ "imported": imported_count, "state": state })),
    )
        .into_response()
}

async fn delete_nuclei_template(
    State(store): State<JsonStore>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    {
        let mut state = store.state.write().await;
        let before = state.nuclei_templates.len();
        state.nuclei_templates.retain(|t| t.id != id);
        if state.nuclei_templates.len() == before {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Nuclei template not found" })),
            )
                .into_response();
        }
    }

    if let Err(e) = store.save().await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response();
    }

    let state = store.state.read().await.clone();
    (StatusCode::OK, Json(state)).into_response()
}

async fn run_nuclei_scan(
    State(store): State<JsonStore>,
    Json(req): Json<RunNucleiScanRequest>,
) -> impl IntoResponse {
    if req.template_ids.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Select at least one Nuclei template to run" })),
        )
            .into_response();
    }
    if req.targets.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Select or enter at least one domain/subdomain target" })),
        )
            .into_response();
    }

    let selected_templates = {
        let state = store.state.read().await;
        state
            .nuclei_templates
            .iter()
            .filter(|t| req.template_ids.contains(&t.id))
            .cloned()
            .collect::<Vec<_>>()
    };

    if selected_templates.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "None of the selected Nuclei templates were found" })),
        )
            .into_response();
    }

    let (new_findings, summary) =
        nuclei::run_nuclei_templates_scan(&selected_templates, &req.targets).await;

    {
        let mut state = store.state.write().await;
        for finding in new_findings.into_iter().rev() {
            state.findings.insert(0, finding);
        }
    }

    if let Err(e) = store.save().await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response();
    }

    let state = store.state.read().await.clone();
    (
        StatusCode::OK,
        Json(serde_json::json!({ "summary": summary, "state": state })),
    )
        .into_response()
}
