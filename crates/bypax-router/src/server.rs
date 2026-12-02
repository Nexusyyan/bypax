use crate::runtime::{constant_time_eq, RouterRuntime};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tower_http::compression::CompressionLayer;
use tower_http::services::ServeDir;

#[derive(Clone)]
pub struct AppHttpState {
    pub runtime: Arc<RouterRuntime>,
    pub web_dir: Option<PathBuf>,
}

#[derive(Deserialize)]
struct EventsQuery {
    token: Option<String>,
}

#[derive(Deserialize)]
struct ExportQuery {
    token: Option<String>,
    host: Option<String>,
    format: Option<String>,
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    raw.strip_prefix("Bearer ").map(str::trim)
}

fn verify_api_auth(headers: &HeaderMap, query_token: Option<&str>, expected: &str) -> bool {
    if let Some(tok) = extract_bearer(headers) {
        if constant_time_eq(tok, expected) {
            return true;
        }
    }
    if let Some(tok) = query_token {
        if constant_time_eq(tok.trim(), expected) {
            return true;
        }
    }
    false
}

async fn health_handler(State(st): State<AppHttpState>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "runtimeKind": "router",
        "coreRunning": st.runtime.is_core_running(),
    }))
}

async fn verify_auth_handler(
    State(st): State<AppHttpState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if verify_api_auth(&headers, None, &st.runtime.api_token) {
        (
            StatusCode::OK,
            Json(json!({ "ok": true, "runtimeKind": "router" })),
        )
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "Invalid API token" })),
        )
    }
}

async fn rpc_handler(
    State(st): State<AppHttpState>,
    AxumPath(command): AxumPath<String>,
    headers: HeaderMap,
    payload: Option<Json<Value>>,
) -> impl IntoResponse {
    if !verify_api_auth(&headers, None, &st.runtime.api_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized: invalid or missing Bearer token" })),
        )
            .into_response();
    }
    let body = payload.map(|Json(v)| v).unwrap_or_else(|| json!({}));
    match st.runtime.execute_rpc(&command, body).await {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn events_handler(
    State(st): State<AppHttpState>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Response {
    if !verify_api_auth(&headers, q.token.as_deref(), &st.runtime.api_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        )
            .into_response();
    }

    let rx = st.runtime.events_tx.subscribe();
    let stream = futures::stream::unfold(Some(rx), |state| async move {
        let mut rx = state?;
        loop {
            match rx.recv().await {
                Ok(item) => {
                    let data = serde_json::to_string(&item.payload)
                        .unwrap_or_else(|_| "{}".to_string());
                    let ev = Event::default().event(item.event).data(data);
                    return Some((Ok::<Event, Infallible>(ev), Some(rx)));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("ping"),
        )
        .into_response()
}

async fn export_subscription_handler(
    State(st): State<AppHttpState>,
    headers: HeaderMap,
    Query(q): Query<ExportQuery>,
) -> Response {
    let valid_sub = q
        .token
        .as_deref()
        .is_some_and(|t| constant_time_eq(t.trim(), &st.runtime.sub_token));
    let valid_api = verify_api_auth(&headers, q.token.as_deref(), &st.runtime.api_token);
    if !valid_sub && !valid_api {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid subscription token" })),
        )
            .into_response();
    }

    let format = q.format.as_deref().unwrap_or("base64");
    match st
        .runtime
        .render_subscription(q.host.as_deref(), format)
    {
        Ok(body) => {
            let content_type = if format.eq_ignore_ascii_case("singbox") {
                "application/json; charset=utf-8"
            } else {
                "text/plain; charset=utf-8"
            };
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, content_type),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                body,
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn spa_index_handler(State(st): State<AppHttpState>) -> Response {
    let Some(ref web_dir) = st.web_dir else {
        return (
            StatusCode::OK,
            Html(
                "<!doctype html><html><head><title>Bypax Router</title></head>\
                 <body><h3>Bypax Router API is running</h3>\
                 <p>Pass --web-dir with built Web UI assets to serve the dashboard.</p></body></html>"
                    .to_string(),
            ),
        )
            .into_response();
    };
    let index_path = web_dir.join("index.html");
    match std::fs::read_to_string(&index_path) {
        Ok(raw) => {
            let inject = "<script>window.__BYPAX_WEB__=true;window.__BYPAX_RUNTIME__=\"router\";</script>";
            let html = if let Some(pos) = raw.find("</head>") {
                format!("{}{}{}", &raw[..pos], inject, &raw[pos..])
            } else {
                format!("{}{}", inject, raw)
            };
            (StatusCode::OK, Html(html)).into_response()
        }
        Err(_) => (
            StatusCode::NOT_FOUND,
            Html("<h1>Bypax Web UI index.html not found</h1>".to_string()),
        )
            .into_response(),
    }
}

pub fn build_http_router(runtime: Arc<RouterRuntime>, web_dir: Option<PathBuf>) -> Router {
    let state = AppHttpState {
        runtime,
        web_dir: web_dir.clone(),
    };

    let mut router = Router::new()
        .route("/api/health", get(health_handler))
        .route("/api/auth/verify", post(verify_auth_handler))
        .route("/api/rpc/{command}", post(rpc_handler))
        .route("/api/events", get(events_handler))
        .route(
            "/api/v1/export/subscription",
            get(export_subscription_handler),
        )
        .route("/", get(spa_index_handler));

    if let Some(dir) = web_dir {
        if dir.is_dir() {
            let assets_dir = dir.join("assets");
            if assets_dir.is_dir() {
                router = router.nest_service("/assets", ServeDir::new(assets_dir));
            }
            router = router.fallback_service(
                ServeDir::new(dir).fallback(get(spa_index_handler).with_state(state.clone())),
            );
        }
    }

    router
        .layer(CompressionLayer::new())
        .with_state(state)
}
