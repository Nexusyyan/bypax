use crate::runtime::{constant_time_eq, RouterRuntime};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tower_http::compression::CompressionLayer;
use tower_http::services::ServeDir;
use tracing::warn;

const SSE_TICKET_TTL: Duration = Duration::from_secs(60);
const SSE_TICKET_MAX_PENDING: usize = 256;

#[derive(Default)]
struct SseTicketStore {
    tickets: Mutex<HashMap<String, Instant>>,
}

impl SseTicketStore {
    fn issue(&self, now: Instant) -> String {
        let ticket = bypax_ipc::generate_session_token();
        if let Ok(mut guard) = self.tickets.lock() {
            guard.retain(|_, exp| *exp > now);
            if guard.len() >= SSE_TICKET_MAX_PENDING {
                if let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, exp)| *exp)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest);
                }
            }
            guard.insert(ticket.clone(), now + SSE_TICKET_TTL);
        }
        ticket
    }

    fn consume(&self, candidate: &str, now: Instant) -> bool {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            return false;
        }
        let Ok(mut guard) = self.tickets.lock() else {
            return false;
        };
        guard.retain(|_, exp| *exp > now);
        let matched_key = guard
            .keys()
            .find(|existing| constant_time_eq(existing, trimmed))
            .cloned();
        if let Some(key) = matched_key {
            guard.remove(&key);
            true
        } else {
            false
        }
    }
}

#[derive(Clone)]
pub struct AppHttpState {
    pub runtime: Arc<RouterRuntime>,
    pub web_dir: Option<PathBuf>,
    sse_tickets: Arc<SseTicketStore>,
}

#[derive(Deserialize)]
struct EventsQuery {
    ticket: Option<String>,
    token: Option<String>,
}

#[derive(Deserialize)]
struct ExportQuery {
    token: Option<String>,
    host: Option<String>,
    format: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthMatch {
    Bearer,
    QueryToken,
    None,
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    raw.strip_prefix("Bearer ").map(str::trim)
}

fn classify_api_auth(headers: &HeaderMap, query_token: Option<&str>, expected: &str) -> AuthMatch {
    if let Some(tok) = extract_bearer(headers) {
        if constant_time_eq(tok, expected) {
            return AuthMatch::Bearer;
        }
    }
    if let Some(tok) = query_token {
        if constant_time_eq(tok.trim(), expected) {
            return AuthMatch::QueryToken;
        }
    }
    AuthMatch::None
}

fn verify_api_auth(headers: &HeaderMap, query_token: Option<&str>, expected: &str) -> bool {
    classify_api_auth(headers, query_token, expected) != AuthMatch::None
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

async fn events_ticket_handler(
    State(st): State<AppHttpState>,
    headers: HeaderMap,
) -> Response {
    if classify_api_auth(&headers, None, &st.runtime.api_token) != AuthMatch::Bearer {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized: Authorization Bearer token required" })),
        )
            .into_response();
    }
    let ticket = st.sse_tickets.issue(Instant::now());
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Json(json!({
            "ticket": ticket,
            "expiresInSecs": SSE_TICKET_TTL.as_secs(),
        })),
    )
        .into_response()
}

async fn events_handler(
    State(st): State<AppHttpState>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Response {
    let bearer_ok = classify_api_auth(&headers, None, &st.runtime.api_token) == AuthMatch::Bearer;
    let ticket_ok = !bearer_ok
        && q.ticket
            .as_deref()
            .is_some_and(|t| st.sse_tickets.consume(t, Instant::now()));
    let legacy_query_ok = !bearer_ok
        && !ticket_ok
        && classify_api_auth(&headers, q.token.as_deref(), &st.runtime.api_token)
            == AuthMatch::QueryToken;

    if legacy_query_ok {
        warn!(
            endpoint = "/api/events",
            "deprecated ?token= query authentication used with api_token; prefer Authorization: Bearer header or POST /api/events/ticket"
        );
    }
    if !bearer_ok && !ticket_ok && !legacy_query_ok {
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

    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Sse::new(stream).keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("ping"),
        ),
    )
        .into_response()
}

async fn export_subscription_handler(
    State(st): State<AppHttpState>,
    headers: HeaderMap,
    Query(q): Query<ExportQuery>,
) -> Response {
    // Prefer Authorization: Bearer (accepting either api_token or sub_token), while preserving
    // ?token=<sub_token> for subscription clients that only accept a URL.
    let bearer_api = classify_api_auth(&headers, None, &st.runtime.api_token) == AuthMatch::Bearer;
    let bearer_sub = classify_api_auth(&headers, None, &st.runtime.sub_token) == AuthMatch::Bearer;
    let query_sub = !bearer_api
        && !bearer_sub
        && q.token
            .as_deref()
            .is_some_and(|t| constant_time_eq(t.trim(), &st.runtime.sub_token));
    let query_api = !bearer_api
        && !bearer_sub
        && !query_sub
        && classify_api_auth(&headers, q.token.as_deref(), &st.runtime.api_token)
            == AuthMatch::QueryToken;

    if query_api {
        warn!(
            endpoint = "/api/v1/export/subscription",
            "long-lived api_token passed via ?token= query parameter; prefer Authorization: Bearer header or dedicated sub_token"
        );
    }

    if !bearer_api && !bearer_sub && !query_sub && !query_api {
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
                    (header::REFERRER_POLICY, "no-referrer"),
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
        sse_tickets: Arc::new(SseTicketStore::default()),
    };

    let mut router = Router::new()
        .route("/api/health", get(health_handler))
        .route("/api/auth/verify", post(verify_auth_handler))
        .route("/api/rpc/{command}", post(rpc_handler))
        .route("/api/events/ticket", post(events_ticket_handler))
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn classify_api_auth_prefers_bearer_and_keeps_query_compat() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer secret-api-tok"),
        );
        assert_eq!(
            classify_api_auth(&headers, Some("wrong"), "secret-api-tok"),
            AuthMatch::Bearer
        );
        assert_eq!(
            classify_api_auth(&HeaderMap::new(), Some("secret-api-tok"), "secret-api-tok"),
            AuthMatch::QueryToken
        );
        assert_eq!(
            classify_api_auth(&HeaderMap::new(), Some("wrong"), "secret-api-tok"),
            AuthMatch::None
        );
    }

    #[test]
    fn sse_ticket_store_is_single_use_and_enforces_ttl() {
        let store = SseTicketStore::default();
        let t0 = Instant::now();
        let ticket = store.issue(t0);
        assert!(!ticket.is_empty());
        assert!(store.consume(&ticket, t0 + Duration::from_secs(5)));
        // Replay MUST be rejected.
        assert!(!store.consume(&ticket, t0 + Duration::from_secs(6)));

        let expired = store.issue(t0);
        assert!(!store.consume(&expired, t0 + SSE_TICKET_TTL + Duration::from_secs(1)));
    }
}
