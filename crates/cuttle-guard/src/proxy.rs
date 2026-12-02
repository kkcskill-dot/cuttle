//! HTTP gateway (Anthropic Messages API compatible).
//!
//! Enforcement properties:
//! - Clients authenticate with *internal* tokens. The real upstream key lives
//!   only in the gateway, so a client that bypasses Cuttle has no key to use.
//! - Only allow-listed endpoints are proxied; anything else is refused, so
//!   content cannot leave through an unscanned endpoint (files, batches...).

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use futures::StreamExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::audit;
use crate::config::Config;
use crate::mask::MaskEngine;
use crate::restore::{restore_response, Context, RestoreMap};
use crate::sse::SseRestorer;

pub struct AppState {
    pub engine: MaskEngine,
    pub http: reqwest::Client,
    pub upstream_base: String,
    pub upstream_key: String,
    pub clients: Vec<(String, [u8; 32])>,
}

impl AppState {
    pub fn new(cfg: &Config, engine: MaskEngine, upstream_key: String) -> Result<Self> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(cfg.upstream.timeout_secs))
            .build()
            .context("building HTTP client")?;
        let clients = cfg
            .clients
            .iter()
            .map(|c| {
                let mut h = [0u8; 32];
                h.copy_from_slice(&hex::decode(&c.token_sha256).expect("validated"));
                (c.name.clone(), h)
            })
            .collect();
        Ok(Self {
            engine,
            http,
            upstream_base: cfg.upstream.base_url.trim_end_matches('/').to_string(),
            upstream_key,
            clients,
        })
    }

    /// Returns the client name for a valid internal token.
    fn authenticate(&self, headers: &HeaderMap) -> Option<String> {
        let token = headers.get("x-api-key").and_then(|v| v.to_str().ok()).map(str::to_string).or_else(|| {
            headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer ").map(str::to_string))
        })?;
        let digest: [u8; 32] = Sha256::digest(token.trim().as_bytes()).into();
        let mut found = None;
        for (name, h) in &self.clients {
            if bool::from(h.ct_eq(&digest)) {
                found = Some(name.clone());
            }
        }
        found
    }
}

pub fn router(state: Arc<AppState>, max_body: usize) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/messages", post(messages))
        .route("/v1/messages/count_tokens", post(count_tokens))
        .route("/v1/models", get(models))
        .route("/v1/models/{id}", get(model))
        .fallback(not_allowed)
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state)
}

fn api_error(status: StatusCode, kind: &str, message: &str) -> Response {
    let body = json!({"type": "error", "error": {"type": kind, "message": message}});
    (status, [("content-type", "application/json")], body.to_string()).into_response()
}

async fn not_allowed(method: Method, uri: Uri) -> Response {
    tracing::warn!(target: "cuttle::audit", event = "endpoint_refused", %method, path = uri.path());
    api_error(StatusCode::NOT_FOUND, "not_found_error", "cuttle: endpoint is not allowed through the masking gateway")
}

async fn messages(State(st): State<Arc<AppState>>, headers: HeaderMap, uri: Uri, body: Bytes) -> Response {
    handle(st, headers, uri, body, true).await
}

async fn count_tokens(State(st): State<Arc<AppState>>, headers: HeaderMap, uri: Uri, body: Bytes) -> Response {
    handle(st, headers, uri, body, false).await
}

async fn models(State(st): State<Arc<AppState>>, headers: HeaderMap, uri: Uri) -> Response {
    passthrough_get(st, headers, uri).await
}

async fn model(State(st): State<Arc<AppState>>, headers: HeaderMap, uri: Uri, Path(_id): Path<String>) -> Response {
    passthrough_get(st, headers, uri).await
}

async fn passthrough_get(st: Arc<AppState>, headers: HeaderMap, uri: Uri) -> Response {
    if st.authenticate(&headers).is_none() {
        return api_error(StatusCode::UNAUTHORIZED, "authentication_error", "cuttle: invalid internal token");
    }
    let url = upstream_url(&st, &uri);
    match upstream_headers(&st, &headers, st.http.get(url)).send().await {
        Ok(resp) => {
            let status = resp.status();
            let h = resp.headers().clone();
            let bytes = resp.bytes().await.unwrap_or_default();
            build_response(status, &h, Body::from(bytes))
        }
        Err(e) => upstream_failed(e),
    }
}

fn upstream_url(st: &AppState, uri: &Uri) -> String {
    match uri.query() {
        Some(q) => format!("{}{}?{}", st.upstream_base, uri.path(), q),
        None => format!("{}{}", st.upstream_base, uri.path()),
    }
}

fn upstream_headers(st: &AppState, incoming: &HeaderMap, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    let mut rb = rb.header("x-api-key", &st.upstream_key);
    for name in ["anthropic-version", "anthropic-beta", "content-type", "accept"] {
        if let Some(v) = incoming.get(name) {
            rb = rb.header(name, v.as_bytes());
        }
    }
    rb
}

fn upstream_failed(e: reqwest::Error) -> Response {
    tracing::error!(error = %e, "upstream request failed");
    api_error(StatusCode::BAD_GATEWAY, "api_error", "cuttle: upstream request failed")
}

fn build_response(status: reqwest::StatusCode, headers: &reqwest::header::HeaderMap, body: Body) -> Response {
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    for (k, v) in headers {
        let name = k.as_str();
        if matches!(name, "content-length" | "transfer-encoding" | "connection" | "content-encoding" | "keep-alive") {
            continue;
        }
        if let (Ok(n), Ok(val)) = (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_bytes(v.as_bytes())) {
            resp.headers_mut().append(n, val);
        }
    }
    resp
}

async fn handle(st: Arc<AppState>, headers: HeaderMap, uri: Uri, body: Bytes, restore: bool) -> Response {
    let started = Instant::now();
    let request_id = uuid::Uuid::new_v4().to_string();
    let Some(client) = st.authenticate(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "authentication_error", "cuttle: invalid internal token");
    };
    let Ok(parsed) = serde_json::from_slice::<Value>(&body) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request_error", "cuttle: body is not valid JSON");
    };

    let masked = st.engine.mask_request(parsed);
    let action = if masked.block.is_some() {
        "block"
    } else if masked.findings.is_empty() {
        "pass"
    } else {
        "mask"
    };
    audit::request(&request_id, &client, uri.path(), action, &masked, started.elapsed());

    if let Some(rule) = &masked.block {
        let msg = format!(
            "cuttle: request blocked by security policy ({rule}). Remove the content and start a new conversation. request_id={request_id}"
        );
        return api_error(StatusCode::FORBIDDEN, "permission_error", &msg);
    }

    let payload = match serde_json::to_vec(&masked.body) {
        Ok(p) => p,
        Err(_) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, "api_error", "cuttle: serialization failed"),
    };
    let url = upstream_url(&st, &uri);
    let rb =
        upstream_headers(&st, &headers, st.http.post(url)).header("content-type", "application/json").body(payload);
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) => return upstream_failed(e),
    };

    let status = resp.status();
    let resp_headers = resp.headers().clone();
    if !restore || !status.is_success() {
        let bytes = resp.bytes().await.unwrap_or_default();
        return build_response(status, &resp_headers, Body::from(bytes));
    }

    let text_map = Arc::new(RestoreMap::new(&masked.mappings, Context::Text));
    let tool_map = Arc::new(RestoreMap::new(&masked.mappings, Context::ToolInput));
    let is_sse = resp_headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"));

    if is_sse {
        let restorer = SseRestorer::new(text_map, tool_map);
        let upstream = resp.bytes_stream();
        let ctx = (request_id, client);
        let stream =
            futures::stream::unfold((upstream, restorer, false, ctx), |(mut up, mut r, done, ctx)| async move {
                if done {
                    return None;
                }
                loop {
                    match up.next().await {
                        Some(Ok(chunk)) => {
                            let out = r.push(&chunk);
                            if !out.is_empty() {
                                return Some((Ok::<Bytes, std::io::Error>(Bytes::from(out)), (up, r, false, ctx)));
                            }
                        }
                        Some(Err(e)) => {
                            tracing::error!(error = %e, request_id = %ctx.0, "upstream stream error");
                            let out = r.finish();
                            audit::alerts(&ctx.0, &ctx.1, &r.alerts);
                            return Some((Ok(Bytes::from(out)), (up, r, true, ctx)));
                        }
                        None => {
                            let out = r.finish();
                            audit::alerts(&ctx.0, &ctx.1, &r.alerts);
                            return Some((Ok(Bytes::from(out)), (up, r, true, ctx)));
                        }
                    }
                }
            });
        return build_response(status, &resp_headers, Body::from_stream(stream));
    }

    let bytes = resp.bytes().await.unwrap_or_default();
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(mut v) => {
            if restore_response(&mut v, &text_map, &tool_map) {
                audit::alerts(&request_id, &client, &[0]);
            }
            build_response(status, &resp_headers, Body::from(v.to_string()))
        }
        Err(_) => build_response(status, &resp_headers, Body::from(bytes)),
    }
}
