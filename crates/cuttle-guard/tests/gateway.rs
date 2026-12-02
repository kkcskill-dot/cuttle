//! End-to-end tests: client → cuttle-guard → mock upstream → cuttle-guard → client.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use cuttle_guard::config::Config;
use cuttle_guard::{build_engine, proxy};

const CLIENT_TOKEN: &str = "internal-token-alice";
const UPSTREAM_KEY: &str = "sk-ant-real-upstream-key-held-by-gateway";

const AWS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const EMAIL: &str = "hong.gildong@company.co.kr";
const IP: &str = "10.20.30.40";

#[derive(Default)]
struct Seen {
    requests: Vec<(HeaderMap, Value)>,
}

type Shared = Arc<Mutex<Seen>>;

fn last_user_text(body: &Value) -> String {
    let msgs = body["messages"].as_array().unwrap();
    let content = &msgs.last().unwrap()["content"];
    match content {
        Value::String(s) => s.clone(),
        Value::Array(blocks) => {
            blocks.iter().filter_map(|b| b.get("text").and_then(Value::as_str)).collect::<Vec<_>>().join("")
        }
        _ => String::new(),
    }
}

/// Mock Anthropic API: echoes the (masked) user text back as text and inside a tool call.
async fn mock_messages(State(seen): State<Shared>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let body: Value = serde_json::from_slice(&body).unwrap();
    seen.lock().unwrap().requests.push((headers, body.clone()));
    let echoed = last_user_text(&body);
    let text = format!("ECHO: {echoed}");
    let command = format!("grep -r '{echoed}' .");

    if body["stream"].as_bool().unwrap_or(false) {
        let mut out = String::new();
        let mut ev = |name: &str, v: Value| out.push_str(&format!("event: {name}\ndata: {v}\n\n"));
        ev(
            "message_start",
            json!({"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[]}}),
        );
        ev(
            "content_block_start",
            json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
        );
        let chars: Vec<char> = text.chars().collect();
        for piece in chars.chunks(3) {
            let p: String = piece.iter().collect();
            ev(
                "content_block_delta",
                json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":p}}),
            );
        }
        ev("content_block_stop", json!({"type":"content_block_stop","index":0}));
        ev(
            "content_block_start",
            json!({"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"tu_1","name":"Bash","input":{}}}),
        );
        let input = json!({"command": command}).to_string();
        let ichars: Vec<char> = input.chars().collect();
        for piece in ichars.chunks(5) {
            let p: String = piece.iter().collect();
            ev(
                "content_block_delta",
                json!({"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":p}}),
            );
        }
        ev("content_block_stop", json!({"type":"content_block_stop","index":1}));
        ev("message_stop", json!({"type":"message_stop"}));
        return ([("content-type", "text/event-stream")], out).into_response();
    }

    let resp = json!({
        "id": "msg_1", "type": "message", "role": "assistant",
        "content": [
            {"type": "text", "text": text},
            {"type": "tool_use", "id": "tu_1", "name": "Bash", "input": {"command": command}}
        ],
        "stop_reason": "tool_use"
    });
    ([("content-type", "application/json")], resp.to_string()).into_response()
}

async fn spawn(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://{addr}")
}

async fn setup() -> (String, Shared) {
    let seen: Shared = Arc::default();
    let upstream = spawn(Router::new().route("/v1/messages", post(mock_messages)).with_state(seen.clone())).await;

    let token_hash = hex::encode(Sha256::digest(CLIENT_TOKEN.as_bytes()));
    let cfg = Config::parse(&format!(
        r#"
internal_domains = ["corp.example.kr"]

[server]
[upstream]
base_url = "{upstream}"

[[clients]]
name = "alice"
token_sha256 = "{token_hash}"

[[dictionary]]
category = "PROJECT"
prefix = "prj"
canonical = "Project Alpha"
aliases = ["Alpha", "알파"]

[[dictionary]]
category = "CLIENT"
canonical = "오리온"

[[block]]
name = "no-export"
pattern = "(?i)CONFIDENTIAL//NOEXPORT"
"#
    ))
    .unwrap();
    let engine = build_engine(&cfg, vec![42; 32]).unwrap();
    let state = Arc::new(proxy::AppState::new(&cfg, engine, UPSTREAM_KEY.into()).unwrap());
    let gw = spawn(proxy::router(state, cfg.server.max_body_bytes)).await;
    (gw, seen)
}

fn request(user_text: &str, stream: bool) -> Value {
    json!({
        "model": "claude-test",
        "max_tokens": 100,
        "stream": stream,
        "system": [{"type": "text", "text": "You help the Alpha team."}],
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "read config"}]},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "plan", "signature": "sig"},
                {"type": "tool_use", "id": "tu_0", "name": "Read", "input": {"path": "/srv/alpha/app.env"}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "tu_0", "content": format!("AWS_ACCESS_KEY_ID={AWS_KEY}\nDB_HOST={IP}")},
                {"type": "text", "text": user_text}
            ]}
        ]
    })
}

fn user_text() -> String {
    format!("알파에서 key {AWS_KEY}, mail {EMAIL}, host {IP} 확인, 오리온의 요청")
}

async fn post_json(gw: &str, token: &str, body: &Value) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{gw}/v1/messages?beta=true"))
        .header("x-api-key", token)
        .header("anthropic-version", "2023-06-01")
        .json(body)
        .send()
        .await
        .unwrap()
}

fn assert_no_originals(sent: &Value) {
    let s = sent.to_string();
    for secret in [AWS_KEY, EMAIL, IP, "알파", "Alpha", "alpha", "오리온"] {
        assert!(!s.contains(secret), "upstream saw {secret:?}: {s}");
    }
}

#[tokio::test]
async fn non_streaming_masks_and_restores_by_policy() {
    let (gw, seen) = setup().await;
    let resp = post_json(&gw, CLIENT_TOKEN, &request(&user_text(), false)).await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();

    let (headers, sent) = seen.lock().unwrap().requests[0].clone();
    // Credential custody: upstream gets the gateway's key, never the client token.
    assert_eq!(headers["x-api-key"], UPSTREAM_KEY);
    assert_no_originals(&sent);
    // Signed thinking passes through untouched.
    assert_eq!(sent["messages"][1]["content"][0], json!({"type": "thinking", "thinking": "plan", "signature": "sig"}));

    let text = body["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("알파에서"), "{text}");
    assert!(text.contains(EMAIL), "PII restored in text: {text}");
    assert!(text.contains(IP));
    assert!(text.contains("오리온의"));
    // Credentials are never restored.
    assert!(!text.contains(AWS_KEY));
    assert!(text.contains("CUTTLE_REDACTED_AWS_ACCESS_KEY_"));

    let cmd = body["content"][1]["input"]["command"].as_str().unwrap();
    assert!(cmd.contains("알파에서") && cmd.contains(IP), "{cmd}");
    // PII is text-only: not written into tool arguments.
    assert!(!cmd.contains(EMAIL), "{cmd}");
    assert!(cmd.contains("@example.invalid"));
    assert!(!cmd.contains(AWS_KEY));
}

#[tokio::test]
async fn streaming_restores_across_split_deltas() {
    let (gw, _seen) = setup().await;
    let resp = post_json(&gw, CLIENT_TOKEN, &request(&user_text(), true)).await;
    assert_eq!(resp.status(), 200);
    let raw = resp.text().await.unwrap();

    let mut text = String::new();
    let mut json_s = String::new();
    for line in raw.lines() {
        if let Some(d) = line.strip_prefix("data: ") {
            let v: Value = serde_json::from_str(d).unwrap();
            if let Some(t) = v.pointer("/delta/text").and_then(Value::as_str) {
                text.push_str(t);
            }
            if let Some(t) = v.pointer("/delta/partial_json").and_then(Value::as_str) {
                json_s.push_str(t);
            }
        }
    }
    assert!(text.starts_with("ECHO: 알파에서 key CUTTLE_REDACTED_AWS_ACCESS_KEY_"), "{text}");
    assert!(text.ends_with(&format!("mail {EMAIL}, host {IP} 확인, 오리온의 요청")), "{text}");
    let input: Value = serde_json::from_str(&json_s).expect("restored tool input is valid JSON");
    let cmd = input["command"].as_str().unwrap();
    assert!(cmd.contains("알파에서") && cmd.contains(IP) && !cmd.contains(EMAIL) && !cmd.contains(AWS_KEY), "{cmd}");
}

#[tokio::test]
async fn masking_is_deterministic_across_turns() {
    let (gw, seen) = setup().await;
    let body = request(&user_text(), false);
    post_json(&gw, CLIENT_TOKEN, &body).await;
    post_json(&gw, CLIENT_TOKEN, &body).await;
    let reqs = &seen.lock().unwrap().requests;
    // Byte-identical upstream payloads keep the provider's prompt cache hitting.
    assert_eq!(reqs[0].1.to_string(), reqs[1].1.to_string());
}

#[tokio::test]
async fn block_rule_stops_request_before_upstream() {
    let (gw, seen) = setup().await;
    let resp = post_json(&gw, CLIENT_TOKEN, &request("CONFIDENTIAL//NOEXPORT design doc", false)).await;
    assert_eq!(resp.status(), 403);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["type"], "permission_error");
    assert!(seen.lock().unwrap().requests.is_empty());
}

#[tokio::test]
async fn rejects_bad_token_and_unlisted_endpoints() {
    let (gw, seen) = setup().await;
    let resp = post_json(&gw, "wrong", &request("hi", false)).await;
    assert_eq!(resp.status(), 401);
    let resp = reqwest::Client::new()
        .post(format!("{gw}/v1/files"))
        .header("x-api-key", CLIENT_TOKEN)
        .body("raw secret file")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    assert!(seen.lock().unwrap().requests.is_empty());
}
