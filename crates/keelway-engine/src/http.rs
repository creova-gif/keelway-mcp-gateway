use crate::circuit::CircuitState;
use crate::core::{Decision, Explanation, KeelwayError, Principal, ReceiptState, UnsealedReceipt};
use crate::mcp::GatewayRuntime;
use crate::provenance::extract_or_generate_trace_id;
use axum::extract::{Request, State};
use axum::http::header::{CACHE_CONTROL, HeaderValue, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

const CONSOLE_HTML: &str = include_str!("ui/console.html");

/// Builds the Streamable HTTP (`/mcp`) and observability/P-10 Axum router.
pub fn build_http_router(runtime: Arc<GatewayRuntime>) -> Router {
    let body_limit = runtime.max_request_bytes.saturating_add(64 * 1024);
    Router::new()
        .route("/mcp", post(http_mcp_handler))
        .layer(axum::extract::DefaultBodyLimit::max(body_limit))
        .route("/ui", get(ui_console_handler))
        .route("/healthz", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .route("/metrics", get(metrics_handler))
        .route("/events", get(events_sse_handler))
        .route("/p10/pending", get(p10_pending_handler))
        .route("/p10/resolve", post(p10_resolve_handler))
        .layer(axum::middleware::from_fn(security_headers_middleware))
        .with_state(runtime)
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    if !headers.contains_key(X_CONTENT_TYPE_OPTIONS) {
        headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    }
    if !headers.contains_key(CACHE_CONTROL) {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

async fn ui_console_handler() -> Response {
    (
        StatusCode::OK,
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/html; charset=utf-8",
            ),
            (
                axum::http::header::CONTENT_SECURITY_POLICY,
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
            ),
            (axum::http::header::X_FRAME_OPTIONS, "DENY"),
            (axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        CONSOLE_HTML,
    )
        .into_response()
}

async fn healthz_handler(State(runtime): State<Arc<GatewayRuntime>>) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "uptime_seconds": runtime.metrics.uptime_seconds(),
        })),
    )
        .into_response()
}

async fn readyz_handler(State(runtime): State<Arc<GatewayRuntime>>) -> Response {
    let snapshot = runtime.circuit_breaker.snapshot();
    let open_count = snapshot
        .iter()
        .filter(|(_, state)| *state == CircuitState::Open)
        .count();
    let any_open = open_count > 0;
    let status = if any_open {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(json!({
            "ready": !any_open,
            "open_circuits": open_count,
        })),
    )
        .into_response()
}

async fn metrics_handler(State(runtime): State<Arc<GatewayRuntime>>) -> Response {
    runtime
        .metrics
        .set_p10_pending(runtime.p10.pending_count() as u64);
    let open_count = runtime
        .circuit_breaker
        .snapshot()
        .iter()
        .filter(|(_, state)| *state == CircuitState::Open)
        .count();
    runtime.metrics.set_circuits_open(open_count as u64);
    runtime
        .metrics
        .set_active_inflight(runtime.budgets.active_in_flight());
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        runtime.metrics.render_prometheus(runtime.tape.deny_lost()),
    )
        .into_response()
}

async fn events_sse_handler(
    State(runtime): State<Arc<GatewayRuntime>>,
    headers: HeaderMap,
) -> Response {
    let trace_id =
        extract_or_generate_trace_id(headers.get("traceparent").and_then(|v| v.to_str().ok()));
    let auth_header = headers.get("authorization").and_then(|v| v.to_str().ok());
    let Some((principal, exp)) = runtime.authenticate_bearer_with_exp(auth_header).await else {
        return deny_response(
            &runtime,
            None,
            StatusCode::UNAUTHORIZED,
            "/events",
            "unauthenticated",
            &[("x-trace-id", trace_id.clone())],
            Some(json!({ "trace_id": trace_id })),
        )
        .await;
    };
    if let Some(exp_ts) = exp
        && Utc::now().timestamp().max(0) as u64 >= exp_ts
    {
        return deny_response(
            &runtime,
            Some(&principal),
            StatusCode::UNAUTHORIZED,
            "/events",
            "token expired",
            &[("x-trace-id", trace_id.clone())],
            Some(json!({ "trace_id": trace_id })),
        )
        .await;
    }
    let org_id = principal.org_id.clone();
    let rx_owned = runtime.metrics.subscribe();
    let shutdown_rx = runtime.shutdown_tx.subscribe();
    let sse_stream = futures_util::stream::unfold(
        (rx_owned, shutdown_rx, org_id, exp),
        |(mut rx, mut shutdown_rx, org_id, exp)| async move {
            loop {
                if *shutdown_rx.borrow() {
                    return None;
                }
                if let Some(exp_ts) = exp {
                    let now = Utc::now().timestamp().max(0) as u64;
                    if now >= exp_ts {
                        return None;
                    }
                    let remaining = std::time::Duration::from_secs(exp_ts - now);
                    tokio::select! {
                        _ = shutdown_rx.changed() => return None,
                        res = tokio::time::timeout(remaining, rx.recv()) => {
                            match res {
                                Ok(Ok(ev)) => {
                                    if ev.org_id != org_id {
                                        continue;
                                    }
                                    let payload =
                                        serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
                                    return Some((
                                        Ok::<Event, std::convert::Infallible>(
                                            Event::default().data(payload),
                                        ),
                                        (rx, shutdown_rx, org_id, exp),
                                    ));
                                }
                                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
                                Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => return None,
                                Err(_) => return None,
                            }
                        }
                    }
                } else {
                    tokio::select! {
                        _ = shutdown_rx.changed() => return None,
                        res = rx.recv() => {
                            match res {
                                Ok(ev) => {
                                    if ev.org_id != org_id {
                                        continue;
                                    }
                                    let payload =
                                        serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
                                    return Some((
                                        Ok::<Event, std::convert::Infallible>(
                                            Event::default().data(payload),
                                        ),
                                        (rx, shutdown_rx, org_id, exp),
                                    ));
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                            }
                        }
                    }
                }
            }
        },
    );
    Sse::new(sse_stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// Shared deny path for HTTP auth/authorization failures. Counts the deny
/// (401 -> `denied_auth`, 403 -> `denied_policy`), appends a best-effort Deny
/// receipt — warn-on-append, the deny stays fail-closed even when the tape
/// write fails — and builds the response with optional extra headers
/// (e.g. `x-trace-id` on /mcp).
async fn deny_response(
    runtime: &GatewayRuntime,
    principal: Option<&Principal>,
    status: StatusCode,
    tool: &str,
    reason: &str,
    extra_headers: &[(&'static str, String)],
    provenance: Option<Value>,
) -> Response {
    // counter + receipt written directly because no DeniedAuth LiveConsoleEvent
    // is emitted here — prevents a future double-count if such an event is
    // ever wired through the console bus (outside-voice F8).
    match status {
        StatusCode::UNAUTHORIZED => runtime.metrics.inc_calls_denied_auth(),
        StatusCode::FORBIDDEN => runtime.metrics.inc_calls_denied_policy(),
        _ => {}
    }
    let policy_digest = runtime.policy.current_digest();
    let receipt_trace_id = provenance
        .as_ref()
        .and_then(|p| p.get("trace_id"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let receipt = UnsealedReceipt {
        timestamp: Utc::now(),
        org_id: principal
            .map(|p| p.org_id.clone())
            .unwrap_or_else(|| "unknown".to_owned()),
        agent_id: principal
            .map(|p| p.agent_id.clone())
            .unwrap_or_else(|| "unauthenticated".to_owned()),
        server: "gateway".to_owned(),
        tool: tool.to_owned(),
        redacted_args: Value::Null,
        redacted_fields: vec![],
        decision: Decision::Deny,
        explanation: Explanation {
            decision: Decision::Deny,
            // lifecycle marker (not a Cedar rule): keeps replay_tape from
            // re-evaluating HTTP-layer denies as policy CHANGED entries.
            rule_ids: vec!["http_auth_deny".to_owned()],
            validator_outcomes: vec![],
            reason: reason.to_owned(),
            policy_digest: policy_digest.clone(),
        },
        policy_digest,
        state: ReceiptState::Blocked,
        outcome: None,
        provenance,
    };
    match runtime.tape.try_append(receipt) {
        Ok(true) => {}
        result => {
            // Both Full (Ok(false)) and Closed (Err) lose the receipt — count
            // either. Warn is sampled (1st, then every 64th) so a sustained
            // deny flood can't amplify into unbounded log volume.
            let total = runtime.metrics.inc_deny_receipts_dropped();
            if total == 1 || total % 64 == 0 {
                match result {
                    Ok(false) => {
                        tracing::warn!(reason, tool, trace_id = ?receipt_trace_id, dropped_total = total, "tape deny channel full — HTTP deny receipt dropped");
                    }
                    Err(ref err) => {
                        tracing::warn!(error = %err, reason, tool, trace_id = ?receipt_trace_id, dropped_total = total, "failed to append HTTP deny receipt");
                    }
                    Ok(true) => {}
                }
            }
        }
    }
    let mut resp = (status, Json(json!({ "error": reason }))).into_response();
    for (name, value) in extra_headers {
        if let (Ok(n), Ok(v)) = (
            name.parse::<axum::http::HeaderName>(),
            HeaderValue::from_str(value),
        ) {
            resp.headers_mut().insert(n, v);
        }
    }
    resp
}

fn has_p10_approver_role(principal: &Principal) -> bool {
    principal
        .roles
        .iter()
        .any(|r| r == "p10-approver" || r == "admin")
}

async fn p10_pending_handler(
    State(runtime): State<Arc<GatewayRuntime>>,
    headers: HeaderMap,
) -> Response {
    let trace_id =
        extract_or_generate_trace_id(headers.get("traceparent").and_then(|v| v.to_str().ok()));
    let auth_header = headers.get("authorization").and_then(|v| v.to_str().ok());
    let Some(principal) = runtime.authenticate_bearer_async(auth_header).await else {
        return deny_response(
            &runtime,
            None,
            StatusCode::UNAUTHORIZED,
            "/p10/pending",
            "unauthenticated",
            &[("x-trace-id", trace_id.clone())],
            Some(json!({ "trace_id": trace_id })),
        )
        .await;
    };
    if !has_p10_approver_role(&principal) {
        return deny_response(
            &runtime,
            Some(&principal),
            StatusCode::FORBIDDEN,
            "/p10/pending",
            "p10-approver or admin role required",
            &[("x-trace-id", trace_id.clone())],
            Some(json!({ "trace_id": trace_id })),
        )
        .await;
    }
    let pending: Vec<_> = runtime
        .p10
        .list_pending()
        .into_iter()
        .filter(|p| p.org_id == principal.org_id)
        .collect();
    (StatusCode::OK, Json(json!({ "pending": pending }))).into_response()
}

#[derive(Debug, Deserialize)]
struct P10ResolveBody {
    approval_id: String,
    approved: bool,
}

async fn p10_resolve_handler(
    State(runtime): State<Arc<GatewayRuntime>>,
    headers: HeaderMap,
    Json(body): Json<P10ResolveBody>,
) -> Response {
    let trace_id =
        extract_or_generate_trace_id(headers.get("traceparent").and_then(|v| v.to_str().ok()));
    let auth_header = headers.get("authorization").and_then(|v| v.to_str().ok());
    let Some(principal) = runtime.authenticate_bearer_async(auth_header).await else {
        return deny_response(
            &runtime,
            None,
            StatusCode::UNAUTHORIZED,
            "/p10/resolve",
            "unauthenticated",
            &[("x-trace-id", trace_id.clone())],
            Some(json!({ "trace_id": trace_id })),
        )
        .await;
    };
    if !has_p10_approver_role(&principal) {
        return deny_response(
            &runtime,
            Some(&principal),
            StatusCode::FORBIDDEN,
            "/p10/resolve",
            "p10-approver or admin role required",
            &[("x-trace-id", trace_id.clone())],
            Some(json!({ "trace_id": trace_id })),
        )
        .await;
    }
    match runtime.p10.resolve(
        &body.approval_id,
        &principal.org_id,
        &principal.agent_id,
        body.approved,
    ) {
        Ok(()) => (StatusCode::OK, Json(json!({ "resolved": true }))).into_response(),
        Err(KeelwayError::Auth(msg)) => {
            deny_response(
                &runtime,
                Some(&principal),
                StatusCode::FORBIDDEN,
                "/p10/resolve",
                &msg,
                &[("x-trace-id", trace_id.clone())],
                Some(json!({ "trace_id": trace_id })),
            )
            .await
        }
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn http_mcp_handler(
    State(runtime): State<Arc<GatewayRuntime>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let trace_id =
        extract_or_generate_trace_id(headers.get("traceparent").and_then(|v| v.to_str().ok()));
    let auth_header = headers.get("authorization").and_then(|v| v.to_str().ok());
    let Some(principal) = runtime.authenticate_bearer_async(auth_header).await else {
        let tool = body
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        return deny_response(
            &runtime,
            None,
            StatusCode::UNAUTHORIZED,
            &tool,
            "unauthenticated",
            &[("x-trace-id", trace_id.clone())],
            Some(json!({ "trace_id": trace_id })),
        )
        .await;
    };

    let is_notification = body.get("id").is_none();
    let resp = runtime
        .handle_rpc_request_with_trace(&principal, body, Some(&trace_id))
        .await;
    if is_notification {
        return (StatusCode::ACCEPTED, [("x-trace-id", trace_id)]).into_response();
    }
    (StatusCode::OK, [("x-trace-id", trace_id)], Json(resp)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::GatewayConfig;
    use crate::policy::PolicyEngine;
    use crate::secrets::DefaultSecretProvider;
    use crate::tape::{TapeWriter, stream_receipts};
    use std::sync::atomic::Ordering;

    fn build_runtime()
    -> Result<(GatewayRuntime, tempfile::TempDir, std::path::PathBuf), KeelwayError> {
        let config = GatewayConfig::default();
        let policy = Arc::new(PolicyEngine::from_config_and_cedar(&config, "")?);
        let dir = tempfile::tempdir()?;
        let tape_path = dir.path().join("tape.jsonl");
        let tape = TapeWriter::open(tape_path.clone())?;
        let runtime = GatewayRuntime::build(&config, policy, tape, &DefaultSecretProvider, false)?;
        Ok((runtime, dir, tape_path))
    }

    // Value: protects=deny_response contract: status→denied_* counter, catch-all
    // increments neither, Blocked/DENY receipts, error body,
    // extra-header skip, provenance; fails_when=a deny misses its counter
    // increment, counts a non-401/403 status, misattributes a receipt, or lets a
    // bad header break the deny; why_new=e2e asserts counters/status only, so
    // receipt fields, body, catch-all arm, header-skip and HTTP-unreachable
    // 401+principal live only here; seam=none; no_claim=green does not prove
    // call-site wiring (e2e covers that) or fail-closed behavior on tape-write
    // failure (no fault-injection seam exists).
    #[tokio::test]
    async fn deny_response_counts_outcomes_and_attributes_principal() -> Result<(), KeelwayError> {
        let (runtime, _dir, tape_path) = build_runtime()?;
        let principal = Principal {
            org_id: "acme".to_owned(),
            agent_id: "agent-1".to_owned(),
            roles: vec!["dev".to_owned()],
        };

        // 401 attributed to an authenticated principal — the /events intra-request
        // expiry site. Unreachable deterministically over HTTP because the JWT layer
        // rejects expired tokens before the handler's exp guard runs.
        let resp = deny_response(
            &runtime,
            Some(&principal),
            StatusCode::UNAUTHORIZED,
            "/events",
            "token expired",
            &[],
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(runtime.metrics.calls_denied_auth.load(Ordering::Relaxed), 1);
        assert_eq!(
            runtime.metrics.calls_denied_policy.load(Ordering::Relaxed),
            0
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .map_err(|e| KeelwayError::Mcp(format!("body read failed: {e}")))?;
        let body_json: Value = serde_json::from_slice(&body)?;
        assert_eq!(body_json["error"], "token expired");

        // 401 unauthenticated with an extra header and provenance — the /mcp site shape.
        let resp = deny_response(
            &runtime,
            None,
            StatusCode::UNAUTHORIZED,
            "tools/call",
            "unauthenticated",
            &[("x-trace-id", "abc123".to_owned())],
            Some(json!({ "trace_id": "abc123" })),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers()
                .get("x-trace-id")
                .and_then(|v| v.to_str().ok()),
            Some("abc123")
        );
        assert_eq!(runtime.metrics.calls_denied_auth.load(Ordering::Relaxed), 2);
        assert_eq!(
            runtime.metrics.calls_denied_policy.load(Ordering::Relaxed),
            0
        );

        // 403 attributed to an authenticated principal — the /p10/* deny sites.
        let resp = deny_response(
            &runtime,
            Some(&principal),
            StatusCode::FORBIDDEN,
            "/p10/pending",
            "p10-approver or admin role required",
            &[],
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            runtime.metrics.calls_denied_policy.load(Ordering::Relaxed),
            1
        );
        assert_eq!(runtime.metrics.calls_denied_auth.load(Ordering::Relaxed), 2);

        // Non-401/403 status hits the `_` arm: the deny still returns and still
        // appends its receipt, but neither denied_* counter moves — a status the
        // deny taxonomy doesn't know must not corrupt the auth/policy metrics.
        let resp = deny_response(
            &runtime,
            None,
            StatusCode::BAD_REQUEST,
            "/future",
            "defensive arm",
            &[],
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(runtime.metrics.calls_denied_auth.load(Ordering::Relaxed), 2);
        assert_eq!(
            runtime.metrics.calls_denied_policy.load(Ordering::Relaxed),
            1
        );

        // Malformed extra-header name/value pairs are skipped without breaking
        // the deny, and a later valid header is still applied.
        let resp = deny_response(
            &runtime,
            None,
            StatusCode::UNAUTHORIZED,
            "/mcp",
            "unauthenticated",
            &[
                ("bad header name", "v".to_owned()),
                ("x-bad-value", "no\nyes".to_owned()),
                ("x-good", "yes".to_owned()),
            ],
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().get("bad header name").is_none());
        assert!(resp.headers().get("x-bad-value").is_none());
        assert_eq!(
            resp.headers().get("x-good").and_then(|v| v.to_str().ok()),
            Some("yes")
        );
        assert_eq!(runtime.metrics.calls_denied_auth.load(Ordering::Relaxed), 3);
        assert_eq!(
            runtime.metrics.calls_denied_policy.load(Ordering::Relaxed),
            1
        );

        // Deny receipt parity: five BLOCKED/DENY receipts with the right attribution.
        // try_append is fire-and-forget, so poll until the writer thread drains
        // the queue before asserting on the persisted tape. A mid-write torn
        // read is transient — retry within the deadline.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let (receipts, verified) = loop {
            let mut receipts = Vec::new();
            let result = stream_receipts(&tape_path, |r| {
                receipts.push(r);
                Ok(())
            });
            match result {
                Ok(verified) if verified.count >= 5 => break (receipts, verified),
                _ => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "timed out waiting for deny receipts to persist"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            }
        };
        assert_eq!(verified.count, 5);
        assert_eq!(receipts.len(), 5);
        assert_eq!(receipts[0].org_id, "acme");
        assert_eq!(receipts[0].agent_id, "agent-1");
        assert_eq!(receipts[0].tool, "/events");
        assert_eq!(receipts[0].explanation.reason, "token expired");
        assert_eq!(receipts[1].org_id, "unknown");
        assert_eq!(receipts[1].agent_id, "unauthenticated");
        assert_eq!(receipts[1].tool, "tools/call");
        assert_eq!(
            receipts[1]
                .provenance
                .as_ref()
                .and_then(|p| p.get("trace_id"))
                .and_then(Value::as_str),
            Some("abc123")
        );
        assert_eq!(receipts[2].org_id, "acme");
        assert_eq!(receipts[2].agent_id, "agent-1");
        assert_eq!(
            receipts[2].explanation.reason,
            "p10-approver or admin role required"
        );
        // The catch-all-status deny still appends its receipt despite no metric.
        assert_eq!(receipts[3].tool, "/future");
        assert_eq!(receipts[3].org_id, "unknown");
        assert_eq!(receipts[3].explanation.reason, "defensive arm");
        assert_eq!(receipts[4].tool, "/mcp");
        assert_eq!(receipts[4].agent_id, "unauthenticated");
        let digest = runtime.policy.current_digest();
        for receipt in &receipts {
            assert_eq!(receipt.decision, Decision::Deny);
            assert_eq!(receipt.state, ReceiptState::Blocked);
            assert_eq!(receipt.policy_digest, digest);
            assert_eq!(receipt.explanation.policy_digest, digest);
            assert_eq!(receipt.server, "gateway");
        }
        Ok(())
    }

    // Value: protects=fail-closed deny under tape-append failure — the deny
    // response, status, and counter increment are still served when the tape
    // append returns Err; fails_when=an append failure aborts the deny, skips
    // the metric, or converts the 401/403 into a 5xx; why_new=no live trigger
    // exists (the open-FD writer can't be failed from outside) so a
    // #[cfg(test)]-only dead-channel writer drives the Err arm; seam=none;
    // no_claim=the tracing::warn! emission itself is not captured (no
    // subscriber installed) — asserts the deny-still-served contract, and a
    // dead writer writes nothing so tape parity is N/A.
    #[tokio::test]
    async fn deny_response_survives_tape_append_failure() -> Result<(), KeelwayError> {
        let config = GatewayConfig::default();
        let policy = Arc::new(PolicyEngine::from_config_and_cedar(&config, "")?);
        let runtime = GatewayRuntime::build(
            &config,
            policy,
            TapeWriter::dead_for_test(),
            &DefaultSecretProvider,
            false,
        )?;
        let principal = Principal {
            org_id: "acme".to_owned(),
            agent_id: "agent-1".to_owned(),
            roles: vec!["dev".to_owned()],
        };

        let resp = deny_response(
            &runtime,
            Some(&principal),
            StatusCode::FORBIDDEN,
            "/p10/pending",
            "p10-approver or admin role required",
            &[],
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            runtime.metrics.calls_denied_policy.load(Ordering::Relaxed),
            1
        );
        assert_eq!(runtime.metrics.calls_denied_auth.load(Ordering::Relaxed), 0);
        // A dead writer loses the receipt — the drop counter surfaces it.
        assert_eq!(
            runtime
                .metrics
                .deny_receipts_dropped
                .load(Ordering::Relaxed),
            1
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .map_err(|e| KeelwayError::Mcp(format!("body read failed: {e}")))?;
        let body_json: Value = serde_json::from_slice(&body)?;
        assert_eq!(body_json["error"], "p10-approver or admin role required");
        Ok(())
    }

    #[tokio::test]
    async fn deny_response_drops_receipt_when_tape_channel_full() -> Result<(), KeelwayError> {
        let config = GatewayConfig::default();
        let policy = Arc::new(PolicyEngine::from_config_and_cedar(&config, "")?);
        let runtime = GatewayRuntime::build(
            &config,
            policy,
            TapeWriter::full_for_test(),
            &DefaultSecretProvider,
            false,
        )?;

        let resp = deny_response(
            &runtime,
            None,
            StatusCode::UNAUTHORIZED,
            "/events",
            "unauthenticated",
            &[],
            None,
        )
        .await;
        // fail-closed: the 401 is still served and the deny counter increments;
        // the dropped receipt is counted, never backpressured on.
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(runtime.metrics.calls_denied_auth.load(Ordering::Relaxed), 1);
        assert_eq!(
            runtime.metrics.calls_denied_policy.load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            runtime
                .metrics
                .deny_receipts_dropped
                .load(Ordering::Relaxed),
            1
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .map_err(|e| KeelwayError::Mcp(format!("body read failed: {e}")))?;
        let body_json: Value = serde_json::from_slice(&body)?;
        assert_eq!(body_json["error"], "unauthenticated");
        Ok(())
    }
}
