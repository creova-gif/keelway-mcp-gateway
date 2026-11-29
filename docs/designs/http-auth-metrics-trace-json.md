# Design: HTTP auth-denial metrics + `trace inspect --json/--follow`

Promoted from a `/plan-ceo-review` plan (SCOPE EXPANSION mode) on 2026-11-28.
Branch: `fix/http-auth-metrics-and-trace-json` · Base: `main`
Status: APPROVED (all decisions D1–D13 resolved; eng review pending)
Delivery split (approved ED6): PR1 ships everything except §4 —
`--follow`, its NDJSON surface, the state machine, and the
resumable-verifier refactor are deferred to the follow-up PR2.

## Problem Statement

HTTP 401s were invisible in metrics: `keelway_calls_total{outcome="denied_auth"}`
only moved when a `LiveConsoleEvent` with `DeniedAuth` flowed through the console
bus (metrics.rs:246-256). Unauthenticated HTTP requests return 401 *before* any
event exists, so a credential-stuffing spike or a misconfigured client produced
zero signal on the surface that matters in production. Adjacent: `trace inspect`
was human-only output — not scriptable.

## Goals

- Every HTTP 401 counted once in `keelway_calls_total{outcome="denied_auth"}`;
  every HTTP 403 counted once in `keelway_calls_total{outcome="denied_policy"}`.
- Deny-receipt parity: every 401 site appends an `unauthenticated` Deny receipt
  to the audit tape (best-effort, warn-on-failure — never block the denial).
- `keelway trace inspect --json`: verified, documented JSON payload.
- `keelway trace inspect --follow`: live NDJSON tail with incremental chain
  verification.
- Shipped `KeelwayAuthDenySpike` Prometheus alert.
- E2e coverage of all five 401 sites (including expired JWT) plus one 403 case.

## Non-Goals

- `keelway_http_responses_total{route,status}` — deferred to TODOS.md; needs a
  deliberate label-schema/cardinality pass.
- Per-401 structured log line; SSE console visibility for auth denials (no
  DeniedAuth producers exist, and the events org-filter would hide
  "unknown"-org denials anyway — separate wart); slow-burn credential-stuffing
  detection (the alert is documented as spike-only).

## Design

### 1. Denial counting (http.rs)

- `inc_calls_denied_auth()` before every HTTP 401 return:
  `events_sse_handler` x2 (unauthenticated + intra-request expiry),
  `p10_pending_handler`, `p10_resolve_handler`, `http_mcp_handler`
  (http.rs:134,144,235,271,312).
- `inc_calls_denied_policy()` (or the outcome-labeled equivalent) before both
  FORBIDDEN returns (http.rs:242-248, 278-284) — role-based authorization
  denials are `denied_policy`, consistent with the enforcement taxonomy.
- Reuse map: `inc_calls_denied_auth()` (metrics.rs:105) and the outcome-label
  exporter (metrics.rs:187) already exist — the fix calls existing counters,
  no new metric invented.

### 2. Deny-receipt parity (D11)

- Best-effort `tape.try_append(UnsealedReceipt{...decision: Deny, reason:
  "unauthenticated", org_id: "unknown", agent_id: "unauthenticated",
  provenance: {trace_id}})` at the /events, /p10/pending, /p10/resolve 401
  sites — the same block /mcp already runs; `tool` = route label
  ("/events", "/p10/pending", "/p10/resolve").
- Drop semantics (post-review): deny receipts ride a dedicated bounded deny
  channel (256 slots) drained best-effort — capped per fsync batch after
  durable receipts — so a credential spray can neither backpressure request
  handling nor occupy durable-channel slots. A full or dead channel drops
  the receipt and increments `keelway_deny_receipts_dropped_total`
  (`KeelwayDenyReceiptsDropped` alert); warn logging is sampled. Receipts
  lost after a successful enqueue (seal/write/fsync failure on the writer
  thread) are counted on the writer-side `deny_lost` tally folded into the
  same metric — fire-and-forget carries no ack, so the counter is the only
  channel a post-queue loss can reach.
- Best-effort but NOT silent: counted drops + sampled `warn!` with trace_id;
  the deny is still returned regardless.
- Required comment at all sites: "counter + receipt written directly because no
  DeniedAuth LiveConsoleEvent is emitted here" — prevents a future double-count
  if such an event is ever wired.
- Watch: new Deny receipts appear in `trace inspect` output for those flows —
  check e2e expectations that count tape receipts.

### 3. `trace inspect --json` (P3 + D12)

Payload: `{verified_count, matched_count, public_key_provided, head_hash,
receipts}`.

- `verified_count` = receipts chain-verified; `matched_count` = filter matches
  pre-tail; `public_key_provided` replaces `signatures_verified` (it reports
  key presence — a bad signature aborts before output, so the old field could
  only ever be true).
- **Two-pass staged emit** (supersedes ED4's single-pass buffer, per review):
  - Pass 1 verifies the chain and counts; pass 2 re-verifies while staging
    matched receipts (or a bounded `VecDeque` under `--tail`) into a private
    buffer, then writes the whole payload to stdout **only after** pass 2
    completes and the count/head match pass 1 — nothing on stdout on chain
    break or live-tape divergence, error contract preserved.
  - Trade-offs: text (`--json` off) streams O(1) per line; `--json` memory is
    O(matched receipts) — buffer-to-stdout is the only way to honor
    nothing-on-stdout-on-failure. `--tail N` bounds the buffer at N.
    Appends between passes are detected via count/head divergence and abort
    with an error (no partial output); `--follow`'s job is live tailing.
- Error contract: verification failure → KeelwayError on stderr, nonzero exit,
  **nothing on stdout**. Emit-phase transport failure (non-EPIPE write error)
  → stderr + nonzero, partial output possible — a distinct, documented class.
  EPIPE/downstream close → exit quietly (Unix convention, e.g. `| head -1`).
- `--tail` does NOT reduce pass-1 cost — the chain verifies from genesis
  regardless; tail only bounds the emit window.
- Docs: `--json` + payload schema + metric names (`keelway_calls_total` outcome
  labels) in README — the CLI reference (docs/API.md stays HTTP-only). Premise
  note: denied_auth counts *401 responses*; malformed bodies (Json extractor)
  and DefaultBodyLimit 413s reject BEFORE auth on /mcp and /p10/resolve and are
  never counted — the metric measures auth decisions, not raw auth-rejection
  traffic.

### 4. `trace inspect --follow` (P5 + D9 + D13) — DEFERRED to PR2

- **Engine change**: refactor tape.rs to expose resumable verifier state
  (`expected_seq` / `expected_prev` + signer) so --follow verifies each
  appended receipt incrementally — no third copy of chain logic; Ed25519 parity
  with batch when `--public-key` is set. (`stream_receipts` is genesis-anchored
  and can't resume mid-chain.)
- After initial verify+emit, the process stays alive; poll tape mtime/size
  (~250ms) for appended receipts; verify each incrementally against the running
  chain.
- Human mode: formatted lines as they arrive. `--json --follow`: NDJSON —
  `{"type":"receipt",...}` per verified receipt; `{"type":"summary",{
  verified_count, matched_count, public_key_provided, head_hash}}` on
  SIGINT/consumer-close; `{"type":"error","reason":...}` + nonzero exit on
  chain break (fail-closed, same as batch). Consumers must branch on `"type"`.
- `--tail` + `--follow` = `tail -f` semantics: emit last N of the initial
  snapshot, then stream new receipts — not a hold-and-emit window.
- Edge pins: tape missing at startup → same error as batch (not `tail -F`
  wait-for-create); "EOF" in the shutdown contract means consumer close/SIGINT
  — reaching end-of-file means caught up, keep polling; a torn trailing line
  (non-newline-terminated tail mid-append) is held until the line completes;
  file shrink/truncation/rotation is treated as chain break → `error` + nonzero
  exit; SIGINT → summary + exit 0; SIGTERM → default termination (no summary —
  standard tail behavior).

### 5. `KeelwayAuthDenySpike` alert (deploy/alerts.yml)

- `expr: rate(keelway_calls_total{outcome="denied_auth"}[5m]) > 1`,
  `for: 10m`, `severity: warning` — mirroring `KeelwayPolicyDenySpike`
  (alerts.yml:31-38). The `for: 10m` is intentionally longer than the policy
  template's `2m`: auth denials are noisier (expired tokens, misconfigured
  clients) than policy denials — same alert shape, tuned values.
- Annotation must say: detects SPIKES, not low-and-slow credential stuffing
  (rate >1/s for 10m never fires on 1/min spraying). Runbook: spike → check
  denial receipts for org/agent provenance + client token config.
- Validate with `promtool check rules deploy/alerts.yml`.

## State machine — `--follow`

```
+------------------+     +----------------+     +-------------+
| VERIFY_SNAPSHOT  |---->| EMIT_SNAPSHOT  |---->| FOLLOWING   |
| (batch semantics)|     | (tail -f: last |     | poll 250ms; |
+------------------+     |  N then stream)|     | incr verify |
        |                +----------------+     +------+------+
        | fail                    fail                   |
        v                       v              +---------+---------+
   KeelwayError            KeelwayError       |            |        |
   (nothing on stdout)                       | torn line  | chain  | SIGINT
                                            | -> hold    | break/ | -> summary
                                            v            v        v
                                          (held)    {"type":"  {"type":
                                                     "error"}    "summary"}
                                                     +nonzero     +exit 0
```

Impossible transitions prevented: emit-before-verify (pass ordering),
stream-before-snapshot (tail-f pin), resume-mid-chain (resumable verifier owns
expected_seq/expected_prev).

## Error contract summary

| Failure | Behavior | User sees |
|---------|----------|-----------|
| pass-1 verify (missing/corrupt tape, chain break, bad sig) | KeelwayError → stderr + nonzero | error, nothing on stdout |
| pass-2 in-prefix divergence | same | error, nothing on stdout |
| EPIPE (downstream closed) | quiet exit 0 | truncated stream |
| other emit write error | stderr + nonzero | error (partial output) |
| --follow torn line | held until '\n' | transparent |
| --follow shrink/rotation | `{"type":"error"}` + nonzero | error line |
| --follow missing tape at start | same as batch | error |
| SIGINT during --follow | `{"type":"summary"}` + exit 0 | summary line |
| 401 receipt append fails | warn! logged, continue | correct 401 |

## Tests

- **P1 e2e**: assert `keelway_calls_total{outcome="denied_auth"} 5\n`
  line-anchored (trailing `\n` guards against `…} 50` false-matches) after:
  unauthenticated POST /mcp, GET /events, GET /p10/pending, POST /p10/resolve
  (well-formed `{approval_id, approved}` body — the extractor rejects malformed
  bodies with 4xx *before* auth), and one **expired-JWT** request to /events
  minted via the jwt_auth harness (gateway_e2e.rs:1901-2015). Expired tokens
  land on site 1 ("unauthenticated") by design — validation rejects them
  before the handler's exp check. Site 2 (intra-request expiry guard) is
  verified by inspection — reachable only when a token expires between
  validation and the check.
  Plus one 403 case: valid-JWT/wrong-role → 403 → `denied_policy` +1.
- **P3**: rename assertions updated (`parsed["count"]` → `verified_count`,
  `parsed["signatures_verified"]` → `public_key_provided`); new payload fields
  asserted; corrupted-tape fixture → nothing on stdout.
- **P5**: spawned-binary integration test — write a receipt, spawn
  `--json --follow`, append a second receipt, assert a `{"type":"receipt"}`
  line arrives; SIGINT → `{"type":"summary"}` + exit 0; corrupted append →
  `{"type":"error"}` + nonzero. Poll-with-timeout assertions, never fixed
  sleeps. Signal-sending requires a dev-dependency (`nix`/`signal-hook`) or
  shell out to `kill -INT`.
- **P2**: `promtool check rules` validates the alert expr (config — no
  behavioral test possible).
- Flakiness guard: poll-with-timeout only. Pyramid: e2e for HTTP surface,
  integration for CLI process, unit for payload shape.

## Deployment & Rollback

- No migrations/flags; counters and CLI flags are additive; metric label schema
  unchanged — safe rolling deploy.
- Rollout: code first; alert rule ships in the same deploy (Prometheus reload
  required — operational note).
- Post-deploy verify (first 5 min): curl a 401 → scrape /metrics → confirm
  `denied_auth` increments; `trace inspect` shows the Deny receipt;
  promtool-validated alert loads.
- Rollback: git revert; counters/flags disappear from output — harmless; the
  tape retains appended receipts (append-only, schema unchanged — older CLI
  reads them fine). Reversibility 5/5.

## Implementation order

1. F1/F2/C4 repairs (critical path — branch is test-red until the assertion
   names `keelway_calls_total{outcome="denied_auth"}`): fix e2e assertion +
   CHANGELOG metric name + move M4B entries to `[0.3.0]`.
2. P3 two-pass --json restructure (main.rs).
3. P2 alert rule; P1 e2e cases (incl. expired JWT); D10/D11 engine changes.
4. P5 --follow loop + NDJSON + tape.rs resumable-verifier refactor.
5. P5 integration test, README docs, promtool, fmt+clippy.

Delivery note: consider splitting P5 into a follow-up PR so the red-test fix
lands first — P5 is the largest component and shouldn't hold the repair
hostage.

## Trajectory

P4 (route/status labels) → OTel export → shipped dashboards. The counter
taxonomy in this diff (allowed / denied_auth / denied_policy / denied_budget)
is the right foundation — it follows the enforcement domain model, not generic
HTTP-status conventions.
