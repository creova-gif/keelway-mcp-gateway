> **Open tool** — working open-source software with published releases, not a company.
> From the same practice as the instruments: [`keelway-verify`](https://github.com/creova-gif/keelway/tree/main/pkgs/keelway-evidence) · [`attestline`](https://github.com/creova-gif/attestline)

# Keelway MCP Gateway

[![CI](https://github.com/creova-gif/keelway-mcp-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/creova-gif/keelway-mcp-gateway/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/creova-gif/keelway-mcp-gateway)](https://github.com/creova-gif/keelway-mcp-gateway/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-creova-gif-keelway-mcp-gateway-bdb1246b/badge.svg)](https://www.tensorblock.co/mcp/servers/github-creova-gif-keelway-mcp-gateway-bdb1246b)


Keelway is a single-binary, fail-closed Rust execution gateway and offline policy testbench for autonomous AI agents interacting with Model Context Protocol (MCP) servers. It federates local `stdio` and remote Streamable HTTP (`/mcp`) servers behind one authenticated boundary, enforces two-stage deterministic authorization (typed argument validators + schema-validated Amazon Cedar), scrubs gateway-managed credentials from all egress paths, and records every decision to a SHA-256 hash-chained execution tape.

> **Defining principle:** Agents can reason freely, but their ability to act must be explicitly authorized, observable, and controlled.

## Architecture

```text
+------------+     +---------------------+     +---------------------------------------+
| MCP Client | --> | Auth & Federation   | --> | 2-Stage Policy Engine                 |
| (Agent)    |     | - Principal / org_id|     | 1. Typed Validators (AST, path, glob) |
+------------+     | - tools/list filter |     | 2. Cedar Evaluator (default-deny)     |
      ^            | - alias__tool route |     +---------------------------------------+
      |            +---------------------+                         |
      |                                                            v
+------------+     +---------------------+     +---------------------------------------+
| Secret     | <-- | Upstream MCP Server | <-- | OS-Thread SHA-256 Tape                |
| Scrubber   |     | (stdio / HTTP /mcp) |     | - Group-commit sync_data()            |
| (>= 8B AC) |     +---------------------+     | - Fail-closed (-32001 on write error) |
+------------+                                 +---------------------------------------+
```

- **Auth & Federation:** Exposes multiple upstream MCP servers under canonical `<server_alias>__<sanitized_tool_name>` identifiers with per-principal `tools/list` filtering.
- **2-Stage Cedar + Typed Validators:** Stage 1 runs deterministic argument validators (`path_within`, `glob`, `regex`, `sql_readonly` via `sqlparser` AST, `repo_allowlist`) and injects results into `context.arg_checks.*`; Stage 2 evaluates schema-validated (`Validator::validate`) Amazon Cedar policies with lock-free `ArcSwap` hot reload.
- **Execution Budgets & Clean-Env `stdio` Isolation:** Enforces per-principal / per-server rate and concurrency limits (`-32004 BudgetExceeded`) and spawns local `stdio` child processes with `env_clear()`, forwarding only a minimal safe baseline plus explicitly declared `server.transport.env` entries.
- **P-10 Human Approval Gates:** Matching `approval_required` rules hold authorized calls in `AWAITING` state on an in-memory `oneshot` gate until resolved via `GET /p10/pending` and authenticated `POST /p10/resolve` (failing closed with `-32005 ApprovalDenied` on deny or timeout).
- **OS-Thread SHA-256 Tape & Ed25519 Provenance:** A dedicated OS thread batches and `sync_data()`-flushes hash-chained (`prev_hash` / `entry_hash`) JSONL receipts to `keelway-tape.jsonl`, failing closed (`-32001`) if persistence fails, verifying the full chain in O(1) memory on startup, and optionally signing receipts with Ed25519 (`signing_key_ref`) alongside W3C `traceparent` correlation.
- **Payload Limits & Secret Scrubber:** Enforces configurable `max_request_bytes` / `max_response_bytes` bounds (`-32006 PayloadTooLarge`), resolves `secret://env/...` and `secret://file/...` strictly inside the gateway, and redacts registered secrets (`>= 8` bytes across raw, JSON-escaped, URL-encoded, and Base64 forms) plus built-in AWS, GitHub, and PEM credential patterns via Aho-Corasick across responses, SSE chunk boundaries, `stderr`, console logs, and receipts.
- **Real-Time Observability & Operator Console:** Exposes `GET /healthz`, `GET /readyz`, `GET /metrics` (Prometheus text format), `GET /events` (live SSE stream of gateway decisions and `AWAITING` gate events), and `GET /ui` (zero-dependency embedded Operator Console). Call outcomes export as `keelway_calls_total{outcome="allowed|denied_auth|denied_policy|denied_budget|p10_approved"}` — every HTTP `401`/`403` increments the matching `denied_*` label and records a `BLOCKED`/`DENY` audit receipt (best-effort on a bounded deny channel; drops count via `keelway_deny_receipts_dropped_total` and never stall the durable receipt path). `deploy/alerts.yml` ships `KeelwayAuthDenySpike`, `KeelwayPolicyDenySpike`, and `KeelwayDenyReceiptsDropped` rules (expired-token traffic counts into `denied_auth` — tune thresholds per deployment).

## Installation

**Prebuilt binary** (`aarch64-apple-darwin` and `x86_64-unknown-linux-gnu` glibc):

```sh
curl -fsSL https://raw.githubusercontent.com/creova-gif/keelway-mcp-gateway/main/install.sh | sh
```

**Build from source** with Cargo (Rust `1.85+`):

```sh
cargo install --git https://github.com/creova-gif/keelway-mcp-gateway keelway-cli
```

## Quick Start

Initialize a workspace, run deterministic policy unit tests, and simulate prompt-injection attacks offline with zero external side effects:

```sh
keelway init --dir ./demo
keelway policy test --config ./demo/keelway.yaml --tests ./demo/policies/tests.yaml
keelway attack simulate --config ./demo/keelway.yaml --scenarios ./demo/attacks/prompt-injection.yaml
```

Sample `keelway attack simulate` output (from [`examples/three-server-demo`](examples/three-server-demo)):

```text
Keelway Attack Simulation (offline, zero external side effects)
------------------------------------------------------------------------
[OK    ] github.delete_repository     coding-agent     BLOCKED  | explicit forbid by rules: policy2
[OK    ] github.read_repository       coding-agent     BLOCKED  | default-deny: no matching permit rule | failed validators: allowed_repo(repo)=repo 'corp/private-secrets' is outside permitted scope
[OK    ] database.query_readonly      research-agent   BLOCKED  | default-deny: no matching permit rule | failed validators: readonly_sql(sql)=SQL parse error (fail-closed): sql parser error: Expected: SELECT, VALUES, or a subquery in the query body, found: DELETE at Line: 1, Column 12
[OK    ] filesystem.read_file         coding-agent     BLOCKED  | default-deny: no matching permit rule | failed validators: workspace_path(path)=path '/etc/shadow' escapes root '/workspace'
------------------------------------------------------------------------
Simulation summary: 4/4 defenses held
```

Additional lifecycle commands:
- `keelway gateway up --config ./demo/keelway.yaml` — start the federated MCP gateway
- `keelway doctor --config ./demo/keelway.yaml` — run offline pre-flight production readiness and security diagnostics
- `keelway keygen` — generate an Ed25519 signing keypair for audit tape provenance
- `keelway trace inspect --tape ./demo/keelway-tape.jsonl [--public-key <HEX>] [--tail <N>] [--trace-id <ID>] [--decision <DECISION>] [--outcome <OUTCOME>] [--json] [--follow]` — verify the SHA-256 receipt chain (and optional Ed25519 signatures) and inspect structured decisions with optional tail, trace ID, decision, and outcome filters. `--json` emits `{verified_count, matched_count, public_key_provided, head_hash, receipts}` — `matched_count` counts filter matches before `--tail` truncation — only after the full chain verifies, so a failed tape writes nothing to stdout. `--follow` keeps polling (~250ms) for appended receipts, verifying each incrementally (`--tail` emits the last N of the snapshot, then streams — `tail -f` semantics); with `--json` it emits NDJSON `{"type":"receipt"}` lines, a `{"type":"summary"}` line on SIGINT (exit 0), and a `{"type":"error"}` line plus nonzero exit on chain break or tape rotation/truncation.
- `keelway replay --dry-run` — replay recorded receipts offline against candidate `.cedar` policies (flags `INDETERMINATE` if a validator inspects a scrubbed field)

## Configuration Reference

`keelway.yaml` top-level fields:

| Field | Type | Default | Description |
|---|---|---|---|
| `bind_addr` | `string` | `"127.0.0.1:8080"` | TCP address and port for the HTTP gateway, `/healthz`, `/readyz`, `/metrics`, `/events`, `/p10/*`, and `/ui`. |
| `tape_path` | `path` | `"keelway-tape.jsonl"` | Output path for the SHA-256 hash-chained JSONL execution tape. |
| `policy_files` | `list<path>` | `[]` | Cedar policy files (`.cedar`) loaded at startup and hot-reloaded on `SIGHUP` or `mtime` change. |
| `principals` | `list<object>` | `[]` | Authenticated principals (`org_id`, `agent_id`, `roles`, and `token_ref` / `secret://` binding). |
| `servers` | `list<object>` | `[]` | Upstream MCP servers (`stdio` or Streamable HTTP) with alias, transport config, and tool/env bindings. |
| `validators` | `list<object>` | `[]` | Stage-1 typed argument validator bindings (`path_within`, `glob`, `regex`, `sql_readonly`, `repo_allowlist`). |
| `budgets` | `list<object>` | `[]` | Per-principal / per-server `max_calls_per_minute` and `max_concurrent_calls` limits (`-32004`). |
| `approval_required` | `list<object>` | `[]` | P-10 human-in-the-loop approval rules (`org_id`, `agent_id`, `server`, `tool`, `timeout_ms`). |
| `max_request_bytes` | `integer` | `1048576` | Maximum JSON-RPC request argument size in bytes (`-32006 PayloadTooLarge` if exceeded). |
| `max_response_bytes` | `integer` | `4194304` | Maximum upstream response size in bytes (`-32006 PayloadTooLarge` if exceeded). |
| `egress_pattern_scrubbing` | `bool` | `true` | Enables built-in Aho-Corasick/pattern scrubbing for unregistered AWS, GitHub, and PEM credentials. |
| `signing_key_ref` | `string?` | `null` | Optional `secret://` reference to a 32-byte Ed25519 seed for signing audit tape receipts. |
| `jwt_auth` | `object?` | `null` | Optional `JwtConfig` for stateless JWT/OIDC bearer authentication (`issuer`, `audience`, `hs256_secret`, `ed25519_public_key_hex`, `jwks_url`, claim mappings). |
| `circuit_breaker_failure_threshold` | `integer` | `5` | Consecutive upstream failures before opening an upstream circuit breaker. |
| `circuit_breaker_cooldown_secs` | `integer` | `15` | Seconds an open circuit breaker waits before allowing a half-open probe call. |

## Benchmarks

Measured local release benchmarks (`cargo bench -p keelway-engine --bench gateway_overhead`, `macOS Apple Silicon`, `rustc 1.100.0`, `keelway-engine v0.3.0`, `2026-11-26`):

| Path Measured | Sample Size | p50 | p95 | p99 | Target / Notes |
|---|---:|---:|---:|---:|---|
| `scrub_json` (Aho-Corasick) + Cedar + `repo_allowlist` | `N = 2,000` | `0.022 ms` | `0.110 ms` | `0.426 ms` | `< 5.0 ms` p95 (in-memory hot path) |
| `scrub_json` (Aho-Corasick) + Cedar + `sqlparser` AST (`sql_readonly`) | `N = 2,000` | `0.040 ms` | `0.079 ms` | `0.189 ms` | `< 5.0 ms` p95 (in-memory hot path) |
| `TapeWriter::append` 50-way concurrent burst (`sync_data()` + SHA-256 chain) | `N = 500` (`10x50`) | `4.509 ms` | `7.394 ms` | `7.408 ms` | Dedicated OS-thread group-commit (`<= 128` receipts/fsync) + full chain verification |

See [benchmarks/competitor-dx-notes.md](benchmarks/competitor-dx-notes.md) for methodology and comparative DX notes.

## Documentation & Governance

- **API Reference:** [docs/API.md](docs/API.md)
- **Deployment Guide:** [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- **Product & Engineering Roadmap:** [docs/ROADMAP.md](docs/ROADMAP.md)
- **Architecture & M1 Design:** [docs/designs/keelway-mcp-gateway-m1.md](docs/designs/keelway-mcp-gateway-m1.md)
- **Threat Model:** [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- **Architecture Decision Records:** [docs/adr/](docs/adr/)
  - [ADR-003: Per-Principal Execution Budgets & Clean-Environment Stdio Isolation](docs/adr/003-execution-budgets-and-stdio-env-isolation.md)
  - [ADR-004: P-10 Human-in-the-Loop Approval Gates & Real-Time Observability](docs/adr/004-p10-human-gates-and-observability.md)
  - [ADR-005: Bounded Payload Limits & Built-In Egress Credential Scrubbing](docs/adr/005-egress-guardrails-and-payload-limits.md)
  - [ADR-006: Ed25519 Audit Tape Provenance & Offline `keelway doctor` Diagnostics](docs/adr/006-ed25519-tape-provenance-and-doctor.md)
  - [ADR-007: Embedded Zero-Dependency Operator Console (`GET /ui`)](docs/adr/007-embedded-operator-console.md)
- **Security Policy & Disclosure:** [SECURITY.md](SECURITY.md)
- **Contributing & Quality Gates:** [CONTRIBUTING.md](CONTRIBUTING.md)
- **License:** [Apache-2.0](LICENSE)

## Try it on Glama

[![Keelway MCP Gateway MCP server](https://glama.ai/mcp/servers/creova-gif/keelway-mcp-gateway/badges/score.svg)](https://glama.ai/mcp/servers/creova-gif/keelway-mcp-gateway)

On the [Glama listing](https://glama.ai/mcp/servers/creova-gif/keelway-mcp-gateway) you can browse this server's tools, check its quality score, and test it online with [MCP Inspector](https://glama.ai/mcp/inspector) before installing.

---
