# TODOS

## Deferred from /plan-ceo-review on fix/http-auth-metrics-and-trace-json (2026-11-26)

- **`keelway_http_responses_total{route,status}` labeled counter** (deferred D6/P4):
  middleware-level HTTP response counting with bounded route+status labels, so
  auth-failure *rates* (denied_auth / total) become computable. Needs a deliberate
  label-schema and cardinality-bounds design pass — route labels are bounded (4
  auth routes + ops routes), but decide whether health-check routes get their own
  label or fold into one. Include an e2e asserting the exposition lines.

## Deferred from /plan-eng-review on fix/http-auth-metrics-and-trace-json (2026-11-28)

- **Extract `InspectArgs` struct** (eng-review TODO 1): pull the ~9 inline
  `trace inspect` flag fields (crates/keelway-cli/src/main.rs:122-139) into a
  struct so `inspect_tape_to_writer` drops `#[allow(clippy::too_many_arguments)]`.
  Starting point: `TraceAction::Inspect` variant fields + `run()` call site.

- **Calibrate `KeelwayAuthDenySpike` threshold** (eng-review TODO 2): revisit
  `rate(keelway_calls_total{outcome="denied_auth"}[5m]) > 1` once real traffic
  baseline exists. Currently copied, not calibrated — annotation in
  deploy/alerts.yml warns it's spike-only intent. Blocked by: PR1 shipped +
  production data.

- **Split session-expiry out of `denied_auth`** (eng-review TODO 3): count the
  expired-token 401 site (crates/keelway-engine/src/http.rs:144) as a separate
  outcome label (`session_expired`) so `denied_auth` measures true auth
  failures and the alert signal stays clean. Depends on: PR1 landed (label
  schema change after).

- **EPIPE handling convention** (eng-review TODO 4): `trace inspect`
  (--json/--follow/text) should exit 0 quietly on closed stdout (`| head`)
  rather than surfacing a broken-pipe error. Classification point:
  inspect_tape_to_writer's writeln!/to_writer_pretty error path. Pairs with
  PR2's follow-loop write path.

- **Namespace replay lifecycle markers** (review pass 3): `replay_tape`'s
  preserved-marker set (`payload_limit`, `budget`, `p10_gate`,
  `http_auth_deny`) collides with a Cedar policy `@id` of the same name —
  such a policy deny would be misclassified "lifecycle; preserved" and hide
  real drift. Fix: stamp producers as `__keelway/<name>` and match both
  legacy + namespaced names for back-compat with existing tapes.

- **Torn-write tape recovery runbook** (review pass 4): a partially-written
  `write_all` (e.g., ENOSPC mid-batch) leaves a prefix on disk while
  `seq`/`prev_hash` are correctly not committed; the next batch re-seals the
  same seqs → duplicate-seq lines → startup `verify_tape` fails closed and
  needs manual tape repair. Fail-closed as designed, but write the recovery
  procedure (truncate to last verified line, or restore from backup).

- **Deny-channel drain quota under durable saturation** (review pass 3):
  durable receipts fill each fsync batch (128) before the deny drain runs,
  so under a sustained legit flood deny receipts get only leftover slots
  (cap 32). Intended priority, but if deny-audit liveness matters during
  durable floods, add a guaranteed minimum deny quota per batch.
