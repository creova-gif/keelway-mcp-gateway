# ADR-010: Resumable ChainVerifier and `trace inspect --follow`
- **Status:** Accepted
- **Owner:** Justin Mafie

## Context
`keelway trace inspect` verified a tape's SHA-256 hash chain (and optional
Ed25519 signatures) in one batch pass, duplicating the seq/prev-hash/signature
check logic between `stream_receipts`, `verify_tape_with_key`, and the CLI's
inline visitor. A live `--follow` tail needs the same checks applied
incrementally to appended receipts, with a cursor that can resume after a torn
line or transient read — neither of which the batch-only design supported.

## Decision
1. **`ChainVerifier` (`crates/keelway-engine/src/tape.rs`):** a single resumable
   verifier holding `(expected_seq, expected_prev)` + optional `VerifyingKey`.
   `feed(&str)` skips blank lines, then enforces seq/prev-hash linkage,
   entry-hash recompute, and signature verification in that order; the cursor
   commits only after every check passes, so a corrupt line leaves a resumable
   cursor and `Ok(None)` never consumes a sequence number. `cursor()` exposes
   the resume point; `resume(seq, prev, key, lines_read)` restores it with the
   file line offset so diagnostics keep absolute line numbers.
   `stream_receipts`, `verify_tape_with_key`, batch inspect, `--json` emit, and
   `--follow` all delegate to it — one signature-verification path, one key
   parse per invocation.
2. **`inspect_tape_follow` (`crates/keelway-cli/src/main.rs`):** a 250ms poll
   loop holding the tape `File` handle. Each poll: unix inode check (rotation
   → error), length check (truncation → error), a bounded `take(8 MiB)` read
   appended to `pending`, then an index-scanned newline drain (`drain` once per
   poll, not per line — O(bytes), not O(bytes × lines)). A trailing fragment
   without `\n` stays buffered (`FOLLOW_MAX_PENDING` = 1 MiB bounds a
   never-terminating line). `signal-hook` flips a SIGINT flag → NDJSON
   `{"type":"summary"}` + exit 0; SIGTERM keeps default termination.
3. **Output contract:** `--json --follow` emits one NDJSON object per verified
   receipt (`{"type":"receipt"}`), a `{"type":"summary"}` on SIGINT, and a
   `{"type":"error"}` + nonzero exit on chain break, rotation, or truncation —
   so a corrupted tail fails closed rather than silently degrading to
   unverified output.

## Alternatives Considered
- **`tail -F`-style fd reopen:** rejected — reopening per poll loses the inode
   pin that makes rotation detectable and re-reads from byte 0 on a stale
   offset.
- **Per-line `Vec::drain` in the follow loop:** rejected — O(n) memmove per
   line makes the initial snapshot drain quadratic on large tapes.
- **Two independent sig-check paths (batch + follow):** rejected — `feed()`
   already carries signature verification; the batch path's per-receipt
   `verify_receipt_signature` helper was deleted so the CLI reuses
   `inspect_tape_with_key` end to end.

## Consequences & Failure Modes
- **Rotation detect is unix-only** (inode compare); on other platforms a
   replaced file is tailed on the stale handle — truncation/removal still
   error. Documented on `inspect_tape_follow`.
- **In-flight torn line at SIGINT** is dropped unverified (fail-closed by
   design — a partial line is never emitted).
- **Bounded memory:** per-poll reads cap at 8 MiB and `pending` caps at 1 MiB
   past the last newline; a hostile never-terminating line errors out instead
  of growing unbounded.
