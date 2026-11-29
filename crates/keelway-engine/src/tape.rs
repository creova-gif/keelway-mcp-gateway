use crate::core::{Decision, KeelwayError, Principal, Receipt, ToolCall, UnsealedReceipt};
use crate::policy::PolicyEngine;
use crate::provenance::TapeSigner;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{mpsc, oneshot};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Summary returned by streaming SHA-256 hash-chain verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TapeVerification {
    pub count: u64,
    pub head_hash: String,
    pub valid: bool,
}

/// Offline replay verdict for a single recorded receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "UPPERCASE")]
pub enum ReplayVerdict {
    Allow,
    Deny,
    Indeterminate { touched_fields: Vec<String> },
}

/// Result of replaying one recorded receipt against a candidate policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayEntry {
    pub seq: u64,
    pub org_id: String,
    pub agent_id: String,
    pub server: String,
    pub tool: String,
    pub original_decision: Decision,
    pub replayed_verdict: ReplayVerdict,
    pub changed: bool,
    pub reason: String,
}

/// `Some` on the durable path (caller awaits the fsync ack); `None` for
/// fire-and-forget deny receipts — a `None` command that fails after
/// enqueue is counted on `deny_lost` instead of reporting through an ack.
type WriteAck = Option<oneshot::Sender<Result<Receipt, KeelwayError>>>;

struct WriteCommand {
    unsealed: UnsealedReceipt,
    ack: WriteAck,
}

/// Handle to the dedicated OS-thread group-commit SHA-256 `TapeWriter`.
/// Two channels isolate the durable path (`tx`, awaited acks, fail-closed)
/// from best-effort deny receipts (`deny_tx`, fire-and-forget): a flooded
/// deny channel can never occupy durable-channel slots or stall `append`.
#[derive(Clone)]
pub struct TapeWriter {
    tx: mpsc::Sender<WriteCommand>,
    deny_tx: mpsc::Sender<WriteCommand>,
    /// Deny receipts lost after a successful `try_append` enqueue (seal,
    /// serialize, write or fsync failure, plus any receipt still queued when
    /// the writer thread exits abnormally). Counted here because the
    /// fire-and-forget path has no ack to carry the error. Receipts mid-batch
    /// when the thread panics or the process exits are a bounded residual
    /// (≤ one batch) that this counter cannot observe.
    deny_lost: Arc<AtomicU64>,
}

impl TapeWriter {
    /// Opens or creates `path`, verifies existing SHA-256 chain integrity (fail-closed),
    /// and spawns a dedicated OS thread for serialized group-commit appends.
    #[allow(dead_code)]
    pub fn open(path: PathBuf) -> Result<Self, KeelwayError> {
        Self::open_with_signer(path, None)
    }

    /// Opens or creates `path` with an optional Ed25519 `TapeSigner` for receipt provenance.
    pub fn open_with_signer(
        path: PathBuf,
        signer: Option<TapeSigner>,
    ) -> Result<Self, KeelwayError> {
        let (initial_seq, initial_hash) = if path.exists() {
            let v = verify_tape(&path)?;
            (v.count, v.head_hash)
        } else {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            (0u64, GENESIS_HASH.to_owned())
        };

        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let (tx, mut rx) = mpsc::channel::<WriteCommand>(1024);
        let (deny_tx, mut deny_rx) = mpsc::channel::<WriteCommand>(256);
        let deny_lost = Arc::new(AtomicU64::new(0));
        let thread_deny_lost = deny_lost.clone();

        let thread_path = path.clone();
        std::thread::Builder::new()
            .name("keelway-tape-writer".to_owned())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                match rt {
                    Ok(rt) => {
                        // catch_unwind so a panic mid-batch can't bypass the
                        // exit drain below — queued fire-and-forget receipts
                        // must still be counted on deny_lost.
                        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            rt.block_on(run_writer_loop(
                                file,
                                initial_seq,
                                initial_hash,
                                &mut rx,
                                &mut deny_rx,
                                signer.as_ref(),
                                &thread_deny_lost,
                            ));
                        }));
                        if let Err(panic) = caught {
                            let msg = panic
                                .downcast_ref::<&str>()
                                .map(|s| (*s).to_owned())
                                .or_else(|| panic.downcast_ref::<String>().cloned())
                                .unwrap_or_else(|| "non-string panic payload".to_owned());
                            tracing::error!(panic = %msg, "tape writer thread panicked");
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "tape writer runtime build failed");
                    }
                }
                // Exit drain (normal, panic, or runtime-build failure): any
                // deny receipt still queued was accepted by try_append but
                // will never persist — count it so the metric is complete.
                // close() first so a try_send in flight lands Closed (counted
                // by the caller) instead of slipping past the drain.
                deny_rx.close();
                while let Ok(cmd) = deny_rx.try_recv() {
                    if cmd.ack.is_none() {
                        note_deny_lost(&thread_deny_lost);
                    }
                }
            })
            .map_err(|e| {
                KeelwayError::Tape(format!(
                    "failed to spawn tape writer thread for '{}': {e}",
                    thread_path.display()
                ))
            })?;

        Ok(Self {
            tx,
            deny_tx,
            deny_lost,
        })
    }

    /// Deny receipts lost after enqueue (post-queue write/seal/fsync failure).
    /// Read by the metrics endpoint so `keelway_deny_receipts_dropped_total`
    /// covers enqueue-time and post-queue loss alike.
    pub fn deny_lost(&self) -> u64 {
        self.deny_lost.load(Ordering::Relaxed)
    }

    /// A writer whose channels are permanently closed: every `append` and
    /// `try_append` returns `Err(Tape("tape writer channel closed"))` without
    /// touching disk.
    #[cfg(test)]
    pub(crate) fn dead_for_test() -> Self {
        let (tx, rx) = mpsc::channel::<WriteCommand>(1);
        drop(rx);
        let (deny_tx, deny_rx) = mpsc::channel::<WriteCommand>(1);
        drop(deny_rx);
        Self {
            tx,
            deny_tx,
            deny_lost: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Durably appends a receipt (waiting for `sync_data()` ack before returning).
    pub async fn append(&self, unsealed: UnsealedReceipt) -> Result<Receipt, KeelwayError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(WriteCommand {
                unsealed,
                ack: Some(ack_tx),
            })
            .await
            .map_err(|_| KeelwayError::Tape("tape writer channel closed".to_owned()))?;
        ack_rx
            .await
            .map_err(|_| KeelwayError::Tape("tape writer dropped ack channel".to_owned()))?
    }

    /// Non-blocking append for best-effort receipts on the dedicated deny
    /// channel: `Ok(false)` when the deny channel is full — the caller drops
    /// the receipt instead of backpressuring on a flooded or stalled writer —
    /// `Err` on closed channel, `Ok(true)` once queued for a durable write.
    /// Deny-channel saturation never touches the durable channel, so awaited
    /// `append` calls are unaffected by a deny-receipt flood.
    pub fn try_append(&self, unsealed: UnsealedReceipt) -> Result<bool, KeelwayError> {
        match self.deny_tx.try_send(WriteCommand {
            unsealed,
            ack: None,
        }) {
            Err(mpsc::error::TrySendError::Full(_)) => Ok(false),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(KeelwayError::Tape("tape writer channel closed".to_owned()))
            }
            Ok(()) => Ok(true),
        }
    }

    /// A writer whose deny channel is permanently full (receiver never
    /// drained): every `try_append` returns `Ok(false)`.
    #[cfg(test)]
    pub(crate) fn full_for_test() -> Self {
        let (tx, _rx) = mpsc::channel::<WriteCommand>(1);
        let (deny_tx, deny_rx) = mpsc::channel::<WriteCommand>(1);
        std::mem::forget(deny_rx);
        let _ = deny_tx.try_send(WriteCommand {
            unsealed: UnsealedReceipt {
                timestamp: chrono::Utc::now(),
                org_id: "test".to_owned(),
                agent_id: "test".to_owned(),
                server: "test".to_owned(),
                tool: "test".to_owned(),
                redacted_args: serde_json::Value::Null,
                redacted_fields: vec![],
                decision: Decision::Deny,
                explanation: crate::core::Explanation {
                    decision: Decision::Deny,
                    rule_ids: vec![],
                    validator_outcomes: vec![],
                    reason: "test".to_owned(),
                    policy_digest: String::new(),
                },
                policy_digest: String::new(),
                state: crate::ReceiptState::Blocked,
                outcome: None,
                provenance: None,
            },
            ack: None,
        });
        Self {
            tx,
            deny_tx,
            deny_lost: Arc::new(AtomicU64::new(0)),
        }
    }
}

/// Max best-effort deny receipts per fsync batch — durable receipts always
/// drain first, so a sustained deny flood is throttled to its own channel
/// while awaited `append` calls keep ≥96 slots of every batch.
const DENY_BATCH_CAP: usize = 32;

/// Counts a post-queue deny-receipt loss on `deny_lost` and logs a sampled
/// warn (1st, then every 64th) so a sustained failure can't amplify into
/// unbounded log volume. Fire-and-forget commands carry no ack — this
/// counter is the only channel their failure can reach.
fn note_deny_lost(deny_lost: &AtomicU64) {
    let total = deny_lost.fetch_add(1, Ordering::Relaxed) + 1;
    if total == 1 || total % 64 == 0 {
        tracing::warn!(
            dropped_total = total,
            "deny receipt lost after enqueue (tape write/seal failure)"
        );
    }
}

async fn run_writer_loop(
    mut file: File,
    mut seq: u64,
    mut prev_hash: String,
    rx: &mut mpsc::Receiver<WriteCommand>,
    deny_rx: &mut mpsc::Receiver<WriteCommand>,
    signer: Option<&TapeSigner>,
    deny_lost: &AtomicU64,
) {
    loop {
        let (first, first_is_deny) = tokio::select! {
            biased;
            c = rx.recv() => (c, false),
            c = deny_rx.recv() => (c, true),
        };
        let Some(first) = first else { break };

        // Group-commit batching: drain durable first, then fill the remaining
        // fsync batch with deny receipts (capped) in one write.
        let mut batch = vec![first];
        while batch.len() < 128 {
            match rx.try_recv() {
                Ok(next) => batch.push(next),
                Err(_) => break,
            }
        }
        let mut deny_taken = usize::from(first_is_deny);
        while batch.len() < 128 && deny_taken < DENY_BATCH_CAP {
            match deny_rx.try_recv() {
                Ok(next) => {
                    batch.push(next);
                    deny_taken += 1;
                }
                Err(_) => break,
            }
        }
        write_batch(
            &mut file,
            &mut seq,
            &mut prev_hash,
            batch,
            signer,
            deny_lost,
        );
    }

    // Shutdown: both senders dropped — drain any queued remainder best-effort.
    loop {
        let mut batch = Vec::new();
        while let Ok(c) = rx.try_recv() {
            batch.push(c);
        }
        while let Ok(c) = deny_rx.try_recv() {
            batch.push(c);
        }
        if batch.is_empty() {
            break;
        }
        write_batch(
            &mut file,
            &mut seq,
            &mut prev_hash,
            batch,
            signer,
            deny_lost,
        );
    }
}

fn write_batch(
    file: &mut File,
    seq: &mut u64,
    prev_hash: &mut String,
    batch: Vec<WriteCommand>,
    signer: Option<&TapeSigner>,
    deny_lost: &AtomicU64,
) {
    {
        let mut sealed_batch: Vec<(Receipt, WriteAck)> = Vec::with_capacity(batch.len());
        let mut serialized_buf = String::new();
        let mut batch_err: Option<String> = None;

        // Seal into candidate state — commit seq/prev_hash only after the
        // fsync lands, so a transient write failure doesn't poison the chain
        // by linking later receipts onto entries that never persisted.
        let mut cand_seq = *seq;
        let mut cand_hash = prev_hash.clone();
        for cmd in batch {
            let next_seq = cand_seq + 1;
            let receipt_res = seal_receipt(next_seq, &cand_hash, cmd.unsealed, signer);
            match receipt_res {
                Ok(receipt) => match serde_json::to_string(&receipt) {
                    Ok(line) => {
                        cand_seq = next_seq;
                        cand_hash = receipt.entry_hash.clone();
                        serialized_buf.push_str(&line);
                        serialized_buf.push('\n');
                        sealed_batch.push((receipt, cmd.ack));
                    }
                    Err(e) => {
                        let err = KeelwayError::Tape(format!("serialize receipt: {e}"));
                        match cmd.ack {
                            Some(ack) => {
                                let _ = ack.send(Err(err));
                            }
                            None => note_deny_lost(deny_lost),
                        }
                    }
                },
                Err(e) => match cmd.ack {
                    Some(ack) => {
                        let _ = ack.send(Err(e));
                    }
                    None => note_deny_lost(deny_lost),
                },
            }
        }

        if !serialized_buf.is_empty() {
            if let Err(e) = file
                .write_all(serialized_buf.as_bytes())
                .and_then(|()| file.flush())
                .and_then(|()| file.sync_data())
            {
                batch_err = Some(format!("tape write/sync_data failed: {e}"));
            } else {
                *seq = cand_seq;
                *prev_hash = cand_hash;
            }
        }

        for (receipt, ack) in sealed_batch {
            match (ack, batch_err.as_ref()) {
                (Some(ack), Some(err_msg)) => {
                    let _ = ack.send(Err(KeelwayError::Tape(err_msg.clone())));
                }
                (Some(ack), None) => {
                    let _ = ack.send(Ok(receipt));
                }
                (None, Some(_)) => note_deny_lost(deny_lost),
                (None, None) => {}
            }
        }
    }
}

/// Computes deterministic SHA-256 `entry_hash` over canonical receipt fields + `prev_hash`.
pub fn compute_entry_hash(receipt: &Receipt) -> Result<String, KeelwayError> {
    let mut clone = receipt.clone();
    clone.entry_hash.clear();
    if let Some(serde_json::Value::Object(map)) = clone.provenance.as_mut() {
        map.remove("key_id");
        map.remove("signature_hex");
        if map.is_empty() {
            clone.provenance = None;
        }
    }
    let canonical = serde_json::to_vec(&clone)?;
    let mut hasher = Sha256::new();
    hasher.update(canonical);
    Ok(hex::encode(hasher.finalize()))
}

fn seal_receipt(
    seq: u64,
    prev_hash: &str,
    u: UnsealedReceipt,
    signer: Option<&TapeSigner>,
) -> Result<Receipt, KeelwayError> {
    let mut receipt = Receipt {
        seq,
        prev_hash: prev_hash.to_owned(),
        entry_hash: String::new(),
        timestamp: u.timestamp,
        org_id: u.org_id,
        agent_id: u.agent_id,
        server: u.server,
        tool: u.tool,
        redacted_args: u.redacted_args,
        redacted_fields: u.redacted_fields,
        decision: u.decision,
        explanation: u.explanation,
        policy_digest: u.policy_digest,
        state: u.state,
        outcome: u.outcome,
        provenance: u.provenance,
    };
    receipt.entry_hash = compute_entry_hash(&receipt)?;
    if let Some(s) = signer {
        let sig_hex = s.sign_hex(receipt.entry_hash.as_bytes());
        let mut map = match receipt.provenance.take() {
            Some(serde_json::Value::Object(existing)) => existing,
            _ => serde_json::Map::new(),
        };
        map.insert(
            "key_id".to_owned(),
            serde_json::Value::String(s.key_id().to_owned()),
        );
        map.insert(
            "signature_hex".to_owned(),
            serde_json::Value::String(sig_hex),
        );
        receipt.provenance = Some(serde_json::Value::Object(map));
    }
    Ok(receipt)
}

/// Resumable SHA-256 hash-chain verifier for tape lines, with optional Ed25519
/// signature verification when a `VerifyingKey` is provided.
///
/// `feed()` advances the cursor only on a fully verified receipt — on any
/// failure the cursor is unchanged, so the same verifier can resume after a
/// transient error or a live `--follow` tail.
pub struct ChainVerifier {
    expected_seq: u64,
    expected_prev: String,
    verifying_key: Option<ed25519_dalek::VerifyingKey>,
    lines_read: u64,
}

impl ChainVerifier {
    /// Verifier anchored at the genesis hash (next expected seq = 1).
    pub fn from_genesis(verifying_key: Option<ed25519_dalek::VerifyingKey>) -> Self {
        Self {
            expected_seq: 0,
            expected_prev: GENESIS_HASH.to_owned(),
            verifying_key,
            lines_read: 0,
        }
    }

    /// Resumes verification from a previously recorded `cursor()`.
    /// `lines_read` seeds the line counter so error messages report file line
    /// numbers rather than post-resume offsets.
    pub fn resume(
        expected_seq: u64,
        expected_prev: String,
        verifying_key: Option<ed25519_dalek::VerifyingKey>,
        lines_read: u64,
    ) -> Self {
        Self {
            expected_seq,
            expected_prev,
            verifying_key,
            lines_read,
        }
    }

    /// Current `(seq, prev_hash)` cursor — the resume point for follow mode.
    pub fn cursor(&self) -> (u64, &str) {
        (self.expected_seq, &self.expected_prev)
    }

    /// Feeds one tape line. Blank lines are skipped (`Ok(None)`); on success the
    /// cursor advances and the verified receipt is returned. On any failure the
    /// cursor is unchanged.
    pub fn feed(&mut self, line: &str) -> Result<Option<Receipt>, KeelwayError> {
        self.lines_read += 1;
        if line.trim().is_empty() {
            return Ok(None);
        }
        let receipt: Receipt = serde_json::from_str(line).map_err(|e| {
            KeelwayError::Tape(format!("corrupted JSON at line {}: {e}", self.lines_read))
        })?;
        let expected_seq = self.expected_seq + 1;
        if receipt.seq != expected_seq || receipt.prev_hash != self.expected_prev {
            return Err(KeelwayError::Tape(format!(
                "hash chain broken at seq {}",
                receipt.seq
            )));
        }
        let recomputed = compute_entry_hash(&receipt)?;
        if receipt.entry_hash != recomputed {
            return Err(KeelwayError::Tape(format!(
                "tampered receipt at seq {}",
                receipt.seq
            )));
        }
        if let Some(vk) = &self.verifying_key {
            let sig_hex = receipt
                .provenance
                .as_ref()
                .and_then(|p| p.get("signature_hex"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    KeelwayError::Tape(format!(
                        "missing Ed25519 provenance signature at seq {}",
                        receipt.seq
                    ))
                })?;
            TapeSigner::verify_with_key(vk, receipt.entry_hash.as_bytes(), sig_hex)?;
        }
        self.expected_seq = expected_seq;
        self.expected_prev = receipt.entry_hash.clone();
        Ok(Some(receipt))
    }
}

pub fn verify_tape(path: &Path) -> Result<TapeVerification, KeelwayError> {
    verify_tape_with_key(path, None)
}

/// Verifies `keelway-tape.jsonl` SHA-256 chain and, when `verifying_key_hex` is provided,
/// verifies the Ed25519 signature on every receipt.
pub fn verify_tape_with_key(
    path: &Path,
    verifying_key_hex: Option<&str>,
) -> Result<TapeVerification, KeelwayError> {
    let vk = verifying_key_hex
        .map(TapeSigner::verifying_key_from_hex)
        .transpose()?;
    stream_receipts_with(path, ChainVerifier::from_genesis(vk), |_| Ok(()))
}

/// Streams receipts from `path` in O(1) memory, invoking `visitor` for each verified receipt.
pub fn stream_receipts<F>(path: &Path, visitor: F) -> Result<TapeVerification, KeelwayError>
where
    F: FnMut(Receipt) -> Result<(), KeelwayError>,
{
    stream_receipts_with(path, ChainVerifier::from_genesis(None), visitor)
}

pub(crate) fn stream_receipts_with<F>(
    path: &Path,
    mut verifier: ChainVerifier,
    mut visitor: F,
) -> Result<TapeVerification, KeelwayError>
where
    F: FnMut(Receipt) -> Result<(), KeelwayError>,
{
    let file = File::open(path).map_err(|e| {
        KeelwayError::Tape(format!("failed to open tape '{}': {e}", path.display()))
    })?;
    let reader = BufReader::new(file);

    for line_res in reader.lines() {
        let line = line_res?;
        if let Some(receipt) = verifier.feed(&line)? {
            visitor(receipt)?;
        }
    }

    let (count, head_hash) = verifier.cursor();
    Ok(TapeVerification {
        count,
        head_hash: head_hash.to_owned(),
        valid: true,
    })
}

/// Replays recorded receipts offline against `policy_engine` with zero upstream side effects.
/// Flags any receipt where an evaluated validator inspects a redacted argument field as `INDETERMINATE`.
pub fn replay_tape(
    path: &Path,
    policy_engine: &PolicyEngine,
    principal_roles_lookup: &dyn Fn(&str, &str) -> Vec<String>,
) -> Result<Vec<ReplayEntry>, KeelwayError> {
    let mut entries = Vec::new();
    stream_receipts(path, |receipt| {
        if receipt.decision == Decision::Deny
            && (receipt.explanation.reason == "unauthenticated"
                || receipt.explanation.rule_ids.iter().any(|r| {
                    r == "p10_gate"
                        || r == "budget"
                        || r == "http_auth_deny"
                        || r == "payload_limit"
                }))
        {
            entries.push(ReplayEntry {
                seq: receipt.seq,
                org_id: receipt.org_id,
                agent_id: receipt.agent_id,
                server: receipt.server,
                tool: receipt.tool,
                original_decision: receipt.decision,
                replayed_verdict: ReplayVerdict::Deny,
                changed: false,
                reason: "lifecycle receipt (non-Cedar gate); preserved".to_owned(),
            });
            return Ok(());
        }

        let inspected = policy_engine.inspected_arg_pointers(&receipt.server, &receipt.tool);
        let touched: Vec<String> = receipt
            .redacted_fields
            .iter()
            .filter(|rf| {
                inspected
                    .iter()
                    .any(|ip| *rf == ip || rf.starts_with(&format!("{ip}/")))
            })
            .cloned()
            .collect();

        if !touched.is_empty() {
            entries.push(ReplayEntry {
                seq: receipt.seq,
                org_id: receipt.org_id,
                agent_id: receipt.agent_id,
                server: receipt.server,
                tool: receipt.tool,
                original_decision: receipt.decision,
                replayed_verdict: ReplayVerdict::Indeterminate {
                    touched_fields: touched.clone(),
                },
                changed: true,
                reason: format!(
                    "INDETERMINATE (redacted_field_touched: {})",
                    touched.join(", ")
                ),
            });
            return Ok(());
        }

        let mut roles = principal_roles_lookup(&receipt.org_id, &receipt.agent_id);
        if roles.is_empty()
            && let Some(recorded_roles) = receipt
                .provenance
                .as_ref()
                .and_then(|p| p.get("roles"))
                .and_then(Value::as_array)
        {
            roles = recorded_roles
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
        }
        let principal = Principal {
            org_id: receipt.org_id.clone(),
            agent_id: receipt.agent_id.clone(),
            roles,
        };
        let action_name = receipt
            .provenance
            .as_ref()
            .and_then(|p| p.get("mcp_action"))
            .and_then(|v| v.as_str())
            .unwrap_or("call_tool");
        let eval = policy_engine.evaluate_action(
            &principal,
            action_name,
            &ToolCall {
                server: receipt.server.clone(),
                tool: receipt.tool.clone(),
                arguments: receipt.redacted_args.clone(),
            },
        )?;
        let replayed_verdict = match eval.decision {
            Decision::Allow => ReplayVerdict::Allow,
            Decision::Deny => ReplayVerdict::Deny,
        };
        let changed = eval.decision != receipt.decision;
        entries.push(ReplayEntry {
            seq: receipt.seq,
            org_id: receipt.org_id,
            agent_id: receipt.agent_id,
            server: receipt.server,
            tool: receipt.tool,
            original_decision: receipt.decision,
            replayed_verdict,
            changed,
            reason: eval.explanation.reason,
        });
        Ok(())
    })?;
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ReceiptState;
    use crate::core::Explanation;
    use chrono::Utc;
    use serde_json::json;
    use tempfile::tempdir;

    fn dummy_unsealed(seq_hint: usize) -> UnsealedReceipt {
        UnsealedReceipt {
            timestamp: Utc::now(),
            org_id: "acme".to_owned(),
            agent_id: "coding-agent".to_owned(),
            server: "github".to_owned(),
            tool: format!("tool_{seq_hint}"),
            redacted_args: json!({ "n": seq_hint }),
            redacted_fields: vec![],
            decision: Decision::Allow,
            explanation: Explanation {
                decision: Decision::Allow,
                rule_ids: vec!["policy0".to_owned()],
                validator_outcomes: vec![],
                reason: "allowed".to_owned(),
                policy_digest: "abc".to_owned(),
            },
            policy_digest: "abc".to_owned(),
            state: ReceiptState::Sealed,
            outcome: None,
            provenance: None,
        }
    }

    #[test]
    fn post_queue_deny_loss_is_counted_on_deny_lost() -> Result<(), KeelwayError> {
        // A file opened read-only fails write_all deterministically (EBADF).
        let dir = tempdir()?;
        let tape_path = dir.path().join("keelway-tape.jsonl");
        std::fs::write(&tape_path, "")?;
        let mut file = File::open(&tape_path)?;
        let mut seq = 0u64;
        let mut prev_hash = GENESIS_HASH.to_owned();
        let deny_lost = AtomicU64::new(0);

        let (ack_tx, ack_rx) = oneshot::channel();
        let batch = vec![
            WriteCommand {
                unsealed: dummy_unsealed(1),
                ack: Some(ack_tx),
            },
            WriteCommand {
                unsealed: dummy_unsealed(2),
                ack: None,
            },
        ];
        write_batch(&mut file, &mut seq, &mut prev_hash, batch, None, &deny_lost);

        // The queued deny receipt died in write_batch: counted on deny_lost,
        // while the durable caller still receives its awaited Err.
        assert_eq!(deny_lost.load(Ordering::Relaxed), 1);
        assert!(ack_rx.blocking_recv().is_ok_and(|r| r.is_err()));
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_appends_preserve_linear_sha256_chain() -> Result<(), KeelwayError> {
        let dir = tempdir()?;
        let tape_path = dir.path().join("keelway-tape.jsonl");
        let writer = TapeWriter::open(tape_path.clone())?;

        let mut handles = Vec::new();
        for i in 0..40 {
            let w = writer.clone();
            handles.push(tokio::spawn(
                async move { w.append(dummy_unsealed(i)).await },
            ));
        }
        for h in handles {
            let res = h
                .await
                .map_err(|e| KeelwayError::Tape(format!("join error: {e}")))?;
            res?;
        }
        drop(writer);

        let v = verify_tape(&tape_path)?;
        assert!(v.valid);
        assert_eq!(v.count, 40);
        Ok(())
    }

    #[tokio::test]
    async fn tampered_tape_fails_closed_on_startup() -> Result<(), KeelwayError> {
        let dir = tempdir()?;
        let tape_path = dir.path().join("keelway-tape.jsonl");
        let writer = TapeWriter::open(tape_path.clone())?;
        writer.append(dummy_unsealed(1)).await?;
        drop(writer);

        let raw = std::fs::read_to_string(&tape_path)?;
        let tampered = raw.replace("tool_1", "tool_999");
        std::fs::write(&tape_path, tampered)?;

        assert!(TapeWriter::open(tape_path).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn signed_tape_verifies_and_detects_forged_signature() -> Result<(), KeelwayError> {
        let dir = tempdir()?;
        let tape_path = dir.path().join("signed-tape.jsonl");
        let seed_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let signer = TapeSigner::from_seed_str(seed_hex)?;
        let vk_hex = signer.verifying_key_hex();

        let writer = TapeWriter::open_with_signer(tape_path.clone(), Some(signer))?;
        let mut unsealed = dummy_unsealed(1);
        unsealed.provenance =
            Some(serde_json::json!({ "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736" }));
        let receipt = writer.append(unsealed).await?;
        drop(writer);

        assert!(
            receipt
                .provenance
                .as_ref()
                .and_then(|p| p.get("signature_hex"))
                .is_some()
        );
        let v = verify_tape_with_key(&tape_path, Some(&vk_hex))?;
        assert_eq!(v.count, 1);

        let wrong_vk = "ff".repeat(32);
        assert!(verify_tape_with_key(&tape_path, Some(&wrong_vk)).is_err());
        Ok(())
    }

    async fn write_signed_tape(
        n: usize,
    ) -> Result<(tempfile::TempDir, std::path::PathBuf, String), KeelwayError> {
        let dir = tempdir()?;
        let tape_path = dir.path().join("keelway-tape.jsonl");
        let seed_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let signer = TapeSigner::from_seed_str(seed_hex)?;
        let vk_hex = signer.verifying_key_hex();
        let writer = TapeWriter::open_with_signer(tape_path.clone(), Some(signer))?;
        for i in 0..n {
            writer.append(dummy_unsealed(i)).await?;
        }
        drop(writer);
        Ok((dir, tape_path, vk_hex))
    }

    fn tape_lines(path: &std::path::Path) -> Result<Vec<String>, KeelwayError> {
        Ok(std::fs::read_to_string(path)?
            .lines()
            .map(str::to_owned)
            .collect())
    }

    #[tokio::test]
    async fn chain_verifier_feeds_skips_blanks_and_exposes_cursor() -> Result<(), KeelwayError> {
        let (_dir, tape_path, _) = write_signed_tape(3).await?;
        let lines = tape_lines(&tape_path)?;

        let mut v = ChainVerifier::from_genesis(None);
        assert_eq!(v.cursor(), (0, GENESIS_HASH));
        assert!(v.feed("\n   \n").is_ok_and(|r| r.is_none()));
        for (i, line) in lines.iter().enumerate() {
            let r = v
                .feed(line)?
                .ok_or_else(|| KeelwayError::Tape("expected receipt".to_owned()))?;
            assert_eq!(r.seq, (i + 1) as u64);
        }
        let (seq, prev) = v.cursor();
        assert_eq!(seq, 3);
        assert_ne!(prev, GENESIS_HASH);
        Ok(())
    }

    #[tokio::test]
    async fn chain_verifier_cursor_unchanged_on_failure() -> Result<(), KeelwayError> {
        let (_dir, tape_path, _) = write_signed_tape(2).await?;
        let lines = tape_lines(&tape_path)?;

        let mut v = ChainVerifier::from_genesis(None);
        v.feed(&lines[0])?;
        let (seq, prev) = v.cursor();
        let prev = prev.to_owned();
        assert_eq!(seq, 1);

        // Feeding line 2 again (wrong seq/prev) must fail without moving the cursor.
        let broken = v.feed(&lines[0]);
        assert!(broken.is_err());
        assert_eq!(v.cursor(), (seq, prev.as_str()));

        // Tampered entry_hash also fails without moving the cursor.
        let tampered = lines[1].replace("tool_1", "tool_999");
        assert!(v.feed(&tampered).is_err());
        assert_eq!(v.cursor(), (seq, prev.as_str()));

        // The intact line still verifies afterward.
        assert!(v.feed(&lines[1])?.is_some());
        assert_eq!(v.cursor().0, 2);
        Ok(())
    }

    #[tokio::test]
    async fn chain_verifier_resume_continues_from_cursor() -> Result<(), KeelwayError> {
        let (_dir, tape_path, _) = write_signed_tape(3).await?;
        let lines = tape_lines(&tape_path)?;

        let mut v = ChainVerifier::from_genesis(None);
        v.feed(&lines[0])?;
        let (seq, prev) = v.cursor();

        let mut resumed = ChainVerifier::resume(seq, prev.to_owned(), None, 1);
        resumed.feed(&lines[1])?;
        resumed.feed(&lines[2])?;

        let mut whole = ChainVerifier::from_genesis(None);
        for line in &lines {
            whole.feed(line)?;
        }
        assert_eq!(resumed.cursor(), whole.cursor());
        Ok(())
    }

    #[tokio::test]
    async fn chain_verifier_verifies_signatures_when_keyed() -> Result<(), KeelwayError> {
        let (_dir, tape_path, vk_hex) = write_signed_tape(2).await?;
        let lines = tape_lines(&tape_path)?;

        let vk = TapeSigner::verifying_key_from_hex(&vk_hex)?;
        let mut v = ChainVerifier::from_genesis(Some(vk));
        for line in &lines {
            assert!(v.feed(line)?.is_some());
        }

        let wrong_vk = TapeSigner::verifying_key_from_hex(&"ff".repeat(32))?;
        let mut bad = ChainVerifier::from_genesis(Some(wrong_vk));
        assert!(bad.feed(&lines[0]).is_err());
        Ok(())
    }
}
