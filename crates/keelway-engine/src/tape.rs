use crate::core::{Decision, KeelwayError, Principal, Receipt, ToolCall, UnsealedReceipt};
use crate::policy::PolicyEngine;
use crate::provenance::TapeSigner;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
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

struct WriteCommand {
    unsealed: UnsealedReceipt,
    ack: oneshot::Sender<Result<Receipt, KeelwayError>>,
}

/// Handle to the dedicated OS-thread group-commit SHA-256 `TapeWriter`.
#[derive(Clone)]
pub struct TapeWriter {
    tx: mpsc::Sender<WriteCommand>,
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

        let thread_path = path.clone();
        std::thread::Builder::new()
            .name("keelway-tape-writer".to_owned())
            .spawn(move || {
                run_writer_loop(file, initial_seq, initial_hash, &mut rx, signer.as_ref());
            })
            .map_err(|e| {
                KeelwayError::Tape(format!(
                    "failed to spawn tape writer thread for '{}': {e}",
                    thread_path.display()
                ))
            })?;

        Ok(Self { tx })
    }

    /// Durably appends a receipt (waiting for `sync_data()` ack before returning).
    pub async fn append(&self, unsealed: UnsealedReceipt) -> Result<Receipt, KeelwayError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(WriteCommand {
                unsealed,
                ack: ack_tx,
            })
            .await
            .map_err(|_| KeelwayError::Tape("tape writer channel closed".to_owned()))?;
        ack_rx
            .await
            .map_err(|_| KeelwayError::Tape("tape writer dropped ack channel".to_owned()))?
    }
}

fn run_writer_loop(
    mut file: File,
    mut seq: u64,
    mut prev_hash: String,
    rx: &mut mpsc::Receiver<WriteCommand>,
    signer: Option<&TapeSigner>,
) {
    while let Some(first) = rx.blocking_recv() {
        // Group-commit batching: drain all immediately queued receipts in one fsync
        let mut batch = vec![first];
        while let Ok(next) = rx.try_recv() {
            batch.push(next);
            if batch.len() >= 128 {
                break;
            }
        }

        let mut sealed_batch: Vec<(Receipt, oneshot::Sender<Result<Receipt, KeelwayError>>)> =
            Vec::with_capacity(batch.len());
        let mut serialized_buf = String::new();
        let mut batch_err: Option<String> = None;

        for cmd in batch {
            let next_seq = seq + 1;
            let receipt_res = seal_receipt(next_seq, &prev_hash, cmd.unsealed, signer);
            match receipt_res {
                Ok(receipt) => match serde_json::to_string(&receipt) {
                    Ok(line) => {
                        seq = next_seq;
                        prev_hash = receipt.entry_hash.clone();
                        serialized_buf.push_str(&line);
                        serialized_buf.push('\n');
                        sealed_batch.push((receipt, cmd.ack));
                    }
                    Err(e) => {
                        let _ = cmd
                            .ack
                            .send(Err(KeelwayError::Tape(format!("serialize receipt: {e}"))));
                    }
                },
                Err(e) => {
                    let _ = cmd.ack.send(Err(e));
                }
            }
        }

        if !serialized_buf.is_empty() {
            if let Err(e) = file
                .write_all(serialized_buf.as_bytes())
                .and_then(|()| file.flush())
                .and_then(|()| file.sync_data())
            {
                batch_err = Some(format!("tape write/sync_data failed: {e}"));
            }
        }

        for (receipt, ack) in sealed_batch {
            if let Some(ref err_msg) = batch_err {
                let _ = ack.send(Err(KeelwayError::Tape(err_msg.clone())));
            } else {
                let _ = ack.send(Ok(receipt));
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

/// Verifies `keelway-tape.jsonl` in O(1) memory using streaming `BufReader`.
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
    pub fn resume(
        expected_seq: u64,
        expected_prev: String,
        verifying_key: Option<ed25519_dalek::VerifyingKey>,
    ) -> Self {
        Self {
            expected_seq,
            expected_prev,
            verifying_key,
            lines_read: 0,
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
                || receipt
                    .explanation
                    .rule_ids
                    .iter()
                    .any(|r| r == "p10_gate" || r == "budget"))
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

        let mut resumed = ChainVerifier::resume(seq, prev.to_owned(), None);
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
