//! Spawned `trace inspect --follow` end-to-end tests. Unix-only: SIGINT is
//! delivered via `kill -INT` and rotation is detected by inode.
#![cfg(unix)]

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use keelway_engine::{
    Decision, ExecutionOutcome, Explanation, ReceiptState, TapeWriter, UnsealedReceipt,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const LINE_TIMEOUT: Duration = Duration::from_secs(10);
const HOLD_WINDOW: Duration = Duration::from_millis(700);
const EXIT_TIMEOUT: Duration = Duration::from_secs(10);

fn unsealed(tool: &str) -> UnsealedReceipt {
    UnsealedReceipt {
        timestamp: chrono::Utc::now(),
        org_id: "acme".to_owned(),
        agent_id: "coding-agent".to_owned(),
        server: "github".to_owned(),
        tool: tool.to_owned(),
        redacted_args: serde_json::json!({"n": 1}),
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
        outcome: Some(ExecutionOutcome::Ok),
        provenance: None,
    }
}

/// A spawned `keelway trace inspect --follow` with its stdout drained to a
/// channel. Killing the child on drop keeps a panicking test from leaking it.
struct FollowChild {
    child: Child,
    lines: mpsc::Receiver<String>,
}

impl FollowChild {
    fn spawn(tape: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_keelway"))
            .arg("trace")
            .arg("inspect")
            .arg("--tape")
            .arg(tape)
            .arg("--json")
            .arg("--follow")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("piped stdout missing"))?;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                match line {
                    Ok(l) => {
                        if tx.send(l).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self { child, lines: rx })
    }

    fn next_line(&self) -> Result<String, Box<dyn std::error::Error>> {
        self.lines
            .recv_timeout(LINE_TIMEOUT)
            .map_err(|e| format!("timed out waiting for a --follow stdout line: {e}").into())
    }

    /// Asserts no output line arrives within `HOLD_WINDOW` (>2 poll intervals).
    fn assert_quiet(&self) -> Result<(), Box<dyn std::error::Error>> {
        match self.lines.recv_timeout(HOLD_WINDOW) {
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(()),
            Ok(line) => Err(format!("expected output held, got: {line}").into()),
            Err(e) => Err(format!("stdout closed while expecting quiet: {e}").into()),
        }
    }

    fn send_sigint(&self) -> Result<(), Box<dyn std::error::Error>> {
        let status = Command::new("kill")
            .arg("-INT")
            .arg(self.child.id().to_string())
            .status()?;
        if !status.success() {
            return Err("kill -INT failed".into());
        }
        Ok(())
    }

    /// Waits for exit with a deadline so a wedged child can't hang `cargo test`.
    fn wait_exit(&mut self) -> Result<std::process::ExitStatus, Box<dyn std::error::Error>> {
        let deadline = Instant::now() + EXIT_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                return Err("child did not exit before EXIT_TIMEOUT".into());
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for FollowChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn new_tape() -> Result<(tempfile::TempDir, PathBuf, TapeWriter), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let tape_path = dir.path().join("keelway-tape.jsonl");
    let writer = TapeWriter::open(tape_path.clone())?;
    Ok((dir, tape_path, writer))
}

fn line_type(line: &str) -> Result<String, Box<dyn std::error::Error>> {
    let v: serde_json::Value = serde_json::from_str(line)?;
    v.get("type")
        .and_then(|t| t.as_str())
        .map(str::to_owned)
        .ok_or_else(|| format!("stdout line missing \"type\": {line}").into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follow_streams_snapshot_and_appended_receipts_as_ndjson() -> TestResult {
    let (_dir, tape_path, writer) = new_tape()?;
    writer.append(unsealed("first")).await?;

    let mut child = FollowChild::spawn(&tape_path)?;
    assert_eq!(line_type(&child.next_line()?)?, "receipt");

    writer.append(unsealed("second")).await?;
    let appended = child.next_line()?;
    assert_eq!(line_type(&appended)?, "receipt");
    let receipt = serde_json::from_str::<serde_json::Value>(&appended)?
        .get("receipt")
        .cloned()
        .ok_or("receipt line missing receipt payload")?;
    assert_eq!(receipt.get("seq").and_then(|s| s.as_u64()), Some(2));

    child.send_sigint()?;
    let summary = child.next_line()?;
    assert_eq!(line_type(&summary)?, "summary");
    let status = child.wait_exit()?;
    assert!(status.success(), "expected exit 0 on SIGINT, got {status}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follow_holds_torn_line_then_errors_on_corruption() -> TestResult {
    let (_dir, tape_path, writer) = new_tape()?;
    writer.append(unsealed("first")).await?;

    let mut child = FollowChild::spawn(&tape_path)?;
    assert_eq!(line_type(&child.next_line()?)?, "receipt");

    // A non-newline-terminated tail is held mid-append.
    let mut f = OpenOptions::new().append(true).open(&tape_path)?;
    f.write_all(b"{\"seq\":")?;
    f.flush()?;
    child.assert_quiet()?;

    // Completing the torn line with corrupted JSON trips the fail-closed path.
    f.write_all(b"not-json}\n")?;
    f.flush()?;
    let err_line = child.next_line()?;
    assert_eq!(line_type(&err_line)?, "error");
    let status = child.wait_exit()?;
    assert!(!status.success(), "expected nonzero exit on chain break");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follow_errors_nonzero_on_rotation() -> TestResult {
    let (_dir, tape_path, writer) = new_tape()?;
    writer.append(unsealed("first")).await?;

    let mut child = FollowChild::spawn(&tape_path)?;
    assert_eq!(line_type(&child.next_line()?)?, "receipt");

    fs::rename(&tape_path, tape_path.with_extension("jsonl.bak"))?;
    fs::File::create(&tape_path)?;

    let err_line = child.next_line()?;
    assert_eq!(line_type(&err_line)?, "error");
    let status = child.wait_exit()?;
    assert!(!status.success(), "expected nonzero exit on rotation");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follow_errors_nonzero_on_truncation() -> TestResult {
    let (_dir, tape_path, writer) = new_tape()?;
    writer.append(unsealed("first")).await?;

    let mut child = FollowChild::spawn(&tape_path)?;
    assert_eq!(line_type(&child.next_line()?)?, "receipt");

    fs::write(&tape_path, b"")?;

    let err_line = child.next_line()?;
    assert_eq!(line_type(&err_line)?, "error");
    let status = child.wait_exit()?;
    assert!(!status.success(), "expected nonzero exit on truncation");
    Ok(())
}
