#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use ed25519_dalek::SigningKey;
use wardline_log::{verify_log_file, AuditEvent, WalWriter};

static BENCH_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = BENCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wardline-log-bench-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp bench dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn audit_wal_single_append_throughput() {
    let dir = TempDirGuard::new("single");
    let log_path = dir.path.join("single.wlog");
    let seed = [0x31u8; 32];
    let vk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();

    const FRAME_COUNT: usize = 200;
    let events: Vec<(u64, AuditEvent)> = (0..FRAME_COUNT)
        .map(|i| {
            (
                1_750_000_000_000 + i as u64,
                AuditEvent::PolicyDecision {
                    action: "fs_read".into(),
                    decision: "allow".into(),
                    reason: "ok".into(),
                    rule_id: Some("r-single".into()),
                    cert_id: Some("c-single".into()),
                },
            )
        })
        .collect();

    let writer = WalWriter::new(&log_path, Some(seed), 1).expect("open single-append WAL");
    let start = Instant::now();
    for (ts, ev) in events {
        writer.append(ts, ev).expect("append sealed frame");
    }
    let elapsed = start.elapsed();
    let elapsed_secs = elapsed.as_secs_f64().max(f64::EPSILON);
    let events_per_sec = (FRAME_COUNT as f64) / elapsed_secs;

    let report = verify_log_file(&log_path, Some(&vk)).expect("verify single-append WAL");
    assert!(report.valid);
    assert_eq!(report.total_frames, FRAME_COUNT as u64);
    assert_eq!(report.verified_seals, FRAME_COUNT as u64);

    let metrics = serde_json::json!({
        "benchmark": "audit_wal_single_append_throughput",
        "frames": FRAME_COUNT,
        "verified_seals": report.verified_seals,
        "elapsed_ms": elapsed.as_secs_f64() * 1000.0,
        "events_per_sec": events_per_sec,
    });
    println!("{metrics}");
    assert!(events_per_sec > 0.0);
}

#[test]
fn audit_wal_group_commit_throughput() {
    let dir = TempDirGuard::new("group-commit");
    let log_path = dir.path.join("group_commit.wlog");
    let seed = [0x52u8; 32];
    let vk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();

    const BATCH_COUNT: usize = 20;
    const BATCH_SIZE: usize = 500;
    const TOTAL_EVENTS: usize = BATCH_COUNT * BATCH_SIZE;

    let batches: Vec<Vec<(u64, AuditEvent)>> = (0..BATCH_COUNT)
        .map(|b| {
            (0..BATCH_SIZE)
                .map(|i| {
                    let seq = (b * BATCH_SIZE + i) as u64;
                    (
                        1_750_000_100_000 + seq,
                        AuditEvent::PolicyDecision {
                            action: "fs_read".into(),
                            decision: "allow".into(),
                            reason: "ok".into(),
                            rule_id: Some("r-batch".into()),
                            cert_id: None,
                        },
                    )
                })
                .collect()
        })
        .collect();

    let writer =
        WalWriter::new(&log_path, Some(seed), BATCH_SIZE as u64).expect("open group-commit WAL");
    let start = Instant::now();
    for batch in &batches {
        let committed = writer.append_batch(batch).expect("append batch");
        assert_eq!(committed.len(), BATCH_SIZE);
    }
    let elapsed = start.elapsed();
    let elapsed_secs = elapsed.as_secs_f64().max(f64::EPSILON);
    let events_per_sec = (TOTAL_EVENTS as f64) / elapsed_secs;

    let report = verify_log_file(&log_path, Some(&vk)).expect("verify group-commit WAL");
    assert!(report.valid);
    assert_eq!(report.total_frames, TOTAL_EVENTS as u64);
    assert_eq!(report.verified_seals, BATCH_COUNT as u64);

    let metrics = serde_json::json!({
        "benchmark": "audit_wal_group_commit_throughput",
        "batches": BATCH_COUNT,
        "batch_size": BATCH_SIZE,
        "total_events": TOTAL_EVENTS,
        "verified_seals": report.verified_seals,
        "elapsed_ms": elapsed.as_secs_f64() * 1000.0,
        "events_per_sec": events_per_sec,
    });
    println!("{metrics}");

    let min_eps = if cfg!(debug_assertions) {
        5_000.0
    } else {
        10_000.0
    };
    assert!(
        events_per_sec >= min_eps,
        "expected >= {min_eps:.0} events/sec for group-commit WAL, measured {:.1} events/sec ({:.2} ms for {} events)",
        events_per_sec,
        elapsed.as_secs_f64() * 1000.0,
        TOTAL_EVENTS,
    );
}
