#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::freeze::is_tainted_marker_present;
use crate::merkle::MerkleTree;
use crate::wal::{verify_and_read_log_frames, AuditEvent, AuditFrame};
use crate::LogError;

#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    pub session_id: Option<String>,
    pub action: Option<String>,
    pub decision: Option<String>,
    pub rule_id: Option<String>,
    pub cert_id: Option<String>,
    pub since_ms: Option<u64>,
    pub until_ms: Option<u64>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Csv,
    Jsonl,
    Cef,
    Ocsf,
    Otlp,
    Syslog,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditStats {
    pub path: String,
    pub total_frames: u64,
    pub file_size_bytes: u64,
    pub first_timestamp_ms: Option<u64>,
    pub last_timestamp_ms: Option<u64>,
    pub by_decision: BTreeMap<String, u64>,
    pub by_action: BTreeMap<String, u64>,
    pub by_session: BTreeMap<String, u64>,
    pub frozen: bool,
    pub merkle_root_hex: String,
}

pub fn event_metadata(
    event: &AuditEvent,
) -> (&'static str, Option<&str>, Option<&str>, Option<&str>) {
    match event {
        AuditEvent::SessionStarted { session_id, .. } => (
            "session_started",
            None,
            Some("start"),
            Some(session_id.as_str()),
        ),
        AuditEvent::ActionIntent {
            session_id, action, ..
        } => (
            "action_intent",
            Some(action.as_str()),
            Some("intent"),
            Some(session_id.as_str()),
        ),
        AuditEvent::ActionOutcome {
            session_id,
            action,
            decision,
            ..
        } => (
            "action_outcome",
            Some(action.as_str()),
            Some(decision.as_str()),
            Some(session_id.as_str()),
        ),
        AuditEvent::PolicyDecision {
            action, decision, ..
        } => (
            "policy_decision",
            Some(action.as_str()),
            Some(decision.as_str()),
            None,
        ),
        AuditEvent::SandboxSpawned { executable, .. } => (
            "sandbox_spawned",
            Some(executable.as_str()),
            Some("spawn"),
            None,
        ),
        AuditEvent::SandboxExited { .. } => ("sandbox_exited", None, Some("exit"), None),
        AuditEvent::EgressRequest { destination, .. } => (
            "egress_request",
            Some(destination.as_str()),
            Some("egress"),
            None,
        ),
        AuditEvent::VaultAccess { destination, .. } => (
            "vault_access",
            Some(destination.as_str()),
            Some("vault"),
            None,
        ),
        AuditEvent::Checkpoint => ("checkpoint", None, Some("checkpoint"), None),
        AuditEvent::PanicFreeze { .. } => ("panic_freeze", Some("panic"), Some("freeze"), None),
        AuditEvent::ProvenanceRatcheted {
            session_id,
            integrity,
            source,
            ..
        } => (
            "provenance_ratcheted",
            Some(source.as_str()),
            Some(integrity.as_str()),
            Some(session_id.as_str()),
        ),
        AuditEvent::ProvenanceViolation {
            session_id, action, ..
        } => (
            "provenance_violation",
            Some(action.as_str()),
            Some("deny"),
            Some(session_id.as_str()),
        ),
        AuditEvent::OpaqueHandleMinted {
            session_id,
            handle_id,
            ..
        } => (
            "opaque_handle_minted",
            Some(handle_id.as_str()),
            Some("mint"),
            Some(session_id.as_str()),
        ),
        AuditEvent::OpaqueHandleDereferenced {
            session_id, sink, ..
        } => (
            "opaque_handle_dereferenced",
            Some(sink.as_str()),
            Some("dereference"),
            Some(session_id.as_str()),
        ),
        AuditEvent::EscrowStarted {
            session_id, tx_id, ..
        } => (
            "escrow_started",
            Some(tx_id.as_str()),
            Some("begin"),
            Some(session_id.as_str()),
        ),
        AuditEvent::EscrowCommitted {
            session_id, tx_id, ..
        } => (
            "escrow_committed",
            Some(tx_id.as_str()),
            Some("commit"),
            Some(session_id.as_str()),
        ),
        AuditEvent::EscrowRolledBack {
            session_id, tx_id, ..
        } => (
            "escrow_rolled_back",
            Some(tx_id.as_str()),
            Some("rollback"),
            Some(session_id.as_str()),
        ),
        AuditEvent::SessionPhaseChanged {
            session_id,
            to_phase,
            ..
        } => (
            "session_phase_changed",
            Some(to_phase.as_str()),
            Some("phase"),
            Some(session_id.as_str()),
        ),
        AuditEvent::PolicyReloaded { .. } => {
            ("policy_reloaded", Some("policy"), Some("allow"), None)
        }
        AuditEvent::PolicyReloadRejected { .. } => {
            ("policy_reload_rejected", Some("policy"), Some("deny"), None)
        }
        AuditEvent::PolicyReloadFailed { .. } => {
            ("policy_reload_failed", Some("policy"), Some("error"), None)
        }
        AuditEvent::McpServerSpawned { server_name, .. } => (
            "mcp_server_spawned",
            Some(server_name.as_str()),
            Some("spawn"),
            None,
        ),
        AuditEvent::SubagentSpawned {
            session_id,
            agent_id,
            ..
        } => (
            "subagent_spawned",
            Some(agent_id.as_str()),
            Some("spawn"),
            Some(session_id.as_str()),
        ),
        AuditEvent::SubagentRevoked {
            session_id,
            root_agent_id,
            ..
        } => (
            "subagent_revoked",
            Some(root_agent_id.as_str()),
            Some("revoke"),
            Some(session_id.as_str()),
        ),
        AuditEvent::AnomalyTripped {
            session_id, action, ..
        } => (
            "anomaly_tripped",
            Some(action.as_str()),
            Some("trip"),
            Some(session_id.as_str()),
        ),
    }
}

fn frame_matches_filter(frame: &AuditFrame, filter: &EventFilter) -> bool {
    if let Some(since) = filter.since_ms {
        if frame.timestamp_unix_ms < since {
            return false;
        }
    }
    if let Some(until) = filter.until_ms {
        if frame.timestamp_unix_ms > until {
            return false;
        }
    }
    let (kind, act, dec, sess) = event_metadata(&frame.event);
    if let Some(ref want_s) = filter.session_id {
        if sess != Some(want_s.as_str()) {
            return false;
        }
    }
    if let Some(ref want_a) = filter.action {
        let matches_act = act.is_some_and(|a| a.contains(want_a.as_str())) || kind == want_a;
        if !matches_act {
            return false;
        }
    }
    if let Some(ref want_d) = filter.decision {
        if !dec.is_some_and(|d| d.eq_ignore_ascii_case(want_d)) {
            return false;
        }
    }
    if let Some(ref want_r) = filter.rule_id {
        if frame.event.rule_id() != Some(want_r.as_str()) {
            return false;
        }
    }
    if let Some(ref want_c) = filter.cert_id {
        if frame.event.cert_id() != Some(want_c.as_str()) {
            return false;
        }
    }
    true
}

/// Queries audit frames matching filter criteria, returned newest-first.
/// Fails closed if the WAL hash chain or canonical CBOR encoding is tampered.
pub fn query_events(log_path: &Path, filter: &EventFilter) -> Result<Vec<AuditFrame>, LogError> {
    let (_, mut frames) = verify_and_read_log_frames(log_path, None)?;
    if filter.limit == Some(0) {
        return Ok(Vec::new());
    }
    frames.reverse();
    let mut out = Vec::new();
    for frame in frames {
        if !frame_matches_filter(&frame, filter) {
            continue;
        }
        out.push(frame);
        if let Some(limit) = filter.limit {
            if out.len() >= limit {
                break;
            }
        }
    }
    Ok(out)
}

pub fn compute_stats(log_path: &Path) -> Result<AuditStats, LogError> {
    let (report, frames) = verify_and_read_log_frames(log_path, None)?;
    let meta = std::fs::metadata(log_path)?;
    let mut by_decision: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_action: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_session: BTreeMap<String, u64> = BTreeMap::new();
    let mut frozen = is_tainted_marker_present(log_path);

    for f in &frames {
        let (kind, act, dec, sess) = event_metadata(&f.event);
        if matches!(f.event, AuditEvent::PanicFreeze { .. }) {
            frozen = true;
        }
        if let Some(d) = dec {
            *by_decision.entry(d.to_string()).or_default() += 1;
        }
        *by_action
            .entry(act.unwrap_or(kind).to_string())
            .or_default() += 1;
        if let Some(s) = sess {
            *by_session.entry(s.to_string()).or_default() += 1;
        }
    }

    Ok(AuditStats {
        path: log_path.display().to_string(),
        total_frames: frames.len() as u64,
        file_size_bytes: meta.len(),
        first_timestamp_ms: frames.first().map(|f| f.timestamp_unix_ms),
        last_timestamp_ms: frames.last().map(|f| f.timestamp_unix_ms),
        by_decision,
        by_action,
        by_session,
        frozen,
        merkle_root_hex: if report.merkle_root_hex.is_empty() {
            hex::encode(MerkleTree::from_frames(&frames).root())
        } else {
            report.merkle_root_hex
        },
    })
}

fn csv_escape(s: &str) -> String {
    let trimmed = s.trim_start_matches([' ', '\t', '\r', '\n']);
    let formula_risk =
        s.starts_with(['\t', '\r']) || trimmed.starts_with(['=', '+', '-', '@', '|']);
    if formula_risk {
        let neutralized = format!("'{s}");
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn export_events(log_path: &Path, format: ExportFormat) -> Result<String, LogError> {
    export_events_filtered(log_path, format, &EventFilter::default())
}

pub fn export_events_filtered(
    log_path: &Path,
    format: ExportFormat,
    filter: &EventFilter,
) -> Result<String, LogError> {
    let (_, verified_frames) = verify_and_read_log_frames(log_path, None)?;
    let mut frames: Vec<AuditFrame> = verified_frames
        .into_iter()
        .filter(|f| frame_matches_filter(f, filter))
        .collect();
    if let Some(limit) = filter.limit {
        frames.truncate(limit);
    }
    match format {
        ExportFormat::Json => {
            serde_json::to_string_pretty(&frames).map_err(|e| LogError::Encoding(e.to_string()))
        }
        ExportFormat::Jsonl => {
            let mut out = String::new();
            for f in &frames {
                let line =
                    serde_json::to_string(f).map_err(|e| LogError::Encoding(e.to_string()))?;
                out.push_str(&line);
                out.push('\n');
            }
            Ok(out)
        }
        ExportFormat::Csv => {
            let mut out = String::from(
                "seq,timestamp_unix_ms,arch,kind,action,decision,session_id,rule_id,cert_id,record_hash\n",
            );
            for f in &frames {
                let (kind, act, dec, sess) = event_metadata(&f.event);
                out.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{},{}\n",
                    f.seq,
                    f.timestamp_unix_ms,
                    f.arch.distro_tag(),
                    csv_escape(kind),
                    csv_escape(act.unwrap_or("")),
                    csv_escape(dec.unwrap_or("")),
                    csv_escape(sess.unwrap_or("")),
                    csv_escape(f.event.rule_id().unwrap_or("")),
                    csv_escape(f.event.cert_id().unwrap_or("")),
                    hex::encode(f.record_hash),
                ));
            }
            Ok(out)
        }
        ExportFormat::Cef => Ok(crate::siem::format_frames_as_cef(&frames)),
        ExportFormat::Ocsf => crate::siem::format_frames_as_ocsf(&frames),
        ExportFormat::Otlp => crate::siem::format_frames_as_otlp_json(&frames),
        ExportFormat::Syslog => Ok(crate::siem::format_frames_as_syslog(&frames)),
    }
}
