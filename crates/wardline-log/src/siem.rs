#![forbid(unsafe_code)]

use std::fmt::Write as _;

use serde_json::{json, Value};

use crate::query::event_metadata;
use crate::wal::{AuditEvent, AuditFrame};
use crate::LogError;

const CEF_VENDOR: &str = "Wardline";
const CEF_PRODUCT: &str = "WardlineGuard";
const CEF_VERSION: &str = "1.0";

const OCSF_VERSION: &str = "1.3.0";
const OCSF_PRODUCT_NAME: &str = "Wardline";

const OTLP_SERVICE_NAME: &str = "wardline-guard";
const OTLP_SCOPE_NAME: &str = "wardline.audit";
const OTLP_SCOPE_VERSION: &str = "1.0.0";

/// RFC 5424 facility 10 = security/authorization messages.
const SYSLOG_FACILITY_SECURITY: u8 = 10;
const SYSLOG_HOSTNAME: &str = "wardline";
const SYSLOG_APP_NAME: &str = "wardline-guard";
const SYSLOG_SD_ID: &str = "wardline@32473";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeverityLevel {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl SeverityLevel {
    const fn cef_severity(self) -> u8 {
        match self {
            Self::Informational => 1,
            Self::Low => 3,
            Self::Medium => 5,
            Self::High => 8,
            Self::Critical => 10,
        }
    }

    const fn ocsf_id(self) -> u8 {
        match self {
            Self::Informational => 1,
            Self::Low => 2,
            Self::Medium => 3,
            Self::High => 4,
            Self::Critical => 5,
        }
    }

    const fn ocsf_label(self) -> &'static str {
        match self {
            Self::Informational => "Informational",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    const fn otlp_number(self) -> u8 {
        match self {
            Self::Informational | Self::Low => 9,
            Self::Medium => 13,
            Self::High => 17,
            Self::Critical => 21,
        }
    }

    const fn otlp_text(self) -> &'static str {
        match self {
            Self::Informational | Self::Low => "INFO",
            Self::Medium => "WARN",
            Self::High => "ERROR",
            Self::Critical => "FATAL",
        }
    }

    const fn syslog_severity(self) -> u8 {
        match self {
            Self::Critical => 2,
            Self::High => 3,
            Self::Medium => 4,
            Self::Low => 5,
            Self::Informational => 6,
        }
    }

    const fn syslog_pri(self) -> u8 {
        SYSLOG_FACILITY_SECURITY * 8 + self.syslog_severity()
    }
}

#[derive(Debug, Clone, Copy)]
struct OcsfClass {
    category_uid: u16,
    category_name: &'static str,
    class_uid: u16,
    class_name: &'static str,
    activity_id: u16,
    activity_name: &'static str,
}

fn classify_severity(event: &AuditEvent) -> SeverityLevel {
    match event {
        AuditEvent::PanicFreeze { .. } => SeverityLevel::Critical,
        AuditEvent::ProvenanceViolation { .. }
        | AuditEvent::PolicyReloadRejected { .. }
        | AuditEvent::PolicyReloadFailed { .. }
        | AuditEvent::AnomalyTripped { .. } => SeverityLevel::High,
        AuditEvent::ActionOutcome {
            decision,
            exit_code,
            ..
        } => {
            if decision.eq_ignore_ascii_case("deny") {
                SeverityLevel::High
            } else if decision.eq_ignore_ascii_case("require_approval")
                || decision.eq_ignore_ascii_case("warn")
                || exit_code.is_some_and(|c| c != 0)
            {
                SeverityLevel::Medium
            } else {
                SeverityLevel::Informational
            }
        }
        AuditEvent::PolicyDecision { decision, .. } => {
            if decision.eq_ignore_ascii_case("deny") {
                SeverityLevel::High
            } else if decision.eq_ignore_ascii_case("require_approval")
                || decision.eq_ignore_ascii_case("warn")
            {
                SeverityLevel::Medium
            } else {
                SeverityLevel::Informational
            }
        }
        AuditEvent::SandboxExited {
            timed_out,
            oom_killed,
            exit_code,
            ..
        } => {
            if *timed_out || *oom_killed {
                SeverityLevel::High
            } else if *exit_code != 0 {
                SeverityLevel::Medium
            } else {
                SeverityLevel::Informational
            }
        }
        AuditEvent::EgressRequest { status, .. } => {
            if *status >= 400 {
                SeverityLevel::Medium
            } else {
                SeverityLevel::Informational
            }
        }
        AuditEvent::ProvenanceRatcheted { .. }
        | AuditEvent::EscrowRolledBack { .. }
        | AuditEvent::SubagentRevoked { .. } => SeverityLevel::Medium,
        AuditEvent::VaultAccess { .. }
        | AuditEvent::OpaqueHandleDereferenced { .. }
        | AuditEvent::PolicyReloaded { .. }
        | AuditEvent::SandboxSpawned { .. }
        | AuditEvent::McpServerSpawned { .. }
        | AuditEvent::SubagentSpawned { .. }
        | AuditEvent::EscrowCommitted { .. } => SeverityLevel::Low,
        AuditEvent::SessionStarted { .. }
        | AuditEvent::ActionIntent { .. }
        | AuditEvent::Checkpoint
        | AuditEvent::OpaqueHandleMinted { .. }
        | AuditEvent::EscrowStarted { .. }
        | AuditEvent::SessionPhaseChanged { .. } => SeverityLevel::Informational,
    }
}

fn classify_action_ocsf(action: &str) -> OcsfClass {
    let lower = action.to_ascii_lowercase();
    if lower.starts_with("exec")
        || lower.starts_with("proc")
        || lower.starts_with("spawn")
        || lower.starts_with("cmd")
    {
        OcsfClass {
            category_uid: 1,
            category_name: "System Activity",
            class_uid: 1007,
            class_name: "Process Activity",
            activity_id: 1,
            activity_name: "Launch",
        }
    } else if lower.starts_with("net") || lower.starts_with("egress") || lower.starts_with("http") {
        OcsfClass {
            category_uid: 4,
            category_name: "Network Activity",
            class_uid: 4001,
            class_name: "Network Activity",
            activity_id: 6,
            activity_name: "Traffic",
        }
    } else if lower.starts_with("fs") || lower.starts_with("file") {
        OcsfClass {
            category_uid: 1,
            category_name: "System Activity",
            class_uid: 1001,
            class_name: "File System Activity",
            activity_id: 2,
            activity_name: "Read",
        }
    } else {
        OcsfClass {
            category_uid: 3,
            category_name: "Identity & Access Management",
            class_uid: 3002,
            class_name: "Authentication/Authorization",
            activity_id: 99,
            activity_name: "Other",
        }
    }
}

fn classify_ocsf(event: &AuditEvent) -> OcsfClass {
    match event {
        AuditEvent::SandboxSpawned { .. }
        | AuditEvent::McpServerSpawned { .. }
        | AuditEvent::SubagentSpawned { .. } => OcsfClass {
            category_uid: 1,
            category_name: "System Activity",
            class_uid: 1007,
            class_name: "Process Activity",
            activity_id: 1,
            activity_name: "Launch",
        },
        AuditEvent::SandboxExited { .. } | AuditEvent::SubagentRevoked { .. } => OcsfClass {
            category_uid: 1,
            category_name: "System Activity",
            class_uid: 1007,
            class_name: "Process Activity",
            activity_id: 2,
            activity_name: "Terminate",
        },
        AuditEvent::EgressRequest { .. } => OcsfClass {
            category_uid: 4,
            category_name: "Network Activity",
            class_uid: 4001,
            class_name: "Network Activity",
            activity_id: 6,
            activity_name: "Traffic",
        },
        AuditEvent::EscrowStarted { .. } => OcsfClass {
            category_uid: 1,
            category_name: "System Activity",
            class_uid: 1001,
            class_name: "File System Activity",
            activity_id: 1,
            activity_name: "Create",
        },
        AuditEvent::EscrowCommitted { .. } => OcsfClass {
            category_uid: 1,
            category_name: "System Activity",
            class_uid: 1001,
            class_name: "File System Activity",
            activity_id: 3,
            activity_name: "Update",
        },
        AuditEvent::EscrowRolledBack { .. } => OcsfClass {
            category_uid: 1,
            category_name: "System Activity",
            class_uid: 1001,
            class_name: "File System Activity",
            activity_id: 4,
            activity_name: "Delete",
        },
        AuditEvent::PanicFreeze { .. }
        | AuditEvent::ProvenanceViolation { .. }
        | AuditEvent::PolicyReloadRejected { .. }
        | AuditEvent::PolicyReloadFailed { .. }
        | AuditEvent::AnomalyTripped { .. } => OcsfClass {
            category_uid: 2,
            category_name: "Findings",
            class_uid: 2004,
            class_name: "Detection Finding",
            activity_id: 1,
            activity_name: "Create",
        },
        AuditEvent::ProvenanceRatcheted { .. } => OcsfClass {
            category_uid: 2,
            category_name: "Findings",
            class_uid: 2004,
            class_name: "Detection Finding",
            activity_id: 2,
            activity_name: "Update",
        },
        AuditEvent::PolicyDecision { decision, .. } => {
            if decision.eq_ignore_ascii_case("deny") {
                OcsfClass {
                    category_uid: 2,
                    category_name: "Findings",
                    class_uid: 2004,
                    class_name: "Detection Finding",
                    activity_id: 1,
                    activity_name: "Create",
                }
            } else {
                OcsfClass {
                    category_uid: 3,
                    category_name: "Identity & Access Management",
                    class_uid: 3002,
                    class_name: "Authentication/Authorization",
                    activity_id: 99,
                    activity_name: "Other",
                }
            }
        }
        AuditEvent::ActionIntent { action, .. } => classify_action_ocsf(action),
        AuditEvent::ActionOutcome {
            action, decision, ..
        } => {
            if decision.eq_ignore_ascii_case("deny") {
                OcsfClass {
                    category_uid: 2,
                    category_name: "Findings",
                    class_uid: 2004,
                    class_name: "Detection Finding",
                    activity_id: 1,
                    activity_name: "Create",
                }
            } else {
                classify_action_ocsf(action)
            }
        }
        AuditEvent::SessionStarted { .. } => OcsfClass {
            category_uid: 3,
            category_name: "Identity & Access Management",
            class_uid: 3002,
            class_name: "Authentication/Authorization",
            activity_id: 1,
            activity_name: "Logon",
        },
        AuditEvent::VaultAccess { .. }
        | AuditEvent::Checkpoint
        | AuditEvent::OpaqueHandleMinted { .. }
        | AuditEvent::OpaqueHandleDereferenced { .. }
        | AuditEvent::SessionPhaseChanged { .. }
        | AuditEvent::PolicyReloaded { .. } => OcsfClass {
            category_uid: 3,
            category_name: "Identity & Access Management",
            class_uid: 3002,
            class_name: "Authentication/Authorization",
            activity_id: 99,
            activity_name: "Other",
        },
    }
}

fn event_status(event: &AuditEvent) -> (u8, &'static str) {
    match event {
        AuditEvent::PanicFreeze { .. }
        | AuditEvent::ProvenanceViolation { .. }
        | AuditEvent::PolicyReloadRejected { .. }
        | AuditEvent::PolicyReloadFailed { .. }
        | AuditEvent::EscrowRolledBack { .. }
        | AuditEvent::AnomalyTripped { .. } => (2, "Failure"),
        AuditEvent::ActionOutcome {
            decision,
            exit_code,
            ..
        } => {
            if decision.eq_ignore_ascii_case("deny") || exit_code.is_some_and(|c| c != 0) {
                (2, "Failure")
            } else if decision.eq_ignore_ascii_case("allow") {
                (1, "Success")
            } else {
                (99, "Other")
            }
        }
        AuditEvent::PolicyDecision { decision, .. } => {
            if decision.eq_ignore_ascii_case("deny") {
                (2, "Failure")
            } else if decision.eq_ignore_ascii_case("allow") {
                (1, "Success")
            } else {
                (99, "Other")
            }
        }
        AuditEvent::SandboxExited {
            exit_code,
            timed_out,
            oom_killed,
            ..
        } => {
            if *exit_code == 0 && !*timed_out && !*oom_killed {
                (1, "Success")
            } else {
                (2, "Failure")
            }
        }
        AuditEvent::EgressRequest { status, .. } => {
            if *status < 400 {
                (1, "Success")
            } else {
                (2, "Failure")
            }
        }
        AuditEvent::SessionStarted { .. }
        | AuditEvent::ActionIntent { .. }
        | AuditEvent::SandboxSpawned { .. }
        | AuditEvent::VaultAccess { .. }
        | AuditEvent::Checkpoint
        | AuditEvent::ProvenanceRatcheted { .. }
        | AuditEvent::OpaqueHandleMinted { .. }
        | AuditEvent::OpaqueHandleDereferenced { .. }
        | AuditEvent::EscrowStarted { .. }
        | AuditEvent::EscrowCommitted { .. }
        | AuditEvent::SessionPhaseChanged { .. }
        | AuditEvent::PolicyReloaded { .. }
        | AuditEvent::McpServerSpawned { .. }
        | AuditEvent::SubagentSpawned { .. }
        | AuditEvent::SubagentRevoked { .. } => (1, "Success"),
    }
}

fn event_display_name(event: &AuditEvent) -> String {
    match event {
        AuditEvent::SessionStarted { policy_name, .. } => {
            format!("Session Started ({policy_name})")
        }
        AuditEvent::ActionIntent { action, .. } => format!("Action Intent: {action}"),
        AuditEvent::ActionOutcome {
            action, decision, ..
        } => format!("Action Outcome ({decision}): {action}"),
        AuditEvent::PolicyDecision {
            action, decision, ..
        } => format!("Policy Decision ({decision}): {action}"),
        AuditEvent::SandboxSpawned { executable, .. } => {
            format!("Sandbox Spawned: {executable}")
        }
        AuditEvent::SandboxExited { pid, exit_code, .. } => {
            format!("Sandbox Exited pid={pid} code={exit_code}")
        }
        AuditEvent::EgressRequest {
            method,
            destination,
            ..
        } => format!("Egress Request {method} {destination}"),
        AuditEvent::VaultAccess { destination, .. } => format!("Vault Access: {destination}"),
        AuditEvent::Checkpoint => "Audit Checkpoint".to_string(),
        AuditEvent::PanicFreeze { .. } => "Panic Freeze".to_string(),
        AuditEvent::ProvenanceRatcheted { integrity, .. } => {
            format!("Provenance Ratcheted ({integrity})")
        }
        AuditEvent::ProvenanceViolation { action, .. } => {
            format!("Provenance Violation: {action}")
        }
        AuditEvent::OpaqueHandleMinted { handle_id, .. } => {
            format!("Opaque Handle Minted: {handle_id}")
        }
        AuditEvent::OpaqueHandleDereferenced { sink, .. } => {
            format!("Opaque Handle Dereferenced: {sink}")
        }
        AuditEvent::EscrowStarted { tx_id, .. } => format!("Escrow Started: {tx_id}"),
        AuditEvent::EscrowCommitted { tx_id, .. } => format!("Escrow Committed: {tx_id}"),
        AuditEvent::EscrowRolledBack { tx_id, .. } => format!("Escrow Rolled Back: {tx_id}"),
        AuditEvent::SessionPhaseChanged { to_phase, .. } => {
            format!("Session Phase Changed -> {to_phase}")
        }
        AuditEvent::PolicyReloaded { .. } => "Policy Reloaded".to_string(),
        AuditEvent::PolicyReloadRejected { .. } => "Policy Reload Rejected".to_string(),
        AuditEvent::PolicyReloadFailed { .. } => "Policy Reload Failed".to_string(),
        AuditEvent::McpServerSpawned { server_name, .. } => {
            format!("MCP Server Spawned: {server_name}")
        }
        AuditEvent::SubagentSpawned {
            agent_id, label, ..
        } => format!("Subagent Spawned: {agent_id} ({label})"),
        AuditEvent::SubagentRevoked { root_agent_id, .. } => {
            format!("Subagent Revoked: {root_agent_id}")
        }
        AuditEvent::AnomalyTripped { action, .. } => format!("Anomaly Tripped ({action})"),
    }
}

fn event_summary(event: &AuditEvent) -> String {
    match event {
        AuditEvent::SessionStarted {
            session_id,
            policy_name,
            distro,
        } => format!("session={session_id} policy={policy_name} distro={distro}"),
        AuditEvent::ActionIntent {
            action_id,
            session_id,
            action,
            argv_digest_hex,
            isolation,
            ..
        } => format!(
            "action_id={action_id} session={session_id} action={action} isolation={isolation} argv_digest={argv_digest_hex}"
        ),
        AuditEvent::ActionOutcome {
            action_id,
            session_id,
            action,
            decision,
            reason,
            exit_code,
            ..
        } => {
            let mut s = format!(
                "action_id={action_id} session={session_id} action={action} decision={decision} reason={reason}"
            );
            if let Some(code) = exit_code {
                let _ = write!(s, " exit_code={code}");
            }
            s
        }
        AuditEvent::PolicyDecision {
            action,
            decision,
            reason,
            ..
        } => format!("action={action} decision={decision} reason={reason}"),
        AuditEvent::SandboxSpawned {
            pid,
            isolation,
            executable,
            emulation_prism,
            acg_applied,
            effective_isolation,
        } => {
            let eff = effective_isolation.as_deref().unwrap_or(isolation.as_str());
            format!(
                "pid={pid} executable={executable} isolation={eff} prism={emulation_prism} acg={acg_applied}"
            )
        }
        AuditEvent::SandboxExited {
            pid,
            exit_code,
            timed_out,
            oom_killed,
            peak_memory_bytes,
            ..
        } => format!(
            "pid={pid} exit_code={exit_code} timed_out={timed_out} oom_killed={oom_killed} peak_memory_bytes={peak_memory_bytes}"
        ),
        AuditEvent::EgressRequest {
            method,
            destination,
            status,
            bytes_transferred,
            ..
        } => format!(
            "method={method} destination={destination} status={status} bytes={bytes_transferred}"
        ),
        AuditEvent::VaultAccess {
            grant_id,
            destination,
            ..
        } => format!("grant_id={grant_id} destination={destination}"),
        AuditEvent::Checkpoint => "audit WAL checkpoint sealed".to_string(),
        AuditEvent::PanicFreeze { reason } => format!("panic_freeze reason={reason}"),
        AuditEvent::ProvenanceRatcheted {
            session_id,
            integrity,
            confidentiality,
            source,
            ..
        } => format!(
            "session={session_id} integrity={integrity} confidentiality={confidentiality} source={source}"
        ),
        AuditEvent::ProvenanceViolation {
            session_id,
            action,
            reason,
        } => format!("session={session_id} action={action} reason={reason}"),
        AuditEvent::OpaqueHandleMinted {
            session_id,
            handle_id,
            confidentiality,
            byte_len,
        } => format!(
            "session={session_id} handle_id={handle_id} confidentiality={confidentiality} bytes={byte_len}"
        ),
        AuditEvent::OpaqueHandleDereferenced {
            session_id,
            handle_id,
            sink,
        } => format!("session={session_id} handle_id={handle_id} sink={sink}"),
        AuditEvent::EscrowStarted {
            session_id,
            tx_id,
            strategy,
        } => format!("session={session_id} tx_id={tx_id} strategy={strategy}"),
        AuditEvent::EscrowCommitted {
            session_id,
            tx_id,
            files_changed,
            diff_digest_hex,
        } => format!(
            "session={session_id} tx_id={tx_id} files_changed={files_changed} diff_digest={diff_digest_hex}"
        ),
        AuditEvent::EscrowRolledBack {
            session_id,
            tx_id,
            reason,
        } => format!("session={session_id} tx_id={tx_id} reason={reason}"),
        AuditEvent::SessionPhaseChanged {
            session_id,
            from_phase,
            to_phase,
        } => format!("session={session_id} from={from_phase} to={to_phase}"),
        AuditEvent::PolicyReloaded {
            old_digest_hex,
            new_digest_hex,
        } => format!("old_digest={old_digest_hex} new_digest={new_digest_hex}"),
        AuditEvent::PolicyReloadRejected { reason } => {
            format!("policy_reload_rejected reason={reason}")
        }
        AuditEvent::PolicyReloadFailed { reason } => {
            format!("policy_reload_failed reason={reason}")
        }
        AuditEvent::McpServerSpawned {
            server_name,
            isolation,
            pid,
        } => format!("server={server_name} isolation={isolation} pid={pid}"),
        AuditEvent::SubagentSpawned {
            session_id,
            agent_id,
            parent_agent_id,
            label,
            depth,
            max_actions,
            isolated_escrow,
        } => {
            let cap = max_actions
                .map(|m| m.to_string())
                .unwrap_or_else(|| "unlimited".to_string());
            format!(
                "session={session_id} agent_id={agent_id} parent={parent_agent_id} label={label} depth={depth} max_actions={cap} isolated_escrow={isolated_escrow}"
            )
        }
        AuditEvent::SubagentRevoked {
            session_id,
            root_agent_id,
            revoked_agent_ids,
            reason,
        } => format!(
            "session={session_id} root_agent_id={root_agent_id} revoked_count={} reason={reason}",
            revoked_agent_ids.len()
        ),
        AuditEvent::AnomalyTripped {
            session_id,
            action,
            reason,
            cooldown_until_unix_s,
        } => format!(
            "session={session_id} action={action} cooldown_until={cooldown_until_unix_s} reason={reason}"
        ),
    }
}

fn is_line_or_control_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

/// Strips DEL, C1 controls (U+007F..=U+009F), and Unicode line/paragraph separators while
/// letting `serde_json` handle standard RFC 8259 escaping of C0 controls, quotes, and backslashes.
fn sanitize_json_text(s: &str) -> String {
    s.chars()
        .filter(|&c| !matches!(c, '\u{007f}'..='\u{009f}' | '\u{2028}' | '\u{2029}'))
        .collect()
}

/// Escapes a CEF header field: `\`, `|`, `\r`, `\n`, `\t`, and all C0/C1/Unicode line controls.
fn escape_cef_header(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            ch if is_line_or_control_char(ch) => {
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            ch => out.push(ch),
        }
    }
    out
}

/// Escapes a CEF extension value: `\`, `=`, `\r`, `\n`, `\t`, and all C0/C1/Unicode line controls.
fn escape_cef_extension_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            ch if is_line_or_control_char(ch) => {
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            ch => out.push(ch),
        }
    }
    out
}

/// Escapes an RFC 5424 §6.3.3 SD-PARAM value: `\`, `"`, `]`, `\r`, `\n`, `\t`, and control chars.
fn escape_syslog_sd_param_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            ']' => out.push_str("\\]"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            ch if is_line_or_control_char(ch) => {
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            ch => out.push(ch),
        }
    }
    out
}

/// Strips `\r`, `\n`, `\0`, all C0/C1 control characters, and Unicode line/paragraph separators
/// from an RFC 5424 syslog MSG body.
fn sanitize_syslog_msg(s: &str) -> String {
    s.chars().filter(|&c| !is_line_or_control_char(c)).collect()
}

/// Ensures an RFC 5424 MSGID consists of 1..=32 printable US-ASCII non-whitespace characters.
fn sanitize_syslog_msgid(s: &str) -> String {
    let clean: String = s.chars().filter(char::is_ascii_graphic).take(32).collect();
    if clean.is_empty() {
        "-".to_string()
    } else {
        clean
    }
}

/// Formats a UTC Unix timestamp in milliseconds as an RFC 3339 string (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
fn format_unix_ms_rfc3339(ts_ms: u64) -> String {
    let millis = ts_ms % 1000;
    let total_secs = ts_ms / 1000;
    let second = total_secs % 60;
    let total_mins = total_secs / 60;
    let minute = total_mins % 60;
    let total_hours = total_mins / 60;
    let hour = total_hours % 24;
    let days = total_hours / 24;

    // Howard Hinnant civil-from-days conversion in proleptic Gregorian calendar.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Formats audit frames in Common Event Format (CEF:0) with strict anti-injection escaping.
pub fn format_frames_as_cef(frames: &[AuditFrame]) -> String {
    let mut out = String::new();
    for frame in frames {
        let (kind, action, decision, session_id) = event_metadata(&frame.event);
        let severity = classify_severity(&frame.event).cef_severity();
        let sig = escape_cef_header(kind);
        let name = escape_cef_header(&event_display_name(&frame.event));
        let record_hash_hex = hex::encode(frame.record_hash);
        let msg = escape_cef_extension_value(&event_summary(&frame.event));

        let _ = write!(
            out,
            "CEF:0|{CEF_VENDOR}|{CEF_PRODUCT}|{CEF_VERSION}|{sig}|{name}|{severity}|rt={} externalId={}",
            frame.timestamp_unix_ms, frame.seq
        );
        if let Some(dec) = decision {
            let _ = write!(out, " act={}", escape_cef_extension_value(dec));
        }
        let _ = write!(
            out,
            " cs1={record_hash_hex} cs1Label=recordHash cs2={} cs2Label=arch",
            escape_cef_extension_value(frame.arch.distro_tag())
        );
        if let Some(act) = action {
            let _ = write!(
                out,
                " cs3={} cs3Label=action",
                escape_cef_extension_value(act)
            );
        }
        if let Some(sess) = session_id {
            let _ = write!(
                out,
                " cs4={} cs4Label=sessionId",
                escape_cef_extension_value(sess)
            );
        }
        if let Some(rule_id) = frame.event.rule_id() {
            let _ = write!(
                out,
                " cs5={} cs5Label=ruleId",
                escape_cef_extension_value(rule_id)
            );
        }
        if let Some(cert_id) = frame.event.cert_id() {
            let _ = write!(
                out,
                " cs6={} cs6Label=certId",
                escape_cef_extension_value(cert_id)
            );
        }
        let _ = writeln!(out, " msg={msg}");
    }
    out
}

fn build_ocsf_observables(frame: &AuditFrame, record_hash_hex: &str) -> Vec<Value> {
    let (_, action, _, session_id) = event_metadata(&frame.event);
    let mut observables = vec![json!({
        "name": "wardline_record_hash",
        "type": "Hash",
        "type_id": 8,
        "value": record_hash_hex,
    })];

    match &frame.event {
        AuditEvent::SandboxSpawned { executable, .. } => {
            observables.push(json!({
                "name": "process.name",
                "type": "Process Name",
                "type_id": 9,
                "value": sanitize_json_text(executable),
            }));
        }
        AuditEvent::McpServerSpawned { server_name, .. } => {
            observables.push(json!({
                "name": "process.name",
                "type": "Process Name",
                "type_id": 9,
                "value": sanitize_json_text(server_name),
            }));
        }
        AuditEvent::EgressRequest { destination, .. } => {
            observables.push(json!({
                "name": "dst_endpoint.hostname",
                "type": "Hostname",
                "type_id": 1,
                "value": sanitize_json_text(destination),
            }));
        }
        AuditEvent::VaultAccess {
            grant_id,
            destination,
            ..
        } => {
            observables.push(json!({
                "name": "dst_endpoint.hostname",
                "type": "Hostname",
                "type_id": 1,
                "value": sanitize_json_text(destination),
            }));
            observables.push(json!({
                "name": "vault.grant_id",
                "type": "Resource UID",
                "type_id": 10,
                "value": sanitize_json_text(grant_id),
            }));
        }
        _ => {
            if let Some(act) = action {
                observables.push(json!({
                    "name": "wardline.action",
                    "type": "Other",
                    "type_id": 99,
                    "value": sanitize_json_text(act),
                }));
            }
        }
    }

    if let Some(sess) = session_id {
        observables.push(json!({
            "name": "session.uid",
            "type": "Resource UID",
            "type_id": 10,
            "value": sanitize_json_text(sess),
        }));
    }
    if let Some(rule_id) = frame.event.rule_id() {
        observables.push(json!({
            "name": "policy.rule_id",
            "type": "Resource UID",
            "type_id": 10,
            "value": sanitize_json_text(rule_id),
        }));
    }
    if let Some(cert_id) = frame.event.cert_id() {
        observables.push(json!({
            "name": "certificate.uid",
            "type": "Resource UID",
            "type_id": 10,
            "value": sanitize_json_text(cert_id),
        }));
    }
    observables
}

/// Formats audit frames as Open Cybersecurity Schema Framework (OCSF) v1.3 JSONL.
pub fn format_frames_as_ocsf(frames: &[AuditFrame]) -> Result<String, LogError> {
    let mut out = String::new();
    for frame in frames {
        let (kind, action, decision, session_id) = event_metadata(&frame.event);
        let sev = classify_severity(&frame.event);
        let cls = classify_ocsf(&frame.event);
        let (status_id, status_label) = event_status(&frame.event);
        let record_hash_hex = hex::encode(frame.record_hash);
        let type_uid = u32::from(cls.class_uid) * 100 + u32::from(cls.activity_id);
        let observables = build_ocsf_observables(frame, &record_hash_hex);

        let mut obj = serde_json::Map::new();
        obj.insert("class_uid".into(), json!(cls.class_uid));
        obj.insert("class_name".into(), json!(cls.class_name));
        obj.insert("category_uid".into(), json!(cls.category_uid));
        obj.insert("category_name".into(), json!(cls.category_name));
        obj.insert("activity_id".into(), json!(cls.activity_id));
        obj.insert("activity_name".into(), json!(cls.activity_name));
        obj.insert("type_uid".into(), json!(type_uid));
        obj.insert("severity_id".into(), json!(sev.ocsf_id()));
        obj.insert("severity".into(), json!(sev.ocsf_label()));
        obj.insert("status_id".into(), json!(status_id));
        obj.insert("status".into(), json!(status_label));
        obj.insert("time".into(), json!(frame.timestamp_unix_ms));
        obj.insert(
            "time_dt".into(),
            json!(format_unix_ms_rfc3339(frame.timestamp_unix_ms)),
        );
        obj.insert(
            "message".into(),
            json!(sanitize_json_text(&event_summary(&frame.event))),
        );
        obj.insert(
            "metadata".into(),
            json!({
                "version": OCSF_VERSION,
                "product": {
                    "name": OCSF_PRODUCT_NAME,
                    "vendor_name": CEF_VENDOR,
                    "version": CEF_VERSION,
                },
                "uid": &record_hash_hex,
                "sequence": frame.seq,
                "logged_time": frame.timestamp_unix_ms,
            }),
        );
        obj.insert("observables".into(), Value::Array(observables));
        obj.insert("wardline_record_hash".into(), json!(&record_hash_hex));
        obj.insert("wardline_seq".into(), json!(frame.seq));
        obj.insert("wardline_event_type".into(), json!(kind));
        obj.insert("wardline_arch".into(), json!(frame.arch.distro_tag()));
        if let Some(dec) = decision {
            obj.insert("wardline_decision".into(), json!(sanitize_json_text(dec)));
        }
        if let Some(act) = action {
            obj.insert("wardline_action".into(), json!(sanitize_json_text(act)));
        }
        if let Some(sess) = session_id {
            obj.insert(
                "wardline_session_id".into(),
                json!(sanitize_json_text(sess)),
            );
        }
        if let Some(rule_id) = frame.event.rule_id() {
            obj.insert(
                "wardline_rule_id".into(),
                json!(sanitize_json_text(rule_id)),
            );
        }
        if let Some(cert_id) = frame.event.cert_id() {
            obj.insert(
                "wardline_cert_id".into(),
                json!(sanitize_json_text(cert_id)),
            );
        }

        match &frame.event {
            AuditEvent::SandboxSpawned {
                pid,
                executable,
                isolation,
                ..
            } => {
                obj.insert(
                    "process".into(),
                    json!({
                        "pid": pid,
                        "name": sanitize_json_text(executable),
                        "sandbox": sanitize_json_text(isolation),
                    }),
                );
            }
            AuditEvent::SandboxExited { pid, exit_code, .. } => {
                obj.insert(
                    "process".into(),
                    json!({
                        "pid": pid,
                        "exit_code": exit_code,
                    }),
                );
            }
            AuditEvent::McpServerSpawned {
                server_name,
                isolation,
                pid,
            } => {
                obj.insert(
                    "process".into(),
                    json!({
                        "pid": pid,
                        "name": sanitize_json_text(server_name),
                        "sandbox": sanitize_json_text(isolation),
                    }),
                );
            }
            AuditEvent::EgressRequest {
                method,
                destination,
                status,
                bytes_transferred,
                ..
            } => {
                obj.insert(
                    "dst_endpoint".into(),
                    json!({
                        "hostname": sanitize_json_text(destination),
                    }),
                );
                obj.insert(
                    "traffic".into(),
                    json!({
                        "bytes": bytes_transferred,
                    }),
                );
                obj.insert(
                    "http_request".into(),
                    json!({
                        "http_method": sanitize_json_text(method),
                    }),
                );
                obj.insert(
                    "http_response".into(),
                    json!({
                        "code": status,
                    }),
                );
            }
            _ => {}
        }

        if cls.class_uid == 2004 {
            obj.insert(
                "finding_info".into(),
                json!({
                    "uid": &record_hash_hex,
                    "title": sanitize_json_text(&event_display_name(&frame.event)),
                }),
            );
        }

        let line = serde_json::to_string(&Value::Object(obj))
            .map_err(|e| LogError::Encoding(e.to_string()))?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

fn otlp_string_attr(key: &str, value: &str) -> Value {
    json!({
        "key": key,
        "value": {
            "stringValue": sanitize_json_text(value),
        }
    })
}

fn otlp_int_attr(key: &str, value: u64) -> Value {
    json!({
        "key": key,
        "value": {
            "intValue": value.to_string(),
        }
    })
}

/// Formats audit frames as an OpenTelemetry OTLP/JSON `ExportLogsServiceRequest` document.
pub fn format_frames_as_otlp_json(frames: &[AuditFrame]) -> Result<String, LogError> {
    let mut log_records = Vec::with_capacity(frames.len());
    for frame in frames {
        let (kind, action, decision, session_id) = event_metadata(&frame.event);
        let sev = classify_severity(&frame.event);
        let record_hash_hex = hex::encode(frame.record_hash);
        let prev_hash_hex = hex::encode(frame.prev_hash);
        let time_unix_nano = u128::from(frame.timestamp_unix_ms)
            .saturating_mul(1_000_000)
            .to_string();

        let mut attributes = vec![
            otlp_int_attr("wardline.seq", frame.seq),
            otlp_string_attr("wardline.record_hash", &record_hash_hex),
            otlp_string_attr("wardline.prev_hash", &prev_hash_hex),
            otlp_string_attr("wardline.arch", frame.arch.distro_tag()),
            otlp_string_attr("wardline.event_type", kind),
        ];
        if let Some(dec) = decision {
            attributes.push(otlp_string_attr("wardline.decision", dec));
        }
        if let Some(act) = action {
            attributes.push(otlp_string_attr("wardline.action", act));
        }
        if let Some(sess) = session_id {
            attributes.push(otlp_string_attr("wardline.session_id", sess));
        }
        if let Some(rule_id) = frame.event.rule_id() {
            attributes.push(otlp_string_attr("wardline.rule_id", rule_id));
        }
        if let Some(cert_id) = frame.event.cert_id() {
            attributes.push(otlp_string_attr("wardline.cert_id", cert_id));
        }

        log_records.push(json!({
            "timeUnixNano": &time_unix_nano,
            "observedTimeUnixNano": &time_unix_nano,
            "severityNumber": sev.otlp_number(),
            "severityText": sev.otlp_text(),
            "body": {
                "stringValue": sanitize_json_text(&event_summary(&frame.event)),
            },
            "attributes": attributes,
        }));
    }

    let request = json!({
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [
                        {
                            "key": "service.name",
                            "value": { "stringValue": OTLP_SERVICE_NAME },
                        },
                        {
                            "key": "service.version",
                            "value": { "stringValue": OTLP_SCOPE_VERSION },
                        },
                    ],
                },
                "scopeLogs": [
                    {
                        "scope": {
                            "name": OTLP_SCOPE_NAME,
                            "version": OTLP_SCOPE_VERSION,
                        },
                        "logRecords": log_records,
                    }
                ],
            }
        ],
    });

    serde_json::to_string_pretty(&request).map_err(|e| LogError::Encoding(e.to_string()))
}

/// Formats audit frames as RFC 5424 structured syslog lines with strict anti-injection escaping.
pub fn format_frames_as_syslog(frames: &[AuditFrame]) -> String {
    let mut out = String::new();
    for frame in frames {
        let (kind, action, decision, session_id) = event_metadata(&frame.event);
        let pri = classify_severity(&frame.event).syslog_pri();
        let timestamp = format_unix_ms_rfc3339(frame.timestamp_unix_ms);
        let msgid = sanitize_syslog_msgid(kind);
        let record_hash_hex = hex::encode(frame.record_hash);
        let dec_val = escape_syslog_sd_param_value(decision.unwrap_or("-"));
        let msg = sanitize_syslog_msg(&event_summary(&frame.event));

        let _ = write!(
            out,
            "<{pri}>1 {timestamp} {SYSLOG_HOSTNAME} {SYSLOG_APP_NAME} - {msgid} [{SYSLOG_SD_ID} seq=\"{}\" decision=\"{dec_val}\" hash=\"{record_hash_hex}\"",
            frame.seq
        );
        if let Some(act) = action {
            let _ = write!(out, " action=\"{}\"", escape_syslog_sd_param_value(act));
        }
        if let Some(sess) = session_id {
            let _ = write!(
                out,
                " session_id=\"{}\"",
                escape_syslog_sd_param_value(sess)
            );
        }
        if let Some(rule_id) = frame.event.rule_id() {
            let _ = write!(
                out,
                " rule_id=\"{}\"",
                escape_syslog_sd_param_value(rule_id)
            );
        }
        if let Some(cert_id) = frame.event.cert_id() {
            let _ = write!(
                out,
                " cert_id=\"{}\"",
                escape_syslog_sd_param_value(cert_id)
            );
        }
        let _ = writeln!(out, "] {msg}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_formatting_matches_epoch_and_leap_day() {
        assert_eq!(format_unix_ms_rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_unix_ms_rfc3339(1_700_000_000_123),
            "2023-11-14T22:13:20.123Z"
        );
        // 2024-02-29T00:00:00.000Z = 19782 days * 86_400_000 ms
        assert_eq!(
            format_unix_ms_rfc3339(19_782 * 86_400_000),
            "2024-02-29T00:00:00.000Z"
        );
    }
}
