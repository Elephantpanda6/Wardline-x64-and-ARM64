#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use wardline_log::{
    compute_stats, export_events, export_events_filtered, format_frames_as_cef,
    format_frames_as_ocsf, format_frames_as_otlp_json, format_frames_as_syslog, query_events,
    read_log_frames, trigger_panic_freeze, verify_and_read_log_frames, AuditEvent, EventFilter,
    ExportFormat, LogError, WalWriter,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wardline_siem_test_{label}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Splits a CEF line into at most `max_fields` parts on UNESCAPED `|` delimiters,
/// honoring `\\` and `\|` escapes per the CEF specification.
fn split_cef_header_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::with_capacity(8);
    let mut current = String::new();
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        if fields.len() == 7 {
            current.push(ch);
            continue;
        }
        if ch == '\\' {
            current.push(ch);
            if let Some(next) = chars.next() {
                current.push(next);
            }
        } else if ch == '|' {
            fields.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    fields.push(current);
    fields
}

/// Parses RFC 5424 structured data starting at the opening `[` and returns
/// `(sd_elements, remaining_msg)` while honoring `\\`, `\"`, `\]` inside SD-PARAM values.
fn parse_rfc5424_sd_elements(input: &str) -> (Vec<String>, &str) {
    let bytes = input.as_bytes();
    let mut idx = 0usize;
    let mut elements = Vec::new();
    while idx < bytes.len() && bytes[idx] == b'[' {
        let start = idx;
        idx += 1;
        let mut in_quotes = false;
        while idx < bytes.len() {
            let b = bytes[idx];
            if in_quotes {
                if b == b'\\' && idx + 1 < bytes.len() {
                    idx += 2;
                    continue;
                }
                if b == b'"' {
                    in_quotes = false;
                }
                idx += 1;
            } else if b == b'"' {
                in_quotes = true;
                idx += 1;
            } else if b == b']' {
                idx += 1;
                elements.push(input[start..idx].to_string());
                break;
            } else {
                idx += 1;
            }
        }
    }
    let rest = input[idx..].strip_prefix(' ').unwrap_or(&input[idx..]);
    (elements, rest)
}

fn has_raw_control_or_line_sep(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

fn find_otlp_attr<'a>(attrs: &'a [Value], key: &str) -> &'a Value {
    attrs
        .iter()
        .find(|a| a["key"] == key)
        .unwrap_or_else(|| panic!("missing OTLP attribute {key}"))
}

fn write_diverse_wal(path: &Path) {
    let writer = WalWriter::new(path, None, 1).expect("open wal");
    let base_ts = 1_700_000_000_123u64; // 2023-11-14T22:13:20.123Z

    writer
        .append(
            base_ts,
            AuditEvent::SessionStarted {
                session_id: "sess-siem-1".into(),
                policy_name: "enterprise-strict".into(),
                distro: "win-x64".into(),
            },
        )
        .expect("session started");
    writer
        .append(
            base_ts + 100,
            AuditEvent::SandboxSpawned {
                pid: 4242,
                isolation: "L1".into(),
                executable: "git.exe".into(),
                emulation_prism: false,
                acg_applied: true,
                effective_isolation: Some("L1".into()),
            },
        )
        .expect("sandbox spawned");
    writer
        .append(
            base_ts + 200,
            AuditEvent::EgressRequest {
                method: "POST".into(),
                destination: "api.example.com".into(),
                status: 200,
                bytes_transferred: 1024,
                rule_id: Some("net-allow-1".into()),
                cert_id: Some("cert-abc-1".into()),
            },
        )
        .expect("egress");
    writer
        .append(
            base_ts + 300,
            AuditEvent::EscrowCommitted {
                session_id: "sess-siem-1".into(),
                tx_id: "tx-99".into(),
                files_changed: 3,
                diff_digest_hex: "aa".repeat(32),
            },
        )
        .expect("escrow committed");
    writer
        .append(
            base_ts + 400,
            AuditEvent::PolicyDecision {
                action: "exec:powershell.exe".into(),
                decision: "deny".into(),
                reason: "blocked by LOLBin policy".into(),
                rule_id: Some("deny-lolbin-ps".into()),
                cert_id: Some("cert-abc-1".into()),
            },
        )
        .expect("policy deny");
    writer
        .append(
            base_ts + 500,
            AuditEvent::ProvenanceViolation {
                session_id: "sess-siem-1".into(),
                action: "egress:evil.invalid".into(),
                reason: "untrusted taint reached network sink".into(),
            },
        )
        .expect("provenance violation");
    writer
        .append(
            base_ts + 600,
            AuditEvent::PolicyReloadRejected {
                reason: "policy signature invalid".into(),
            },
        )
        .expect("reload rejected");
    trigger_panic_freeze(&writer, base_ts + 700, "critical containment triggered")
        .expect("panic freeze");
}

#[test]
fn cef_export_formats_headers_severities_and_extensions() {
    let dir = TempDirGuard::new("cef");
    let log = dir.path().join("audit.wlog");
    write_diverse_wal(&log);

    let frames = read_log_frames(&log).expect("read frames");
    let direct = format_frames_as_cef(&frames);
    let via_export = export_events(&log, ExportFormat::Cef).expect("export cef");
    assert_eq!(direct, via_export);

    let lines: Vec<&str> = via_export.lines().collect();
    assert_eq!(lines.len(), frames.len());

    // Frame 0: SessionStarted (severity 1)
    let f0 = split_cef_header_fields(lines[0]);
    assert_eq!(f0.len(), 8);
    assert_eq!(f0[0], "CEF:0");
    assert_eq!(f0[1], "Wardline");
    assert_eq!(f0[2], "WardlineGuard");
    assert_eq!(f0[3], "1.0");
    assert_eq!(f0[4], "session_started");
    assert_eq!(f0[6], "1");
    assert!(f0[7].contains("rt=1700000000123"));
    assert!(f0[7].contains("externalId=0"));
    assert!(f0[7].contains(&format!("cs1={}", hex::encode(frames[0].record_hash))));
    assert!(f0[7].contains("cs1Label=recordHash"));
    assert!(f0[7].contains("cs4=sess-siem-1 cs4Label=sessionId"));

    // Frame 4: PolicyDecision deny with rule_id and cert_id (severity 8)
    let f4 = split_cef_header_fields(lines[4]);
    assert_eq!(f4.len(), 8);
    assert_eq!(f4[4], "policy_decision");
    assert_eq!(f4[6], "8");
    assert!(f4[7].contains("act=deny"));
    assert!(f4[7].contains("cs5=deny-lolbin-ps cs5Label=ruleId"));
    assert!(f4[7].contains("cs6=cert-abc-1 cs6Label=certId"));

    // Frame 7: PanicFreeze (severity 10)
    let f7 = split_cef_header_fields(lines[7]);
    assert_eq!(f7.len(), 8);
    assert_eq!(f7[4], "panic_freeze");
    assert_eq!(f7[6], "10");
}

#[test]
fn ocsf_export_maps_all_five_v13_classes_and_schema_fields() {
    let dir = TempDirGuard::new("ocsf");
    let log = dir.path().join("audit.wlog");
    write_diverse_wal(&log);

    let frames = read_log_frames(&log).expect("read frames");
    let direct = format_frames_as_ocsf(&frames).expect("format ocsf");
    let via_export = export_events(&log, ExportFormat::Ocsf).expect("export ocsf");
    assert_eq!(direct, via_export);

    let lines: Vec<&str> = via_export.lines().collect();
    assert_eq!(lines.len(), frames.len());

    let parsed: Vec<Value> = lines
        .iter()
        .map(|l| serde_json::from_str(l).expect("valid ocsf jsonl line"))
        .collect();

    // Class mappings:
    // 0: SessionStarted -> Authentication/Authorization (3002, cat 3)
    assert_eq!(parsed[0]["class_uid"], 3002);
    assert_eq!(parsed[0]["category_uid"], 3);
    assert_eq!(parsed[0]["severity_id"], 1);
    assert_eq!(parsed[0]["time"], 1_700_000_000_123u64);
    assert_eq!(parsed[0]["time_dt"], "2023-11-14T22:13:20.123Z");

    // 1: SandboxSpawned -> Process Activity (1007, cat 1)
    assert_eq!(parsed[1]["class_uid"], 1007);
    assert_eq!(parsed[1]["category_uid"], 1);
    assert_eq!(parsed[1]["process"]["pid"], 4242);
    assert_eq!(parsed[1]["process"]["name"], "git.exe");

    // 2: EgressRequest -> Network Activity (4001, cat 4)
    assert_eq!(parsed[2]["class_uid"], 4001);
    assert_eq!(parsed[2]["category_uid"], 4);
    assert_eq!(parsed[2]["dst_endpoint"]["hostname"], "api.example.com");
    assert_eq!(parsed[2]["wardline_rule_id"], "net-allow-1");
    assert_eq!(parsed[2]["wardline_cert_id"], "cert-abc-1");

    // 3: EscrowCommitted -> File System Activity (1001, cat 1)
    assert_eq!(parsed[3]["class_uid"], 1001);
    assert_eq!(parsed[3]["category_uid"], 1);

    // 4: PolicyDecision deny -> Detection Finding (2004, cat 2, sev 4)
    assert_eq!(parsed[4]["class_uid"], 2004);
    assert_eq!(parsed[4]["category_uid"], 2);
    assert_eq!(parsed[4]["severity_id"], 4);

    // 5: ProvenanceViolation -> Detection Finding (2004, cat 2)
    assert_eq!(parsed[5]["class_uid"], 2004);
    assert_eq!(parsed[5]["category_uid"], 2);

    // 7: PanicFreeze -> Detection Finding (2004, cat 2, sev 5 Critical)
    assert_eq!(parsed[7]["class_uid"], 2004);
    assert_eq!(parsed[7]["category_uid"], 2);
    assert_eq!(parsed[7]["severity_id"], 5);

    // Common OCSF v1.3 metadata & provenance invariants on every record
    for (idx, item) in parsed.iter().enumerate() {
        assert_eq!(item["metadata"]["version"], "1.3.0");
        assert_eq!(item["metadata"]["product"]["name"], "Wardline");
        assert_eq!(
            item["wardline_record_hash"],
            hex::encode(frames[idx].record_hash)
        );
        let observables = item["observables"]
            .as_array()
            .expect("observables array present");
        assert!(!observables.is_empty());
        assert!(observables
            .iter()
            .any(|o| o["name"] == "wardline_record_hash"
                && o["value"] == hex::encode(frames[idx].record_hash)));
    }
}

#[test]
fn otlp_json_export_conforms_to_export_logs_service_request() {
    let dir = TempDirGuard::new("otlp");
    let log = dir.path().join("audit.wlog");
    write_diverse_wal(&log);

    let frames = read_log_frames(&log).expect("read frames");
    let direct = format_frames_as_otlp_json(&frames).expect("format otlp");
    let via_export = export_events(&log, ExportFormat::Otlp).expect("export otlp");
    assert_eq!(direct, via_export);

    let root: Value = serde_json::from_str(&via_export).expect("valid otlp json");
    let resource_logs = root["resourceLogs"].as_array().expect("resourceLogs array");
    assert_eq!(resource_logs.len(), 1);

    let res_attrs = resource_logs[0]["resource"]["attributes"]
        .as_array()
        .expect("resource attributes");
    assert!(res_attrs
        .iter()
        .any(|a| a["key"] == "service.name" && a["value"]["stringValue"] == "wardline-guard"));

    let scope_logs = resource_logs[0]["scopeLogs"]
        .as_array()
        .expect("scopeLogs array");
    assert_eq!(scope_logs.len(), 1);
    assert_eq!(scope_logs[0]["scope"]["name"], "wardline.audit");
    assert_eq!(scope_logs[0]["scope"]["version"], "1.0.0");

    let records = scope_logs[0]["logRecords"]
        .as_array()
        .expect("logRecords array");
    assert_eq!(records.len(), frames.len());

    // Check frame 4 (PolicyDecision deny with rule_id + cert_id)
    let r4 = &records[4];
    let expected_ns = (u128::from(frames[4].timestamp_unix_ms) * 1_000_000).to_string();
    assert_eq!(r4["timeUnixNano"], expected_ns);
    assert_eq!(r4["severityNumber"], 17);
    assert_eq!(r4["severityText"], "ERROR");
    assert!(r4["body"]["stringValue"]
        .as_str()
        .expect("body string")
        .contains("blocked by LOLBin policy"));

    let attrs = r4["attributes"].as_array().expect("log record attributes");
    assert_eq!(
        find_otlp_attr(attrs, "wardline.seq")["value"]["intValue"],
        "4"
    );
    assert_eq!(
        find_otlp_attr(attrs, "wardline.record_hash")["value"]["stringValue"],
        hex::encode(frames[4].record_hash)
    );
    assert_eq!(
        find_otlp_attr(attrs, "wardline.event_type")["value"]["stringValue"],
        "policy_decision"
    );
    assert_eq!(
        find_otlp_attr(attrs, "wardline.decision")["value"]["stringValue"],
        "deny"
    );
    assert_eq!(
        find_otlp_attr(attrs, "wardline.rule_id")["value"]["stringValue"],
        "deny-lolbin-ps"
    );
    assert_eq!(
        find_otlp_attr(attrs, "wardline.cert_id")["value"]["stringValue"],
        "cert-abc-1"
    );

    // Check frame 7 (PanicFreeze -> FATAL 21)
    assert_eq!(records[7]["severityNumber"], 21);
    assert_eq!(records[7]["severityText"], "FATAL");
}

#[test]
fn syslog_rfc5424_export_formats_pri_timestamp_structured_data_and_msg() {
    let dir = TempDirGuard::new("syslog");
    let log = dir.path().join("audit.wlog");
    write_diverse_wal(&log);

    let frames = read_log_frames(&log).expect("read frames");
    let direct = format_frames_as_syslog(&frames);
    let via_export = export_events(&log, ExportFormat::Syslog).expect("export syslog");
    assert_eq!(direct, via_export);

    let lines: Vec<&str> = via_export.lines().collect();
    assert_eq!(lines.len(), frames.len());

    // Frame 0: Info (facility 10 * 8 + 6 = 86), exact UTC RFC 3339 timestamp
    assert!(
        lines[0].starts_with(
            "<86>1 2023-11-14T22:13:20.123Z wardline wardline-guard - session_started [wardline@32473 seq=\"0\" decision=\"start\" "
        ),
        "unexpected line 0: {}",
        lines[0]
    );

    // Frame 4: High/Error (10 * 8 + 3 = 83), includes rule_id and cert_id
    assert!(
        lines[4].starts_with(
            "<83>1 2023-11-14T22:13:20.523Z wardline wardline-guard - policy_decision [wardline@32473 "
        ),
        "unexpected line 4: {}",
        lines[4]
    );
    assert!(lines[4].contains(&format!("hash=\"{}\"", hex::encode(frames[4].record_hash))));
    assert!(lines[4].contains("rule_id=\"deny-lolbin-ps\""));
    assert!(lines[4].contains("cert_id=\"cert-abc-1\""));

    // Frame 7: Critical (10 * 8 + 2 = 82)
    assert!(lines[7].starts_with("<82>1 "));
    assert!(lines[7].contains(" panic_freeze "));
}

#[test]
fn adversarial_log_forging_and_control_injection_is_neutralized_across_all_siem_formats() {
    let dir = TempDirGuard::new("injection");
    let log = dir.path().join("adversarial.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open wal");

    let evil_action = "exec:cmd|forged\\path=1\r\nCEF:0|Evil|Fake|1.0|99|Pwn|10|msg=injected\0\x1b[31m\x7f\u{0085}\u{009b}\u{2028}\u{2029}";
    let evil_reason = "bad\"] [evil@1 pwn=\"1\r\n<13>1 2026-01-01T00:00:00Z fake\n{\"class_uid\":9999}\0\x1b]0;title\x07";
    let evil_rule = "rule\"with]and\\trailing\\";
    let evil_cert = "cert=eq|pipe\r\n\"quote]\\";
    let evil_session = "sess\"1]\r\n\t\0\\end\\";

    writer
        .append(
            1_750_000_000_000,
            AuditEvent::ActionOutcome {
                action_id: "act-evil".into(),
                session_id: evil_session.into(),
                action: evil_action.into(),
                decision: "deny".into(),
                reason: evil_reason.into(),
                exit_code: Some(1),
                rule_id: Some(evil_rule.into()),
                cert_id: Some(evil_cert.into()),
            },
        )
        .expect("append adversarial frame");

    // 1. CEF anti-injection verification
    let cef = export_events(&log, ExportFormat::Cef).expect("cef");
    let cef_lines: Vec<&str> = cef.lines().collect();
    assert_eq!(
        cef_lines.len(),
        1,
        "CEF newline injection forged extra line: {cef}"
    );
    assert!(
        !has_raw_control_or_line_sep(cef_lines[0]),
        "raw control/line-sep leaked into CEF: {:?}",
        cef_lines[0]
    );
    let cef_fields = split_cef_header_fields(cef_lines[0]);
    assert_eq!(
        cef_fields.len(),
        8,
        "CEF header field count broken by unescaped pipe: {cef_fields:?}"
    );
    // Header <name> must have escaped pipe and backslash, never raw `|`
    assert!(cef_fields[5].contains("\\|"));
    assert!(cef_fields[5].contains("\\\\"));
    assert!(cef_fields[5].contains("\\r\\n"));
    // Extension values must have escaped `=`, `\`, `\r`, `\n`
    assert!(cef_fields[7].contains("path\\=1"));
    assert!(cef_fields[7].contains("cert\\=eq"));
    assert!(cef_fields[7].contains("\\r\\n"));

    // 2. Syslog RFC 5424 anti-injection verification
    let syslog = export_events(&log, ExportFormat::Syslog).expect("syslog");
    let syslog_lines: Vec<&str> = syslog.lines().collect();
    assert_eq!(
        syslog_lines.len(),
        1,
        "Syslog newline injection forged extra line: {syslog}"
    );
    assert!(
        !has_raw_control_or_line_sep(syslog_lines[0]),
        "raw control/line-sep leaked into Syslog: {:?}",
        syslog_lines[0]
    );
    let sd_start = syslog_lines[0]
        .find("[wardline@32473 ")
        .expect("SD-ELEMENT present");
    let (sd_elements, msg_part) = parse_rfc5424_sd_elements(&syslog_lines[0][sd_start..]);
    assert_eq!(
        sd_elements.len(),
        1,
        "Syslog SD-ELEMENT breakout forged additional SD block: {sd_elements:?}"
    );
    assert!(sd_elements[0].starts_with("[wardline@32473 "));
    assert!(sd_elements[0].contains("rule_id=\"rule\\\"with\\]and\\\\trailing\\\\\""));
    assert!(sd_elements[0].contains("session_id=\"sess\\\"1\\]\\r\\n\\t\\u0000\\\\end\\\\\""));
    // MSG must strip CR, LF, NUL, ESC, DEL, C1, U+2028, U+2029 completely
    assert!(!has_raw_control_or_line_sep(msg_part));
    assert!(!msg_part.contains('\0'));
    assert!(!msg_part.contains('\x1b'));
    assert!(!msg_part.contains('\u{0085}'));
    assert!(!msg_part.contains('\u{009b}'));

    // 3. OCSF v1.3 JSONL anti-injection verification
    let ocsf = export_events(&log, ExportFormat::Ocsf).expect("ocsf");
    let ocsf_lines: Vec<&str> = ocsf.lines().collect();
    assert_eq!(
        ocsf_lines.len(),
        1,
        "OCSF JSONL newline injection forged extra line: {ocsf}"
    );
    assert!(
        !has_raw_control_or_line_sep(ocsf_lines[0]),
        "raw control/line-sep leaked into OCSF JSONL wire line: {:?}",
        ocsf_lines[0]
    );
    let ocsf_val: Value = serde_json::from_str(ocsf_lines[0]).expect("valid OCSF JSON");
    assert_eq!(ocsf_val["class_uid"], 2004);
    assert_eq!(ocsf_val["metadata"]["product"]["name"], "Wardline");

    // 4. OTLP/JSON anti-injection verification
    let otlp = export_events(&log, ExportFormat::Otlp).expect("otlp");
    assert!(
        !otlp.chars().any(|c| matches!(
            c,
            '\0' | '\x1b' | '\u{007f}'..='\u{009f}' | '\u{2028}' | '\u{2029}'
        )),
        "raw control/C1/line-sep leaked into OTLP JSON"
    );
    let otlp_val: Value = serde_json::from_str(&otlp).expect("valid OTLP JSON");
    let log_records = otlp_val["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        .as_array()
        .expect("logRecords array");
    assert_eq!(log_records.len(), 1);
}

#[test]
fn filtered_export_and_empty_inputs_work_across_all_siem_formats() {
    assert_eq!(format_frames_as_cef(&[]), "");
    assert_eq!(format_frames_as_ocsf(&[]).expect("empty ocsf"), "");
    assert_eq!(format_frames_as_syslog(&[]), "");
    let empty_otlp: Value =
        serde_json::from_str(&format_frames_as_otlp_json(&[]).expect("empty otlp"))
            .expect("valid empty otlp json");
    assert!(empty_otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        .as_array()
        .expect("array")
        .is_empty());

    let dir = TempDirGuard::new("filtered");
    let log = dir.path().join("audit.wlog");
    write_diverse_wal(&log);

    let filter = EventFilter {
        decision: Some("deny".into()),
        rule_id: Some("deny-lolbin-ps".into()),
        ..EventFilter::default()
    };

    let cef = export_events_filtered(&log, ExportFormat::Cef, &filter).expect("filtered cef");
    assert_eq!(cef.lines().count(), 1);
    assert!(cef.contains("deny-lolbin-ps"));

    let ocsf = export_events_filtered(&log, ExportFormat::Ocsf, &filter).expect("filtered ocsf");
    assert_eq!(ocsf.lines().count(), 1);
    let parsed_ocsf: Value = serde_json::from_str(ocsf.trim()).expect("json");
    assert_eq!(parsed_ocsf["wardline_rule_id"], "deny-lolbin-ps");

    let otlp = export_events_filtered(&log, ExportFormat::Otlp, &filter).expect("filtered otlp");
    let parsed_otlp: Value = serde_json::from_str(&otlp).expect("json");
    assert_eq!(
        parsed_otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
            .as_array()
            .expect("records")
            .len(),
        1
    );

    let syslog =
        export_events_filtered(&log, ExportFormat::Syslog, &filter).expect("filtered syslog");
    assert_eq!(syslog.lines().count(), 1);
    assert!(syslog.contains("rule_id=\"deny-lolbin-ps\""));
}

#[test]
fn tampered_wal_payload_fails_closed_in_verify_and_read_export_query_and_stats() {
    let dir = TempDirGuard::new("tamper_fail_closed");
    let log = dir.path().join("audit.wlog");
    write_diverse_wal(&log);

    // Baseline: single-pass verify_and_read_log_frames returns report + all frames.
    let (report, frames) = verify_and_read_log_frames(&log, None).expect("valid baseline wal");
    assert!(report.valid);
    assert_eq!(report.total_frames, frames.len() as u64);
    assert!(report.frozen);

    // Mutate an event payload in-place with an equal-length UTF-8 string so canonical CBOR
    // framing stays completely valid while breaking the BLAKE3 record_hash chain.
    let mut raw = fs::read(&log).expect("read wal bytes");
    let orig = b"blocked by LOLBin policy";
    let forged = b"allowed by LOLBin policy";
    assert_eq!(orig.len(), forged.len());
    let pos = raw
        .windows(orig.len())
        .position(|w| w == orig)
        .expect("locate reason payload in wal");
    raw[pos..pos + forged.len()].copy_from_slice(forged);
    fs::write(&log, &raw).expect("write tampered wal");

    // Unverified raw frame decode still succeeds (proving CBOR stayed canonical),
    // while every verified read/query/stats/export API MUST fail closed with ChainTamper.
    assert!(
        read_log_frames(&log).is_ok(),
        "equal-length string mutation should keep CBOR canonical"
    );
    assert!(matches!(
        verify_and_read_log_frames(&log, None),
        Err(LogError::ChainTamper(4, _))
    ));
    assert!(matches!(
        query_events(&log, &EventFilter::default()),
        Err(LogError::ChainTamper(4, _))
    ));
    assert!(matches!(
        compute_stats(&log),
        Err(LogError::ChainTamper(4, _))
    ));
    for fmt in [
        ExportFormat::Json,
        ExportFormat::Jsonl,
        ExportFormat::Csv,
        ExportFormat::Cef,
        ExportFormat::Ocsf,
        ExportFormat::Otlp,
        ExportFormat::Syslog,
    ] {
        assert!(
            matches!(export_events(&log, fmt), Err(LogError::ChainTamper(4, _))),
            "expected ChainTamper for tampered WAL export format {fmt:?}"
        );
    }
}
