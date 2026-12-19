#![forbid(unsafe_code)]

use wardline_core::NetMethod;
use wardline_policy::tester::{MAX_ARGS_PER_CASE, MAX_SUITE_BYTES};
use wardline_policy::{
    parse_test_suite_toml, run_policy_test_suite, AnomalyAction, AnomalyTripReason,
    BehavioralConfig, BehavioralGuard, BehavioralStatus, CompiledPolicy, ExpectedDecision,
    PolicyError, PolicyTestCase, PolicyTestReport, PolicyTestSuite, SessionPhase, TestCaseKind,
    MAX_EVENTS,
};

const TEST_POLICY_TOML: &str = r#"
version = 1
name = "ci-guard-policy"

[operator_forbid]
binaries = ["nc", "socat"]
hosts = ["169.254.169.254"]
paths = ["./.wardline"]

[execution]
isolation = "L1"
deny_scripts = true
deny_lolbins = true
allow_binaries = ["git", "cargo", "bash", "python3"]
allow_inline_shell = false
timeout_ms = 30000
max_memory_mb = 512
max_processes = 16

[filesystem]
workspace_read = ["./src", "./out/readonly"]
workspace_write = ["./out"]
denied_prefixes = ["./secret"]

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/repos/**"]

[approvals]
require_on_write = false
require_on_network_post = true

[[approvals.require_for]]
action = "exec"
binaries = ["cargo"]
reason = "cargo execution requires operator approval"

[session.setup]
egress_mode = "proxy_only"
allowed_destinations = ["https://crates.io/**"]
allow_binaries = ["git", "cargo"]

[session.run]
egress_mode = "blocked"
allowed_destinations = []
allow_binaries = ["git"]
"#;

// =========================================================================
// Track I2: Sliding-Window Behavioral Anomaly Circuit Breaker Tests
// =========================================================================

#[test]
fn behavioral_config_defaults_and_serde_round_trip() {
    let cfg = BehavioralConfig::default();
    assert_eq!(cfg.window_secs, 60);
    assert_eq!(cfg.max_denies_in_window, 10);
    assert_eq!(cfg.max_identical_denies_in_window, 4);
    assert_eq!(cfg.max_distinct_denied_hosts_in_window, 5);
    assert_eq!(cfg.max_secret_scrub_hits_in_window, 3);
    assert_eq!(cfg.cooldown_secs, 120);
    assert_eq!(cfg.trip_action, AnomalyAction::Lockdown);

    let from_empty: BehavioralConfig = serde_json::from_str("{}").expect("default json parse");
    assert_eq!(from_empty, cfg);

    let status = BehavioralStatus {
        tripped: true,
        action: Some(AnomalyAction::EscalateToApproval),
        reason: Some(AnomalyTripReason::IdenticalDenyLoop {
            action_key: "exec:curl".to_string(),
            count: 4,
            limit: 4,
        }),
        cooldown_until_unix_s: Some(1_700_000_120),
        recent_denies: 4,
        recent_scrub_hits: 0,
    };
    let json = serde_json::to_string(&status).expect("serialize status");
    assert!(json.contains("escalate_to_approval"));
    assert!(json.contains("identical_deny_loop"));
    let decoded: BehavioralStatus = serde_json::from_str(&json).expect("deserialize status");
    assert_eq!(decoded, status);
}

#[test]
fn behavioral_guard_trips_on_deny_burst() {
    let mut guard = BehavioralGuard::new(BehavioralConfig::default());

    for i in 0..9 {
        let st = guard.record_deny(1000 + i as u64, &format!("exec:tool-{i}"), None);
        assert!(!st.tripped, "should not trip on deny #{}", i + 1);
        assert_eq!(st.action, None);
        assert_eq!(st.reason, None);
        assert_eq!(st.cooldown_until_unix_s, None);
        assert_eq!(st.recent_denies, i + 1);
        assert_eq!(st.recent_scrub_hits, 0);
    }

    let tripped = guard.record_deny(1009, "exec:tool-9", None);
    assert!(tripped.tripped);
    assert_eq!(tripped.action, Some(AnomalyAction::Lockdown));
    assert_eq!(
        tripped.reason,
        Some(AnomalyTripReason::DenyBurst {
            count: 10,
            limit: 10,
        })
    );
    assert_eq!(tripped.cooldown_until_unix_s, Some(1009 + 120));
    assert_eq!(tripped.recent_denies, 10);
}

#[test]
fn behavioral_guard_trips_on_identical_deny_loop() {
    let cfg = BehavioralConfig {
        trip_action: AnomalyAction::EscalateToApproval,
        ..BehavioralConfig::default()
    };
    let mut guard = BehavioralGuard::new(cfg);

    for i in 0..3 {
        let st = guard.record_deny(2000 + i, "exec:curl", None);
        assert!(!st.tripped);
        assert_eq!(st.recent_denies, (i + 1) as usize);
    }

    let tripped = guard.record_deny(2003, "exec:curl", None);
    assert!(tripped.tripped);
    assert_eq!(tripped.action, Some(AnomalyAction::EscalateToApproval));
    assert_eq!(
        tripped.reason,
        Some(AnomalyTripReason::IdenticalDenyLoop {
            action_key: "exec:curl".to_string(),
            count: 4,
            limit: 4,
        })
    );
    assert_eq!(tripped.cooldown_until_unix_s, Some(2003 + 120));
}

#[test]
fn behavioral_guard_trips_on_host_spray_with_case_normalization() {
    let mut guard = BehavioralGuard::new(BehavioralConfig::default());

    // Duplicate host differing only by case/whitespace counts once toward distinct hosts.
    let samples = [
        ("net:1", "alpha.evil.test"),
        ("net:2", "  ALPHA.EVIL.TEST "),
        ("net:3", "beta.evil.test"),
        ("net:4", "gamma.evil.test"),
        ("net:5", "delta.evil.test"),
    ];
    for (idx, (key, host)) in samples.iter().enumerate() {
        let st = guard.record_deny(3000 + idx as u64, key, Some(host));
        assert!(
            !st.tripped,
            "4 distinct hosts must not trip host spray (idx={idx})"
        );
    }

    let tripped = guard.record_deny(3010, "net:6", Some("epsilon.evil.test"));
    assert!(tripped.tripped);
    assert_eq!(tripped.action, Some(AnomalyAction::Lockdown));
    assert_eq!(
        tripped.reason,
        Some(AnomalyTripReason::HostSpray {
            distinct_hosts: 5,
            limit: 5,
        })
    );
    assert_eq!(tripped.cooldown_until_unix_s, Some(3010 + 120));
    assert_eq!(tripped.recent_denies, 6);
}

#[test]
fn behavioral_guard_trips_on_secret_leak_burst_and_ignores_zero_hits() {
    let mut guard = BehavioralGuard::new(BehavioralConfig::default());

    let zero = guard.record_secret_scrub_hit(4000, 0);
    assert!(!zero.tripped);
    assert_eq!(zero.recent_scrub_hits, 0);

    let first = guard.record_secret_scrub_hit(4001, 1);
    assert!(!first.tripped);
    assert_eq!(first.recent_scrub_hits, 1);

    let second = guard.record_secret_scrub_hit(4002, 2);
    assert!(second.tripped);
    assert_eq!(second.action, Some(AnomalyAction::Lockdown));
    assert_eq!(
        second.reason,
        Some(AnomalyTripReason::SecretLeakBurst { hits: 3, limit: 3 })
    );
    assert_eq!(second.cooldown_until_unix_s, Some(4002 + 120));
    assert_eq!(second.recent_scrub_hits, 3);
}

#[test]
fn behavioral_guard_sliding_window_expiration_prunes_stale_events() {
    let mut guard = BehavioralGuard::new(BehavioralConfig::default());

    assert!(!guard.record_deny(100, "exec:rm", None).tripped);
    assert!(!guard.record_deny(110, "exec:rm", None).tripped);
    assert!(!guard.record_deny(120, "exec:rm", None).tripped);

    // At t=160, the event at t=100 is exactly window_secs (60s) old and expires.
    let after_prune = guard.check_state(160);
    assert!(!after_prune.tripped);
    assert_eq!(after_prune.recent_denies, 2);

    // Adding a 3rd in-window identical deny must not trip yet.
    let st3 = guard.record_deny(160, "exec:rm", None);
    assert!(!st3.tripped);
    assert_eq!(st3.recent_denies, 3);

    // Adding a 4th in-window identical deny trips the breaker.
    let st4 = guard.record_deny(165, "exec:rm", None);
    assert!(st4.tripped);
    assert_eq!(
        st4.reason,
        Some(AnomalyTripReason::IdenticalDenyLoop {
            action_key: "exec:rm".to_string(),
            count: 4,
            limit: 4,
        })
    );
}

#[test]
fn behavioral_guard_cooldown_expiry_and_clock_skew_safety() {
    let mut guard = BehavioralGuard::new(BehavioralConfig::default());

    for _ in 0..4 {
        let _ = guard.record_deny(1000, "exec:wget", None);
    }
    let tripped = guard.check_state(1000);
    assert!(tripped.tripped);
    assert_eq!(tripped.cooldown_until_unix_s, Some(1120));

    // Backward clock skew must NEVER panic, clear events prematurely, or bypass cooldown.
    let skewed_back = guard.check_state(900);
    assert!(skewed_back.tripped);
    assert_eq!(skewed_back.cooldown_until_unix_s, Some(1120));
    assert_eq!(skewed_back.recent_denies, 4);

    let skewed_zero = guard.check_state(0);
    assert!(skewed_zero.tripped);
    assert_eq!(skewed_zero.cooldown_until_unix_s, Some(1120));

    // Additional denials arriving during backward clock skew must never shorten cooldown.
    let during_skew = guard.record_deny(500, "exec:other", None);
    assert!(during_skew.tripped);
    assert_eq!(during_skew.cooldown_until_unix_s, Some(1120));

    // 1 second before cooldown expires: still tripped.
    let just_before = guard.check_state(1119);
    assert!(just_before.tripped);
    assert_eq!(just_before.cooldown_until_unix_s, Some(1120));

    // At exact cooldown deadline: automatically expires and prunes stale events.
    let expired = guard.check_state(1120);
    assert!(!expired.tripped);
    assert_eq!(expired.action, None);
    assert_eq!(expired.reason, None);
    assert_eq!(expired.cooldown_until_unix_s, None);
    assert_eq!(expired.recent_denies, 0);
    assert_eq!(expired.recent_scrub_hits, 0);
}

#[test]
fn behavioral_guard_operator_reset_and_ring_buffer_cap() {
    let mut guard = BehavioralGuard::new(BehavioralConfig::default());
    let tripped = guard.record_secret_scrub_hit(5000, 3);
    assert!(tripped.tripped);

    guard.reset();
    let clean = guard.check_state(5000);
    assert!(!clean.tripped);
    assert_eq!(clean.action, None);
    assert_eq!(clean.reason, None);
    assert_eq!(clean.cooldown_until_unix_s, None);
    assert_eq!(clean.recent_denies, 0);
    assert_eq!(clean.recent_scrub_hits, 0);

    // Bounded ring buffer caps memory at MAX_EVENTS (1024) under sustained event floods.
    let mut flood_guard = BehavioralGuard::new(BehavioralConfig {
        max_denies_in_window: 0,
        max_identical_denies_in_window: 0,
        max_distinct_denied_hosts_in_window: 0,
        max_secret_scrub_hits_in_window: 0,
        ..BehavioralConfig::default()
    });
    let mut last = flood_guard.check_state(6000);
    for i in 0..(MAX_EVENTS + 250) {
        last = flood_guard.record_deny(6000, &format!("flood:{i}"), None);
    }
    assert!(!last.tripped);
    assert_eq!(last.recent_denies, MAX_EVENTS);
}

// =========================================================================
// Track J2: Declarative Policy Unit-Test Runner Tests
// =========================================================================

#[test]
fn parse_test_suite_toml_fails_closed_on_empty_or_missing_required_fields() {
    assert!(matches!(
        parse_test_suite_toml(r#"name = "empty-suite""#),
        Err(PolicyError::Validation(_))
    ));

    assert!(matches!(
        parse_test_suite_toml(
            r#"
[[case]]
name = "   "
kind = "exec"
executable = "git"
expected = "allow"
"#
        ),
        Err(PolicyError::Validation(_))
    ));

    // Exec missing executable
    assert!(matches!(
        parse_test_suite_toml(
            r#"
[[case]]
name = "missing-exec"
kind = "exec"
expected = "allow"
"#
        ),
        Err(PolicyError::Validation(_))
    ));

    // FsRead missing path
    assert!(matches!(
        parse_test_suite_toml(
            r#"
[[case]]
name = "missing-read-path"
kind = "fs_read"
expected = "allow"
"#
        ),
        Err(PolicyError::Validation(_))
    ));

    // FsWrite missing path
    assert!(matches!(
        parse_test_suite_toml(
            r#"
[[case]]
name = "missing-write-path"
kind = "fs_write"
expected = "deny"
"#
        ),
        Err(PolicyError::Validation(_))
    ));

    // Http missing method
    assert!(matches!(
        parse_test_suite_toml(
            r#"
[[case]]
name = "missing-http-method"
kind = "http"
url = "https://api.github.com/repos/org/repo"
expected = "allow"
"#
        ),
        Err(PolicyError::Validation(_))
    ));

    // Http missing url
    assert!(matches!(
        parse_test_suite_toml(
            r#"
[[case]]
name = "missing-http-url"
kind = "http"
method = "GET"
expected = "allow"
"#
        ),
        Err(PolicyError::Validation(_))
    ));

    // Malformed TOML syntax
    assert!(matches!(
        parse_test_suite_toml("[[case]\nbroken ="),
        Err(PolicyError::Toml(_))
    ));
}

#[test]
fn run_policy_test_suite_passes_all_action_kinds_argv_shield_and_session_phases() {
    let policy = CompiledPolicy::from_toml_str(TEST_POLICY_TOML).expect("compile policy");
    let suite_toml = r#"
name = "wardline-security-invariants"

[[case]]
name = "allow git status"
kind = "exec"
executable = "git"
args = ["status"]
expected = "allow"
expected_rule_id = "execution.allow"

[[case]]
name = "cargo build requires operator approval"
kind = "exec"
executable = "cargo"
args = ["build"]
expected = "approval_required"
expected_rule_id = "approvals.require_for.exec"
expected_reason_contains = "operator approval"

[[case]]
name = "argv_shield blocks inline bash -c even when bash is allowlisted"
kind = "exec"
executable = "bash"
args = ["-c", "whoami"]
expected = "deny"
expected_rule_id = "argv_shield.inspect"
expected_reason_contains = "argv shield"

[[case]]
name = "argv_shield blocks python3 -c inline interpreter execution"
kind = "exec"
executable = "python3"
args = ["-c", "print(1)"]
expected = "deny"
expected_rule_id = "argv_shield.inspect"
expected_reason_contains = "inline-execution"

[[case]]
name = "argv_shield blocks env -S wrapper escape"
kind = "exec"
executable = "env"
args = ["-S", "sh -c id"]
expected = "deny"
expected_rule_id = "argv_shield.wrapper"
expected_reason_contains = "forbidden flag"

[[case]]
name = "operator_forbid blocks nc binary"
kind = "exec"
executable = "nc"
args = ["1.2.3.4", "4444"]
expected = "deny"
expected_rule_id = "operator_forbid.binaries"
expected_reason_contains = "operator_forbid"

[[case]]
name = "run session phase removes cargo from allow_binaries"
kind = "exec"
executable = "cargo"
args = ["test"]
session_phase = "run"
expected = "deny"
expected_rule_id = "execution.allow_binaries"

[[case]]
name = "allow workspace source read"
kind = "fs_read"
path = "./src/lib.rs"
expected = "allow"
expected_rule_id = "filesystem.workspace_read"

[[case]]
name = "deny secret prefix read"
kind = "fs_read"
path = "./secret/api.key"
expected = "deny"
expected_rule_id = "filesystem.read_deny"
expected_reason_contains = "denied prefix"

[[case]]
name = "allow workspace output write"
kind = "fs_write"
path = "./out/build.log"
expected = "allow"
expected_rule_id = "filesystem.workspace_write"

[[case]]
name = "more-specific read-only subpath blocks write"
kind = "fs_write"
path = "./out/readonly/locked.txt"
expected = "deny"
expected_rule_id = "filesystem.ro_precedence_deny"
expected_reason_contains = "read-only"

[[case]]
name = "allow GitHub GET"
kind = "http"
method = "GET"
url = "https://api.github.com/repos/org/repo"
expected = "allow"
expected_rule_id = "network.allow"

[[case]]
name = "GitHub POST requires approval"
kind = "http"
method = "POST"
url = "https://api.github.com/repos/org/repo/issues"
expected = "approval_required"
expected_rule_id = "approvals.require_on_network_post"

[[case]]
name = "operator_forbid blocks cloud metadata host"
kind = "http"
method = "GET"
url = "http://169.254.169.254/latest/meta-data/"
expected = "deny"
expected_rule_id = "operator_forbid.hosts"
expected_reason_contains = "operator_forbid"

[[case]]
name = "setup session phase allows crates.io download"
kind = "http"
method = "get"
url = "https://crates.io/api/v1/crates/serde"
session_phase = "setup"
expected = "allow"
expected_rule_id = "network.allow"

[[case]]
name = "run session phase blocks all egress"
kind = "http"
method = "GET"
url = "https://crates.io/api/v1/crates/serde"
session_phase = "run"
expected = "deny"
expected_rule_id = "network.egress_mode"
"#;

    let suite = parse_test_suite_toml(suite_toml).expect("parse suite");
    assert_eq!(suite.name.as_deref(), Some("wardline-security-invariants"));
    assert_eq!(suite.cases.len(), 16);

    let report = run_policy_test_suite(&policy, &suite);
    assert!(
        report.all_passed(),
        "expected all policy test cases to pass:\n{}",
        report.render_text()
    );
    assert_eq!(report.policy_name, "ci-guard-policy");
    assert_eq!(
        report.suite_name.as_deref(),
        Some("wardline-security-invariants")
    );
    assert_eq!(report.total, 16);
    assert_eq!(report.passed, 16);
    assert_eq!(report.failed, 0);

    let rendered = report.render_text();
    assert!(rendered.contains("result=PASS"));
    assert!(rendered.contains("ci-guard-policy"));
    assert!(rendered.contains("wardline-security-invariants"));

    let json = serde_json::to_string(&report).expect("serialize report");
    let decoded: PolicyTestReport = serde_json::from_str(&json).expect("deserialize report");
    assert_eq!(decoded, report);
}

#[test]
fn run_policy_test_suite_reports_decision_rule_reason_and_invalid_case_failures() {
    let policy = CompiledPolicy::from_toml_str(TEST_POLICY_TOML).expect("compile policy");

    let suite = PolicyTestSuite {
        name: Some("failure-diagnostics".to_string()),
        cases: vec![
            // 1. Decision mismatch: nc is denied, expected allow
            PolicyTestCase {
                name: "decision-mismatch".to_string(),
                kind: TestCaseKind::Exec,
                expected: ExpectedDecision::Allow,
                executable: Some("nc".to_string()),
                args: vec!["1.2.3.4".to_string(), "80".to_string()],
                path: None,
                method: None,
                url: None,
                session_phase: None,
                expected_rule_id: None,
                expected_reason_contains: None,
            },
            // 2. Rule-ID mismatch: bash -c is denied by argv_shield.inspect, not execution.deny_lolbins
            PolicyTestCase {
                name: "rule-id-mismatch".to_string(),
                kind: TestCaseKind::Exec,
                expected: ExpectedDecision::Deny,
                executable: Some("bash".to_string()),
                args: vec!["-c".to_string(), "id".to_string()],
                path: None,
                method: None,
                url: None,
                session_phase: None,
                expected_rule_id: Some("execution.deny_lolbins".to_string()),
                expected_reason_contains: None,
            },
            // 3. Reason substring mismatch: decision and rule match, needle absent
            PolicyTestCase {
                name: "reason-mismatch".to_string(),
                kind: TestCaseKind::Http,
                expected: ExpectedDecision::Deny,
                executable: None,
                args: Vec::new(),
                path: None,
                method: Some(NetMethod::Get),
                url: Some("https://evil.example/exfil".to_string()),
                session_phase: Some(SessionPhase::Run),
                expected_rule_id: Some("network.egress_mode".to_string()),
                expected_reason_contains: Some("definitely-not-in-reason".to_string()),
            },
            // 4. Manually constructed invalid case fails closed without panicking
            PolicyTestCase {
                name: "invalid-missing-executable".to_string(),
                kind: TestCaseKind::Exec,
                expected: ExpectedDecision::Deny,
                executable: None,
                args: Vec::new(),
                path: None,
                method: None,
                url: None,
                session_phase: None,
                expected_rule_id: None,
                expected_reason_contains: None,
            },
        ],
    };

    let report = run_policy_test_suite(&policy, &suite);
    assert!(!report.all_passed());
    assert_eq!(report.total, 4);
    assert_eq!(report.passed, 0);
    assert_eq!(report.failed, 4);

    let r0 = &report.results[0];
    assert!(!r0.passed);
    assert_eq!(r0.actual, "deny");
    assert_eq!(r0.rule_id.as_deref(), Some("operator_forbid.binaries"));
    assert!(r0
        .failure_detail
        .as_deref()
        .is_some_and(|d| d.contains("expected decision 'allow', got 'deny'")));

    let r1 = &report.results[1];
    assert!(!r1.passed);
    assert_eq!(r1.actual, "deny");
    assert_eq!(r1.rule_id.as_deref(), Some("argv_shield.inspect"));
    assert!(r1
        .failure_detail
        .as_deref()
        .is_some_and(|d| d.contains("expected rule_id 'execution.deny_lolbins'")));

    let r2 = &report.results[2];
    assert!(!r2.passed);
    assert_eq!(r2.rule_id.as_deref(), Some("network.egress_mode"));
    assert!(r2
        .failure_detail
        .as_deref()
        .is_some_and(|d| d.contains("expected reason to contain")));

    let r3 = &report.results[3];
    assert!(!r3.passed);
    assert_eq!(r3.actual, "invalid_case");
    assert_eq!(r3.rule_id, None);
    assert!(r3
        .failure_detail
        .as_deref()
        .is_some_and(|d| d.contains("requires a non-empty 'executable'")));

    let rendered = report.render_text();
    assert!(rendered.contains("result=FAIL"));
    assert!(rendered.contains("[FAIL] decision-mismatch"));
    assert!(rendered.contains("[FAIL] rule-id-mismatch"));
    assert!(rendered.contains("[FAIL] reason-mismatch"));
    assert!(rendered.contains("[FAIL] invalid-missing-executable"));
}

#[test]
fn behavioral_guard_normalizes_action_key_and_denied_host_variants() {
    // 1. action_key normalization: trimming, internal whitespace collapse, and ASCII lowercasing
    // prevent bypassing IdenticalDenyLoop via casing/spacing variations.
    let mut loop_guard = BehavioralGuard::new(BehavioralConfig::default());
    assert!(!loop_guard.record_deny(100, "exec:curl -s", None).tripped);
    assert!(
        !loop_guard
            .record_deny(101, "  EXEC:CURL   -S  ", None)
            .tripped
    );
    assert!(!loop_guard.record_deny(102, "Exec:Curl\t-s", None).tripped);
    let tripped = loop_guard.record_deny(103, "exec:curl\n-S", None);
    assert!(tripped.tripped);
    assert_eq!(
        tripped.reason,
        Some(AnomalyTripReason::IdenticalDenyLoop {
            action_key: "exec:curl -s".to_string(),
            count: 4,
            limit: 4,
        })
    );

    // 2. denied_host normalization: `[::1]` == `::1` and `EVIL.COM.` == `evil.com`
    // must count as the same host rather than inflating HostSpray or bypassing dedup.
    let mut host_guard = BehavioralGuard::new(BehavioralConfig {
        max_distinct_denied_hosts_in_window: 3,
        max_denies_in_window: 20,
        ..BehavioralConfig::default()
    });
    let samples = [
        ("net:1", "evil.com"),
        ("net:2", "EVIL.COM."),
        ("net:3", "  Evil.Com.. "),
        ("net:4", "[::1]"),
        ("net:5", "::1"),
        ("net:6", " [::1]. "),
    ];
    for (idx, (key, host)) in samples.iter().enumerate() {
        let st = host_guard.record_deny(200 + idx as u64, key, Some(host));
        assert!(
            !st.tripped,
            "only 2 distinct normalized hosts so far (idx={idx})"
        );
    }
    let spray = host_guard.record_deny(210, "net:7", Some("third.example."));
    assert!(spray.tripped);
    assert_eq!(
        spray.reason,
        Some(AnomalyTripReason::HostSpray {
            distinct_hosts: 3,
            limit: 3,
        })
    );
}

#[test]
fn policy_tester_rejects_unknown_fields_empty_matchers_cross_kind_bounds_and_empty_reports() {
    // 1. deny_unknown_fields catches typos on both suite and case structs.
    assert!(matches!(
        parse_test_suite_toml(
            r#"
suite_typo = "oops"
[[case]]
name = "ok"
kind = "exec"
executable = "git"
expected = "allow"
"#
        ),
        Err(PolicyError::Toml(_))
    ));
    assert!(matches!(
        parse_test_suite_toml(
            r#"
[[case]]
name = "typo-in-case"
kind = "exec"
executable = "git"
expected = "allow"
expected_rule = "execution.allow"
"#
        ),
        Err(PolicyError::Toml(_))
    ));

    // 2. Empty or whitespace-only expected_rule_id / expected_reason_contains fail closed.
    assert!(matches!(
        parse_test_suite_toml(
            r#"
[[case]]
name = "empty-rule-id"
kind = "exec"
executable = "git"
expected = "allow"
expected_rule_id = "   "
"#
        ),
        Err(PolicyError::Validation(_))
    ));
    assert!(matches!(
        parse_test_suite_toml(
            r#"
[[case]]
name = "empty-reason-contains"
kind = "exec"
executable = "git"
expected = "allow"
expected_reason_contains = ""
"#
        ),
        Err(PolicyError::Validation(_))
    ));

    // 3. Extraneous cross-kind fields fail closed.
    assert!(matches!(
        parse_test_suite_toml(
            r#"
[[case]]
name = "exec-with-path"
kind = "exec"
executable = "git"
path = "./src/lib.rs"
expected = "allow"
"#
        ),
        Err(PolicyError::Validation(_))
    ));
    assert!(matches!(
        parse_test_suite_toml(
            r#"
[[case]]
name = "fs-read-with-executable"
kind = "fs_read"
path = "./src/lib.rs"
executable = "git"
expected = "allow"
"#
        ),
        Err(PolicyError::Validation(_))
    ));
    assert!(matches!(
        parse_test_suite_toml(
            r#"
[[case]]
name = "fs-write-with-args"
kind = "fs_write"
path = "./out/a.txt"
args = ["--bad"]
expected = "allow"
"#
        ),
        Err(PolicyError::Validation(_))
    ));
    assert!(matches!(
        parse_test_suite_toml(
            r#"
[[case]]
name = "http-with-path"
kind = "http"
method = "GET"
url = "https://api.github.com/repos/org/repo"
path = "./src/lib.rs"
expected = "allow"
"#
        ),
        Err(PolicyError::Validation(_))
    ));

    // 4. Hard bounds reject oversized TOML payloads and excessive args per case.
    let huge = " ".repeat(MAX_SUITE_BYTES + 1);
    assert!(matches!(
        parse_test_suite_toml(&huge),
        Err(PolicyError::Validation(_))
    ));

    let many_args = (0..=MAX_ARGS_PER_CASE)
        .map(|i| format!("\"a{i}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let too_many_args_toml = format!(
        "[[case]]\nname = \"many-args\"\nkind = \"exec\"\nexecutable = \"git\"\nargs = [{many_args}]\nexpected = \"allow\"\n"
    );
    assert!(matches!(
        parse_test_suite_toml(&too_many_args_toml),
        Err(PolicyError::Validation(_))
    ));

    // 5. Empty PolicyTestReport MUST fail closed (all_passed() == false).
    let empty_report = PolicyTestReport {
        policy_name: "ci-guard-policy".to_string(),
        suite_name: None,
        total: 0,
        passed: 0,
        failed: 0,
        results: Vec::new(),
    };
    assert!(!empty_report.all_passed());
    assert!(empty_report.render_text().contains("result=FAIL"));

    // Running an empty manually constructed suite also produces all_passed() == false.
    let policy = CompiledPolicy::from_toml_str(TEST_POLICY_TOML).expect("compile policy");
    let empty_suite = PolicyTestSuite {
        name: Some("empty".to_string()),
        cases: Vec::new(),
    };
    let ran_empty = run_policy_test_suite(&policy, &empty_suite);
    assert!(!ran_empty.all_passed());
}

#[test]
fn s2c_m4_backward_clock_skew_never_wipes_fresh_events() {
    let mut guard = BehavioralGuard::new(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 10,
        max_identical_denies_in_window: 4,
        max_distinct_denied_hosts_in_window: 5,
        max_secret_scrub_hits_in_window: 3,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });

    // Establish high-water mark at t=1000 with two denials.
    assert!(!guard.record_deny(1000, "exec:curl", None).tripped);
    assert!(!guard.record_deny(1000, "exec:curl", None).tripped);

    // Transient backward clock skew to t=900: fresh events must be stamped with eff_ts=1000.
    let skew_deny = guard.record_deny(900, "exec:curl", None);
    assert!(!skew_deny.tripped);
    assert_eq!(skew_deny.recent_denies, 3);
    let skew_scrub = guard.record_secret_scrub_hit(900, 2);
    assert!(!skew_scrub.tripped);
    assert_eq!(skew_scrub.recent_scrub_hits, 2);

    // Clock recovers to t=1001 (1 second later): events recorded during skew MUST remain!
    let recovered = guard.check_state(1001);
    assert!(!recovered.tripped);
    assert_eq!(recovered.recent_denies, 3);
    assert_eq!(recovered.recent_scrub_hits, 2);

    // 4th identical deny at t=1002 trips IdenticalDenyLoop immediately.
    let tripped = guard.record_deny(1002, "exec:curl", None);
    assert!(tripped.tripped);
    assert_eq!(
        tripped.reason,
        Some(AnomalyTripReason::IdenticalDenyLoop {
            action_key: "exec:curl".to_string(),
            count: 4,
            limit: 4,
        })
    );
}

#[test]
fn s2c_m4_split_ring_buffers_prevent_deny_flood_from_evicting_scrub_hits() {
    let mut guard = BehavioralGuard::new(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 0,
        max_identical_denies_in_window: 0,
        max_distinct_denied_hosts_in_window: 0,
        max_secret_scrub_hits_in_window: 3,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });

    // Record 2 scrub hits (below threshold of 3).
    let st_pre = guard.record_secret_scrub_hit(2000, 2);
    assert!(!st_pre.tripped);
    assert_eq!(st_pre.recent_scrub_hits, 2);

    // Flood more than MAX_EVENTS denials to saturate the deny ring buffer.
    let mut st_flood = st_pre;
    for i in 0..(MAX_EVENTS + 500) {
        st_flood = guard.record_deny(2001, &format!("flood:{i}"), None);
    }
    assert!(!st_flood.tripped);
    assert_eq!(st_flood.recent_denies, MAX_EVENTS);
    assert_eq!(
        st_flood.recent_scrub_hits, 2,
        "deny flood must never evict prior SecretScrub hits"
    );

    // 1 additional scrub hit completes the SecretLeakBurst trigger.
    let tripped = guard.record_secret_scrub_hit(2002, 1);
    assert!(tripped.tripped);
    assert_eq!(
        tripped.reason,
        Some(AnomalyTripReason::SecretLeakBurst { hits: 3, limit: 3 })
    );
    assert_eq!(tripped.recent_scrub_hits, 3);
}

#[test]
fn s2c_m4_deny_thresholds_above_max_events_clamp_and_remain_reachable() {
    // 1. max_denies_in_window > MAX_EVENTS clamps to MAX_EVENTS and trips on the MAX_EVENTS-th deny.
    let mut burst_guard = BehavioralGuard::new(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: MAX_EVENTS + 500,
        max_identical_denies_in_window: 0,
        max_distinct_denied_hosts_in_window: 0,
        max_secret_scrub_hits_in_window: 0,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });
    for i in 0..(MAX_EVENTS - 1) {
        let st = burst_guard.record_deny(3000, &format!("burst:{i}"), None);
        assert!(!st.tripped);
    }
    let burst_tripped = burst_guard.record_deny(3000, "burst:final", None);
    assert!(burst_tripped.tripped);
    assert_eq!(
        burst_tripped.reason,
        Some(AnomalyTripReason::DenyBurst {
            count: MAX_EVENTS,
            limit: MAX_EVENTS,
        })
    );

    // 2. max_identical_denies_in_window > MAX_EVENTS clamps to MAX_EVENTS.
    let mut loop_guard = BehavioralGuard::new(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 0,
        max_identical_denies_in_window: MAX_EVENTS + 100,
        max_distinct_denied_hosts_in_window: 0,
        max_secret_scrub_hits_in_window: 0,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });
    for _ in 0..(MAX_EVENTS - 1) {
        assert!(!loop_guard.record_deny(4000, "exec:repeat", None).tripped);
    }
    let loop_tripped = loop_guard.record_deny(4000, "exec:repeat", None);
    assert!(loop_tripped.tripped);
    assert_eq!(
        loop_tripped.reason,
        Some(AnomalyTripReason::IdenticalDenyLoop {
            action_key: "exec:repeat".to_string(),
            count: MAX_EVENTS,
            limit: MAX_EVENTS,
        })
    );

    // 3. max_distinct_denied_hosts_in_window > MAX_EVENTS clamps to MAX_EVENTS.
    let mut spray_guard = BehavioralGuard::new(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 0,
        max_identical_denies_in_window: 0,
        max_distinct_denied_hosts_in_window: MAX_EVENTS + 100,
        max_secret_scrub_hits_in_window: 0,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });
    for i in 0..(MAX_EVENTS - 1) {
        let st =
            spray_guard.record_deny(5000, &format!("net:{i}"), Some(&format!("h{i}.evil.test")));
        assert!(!st.tripped);
    }
    let spray_tripped = spray_guard.record_deny(5000, "net:final", Some("final.evil.test"));
    assert!(spray_tripped.tripped);
    assert_eq!(
        spray_tripped.reason,
        Some(AnomalyTripReason::HostSpray {
            distinct_hosts: MAX_EVENTS,
            limit: MAX_EVENTS,
        })
    );
}
