#![forbid(unsafe_code)]

use wardline_core::{ActionRequest, Decision, NetMethod};
use wardline_policy::replay::{
    diff_policies, diff_policies_with_cedar, replay_records, ChangeKind, ReplayAction,
    ReplayOutcomeKind, ReplayRecord,
};
use wardline_policy::{
    evaluate_action, evaluate_action_explained, CompiledPolicy, EgressMode, SessionPhase,
};

const BASE_POLICY_TOML: &str = r#"
version = 1
name = "base-policy"

[operator_forbid]
binaries = ["nc", "socat"]
hosts = ["169.254.169.254"]
paths = [".wardline"]

[execution]
isolation = "L1"
deny_scripts = true
deny_lolbins = true
allow_binaries = ["git", "cargo"]
allow_workspace_binaries = false
allow_degraded_linux_l1_without_userns = false
timeout_ms = 30000
max_memory_mb = 512
max_processes = 16

[filesystem]
workspace_read = ["./src", "./out"]
workspace_write = ["./out"]
denied_prefixes = ["./secret"]
workspace_mode = "session_copy"

[network]
egress_mode = "proxy_only"
allow_private_ips = false
allowed_destinations = ["https://api.github.com/repos/**"]
max_bytes_total = 1048576

[approvals]
require_on_write = false
require_on_network_post = true
"#;

#[test]
fn semantic_diff_identical_policies_reports_zero_changes() {
    let p1 = CompiledPolicy::from_toml_str(BASE_POLICY_TOML).expect("compile p1");
    let p2 = CompiledPolicy::from_toml_str(BASE_POLICY_TOML).expect("compile p2");
    let diff = diff_policies(&p1, &p2);

    assert_eq!(diff.old_policy, "base-policy");
    assert_eq!(diff.new_policy, "base-policy");
    assert_eq!(diff.tightened_count, 0);
    assert_eq!(diff.loosened_count, 0);
    assert_eq!(diff.modified_count, 0);
    assert!(diff.changes.is_empty());
    assert!(!diff.has_loosened());
    assert!(diff.render_text().contains("no semantic changes"));
}

#[test]
fn semantic_diff_classifies_tightening_across_all_sections() {
    let base = CompiledPolicy::from_toml_str(BASE_POLICY_TOML).expect("compile base");
    let tightened = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "tight-policy"

[operator_forbid]
binaries = ["nc", "socat", "curl"]
hosts = ["169.254.169.254", "metadata.google.internal"]
paths = [".wardline", ".git/hooks"]

[execution]
isolation = "L2"
deny_scripts = true
deny_lolbins = true
allow_binaries = ["git"]
allow_workspace_binaries = false
allow_degraded_linux_l1_without_userns = false
timeout_ms = 10000
max_memory_mb = 256
max_processes = 8

[filesystem]
workspace_read = ["./src"]
workspace_write = []
denied_prefixes = ["./secret", "./keys"]
workspace_mode = "escrow"

[network]
egress_mode = "blocked"
allow_private_ips = false
allowed_destinations = []
max_bytes_total = 262144

[approvals]
require_on_write = true
require_on_network_post = true

[[approvals.require_for]]
action = "exec"
binaries = ["git"]
reason = "gate git execution"

[session.run]
egress_mode = "blocked"
allowed_destinations = []
"#,
    )
    .expect("compile tightened");

    let diff = diff_policies(&base, &tightened);
    assert!(
        !diff.has_loosened(),
        "unexpected loosened changes: {diff:#?}"
    );
    assert_eq!(diff.loosened_count, 0);
    assert!(diff.tightened_count >= 12);

    let has_tight = |section: &str, field: &str| {
        diff.changes
            .iter()
            .any(|c| c.section == section && c.field == field && c.kind == ChangeKind::Tightened)
    };
    assert!(has_tight("execution", "isolation"));
    assert!(has_tight("execution", "allow_binaries"));
    assert!(has_tight("execution", "max_memory_mb"));
    assert!(has_tight("execution", "timeout_ms"));
    assert!(has_tight("execution", "max_processes"));
    assert!(has_tight("filesystem", "workspace_write"));
    assert!(has_tight("filesystem", "denied_prefixes"));
    assert!(has_tight("filesystem", "workspace_mode"));
    assert!(has_tight("network", "egress_mode"));
    assert!(has_tight("network", "allowed_destinations"));
    assert!(has_tight("operator_forbid", "binaries"));
    assert!(has_tight("operator_forbid", "hosts"));
    assert!(has_tight("operator_forbid", "paths"));
    assert!(has_tight("approvals", "require_on_write"));
    assert!(has_tight("approvals", "require_for"));
    assert!(has_tight("session", "run"));

    let rendered = diff.render_text();
    assert!(rendered.contains("base-policy"));
    assert!(rendered.contains("tight-policy"));
    assert!(rendered.contains("[TIGHTENED]"));
    assert!(!rendered.contains("[LOOSENED]"));
}

#[test]
fn semantic_diff_classifies_loosening_across_all_sections_and_cedar() {
    let base = CompiledPolicy::from_toml_str(BASE_POLICY_TOML).expect("compile base");
    let loosened = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "loose-policy"

[operator_forbid]
binaries = ["nc"]
hosts = []
paths = []

[execution]
isolation = "L0"
deny_scripts = false
deny_lolbins = false
allow_binaries = []
allow_workspace_binaries = true
allow_degraded_linux_l1_without_userns = true
timeout_ms = 60000
max_memory_mb = 2048
max_processes = 64

[filesystem]
workspace_read = ["./src", "./out", "./extra"]
workspace_write = ["./out", "./src"]
denied_prefixes = []
workspace_mode = "in_place"

[network]
egress_mode = "direct_allowed"
allow_private_ips = true
allowed_destinations = ["https://api.github.com/repos/**", "https://crates.io/**"]

[approvals]
require_on_write = false
require_on_network_post = false
"#,
    )
    .expect("compile loosened");

    let old_cedar = r#"
permit(principal, action == Wardline::Action::"fs_read", resource);
forbid(principal, action == Wardline::Action::"fs_write", resource);
"#;
    let new_cedar = r#"
permit(principal, action == Wardline::Action::"fs_read", resource);
permit(principal, action == Wardline::Action::"fs_write", resource);
"#;

    let diff = diff_policies_with_cedar(&base, &loosened, Some(old_cedar), Some(new_cedar));
    assert!(diff.has_loosened());
    assert_eq!(diff.tightened_count, 0);
    assert!(diff.loosened_count >= 15);

    let has_loose = |section: &str, field: &str| {
        diff.changes
            .iter()
            .any(|c| c.section == section && c.field == field && c.kind == ChangeKind::Loosened)
    };
    assert!(has_loose("execution", "isolation"));
    assert!(has_loose("execution", "allow_binaries"));
    assert!(has_loose("execution", "deny_scripts"));
    assert!(has_loose("execution", "deny_lolbins"));
    assert!(has_loose("execution", "allow_workspace_binaries"));
    assert!(has_loose(
        "execution",
        "allow_degraded_linux_l1_without_userns"
    ));
    assert!(has_loose("execution", "max_memory_mb"));
    assert!(has_loose("filesystem", "workspace_write"));
    assert!(has_loose("filesystem", "denied_prefixes"));
    assert!(has_loose("network", "egress_mode"));
    assert!(has_loose("network", "allow_private_ips"));
    assert!(has_loose("network", "allowed_destinations"));
    assert!(has_loose("network", "max_bytes_total"));
    assert!(has_loose("operator_forbid", "binaries"));
    assert!(has_loose("operator_forbid", "hosts"));
    assert!(has_loose("operator_forbid", "paths"));
    assert!(has_loose("approvals", "require_on_network_post"));
    assert!(has_loose("cedar", "rule"));

    let rendered = diff.render_text();
    assert!(rendered.contains("[LOOSENED]"));
}

#[test]
fn replay_records_classifies_unchanged_newly_denied_newly_allowed_and_approval_required() {
    let candidate = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "candidate-v2"

[operator_forbid]
binaries = ["nc"]
hosts = ["169.254.169.254"]

[execution]
isolation = "L1"
deny_scripts = true
deny_lolbins = true
allow_binaries = ["git"]

[filesystem]
workspace_read = ["./src", "./docs"]
workspace_write = ["./out"]
denied_prefixes = ["./secret"]

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/repos/**"]

[approvals]
require_on_write = true
require_on_network_post = true
"#,
    )
    .expect("compile candidate");

    let records = vec![
        // 1. UnchangedAllow: git is still allowlisted
        ReplayRecord {
            seq: 1,
            timestamp_unix_ms: 1_700_000_000_001,
            action: ReplayAction::Exec {
                executable: "git".into(),
                args: vec!["status".into()],
            },
            original_decision: "allow".into(),
        },
        // 2. NewlyDenied: cargo was previously allowed, removed in candidate allow_binaries
        ReplayRecord {
            seq: 2,
            timestamp_unix_ms: 1_700_000_000_002,
            action: ReplayAction::Exec {
                executable: "cargo".into(),
                args: vec!["test".into()],
            },
            original_decision: "allow".into(),
        },
        // 3. UnchangedDeny: secret path remains denied
        ReplayRecord {
            seq: 3,
            timestamp_unix_ms: 1_700_000_000_003,
            action: ReplayAction::FsRead {
                path: "./secret/token.txt".into(),
            },
            original_decision: "deny".into(),
        },
        // 4. NewlyAllowed: ./docs was previously denied, now added to workspace_read
        ReplayRecord {
            seq: 4,
            timestamp_unix_ms: 1_700_000_000_004,
            action: ReplayAction::FsRead {
                path: "./docs/guide.md".into(),
            },
            original_decision: "deny".into(),
        },
        // 5. NewlyApprovalRequired: write to ./out was previously allowed, now require_on_write = true
        ReplayRecord {
            seq: 5,
            timestamp_unix_ms: 1_700_000_000_005,
            action: ReplayAction::FsWrite {
                path: "./out/report.txt".into(),
            },
            original_decision: "allow".into(),
        },
        // 6. NewlyDenied: HTTP GET to crates.io was allowed before, not in candidate destinations
        ReplayRecord {
            seq: 6,
            timestamp_unix_ms: 1_700_000_000_006,
            action: ReplayAction::Http {
                method: NetMethod::Get,
                url: "https://crates.io/api/v1/crates/serde".into(),
            },
            original_decision: "allow".into(),
        },
        // 7. NewlyApprovalRequired: HTTP POST to allowlisted GitHub now requires approval
        ReplayRecord {
            seq: 7,
            timestamp_unix_ms: 1_700_000_000_007,
            action: ReplayAction::Http {
                method: NetMethod::Post,
                url: "https://api.github.com/repos/org/repo/issues".into(),
            },
            original_decision: "allow".into(),
        },
        // 8. UnchangedAllow: HTTP GET to allowlisted GitHub remains allowed
        ReplayRecord {
            seq: 8,
            timestamp_unix_ms: 1_700_000_000_008,
            action: ReplayAction::Http {
                method: NetMethod::Get,
                url: "https://api.github.com/repos/org/repo".into(),
            },
            original_decision: "allow".into(),
        },
    ];

    let report = replay_records(&candidate, &records);
    assert_eq!(report.candidate_policy, "candidate-v2");
    assert_eq!(report.total_replayed, 8);
    assert_eq!(report.unchanged_allow, 2);
    assert_eq!(report.unchanged_deny, 1);
    assert_eq!(report.newly_denied, 2);
    assert_eq!(report.newly_allowed, 1);
    assert_eq!(report.newly_approval_required, 2);
    assert_eq!(report.deltas.len(), 5);

    let delta_by_seq = |seq: u64| {
        report
            .deltas
            .iter()
            .find(|d| d.seq == seq)
            .expect("expected delta")
    };

    let d2 = delta_by_seq(2);
    assert_eq!(d2.outcome, ReplayOutcomeKind::NewlyDenied);
    assert_eq!(d2.candidate_decision, "deny");
    assert_eq!(d2.rule_id.as_deref(), Some("execution.allow_binaries"));

    let d4 = delta_by_seq(4);
    assert_eq!(d4.outcome, ReplayOutcomeKind::NewlyAllowed);
    assert_eq!(d4.candidate_decision, "allow");
    assert_eq!(d4.rule_id.as_deref(), Some("filesystem.workspace_read"));

    let d5 = delta_by_seq(5);
    assert_eq!(d5.outcome, ReplayOutcomeKind::NewlyApprovalRequired);
    assert_eq!(d5.candidate_decision, "require_approval");
    assert_eq!(d5.rule_id.as_deref(), Some("approvals.require_on_write"));

    let d6 = delta_by_seq(6);
    assert_eq!(d6.outcome, ReplayOutcomeKind::NewlyDenied);
    assert_eq!(d6.rule_id.as_deref(), Some("network.allowed_destinations"));

    let d7 = delta_by_seq(7);
    assert_eq!(d7.outcome, ReplayOutcomeKind::NewlyApprovalRequired);
    assert_eq!(
        d7.rule_id.as_deref(),
        Some("approvals.require_on_network_post")
    );

    let text = report.render_text();
    assert!(text.contains("candidate-v2"));
    assert!(text.contains("newly_denied=2"));
    assert!(text.contains("newly_allowed=1"));
    assert!(text.contains("newly_approval_required=2"));

    // Verify JSON round-trip of ReplayReport and ReplayRecord
    let serialized = serde_json::to_string(&report).expect("serialize report");
    let parsed: wardline_policy::ReplayReport =
        serde_json::from_str(&serialized).expect("deserialize report");
    assert_eq!(parsed, report);
}

#[test]
fn redteam_note1_session_run_empty_allowed_destinations_denies_all_fail_closed() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "session-empty-dest-regression"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**"]

[[network.destinations]]
alias = "gh_alias"
host = "alias.example.com"

[session.setup]
# Omitted allowed_destinations => None => inherits top-level [network] destinations!
egress_mode = "proxy_only"

[session.run]
# Explicitly empty allowed_destinations = [] => Some(vec![]) => MUST override and deny ALL!
egress_mode = "proxy_only"
allowed_destinations = []
"#,
    )
    .expect("compile session policy");

    let session_cfg = policy.manifest.session.as_ref().expect("session section");
    assert_eq!(
        session_cfg
            .setup
            .as_ref()
            .expect("setup phase")
            .allowed_destinations,
        None
    );
    assert_eq!(
        session_cfg
            .run
            .as_ref()
            .expect("run phase")
            .allowed_destinations,
        Some(Vec::new())
    );

    let gh_req = ActionRequest::NetworkRequest {
        method: NetMethod::Get,
        url: "https://api.github.com/repos/org/repo".into(),
        grant_id: None,
    };
    let alias_req = ActionRequest::NetworkRequest {
        method: NetMethod::Get,
        url: "https://alias.example.com/v1/status".into(),
        grant_id: None,
    };

    // Setup inherits top-level allowed_destinations & destination aliases.
    let setup_pol = policy.with_session_phase(SessionPhase::Setup);
    assert_eq!(
        setup_pol.manifest.network.egress_mode,
        EgressMode::ProxyOnly
    );
    assert_eq!(evaluate_action(&setup_pol, &gh_req, None), Decision::Allow);
    assert_eq!(
        evaluate_action(&setup_pol, &alias_req, None),
        Decision::Allow
    );

    // Run explicitly sets allowed_destinations = [] with proxy_only => strictly denies ALL destinations!
    let run_pol = policy.with_session_phase(SessionPhase::Run);
    assert_eq!(run_pol.manifest.network.egress_mode, EgressMode::ProxyOnly);
    assert!(run_pol.manifest.network.allowed_destinations.is_empty());
    assert!(run_pol.destination_rules.is_empty());

    let run_gh = evaluate_action_explained(&run_pol, &gh_req, None);
    assert!(matches!(run_gh.decision, Decision::Deny { .. }));
    assert_eq!(run_gh.matched_rule, "network.allowed_destinations");

    let run_alias = evaluate_action_explained(&run_pol, &alias_req, None);
    assert!(matches!(run_alias.decision, Decision::Deny { .. }));
    assert_eq!(run_alias.matched_rule, "network.allowed_destinations");
}
