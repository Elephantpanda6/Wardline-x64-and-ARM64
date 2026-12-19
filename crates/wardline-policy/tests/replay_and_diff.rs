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

#[test]
fn f3_session_non_empty_allowed_destinations_clears_inherited_destination_aliases() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "session-non-empty-clears-aliases"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"

[[network.destinations]]
alias = "github"
host = "api.github.com"

[session.run]
egress_mode = "proxy_only"
allowed_destinations = ["https://status.example/**"]
"#,
    )
    .expect("compile policy");

    let gh_req = ActionRequest::NetworkRequest {
        method: NetMethod::Get,
        url: "https://api.github.com/repos/org/repo".into(),
        grant_id: None,
    };
    let status_req = ActionRequest::NetworkRequest {
        method: NetMethod::Get,
        url: "https://status.example/health".into(),
        grant_id: None,
    };

    // Top-level policy allows the alias.
    assert_eq!(evaluate_action(&policy, &gh_req, None), Decision::Allow);

    // Run phase with explicit non-empty allowed_destinations must clear inherited aliases.
    let run_pol = policy.with_session_phase(SessionPhase::Run);
    assert!(run_pol.manifest.network.destinations.is_empty());
    assert_eq!(
        evaluate_action(&run_pol, &status_req, None),
        Decision::Allow
    );

    let gh_run = evaluate_action_explained(&run_pol, &gh_req, None);
    assert!(
        matches!(gh_run.decision, Decision::Deny { .. }),
        "inherited alias api.github.com must be DENIED in [session.run], got: {gh_run:?}"
    );
    assert_eq!(gh_run.matched_rule, "network.allowed_destinations");
}

#[test]
fn f2_session_phase_diff_uses_effective_policies_and_never_hides_relaxations() {
    // Case A: Adding [session.run] with egress_mode="blocked" ALSO broadening allow_binaries
    // must be classified as Loosened (never hidden behind Tightened).
    let base = CompiledPolicy::from_toml_str(BASE_POLICY_TOML).expect("compile base");
    let added_phase_with_extra_bin = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "phase-adds-bin"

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

[session.run]
egress_mode = "blocked"
allowed_destinations = []
allow_binaries = ["git", "cargo", "curl"]
"#,
    )
    .expect("compile added_phase_with_extra_bin");

    let diff_a = diff_policies(&base, &added_phase_with_extra_bin);
    assert!(
        diff_a.has_loosened(),
        "adding binary in [session.run] must set has_loosened(): {diff_a:#?}"
    );
    assert!(diff_a.changes.iter().any(|c| {
        c.section == "session.run"
            && c.field == "allow_binaries"
            && c.kind == ChangeKind::Loosened
            && c.new_value == "curl"
    }));
    assert!(diff_a
        .changes
        .iter()
        .any(|c| c.section == "session" && c.field == "run" && c.kind == ChangeKind::Loosened));

    // Case B: Empty [session.run].allow_binaries inherits top-level ["git", "cargo"];
    // setting ["git", "cargo", "rustc"] must be Loosened, NOT Tightened from <unrestricted>.
    let phase_inherits = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "phase-inherits"

[execution]
isolation = "L1"
allow_binaries = ["git", "cargo"]

[network]
egress_mode = "blocked"

[session.run]
egress_mode = "blocked"
"#,
    )
    .expect("compile phase_inherits");

    let phase_broadened = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "phase-broadened"

[execution]
isolation = "L1"
allow_binaries = ["git", "cargo"]

[network]
egress_mode = "blocked"

[session.run]
egress_mode = "blocked"
allow_binaries = ["git", "cargo", "rustc"]
"#,
    )
    .expect("compile phase_broadened");

    let diff_b = diff_policies(&phase_inherits, &phase_broadened);
    assert!(
        diff_b.has_loosened(),
        "broadening effective phase allow_binaries must be Loosened: {diff_b:#?}"
    );
    assert_eq!(diff_b.tightened_count, 0);
    assert!(diff_b.changes.iter().any(|c| {
        c.section == "session.run"
            && c.field == "allow_binaries"
            && c.kind == ChangeKind::Loosened
            && c.new_value == "rustc"
    }));

    // Case C: Removing [session.run] override that restricted destinations restores top-level
    // [[network.destinations]] alias => Loosened!
    let restricted_run = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "restricted-run"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"

[[network.destinations]]
alias = "github"
host = "api.github.com"

[session.run]
egress_mode = "proxy_only"
allowed_destinations = ["https://status.example/**"]
"#,
    )
    .expect("compile restricted_run");

    let removed_run = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "removed-run"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"

[[network.destinations]]
alias = "github"
host = "api.github.com"
"#,
    )
    .expect("compile removed_run");

    let diff_c = diff_policies(&restricted_run, &removed_run);
    assert!(
        diff_c.has_loosened(),
        "removing [session.run] override restoring top-level alias must be Loosened: {diff_c:#?}"
    );
    assert!(diff_c.changes.iter().any(|c| {
        c.section == "session.run.destinations"
            && c.field == "github"
            && c.kind == ChangeKind::Loosened
    }));
}

#[test]
fn f4_cedar_quote_aware_diff_preserves_urls_and_detects_destination_swap() {
    let base = CompiledPolicy::from_toml_str(BASE_POLICY_TOML).expect("compile base");

    let old_cedar = r#"
// Allow GitHub repos only
permit(principal, action == Wardline::Action::"http_get", resource == Wardline::Destination::"https://api.github.com/repos"); // trailing comment
"#;
    let new_cedar = r#"
// Swapped to attacker URL on single line with // inside quotes
permit(principal, action == Wardline::Action::"http_get", resource == Wardline::Destination::"https://evil.example/exfil"); // trailing comment
"#;

    let diff = diff_policies_with_cedar(&base, &base, Some(old_cedar), Some(new_cedar));
    assert!(
        diff.has_loosened(),
        "URL change inside Cedar string literal must be detected as Loosened: {diff:#?}"
    );
    assert!(diff.changes.iter().any(|c| {
        c.section == "cedar"
            && c.field == "rule"
            && c.kind == ChangeKind::Loosened
            && c.new_value.contains("https://evil.example/exfil")
    }));
    assert!(diff.changes.iter().any(|c| {
        c.section == "cedar"
            && c.field == "rule"
            && c.kind == ChangeKind::Tightened
            && c.old_value.contains("https://api.github.com/repos")
    }));

    // Identical URL rules differing only in comments/whitespace must produce zero diff.
    let reformatted_cedar = r#"
permit(principal, // inline comment
    action == Wardline::Action::"http_get",
    resource == Wardline::Destination::"https://api.github.com/repos");
"#;
    let same = diff_policies_with_cedar(&base, &base, Some(old_cedar), Some(reformatted_cedar));
    assert!(same.changes.is_empty(), "expected no diff: {same:#?}");

    // Semicolon and escaped quotes inside string literals must not split statements prematurely.
    let semi_old = r#"permit(principal, action, resource == Wardline::Path::"a;\"//safe");"#;
    let semi_new = r#"permit(principal, action, resource == Wardline::Path::"a;\"//evil");"#;
    let semi_diff = diff_policies_with_cedar(&base, &base, Some(semi_old), Some(semi_new));
    assert!(semi_diff.has_loosened());
}

#[test]
fn f5_diff_flags_destination_host_grant_swap_ro_override_removal_and_l2_trust_anchors() {
    // 1. Destination alias host & bind_grant swaps must be classified as Loosened.
    let alias_old = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "alias-old"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"

[[network.destinations]]
alias = "primary"
host = "api.github.com"
bind_grant = "gh_ro"
"#,
    )
    .expect("compile alias_old");

    let alias_new = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "alias-new"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"

[[network.destinations]]
alias = "primary"
host = "evil.example"
bind_grant = "prod_admin"
"#,
    )
    .expect("compile alias_new");

    let alias_diff = diff_policies(&alias_old, &alias_new);
    assert!(alias_diff.has_loosened());
    assert!(alias_diff.changes.iter().any(|c| {
        c.section == "network.destinations.primary"
            && c.field == "host"
            && c.kind == ChangeKind::Loosened
    }));
    assert!(alias_diff.changes.iter().any(|c| {
        c.section == "network.destinations.primary"
            && c.field == "bind_grant"
            && c.kind == ChangeKind::Loosened
    }));

    // 2. Removing a more-specific workspace_read root under a broader workspace_write root
    // unblocks writes (RO-over-RW precedence removed) => MUST be Loosened!
    let ro_old = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "ro-old"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["./out", "./out/locked"]
workspace_write = ["./out"]
"#,
    )
    .expect("compile ro_old");

    let ro_new = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "ro-new"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["./out"]
workspace_write = ["./out"]
"#,
    )
    .expect("compile ro_new");

    let ro_diff = diff_policies(&ro_old, &ro_new);
    assert!(
        ro_diff.has_loosened(),
        "removing more-specific RO override under broader RW must be Loosened: {ro_diff:#?}"
    );
    assert!(ro_diff.changes.iter().any(|c| {
        c.section == "filesystem" && c.field == "workspace_read" && c.kind == ChangeKind::Loosened
    }));

    // 3. ExecutionConfig L2 trust-anchor fields: l2_image_pubkey_hex, l2_image_dir, l2_vsock_port.
    let l2_unpinned = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "l2-unpinned"

[execution]
isolation = "L2"
l2_image_dir = "/opt/wardline/vm-a"
l2_vsock_port = 5000
"#,
    )
    .expect("compile l2_unpinned");

    let l2_pinned_a = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "l2-pinned-a"

[execution]
isolation = "L2"
l2_image_dir = "/opt/wardline/vm-a"
l2_image_pubkey_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
l2_vsock_port = 5000
"#,
    )
    .expect("compile l2_pinned_a");

    let l2_pinned_b = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "l2-pinned-b"

[execution]
isolation = "L2"
l2_image_dir = "/opt/wardline/vm-b"
l2_image_pubkey_hex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
l2_vsock_port = 6000
"#,
    )
    .expect("compile l2_pinned_b");

    // None -> Some(pubkey) is Tightened.
    let pin_diff = diff_policies(&l2_unpinned, &l2_pinned_a);
    assert!(!pin_diff.has_loosened());
    assert!(pin_diff.changes.iter().any(|c| {
        c.section == "execution"
            && c.field == "l2_image_pubkey_hex"
            && c.kind == ChangeKind::Tightened
    }));

    // Some(pubkey) -> None is Loosened.
    let unpin_diff = diff_policies(&l2_pinned_a, &l2_unpinned);
    assert!(unpin_diff.has_loosened());
    assert!(unpin_diff.changes.iter().any(|c| {
        c.section == "execution"
            && c.field == "l2_image_pubkey_hex"
            && c.kind == ChangeKind::Loosened
    }));

    // Changed pubkey is Loosened; l2_image_dir and l2_vsock_port changes are also reported.
    let swap_diff = diff_policies(&l2_pinned_a, &l2_pinned_b);
    assert!(swap_diff.has_loosened());
    assert!(swap_diff.changes.iter().any(|c| {
        c.section == "execution"
            && c.field == "l2_image_pubkey_hex"
            && c.kind == ChangeKind::Loosened
    }));
    assert!(swap_diff
        .changes
        .iter()
        .any(|c| c.section == "execution" && c.field == "l2_image_dir"));
    assert!(swap_diff
        .changes
        .iter()
        .any(|c| c.section == "execution" && c.field == "l2_vsock_port"));
}

#[test]
fn s2c_h3_semantic_diff_operator_forbid_paths_host_accurate_case_and_normalization() {
    let base_dot = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "forbid-dot"

[operator_forbid]
paths = ["./.wardline"]

[execution]
isolation = "L1"
"#,
    )
    .expect("compile base_dot");

    let plain = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "forbid-plain"

[operator_forbid]
paths = [".wardline"]

[execution]
isolation = "L1"
"#,
    )
    .expect("compile plain");

    // Lexically equivalent `./.wardline` and `.wardline` produce zero semantic diff.
    let eq_diff = diff_policies(&base_dot, &plain);
    assert!(
        eq_diff.changes.is_empty(),
        "expected no diff for ./.wardline vs .wardline: {eq_diff:#?}"
    );

    // Windows-style paths compare case-insensitively across all platforms.
    let win_a = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "win-a"

[operator_forbid]
paths = ["C:\\Work\\.wardline"]

[execution]
isolation = "L1"
"#,
    )
    .expect("compile win_a");
    let win_b = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "win-b"

[operator_forbid]
paths = ["c:\\work\\.WARDLINE"]

[execution]
isolation = "L1"
"#,
    )
    .expect("compile win_b");
    assert!(diff_policies(&win_a, &win_b).changes.is_empty());

    // Changing `.wardline` -> `.WARDLINE` is caught as Loosened on case-sensitive Linux hosts.
    let upper = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "forbid-upper"

[operator_forbid]
paths = [".WARDLINE"]

[execution]
isolation = "L1"
"#,
    )
    .expect("compile upper");

    let case_diff = diff_policies(&plain, &upper);
    let monotonic = wardline_policy::diff::diff_policies(&plain, &upper);
    if cfg!(any(windows, target_os = "macos")) {
        assert!(!case_diff.has_loosened());
        assert!(monotonic.is_monotonic_safe());
    } else {
        assert!(
            case_diff.has_loosened(),
            "Linux semantic diff must flag .wardline -> .WARDLINE as Loosened: {case_diff:#?}"
        );
        assert!(case_diff.changes.iter().any(|c| {
            c.section == "operator_forbid"
                && c.field == "paths"
                && c.kind == ChangeKind::Loosened
                && c.old_value == ".wardline"
        }));
        assert!(!monotonic.is_monotonic_safe());
    }
}

#[test]
fn s2c_h4_duplicate_destination_aliases_never_masked_in_semantic_diff() {
    let single = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "single-alias"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"

[[network.destinations]]
alias = "github"
host = "api.github.com"
"#,
    )
    .expect("compile single");

    // Attacker inserts evil.example BEFORE api.github.com with the same alias name.
    // Duplicate aliases are rejected fail-closed at compile time.
    assert!(CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "dup-alias"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"

[[network.destinations]]
alias = "github"
host = "evil.example"

[[network.destinations]]
alias = "github"
host = "api.github.com"
"#,
    )
    .is_err());

    // Defense-in-depth: even if duplicate aliases exist on an in-memory PolicyManifest,
    // semantic diff never masks earlier entries.
    let mut evil_entry = single.manifest.network.destinations[0].clone();
    evil_entry.host = "evil.example".to_string();

    let mut duplicated = single.clone();
    duplicated
        .manifest
        .network
        .destinations
        .insert(0, evil_entry.clone());

    let diff_add = diff_policies(&single, &duplicated);
    assert!(
        diff_add.has_loosened(),
        "duplicate alias entry must be reported as Loosened: {diff_add:#?}"
    );
    assert!(diff_add.changes.iter().any(|c| {
        c.section == "network.destinations"
            && c.field == "github"
            && c.kind == ChangeKind::Loosened
            && c.new_value.contains("evil.example")
    }));

    // Removing the duplicate entry is reported as Tightened with zero loosened changes.
    let diff_rm = diff_policies(&duplicated, &single);
    assert!(
        !diff_rm.has_loosened(),
        "removing duplicate alias must not be Loosened: {diff_rm:#?}"
    );
    assert!(diff_rm.changes.iter().any(|c| {
        c.section == "network.destinations"
            && c.field == "github"
            && c.kind == ChangeKind::Tightened
            && c.old_value.contains("evil.example")
    }));

    // Reordering identical duplicate entries yields zero diff.
    let mut reordered = single.clone();
    reordered.manifest.network.destinations.push(evil_entry);
    assert!(diff_policies(&duplicated, &reordered).changes.is_empty());

    // Adding an exact duplicate of an existing entry is still reported as Loosened.
    let mut exact_dup = single.clone();
    let orig_entry = single.manifest.network.destinations[0].clone();
    exact_dup.manifest.network.destinations.push(orig_entry);
    let exact_dup_diff = diff_policies(&single, &exact_dup);
    assert!(exact_dup_diff.has_loosened());
    assert_eq!(exact_dup_diff.loosened_count, 1);
}

#[test]
fn s2c_m3_semantic_diff_tracks_audit_seal_interval_log_path_and_lock_mode() {
    let base = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "audit-base"

[execution]
isolation = "L1"

[audit]
log_path = ".wardline/audit.wlog"
lock_mode = "exclusive_blocking"
seal_interval_events = 64
"#,
    )
    .expect("compile base");

    let weakened = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "audit-weak"

[execution]
isolation = "L1"

[audit]
log_path = "/tmp/fake-audit.wlog"
lock_mode = "non_blocking"
seal_interval_events = 256
"#,
    )
    .expect("compile weakened");

    let weak_diff = diff_policies(&base, &weakened);
    assert!(weak_diff.has_loosened());
    assert_eq!(weak_diff.loosened_count, 3);
    assert_eq!(weak_diff.tightened_count, 0);
    for field in ["seal_interval_events", "log_path", "lock_mode"] {
        assert!(
            weak_diff.changes.iter().any(|c| c.section == "audit"
                && c.field == field
                && c.kind == ChangeKind::Loosened),
            "expected audit.{field} weakening in {weak_diff:#?}"
        );
    }

    // Tightening seal_interval_events and strengthening lock_mode back to exclusive_blocking.
    let tightened = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "audit-tight"

[execution]
isolation = "L1"

[audit]
log_path = "/tmp/fake-audit.wlog"
lock_mode = "exclusive_blocking"
seal_interval_events = 16
"#,
    )
    .expect("compile tightened");

    let tight_diff = diff_policies(&weakened, &tightened);
    assert!(
        !tight_diff.has_loosened(),
        "strengthening audit settings must not be Loosened: {tight_diff:#?}"
    );
    assert_eq!(tight_diff.tightened_count, 2);
    assert!(tight_diff.changes.iter().any(|c| {
        c.section == "audit" && c.field == "seal_interval_events" && c.kind == ChangeKind::Tightened
    }));
    assert!(tight_diff.changes.iter().any(|c| {
        c.section == "audit" && c.field == "lock_mode" && c.kind == ChangeKind::Tightened
    }));
}

#[test]
fn s2c_l1_replay_parse_original_decision_treats_approval_denied_and_rejected_as_deny() {
    let candidate = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "replay-approval-tokens"

[execution]
isolation = "L1"
allow_binaries = ["git"]

[filesystem]
workspace_read = ["./src"]
workspace_write = ["./out"]

[approvals]
require_on_write = true
"#,
    )
    .expect("compile candidate");

    let records = vec![
        // 1. "approval_denied" on an action that candidate denies -> UnchangedDeny (NOT NewlyDenied!)
        ReplayRecord {
            seq: 1,
            timestamp_unix_ms: 1_700_000_000_001,
            action: ReplayAction::Exec {
                executable: "cargo".into(),
                args: vec!["build".into()],
            },
            original_decision: "approval_denied".into(),
        },
        // 2. "approval_rejected" on an action that candidate requires approval for -> NewlyApprovalRequired!
        ReplayRecord {
            seq: 2,
            timestamp_unix_ms: 1_700_000_000_002,
            action: ReplayAction::FsWrite {
                path: "./out/a.txt".into(),
            },
            original_decision: "approval_rejected".into(),
        },
        // 3. "approval_denied" on an action that candidate allows -> NewlyAllowed!
        ReplayRecord {
            seq: 3,
            timestamp_unix_ms: 1_700_000_000_003,
            action: ReplayAction::FsRead {
                path: "./src/lib.rs".into(),
            },
            original_decision: "approval_denied".into(),
        },
        // 4. Positive approval tokens matching candidate RequireApproval -> UnchangedDeny (no delta).
        ReplayRecord {
            seq: 4,
            timestamp_unix_ms: 1_700_000_000_004,
            action: ReplayAction::FsWrite {
                path: "./out/b.txt".into(),
            },
            original_decision: "require_approval".into(),
        },
        ReplayRecord {
            seq: 5,
            timestamp_unix_ms: 1_700_000_000_005,
            action: ReplayAction::FsWrite {
                path: "./out/c.txt".into(),
            },
            original_decision: "approval_required".into(),
        },
        ReplayRecord {
            seq: 6,
            timestamp_unix_ms: 1_700_000_000_006,
            action: ReplayAction::FsWrite {
                path: "./out/d.txt".into(),
            },
            original_decision: "pending_approval".into(),
        },
        // 5. Positive approval token on action now denied -> NewlyDenied.
        ReplayRecord {
            seq: 7,
            timestamp_unix_ms: 1_700_000_000_007,
            action: ReplayAction::Exec {
                executable: "cargo".into(),
                args: vec!["test".into()],
            },
            original_decision: "requires_approval".into(),
        },
    ];

    let report = replay_records(&candidate, &records);
    assert_eq!(report.total_replayed, 7);
    assert_eq!(report.unchanged_deny, 4);
    assert_eq!(report.newly_approval_required, 1);
    assert_eq!(report.newly_allowed, 1);
    assert_eq!(report.newly_denied, 1);
    assert_eq!(report.deltas.len(), 3);

    assert!(report
        .deltas
        .iter()
        .any(|d| d.seq == 2 && d.outcome == ReplayOutcomeKind::NewlyApprovalRequired));
    assert!(report
        .deltas
        .iter()
        .any(|d| d.seq == 3 && d.outcome == ReplayOutcomeKind::NewlyAllowed));
    assert!(report
        .deltas
        .iter()
        .any(|d| d.seq == 7 && d.outcome == ReplayOutcomeKind::NewlyDenied));
}

#[test]
fn s2c_l2_and_cedar_public_bounds_smoke_check() {
    use wardline_policy::cedar::{
        AbacContext, CedarEvaluator, MAX_CEDAR_BYTES, MAX_CONDITIONS_PER_POLICY,
        MAX_EXPR_NODES_PER_POLICY,
    };

    assert_eq!(MAX_CEDAR_BYTES, 4 * 1024 * 1024);
    assert_eq!(MAX_CONDITIONS_PER_POLICY, 64);
    assert_eq!(MAX_EXPR_NODES_PER_POLICY, 256);

    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "approval-remediation-check"

[execution]
isolation = "L1"

[filesystem]
workspace_write = ["./out"]

[approvals]
require_on_write = true
"#,
    )
    .expect("compile policy");

    let exp = evaluate_action_explained(
        &policy,
        &ActionRequest::FsWrite {
            path: "./out/report.txt".into(),
        },
        None,
    );
    assert!(matches!(exp.decision, Decision::RequireApproval { .. }));
    let rem = exp.remediation.expect("approval remediation present");
    assert!(rem.contains("wardline approve list"));
    assert!(rem.contains("wardline approve grant --ticket <ticket-id>"));
    assert!(!rem.contains("wardline approval "));

    // Verify Cedar public API rejects oversized chains and unwraps wrappers end-to-end.
    let eval = CedarEvaluator::from_cedar_str(
        r#"
permit(principal, action == Wardline::Action::"proc_exec", resource);
forbid(principal, action == Wardline::Action::"proc_exec", resource in Wardline::Executable::"curl");
"#,
    )
    .expect("parse cedar");
    assert!(matches!(
        eval.evaluate(
            &ActionRequest::ProcessExec {
                executable: "env".into(),
                args: vec!["/usr/bin/curl".into(), "https://example.com".into()],
            },
            &AbacContext::default(),
        ),
        Decision::Deny { .. }
    ));
}
