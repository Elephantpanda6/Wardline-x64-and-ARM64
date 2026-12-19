#![forbid(unsafe_code)]

pub mod anomaly;
pub mod argv_shield;
pub mod cedar;
pub mod diff;
pub mod eval;
pub mod explain;
pub mod manifest;
pub mod replay;
pub mod schema;
pub mod sessions;
pub mod tester;

pub use anomaly::{
    AnomalyAction, AnomalyTripReason, BehavioralConfig, BehavioralGuard, BehavioralStatus,
    MAX_EVENTS,
};
pub use argv_shield::{
    bin_matches, inspect_argv, method_is_token, normalize_bin_stem, request_target_is_clean,
    unwrap_command, UnwrappedCommand,
};
pub use cedar::{AbacContext, CedarEvaluator, MAX_CEDAR_POLICIES};
pub use diff::{check_operator_forbid_monotonic, diff_policies, PolicyDiff};
pub use eval::{evaluate_action, evaluate_action_explained, ExecContext};
pub use explain::{remediation_for_rule, render_policy_summary, PolicyExplanation, KNOWN_RULE_IDS};
pub use manifest::{
    ApprovalConfig, ApprovalRule, ArchitectureConfig, AuditConfig, CompiledPolicy,
    CredentialsConfig, DestinationAlias, DestinationRule, EgressMode, ExecutionConfig,
    FilesystemConfig, NetworkConfig, OperatorForbidConfig, PolicyManifest, ProvenancePolicyConfig,
    WorkspaceMode,
};
pub use replay::{
    diff_policies_with_cedar, replay_records, semantic_diff_policies, ChangeKind, PolicyChange,
    PolicyDiff as SemanticPolicyDiff, ReplayAction, ReplayDelta, ReplayOutcomeKind, ReplayRecord,
    ReplayReport,
};
pub use schema::{
    generate_policy_schema_json, generate_starter_policy, validate_toml_against_schema,
};
pub use sessions::{SessionConfig, SessionPhase, SessionPhaseConfig, SessionState};
pub use tester::{
    parse_test_suite_toml, run_policy_test_suite, ExpectedDecision, PolicyTestCase,
    PolicyTestCaseResult, PolicyTestReport, PolicyTestSuite, TestCaseKind,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to parse TOML manifest: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("unsupported manifest version {0} (expected 1)")]
    UnsupportedVersion(u32),
    #[error("invalid policy configuration: {0}")]
    Validation(String),
}
