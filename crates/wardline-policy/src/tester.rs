#![forbid(unsafe_code)]

//! Declarative policy unit-test suite parser and runner (`wardline policy test`).
//!
//! Evaluates TOML-defined test cases (`exec`, `fs_read`, `fs_write`, `http`) directly
//! against Wardline's real policy evaluator (including `argv_shield`, `[operator_forbid]`,
//! `[approvals]`, and `[session.*]` phase overrides) so policy authors can verify security
//! invariants deterministically in CI.

use std::borrow::Cow;
use std::fmt::Write as _;

use serde::{Deserialize, Deserializer, Serialize};
use wardline_core::binary::{BinaryArch, BinaryFormat, BinaryInfo};
use wardline_core::pe::PeClass;
use wardline_core::{ActionRequest, Decision, NetMethod, TargetArch, TargetOs};

use crate::eval::{evaluate_action_explained, ExecContext};
use crate::manifest::CompiledPolicy;
use crate::sessions::SessionPhase;
use crate::PolicyError;

/// Maximum raw byte length accepted by [`parse_test_suite_toml`].
pub const MAX_SUITE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of `[[case]]` entries accepted in a single policy test suite.
pub const MAX_TEST_CASES: usize = 10_000;
/// Maximum number of argv entries accepted per `exec` test case.
pub const MAX_ARGS_PER_CASE: usize = 256;

/// Expected policy evaluation outcome for a declarative unit-test case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedDecision {
    Allow,
    Deny,
    #[serde(alias = "require_approval")]
    ApprovalRequired,
}

impl ExpectedDecision {
    /// Returns the canonical snake_case label matching serialized output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::ApprovalRequired => "approval_required",
        }
    }
}

/// Action kind exercised by a declarative [`PolicyTestCase`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestCaseKind {
    Exec,
    FsRead,
    FsWrite,
    Http,
}

fn deserialize_opt_net_method<'de, D>(deserializer: D) -> Result<Option<NetMethod>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(raw) => raw
            .parse::<NetMethod>()
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

/// Single declarative policy test case parsed from `[[case]]` TOML entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTestCase {
    pub name: String,
    pub kind: TestCaseKind,
    pub expected: ExpectedDecision,
    #[serde(default)]
    pub executable: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_net_method")]
    pub method: Option<NetMethod>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub session_phase: Option<SessionPhase>,
    #[serde(default)]
    pub expected_rule_id: Option<String>,
    #[serde(default)]
    pub expected_reason_contains: Option<String>,
}

/// Declarative collection of policy test cases parsed from a TOML suite file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTestSuite {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "case", default)]
    pub cases: Vec<PolicyTestCase>,
}

/// Execution outcome for an individual [`PolicyTestCase`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyTestCaseResult {
    pub name: String,
    pub passed: bool,
    pub expected: ExpectedDecision,
    pub actual: String,
    pub rule_id: Option<String>,
    pub reason: String,
    pub failure_detail: Option<String>,
}

/// Aggregate report produced by [`run_policy_test_suite`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyTestReport {
    pub policy_name: String,
    pub suite_name: Option<String>,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub results: Vec<PolicyTestCaseResult>,
}

impl PolicyTestReport {
    /// Returns `true` when at least one test case ran and every case passed.
    pub fn all_passed(&self) -> bool {
        self.total > 0 && self.failed == 0 && self.passed == self.total
    }

    /// Renders a human-readable summary of all test case outcomes and failure diagnostics.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        match &self.suite_name {
            Some(suite) => {
                let _ = writeln!(
                    out,
                    "Policy Test Report: policy='{}' suite='{suite}'",
                    self.policy_name
                );
            }
            None => {
                let _ = writeln!(out, "Policy Test Report: policy='{}'", self.policy_name);
            }
        }
        let status = if self.all_passed() { "PASS" } else { "FAIL" };
        let _ = writeln!(
            out,
            "  result={status} total={} passed={} failed={}",
            self.total, self.passed, self.failed
        );
        for res in &self.results {
            let tag = if res.passed { "PASS" } else { "FAIL" };
            let rule = res.rule_id.as_deref().unwrap_or("none");
            let _ = writeln!(
                out,
                "  [{tag}] {} (expected={}, actual={}, rule={rule})",
                res.name,
                res.expected.as_str(),
                res.actual
            );
            if let Some(detail) = res.failure_detail.as_deref() {
                let _ = writeln!(out, "         detail: {detail}");
                let _ = writeln!(out, "         reason: {}", res.reason);
            }
        }
        out
    }
}

fn build_action_request(case: &PolicyTestCase) -> Result<ActionRequest, String> {
    if case.args.len() > MAX_ARGS_PER_CASE {
        return Err(format!(
            "case has {} args, exceeding maximum allowed {}",
            case.args.len(),
            MAX_ARGS_PER_CASE
        ));
    }
    if let Some(rule_id) = case.expected_rule_id.as_deref() {
        if rule_id.trim().is_empty() {
            return Err("'expected_rule_id' must not be empty or whitespace".to_string());
        }
    }
    if let Some(needle) = case.expected_reason_contains.as_deref() {
        if needle.trim().is_empty() {
            return Err("'expected_reason_contains' must not be empty or whitespace".to_string());
        }
    }

    match case.kind {
        TestCaseKind::Exec => {
            if case.path.is_some() || case.method.is_some() || case.url.is_some() {
                return Err(
                    "case of kind 'exec' must not set extraneous 'path', 'method', or 'url' fields"
                        .to_string(),
                );
            }
            match case.executable.as_deref() {
                Some(exe) if !exe.trim().is_empty() => Ok(ActionRequest::ProcessExec {
                    executable: exe.to_string(),
                    args: case.args.clone(),
                }),
                _ => Err("case of kind 'exec' requires a non-empty 'executable'".to_string()),
            }
        }
        TestCaseKind::FsRead => {
            if case.executable.is_some()
                || !case.args.is_empty()
                || case.method.is_some()
                || case.url.is_some()
            {
                return Err(
                    "case of kind 'fs_read' must not set extraneous 'executable', 'args', 'method', or 'url' fields"
                        .to_string(),
                );
            }
            match case.path.as_deref() {
                Some(path) if !path.trim().is_empty() => Ok(ActionRequest::FsRead {
                    path: path.to_string(),
                }),
                _ => Err("case of kind 'fs_read' requires a non-empty 'path'".to_string()),
            }
        }
        TestCaseKind::FsWrite => {
            if case.executable.is_some()
                || !case.args.is_empty()
                || case.method.is_some()
                || case.url.is_some()
            {
                return Err(
                    "case of kind 'fs_write' must not set extraneous 'executable', 'args', 'method', or 'url' fields"
                        .to_string(),
                );
            }
            match case.path.as_deref() {
                Some(path) if !path.trim().is_empty() => Ok(ActionRequest::FsWrite {
                    path: path.to_string(),
                }),
                _ => Err("case of kind 'fs_write' requires a non-empty 'path'".to_string()),
            }
        }
        TestCaseKind::Http => {
            if case.executable.is_some() || !case.args.is_empty() || case.path.is_some() {
                return Err(
                    "case of kind 'http' must not set extraneous 'executable', 'args', or 'path' fields"
                        .to_string(),
                );
            }
            let Some(method) = case.method else {
                return Err("case of kind 'http' requires 'method'".to_string());
            };
            match case.url.as_deref() {
                Some(url) if !url.trim().is_empty() => Ok(ActionRequest::NetworkRequest {
                    method,
                    url: url.to_string(),
                    grant_id: None,
                }),
                _ => Err("case of kind 'http' requires a non-empty 'url'".to_string()),
            }
        }
    }
}

/// Parses and validates a declarative TOML policy test suite fail-closed.
///
/// Rejects oversized suites, unknown fields, empty suites, excessive case/arg counts,
/// empty assertion matchers, extraneous cross-kind fields, unnamed test cases, and any
/// case missing the required fields for its [`TestCaseKind`].
pub fn parse_test_suite_toml(src: &str) -> Result<PolicyTestSuite, PolicyError> {
    if src.len() > MAX_SUITE_BYTES {
        return Err(PolicyError::Validation(format!(
            "policy test suite size {} bytes exceeds maximum allowed {} bytes",
            src.len(),
            MAX_SUITE_BYTES
        )));
    }
    let suite: PolicyTestSuite = toml::from_str(src)?;
    if suite.cases.is_empty() {
        return Err(PolicyError::Validation(
            "policy test suite must declare at least one [[case]]".into(),
        ));
    }
    if suite.cases.len() > MAX_TEST_CASES {
        return Err(PolicyError::Validation(format!(
            "policy test suite declares {} cases, exceeding maximum allowed {}",
            suite.cases.len(),
            MAX_TEST_CASES
        )));
    }
    for (idx, case) in suite.cases.iter().enumerate() {
        let case_num = idx + 1;
        if case.name.trim().is_empty() {
            return Err(PolicyError::Validation(format!(
                "test case #{case_num} must have a non-empty 'name'"
            )));
        }
        if let Err(err) = build_action_request(case) {
            return Err(PolicyError::Validation(format!(
                "test case #{case_num} ('{}'): {err}",
                case.name
            )));
        }
    }
    Ok(suite)
}

fn native_exec_context() -> ExecContext {
    let host_os = TargetOs::host();
    let host_arch = TargetArch::host();
    let (format, pe_class) = match host_os {
        TargetOs::Windows => {
            let pe = match host_arch {
                TargetArch::Arm64 => PeClass::Arm64,
                TargetArch::X64 => PeClass::Amd64,
            };
            (BinaryFormat::Pe, pe)
        }
        TargetOs::MacOs => (BinaryFormat::MachO, PeClass::NotPe),
        TargetOs::Linux | TargetOs::FreeBsd | TargetOs::Other => {
            (BinaryFormat::Elf, PeClass::NotPe)
        }
    };
    let bin_arch = match host_arch {
        TargetArch::Arm64 => BinaryArch::Arm64,
        TargetArch::X64 => BinaryArch::X64,
    };
    ExecContext {
        host_os,
        host_arch,
        pe_class,
        binary_info: Some(BinaryInfo {
            format,
            arches: vec![bin_arch],
            is_64bit: true,
            has_pie_or_aslr: true,
            has_nx_stack: true,
            has_cfg_or_relro: true,
            has_bti: false,
            has_pac: false,
            has_cet_ibt: false,
            has_cet_shstk: false,
        }),
    }
}

fn run_single_case(
    policy: &CompiledPolicy,
    case: &PolicyTestCase,
    exec_ctx: &ExecContext,
) -> PolicyTestCaseResult {
    let action = match build_action_request(case) {
        Ok(req) => req,
        Err(err) => {
            return PolicyTestCaseResult {
                name: case.name.clone(),
                passed: false,
                expected: case.expected,
                actual: "invalid_case".to_string(),
                rule_id: None,
                reason: err.clone(),
                failure_detail: Some(err),
            };
        }
    };

    let effective_policy: Cow<'_, CompiledPolicy> = match case.session_phase {
        Some(phase) => Cow::Owned(policy.with_session_phase(phase)),
        None => Cow::Borrowed(policy),
    };

    let ctx_opt = matches!(case.kind, TestCaseKind::Exec).then(|| exec_ctx.clone());
    let explanation = evaluate_action_explained(effective_policy.as_ref(), &action, ctx_opt);

    let (actual_kind, actual_str, reason) = match &explanation.decision {
        Decision::Allow => (
            ExpectedDecision::Allow,
            ExpectedDecision::Allow.as_str().to_string(),
            format!("allowed by rule {}", explanation.matched_rule),
        ),
        Decision::Deny { reason } => (
            ExpectedDecision::Deny,
            ExpectedDecision::Deny.as_str().to_string(),
            reason.clone(),
        ),
        Decision::RequireApproval { reason, .. } => (
            ExpectedDecision::ApprovalRequired,
            ExpectedDecision::ApprovalRequired.as_str().to_string(),
            reason.clone(),
        ),
    };

    let mut failures = Vec::new();
    if actual_kind != case.expected {
        failures.push(format!(
            "expected decision '{}', got '{actual_str}'",
            case.expected.as_str()
        ));
    }
    if let Some(exp_rule) = case.expected_rule_id.as_deref() {
        if explanation.matched_rule != exp_rule {
            failures.push(format!(
                "expected rule_id '{exp_rule}', got '{}'",
                explanation.matched_rule
            ));
        }
    }
    if let Some(needle) = case.expected_reason_contains.as_deref() {
        if !reason.to_lowercase().contains(&needle.to_lowercase()) {
            failures.push(format!(
                "expected reason to contain '{needle}', got '{reason}'"
            ));
        }
    }

    let failure_detail = if failures.is_empty() {
        None
    } else {
        Some(failures.join("; "))
    };

    PolicyTestCaseResult {
        name: case.name.clone(),
        passed: failure_detail.is_none(),
        expected: case.expected,
        actual: actual_str,
        rule_id: Some(explanation.matched_rule),
        reason,
        failure_detail,
    }
}

/// Evaluates every case in `suite` against `policy` using the real Wardline policy engine
/// (including `argv_shield` for `Exec` and session phase overrides when specified).
pub fn run_policy_test_suite(policy: &CompiledPolicy, suite: &PolicyTestSuite) -> PolicyTestReport {
    let exec_ctx = native_exec_context();
    let mut results = Vec::with_capacity(suite.cases.len());
    let mut passed = 0usize;
    let mut failed = 0usize;

    for case in &suite.cases {
        let res = run_single_case(policy, case, &exec_ctx);
        if res.passed {
            passed += 1;
        } else {
            failed += 1;
        }
        results.push(res);
    }

    PolicyTestReport {
        policy_name: policy.manifest.name.clone(),
        suite_name: suite.name.clone(),
        total: results.len(),
        passed,
        failed,
        results,
    }
}
