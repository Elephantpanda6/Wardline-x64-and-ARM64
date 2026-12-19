#![no_main]
#![forbid(unsafe_code)]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use wardline_core::{ActionRequest, Decision, NetMethod};
use wardline_policy::{
    generate_starter_policy, parse_test_suite_toml, run_policy_test_suite, AbacContext,
    CedarEvaluator, CompiledPolicy, MAX_CEDAR_POLICIES,
};

fn starter_strict_policy() -> &'static CompiledPolicy {
    static POLICY: OnceLock<CompiledPolicy> = OnceLock::new();
    POLICY.get_or_init(|| {
        let toml_src = generate_starter_policy("strict").expect("strict starter policy");
        CompiledPolicy::from_toml_str(&toml_src).expect("compile strict starter policy")
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        let actions = [
            ActionRequest::FsRead {
                path: "./src/main.rs".to_string(),
            },
            ActionRequest::FsWrite {
                path: "./out/artifact.txt".to_string(),
            },
            ActionRequest::FsDelete {
                path: "/etc/shadow".to_string(),
            },
            ActionRequest::ProcessExec {
                executable: "git".to_string(),
                args: vec!["status".to_string()],
            },
            ActionRequest::NetworkRequest {
                method: NetMethod::Post,
                url: "https://api.github.com/repos/org/repo/issues".to_string(),
                grant_id: Some("gh_token".to_string()),
            },
        ];

        let clean_ctx = AbacContext {
            principal: "agent".to_string(),
            session_phase: "run".to_string(),
            isolation_tier: "L1".to_string(),
            tainted: false,
            host_os: "linux".to_string(),
            host_arch: "x86_64".to_string(),
        };
        let tainted_ctx = AbacContext {
            tainted: true,
            ..clean_ctx.clone()
        };

        // 1. Fuzz raw Cedar policy parser + ABAC evaluator + determinism.
        if let Ok(eval) = CedarEvaluator::from_cedar_str(raw) {
            assert!(
                eval.policy_count() <= MAX_CEDAR_POLICIES,
                "CedarEvaluator exceeded MAX_CEDAR_POLICIES"
            );
            for action in &actions {
                let d1 = eval.evaluate(action, &clean_ctx);
                let d2 = eval.evaluate(action, &clean_ctx);
                assert_eq!(d1, d2, "CedarEvaluator::evaluate must be deterministic");

                let t1 = eval.evaluate(action, &tainted_ctx);
                let t2 = eval.evaluate(action, &tainted_ctx);
                assert_eq!(t1, t2, "CedarEvaluator::evaluate must be deterministic");
            }
        }

        // 2. Structure-aware forbid-overrides-permit check with fuzzed principal/resource strings.
        let safe_id: String = raw
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/' | '.'))
            .take(32)
            .collect();
        if !safe_id.is_empty() {
            let structured = format!(
                "permit(principal == Agent::\"{safe_id}\", action, resource);\n\
                 forbid(principal, action, resource) when {{ context.tainted == true }};\n"
            );
            if let Ok(eval) = CedarEvaluator::from_cedar_str(&structured) {
                let ctx_tainted = AbacContext {
                    principal: safe_id,
                    tainted: true,
                    ..clean_ctx.clone()
                };
                for action in &actions {
                    assert!(
                        matches!(eval.evaluate(action, &ctx_tainted), Decision::Deny { .. }),
                        "Cedar forbid must always override permit when tainted"
                    );
                }
            }
        }

        // 3. Fuzz declarative policy test suite parser + bounded runner.
        if let Ok(suite) = parse_test_suite_toml(raw) {
            if suite.cases.len() <= 64 {
                let report = run_policy_test_suite(starter_strict_policy(), &suite);
                assert_eq!(report.results.len(), suite.cases.len());
            }
        }
    }
});
