#![no_main]
#![forbid(unsafe_code)]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use wardline_core::{ActionRequest, NetMethod};
use wardline_policy::{
    evaluate_action, generate_starter_policy, parse_test_suite_toml, run_policy_test_suite,
    validate_toml_against_schema, CompiledPolicy,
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
        let compiled = CompiledPolicy::from_toml_str(raw);
        let schema_compiled = validate_toml_against_schema(raw);

        if let Ok(policy) = compiled.or(schema_compiled) {
            let actions = [
                ActionRequest::FsRead {
                    path: "./README.md".to_string(),
                },
                ActionRequest::FsWrite {
                    path: "./out/report.txt".to_string(),
                },
                ActionRequest::FsDelete {
                    path: "/etc/shadow".to_string(),
                },
                ActionRequest::ProcessExec {
                    executable: "git".to_string(),
                    args: vec!["status".to_string()],
                },
                ActionRequest::NetworkRequest {
                    method: NetMethod::Get,
                    url: "https://api.github.com/repos/org/repo".to_string(),
                    grant_id: None,
                },
            ];
            for action in &actions {
                let _ = evaluate_action(&policy, action, None);
            }
        }

        if let Ok(suite) = parse_test_suite_toml(raw) {
            if suite.cases.len() <= 64 {
                let report = run_policy_test_suite(starter_strict_policy(), &suite);
                assert_eq!(report.results.len(), suite.cases.len());
            }
        }
    }
});
