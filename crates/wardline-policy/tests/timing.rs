#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::Instant;

use wardline_core::pe::PeClass;
use wardline_core::{ActionRequest, NetMethod, TargetArch, TargetOs};
use wardline_policy::cedar::{AbacContext, CedarEvaluator};
use wardline_policy::eval::{evaluate_action_explained, ExecContext};
use wardline_policy::manifest::CompiledPolicy;

#[test]
fn policy_eval_latency_percentiles_10k() {
    #[cfg(windows)]
    let (read_root, write_root, denied_root, read_path, write_path, exec_path) = (
        r"C:\\work\\repo",
        r"C:\\work\\repo\\out",
        r"C:\\work\\repo\\.wardline",
        r"C:\work\repo\src\lib.rs",
        r"C:\work\repo\out\artifact.json",
        r"C:\Tools\cargo.exe",
    );
    #[cfg(unix)]
    let (read_root, write_root, denied_root, read_path, write_path, exec_path) = (
        "/work/repo",
        "/work/repo/out",
        "/work/repo/.wardline",
        "/work/repo/src/lib.rs",
        "/work/repo/out/artifact.json",
        "/usr/bin/cargo",
    );

    let policy_toml = format!(
        r#"
version = 1
name = "timing-bench-v1"

[operator_forbid]
binaries = ["curl", "wget", "nc", "socat"]
hosts = ["169.254.169.254", "metadata.google.internal", "*.evil.example"]
paths = ["{denied_root}"]

[execution]
isolation = "L1"
deny_scripts = true
deny_lolbins = true
allow_binaries = ["cargo", "rustc", "git"]
allow_inline_shell = false

[filesystem]
workspace_read = ["{read_root}"]
workspace_write = ["{write_root}"]
denied_prefixes = ["{denied_root}"]

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://crates.io/api/v1/**"]
connect_timeout_ms = 5000
max_timeout_ms = 15000

[[network.destinations]]
alias = "github_ro"
host = "api.github.com"
methods = ["GET"]
paths = ["/repos/**"]
bind_grant = "gh_ro"
max_bytes_total = 1048576
max_requests = 100
trusted_source = true

[[network.destinations]]
alias = "github_wild"
host = "*.github.com"
methods = ["GET"]
paths = ["/releases/**"]
bind_grant = "gh_ro"
max_bytes_total = 2097152
max_requests = 50

[credentials]
allowed_grants = ["gh_ro"]

[approvals]
require_on_write = false
require_on_network_post = true
"#
    );

    let policy = CompiledPolicy::from_toml_str(&policy_toml).expect("compile benchmark policy");

    let cedar_src = format!(
        r#"
permit(
    principal == Wardline::Principal::"agent",
    action == Wardline::Action::"fs_read",
    resource in Wardline::Path::"{read_root}"
) when {{ !context.tainted }};

permit(
    principal == Wardline::Principal::"agent",
    action == Wardline::Action::"fs_write",
    resource in Wardline::Path::"{write_root}"
) when {{ !context.tainted && context.session_phase == "run" }};

permit(
    principal == Wardline::Principal::"agent",
    action == Wardline::Action::"proc_exec",
    resource
) when {{ context.isolation_tier == "L1" }};

permit(
    principal == Wardline::Principal::"agent",
    action == Wardline::Action::"net_fetch",
    resource in Wardline::Destination::"*.github.com"
);

forbid(
    principal,
    action,
    resource in Wardline::Path::"{denied_root}"
);
"#
    );
    let cedar = CedarEvaluator::from_cedar_str(&cedar_src).expect("compile Cedar rules");
    let abac_ctx = AbacContext::default();

    let host_arch = TargetArch::host();
    let native_pe_class = match host_arch {
        TargetArch::X64 => PeClass::Amd64,
        TargetArch::Arm64 => PeClass::Arm64,
    };
    let native_ctx = ExecContext {
        host_os: TargetOs::host(),
        host_arch,
        pe_class: native_pe_class,
        binary_info: None,
    };

    let workload: Vec<(ActionRequest, Option<ExecContext>)> = vec![
        (
            ActionRequest::FsRead {
                path: read_path.into(),
            },
            None,
        ),
        (
            ActionRequest::FsWrite {
                path: write_path.into(),
            },
            None,
        ),
        (
            ActionRequest::ProcessExec {
                executable: exec_path.into(),
                args: vec!["test".into(), "--workspace".into()],
            },
            Some(native_ctx.clone()),
        ),
        (
            ActionRequest::ProcessExec {
                executable: "timeout".into(),
                args: vec![
                    "-vk".into(),
                    "5".into(),
                    "10".into(),
                    "python3".into(),
                    "-uc".into(),
                    "import os".into(),
                ],
            },
            Some(native_ctx),
        ),
        (
            ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://api.github.com/repos/wardline/core/issues".into(),
                grant_id: Some("gh_ro".into()),
            },
            None,
        ),
        (
            ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://objects.github.com/releases/v1/pkg.tar.gz".into(),
                grant_id: Some("gh_ro".into()),
            },
            None,
        ),
    ];

    // Warmup caches and allocator before collecting percentile samples.
    for i in 0..200 {
        let (action, ctx) = &workload[i % workload.len()];
        let exp = evaluate_action_explained(&policy, action, ctx.clone());
        let cdec = cedar.evaluate(action, &abac_ctx);
        black_box((exp, cdec));
    }

    const SAMPLES: usize = 10_000;
    let mut samples_ns: Vec<u128> = Vec::with_capacity(SAMPLES);
    for i in 0..SAMPLES {
        let (action, ctx) = &workload[i % workload.len()];
        let ctx_cloned = ctx.clone();
        let t0 = Instant::now();
        let exp = evaluate_action_explained(&policy, action, ctx_cloned);
        let cdec = cedar.evaluate(action, &abac_ctx);
        let elapsed_ns = t0.elapsed().as_nanos();
        black_box((exp.decision, cdec));
        samples_ns.push(elapsed_ns);
    }

    samples_ns.sort_unstable();
    let p50_ns = samples_ns[(SAMPLES - 1) * 50 / 100];
    let p95_ns = samples_ns[(SAMPLES - 1) * 95 / 100];
    let p99_ns = samples_ns[(SAMPLES - 1) * 99 / 100];
    let max_ns = *samples_ns.last().expect("non-empty timing samples");

    let p50_us = p50_ns as f64 / 1_000.0;
    let p95_us = p95_ns as f64 / 1_000.0;
    let p99_us = p99_ns as f64 / 1_000.0;
    let max_us = max_ns as f64 / 1_000.0;

    let report = serde_json::json!({
        "benchmark": "policy_eval_latency_percentiles_10k",
        "samples": SAMPLES,
        "p50_us": p50_us,
        "p95_us": p95_us,
        "p99_us": p99_us,
        "max_us": max_us,
        "p50_ns": p50_ns as u64,
        "p95_ns": p95_ns as u64,
        "p99_ns": p99_ns as u64,
        "max_ns": max_ns as u64,
    });
    println!("{report}");

    let max_p99_us = if cfg!(debug_assertions) {
        2500.0
    } else {
        1000.0
    };
    assert!(
        p99_us < max_p99_us,
        "expected p99 < {max_p99_us:.0} us, got p99={p99_us:.2} us (p50={p50_us:.2}, p95={p95_us:.2}, max={max_us:.2})"
    );
}
