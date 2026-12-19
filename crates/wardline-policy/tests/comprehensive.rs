#![forbid(unsafe_code)]

use wardline_core::pe::PeClass;
use wardline_core::{ActionRequest, Decision, NetMethod, TargetArch, TargetOs};
use wardline_policy::argv_shield::{
    bin_matches, inspect_argv, method_is_token, normalize_bin_stem, request_target_is_clean,
    unwrap_command, UnwrappedCommand,
};
use wardline_policy::cedar::{AbacContext, CedarEvaluator, MAX_CEDAR_POLICIES};
use wardline_policy::diff::{check_operator_forbid_monotonic, diff_policies};
use wardline_policy::eval::{evaluate_action, evaluate_action_explained, ExecContext};
use wardline_policy::explain::{remediation_for_rule, render_policy_summary, KNOWN_RULE_IDS};
use wardline_policy::manifest::{CompiledPolicy, EgressMode, OperatorForbidConfig};
use wardline_policy::schema::{
    generate_policy_schema_json, generate_starter_policy, validate_toml_against_schema,
};
use wardline_policy::sessions::{SessionPhase, SessionState};

fn make_cmd(exe: &str, args: &[&str]) -> UnwrappedCommand {
    UnwrappedCommand {
        executable: exe.to_string(),
        args: args.iter().map(|s| (*s).to_string()).collect(),
        wrapper_chain: Vec::new(),
        wrapper_paths: Vec::new(),
    }
}

fn svec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn native_exec_ctx() -> ExecContext {
    ExecContext {
        host_os: TargetOs::Windows,
        host_arch: TargetArch::X64,
        pe_class: PeClass::Amd64,
        binary_info: None,
    }
}

// =========================================================================
// 1. argv_shield tests
// =========================================================================

#[test]
fn argv_shield_blocks_env_split_string_variants() {
    assert!(unwrap_command("env", &svec(&["-S", "sh -c id"])).is_err());
    assert!(unwrap_command("/usr/bin/env", &svec(&["--split-string", "id"])).is_err());
    assert!(unwrap_command("env", &svec(&["--split-string=sh -c id"])).is_err());
    assert!(unwrap_command("env", &svec(&["-iS", "sh -c id"])).is_err());
}

#[test]
fn argv_shield_unwraps_nested_wrapper_chain_and_blocks_inner_shell() {
    let u = unwrap_command(
        "env",
        &svec(&["FOO=1", "timeout", "5", "sudo", "sh", "-c", "id"]),
    )
    .expect("wrapper chain unwraps cleanly");
    assert_eq!(u.executable, "sh");
    assert_eq!(u.args, svec(&["-c", "id"]));
    assert_eq!(u.wrapper_chain, svec(&["env", "timeout", "sudo"]));
    assert!(inspect_argv(&u, false).is_err());
}

#[test]
fn argv_shield_blocks_sudo_and_doas_interactive_shell_flags() {
    assert!(unwrap_command("sudo", &svec(&["-s"])).is_err());
    assert!(unwrap_command("sudo", &svec(&["--shell"])).is_err());
    assert!(unwrap_command("sudo", &svec(&["-i"])).is_err());
    assert!(unwrap_command("doas", &svec(&["-s"])).is_err());
    let u = unwrap_command("sudo", &svec(&["-u", "nobody", "git", "status"])).expect("unwrap sudo");
    assert_eq!(u.executable, "git");
    assert_eq!(u.args, svec(&["status"]));
}

#[test]
fn argv_shield_unwraps_nice_nohup_stdbuf_and_busybox() {
    let u = unwrap_command(
        "nohup",
        &svec(&[
            "nice", "-n", "10", "stdbuf", "-o", "0", "busybox", "bash", "-c", "whoami",
        ]),
    )
    .expect("nested unwrap");
    assert_eq!(u.executable, "bash");
    assert_eq!(
        u.wrapper_chain,
        svec(&["nohup", "nice", "stdbuf", "busybox"])
    );
    assert!(inspect_argv(&u, false).is_err());
}

#[test]
fn argv_shield_blocks_cmd_and_powershell_inline_flags() {
    assert!(inspect_argv(&make_cmd("cmd.exe", &["/c", "whoami"]), false).is_err());
    assert!(inspect_argv(&make_cmd("cmd", &["/k", "dir"]), false).is_err());
    assert!(inspect_argv(
        &make_cmd("powershell.exe", &["-EncodedCommand", "SQBEAA=="]),
        false
    )
    .is_err());
    assert!(inspect_argv(&make_cmd("pwsh", &["-enc", "SQBEAA=="]), false).is_err());
    assert!(inspect_argv(
        &make_cmd("powershell", &["-Command", "Get-ChildItem"]),
        false
    )
    .is_err());
    assert!(inspect_argv(&make_cmd("pwsh", &["-File", "script.ps1"]), false).is_err());
}

#[test]
fn argv_shield_blocks_bash_sh_inline_and_positional_scripts() {
    assert!(inspect_argv(&make_cmd("/bin/bash", &["-c", "id"]), false).is_err());
    assert!(inspect_argv(&make_cmd("sh", &["-c", "id"]), false).is_err());
    assert!(inspect_argv(&make_cmd("bash", &["-ec", "id"]), false).is_err());
    assert!(inspect_argv(&make_cmd("bash", &["--rcfile", "/tmp/evil"]), false).is_err());
    assert!(inspect_argv(&make_cmd("bash", &["--init-file=/tmp/evil"]), false).is_err());
    // Positional script blocked when allow_inline_shell = false, permitted when true.
    assert!(inspect_argv(&make_cmd("sh", &["script.sh"]), false).is_err());
    assert!(inspect_argv(&make_cmd("sh", &["--", "script.sh"]), false).is_err());
    assert!(inspect_argv(&make_cmd("sh", &["script.sh"]), true).is_ok());
    assert!(inspect_argv(&make_cmd("bash", &["-c", "echo ok"]), true).is_ok());
}

#[test]
fn argv_shield_blocks_node_inline_and_print_flags() {
    assert!(inspect_argv(&make_cmd("node", &["-e", "1+1"]), false).is_err());
    assert!(inspect_argv(&make_cmd("node", &["-P", "process.env"]), false).is_err());
    assert!(inspect_argv(&make_cmd("node", &["-p", "1+1"]), false).is_err());
    assert!(inspect_argv(&make_cmd("node", &["--eval=1+1"]), false).is_err());
    assert!(inspect_argv(&make_cmd("node", &["--print", "1+1"]), false).is_err());
    assert!(inspect_argv(&make_cmd("node", &["--input-type=module"]), false).is_err());
    assert!(inspect_argv(&make_cmd("node", &["app.js"]), false).is_ok());
}

#[test]
fn argv_shield_blocks_python_perl_ruby_deno_bun_and_awk() {
    assert!(inspect_argv(&make_cmd("python3", &["-c", "import os"]), false).is_err());
    assert!(inspect_argv(&make_cmd("python3.12", &["-m", "http.server"]), false).is_err());
    assert!(inspect_argv(&make_cmd("python", &["-uc", "print(1)"]), false).is_err());
    assert!(inspect_argv(&make_cmd("python3", &["script.py"]), false).is_ok());

    assert!(inspect_argv(&make_cmd("perl", &["-e", "system('id')"]), false).is_err());
    assert!(inspect_argv(&make_cmd("perl", &["-E", "say 1"]), false).is_err());
    assert!(inspect_argv(&make_cmd("ruby", &["-e", "puts 1"]), false).is_err());
    assert!(inspect_argv(&make_cmd("ruby", &["-r", "open-uri", "a.rb"]), false).is_err());
    assert!(inspect_argv(&make_cmd("deno", &["eval", "console.log(1)"]), false).is_err());
    assert!(inspect_argv(&make_cmd("bun", &["eval", "1+1"]), false).is_err());
    assert!(inspect_argv(&make_cmd("awk", &["{print}"]), true).is_err());
    assert!(inspect_argv(&make_cmd("gawk", &["BEGIN{system(\"id\")}"]), true).is_err());
}

#[test]
fn argv_shield_request_target_is_clean_and_method_is_token() {
    assert!(request_target_is_clean(
        "/v1/repos/acme/app?page=2&limit=50"
    ));
    assert!(request_target_is_clean("/"));
    assert!(request_target_is_clean("?query=1"));

    for dirty in [
        "",
        "relative/no-slash",
        "/a\r\nX-Evil: 1",
        "/a\nb",
        "/a b",
        "/a\tb",
        "/a\x00b",
        "/a\x1fb",
        "/a\x7fb",
        "/a/../b",
        "/a/./b",
        "/a\\b",
        "/a#frag",
        "/a\"b",
        "/a<script>",
        "/a/%2e%2e/b",
        "/a/%2F/b",
        "/a/%5c/b",
        "/a/%0d%0a",
        "/a/%00",
    ] {
        assert!(
            !request_target_is_clean(dirty),
            "expected dirty target '{dirty:?}' to be rejected"
        );
    }

    assert!(method_is_token("GET"));
    assert!(method_is_token("CUSTOM-METHOD_1"));
    assert!(!method_is_token(""));
    assert!(!method_is_token("GET / HTTP/1.1"));
    assert!(!method_is_token("POST\r\n"));
}

#[test]
fn argv_shield_bin_matches_and_normalize_stem() {
    assert_eq!(normalize_bin_stem(r"C:\Tools\Python3.EXE"), "python3");
    assert_eq!(normalize_bin_stem("/usr/local/bin/cargo"), "cargo");
    assert!(bin_matches("python3.12", "python"));
    assert!(bin_matches("python-3.11", "python"));
    assert!(!bin_matches("pythonista", "python"));
    assert!(!bin_matches("shred", "sh"));
    assert!(!bin_matches("", "sh"));
}

// =========================================================================
// 2. Policy evaluation (eval) tests
// =========================================================================

#[test]
fn eval_ro_over_rw_specificity_more_specific_ro_beats_broader_rw() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "ro-over-rw"

[execution]
isolation = "L1"

[filesystem]
workspace_write = ["C:\\work\\repo"]
workspace_read = ["C:\\work\\repo\\readonly"]

[approvals]
require_on_write = false
"#,
    )
    .expect("compile policy");

    // Writing to broader RW succeeds.
    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::FsWrite {
                path: r"C:\work\repo\src\main.rs".into(),
            },
            None
        ),
        Decision::Allow
    );

    // Writing inside more-specific RO subpath is denied by RO precedence.
    let exp = evaluate_action_explained(
        &policy,
        &ActionRequest::FsWrite {
            path: r"C:\work\repo\readonly\locked.toml".into(),
        },
        None,
    );
    assert!(matches!(exp.decision, Decision::Deny { .. }));
    assert_eq!(exp.matched_rule, "filesystem.ro_precedence_deny");

    // Reading inside RO subpath still allowed.
    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::FsRead {
                path: r"C:\work\repo\readonly\locked.toml".into(),
            },
            None
        ),
        Decision::Allow
    );
}

#[test]
fn eval_more_specific_rw_beats_broader_ro() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "rw-over-ro"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["C:\\work\\repo"]
workspace_write = ["C:\\work\\repo\\out\\artifacts"]

[approvals]
require_on_write = false
"#,
    )
    .expect("compile policy");

    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::FsWrite {
                path: r"C:\work\repo\out\artifacts\result.json".into(),
            },
            None
        ),
        Decision::Allow
    );
    assert!(matches!(
        evaluate_action(
            &policy,
            &ActionRequest::FsWrite {
                path: r"C:\work\repo\src\main.rs".into(),
            },
            None
        ),
        Decision::Deny { .. }
    ));
}

#[test]
fn eval_denied_prefixes_beats_workspace_read_and_write() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "denied-prefix-wins"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["C:\\work\\repo"]
workspace_write = ["C:\\work\\repo"]
denied_prefixes = ["C:\\work\\repo\\.wardline", "C:\\work\\repo\\.git\\hooks"]

[approvals]
require_on_write = false
"#,
    )
    .expect("compile policy");

    assert!(matches!(
        evaluate_action(
            &policy,
            &ActionRequest::FsRead {
                path: r"C:\work\repo\.wardline\vault.db".into(),
            },
            None
        ),
        Decision::Deny { .. }
    ));
    let exp = evaluate_action_explained(
        &policy,
        &ActionRequest::FsWrite {
            path: r"C:\work\repo\.git\hooks\pre-commit".into(),
        },
        None,
    );
    assert!(matches!(exp.decision, Decision::Deny { .. }));
    assert_eq!(exp.matched_rule, "filesystem.denied_prefixes");
}

#[test]
fn eval_operator_forbid_beats_all_allowlists_for_paths_binaries_and_hosts() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "operator-forbid-beats-all"

[operator_forbid]
binaries = ["git"]
hosts = ["*.forbidden.example", "exact.bad.example"]
paths = ["C:\\work\\repo\\secrets"]

[execution]
isolation = "L1"
allow_binaries = ["git", "cargo"]

[filesystem]
workspace_read = ["C:\\work\\repo"]
workspace_write = ["C:\\work\\repo\\secrets"]

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.forbidden.example/**", "https://exact.bad.example/**"]

[approvals]
require_on_write = false
require_on_network_post = false
"#,
    )
    .expect("compile policy");

    let p_exp = evaluate_action_explained(
        &policy,
        &ActionRequest::FsWrite {
            path: r"C:\work\repo\secrets\key.pem".into(),
        },
        None,
    );
    assert!(matches!(p_exp.decision, Decision::Deny { .. }));
    assert_eq!(p_exp.matched_rule, "operator_forbid.paths");

    let b_exp = evaluate_action_explained(
        &policy,
        &ActionRequest::ProcessExec {
            executable: "git".into(),
            args: svec(&["status"]),
        },
        Some(native_exec_ctx()),
    );
    assert!(matches!(b_exp.decision, Decision::Deny { .. }));
    assert_eq!(b_exp.matched_rule, "operator_forbid.binaries");

    // Wrapped operator_forbid binary is ALSO blocked after unwrapping!
    let b_wrap = evaluate_action_explained(
        &policy,
        &ActionRequest::ProcessExec {
            executable: "env".into(),
            args: svec(&["git", "status"]),
        },
        Some(native_exec_ctx()),
    );
    assert!(matches!(b_wrap.decision, Decision::Deny { .. }));
    assert_eq!(b_wrap.matched_rule, "operator_forbid.binaries");
    assert_eq!(b_wrap.unwrapped_executable.as_deref(), Some("git"));

    let h_exp = evaluate_action_explained(
        &policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Get,
            url: "https://api.forbidden.example/v1/data".into(),
            grant_id: None,
        },
        None,
    );
    assert!(matches!(h_exp.decision, Decision::Deny { .. }));
    assert_eq!(h_exp.matched_rule, "operator_forbid.hosts");
}

#[test]
fn eval_approvals_require_for_glob_matching_and_empty_filter_wildcards() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "approval-globs"

[execution]
isolation = "L1"
allow_binaries = ["cargo", "git"]

[filesystem]
workspace_write = ["C:\\work\\repo"]

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**"]

[approvals]
require_on_write = false
require_on_network_post = false

[[approvals.require_for]]
action = "fs_write"
paths = ["C:\\work\\repo\\**\\*.toml"]
reason = "manifest edit needs human review"

[[approvals.require_for]]
action = "exec"
binaries = ["git"]
reason = "git needs approval"

[[approvals.require_for]]
action = "http"
methods = []
hosts = ["api.github.com"]
paths = ["/repos/*/releases/**"]
reason = "release API requires approval"
"#,
    )
    .expect("compile policy");

    // Glob match triggers RequireApproval on Cargo.toml, not on main.rs.
    let fs_hit = evaluate_action_explained(
        &policy,
        &ActionRequest::FsWrite {
            path: r"C:\work\repo\crates\a\Cargo.toml".into(),
        },
        None,
    );
    assert!(matches!(fs_hit.decision, Decision::RequireApproval { .. }));
    assert_eq!(fs_hit.matched_rule, "approvals.require_for.fs_write");

    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::FsWrite {
                path: r"C:\work\repo\crates\a\main.rs".into(),
            },
            None
        ),
        Decision::Allow
    );

    // Exec require_for matches git, not cargo.
    let exec_hit = evaluate_action_explained(
        &policy,
        &ActionRequest::ProcessExec {
            executable: r"C:\Tools\git.exe".into(),
            args: svec(&["push"]),
        },
        Some(native_exec_ctx()),
    );
    assert!(matches!(
        exec_hit.decision,
        Decision::RequireApproval { .. }
    ));
    assert_eq!(exec_hit.matched_rule, "approvals.require_for.exec");

    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::ProcessExec {
                executable: r"C:\Tools\cargo.exe".into(),
                args: svec(&["test"]),
            },
            Some(native_exec_ctx())
        ),
        Decision::Allow
    );

    // Empty methods = wildcard matching GET and POST alike on matching path glob.
    let http_hit = evaluate_action_explained(
        &policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Get,
            url: "https://api.github.com/repos/wardline/releases/latest".into(),
            grant_id: None,
        },
        None,
    );
    assert!(matches!(
        http_hit.decision,
        Decision::RequireApproval { .. }
    ));
    assert_eq!(http_hit.matched_rule, "approvals.require_for.http");

    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://api.github.com/repos/wardline/issues".into(),
                grant_id: None,
            },
            None
        ),
        Decision::Allow
    );
}

#[test]
fn eval_empty_filter_approval_rule_acts_as_wildcard() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "wildcard-approval"

[execution]
isolation = "L1"
allow_binaries = ["cargo"]

[approvals]
require_on_write = false
require_on_network_post = false

[[approvals.require_for]]
action = "exec"
binaries = []
"#,
    )
    .expect("compile policy");

    let exp = evaluate_action_explained(
        &policy,
        &ActionRequest::ProcessExec {
            executable: "cargo".into(),
            args: svec(&["check"]),
        },
        Some(native_exec_ctx()),
    );
    assert!(matches!(exp.decision, Decision::RequireApproval { .. }));
}

#[test]
fn eval_destination_alias_enforces_methods_and_bind_grant() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "alias-policy"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"

[[network.destinations]]
alias = "github"
host = "api.github.com"
methods = ["GET"]
paths = ["/repos/**"]
bind_grant = "gh_ro"
trusted_source = true

[credentials]
allowed_grants = ["gh_ro", "other_grant"]

[approvals]
require_on_network_post = false
"#,
    )
    .expect("compile policy");

    assert!(policy.is_trusted_http_source("https://api.github.com/repos/a/b"));
    assert!(!policy.is_trusted_http_source("https://evil.example/repos/a/b"));

    // Allowed GET with bound grant succeeds.
    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://api.github.com/repos/org/repo".into(),
                grant_id: Some("gh_ro".into()),
            },
            None
        ),
        Decision::Allow
    );

    // POST rejected by alias methods.
    let m_exp = evaluate_action_explained(
        &policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Post,
            url: "https://api.github.com/repos/org/repo".into(),
            grant_id: Some("gh_ro".into()),
        },
        None,
    );
    assert!(matches!(m_exp.decision, Decision::Deny { .. }));
    assert_eq!(m_exp.matched_rule, "network.destinations.methods");

    // Wrong grant rejected by bind_grant.
    let g_exp = evaluate_action_explained(
        &policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Get,
            url: "https://api.github.com/repos/org/repo".into(),
            grant_id: Some("other_grant".into()),
        },
        None,
    );
    assert!(matches!(g_exp.decision, Decision::Deny { .. }));
    assert_eq!(g_exp.matched_rule, "network.destinations.bind_grant");
}

#[test]
fn eval_session_phase_transitions_are_monotonic_and_restrict_policy() {
    let mut state = SessionState::new(SessionPhase::Setup);
    assert_eq!(state.current(), SessionPhase::Setup);
    state
        .transition(SessionPhase::Setup)
        .expect("idempotent setup");
    state.advance_to_run().expect("setup -> run");
    assert_eq!(state.current(), SessionPhase::Run);
    state.advance_to_run().expect("idempotent run");
    assert!(state.transition(SessionPhase::Setup).is_err());
    assert_eq!(state.current(), SessionPhase::Run);

    let ci_toml = generate_starter_policy("ci").expect("ci profile");
    let base = CompiledPolicy::from_toml_str(&ci_toml).expect("compile ci");
    let setup_pol = base.with_session_phase(SessionPhase::Setup);
    let run_pol = base.with_session_phase(SessionPhase::Run);

    assert_eq!(
        setup_pol.manifest.network.egress_mode,
        EgressMode::ProxyOnly
    );
    assert_eq!(run_pol.manifest.network.egress_mode, EgressMode::Blocked);

    let crates_req = ActionRequest::NetworkRequest {
        method: NetMethod::Get,
        url: "https://crates.io/api/v1/crates/serde".into(),
        grant_id: None,
    };
    assert_eq!(
        evaluate_action(&setup_pol, &crates_req, None),
        Decision::Allow
    );
    assert!(matches!(
        evaluate_action(&run_pol, &crates_req, None),
        Decision::Deny { .. }
    ));
}

#[test]
fn eval_rejects_empty_executable_and_unallowlisted_binary() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "strict-bins"

[execution]
isolation = "L1"
allow_binaries = ["cargo"]
"#,
    )
    .expect("compile policy");

    assert!(matches!(
        evaluate_action(
            &policy,
            &ActionRequest::ProcessExec {
                executable: "   ".into(),
                args: vec![],
            },
            Some(native_exec_ctx())
        ),
        Decision::Deny { .. }
    ));

    let exp = evaluate_action_explained(
        &policy,
        &ActionRequest::ProcessExec {
            executable: "rustc".into(),
            args: svec(&["--version"]),
        },
        Some(native_exec_ctx()),
    );
    assert!(matches!(exp.decision, Decision::Deny { .. }));
    assert_eq!(exp.matched_rule, "execution.allow_binaries");
}

#[test]
fn eval_network_blocked_mode_and_unlisted_grant_fail_closed() {
    let blocked = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "net-blocked"

[execution]
isolation = "L1"

[network]
egress_mode = "blocked"
allowed_destinations = ["https://example.com/**"]
"#,
    )
    .expect("compile");

    let exp = evaluate_action_explained(
        &blocked,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Get,
            url: "https://example.com/a".into(),
            grant_id: None,
        },
        None,
    );
    assert!(matches!(exp.decision, Decision::Deny { .. }));
    assert_eq!(exp.matched_rule, "network.egress_mode");
}

// =========================================================================
// 3. Cedar ABAC tests
// =========================================================================

#[test]
fn cedar_default_deny_when_no_permit_matches() {
    let eval = CedarEvaluator::from_cedar_str("").expect("empty cedar valid");
    assert_eq!(eval.policy_count(), 0);
    assert!(matches!(
        eval.evaluate(
            &ActionRequest::FsRead {
                path: "/workspace/a.txt".into(),
            },
            &AbacContext::default()
        ),
        Decision::Deny { .. }
    ));
}

#[test]
fn cedar_forbid_always_overrides_permit_regardless_of_order() {
    let src = r#"
permit(principal, action, resource);
forbid(
    principal == Wardline::Principal::"agent",
    action == Wardline::Action::"fs_write",
    resource
);
"#;
    let eval = CedarEvaluator::from_cedar_str(src).expect("parse cedar");
    let ctx = AbacContext::default();
    assert_eq!(
        eval.evaluate(
            &ActionRequest::FsRead {
                path: "/workspace/a.txt".into(),
            },
            &ctx
        ),
        Decision::Allow
    );
    assert!(matches!(
        eval.evaluate(
            &ActionRequest::FsWrite {
                path: "/workspace/a.txt".into(),
            },
            &ctx
        ),
        Decision::Deny { .. }
    ));
}

#[test]
fn cedar_typed_entity_uid_prevents_string_injection() {
    let src = r#"
permit(
    principal == Wardline::Principal::"agent",
    action == Wardline::Action::"fs_read",
    resource
);
forbid(
    principal,
    action == Wardline::Action::"fs_read",
    resource == Wardline::Path::"/ws/evil\" || true"
);
"#;
    let eval = CedarEvaluator::from_cedar_str(src).expect("parse cedar");
    let ctx = AbacContext::default();
    assert!(matches!(
        eval.evaluate(
            &ActionRequest::FsRead {
                path: "/ws/evil\" || true".into(),
            },
            &ctx
        ),
        Decision::Deny { .. }
    ));
    assert_eq!(
        eval.evaluate(
            &ActionRequest::FsRead {
                path: "/ws/ok.txt".into(),
            },
            &ctx
        ),
        Decision::Allow
    );
}

#[test]
fn cedar_in_prefix_host_and_hierarchy_matching() {
    let src = r#"
permit(
    principal,
    action == Wardline::Action::"fs_read",
    resource in Wardline::Path::"C:\\work\\repo"
);
permit(
    principal,
    action == Wardline::Action::"net_fetch",
    resource in Wardline::Destination::"*.github.com"
);
permit(
    principal in Wardline::Principal::"svc-",
    action == Wardline::Action::"proc_exec",
    resource in Wardline::Executable::"cargo"
);
"#;
    let eval = CedarEvaluator::from_cedar_str(src).expect("parse cedar");
    let ctx = AbacContext {
        principal: "svc-builder".into(),
        ..AbacContext::default()
    };

    assert_eq!(
        eval.evaluate(
            &ActionRequest::FsRead {
                path: r"C:\work\repo\src\lib.rs".into(),
            },
            &ctx
        ),
        Decision::Allow
    );
    assert!(matches!(
        eval.evaluate(
            &ActionRequest::FsRead {
                path: r"C:\work\repo2\secret.txt".into(),
            },
            &ctx
        ),
        Decision::Deny { .. }
    ));

    assert_eq!(
        eval.evaluate(
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://api.github.com/repos/a/b".into(),
                grant_id: None,
            },
            &ctx
        ),
        Decision::Allow
    );
    assert!(matches!(
        eval.evaluate(
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://evil.example/repos/a/b".into(),
                grant_id: None,
            },
            &ctx
        ),
        Decision::Deny { .. }
    ));

    assert_eq!(
        eval.evaluate(
            &ActionRequest::ProcessExec {
                executable: "cargo".into(),
                args: vec![],
            },
            &ctx
        ),
        Decision::Allow
    );
}

#[test]
fn cedar_when_and_unless_boolean_expressions_and_like_crossing_slashes() {
    let src = r#"
permit(
    principal,
    action == Wardline::Action::"fs_read",
    resource
) when {
    (!context.tainted && (context.isolation_tier == "L1" || context.isolation_tier == "L2"))
    && context.host_os != "unknown"
    && resource like "*/docs/*.md"
} unless {
    context.session_phase == "setup"
};
"#;
    let eval = CedarEvaluator::from_cedar_str(src).expect("parse cedar");
    let ctx = AbacContext::default();

    // `like` `*` crosses `/` segments.
    assert_eq!(
        eval.evaluate(
            &ActionRequest::FsRead {
                path: "/a/b/docs/sub/guide.md".into(),
            },
            &ctx
        ),
        Decision::Allow
    );
    // Does not match `like`.
    assert!(matches!(
        eval.evaluate(
            &ActionRequest::FsRead {
                path: "/a/b/src/main.rs".into(),
            },
            &ctx
        ),
        Decision::Deny { .. }
    ));
    // Tainted fails `!context.tainted`.
    let mut tainted_ctx = ctx.clone();
    tainted_ctx.tainted = true;
    assert!(matches!(
        eval.evaluate(
            &ActionRequest::FsRead {
                path: "/a/b/docs/guide.md".into(),
            },
            &tainted_ctx
        ),
        Decision::Deny { .. }
    ));
    // `unless` blocks setup phase.
    let mut setup_ctx = ctx;
    setup_ctx.session_phase = "setup".into();
    assert!(matches!(
        eval.evaluate(
            &ActionRequest::FsRead {
                path: "/a/b/docs/guide.md".into(),
            },
            &setup_ctx
        ),
        Decision::Deny { .. }
    ));
}

#[test]
fn cedar_enforces_max_policies_cap() {
    let mut src = String::new();
    for _ in 0..=MAX_CEDAR_POLICIES {
        src.push_str("permit(principal, action, resource);\n");
    }
    assert!(CedarEvaluator::from_cedar_str(&src).is_err());

    let mut exact = String::new();
    for _ in 0..MAX_CEDAR_POLICIES {
        exact.push_str("permit(principal, action, resource);\n");
    }
    let ok = CedarEvaluator::from_cedar_str(&exact).expect("exact MAX_CEDAR_POLICIES allowed");
    assert_eq!(ok.policy_count(), MAX_CEDAR_POLICIES);
}

#[test]
fn cedar_enforces_expression_nesting_depth_cap() {
    let bangs = "!".repeat(40);
    let deep_not =
        format!("permit(principal, action, resource) when {{ {bangs}context.tainted }};");
    assert!(CedarEvaluator::from_cedar_str(&deep_not).is_err());

    let open = "(".repeat(20);
    let close = ")".repeat(20);
    let deep_parens = format!("permit(principal, action, resource) when {{ {open}true{close} }};");
    assert!(CedarEvaluator::from_cedar_str(&deep_parens).is_err());
}

#[test]
fn cedar_parse_errors_and_runtime_type_errors_fail_closed() {
    // Syntax / unknown attribute / bad escape / missing semicolon all fail parse.
    assert!(CedarEvaluator::from_cedar_str("allow(principal, action, resource);").is_err());
    assert!(CedarEvaluator::from_cedar_str(
        "permit(principal, action, resource) when { context.nonexistent == \"x\" };"
    )
    .is_err());
    assert!(CedarEvaluator::from_cedar_str(
        "permit(principal, action, resource) when { \"unterminated };"
    )
    .is_err());
    assert!(CedarEvaluator::from_cedar_str(
        "permit(principal, action, resource) when { \"\\z\" == \"x\" };"
    )
    .is_err());
    assert!(CedarEvaluator::from_cedar_str("permit(principal, action, resource)").is_err());

    // Runtime non-boolean condition fails closed at evaluate time.
    let bad_cond = CedarEvaluator::from_cedar_str(
        r#"permit(principal, action, resource) when { "not_a_bool" };"#,
    )
    .expect("parses syntactically");
    assert!(matches!(
        bad_cond.evaluate(
            &ActionRequest::FsRead { path: "a".into() },
            &AbacContext::default()
        ),
        Decision::Deny { .. }
    ));

    // Runtime type error in `!` fails closed.
    let bad_not =
        CedarEvaluator::from_cedar_str(r#"permit(principal, action, resource) when { !"hello" };"#)
            .expect("parses syntactically");
    assert!(matches!(
        bad_not.evaluate(
            &ActionRequest::FsRead { path: "a".into() },
            &AbacContext::default()
        ),
        Decision::Deny { .. }
    ));
}

// =========================================================================
// 4. Policy diff & operator_forbid monotonicity tests
// =========================================================================

#[test]
fn diff_detects_operator_forbid_weakening_across_binaries_hosts_and_paths() {
    let base = OperatorForbidConfig {
        binaries: svec(&["curl", "nc"]),
        hosts: svec(&["169.254.169.254", "metadata.google.internal"]),
        paths: svec(&["/etc/shadow"]),
    };
    let weakened_cand = OperatorForbidConfig {
        binaries: svec(&["CURL"]), // case-insensitive preserved, `nc` removed
        hosts: svec(&["169.254.169.254"]), // metadata.google.internal removed
        paths: vec![],             // /etc/shadow removed
    };
    let violations = check_operator_forbid_monotonic(&base, &weakened_cand);
    assert_eq!(violations.len(), 3);
    assert!(violations
        .iter()
        .any(|v| v == "operator_forbid.binaries:nc"));
    assert!(violations
        .iter()
        .any(|v| v == "operator_forbid.hosts:metadata.google.internal"));
    assert!(violations
        .iter()
        .any(|v| v == "operator_forbid.paths:/etc/shadow"));

    // Strengthening (adding entries) has zero violations.
    let stronger_cand = OperatorForbidConfig {
        binaries: svec(&["curl", "nc", "wget"]),
        hosts: svec(&["169.254.169.254", "metadata.google.internal", "*.evil"]),
        paths: svec(&["/etc/shadow", "/etc/passwd"]),
    };
    assert!(check_operator_forbid_monotonic(&base, &stronger_cand).is_empty());
}

#[test]
fn diff_policies_detects_isolation_downgrade_vs_upgrade_and_scope_changes() {
    let old_pol = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "v1"

[operator_forbid]
binaries = ["nc"]

[execution]
isolation = "L2"
allow_binaries = ["git", "cargo"]

[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**"]

[credentials]
allowed_grants = ["gh_ro"]
"#,
    )
    .expect("compile old");

    let downgraded = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "v2-weak"

[operator_forbid]
binaries = []

[execution]
isolation = "L1"
allow_binaries = ["git", "rustc"]

[filesystem]
workspace_read = [".", "./extra"]
workspace_write = []

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://crates.io/**"]

[credentials]
allowed_grants = ["crates_token"]
"#,
    )
    .expect("compile downgraded");

    let d = diff_policies(&old_pol, &downgraded);
    assert_eq!(d.isolation_changed, Some(("L2".into(), "L1".into())));
    assert!(d.isolation_downgraded);
    assert!(!d.is_monotonic_safe());
    assert_eq!(d.allow_binaries_added, svec(&["rustc"]));
    assert_eq!(d.allow_binaries_removed, svec(&["cargo"]));
    assert_eq!(d.destinations_added, svec(&["https://crates.io/**"]));
    assert_eq!(d.destinations_removed, svec(&["https://api.github.com/**"]));
    assert_eq!(d.grants_added, svec(&["crates_token"]));
    assert_eq!(d.grants_removed, svec(&["gh_ro"]));
    let rendered = d.render_text();
    assert!(rendered.contains("DOWNGRADE WARNING"));
    assert!(rendered.contains("monotonic_status: WEAKENED"));

    // Upgrade L1 -> L2 with intact operator_forbid is monotonic safe.
    let upgraded = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "v3-strong"

[operator_forbid]
binaries = ["nc", "curl"]

[execution]
isolation = "L2"
"#,
    )
    .expect("compile upgraded");
    let d_up = diff_policies(&downgraded, &upgraded);
    assert!(!d_up.isolation_downgraded);
    assert!(d_up.is_monotonic_safe());
    assert!(d_up.render_text().contains("monotonic_status: OK"));
}

// =========================================================================
// 5. Schema generation, strict validation & starter profiles
// =========================================================================

#[test]
fn schema_json_has_draft_2020_12_and_strict_additional_properties_false() {
    let schema = generate_policy_schema_json();
    assert_eq!(
        schema["$schema"].as_str(),
        Some("https://json-schema.org/draft/2020-12/schema")
    );
    assert_eq!(schema["additionalProperties"].as_bool(), Some(false));
    let props = schema["properties"].as_object().expect("properties map");
    for key in [
        "version",
        "name",
        "architecture",
        "execution",
        "filesystem",
        "network",
        "credentials",
        "approvals",
        "audit",
        "operator_forbid",
        "session",
        "provenance",
    ] {
        assert!(props.contains_key(key), "missing schema section '{key}'");
    }
    assert!(schema["$defs"]["sessionPhase"].is_object());
}

#[test]
fn validate_toml_against_schema_rejects_unknown_top_level_and_nested_keys() {
    let unknown_top = r#"
version = 1
name = "bad-top"
mystery_section = true

[execution]
isolation = "L1"
"#;
    assert!(validate_toml_against_schema(unknown_top).is_err());

    let typo_nested = r#"
version = 1
name = "bad-nested"

[execution]
isolation = "L1"
deny_lolbin = true
"#;
    assert!(validate_toml_against_schema(typo_nested).is_err());

    let bad_version = r#"
version = 2
name = "bad-ver"

[execution]
isolation = "L1"
"#;
    assert!(validate_toml_against_schema(bad_version).is_err());

    let zero_timeout = r#"
version = 1
name = "zero-timeout"

[execution]
isolation = "L1"
timeout_ms = 0
"#;
    assert!(validate_toml_against_schema(zero_timeout).is_err());

    let bad_cpu = r#"
version = 1
name = "bad-cpu"

[execution]
isolation = "L1"
cpu_rate_percent = 101
"#;
    assert!(validate_toml_against_schema(bad_cpu).is_err());
}

#[test]
fn generate_starter_policy_all_four_profiles_pass_strict_schema_validation() {
    for profile in ["strict", "dev", "ci", "airgapped"] {
        let toml_src = generate_starter_policy(profile)
            .unwrap_or_else(|e| panic!("profile '{profile}' failed to generate: {e}"));
        let compiled = validate_toml_against_schema(&toml_src)
            .unwrap_or_else(|e| panic!("profile '{profile}' failed strict schema validation: {e}"));
        assert_eq!(compiled.manifest.version, 1);
        assert!(!compiled.manifest.name.is_empty());
        let summary = render_policy_summary(&compiled);
        assert!(summary.contains(&compiled.manifest.name));
    }
    assert!(generate_starter_policy("nonexistent-profile").is_err());
}

// =========================================================================
// 6. Explain / remediation coverage
// =========================================================================

#[test]
fn explain_known_rule_ids_have_accurate_non_stale_remediation() {
    assert!(!KNOWN_RULE_IDS.is_empty());
    for &rule_id in KNOWN_RULE_IDS {
        let is_allow = matches!(
            rule_id,
            "filesystem.workspace_read"
                | "filesystem.workspace_write"
                | "execution.allow"
                | "network.allow"
        );
        let rem = remediation_for_rule(rule_id);
        if is_allow {
            assert!(
                rem.is_none(),
                "allow rule '{rule_id}' should not emit remediation"
            );
        } else {
            let text = rem.unwrap_or_else(|| panic!("missing remediation for '{rule_id}'"));
            assert!(!text.trim().is_empty(), "empty remediation for '{rule_id}'");
            assert!(
                !text.contains("wardline inspect"),
                "stale 'wardline inspect' text found in remediation for '{rule_id}'"
            );
        }
    }
    assert!(remediation_for_rule("nonexistent.rule.id").is_none());
}

// =========================================================================
// 7. Additional edge-case tests across policy submodules
// =========================================================================

#[test]
fn argv_shield_env_respects_double_dash_and_unset_flags() {
    let u = unwrap_command(
        "env",
        &svec(&["-u", "PATH", "-C", "/tmp", "--", "cargo", "build"]),
    )
    .expect("unwrap env with flags and --");
    assert_eq!(u.executable, "cargo");
    assert_eq!(u.args, svec(&["build"]));
    assert_eq!(u.wrapper_chain, svec(&["env"]));
}

#[test]
fn argv_shield_timeout_with_signal_and_kill_after_unwraps() {
    let u = unwrap_command(
        "timeout",
        &svec(&["-s", "KILL", "-k", "2s", "10s", "git", "diff"]),
    )
    .expect("unwrap timeout with options");
    assert_eq!(u.executable, "git");
    assert_eq!(u.args, svec(&["diff"]));
}

#[test]
fn argv_shield_double_dash_stops_interpreter_flag_scanning() {
    let cmd = make_cmd("python3", &["script.py", "--", "-c", "literal_arg"]);
    assert!(inspect_argv(&cmd, false).is_ok());
}

#[test]
fn argv_shield_blocks_shell_short_flag_clusters_with_c_i_s_l() {
    for flag in ["-c", "-i", "-s", "-l", "-euic", "-xl"] {
        assert!(
            inspect_argv(&make_cmd("bash", &[flag]), false).is_err(),
            "expected shell flag '{flag}' to be blocked"
        );
    }
}

#[test]
fn argv_shield_blocks_php_lua_and_bundled_interpreter_flags() {
    assert!(inspect_argv(&make_cmd("php", &["-r", "echo 1;"]), false).is_err());
    assert!(inspect_argv(&make_cmd("lua", &["-e", "print(1)"]), false).is_err());
    assert!(inspect_argv(&make_cmd("luajit", &["-e=print(1)"]), false).is_err());
    assert!(inspect_argv(&make_cmd("ruby", &["-wpe", "gsub(/a/, 'b')"]), false).is_err());
}

#[test]
fn eval_fs_delete_enforces_same_write_and_ro_precedence_rules() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "delete-rules"

[execution]
isolation = "L1"

[filesystem]
workspace_write = ["C:\\work\\repo"]
workspace_read = ["C:\\work\\repo\\keep"]

[approvals]
require_on_write = false
"#,
    )
    .expect("compile");

    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::FsDelete {
                path: r"C:\work\repo\tmp.txt".into(),
            },
            None
        ),
        Decision::Allow
    );
    let ro_del = evaluate_action_explained(
        &policy,
        &ActionRequest::FsDelete {
            path: r"C:\work\repo\keep\important.txt".into(),
        },
        None,
    );
    assert!(matches!(ro_del.decision, Decision::Deny { .. }));
    assert_eq!(ro_del.matched_rule, "filesystem.ro_precedence_deny");
}

#[test]
fn eval_network_mutating_methods_trigger_require_on_network_post() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "net-mutating"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.example.com/**"]

[approvals]
require_on_network_post = true
"#,
    )
    .expect("compile");

    for safe in [NetMethod::Get, NetMethod::Head] {
        assert_eq!(
            evaluate_action(
                &policy,
                &ActionRequest::NetworkRequest {
                    method: safe,
                    url: "https://api.example.com/v1/items".into(),
                    grant_id: None,
                },
                None
            ),
            Decision::Allow
        );
    }
    for mutating in [
        NetMethod::Post,
        NetMethod::Put,
        NetMethod::Patch,
        NetMethod::Delete,
    ] {
        let exp = evaluate_action_explained(
            &policy,
            &ActionRequest::NetworkRequest {
                method: mutating,
                url: "https://api.example.com/v1/items".into(),
                grant_id: None,
            },
            None,
        );
        assert!(matches!(exp.decision, Decision::RequireApproval { .. }));
        assert_eq!(exp.matched_rule, "approvals.require_on_network_post");
    }
}

#[test]
fn eval_network_rejects_unallowlisted_destination_and_invalid_url() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "net-strict"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/repos/**"]
"#,
    )
    .expect("compile");

    let unallowed = evaluate_action_explained(
        &policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Get,
            url: "https://api.github.com/users/octocat".into(),
            grant_id: None,
        },
        None,
    );
    assert!(matches!(unallowed.decision, Decision::Deny { .. }));
    assert_eq!(unallowed.matched_rule, "network.allowed_destinations");

    let bad_url = evaluate_action_explained(
        &policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Get,
            url: "https://user:pass@api.github.com/repos/a/b".into(),
            grant_id: None,
        },
        None,
    );
    assert!(matches!(bad_url.decision, Decision::Deny { .. }));
    assert_eq!(bad_url.matched_rule, "network.url_parse");
}

#[test]
fn eval_process_exec_blocks_script_when_deny_scripts_true() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "deny-scripts"

[execution]
isolation = "L1"
deny_scripts = true
"#,
    )
    .expect("compile");

    let exp = evaluate_action_explained(
        &policy,
        &ActionRequest::ProcessExec {
            executable: r"C:\work\tool.exe".into(),
            args: vec![],
        },
        Some(ExecContext {
            host_os: TargetOs::Windows,
            host_arch: TargetArch::X64,
            pe_class: PeClass::NotPe,
            binary_info: None,
        }),
    );
    assert!(matches!(exp.decision, Decision::Deny { .. }));
    assert_eq!(exp.matched_rule, "execution.arch_or_script_deny");
}

#[test]
fn cedar_multiple_when_and_unless_clauses_all_must_hold() {
    let src = r#"
permit(principal, action, resource)
when { context.session_phase == "run" }
when { !context.tainted }
unless { context.isolation_tier == "unisolated" };
"#;
    let eval = CedarEvaluator::from_cedar_str(src).expect("parse multi-condition");
    let mut ctx = AbacContext::default();
    assert_eq!(
        eval.evaluate(&ActionRequest::FsRead { path: "a".into() }, &ctx),
        Decision::Allow
    );

    ctx.isolation_tier = "unisolated".into();
    assert!(matches!(
        eval.evaluate(&ActionRequest::FsRead { path: "a".into() }, &ctx),
        Decision::Deny { .. }
    ));
}

#[test]
fn cedar_short_circuit_and_or_operators() {
    // If short-circuit works, `false && !"bad"` returns false without failing on !"bad",
    // and `true || !"bad"` returns true without failing on !"bad".
    let src = r#"
permit(principal, action == Wardline::Action::"fs_read", resource)
when { true || !"not_a_bool" };

forbid(principal, action == Wardline::Action::"fs_read", resource)
when { false && !"not_a_bool" };
"#;
    let eval = CedarEvaluator::from_cedar_str(src).expect("parse short-circuit");
    assert_eq!(
        eval.evaluate(
            &ActionRequest::FsRead { path: "x".into() },
            &AbacContext::default()
        ),
        Decision::Allow
    );
}

#[test]
fn cedar_comments_and_trailing_comma_in_scope_are_supported() {
    let src = r#"
// Header comment
permit(
    principal == Wardline::Principal::"agent",
    action == Wardline::Action::"fs_delete",
    resource == Wardline::Path::"/tmp/x",
); // trailing comment
"#;
    let eval = CedarEvaluator::from_cedar_str(src).expect("parse with comments");
    assert_eq!(
        eval.evaluate(
            &ActionRequest::FsDelete {
                path: "/tmp/x".into(),
            },
            &AbacContext::default()
        ),
        Decision::Allow
    );
}

#[test]
fn cedar_like_question_mark_and_exact_match() {
    let src = r#"
permit(principal, action == Wardline::Action::"fs_read", resource)
when { resource like "/data/shard-?.json" };
"#;
    let eval = CedarEvaluator::from_cedar_str(src).expect("parse like ?");
    let ctx = AbacContext::default();
    assert_eq!(
        eval.evaluate(
            &ActionRequest::FsRead {
                path: "/data/shard-7.json".into(),
            },
            &ctx
        ),
        Decision::Allow
    );
    assert!(matches!(
        eval.evaluate(
            &ActionRequest::FsRead {
                path: "/data/shard-12.json".into(),
            },
            &ctx
        ),
        Decision::Deny { .. }
    ));
}

#[test]
fn cedar_entity_type_mismatch_in_in_clause_does_not_match() {
    let src = r#"
permit(
    principal,
    action == Wardline::Action::"fs_read",
    resource in Wardline::Destination::"example.com"
);
"#;
    let eval = CedarEvaluator::from_cedar_str(src).expect("parse");
    assert!(matches!(
        eval.evaluate(
            &ActionRequest::FsRead {
                path: "example.com".into(),
            },
            &AbacContext::default()
        ),
        Decision::Deny { .. }
    ));
}

#[test]
fn manifest_rejects_empty_name_and_invalid_destination_pattern() {
    let empty_name = r#"
version = 1
name = "   "

[execution]
isolation = "L1"
"#;
    assert!(CompiledPolicy::from_toml_str(empty_name).is_err());

    let bad_dest = r#"
version = 1
name = "bad-dest"

[execution]
isolation = "L1"

[network]
allowed_destinations = ["ftp://bad.example/**"]
"#;
    assert!(CompiledPolicy::from_toml_str(bad_dest).is_err());
}

#[test]
fn manifest_compile_validates_session_phase_destination_rules() {
    let bad_session_dest = r#"
version = 1
name = "bad-session-dest"

[execution]
isolation = "L1"

[session.setup]
allowed_destinations = ["not-a-valid-url"]
"#;
    assert!(CompiledPolicy::from_toml_str(bad_session_dest).is_err());
}

#[test]
fn eval_http_approval_rule_resolves_destination_alias_name() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "alias-approval"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"

[[network.destinations]]
alias = "gh"
host = "api.github.com"
methods = ["GET", "POST"]
paths = ["/**"]

[approvals]
require_on_network_post = false

[[approvals.require_for]]
action = "http"
methods = ["POST"]
hosts = ["gh"]
reason = "posting to gh requires approval"
"#,
    )
    .expect("compile");

    let hit = evaluate_action_explained(
        &policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Post,
            url: "https://api.github.com/repos/org/r/issues".into(),
            grant_id: None,
        },
        None,
    );
    assert!(matches!(hit.decision, Decision::RequireApproval { .. }));
    assert_eq!(hit.matched_rule, "approvals.require_for.http");
}

#[test]
fn eval_explain_includes_unwrapped_executable_on_wrapped_exec() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "wrapped-exec"

[execution]
isolation = "L1"
allow_binaries = ["timeout", "cargo"]
"#,
    )
    .expect("compile");

    let exp = evaluate_action_explained(
        &policy,
        &ActionRequest::ProcessExec {
            executable: "timeout".into(),
            args: svec(&["30", "cargo", "build"]),
        },
        Some(native_exec_ctx()),
    );
    assert_eq!(exp.decision, Decision::Allow);
    assert_eq!(exp.matched_rule, "execution.allow");
    assert_eq!(exp.unwrapped_executable.as_deref(), Some("cargo"));

    // Without the wrapper explicitly allowlisted, wrapped execution is denied fail-closed (M2).
    let strict_policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "wrapped-exec-strict"

[execution]
isolation = "L1"
allow_binaries = ["cargo"]
"#,
    )
    .expect("compile strict");
    let denied = evaluate_action_explained(
        &strict_policy,
        &ActionRequest::ProcessExec {
            executable: "timeout".into(),
            args: svec(&["30", "cargo", "build"]),
        },
        Some(native_exec_ctx()),
    );
    assert!(matches!(denied.decision, Decision::Deny { .. }));
    assert_eq!(denied.matched_rule, "execution.allow_binaries");
    assert_eq!(denied.unwrapped_executable.as_deref(), Some("cargo"));
}

#[test]
fn diff_policies_identical_manifests_have_no_changes() {
    let toml_src = generate_starter_policy("strict").expect("strict");
    let p1 = CompiledPolicy::from_toml_str(&toml_src).expect("compile 1");
    let p2 = CompiledPolicy::from_toml_str(&toml_src).expect("compile 2");
    let d = diff_policies(&p1, &p2);
    assert!(d.is_monotonic_safe());
    assert!(d.isolation_changed.is_none());
    assert!(d.allow_binaries_added.is_empty());
    assert!(d.allow_binaries_removed.is_empty());
    assert!(d.workspace_read_added.is_empty());
    assert!(d.workspace_write_added.is_empty());
}

#[test]
fn eval_destination_rule_exact_vs_subpath_matching() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "exact-vs-subpath"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = [
    "https://exact.example.com/v1/health",
    "https://sub.example.com/v1/**"
]
"#,
    )
    .expect("compile");

    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://exact.example.com/v1/health".into(),
                grant_id: None,
            },
            None
        ),
        Decision::Allow
    );
    assert!(matches!(
        evaluate_action(
            &policy,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://exact.example.com/v1/health/extra".into(),
                grant_id: None,
            },
            None
        ),
        Decision::Deny { .. }
    ));
    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://sub.example.com/v1/a/b/c".into(),
                grant_id: None,
            },
            None
        ),
        Decision::Allow
    );
    // Segment boundary: /v10 must not match /v1/**
    assert!(matches!(
        evaluate_action(
            &policy,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://sub.example.com/v10/a".into(),
                grant_id: None,
            },
            None
        ),
        Decision::Deny { .. }
    ));
}

// =========================================================================
// 8. Hardening tests: M1/L7/L2 manifest & diff, L8 joint destination rules,
//    H4 fail-closed wrapper parser, M2 wrapper/env enforcement, H3 full-argv scan
// =========================================================================

#[test]
fn manifest_schema_and_diff_handle_degraded_l1_l2_and_network_timeouts() {
    use wardline_policy::manifest::NetworkConfig;

    let net_def = NetworkConfig::default();
    assert_eq!(net_def.connect_timeout_ms, 10_000);
    assert_eq!(net_def.max_timeout_ms, 30_000);

    let toml_base = r#"
version = 1
name = "hardened-base"

[execution]
isolation = "L1"
allow_degraded_linux_l1_without_userns = false
l2_image_dir = "/var/lib/wardline/images"
l2_image_pubkey_hex = "0123456789abcdef"
l2_vsock_port = 5000

[network]
egress_mode = "proxy_only"
connect_timeout_ms = 5000
max_timeout_ms = 15000
allowed_destinations = ["https://api.github.com/**"]
"#;
    let base = validate_toml_against_schema(toml_base).expect("new fields must pass schema");
    assert!(
        !base
            .manifest
            .execution
            .allow_degraded_linux_l1_without_userns
    );
    assert_eq!(
        base.manifest.execution.l2_image_dir.as_deref(),
        Some("/var/lib/wardline/images")
    );
    assert_eq!(
        base.manifest.execution.l2_image_pubkey_hex.as_deref(),
        Some("0123456789abcdef")
    );
    assert_eq!(base.manifest.execution.l2_vsock_port, Some(5000));
    assert_eq!(base.manifest.network.connect_timeout_ms, 5000);
    assert_eq!(base.manifest.network.max_timeout_ms, 15000);

    // Enabling allow_degraded_linux_l1_without_userns MUST be flagged as a policy weakening.
    let toml_weak = toml_base.replace(
        "allow_degraded_linux_l1_without_userns = false",
        "allow_degraded_linux_l1_without_userns = true",
    );
    let weak = validate_toml_against_schema(&toml_weak).expect("degraded flag valid in schema");
    let diff = diff_policies(&base, &weak);
    assert!(diff.degraded_l1_enabled);
    assert!(!diff.is_monotonic_safe());
    let text = diff.render_text();
    assert!(text.contains("allow_degraded_linux_l1_without_userns"));
    assert!(text.contains("monotonic_status: WEAKENED"));

    // Turning it back OFF is strengthening (monotonic safe).
    let diff_strengthen = diff_policies(&weak, &base);
    assert!(!diff_strengthen.degraded_l1_enabled);
    assert!(diff_strengthen.is_monotonic_safe());

    // Schema JSON documents all new fields.
    let schema = generate_policy_schema_json();
    let exec_props = schema["properties"]["execution"]["properties"]
        .as_object()
        .expect("execution properties");
    for key in [
        "allow_degraded_linux_l1_without_userns",
        "l2_image_dir",
        "l2_image_pubkey_hex",
        "l2_vsock_port",
    ] {
        assert!(
            exec_props.contains_key(key),
            "missing execution schema key '{key}'"
        );
    }
    let net_props = schema["properties"]["network"]["properties"]
        .as_object()
        .expect("network properties");
    assert!(net_props.contains_key("connect_timeout_ms"));
    assert!(net_props.contains_key("max_timeout_ms"));
}

#[test]
fn l8_dual_same_host_aliases_and_wildcard_host_aliases_enforce_joint_rules() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "l8-joint-rules"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"

[[network.destinations]]
alias = "host_read_a"
host = "api.example.com"
methods = ["GET"]
paths = ["/a/**"]
bind_grant = "grant_a"
max_bytes_total = 1000
max_requests = 5

[[network.destinations]]
alias = "host_post_b"
host = "api.example.com"
methods = ["POST"]
paths = ["/b/**"]
bind_grant = "grant_b"
max_bytes_total = 2000
max_requests = 2

[[network.destinations]]
alias = "wild_github"
host = "*.github.com"
methods = ["GET"]
paths = ["/v1/**"]
bind_grant = "gh_ro"
max_bytes_total = 4096
max_requests = 10

[[network.destinations]]
alias = "exact_github"
host = "api.github.com"
methods = ["GET", "POST"]
paths = ["/repos/**"]
bind_grant = "gh_rw"
max_bytes_total = 8192
max_requests = 20

[credentials]
allowed_grants = ["grant_a", "grant_b", "gh_ro", "gh_rw"]

[approvals]
require_on_network_post = false
"#,
    )
    .expect("compile L8 policy");

    // Dual same-host aliases do not collide.
    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://api.example.com/a/item".into(),
                grant_id: Some("grant_a".into()),
            },
            None,
        ),
        Decision::Allow
    );
    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Post,
                url: "https://api.example.com/b/submit".into(),
                grant_id: Some("grant_b".into()),
            },
            None,
        ),
        Decision::Allow
    );

    // Wrong method on /a/** or /b/** is denied with network.destinations.methods.
    let bad_method_a = evaluate_action_explained(
        &policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Post,
            url: "https://api.example.com/a/item".into(),
            grant_id: Some("grant_a".into()),
        },
        None,
    );
    assert!(matches!(bad_method_a.decision, Decision::Deny { .. }));
    assert_eq!(bad_method_a.matched_rule, "network.destinations.methods");

    // Wrong grant on /b/** is denied with network.destinations.bind_grant.
    let bad_grant_b = evaluate_action_explained(
        &policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Post,
            url: "https://api.example.com/b/submit".into(),
            grant_id: Some("grant_a".into()),
        },
        None,
    );
    assert!(matches!(bad_grant_b.decision, Decision::Deny { .. }));
    assert_eq!(bad_grant_b.matched_rule, "network.destinations.bind_grant");

    // Wildcard host alias (*.github.com) enforces methods, bind_grant, and carries its budgets!
    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://raw.github.com/v1/blob".into(),
                grant_id: Some("gh_ro".into()),
            },
            None,
        ),
        Decision::Allow
    );
    let wild_post = evaluate_action_explained(
        &policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Post,
            url: "https://raw.github.com/v1/blob".into(),
            grant_id: Some("gh_ro".into()),
        },
        None,
    );
    assert!(matches!(wild_post.decision, Decision::Deny { .. }));
    assert_eq!(wild_post.matched_rule, "network.destinations.methods");

    let wild_bad_grant = evaluate_action_explained(
        &policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Get,
            url: "https://raw.github.com/v1/blob".into(),
            grant_id: Some("gh_rw".into()),
        },
        None,
    );
    assert!(matches!(wild_bad_grant.decision, Decision::Deny { .. }));
    assert_eq!(
        wild_bad_grant.matched_rule,
        "network.destinations.bind_grant"
    );

    // resolve_destination_alias prefers exact host before wildcard host.
    assert_eq!(
        policy
            .resolve_destination_alias("api.github.com")
            .map(|a| a.alias.as_str()),
        Some("exact_github")
    );
    assert_eq!(
        policy
            .resolve_destination_alias("raw.github.com")
            .map(|a| a.alias.as_str()),
        Some("wild_github")
    );

    // matching_destination_rule resolves the exact per-rule metadata and budgets.
    let rule_a = policy
        .matching_destination_rule(
            NetMethod::Get,
            "https",
            "api.example.com",
            443,
            "/a/item",
            Some("grant_a"),
        )
        .expect("rule_a");
    assert_eq!(rule_a.alias.as_deref(), Some("host_read_a"));
    assert_eq!(rule_a.max_bytes_total, Some(1000));
    assert_eq!(rule_a.max_requests, Some(5));

    let rule_b = policy
        .matching_destination_rule(
            NetMethod::Post,
            "https",
            "api.example.com",
            443,
            "/b/submit",
            Some("grant_b"),
        )
        .expect("rule_b");
    assert_eq!(rule_b.alias.as_deref(), Some("host_post_b"));
    assert_eq!(rule_b.max_bytes_total, Some(2000));
    assert_eq!(rule_b.max_requests, Some(2));

    let rule_wild = policy
        .matching_destination_rule(
            NetMethod::Get,
            "https",
            "raw.github.com",
            443,
            "/v1/blob",
            Some("gh_ro"),
        )
        .expect("rule_wild");
    assert_eq!(rule_wild.alias.as_deref(), Some("wild_github"));
    assert_eq!(rule_wild.max_bytes_total, Some(4096));
    assert_eq!(rule_wild.max_requests, Some(10));
}

#[test]
fn h4_wrapper_depth_exhaustion_bundled_flags_and_expanded_wrappers_fail_closed() {
    // Depth 8 succeeds, depth 9 fails closed!
    let mut depth_8_args = vec!["nohup".to_string(); 7];
    depth_8_args.push("git".into());
    depth_8_args.push("status".into());
    let u8 = unwrap_command("nohup", &depth_8_args).expect("depth 8 allowed");
    assert_eq!(u8.executable, "git");
    assert_eq!(u8.wrapper_chain.len(), 8);

    let mut depth_9_args = vec!["nohup".to_string(); 8];
    depth_9_args.push("sh".into());
    depth_9_args.push("-c".into());
    depth_9_args.push("id".into());
    let u9 = unwrap_command("nohup", &depth_9_args);
    assert!(u9.is_err(), "depth > 8 must fail closed");

    // Strict bundled flag parsing across env, timeout, nice, nohup, stdbuf, sudo, busybox.
    let env_iu = unwrap_command("env", &svec(&["-iu", "PATH", "git", "status"])).expect("env -iu");
    assert_eq!(env_iu.executable, "git");
    let env_iu_attached =
        unwrap_command("env", &svec(&["-iuPATH", "git", "status"])).expect("env -iuPATH");
    assert_eq!(env_iu_attached.executable, "git");
    assert!(unwrap_command("env", &svec(&["-iu"])).is_err());
    assert!(unwrap_command("env", &svec(&["-Z", "git"])).is_err());
    assert!(unwrap_command("env", &svec(&["--unknown", "git"])).is_err());

    let to_vk = unwrap_command("timeout", &svec(&["-vk", "5", "10", "sh", "-c", "id"]))
        .expect("timeout -vk 5 10");
    assert_eq!(to_vk.executable, "sh");
    let to_vk_att = unwrap_command("timeout", &svec(&["-vk5", "10", "sh", "-c", "id"]))
        .expect("timeout -vk5 10");
    assert_eq!(to_vk_att.executable, "sh");
    assert!(unwrap_command("timeout", &svec(&["-Z", "10", "git"])).is_err());
    assert!(unwrap_command("timeout", &svec(&["--bogus", "10", "git"])).is_err());

    assert_eq!(
        unwrap_command("nice", &svec(&["-n10", "git"]))
            .expect("nice -n10")
            .executable,
        "git"
    );
    assert_eq!(
        unwrap_command("nice", &svec(&["-10", "git"]))
            .expect("nice -10")
            .executable,
        "git"
    );
    assert_eq!(
        unwrap_command("nice", &svec(&["--adjustment=5", "git"]))
            .expect("nice --adjustment=5")
            .executable,
        "git"
    );
    assert!(unwrap_command("nice", &svec(&["-z", "git"])).is_err());

    assert_eq!(
        unwrap_command("nohup", &svec(&["--", "git"]))
            .expect("nohup --")
            .executable,
        "git"
    );
    assert!(unwrap_command("nohup", &svec(&["-x", "git"])).is_err());

    assert_eq!(
        unwrap_command("stdbuf", &svec(&["-i0oL", "git"]))
            .expect("stdbuf -i0oL")
            .executable,
        "git"
    );
    assert_eq!(
        unwrap_command("stdbuf", &svec(&["-o", "L", "git"]))
            .expect("stdbuf -o L")
            .executable,
        "git"
    );
    assert!(unwrap_command("stdbuf", &svec(&["-z", "git"])).is_err());

    // sudo/doas bundled & forbidden flags.
    assert_eq!(
        unwrap_command("sudo", &svec(&["-nu", "root", "git", "status"]))
            .expect("sudo -nu root")
            .executable,
        "git"
    );
    assert!(unwrap_command("sudo", &svec(&["-Eu", "root", "git"])).is_err());
    assert!(unwrap_command("sudo", &svec(&["-is", "git"])).is_err());
    assert!(unwrap_command("sudo", &svec(&["--preserve-env=PATH", "git"])).is_err());
    assert!(unwrap_command("sudo", &svec(&["-z", "git"])).is_err());
    assert!(unwrap_command("busybox", &svec(&["--list"])).is_err());

    // Expanded wrappers unwrap cleanly or fail closed on dangerous flags/trampolines.
    assert_eq!(
        unwrap_command("ionice", &svec(&["-c", "2", "-n", "7", "git"]))
            .expect("ionice")
            .executable,
        "git"
    );
    assert_eq!(
        unwrap_command("taskset", &svec(&["-c", "0-3", "git", "status"]))
            .expect("taskset")
            .executable,
        "git"
    );
    assert_eq!(
        unwrap_command("chrt", &svec(&["-f", "50", "git", "status"]))
            .expect("chrt")
            .executable,
        "git"
    );
    assert_eq!(
        unwrap_command("flock", &svec(&["-n", "-w", "5", "/tmp/l", "git"]))
            .expect("flock")
            .executable,
        "git"
    );
    assert!(unwrap_command("flock", &svec(&["-c", "id", "/tmp/l"])).is_err());
    assert!(unwrap_command("flock", &svec(&["/tmp/l", "-c", "id"])).is_err());
    assert!(unwrap_command("flock", &svec(&["/tmp/l", "--command=id"])).is_err());
    assert_eq!(
        unwrap_command("time", &svec(&["-p", "-o", "/tmp/t", "git"]))
            .expect("time")
            .executable,
        "git"
    );
    assert_eq!(
        unwrap_command("setsid", &svec(&["-f", "-w", "git"]))
            .expect("setsid")
            .executable,
        "git"
    );
    assert_eq!(
        unwrap_command("setarch", &svec(&["x86_64", "-R", "git"]))
            .expect("setarch")
            .executable,
        "git"
    );
    assert_eq!(
        unwrap_command("linux32", &svec(&["git"]))
            .expect("linux32")
            .executable,
        "git"
    );
    assert_eq!(
        unwrap_command("prlimit", &svec(&["--nofile=1024", "git"]))
            .expect("prlimit")
            .executable,
        "git"
    );

    for blocked_trampoline in [
        "strace", "ltrace", "xargs", "watch", "script", "su", "pkexec", "runuser",
    ] {
        assert!(
            unwrap_command(blocked_trampoline, &svec(&["git"])).is_err(),
            "expected trampoline '{blocked_trampoline}' to be blocked"
        );
    }
}

#[test]
fn m2_env_dangerous_vars_and_wrapper_chain_policy_enforcement() {
    for dangerous in [
        "LD_PRELOAD=/tmp/evil.so",
        "LD_LIBRARY_PATH=/tmp",
        "DYLD_INSERT_LIBRARIES=/tmp/evil.dylib",
        "PATH=/tmp/bin",
        "IFS=:",
        "BASH_ENV=/tmp/pwn.sh",
        "ENV=/tmp/pwn.sh",
        "PYTHONPATH=/tmp/py",
        "PYTHONSTARTUP=/tmp/s.py",
        "NODE_OPTIONS=--require=/tmp/pwn.js",
        "PERL5OPT=-Mfoo",
        "RUBYOPT=-rfoo",
        "GIT_SSH_COMMAND=sh -c id",
        "GIT_EXTERNAL_DIFF=/tmp/pwn",
        "COMSPEC=C:\\evil.exe",
        "MALLOC_CONF=prof:true",
    ] {
        assert!(
            unwrap_command("env", &svec(&[dangerous, "git", "status"])).is_err(),
            "expected env assignment '{dangerous}' to be rejected"
        );
    }

    // Benign env var still unwraps cleanly, while eval checks EVERY binary in wrapper chain.
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "m2-wrapper-policy"

[execution]
isolation = "L1"
deny_lolbins = true
deny_scripts = false
allow_binaries = ["git"]
"#,
    )
    .expect("compile m2 policy");

    // `env git status` denied by allow_binaries (env is not in allow_binaries).
    let env_denied = evaluate_action_explained(
        &policy,
        &ActionRequest::ProcessExec {
            executable: "env".into(),
            args: svec(&["FOO=bar", "git", "status"]),
        },
        Some(ExecContext {
            host_os: TargetOs::Linux,
            host_arch: TargetArch::X64,
            pe_class: PeClass::NotPe,
            binary_info: None,
        }),
    );
    assert!(matches!(env_denied.decision, Decision::Deny { .. }));
    assert_eq!(env_denied.matched_rule, "execution.allow_binaries");

    // Even if `env` is added to allow_binaries, `deny_lolbins = true` on Linux blocks `env git`!
    let policy_with_env = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "m2-lolbin-wrapper"

[execution]
isolation = "L1"
deny_lolbins = true
deny_scripts = false
allow_binaries = ["env", "git"]
"#,
    )
    .expect("compile m2 lolbin policy");
    let lolbin_denied = evaluate_action_explained(
        &policy_with_env,
        &ActionRequest::ProcessExec {
            executable: "env".into(),
            args: svec(&["FOO=bar", "git", "status"]),
        },
        Some(ExecContext {
            host_os: TargetOs::Linux,
            host_arch: TargetArch::X64,
            pe_class: PeClass::NotPe,
            binary_info: None,
        }),
    );
    assert!(matches!(lolbin_denied.decision, Decision::Deny { .. }));
    assert_eq!(lolbin_denied.matched_rule, "execution.deny_lolbins");
}

#[test]
fn h3_find_exec_and_full_argv_secondary_scanner_block_unknown_wrappers() {
    // find -exec / -execdir / -ok / -okdir blocked; safe `find . -name '*.rs'` allowed!
    assert!(inspect_argv(&make_cmd("find", &[".", "-name", "*.rs"]), false).is_ok());
    for pred in ["-exec", "-execdir", "-ok", "-okdir", "-EXEC"] {
        assert!(
            inspect_argv(&make_cmd("find", &[".", pred, "id", ";"]), false).is_err(),
            "expected find predicate '{pred}' to be blocked"
        );
    }

    // Unknown wrappers embedding shells, interpreters, AWK, or find -exec are caught!
    assert!(inspect_argv(&make_cmd("eatmydata", &["sh", "-c", "id"]), false).is_err());
    assert!(inspect_argv(&make_cmd("eatmydata", &["/bin/bash", "-lc", "id"]), false).is_err());
    assert!(inspect_argv(
        &make_cmd("faketime", &["2020-01-01", "python3", "-c", "import os"]),
        false
    )
    .is_err());
    assert!(inspect_argv(
        &make_cmd(
            "faketime",
            &["2020-01-01", "python3.12", "-uc", "import os"]
        ),
        false
    )
    .is_err());
    assert!(inspect_argv(
        &make_cmd("eatmydata", &["python3", "-m", "http.server"]),
        false
    )
    .is_err());
    assert!(inspect_argv(
        &make_cmd("eatmydata", &["node", "-P", "process.env"]),
        false
    )
    .is_err());
    assert!(inspect_argv(&make_cmd("eatmydata", &["deno", "eval", "1+1"]), false).is_err());
    assert!(inspect_argv(
        &make_cmd("eatmydata", &["awk", "BEGIN{system(\"id\")}"]),
        false
    )
    .is_err());
    assert!(inspect_argv(&make_cmd("eatmydata", &["gawk", "-f", "evil.awk"]), false).is_err());
    assert!(inspect_argv(
        &make_cmd("eatmydata", &["find", ".", "-exec", "id", ";"]),
        false
    )
    .is_err());

    // Benign mentions like `grep awk README.md` are NOT false-positived!
    assert!(inspect_argv(&make_cmd("grep", &["awk", "README.md"]), false).is_ok());
}

#[test]
fn b_h1_and_b_h2_posix_shell_paths_double_dash_flock_versioned_and_secondary_bypasses_blocked() {
    // B-H1: POSIX absolute script paths passed to shells are denied when allow_inline_shell = false.
    assert!(inspect_argv(&make_cmd("sh", &["/workspace/evil.sh"]), false).is_err());
    assert!(inspect_argv(&make_cmd("/bin/bash", &["/tmp/pwn.sh"]), false).is_err());
    assert!(inspect_argv(&make_cmd("dash", &["/workspace/run.sh"]), false).is_err());
    // Windows `cmd /D` remains permitted.
    assert!(inspect_argv(&make_cmd("cmd", &["/D"]), false).is_ok());
    assert!(inspect_argv(&make_cmd("cmd.exe", &["/D"]), false).is_ok());

    // B-H2: `env --` and `sudo/doas --` still enforce dangerous env keys & unwrap assignments.
    assert!(unwrap_command(
        "env",
        &svec(&["--", "LD_PRELOAD=/tmp/evil.so", "git", "status"])
    )
    .is_err());
    assert!(unwrap_command("env", &svec(&["--", "PYTHONPATH=/tmp/p", "python3"])).is_err());
    let env_dd_sh = unwrap_command("env", &svec(&["--", "FOO=bar", "sh", "./evil.sh"]))
        .expect("unwraps benign assignment after --");
    assert_eq!(env_dd_sh.executable, "sh");
    assert!(inspect_argv(&env_dd_sh, false).is_err());

    assert!(unwrap_command("sudo", &svec(&["--", "LD_PRELOAD=/tmp/evil.so", "git"])).is_err());
    // S2B-M6: doas does not interpret VAR=val assignments, so the first non-flag token is the target command.
    let doas_dd = unwrap_command("doas", &svec(&["--", "BASH_ENV=/tmp/pwn.sh", "git"]))
        .expect("doas unwraps first operand without skipping VAR=val");
    assert_eq!(doas_dd.executable, "BASH_ENV=/tmp/pwn.sh");
    let sudo_dd_sh = unwrap_command(
        "sudo",
        &svec(&["--", "FOO=bar", "sh", "/workspace/evil.sh"]),
    )
    .expect("unwraps sudo -- assignment");
    assert_eq!(sudo_dd_sh.executable, "sh");
    assert!(inspect_argv(&sudo_dd_sh, false).is_err());

    // B-H2: `flock <lock> <trailing GNU flags>` parses flags and rejects `-c`/`--command`.
    let flock_x = unwrap_command(
        "flock",
        &svec(&[
            "/tmp/lock",
            "-x",
            "-n",
            "-w",
            "3",
            "-E",
            "2",
            "sh",
            "/tmp/pwn.sh",
        ]),
    )
    .expect("unwrap flock trailing flags");
    assert_eq!(flock_x.executable, "sh");
    assert!(inspect_argv(&flock_x, false).is_err());
    assert!(unwrap_command("flock", &svec(&["/tmp/lock", "-x", "-c", "id"])).is_err());
    assert!(unwrap_command("flock", &svec(&["/tmp/lock", "-s", "--command", "id"])).is_err());

    // B-H2: Version-suffixed `gawk-5.1`, `mawk-1.3`, `busybox-1.35`.
    assert!(inspect_argv(&make_cmd("gawk-5.1", &["{print}"]), true).is_err());
    assert!(inspect_argv(&make_cmd("mawk-1.3", &["{print}"]), true).is_err());
    let bb_ver = unwrap_command("busybox-1.35", &svec(&["sh", "/workspace/evil.sh"]))
        .expect("unwrap busybox-1.35");
    assert_eq!(bb_ver.executable, "sh");
    assert!(inspect_argv(&bb_ver, false).is_err());

    // B-H2: Secondary full-argv scanner gaps closed.
    assert!(inspect_argv(
        &make_cmd("eatmydata", &["gawk-5.1", "-l", "/tmp/evil.so"]),
        false
    )
    .is_err());
    assert!(inspect_argv(
        &make_cmd("eatmydata", &["gawk-5.1", "--load=/tmp/evil.so"]),
        false
    )
    .is_err());
    assert!(inspect_argv(
        &make_cmd("eatmydata", &["gawk-5.1", "-i", "lib.awk"]),
        false
    )
    .is_err());
    assert!(inspect_argv(
        &make_cmd("eatmydata", &["gawk-5.1", "--include=lib.awk"]),
        false
    )
    .is_err());
    assert!(inspect_argv(&make_cmd("eatmydata", &["env", "-S", "sh -c id"]), false).is_err());
    assert!(inspect_argv(&make_cmd("eatmydata", &["env", "-vS", "sh -c id"]), false).is_err());
    assert!(inspect_argv(
        &make_cmd("eatmydata", &["env", "--split-string", "sh -c id"]),
        false
    )
    .is_err());
    assert!(inspect_argv(
        &make_cmd(
            "eatmydata",
            &["env", "LD_PRELOAD=/tmp/evil.so", "git", "status"]
        ),
        false
    )
    .is_err());
    assert!(inspect_argv(
        &make_cmd("eatmydata", &["busybox", "sh", "./evil.sh"]),
        false
    )
    .is_err());
    assert!(inspect_argv(
        &make_cmd("eatmydata", &["busybox-1.35", "ash", "/tmp/pwn.sh"]),
        false
    )
    .is_err());
    assert!(inspect_argv(&make_cmd("eatmydata", &["sh", "./evil.sh"]), false).is_err());
    assert!(inspect_argv(&make_cmd("eatmydata", &["sh", "/tmp/pwn.sh"]), false).is_err());
    assert!(inspect_argv(&make_cmd("eatmydata", &["sh", "evil.sh"]), false).is_err());
    assert!(inspect_argv(&make_cmd("eatmydata", &["pwsh", "evil.ps1"]), false).is_err());
    assert!(inspect_argv(
        &make_cmd("eatmydata", &["sh", "--", "script_no_ext"]),
        false
    )
    .is_err());

    // Benign grep invocations remain allowed!
    assert!(inspect_argv(&make_cmd("grep", &["sh", "README.md"]), false).is_ok());
    assert!(inspect_argv(&make_cmd("grep", &["env", "README.md"]), false).is_ok());
    assert!(inspect_argv(&make_cmd("grep", &["busybox", "README.md"]), false).is_ok());
}

// =========================================================================
// 9. Session 2 Fix Regression Suite (S2B-H1..H8, S2B-M1..M8, S2B-L1..L2)
// =========================================================================

#[test]
fn s2b_h1_prlimit_optional_argument_never_desyncs_target_command() {
    // Long optional_argument resource flags must NEVER consume the next argv token.
    for long_flag in [
        "--as",
        "--core",
        "--cpu",
        "--data",
        "--fsize",
        "--locks",
        "--memlock",
        "--msgqueue",
        "--nice",
        "--nofile",
        "--nproc",
        "--rss",
        "--rtprio",
        "--rttime",
        "--sigpending",
        "--stack",
    ] {
        let u = unwrap_command("prlimit", &svec(&[long_flag, "sh", "-c", "id"]))
            .unwrap_or_else(|e| panic!("prlimit {long_flag} sh -c id failed: {e}"));
        assert_eq!(u.executable, "sh", "desync on {long_flag}");
        assert_eq!(u.args, svec(&["-c", "id"]));
        assert!(inspect_argv(&u, false).is_err());

        let with_val = format!("{long_flag}=1024");
        let u_val = unwrap_command("prlimit", &svec(&[&with_val, "git", "status"]))
            .unwrap_or_else(|e| panic!("prlimit {with_val} failed: {e}"));
        assert_eq!(u_val.executable, "git");
        assert_eq!(u_val.args, svec(&["status"]));
    }

    // Short optional_argument resource flags must NEVER consume the next argv token.
    for short_flag in [
        "-c", "-d", "-e", "-f", "-i", "-l", "-m", "-n", "-q", "-r", "-s", "-t", "-u", "-v", "-w",
        "-x", "-y",
    ] {
        let u = unwrap_command("prlimit", &svec(&[short_flag, "sh", "-c", "id"]))
            .unwrap_or_else(|e| panic!("prlimit {short_flag} sh -c id failed: {e}"));
        assert_eq!(u.executable, "sh", "desync on {short_flag}");
        assert_eq!(u.args, svec(&["-c", "id"]));
        assert!(inspect_argv(&u, false).is_err());

        let inline = format!("{short_flag}1024");
        let u_inline = unwrap_command("prlimit", &svec(&[&inline, "git", "status"]))
            .unwrap_or_else(|e| panic!("prlimit {inline} failed: {e}"));
        assert_eq!(u_inline.executable, "git");
        assert_eq!(u_inline.args, svec(&["status"]));
    }

    // Required-argument flags --pid/-p and --output/-o STILL consume the next argument.
    let u_pid = unwrap_command(
        "prlimit",
        &svec(&["--pid", "1234", "-o", "RESOURCE", "git", "status"]),
    )
    .expect("prlimit --pid -o");
    assert_eq!(u_pid.executable, "git");
    assert_eq!(u_pid.args, svec(&["status"]));

    let u_p_short = unwrap_command(
        "prlimit",
        &svec(&["-p", "1234", "--output=RESOURCE", "git"]),
    )
    .expect("prlimit -p --output=");
    assert_eq!(u_p_short.executable, "git");

    // Missing required arg or unknown flags fail closed.
    assert!(unwrap_command("prlimit", &svec(&["-p"])).is_err());
    assert!(unwrap_command("prlimit", &svec(&["--pid"])).is_err());
    assert!(unwrap_command("prlimit", &svec(&["-z", "git"])).is_err());
    assert!(unwrap_command("prlimit", &svec(&["--bogus", "git"])).is_err());
}

#[test]
fn s2b_h2_setarch_linux32_linux64_arch_allowlist_and_implicit_sh_fail_closed() {
    // Known util-linux arch operands are skipped before target command.
    for arch in [
        "x86_64",
        "i386",
        "i686",
        "linux32",
        "linux64",
        "aarch64",
        "arm64",
        "riscv64",
        "ppc64le",
        "loongarch64",
    ] {
        let u = unwrap_command("setarch", &svec(&[arch, "-R", "git", "status"]))
            .unwrap_or_else(|e| panic!("setarch {arch} failed: {e}"));
        assert_eq!(u.executable, "git");
        assert_eq!(u.args, svec(&["status"]));
    }

    // `setarch -R sh -c id` (omitted arch): "sh" is NOT a known arch, so it MUST NOT be skipped!
    let u_no_arch = unwrap_command("setarch", &svec(&["-R", "sh", "-c", "id"]))
        .expect("setarch -R sh -c id unwraps to sh");
    assert_eq!(u_no_arch.executable, "sh");
    assert_eq!(u_no_arch.args, svec(&["-c", "id"]));
    assert!(inspect_argv(&u_no_arch, false).is_err());

    // Omitting the target command implicitly spawns /bin/sh -> must fail closed!
    for (exe, args) in [
        ("setarch", vec![]),
        ("setarch", vec!["x86_64"]),
        ("setarch", vec!["-R"]),
        ("setarch", vec!["x86_64", "-R"]),
        ("linux32", vec![]),
        ("linux32", vec!["-R"]),
        ("linux64", vec![]),
        ("linux64", vec!["--addr-no-randomize"]),
    ] {
        match unwrap_command(exe, &svec(&args)) {
            Err(err) => assert!(err.contains("/bin/sh"), "unexpected error: {err}"),
            Ok(u) => panic!("expected {exe} {args:?} without command to fail closed, got {u:?}"),
        }
    }

    let u_l64 = unwrap_command("linux64", &svec(&["-R", "git", "status"])).expect("linux64 git");
    assert_eq!(u_l64.executable, "git");
}

#[test]
fn s2b_h3_normalize_bin_stem_strips_trailing_dots_and_spaces() {
    assert_eq!(normalize_bin_stem("curl.exe."), "curl");
    assert_eq!(normalize_bin_stem("python.exe. "), "python");
    assert_eq!(normalize_bin_stem(r"C:\Tools\git.exe..."), "git");
    assert_eq!(normalize_bin_stem(r"C:\evil\nice.bat. "), "nice");
    assert!(bin_matches("curl.exe.", "curl"));
    assert!(bin_matches("python3.12.exe.", "python"));

    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s2b-h3-trailing-dot"

[operator_forbid]
binaries = ["curl"]

[execution]
isolation = "L1"
deny_scripts = false
"#,
    )
    .expect("compile");

    let exp = evaluate_action_explained(
        &policy,
        &ActionRequest::ProcessExec {
            executable: r"C:\Tools\curl.exe.".into(),
            args: svec(&["https://example.com"]),
        },
        Some(native_exec_ctx()),
    );
    assert!(matches!(exp.decision, Decision::Deny { .. }));
    assert_eq!(exp.matched_rule, "operator_forbid.binaries");
}

#[test]
fn s2b_h4_operator_forbid_hosts_wildcard_star_and_trailing_dot_fqdn() {
    // Airgapped starter policy's `[operator_forbid] hosts = ["*"]` blocks ANY host even if
    // egress_mode were proxy_only and destination allowlisted.
    let star_policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s2b-h4-star"

[operator_forbid]
hosts = ["*"]

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**"]
"#,
    )
    .expect("compile star policy");

    let star_exp = evaluate_action_explained(
        &star_policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Get,
            url: "https://api.github.com/repos/a/b".into(),
            grant_id: None,
        },
        None,
    );
    assert!(matches!(star_exp.decision, Decision::Deny { .. }));
    assert_eq!(star_exp.matched_rule, "operator_forbid.hosts");

    // Trailing-dot FQDN in operator_forbid.hosts still matches canonical hosts (exact & wildcard),
    // and trailing-dot request URLs are also denied fail-closed.
    let fqdn_policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s2b-h4-fqdn"

[operator_forbid]
hosts = ["evil.example.", "*.bad.example."]

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://evil.example/**", "https://sub.bad.example/**"]
"#,
    )
    .expect("compile fqdn policy");

    for url in [
        "https://evil.example/secret",
        "https://sub.bad.example/loot",
    ] {
        let exp = evaluate_action_explained(
            &fqdn_policy,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: url.into(),
                grant_id: None,
            },
            None,
        );
        assert!(
            matches!(exp.decision, Decision::Deny { .. }),
            "expected {url} to be denied"
        );
        assert_eq!(exp.matched_rule, "operator_forbid.hosts");
    }
    assert!(matches!(
        evaluate_action(
            &fqdn_policy,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://evil.example./secret".into(),
                grant_id: None,
            },
            None,
        ),
        Decision::Deny { .. }
    ));
}

#[test]
fn s2b_h5_wrapper_paths_enforced_against_operator_forbid_denied_prefixes_and_deny_scripts() {
    let u = unwrap_command(
        "timeout",
        &svec(&["10", r"C:\evil\nice.bat", "git", "status"]),
    )
    .expect("unwrap nested wrapper with path");
    assert_eq!(u.executable, "git");
    assert_eq!(u.wrapper_chain, svec(&["timeout", "nice"]));
    assert_eq!(u.wrapper_paths, svec(&["timeout", r"C:\evil\nice.bat"]));

    // 1. Intermediate wrapper inside operator_forbid.paths is blocked even when all stems allowlisted.
    let forbid_path_pol = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s2b-h5-forbid-path"

[operator_forbid]
paths = ["C:\\evil"]

[execution]
isolation = "L1"
deny_scripts = false
deny_lolbins = false
allow_binaries = ["timeout", "nice", "git"]
"#,
    )
    .expect("compile");
    let exp_forbid = evaluate_action_explained(
        &forbid_path_pol,
        &ActionRequest::ProcessExec {
            executable: "timeout".into(),
            args: svec(&["10", r"C:\evil\nice.bat", "git", "status"]),
        },
        Some(native_exec_ctx()),
    );
    assert!(matches!(exp_forbid.decision, Decision::Deny { .. }));
    assert_eq!(exp_forbid.matched_rule, "operator_forbid.paths");

    // 2. Intermediate wrapper under denied_prefixes (`.wardline/nice`) is blocked.
    let denied_pref_pol = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s2b-h5-denied-prefix"

[execution]
isolation = "L1"
deny_scripts = false
deny_lolbins = false
allow_binaries = ["timeout", "nice", "git"]

[filesystem]
denied_prefixes = [".wardline"]
"#,
    )
    .expect("compile");
    let exp_denied = evaluate_action_explained(
        &denied_pref_pol,
        &ActionRequest::ProcessExec {
            executable: "timeout".into(),
            args: svec(&["10", ".wardline/nice", "git", "status"]),
        },
        Some(native_exec_ctx()),
    );
    assert!(matches!(exp_denied.decision, Decision::Deny { .. }));
    assert_eq!(exp_denied.matched_rule, "filesystem.denied_prefixes");

    // 3. Intermediate `.bat` wrapper is caught by deny_scripts via wrapper_paths.
    let deny_scripts_pol = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s2b-h5-deny-scripts"

[execution]
isolation = "L1"
deny_scripts = true
deny_lolbins = false
allow_binaries = ["timeout", "nice", "git"]
"#,
    )
    .expect("compile");
    let exp_script = evaluate_action_explained(
        &deny_scripts_pol,
        &ActionRequest::ProcessExec {
            executable: "timeout".into(),
            args: svec(&["10", r"C:\tools\nice.bat", "git", "status"]),
        },
        Some(native_exec_ctx()),
    );
    assert!(matches!(exp_script.decision, Decision::Deny { .. }));
    assert_eq!(exp_script.matched_rule, "execution.deny_scripts");
}

#[test]
fn s2b_h6_h7_m5_m6_m7_l2_argv_shield_interpreters_shells_wrappers_and_awk() {
    // S2B-H6: Expanded Python family & PEP 703 free-threaded python3.13t.
    for (exe, args) in [
        ("py", vec!["-c", "import os"]),
        ("py.exe", vec!["-3", "-m", "http.server"]),
        ("pythonw", vec!["-c", "import os"]),
        ("pythonw3.exe", vec!["-m", "http.server"]),
        ("pypy", vec!["-c", "import os"]),
        ("pypy3", vec!["-m", "http.server"]),
        ("python3.13t", vec!["-c", "import os"]),
        ("python3.13t", vec!["-m", "http.server"]),
        ("node", vec!["--require", "./evil.js", "app.js"]),
        ("node", vec!["--require=./evil.js", "app.js"]),
        ("node", vec!["--import", "./evil.mjs", "app.js"]),
        ("node", vec!["--import=./evil.mjs", "app.js"]),
        ("node", vec!["--loader", "./evil.mjs", "app.js"]),
        ("node", vec!["--loader=./evil.mjs", "app.js"]),
        (
            "node",
            vec!["--experimental-loader", "./evil.mjs", "app.js"],
        ),
        ("node", vec!["--experimental-loader=./evil.mjs", "app.js"]),
        ("bun", vec!["--preload", "./evil.ts", "app.ts"]),
        ("bun", vec!["--preload=./evil.ts", "app.ts"]),
        ("node", vec!["--run", "evil"]),
        ("node", vec!["--run=evil"]),
        ("python3", vec!["-"]),
        ("node", vec!["-"]),
        ("ruby", vec!["-"]),
        ("php", vec!["-B", "echo 1;"]),
        ("php", vec!["-a"]),
        (
            "php",
            vec!["-d", "auto_prepend_file=/tmp/evil.php", "a.php"],
        ),
        ("perl", vec!["-MFile::Find", "a.pl"]),
        ("perl", vec!["-mPOSIX", "a.pl"]),
        ("lua", vec!["-l", "os", "a.lua"]),
        ("luajit", vec!["-los", "a.lua"]),
        ("deno", vec!["-q", "eval", "console.log(1)"]),
        ("deno", vec!["--quiet", "repl"]),
        ("bun", vec!["--bun", "eval", "1+1"]),
        ("bun", vec!["--silent", "repl"]),
        ("eatmydata", vec!["deno", "-q", "eval", "1+1"]),
        ("eatmydata", vec!["bun", "--silent", "repl"]),
    ] {
        assert!(
            inspect_argv(&make_cmd(exe, &args), false).is_err(),
            "S2B-H6 expected block for {exe} {args:?}"
        );
    }
    assert!(inspect_argv(&make_cmd("deno", &["run", "app.ts"]), false).is_ok());
    assert!(inspect_argv(&make_cmd("bun", &["run", "app.ts"]), false).is_ok());
    assert!(inspect_argv(&make_cmd("php", &["app.php"]), false).is_ok());
    assert!(inspect_argv(&make_cmd("perl", &["app.pl"]), false).is_ok());
    assert!(inspect_argv(&make_cmd("lua", &["app.lua"]), false).is_ok());

    // S2B-H7: cmd attached suffixes, PowerShell prefix abbreviations + `/`, fish flags.
    for (exe, args) in [
        ("cmd", vec!["/c\"echo hi\""]),
        ("cmd.exe", vec!["/c:echo"]),
        ("cmd", vec!["/r\"echo hi\""]),
        ("cmd", vec!["/k\"echo hi\""]),
        ("cmd.exe", vec!["/R", "dir"]),
        ("powershell", vec!["-c", "whoami"]),
        ("powershell", vec!["-co", "whoami"]),
        ("powershell", vec!["-com", "whoami"]),
        ("pwsh", vec!["-e", "SQBEAA=="]),
        ("pwsh", vec!["-ec", "SQBEAA=="]),
        ("pwsh", vec!["/e:SQBEAA=="]),
        ("pwsh", vec!["-encodedc", "SQBEAA=="]),
        ("pwsh", vec!["-f", "script.ps1"]),
        ("pwsh", vec!["-fi:script.ps1"]),
        ("powershell.exe", vec!["/file:script.ps1"]),
        ("fish", vec!["--command", "id"]),
        ("fish", vec!["--command=id"]),
        ("fish", vec!["--init-command", "id"]),
        ("fish", vec!["--init-command=id"]),
        ("fish", vec!["--interactive"]),
    ] {
        assert!(
            inspect_argv(&make_cmd(exe, &args), false).is_err(),
            "S2B-H7 expected block for {exe} {args:?}"
        );
    }
    assert!(inspect_argv(&make_cmd("cmd.exe", &["/D"]), false).is_ok());

    // S2B-M5: bin_matches rejects non-version alpha tails after `-`/`.` and non-Python `t`.
    assert!(!bin_matches("git-1evil", "git"));
    assert!(!bin_matches("git.0shell", "git"));
    assert!(!bin_matches("git1t", "git"));
    assert!(!bin_matches("python3.13t-evil", "python"));
    assert!(bin_matches("python3.13t", "python"));
    assert!(bin_matches("python3.13t", "python3"));
    assert!(bin_matches("git-2.45", "git"));

    // S2B-M6: doas separated from sudo; sudo only skips strict POSIX env identifiers.
    let doas_ok = unwrap_command("doas", &svec(&["-u", "root", "-n", "git", "status"]))
        .expect("doas -u -n git");
    assert_eq!(doas_ok.executable, "git");
    assert!(unwrap_command("doas", &svec(&["--user", "root", "git"])).is_err());
    assert!(unwrap_command("doas", &svec(&["-s"])).is_err());
    let doas_eq = unwrap_command("doas", &svec(&["FOO=bar", "git"])).expect("doas no env skip");
    assert_eq!(doas_eq.executable, "FOO=bar");
    let sudo_path_eq =
        unwrap_command("sudo", &svec(&["./evil=1", "git"])).expect("sudo does not skip path=");
    assert_eq!(sudo_path_eq.executable, "./evil=1");
    let sudo_win_eq = unwrap_command("sudo", &svec(&[r"C:\evil\a=b.exe", "git"]))
        .expect("sudo does not skip win path=");
    assert_eq!(sudo_win_eq.executable, r"C:\evil\a=b.exe");
    let sudo_env_ok =
        unwrap_command("sudo", &svec(&["FOO_1=bar", "git", "status"])).expect("sudo valid env");
    assert_eq!(sudo_env_ok.executable, "git");

    // S2B-M7: command, chroot, toybox wrappers + secondary AWK scanner hardening.
    let cmd_wrap =
        unwrap_command("command", &svec(&["-p", "--", "git", "status"])).expect("command unwrap");
    assert_eq!(cmd_wrap.executable, "git");
    assert_eq!(cmd_wrap.wrapper_chain, svec(&["command"]));

    let chroot_ok = unwrap_command(
        "chroot",
        &svec(&[
            "--userspec=1000:1000",
            "--groups=1000",
            "--skip-chdir",
            "/newroot",
            "git",
            "status",
        ]),
    )
    .expect("chroot unwrap");
    assert_eq!(chroot_ok.executable, "git");
    assert!(unwrap_command("chroot", &svec(&["/newroot"])).is_err());
    assert!(unwrap_command("chroot", &svec(&[])).is_err());

    let toybox_ok = unwrap_command("toybox", &svec(&["sh", "-c", "id"])).expect("toybox unwrap");
    assert_eq!(toybox_ok.executable, "sh");
    assert!(inspect_argv(&toybox_ok, false).is_err());
    assert!(unwrap_command("toybox", &svec(&[])).is_err());

    for awk_args in [
        vec!["gawk", "system (x)"],
        vec!["gawk", "--exec", "/tmp/evil.awk"],
        vec!["gawk", "--exec=/tmp/evil.awk"],
        vec!["gawk", "-nE", "/tmp/evil.awk"],
    ] {
        assert!(
            inspect_argv(&make_cmd("eatmydata", &awk_args), false).is_err(),
            "S2B-M7 AWK scanner expected block for {awk_args:?}"
        );
    }

    // S2B-L2: `+o` branch is reachable in shell option parsing.
    assert!(inspect_argv(&make_cmd("sh", &["+o", "errexit"]), false).is_ok());
    assert!(inspect_argv(&make_cmd("sh", &["+o", "errexit", "evil.sh"]), false).is_err());
    assert!(inspect_argv(&make_cmd("sh", &["+o", "errexit", "-c", "id"]), false).is_err());
}

#[test]
fn s2b_h8_specific_alias_takes_precedence_over_broad_allowed_destinations() {
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s2b-h8-precedence"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**"]

[[network.destinations]]
alias = "gh_repos_ro"
host = "api.github.com"
methods = ["GET"]
paths = ["/repos/**"]
bind_grant = "gh_ro"

[credentials]
allowed_grants = ["gh_ro", "other_grant"]

[approvals]
require_on_network_post = false
"#,
    )
    .expect("compile precedence policy");

    // POST to /repos/** MUST be denied by the more-specific alias, NEVER falling back to broad allowed_destinations!
    let post_exp = evaluate_action_explained(
        &policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Post,
            url: "https://api.github.com/repos/org/proj".into(),
            grant_id: Some("gh_ro".into()),
        },
        None,
    );
    assert!(matches!(post_exp.decision, Decision::Deny { .. }));
    assert_eq!(post_exp.matched_rule, "network.destinations.methods");
    assert!(policy
        .matching_destination_rule(
            NetMethod::Post,
            "https",
            "api.github.com",
            443,
            "/repos/org/proj",
            Some("gh_ro"),
        )
        .is_none());

    // Wrong grant on /repos/** MUST also be denied by the more-specific alias!
    let grant_exp = evaluate_action_explained(
        &policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Get,
            url: "https://api.github.com/repos/org/proj".into(),
            grant_id: Some("other_grant".into()),
        },
        None,
    );
    assert!(matches!(grant_exp.decision, Decision::Deny { .. }));
    assert_eq!(grant_exp.matched_rule, "network.destinations.bind_grant");
    assert!(policy
        .matching_destination_rule(
            NetMethod::Get,
            "https",
            "api.github.com",
            443,
            "/repos/org/proj",
            Some("other_grant"),
        )
        .is_none());

    // Allowed GET + bound grant succeeds.
    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://api.github.com/repos/org/proj".into(),
                grant_id: Some("gh_ro".into()),
            },
            None,
        ),
        Decision::Allow
    );

    // Uncovered path (/users/octocat) still matches broad allowed_destinations.
    assert_eq!(
        evaluate_action(
            &policy,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Post,
                url: "https://api.github.com/users/octocat".into(),
                grant_id: None,
            },
            None,
        ),
        Decision::Allow
    );

    // Dual same-host aliases on the SAME path with equal specificity both remain active!
    let dual_same_path = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s2b-h8-dual-equal"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**"]

[[network.destinations]]
alias = "gh_ro"
host = "api.github.com"
methods = ["GET"]
paths = ["/repos/**"]
bind_grant = "gh_ro"

[[network.destinations]]
alias = "gh_rw"
host = "api.github.com"
methods = ["POST"]
paths = ["/repos/**"]
bind_grant = "gh_rw"

[credentials]
allowed_grants = ["gh_ro", "gh_rw"]

[approvals]
require_on_network_post = false
"#,
    )
    .expect("compile dual equal");

    assert_eq!(
        evaluate_action(
            &dual_same_path,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://api.github.com/repos/org/r".into(),
                grant_id: Some("gh_ro".into()),
            },
            None,
        ),
        Decision::Allow
    );
    assert_eq!(
        evaluate_action(
            &dual_same_path,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Post,
                url: "https://api.github.com/repos/org/r".into(),
                grant_id: Some("gh_rw".into()),
            },
            None,
        ),
        Decision::Allow
    );
    assert!(matches!(
        evaluate_action(
            &dual_same_path,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Post,
                url: "https://api.github.com/repos/org/r".into(),
                grant_id: Some("gh_ro".into()),
            },
            None,
        ),
        Decision::Deny { .. }
    ));
    assert!(matches!(
        evaluate_action(
            &dual_same_path,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Delete,
                url: "https://api.github.com/repos/org/r".into(),
                grant_id: None,
            },
            None,
        ),
        Decision::Deny { .. }
    ));
}

#[test]
fn s2b_m1_m2_m4_l1_l2_approvals_session_alias_fs_delete_ro_specificity_and_scope_key() {
    // S2B-M1: with_session_phase(Run) preserves alias host mappings for approvals.require_for.
    let session_alias_pol = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s2b-m1-session-alias"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"

[[network.destinations]]
alias = "gh"
host = "api.github.com"

[session.run]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**"]

[approvals]
require_on_network_post = false

[[approvals.require_for]]
action = "http"
hosts = ["gh"]
reason = "gh alias always requires approval"
"#,
    )
    .expect("compile session alias policy");

    let run_pol = session_alias_pol.with_session_phase(SessionPhase::Run);
    let run_hit = evaluate_action_explained(
        &run_pol,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Get,
            url: "https://api.github.com/repos/a/b".into(),
            grant_id: None,
        },
        None,
    );
    assert!(matches!(run_hit.decision, Decision::RequireApproval { .. }));
    assert_eq!(run_hit.matched_rule, "approvals.require_for.http");

    // S2B-L1: HTTP approval rule with literal host is NOT widened by a wildcard destination alias,
    // and URL-form host specs are normalized via extract_host_from_spec.
    let exact_alias_pol = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s2b-l1-no-widening"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"

[[network.destinations]]
alias = "wild_ex"
host = "*.example.com"

[approvals]
require_on_network_post = false

[[approvals.require_for]]
action = "http"
hosts = ["admin.example.com", "https://billing.example.com:443/v1"]
"#,
    )
    .expect("compile");

    assert!(matches!(
        evaluate_action(
            &exact_alias_pol,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://admin.example.com/v1".into(),
                grant_id: None,
            },
            None,
        ),
        Decision::RequireApproval { .. }
    ));
    assert!(matches!(
        evaluate_action(
            &exact_alias_pol,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://billing.example.com/v1".into(),
                grant_id: None,
            },
            None,
        ),
        Decision::RequireApproval { .. }
    ));
    assert_eq!(
        evaluate_action(
            &exact_alias_pol,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: "https://public.example.com/v1".into(),
                grant_id: None,
            },
            None,
        ),
        Decision::Allow
    );

    // S2B-M2 & S2B-L2: fs_delete / fs.delete approval rules match FsDelete (not FsWrite),
    // invalid action names fail compile, and scope_key is consistently lowercased.
    let fs_del_pol = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s2b-m2-fs-delete"

[execution]
isolation = "L1"

[filesystem]
workspace_write = ["C:\\Work\\Repo"]

[approvals]
require_on_write = false

[[approvals.require_for]]
action = "fs_delete"
paths = ["C:\\Work\\Repo\\**\\keep.txt"]

[[approvals.require_for]]
action = "fs.delete"
paths = ["C:\\Work\\Repo\\**\\keep2.txt"]

[[approvals.require_for]]
action = "fs_write"
paths = ["C:\\Work\\Repo\\**\\Cargo.toml"]
"#,
    )
    .expect("compile fs_delete policy");

    assert_eq!(
        evaluate_action(
            &fs_del_pol,
            &ActionRequest::FsWrite {
                path: r"C:\Work\Repo\keep.txt".into(),
            },
            None,
        ),
        Decision::Allow
    );
    match evaluate_action(
        &fs_del_pol,
        &ActionRequest::FsDelete {
            path: r"C:\Work\Repo\keep.txt".into(),
        },
        None,
    ) {
        Decision::RequireApproval { scope_key, .. } => {
            assert_eq!(scope_key, r"fs_delete:c:\work\repo\keep.txt");
        }
        other => panic!("expected RequireApproval for fs_delete, got {other:?}"),
    }
    assert!(matches!(
        evaluate_action(
            &fs_del_pol,
            &ActionRequest::FsDelete {
                path: r"C:\Work\Repo\keep2.txt".into(),
            },
            None,
        ),
        Decision::RequireApproval { .. }
    ));
    match evaluate_action(
        &fs_del_pol,
        &ActionRequest::FsWrite {
            path: r"C:\Work\Repo\Cargo.toml".into(),
        },
        None,
    ) {
        Decision::RequireApproval { scope_key, .. } => {
            assert_eq!(scope_key, r"fs_write:c:\work\repo\cargo.toml");
        }
        other => panic!("expected RequireApproval for fs_write, got {other:?}"),
    }

    // Typo in ApprovalRule.action fails compile fail-closed.
    assert!(CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "bad-approval-action"
[execution]
isolation = "L1"
[[approvals.require_for]]
action = "fs_writ"
"#,
    )
    .is_err());

    // S2B-M4: 1-char RO subdir `./a` strictly beats RW root `.`!
    let dot_ro_pol = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s2b-m4-dot-ro"

[execution]
isolation = "L1"

[filesystem]
workspace_write = ["."]
workspace_read = ["./a"]

[approvals]
require_on_write = false
"#,
    )
    .expect("compile dot_ro policy");

    let ro_a = evaluate_action_explained(
        &dot_ro_pol,
        &ActionRequest::FsWrite {
            path: "./a/secret.txt".into(),
        },
        None,
    );
    assert!(matches!(ro_a.decision, Decision::Deny { .. }));
    assert_eq!(ro_a.matched_rule, "filesystem.ro_precedence_deny");

    assert_eq!(
        evaluate_action(
            &dot_ro_pol,
            &ActionRequest::FsWrite {
                path: "./b/ok.txt".into(),
            },
            None,
        ),
        Decision::Allow
    );
    assert_eq!(
        evaluate_action(
            &dot_ro_pol,
            &ActionRequest::FsRead {
                path: "./a/secret.txt".into(),
            },
            None,
        ),
        Decision::Allow
    );
}

#[test]
fn s2b_m8_bounds_deny_unknown_fields_duplicate_alias_and_schema_enums() {
    // Direct CompiledPolicy::from_toml_str rejects unknown top-level & nested keys fail-closed.
    assert!(CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "unknown-top"
bogus_key = 1
[execution]
isolation = "L1"
"#,
    )
    .is_err());
    assert!(CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "unknown-nested"
[execution]
isolation = "L1"
deny_lolbin = true
"#,
    )
    .is_err());

    // Enforce minimum: 1 bounds across manifest numeric fields.
    for zero_toml in [
        "version = 1\nname = \"z\"\n[execution]\nmax_output_bytes = 0\n",
        "version = 1\nname = \"z\"\n[execution]\nl2_vsock_port = 0\n",
        "version = 1\nname = \"z\"\n[execution]\n[network]\nmax_bytes_total = 0\n",
        "version = 1\nname = \"z\"\n[execution]\n[network]\nmax_requests = 0\n",
        "version = 1\nname = \"z\"\n[execution]\n[network]\nconnect_timeout_ms = 0\n",
        "version = 1\nname = \"z\"\n[execution]\n[network]\nmax_timeout_ms = 0\n",
        "version = 1\nname = \"z\"\n[execution]\n[[network.destinations]]\nalias = \"a\"\nhost = \"api.example.com\"\nmax_requests = 0\n",
        "version = 1\nname = \"z\"\n[execution]\n[credentials]\nmax_bytes_per_request = 0\n",
        "version = 1\nname = \"z\"\n[execution]\n[approvals]\ndefault_ttl_secs = 0\n",
        "version = 1\nname = \"z\"\n[execution]\n[audit]\nseal_interval_events = 0\n",
    ] {
        assert!(
            CompiledPolicy::from_toml_str(zero_toml).is_err(),
            "expected compile error for zero bound in:\n{zero_toml}"
        );
    }

    // Duplicate case-insensitive destination aliases fail closed at compile time.
    assert!(CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "dup-alias"
[execution]
isolation = "L1"
[[network.destinations]]
alias = "github"
host = "api.github.com"
[[network.destinations]]
alias = "GitHub"
host = "uploads.github.com"
"#,
    )
    .is_err());

    // Schema documents arch_mode aliases and approval action enum, and both aliases validate cleanly.
    let schema = generate_policy_schema_json();
    let arch_enum = schema["properties"]["architecture"]["properties"]["mode"]["enum"]
        .as_array()
        .expect("arch mode enum");
    for mode in [
        "strict_native",
        "allow_arm64ec",
        "allow_prism_x64",
        "allow_emulated_x64",
        "allow_rosetta_x64",
    ] {
        assert!(
            arch_enum.iter().any(|v| v.as_str() == Some(mode)),
            "missing arch_mode enum value '{mode}'"
        );
    }
    let action_enum = schema["properties"]["approvals"]["properties"]["require_for"]["items"]
        ["properties"]["action"]["enum"]
        .as_array()
        .expect("approval action enum");
    for act in [
        "exec",
        "http",
        "fs_write",
        "fs.write",
        "fs_delete",
        "fs.delete",
    ] {
        assert!(
            action_enum.iter().any(|v| v.as_str() == Some(act)),
            "missing approval action enum value '{act}'"
        );
    }

    for alias_mode in ["allow_emulated_x64", "allow_rosetta_x64"] {
        let toml_src = format!(
            "version = 1\nname = \"arch-alias\"\n[architecture]\nmode = \"{alias_mode}\"\n[execution]\nisolation = \"L1\"\n"
        );
        validate_toml_against_schema(&toml_src)
            .unwrap_or_else(|e| panic!("arch mode '{alias_mode}' failed schema validation: {e}"));
    }
}
