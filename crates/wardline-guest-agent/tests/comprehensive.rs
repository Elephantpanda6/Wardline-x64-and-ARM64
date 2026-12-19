#![forbid(unsafe_code)]

use std::fs;
use std::io::{Cursor, ErrorKind, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use wardline_guest_agent::{
    encode_guest_frame, read_guest_frame, resolve_confined_workspace_path, validate_exec_request,
    write_guest_frame, GuestAgentHandler, GuestRequest, GuestResponse, ValidationError,
    GUEST_FIXED_PATH, MAX_ARG_LEN_BYTES, MAX_EXEC_ARGS, MAX_GUEST_FRAME_BYTES, MAX_OUTPUT_BYTES,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wardline-guest-test-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        fs::create_dir_all(&path).expect("create temp guest dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn decode_response_frames(wire: &[u8]) -> Vec<GuestResponse> {
    let mut cur = Cursor::new(wire);
    let mut out = Vec::new();
    loop {
        let mut hdr = [0u8; 4];
        if cur.read_exact(&mut hdr).is_err() {
            break;
        }
        let len = u32::from_le_bytes(hdr) as usize;
        let mut body = vec![0u8; len];
        cur.read_exact(&mut body).expect("read response frame body");
        out.push(serde_json::from_slice(&body).expect("deserialize GuestResponse"));
    }
    out
}

fn svec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

// =========================================================================
// 1. Protocol framing tests
// =========================================================================

#[test]
fn protocol_roundtrips_all_guest_request_variants() {
    let requests = vec![
        GuestRequest::Heartbeat,
        GuestRequest::Metrics,
        GuestRequest::PutFile {
            rel_path: "src/app.rs".into(),
            content_b64: B64.encode(b"fn main() {}"),
            executable: true,
        },
        GuestRequest::GetFile {
            rel_path: "src/app.rs".into(),
            max_bytes: Some(1024),
        },
        GuestRequest::Exec {
            executable: "cargo".into(),
            args: svec(&["check", "--quiet"]),
            working_dir: Some("sub".into()),
            env: vec![("LANG".into(), "C".into())],
            timeout_ms: Some(5000),
        },
        GuestRequest::Shutdown,
    ];

    let mut wire = Vec::new();
    for req in &requests {
        write_guest_frame(&mut wire, req).expect("write request frame");
    }

    let mut reader = Cursor::new(wire);
    let mut decoded = Vec::new();
    while let Some(r) = read_guest_frame(&mut reader).expect("read frame") {
        decoded.push(r);
    }
    assert_eq!(decoded, requests);
    // Subsequent read at clean EOF returns Ok(None).
    assert_eq!(read_guest_frame(&mut reader).expect("eof"), None);
}

#[test]
fn protocol_roundtrips_all_guest_response_variants() {
    let responses = vec![
        GuestResponse::HeartbeatAck {
            pid: 42,
            workspace: "/workspace".into(),
        },
        GuestResponse::MetricsAck {
            pid: 42,
            exec_count: 3,
            put_file_count: 2,
            get_file_count: 5,
        },
        GuestResponse::PutFileOk {
            rel_path: "a.txt".into(),
            bytes_written: 12,
        },
        GuestResponse::GetFileOk {
            rel_path: "a.txt".into(),
            content_b64: B64.encode(b"hello"),
            truncated: false,
        },
        GuestResponse::ExecResult {
            exit_code: 0,
            stdout_b64: B64.encode(b"ok\n"),
            stderr_b64: String::new(),
            timed_out: false,
            truncated: false,
            stdout_truncated: false,
            stderr_truncated: false,
        },
        GuestResponse::ShutdownAck,
        GuestResponse::Error {
            code: "validation_failed".into(),
            message: "blocked".into(),
        },
    ];

    let mut wire = Vec::new();
    for resp in &responses {
        write_guest_frame(&mut wire, resp).expect("write response frame");
    }
    assert_eq!(decode_response_frames(&wire), responses);
}

#[test]
fn protocol_rejects_zero_length_oversized_truncated_and_malformed_json_frames() {
    // Zero-length header
    let zero_hdr = 0u32.to_le_bytes();
    let err_zero = read_guest_frame(&mut Cursor::new(zero_hdr)).expect_err("zero len");
    assert_eq!(err_zero.kind(), ErrorKind::InvalidData);

    // Oversized header (MAX_GUEST_FRAME_BYTES + 1)
    let over_hdr = ((MAX_GUEST_FRAME_BYTES as u32) + 1).to_le_bytes();
    let err_over = read_guest_frame(&mut Cursor::new(over_hdr)).expect_err("over len");
    assert_eq!(err_over.kind(), ErrorKind::InvalidData);

    // Truncated body
    let mut trunc = Vec::new();
    trunc.extend_from_slice(&10u32.to_le_bytes());
    trunc.extend_from_slice(b"short");
    let err_trunc = read_guest_frame(&mut Cursor::new(trunc)).expect_err("truncated body");
    assert_eq!(err_trunc.kind(), ErrorKind::UnexpectedEof);

    // Malformed JSON
    let bad_body = b"{not-json";
    let mut bad_frame = Vec::new();
    bad_frame.extend_from_slice(&(bad_body.len() as u32).to_le_bytes());
    bad_frame.extend_from_slice(bad_body);
    let err_json = read_guest_frame(&mut Cursor::new(bad_frame)).expect_err("malformed json");
    assert_eq!(err_json.kind(), ErrorKind::InvalidData);
}

#[test]
fn protocol_encode_rejects_frame_exceeding_max_guest_frame_bytes() {
    let huge = GuestRequest::PutFile {
        rel_path: "big.bin".into(),
        content_b64: "A".repeat(MAX_GUEST_FRAME_BYTES + 64),
        executable: false,
    };
    let err = encode_guest_frame(&huge).expect_err("oversized encode");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

// =========================================================================
// 2. Validator tests (PATH/env/argv_shield/confinement)
// =========================================================================

#[test]
fn validator_fixed_path_constant_is_standard_system_path() {
    assert!(GUEST_FIXED_PATH.contains("/usr/bin"));
    assert!(GUEST_FIXED_PATH.contains("/bin"));
    assert!(!GUEST_FIXED_PATH.contains('.'));
    const {
        assert!(MAX_OUTPUT_BYTES >= 1024 * 1024);
        assert!(MAX_OUTPUT_BYTES.div_ceil(3) * 4 * 2 + 4096 <= MAX_GUEST_FRAME_BYTES);
    }
}

#[test]
fn validator_blocks_path_home_and_all_dangerous_loader_shell_runtime_env_keys() {
    for forbidden in [
        "PATH",
        "path",
        "HOME",
        "home",
        "LD_PRELOAD",
        "ld_preload",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "BASH_ENV",
        "ENV",
        "IFS",
        "SHELLOPTS",
        "PS4",
        "SYSTEMROOT",
        "WINDIR",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "NODE_OPTIONS",
    ] {
        let err = validate_exec_request(
            "cargo",
            &[],
            None,
            &[(forbidden.into(), "secret:dummy".into())],
        )
        .expect_err("forbidden env key must be blocked even with secret: placeholder");
        assert!(
            matches!(err, ValidationError::InvalidExec(_)),
            "expected InvalidExec for '{forbidden}', got {err:?}"
        );
    }
}

#[test]
fn validator_allows_safe_env_keys_and_secret_placeholders_only() {
    let safe_env = vec![
        ("LANG".into(), "C.UTF-8".into()),
        ("LC_ALL".into(), "C".into()),
        ("TZ".into(), "UTC".into()),
        ("TERM".into(), "xterm-256color".into()),
        ("TMPDIR".into(), "/tmp".into()),
        ("NO_COLOR".into(), "1".into()),
        ("RUST_BACKTRACE".into(), "1".into()),
        ("CI".into(), "true".into()),
        ("GITHUB_TOKEN".into(), "secret:gh_ro".into()),
    ];
    validate_exec_request("cargo", &svec(&["--version"]), None, &safe_env)
        .expect("safe env and secret placeholder permitted");

    // Raw literal value on non-safe key rejected as LiteralSecretInEnv.
    assert!(matches!(
        validate_exec_request(
            "cargo",
            &[],
            None,
            &[("OPENAI_API_KEY".into(), "sk-raw-secret".into())]
        ),
        Err(ValidationError::LiteralSecretInEnv(k)) if k == "OPENAI_API_KEY"
    ));

    // Bare "secret:" with empty grant ID is NOT a valid placeholder!
    assert!(matches!(
        validate_exec_request(
            "cargo",
            &[],
            None,
            &[("OPENAI_API_KEY".into(), "secret:".into())]
        ),
        Err(ValidationError::LiteralSecretInEnv(_))
    ));
}

#[test]
fn validator_blocks_malformed_env_keys_and_control_chars() {
    for (k, v) in [
        ("", "x"),
        ("BAD=KEY", "x"),
        ("LANG\0X", "C"),
        ("LANG", "C\0bad"),
        ("LANG", "C\r\nINJECT=1"),
    ] {
        assert!(matches!(
            validate_exec_request("cargo", &[], None, &[(k.into(), v.into())]),
            Err(ValidationError::InvalidExec(_))
        ));
    }
}

#[test]
fn validator_enforces_argv_shield_against_shells_interpreters_and_wrappers() {
    let blocked_cmds: Vec<(&str, Vec<&str>)> = vec![
        ("sh", vec!["-c", "id"]),
        ("sh", vec!["payload.sh"]),
        ("bash", vec!["-c", "whoami"]),
        ("cmd.exe", vec!["/c", "whoami"]),
        ("powershell.exe", vec!["-EncodedCommand", "SQBE"]),
        ("python3", vec!["-c", "import os"]),
        ("python3", vec!["-m", "http.server"]),
        ("node", vec!["-e", "process.exit(0)"]),
        ("node", vec!["-P", "1+1"]),
        ("perl", vec!["-e", "system('id')"]),
        ("ruby", vec!["-e", "puts 1"]),
        ("awk", vec!["{print}"]),
        ("env", vec!["-S", "sh -c id"]),
        ("env", vec!["timeout", "5", "sudo", "sh", "-c", "id"]),
    ];

    for (exe, args) in blocked_cmds {
        let err = validate_exec_request(exe, &svec(&args), None, &[])
            .expect_err("argv_shield should block command");
        assert!(
            matches!(err, ValidationError::InvalidExec(_)),
            "expected InvalidExec for {exe} {args:?}, got {err:?}"
        );
    }
}

#[test]
fn validator_enforces_exec_arg_count_length_and_nul_limits() {
    assert!(validate_exec_request("", &[], None, &[]).is_err());
    assert!(validate_exec_request("git\n", &[], None, &[]).is_err());
    assert!(validate_exec_request("git", &["a\0b".into()], None, &[]).is_err());
    assert!(validate_exec_request("git", &[], Some("sub\0dir"), &[]).is_err());

    let too_many_args = vec!["x".to_string(); MAX_EXEC_ARGS + 1];
    assert!(validate_exec_request("git", &too_many_args, None, &[]).is_err());

    let oversized_arg = vec!["a".repeat(MAX_ARG_LEN_BYTES + 1)];
    assert!(validate_exec_request("git", &oversized_arg, None, &[]).is_err());

    let oversized_exe = "a".repeat(MAX_ARG_LEN_BYTES + 1);
    assert!(validate_exec_request(&oversized_exe, &[], None, &[]).is_err());
}

#[test]
fn resolve_confined_workspace_path_allows_nested_relative_and_blocks_escapes() {
    let dir = TempDirGuard::new("confine");

    let ok = resolve_confined_workspace_path(&dir.path, "sub/./file.txt").expect("valid rel path");
    assert_eq!(ok, dir.path.join("sub").join("file.txt"));

    for bad in [
        "",
        "../outside.txt",
        "sub/../../outside.txt",
        "/etc/passwd",
        r"\Windows\System32",
        r"C:\Windows\System32",
        "file.txt:hidden",
        "sub\0evil.txt",
    ] {
        let err = resolve_confined_workspace_path(&dir.path, bad)
            .expect_err("path escape must be rejected");
        assert!(
            matches!(err, ValidationError::PathViolation(_)),
            "expected PathViolation for '{bad}', got {err:?}"
        );
    }
}

#[test]
fn resolve_confined_workspace_path_blocks_escaping_symlink() {
    let dir = TempDirGuard::new("symlink");
    let outside = TempDirGuard::new("outside");
    let secret = outside.path.join("secret.txt");
    fs::write(&secret, b"top-secret").expect("write outside file");
    let link_path = dir.path.join("escape_link");

    #[cfg(unix)]
    let link_res = std::os::unix::fs::symlink(&secret, &link_path);
    #[cfg(windows)]
    let link_res = std::os::windows::fs::symlink_file(&secret, &link_path);

    if link_res.is_ok() {
        let err = resolve_confined_workspace_path(&dir.path, "escape_link")
            .expect_err("symlink inside workspace must be rejected");
        assert!(matches!(err, ValidationError::PathViolation(_)));
    }
}

// =========================================================================
// 3. GuestAgentHandler tests
// =========================================================================

#[test]
fn handler_heartbeat_and_shutdown_return_expected_flags() {
    let dir = TempDirGuard::new("hb-shut");
    let mut handler = GuestAgentHandler::new(&dir.path);
    assert_eq!(handler.workspace_root(), dir.path.as_path());

    let (hb, should_stop) = handler.handle(GuestRequest::Heartbeat);
    assert!(!should_stop);
    match hb {
        GuestResponse::HeartbeatAck { pid, workspace } => {
            assert_eq!(pid, std::process::id());
            assert_eq!(workspace, dir.path.display().to_string());
        }
        other => panic!("expected HeartbeatAck, got {other:?}"),
    }

    let (shut, should_stop_2) = handler.handle(GuestRequest::Shutdown);
    assert!(should_stop_2);
    assert_eq!(shut, GuestResponse::ShutdownAck);
}

#[test]
fn handler_put_file_and_get_file_roundtrip_overwrite_and_truncation() {
    let dir = TempDirGuard::new("put-get");
    let mut handler = GuestAgentHandler::new(&dir.path);

    // Put nested file
    let (r1, stop1) = handler.handle(GuestRequest::PutFile {
        rel_path: "nested/dir/data.bin".into(),
        content_b64: B64.encode(b"0123456789abcdef"),
        executable: false,
    });
    assert!(!stop1);
    assert_eq!(
        r1,
        GuestResponse::PutFileOk {
            rel_path: "nested/dir/data.bin".into(),
            bytes_written: 16,
        }
    );

    // Full GetFile (not truncated)
    let (g1, _) = handler.handle(GuestRequest::GetFile {
        rel_path: "nested/dir/data.bin".into(),
        max_bytes: Some(16),
    });
    assert_eq!(
        g1,
        GuestResponse::GetFileOk {
            rel_path: "nested/dir/data.bin".into(),
            content_b64: B64.encode(b"0123456789abcdef"),
            truncated: false,
        }
    );

    // Truncated GetFile (max_bytes = 6 < 16)
    let (g2, _) = handler.handle(GuestRequest::GetFile {
        rel_path: "nested/dir/data.bin".into(),
        max_bytes: Some(6),
    });
    assert_eq!(
        g2,
        GuestResponse::GetFileOk {
            rel_path: "nested/dir/data.bin".into(),
            content_b64: B64.encode(b"012345"),
            truncated: true,
        }
    );

    // Atomic overwrite replaces existing content cleanly.
    let (r2, _) = handler.handle(GuestRequest::PutFile {
        rel_path: "nested/dir/data.bin".into(),
        content_b64: B64.encode(b"new"),
        executable: true,
    });
    assert!(matches!(
        r2,
        GuestResponse::PutFileOk {
            bytes_written: 3,
            ..
        }
    ));
    assert_eq!(
        fs::read(dir.path.join("nested").join("dir").join("data.bin")).expect("read overwritten"),
        b"new"
    );
}

#[test]
fn handler_put_file_rejects_invalid_base64_and_traversal() {
    let dir = TempDirGuard::new("put-err");
    let mut handler = GuestAgentHandler::new(&dir.path);

    let (r_b64, _) = handler.handle(GuestRequest::PutFile {
        rel_path: "ok.txt".into(),
        content_b64: "!!!not-valid-base64!!!".into(),
        executable: false,
    });
    assert!(matches!(
        r_b64,
        GuestResponse::Error { ref code, .. } if code == "invalid_base64"
    ));

    let (r_trav, _) = handler.handle(GuestRequest::PutFile {
        rel_path: "../escape.txt".into(),
        content_b64: B64.encode(b"bad"),
        executable: false,
    });
    assert!(matches!(
        r_trav,
        GuestResponse::Error { ref code, .. } if code == "path_violation"
    ));
}

#[test]
fn handler_get_file_rejects_traversal_and_missing_file() {
    let dir = TempDirGuard::new("get-err");
    let mut handler = GuestAgentHandler::new(&dir.path);

    let (r_trav, _) = handler.handle(GuestRequest::GetFile {
        rel_path: "../../etc/passwd".into(),
        max_bytes: None,
    });
    assert!(matches!(
        r_trav,
        GuestResponse::Error { ref code, .. } if code == "path_violation"
    ));

    let (r_miss, _) = handler.handle(GuestRequest::GetFile {
        rel_path: "does_not_exist.txt".into(),
        max_bytes: None,
    });
    assert!(matches!(
        r_miss,
        GuestResponse::Error { ref code, .. } if code == "io_error"
    ));
}

#[test]
fn handler_metrics_increments_put_get_and_exec_counters() {
    let dir = TempDirGuard::new("metrics");
    let mut handler = GuestAgentHandler::new(&dir.path);

    let (m0, _) = handler.handle(GuestRequest::Metrics);
    assert_eq!(
        m0,
        GuestResponse::MetricsAck {
            pid: std::process::id(),
            exec_count: 0,
            put_file_count: 0,
            get_file_count: 0,
        }
    );

    let _ = handler.handle(GuestRequest::PutFile {
        rel_path: "a.txt".into(),
        content_b64: B64.encode(b"hi"),
        executable: false,
    });
    let _ = handler.handle(GuestRequest::GetFile {
        rel_path: "a.txt".into(),
        max_bytes: None,
    });
    let _ = handler.handle(GuestRequest::GetFile {
        rel_path: "a.txt".into(),
        max_bytes: Some(1),
    });
    let _ = handler.handle(GuestRequest::Exec {
        executable: "sh".into(),
        args: svec(&["-c", "id"]),
        working_dir: None,
        env: vec![],
        timeout_ms: None,
    });

    let (m1, _) = handler.handle(GuestRequest::Metrics);
    assert_eq!(
        m1,
        GuestResponse::MetricsAck {
            pid: std::process::id(),
            exec_count: 1,
            put_file_count: 1,
            get_file_count: 2,
        }
    );
}

#[test]
fn handler_exec_runs_safe_binary_and_captures_stdout() {
    let dir = TempDirGuard::new("exec-ok");
    let mut handler = GuestAgentHandler::new(&dir.path);

    let (exe, args): (&str, Vec<String>) = if cfg!(windows) {
        ("whoami.exe", vec![])
    } else {
        ("/usr/bin/id", vec![])
    };

    let (resp, should_stop) = handler.handle(GuestRequest::Exec {
        executable: exe.into(),
        args,
        working_dir: None,
        env: vec![
            ("LANG".into(), "C".into()),
            ("UNUSED_TOKEN".into(), "secret:gh_ro".into()),
        ],
        timeout_ms: Some(5000),
    });
    assert!(!should_stop);
    match resp {
        GuestResponse::ExecResult {
            exit_code,
            stdout_b64,
            timed_out,
            truncated,
            stdout_truncated,
            stderr_truncated,
            ..
        } => {
            assert_eq!(exit_code, 0);
            assert!(!timed_out);
            assert!(!truncated);
            assert!(!stdout_truncated);
            assert!(!stderr_truncated);
            let out = B64.decode(stdout_b64).expect("decode stdout");
            assert!(!out.is_empty());
        }
        other => panic!("expected ExecResult, got {other:?}"),
    }
}

#[test]
fn handler_exec_enforces_timeout_and_kills_long_running_child() {
    let dir = TempDirGuard::new("exec-timeout");
    let mut handler = GuestAgentHandler::new(&dir.path);

    let (exe, args): (&str, Vec<String>) = if cfg!(windows) {
        ("ping.exe", svec(&["-n", "6", "127.0.0.1"]))
    } else {
        ("sleep", svec(&["5"]))
    };

    let (resp, _) = handler.handle(GuestRequest::Exec {
        executable: exe.into(),
        args,
        working_dir: None,
        env: vec![],
        timeout_ms: Some(120),
    });
    match resp {
        GuestResponse::ExecResult {
            exit_code,
            timed_out,
            ..
        } => {
            assert!(timed_out, "expected child process to time out");
            assert!(
                exit_code >= 0,
                "expected non-negative exit code, got {exit_code}"
            );
        }
        other => panic!("expected ExecResult(timed_out=true), got {other:?}"),
    }
}

#[test]
fn handler_exec_rejects_escaping_working_dir_and_nonexistent_binary() {
    let dir = TempDirGuard::new("exec-err");
    let mut handler = GuestAgentHandler::new(&dir.path);

    let (r_wd, _) = handler.handle(GuestRequest::Exec {
        executable: "cargo".into(),
        args: vec![],
        working_dir: Some("../outside".into()),
        env: vec![],
        timeout_ms: None,
    });
    assert!(matches!(
        r_wd,
        GuestResponse::Error { ref code, .. } if code == "path_violation"
    ));

    let (r_spawn, _) = handler.handle(GuestRequest::Exec {
        executable: "wardline_nonexistent_guest_binary_xyz".into(),
        args: vec![],
        working_dir: None,
        env: vec![],
        timeout_ms: Some(1000),
    });
    assert!(matches!(
        r_spawn,
        GuestResponse::Error { ref code, .. } if code == "spawn_failed"
    ));
}

#[test]
fn handler_exec_rejects_validation_errors_with_validation_failed_code() {
    let dir = TempDirGuard::new("exec-val");
    let mut handler = GuestAgentHandler::new(&dir.path);

    let (resp, _) = handler.handle(GuestRequest::Exec {
        executable: "python3".into(),
        args: svec(&["-c", "print(1)"]),
        working_dir: None,
        env: vec![],
        timeout_ms: None,
    });
    assert!(matches!(
        resp,
        GuestResponse::Error { ref code, .. } if code == "validation_failed"
    ));
}

#[test]
fn handler_serve_framed_stops_immediately_on_shutdown_ignoring_trailing_requests() {
    let dir = TempDirGuard::new("serve-framed");
    let mut wire = Vec::new();
    write_guest_frame(&mut wire, &GuestRequest::Heartbeat).expect("f1");
    write_guest_frame(&mut wire, &GuestRequest::Shutdown).expect("f2");
    // Trailing PutFile AFTER Shutdown must never execute!
    write_guest_frame(
        &mut wire,
        &GuestRequest::PutFile {
            rel_path: "should_not_exist.txt".into(),
            content_b64: B64.encode(b"nope"),
            executable: false,
        },
    )
    .expect("f3");

    let mut reader = Cursor::new(wire);
    let mut out = Vec::new();
    let mut handler = GuestAgentHandler::new(&dir.path);
    handler.serve_framed(&mut reader, &mut out).expect("serve");

    let responses = decode_response_frames(&out);
    assert_eq!(responses.len(), 2);
    assert!(matches!(responses[0], GuestResponse::HeartbeatAck { .. }));
    assert_eq!(responses[1], GuestResponse::ShutdownAck);
    assert!(!dir.path.join("should_not_exist.txt").exists());
}

#[test]
fn handler_put_file_empty_payload_succeeds_and_reads_back_empty() {
    let dir = TempDirGuard::new("put-empty");
    let mut handler = GuestAgentHandler::new(&dir.path);

    let (r, _) = handler.handle(GuestRequest::PutFile {
        rel_path: "empty.txt".into(),
        content_b64: String::new(),
        executable: false,
    });
    assert_eq!(
        r,
        GuestResponse::PutFileOk {
            rel_path: "empty.txt".into(),
            bytes_written: 0,
        }
    );

    let (g, _) = handler.handle(GuestRequest::GetFile {
        rel_path: "empty.txt".into(),
        max_bytes: Some(100),
    });
    assert_eq!(
        g,
        GuestResponse::GetFileOk {
            rel_path: "empty.txt".into(),
            content_b64: String::new(),
            truncated: false,
        }
    );
}

#[test]
fn handler_exec_works_inside_relative_subdirectory_working_dir() {
    let dir = TempDirGuard::new("exec-subdir");
    let sub = dir.path.join("sub");
    fs::create_dir_all(&sub).expect("create subdir");
    let mut handler = GuestAgentHandler::new(&dir.path);

    let exe = if cfg!(windows) {
        "whoami.exe"
    } else {
        "/usr/bin/id"
    };

    let (resp, _) = handler.handle(GuestRequest::Exec {
        executable: exe.into(),
        args: vec![],
        working_dir: Some("sub".into()),
        env: vec![],
        timeout_ms: Some(5000),
    });
    assert!(matches!(
        resp,
        GuestResponse::ExecResult { exit_code: 0, .. }
    ));
}

#[test]
fn protocol_read_frame_rejects_partial_length_header_as_eof() {
    // Fewer than 4 bytes triggers UnexpectedEof which read_guest_frame treats as clean EOF None.
    let mut cur = Cursor::new(&[0x01u8, 0x02][..]);
    assert_eq!(read_guest_frame(&mut cur).expect("short header eof"), None);
}

#[test]
fn validator_and_handler_reject_dot_only_paths_and_reserved_dos_names() {
    let dir = TempDirGuard::new("dot-and-dos");
    let mut handler = GuestAgentHandler::new(&dir.path);

    // Dot-only paths must be rejected so PutFile/GetFile can never resolve workspace_root itself
    // or escape into workspace_root.parent().
    for dot_path in [".", "./", "./.", "././."] {
        assert!(
            matches!(
                resolve_confined_workspace_path(&dir.path, dot_path),
                Err(ValidationError::PathViolation(_))
            ),
            "expected PathViolation for '{dot_path}'"
        );
        let (put_r, _) = handler.handle(GuestRequest::PutFile {
            rel_path: dot_path.into(),
            content_b64: B64.encode(b"nope"),
            executable: false,
        });
        assert!(matches!(
            put_r,
            GuestResponse::Error { ref code, .. } if code == "path_violation"
        ));
        let (get_r, _) = handler.handle(GuestRequest::GetFile {
            rel_path: dot_path.into(),
            max_bytes: None,
        });
        assert!(matches!(
            get_r,
            GuestResponse::Error { ref code, .. } if code == "path_violation"
        ));
    }

    // Reserved Windows DOS device names (including with extensions or trailing spaces/dots).
    for reserved in [
        "CON",
        "con.txt",
        "PRN",
        "AUX.log",
        "nul",
        "sub/NUL.rs",
        "sub/COM1",
        "sub/com9.bin",
        "LPT1",
        "sub/lpt9.txt",
        "CON .txt",
        "nul.",
    ] {
        assert!(
            matches!(
                resolve_confined_workspace_path(&dir.path, reserved),
                Err(ValidationError::PathViolation(_))
            ),
            "expected PathViolation for reserved DOS name '{reserved}'"
        );
    }
}

#[test]
fn validator_enforces_rel_path_and_env_length_caps_and_error_frame_truncation() {
    let dir = TempDirGuard::new("caps");

    let huge_rel = "a".repeat(wardline_guest_agent::protocol::MAX_REL_PATH_BYTES + 1);
    assert!(matches!(
        resolve_confined_workspace_path(&dir.path, &huge_rel),
        Err(ValidationError::PathViolation(_))
    ));
    assert!(matches!(
        validate_exec_request("cargo", &[], Some(&huge_rel), &[]),
        Err(ValidationError::InvalidExec(_))
    ));

    let huge_key = "K".repeat(MAX_ARG_LEN_BYTES + 1);
    assert!(matches!(
        validate_exec_request("cargo", &[], None, &[(huge_key, "secret:g".into())]),
        Err(ValidationError::InvalidExec(_))
    ));

    let huge_val = "V".repeat(MAX_ARG_LEN_BYTES + 1);
    assert!(matches!(
        validate_exec_request("cargo", &[], None, &[("LANG".into(), huge_val)]),
        Err(ValidationError::InvalidExec(_))
    ));

    // Encoding a GuestResponse::Error with an oversized message must truncate to <= 4096 bytes
    // and never fail with frame overflow.
    let huge_err = GuestResponse::Error {
        code: "io_error".into(),
        message: "Z".repeat(MAX_GUEST_FRAME_BYTES + 1024),
    };
    let wire = encode_guest_frame(&huge_err).expect("oversized Error must truncate cleanly");
    let decoded = decode_response_frames(&wire);
    assert_eq!(decoded.len(), 1);
    match &decoded[0] {
        GuestResponse::Error { message, .. } => {
            assert!(message.len() <= wardline_guest_agent::protocol::MAX_ERROR_MESSAGE_BYTES);
        }
        other => panic!("expected Error, got {other:?}"),
    }
}

#[test]
fn handler_get_file_and_put_file_reject_directories_reparse_and_unix_fifos() {
    let dir = TempDirGuard::new("non-reg");
    let sub = dir.path.join("subdir");
    fs::create_dir_all(&sub).expect("create subdir");
    let mut handler = GuestAgentHandler::new(&dir.path);

    let (get_dir, _) = handler.handle(GuestRequest::GetFile {
        rel_path: "subdir".into(),
        max_bytes: None,
    });
    assert!(matches!(
        get_dir,
        GuestResponse::Error { ref code, .. } if code == "path_violation"
    ));

    let (put_dir, _) = handler.handle(GuestRequest::PutFile {
        rel_path: "subdir".into(),
        content_b64: B64.encode(b"overwrite-dir"),
        executable: false,
    });
    assert!(matches!(
        put_dir,
        GuestResponse::Error { ref code, .. } if code == "path_violation"
    ));

    #[cfg(windows)]
    {
        let outside = TempDirGuard::new("win-junction-outside");
        fs::write(outside.path.join("secret.txt"), b"outside").expect("write outside");
        let junction = dir.path.join("junc");
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &outside.path.to_string_lossy(),
            ])
            .status()
            .expect("mklink /J");
        assert!(status.success(), "mklink /J failed");

        assert!(matches!(
            resolve_confined_workspace_path(&dir.path, "junc/secret.txt"),
            Err(ValidationError::PathViolation(_))
        ));
        let (get_junc, _) = handler.handle(GuestRequest::GetFile {
            rel_path: "junc/secret.txt".into(),
            max_bytes: None,
        });
        assert!(matches!(
            get_junc,
            GuestResponse::Error { ref code, .. } if code == "path_violation"
        ));
        let (put_junc, _) = handler.handle(GuestRequest::PutFile {
            rel_path: "junc/pwn.txt".into(),
            content_b64: B64.encode(b"bad"),
            executable: false,
        });
        assert!(matches!(
            put_junc,
            GuestResponse::Error { ref code, .. } if code == "path_violation"
        ));
        assert!(!outside.path.join("pwn.txt").exists());
    }

    #[cfg(unix)]
    {
        let fifo = dir.path.join("test.fifo");
        if let Ok(st) = std::process::Command::new("mkfifo").arg(&fifo).status() {
            if st.success() {
                let (get_fifo, _) = handler.handle(GuestRequest::GetFile {
                    rel_path: "test.fifo".into(),
                    max_bytes: Some(64),
                });
                assert!(matches!(
                    get_fifo,
                    GuestResponse::Error { ref code, .. } if code == "path_violation"
                ));
            }
        }
    }
}

#[test]
fn handler_exec_accepts_dot_and_null_working_dir_while_file_ops_still_reject_dot() {
    let dir = TempDirGuard::new("exec-dot-null");
    let mut handler = GuestAgentHandler::new(&dir.path);

    let exe = if cfg!(windows) {
        "whoami.exe"
    } else {
        "/usr/bin/id"
    };

    for wd in [None, Some(".".to_string())] {
        let (resp, should_stop) = handler.handle(GuestRequest::Exec {
            executable: exe.into(),
            args: vec![],
            working_dir: wd.clone(),
            env: vec![("LANG".into(), "C".into())],
            timeout_ms: Some(5000),
        });
        assert!(!should_stop);
        assert!(
            matches!(resp, GuestResponse::ExecResult { exit_code: 0, .. }),
            "expected Exec with working_dir={wd:?} to succeed, got {resp:?}"
        );
    }

    // PutFile and GetFile MUST continue rejecting "." via resolve_confined_workspace_path.
    assert!(matches!(
        resolve_confined_workspace_path(&dir.path, "."),
        Err(ValidationError::PathViolation(_))
    ));
    let (put_dot, _) = handler.handle(GuestRequest::PutFile {
        rel_path: ".".into(),
        content_b64: B64.encode(b"blocked"),
        executable: false,
    });
    assert!(matches!(
        put_dot,
        GuestResponse::Error { ref code, .. } if code == "path_violation"
    ));
    let (get_dot, _) = handler.handle(GuestRequest::GetFile {
        rel_path: ".".into(),
        max_bytes: None,
    });
    assert!(matches!(
        get_dot,
        GuestResponse::Error { ref code, .. } if code == "path_violation"
    ));
}

#[test]
fn serve_framed_executes_exact_l2_host_wire_format_json_with_null_and_dot_working_dir() {
    let dir = TempDirGuard::new("l2-wire-compat");
    let exe = if cfg!(windows) {
        "whoami.exe"
    } else {
        "/usr/bin/id"
    };

    // Exact JSON payloads produced by l2_firecracker / l2_vz / l2_hcs host runners.
    let wire_payload_null = serde_json::json!({
        "op": "exec",
        "executable": exe,
        "args": [],
        "env": [["LANG", "C"]],
        "working_dir": serde_json::Value::Null,
        "timeout_ms": 5000u32,
    });
    let wire_payload_dot = serde_json::json!({
        "op": "exec",
        "executable": exe,
        "args": [],
        "env": [["LANG", "C"]],
        "working_dir": ".",
        "timeout_ms": 5000u32,
    });

    let mut wire = Vec::new();
    for payload in [&wire_payload_null, &wire_payload_dot] {
        let body = serde_json::to_vec(payload).expect("serialize raw L2 wire JSON");
        wire.extend_from_slice(&(body.len() as u32).to_le_bytes());
        wire.extend_from_slice(&body);
    }

    let mut reader = Cursor::new(wire);
    let mut out = Vec::new();
    let mut handler = GuestAgentHandler::new(&dir.path);
    handler
        .serve_framed(&mut reader, &mut out)
        .expect("serve raw L2 wire frames");

    let responses = decode_response_frames(&out);
    assert_eq!(responses.len(), 2);
    for (idx, resp) in responses.iter().enumerate() {
        match resp {
            GuestResponse::ExecResult {
                exit_code,
                stdout_b64,
                timed_out,
                ..
            } => {
                assert_eq!(*exit_code, 0, "frame {idx} exit_code");
                assert!(!timed_out, "frame {idx} timed_out");
                assert!(
                    !B64.decode(stdout_b64).expect("decode stdout").is_empty(),
                    "frame {idx} expected non-empty stdout"
                );
            }
            other => panic!("frame {idx}: expected ExecResult, got {other:?}"),
        }
    }
}

#[test]
fn protocol_read_frame_rejects_truncated_max_length_frame_without_giant_allocation() {
    // 4-byte header claiming MAX_GUEST_FRAME_BYTES (4 MiB) followed by immediate EOF.
    let mut wire = Vec::with_capacity(4);
    wire.extend_from_slice(&(MAX_GUEST_FRAME_BYTES as u32).to_le_bytes());
    let err = read_guest_frame(&mut Cursor::new(wire)).expect_err("truncated 4 MiB frame");
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);

    // 4-byte header claiming MAX_GUEST_FRAME_BYTES followed by only 8 bytes then EOF.
    let mut wire_partial = Vec::with_capacity(12);
    wire_partial.extend_from_slice(&(MAX_GUEST_FRAME_BYTES as u32).to_le_bytes());
    wire_partial.extend_from_slice(b"{\"op\":\"h");
    let err_partial =
        read_guest_frame(&mut Cursor::new(wire_partial)).expect_err("partial 4 MiB frame");
    assert_eq!(err_partial.kind(), ErrorKind::UnexpectedEof);
}
