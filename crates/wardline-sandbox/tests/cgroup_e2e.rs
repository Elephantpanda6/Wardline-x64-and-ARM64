#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use uuid::Uuid;
use wardline_core::IsolationLevel;
use wardline_sandbox::cgroup::{
    candidate_cgroup_parents, parse_proc_self_cgroup_v2, CgroupLimits, CgroupScope,
};
use wardline_sandbox::driver::{
    select_backend_for_tier, IsolationBackend, NativeEngineBackend, SandboxInitError,
};
use wardline_sandbox::{
    engine_identity, probe_capabilities, spawn_isolated, spawn_streaming, EngineStatus,
    HostCapabilitiesRaw, SpawnConfig, TIER_BIT_L0, TIER_BIT_L1, TIER_BIT_L2, WARDLINE_ABI_VERSION,
};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "wardline_cg_e2e_{}_{}_{}",
            tag,
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn synthetic_caps(os_kind: u8, tier_mask: u32, arm64_ext_flags: u8) -> HostCapabilitiesRaw {
    HostCapabilitiesRaw {
        struct_size: 48,
        abi_version: WARDLINE_ABI_VERSION,
        arch: 1,
        os_build_number: 26300,
        page_size: 4096,
        tier_support_mask: tier_mask,
        feature_flags: 0,
        is_wow64_emulated: 0,
        cet_shadow_stack_supported: 0,
        pac_bti_available: 0,
        hyperv_hcs_available: u8::from((tier_mask & TIER_BIT_L2) != 0),
        appcontainer_supported: u8::from((tier_mask & TIER_BIT_L1) != 0),
        job_object_iocp_supported: 1,
        os_kind,
        arm64_ext_flags,
        landlock_abi: 0,
        cgroup_v2_available: 0,
        reserved: [0; 6],
    }
}

#[cfg(windows)]
fn win_system32_exe(name: &str) -> String {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    Path::new(&sys_root)
        .join("System32")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

#[cfg(unix)]
fn unix_bin(candidates: &[&str]) -> String {
    for c in candidates {
        if Path::new(c).is_file() {
            return (*c).to_string();
        }
    }
    candidates[0].to_string()
}

fn base_l0_config(work_dir: &Path) -> SpawnConfig {
    #[cfg(windows)]
    let env_pairs = vec![
        (
            "SystemRoot".into(),
            std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string()),
        ),
        ("PATH".into(), r"C:\Windows\System32".into()),
    ];
    #[cfg(unix)]
    let env_pairs = vec![("PATH".into(), "/usr/bin:/bin".into())];

    SpawnConfig {
        working_dir: work_dir.to_string_lossy().into_owned(),
        env_pairs,
        isolation: IsolationLevel::L0,
        timeout_ms: 5_000,
        max_memory_bytes: 256 * 1024 * 1024,
        max_processes: 8,
        cpu_rate_percent: 80,
        enable_acg: false,
        enable_cet: false,
        ..Default::default()
    }
}

fn build_stdin_echo_cfg(work_dir: &Path) -> SpawnConfig {
    let mut cfg = base_l0_config(work_dir);
    #[cfg(windows)]
    {
        let exe = win_system32_exe("findstr.exe");
        cfg.cmdline = format!("\"{exe}\" .*");
        cfg.executable = exe;
    }
    #[cfg(unix)]
    {
        let exe = unix_bin(&["/bin/cat", "/usr/bin/cat"]);
        cfg.cmdline = exe.clone();
        cfg.argv = Some(vec![exe.clone()]);
        cfg.executable = exe;
    }
    cfg
}

// ---------- Cgroup v2 parsing & limit calculation tests ----------

#[test]
fn parse_proc_self_cgroup_v2_valid_nested_paths() {
    let sample = "0::/user.slice/user-1000.slice/session-42.scope\n";
    assert_eq!(
        parse_proc_self_cgroup_v2(sample),
        Some(PathBuf::from(
            "/sys/fs/cgroup/user.slice/user-1000.slice/session-42.scope"
        ))
    );

    let single = "0::/wardline\n";
    assert_eq!(
        parse_proc_self_cgroup_v2(single),
        Some(PathBuf::from("/sys/fs/cgroup/wardline"))
    );
}

#[test]
fn parse_proc_self_cgroup_v2_rejects_root_v1_only_and_malformed_lines() {
    // Root unified slice returns None (avoid mutating root cgroup directly)
    assert_eq!(parse_proc_self_cgroup_v2("0::/\n"), None);
    assert_eq!(parse_proc_self_cgroup_v2("0::   \n"), None);

    // Pure cgroup v1 lines must be rejected
    let v1_only = "12:memory:/docker/abc\n11:cpu,cpuacct:/docker/abc\n1:name=systemd:/init.scope\n";
    assert_eq!(parse_proc_self_cgroup_v2(v1_only), None);

    // Malformed / empty input
    assert_eq!(parse_proc_self_cgroup_v2(""), None);
    assert_eq!(parse_proc_self_cgroup_v2("garbage-without-colons\n"), None);
}

#[test]
fn parse_proc_self_cgroup_v2_hybrid_v1_and_v2_picks_unified_line() {
    let hybrid = "\
12:pids:/user.slice
5:memory:/user.slice
0::/system.slice/wardline-guard.service
";
    assert_eq!(
        parse_proc_self_cgroup_v2(hybrid),
        Some(PathBuf::from(
            "/sys/fs/cgroup/system.slice/wardline-guard.service"
        ))
    );
}

#[test]
fn cgroup_limits_from_spawn_config_preserves_exact_fields() {
    let cfg = SpawnConfig {
        max_memory_bytes: 192 * 1024 * 1024,
        max_processes: 24,
        cpu_rate_percent: 65,
        ..Default::default()
    };
    let lim = CgroupLimits::from_spawn_config(&cfg);
    assert_eq!(lim.memory_max_bytes, 192 * 1024 * 1024);
    assert_eq!(lim.pids_max, 24);
    assert_eq!(lim.cpu_rate_percent, 65);
    assert_eq!(lim.io_bps_max, None);
}

#[test]
fn cgroup_limits_default_values_match_spawn_config_defaults() {
    let def_lim = CgroupLimits::default();
    let from_def_cfg = CgroupLimits::from_spawn_config(&SpawnConfig::default());
    assert_eq!(def_lim, from_def_cfg);
    assert_eq!(def_lim.memory_max_bytes, 512 * 1024 * 1024);
    assert_eq!(def_lim.pids_max, 16);
    assert_eq!(def_lim.cpu_rate_percent, 50);
}

#[test]
fn cgroup_scope_temp_root_writes_all_limits_and_procs_path() {
    let tmp = TempDirGuard::new("cg_limits");
    let limits = CgroupLimits {
        memory_max_bytes: 128 * 1024 * 1024,
        pids_max: 10,
        cpu_rate_percent: 40,
        io_bps_max: Some(5_000_000),
        io_device: Some((8, 0)),
    };
    let scope = CgroupScope::create_under(tmp.path(), limits).expect("create CgroupScope");
    let leaf = scope.leaf_dir().to_path_buf();

    assert_eq!(scope.procs_path(), leaf.join("cgroup.procs"));
    assert_eq!(
        fs::read_to_string(leaf.join("memory.max")).unwrap().trim(),
        (128 * 1024 * 1024).to_string()
    );
    assert_eq!(
        fs::read_to_string(leaf.join("memory.swap.max"))
            .unwrap()
            .trim(),
        "0"
    );
    assert_eq!(
        fs::read_to_string(leaf.join("memory.oom.group"))
            .unwrap()
            .trim(),
        "1"
    );
    assert_eq!(
        fs::read_to_string(leaf.join("pids.max")).unwrap().trim(),
        "10"
    );
    assert_eq!(
        fs::read_to_string(leaf.join("cpu.max")).unwrap().trim(),
        "40000 100000"
    );
    assert_eq!(
        fs::read_to_string(leaf.join("io.max")).unwrap().trim(),
        "8:0 rbps=5000000 wbps=5000000"
    );
}

#[test]
fn cgroup_scope_cpu_quota_edge_cases_0_1_50_100_and_above_100() {
    let tmp = TempDirGuard::new("cg_cpu_edges");

    // cpu_rate_percent == 0 -> cpu.max not written
    let s0 = CgroupScope::create_under(
        tmp.path(),
        CgroupLimits {
            memory_max_bytes: 0,
            pids_max: 0,
            cpu_rate_percent: 0,
            io_bps_max: None,
            io_device: None,
        },
    )
    .unwrap();
    assert!(!s0.leaf_dir().join("cpu.max").exists());

    // cpu_rate_percent == 1 -> 1000 100000
    let s1 = CgroupScope::create_under(
        tmp.path(),
        CgroupLimits {
            memory_max_bytes: 0,
            pids_max: 0,
            cpu_rate_percent: 1,
            io_bps_max: None,
            io_device: None,
        },
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(s1.leaf_dir().join("cpu.max"))
            .unwrap()
            .trim(),
        "1000 100000"
    );

    // cpu_rate_percent == 100 -> 100000 100000
    let s100 = CgroupScope::create_under(
        tmp.path(),
        CgroupLimits {
            memory_max_bytes: 0,
            pids_max: 0,
            cpu_rate_percent: 100,
            io_bps_max: None,
            io_device: None,
        },
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(s100.leaf_dir().join("cpu.max"))
            .unwrap()
            .trim(),
        "100000 100000"
    );

    // cpu_rate_percent == 250 -> clamped to 100 -> 100000 100000
    let s250 = CgroupScope::create_under(
        tmp.path(),
        CgroupLimits {
            memory_max_bytes: 0,
            pids_max: 0,
            cpu_rate_percent: 250,
            io_bps_max: None,
            io_device: None,
        },
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(s250.leaf_dir().join("cpu.max"))
            .unwrap()
            .trim(),
        "100000 100000"
    );
}

#[test]
fn cgroup_scope_zero_memory_and_zero_pids_skip_controller_writes() {
    let tmp = TempDirGuard::new("cg_zero");
    let scope = CgroupScope::create_under(
        tmp.path(),
        CgroupLimits {
            memory_max_bytes: 0,
            pids_max: 0,
            cpu_rate_percent: 0,
            io_bps_max: None,
            io_device: None,
        },
    )
    .unwrap();
    assert!(!scope.leaf_dir().join("memory.max").exists());
    assert!(!scope.leaf_dir().join("memory.swap.max").exists());
    assert!(!scope.leaf_dir().join("memory.oom.group").exists());
    assert!(!scope.leaf_dir().join("pids.max").exists());
    assert!(!scope.leaf_dir().join("io.max").exists());
}

#[test]
fn cgroup_scope_attach_pid_writes_pid_to_cgroup_procs() {
    let tmp = TempDirGuard::new("cg_pid");
    let scope = CgroupScope::create_under(tmp.path(), CgroupLimits::default()).unwrap();
    scope.attach_pid(12345).unwrap();
    assert_eq!(
        fs::read_to_string(scope.procs_path()).unwrap().trim(),
        "12345"
    );
}

#[test]
fn cgroup_scope_drop_writes_1_to_cgroup_kill_and_cleans_up() {
    let tmp = TempDirGuard::new("cg_drop");
    let leaf_path;
    {
        let scope = CgroupScope::create_under(tmp.path(), CgroupLimits::default()).unwrap();
        leaf_path = scope.leaf_dir().to_path_buf();
        assert!(!leaf_path.join("cgroup.kill").exists());
    }
    // On simulated tmpdir (not kernel cgroupfs), Drop::kill_all writes "1\n" into cgroup.kill
    // right before attempting rmdir.
    assert_eq!(
        fs::read_to_string(leaf_path.join("cgroup.kill"))
            .expect("cgroup.kill written by Drop")
            .trim(),
        "1"
    );
    // Clean up simulated files and verify directory removal works cleanly
    for name in [
        "memory.max",
        "memory.swap.max",
        "memory.oom.group",
        "pids.max",
        "cpu.max",
        "cgroup.kill",
    ] {
        let _ = fs::remove_file(leaf_path.join(name));
    }
    fs::remove_dir(&leaf_path).expect("remove empty leaf dir");
    assert!(!leaf_path.exists());
}

#[test]
fn candidate_cgroup_parents_includes_default_wardline_slice() {
    let parents = candidate_cgroup_parents();
    assert!(parents.contains(&PathBuf::from("/sys/fs/cgroup/wardline")));
}

// ---------- C-ABI v4 & backend selection invariants ----------

#[cfg(target_pointer_width = "64")]
#[test]
fn c_abi_v4_struct_sizes_and_alignments_match_contract() {
    #[allow(dead_code)]
    #[repr(C)]
    struct WlSpawnRequestContract {
        struct_size: u32,
        abi_version: u32,
        executable_utf8: *const u8,
        executable_len: usize,
        cmdline_utf8: *const u8,
        cmdline_len: usize,
        working_dir_utf8: *const u8,
        working_dir_len: usize,
        env_block_utf8: *const u8,
        env_block_len: usize,
        container_name_utf8: *const u8,
        container_name_len: usize,
        rw_paths_utf8: *const u8,
        rw_paths_len: usize,
        ro_paths_utf8: *const u8,
        ro_paths_len: usize,
        isolation_level: u32,
        timeout_ms: u32,
        max_memory_bytes: u64,
        max_processes: u32,
        cpu_rate_percent: u32,
        allow_prism_x64: u8,
        allow_arm64ec: u8,
        enable_acg: u8,
        enable_cet: u8,
        capture_output: u8,
        disable_win32k: u8,
        block_non_ms_binaries: u8,
        single_process_mode: u8,
        cgroup_procs_path_utf8: *const u8,
        cgroup_procs_path_len: usize,
        argv_count: u32,
        enable_lpac: u8,
        require_userns: u8,
        reserved_v3: [u8; 2],
    }

    #[allow(dead_code)]
    #[repr(C)]
    struct WlSpawnResultContract {
        struct_size: u32,
        status_code: u32,
        win32_error: u32,
        exit_code: u32,
        timed_out: u8,
        oom_killed: u8,
        emulation_detected: u8,
        acg_applied: u8,
        pid: u32,
        peak_memory_bytes: u64,
        cpu_time_us: u64,
        stdout_len: usize,
        stderr_len: usize,
        detail_len: usize,
        stdout_truncated: u8,
        stderr_truncated: u8,
        effective_degraded: u8,
        reserved_v4: [u8; 5],
    }

    #[allow(dead_code)]
    #[repr(C)]
    struct WlStreamHandleContract {
        struct_size: u32,
        status_code: u32,
        win32_error: u32,
        pid: u32,
        stdin_handle: usize,
        stdout_handle: usize,
        stderr_handle: usize,
        process_handle: usize,
        aux_handle: usize,
        flags: u32,
        reserved: u32,
    }

    #[allow(dead_code)]
    #[repr(C)]
    struct WlStreamExitContract {
        struct_size: u32,
        status_code: u32,
        win32_error: u32,
        exit_code: u32,
        exited: u8,
        timed_out: u8,
        oom_killed: u8,
        reserved: [u8; 5],
        peak_memory_bytes: u64,
        cpu_time_us: u64,
    }

    assert_eq!(WARDLINE_ABI_VERSION, 4);
    assert_eq!(std::mem::size_of::<HostCapabilitiesRaw>(), 48);
    assert_eq!(std::mem::align_of::<HostCapabilitiesRaw>(), 8);
    assert_eq!(std::mem::size_of::<WlSpawnRequestContract>(), 176);
    assert_eq!(std::mem::align_of::<WlSpawnRequestContract>(), 8);
    assert_eq!(std::mem::size_of::<WlSpawnResultContract>(), 72);
    assert_eq!(std::mem::align_of::<WlSpawnResultContract>(), 8);
    assert_eq!(std::mem::size_of::<WlStreamHandleContract>(), 64);
    assert_eq!(std::mem::align_of::<WlStreamHandleContract>(), 8);
    assert_eq!(std::mem::size_of::<WlStreamExitContract>(), 40);
    assert_eq!(std::mem::align_of::<WlStreamExitContract>(), 8);

    let (_arch, abi) = engine_identity();
    assert_eq!(abi, 4);
    let caps = probe_capabilities().expect("probe_capabilities");
    assert_eq!(caps.struct_size, 48);
    assert_eq!(caps.abi_version, 4);
}

#[test]
fn host_capabilities_raw_os_names_and_arm64_feature_bitflags() {
    assert_eq!(synthetic_caps(1, TIER_BIT_L0, 0).os_name(), "windows");
    assert_eq!(synthetic_caps(2, TIER_BIT_L0, 0).os_name(), "linux");
    assert_eq!(synthetic_caps(3, TIER_BIT_L0, 0).os_name(), "macos");
    assert_eq!(synthetic_caps(4, TIER_BIT_L0, 0).os_name(), "freebsd");
    assert_eq!(synthetic_caps(5, TIER_BIT_L0, 0).os_name(), "other_unix");
    assert_eq!(synthetic_caps(99, TIER_BIT_L0, 0).os_name(), "unknown");

    let all_ext = synthetic_caps(2, TIER_BIT_L0, 0x3F);
    assert!(all_ext.has_pac());
    assert!(all_ext.has_bti());
    assert!(all_ext.has_mte());
    assert!(all_ext.has_sve());
    assert!(all_ext.has_sve2());
    assert!(all_ext.has_large_pages());
    assert!(!all_ext.supports_tier(IsolationLevel::Unisolated));
}

#[test]
fn select_backend_for_tier_l0_l1_and_fail_closed_unisolated() {
    let caps = synthetic_caps(2, TIER_BIT_L0 | TIER_BIT_L1, 0);
    assert_eq!(
        select_backend_for_tier(IsolationLevel::L0, &caps)
            .unwrap()
            .tier(),
        IsolationLevel::L0
    );
    assert_eq!(
        select_backend_for_tier(IsolationLevel::L1, &caps)
            .unwrap()
            .tier(),
        IsolationLevel::L1
    );
    assert!(matches!(
        select_backend_for_tier(IsolationLevel::Unisolated, &caps),
        Err(SandboxInitError::PolicyForbidsUnisolated)
    ));
}

#[test]
fn native_engine_backend_honors_prevents_downgrade_and_rejects_l2() {
    let caps_all = synthetic_caps(2, TIER_BIT_L0 | TIER_BIT_L1 | TIER_BIT_L2, 0);
    let l0_backend = NativeEngineBackend::new(IsolationLevel::L0);
    assert!(l0_backend.honors(IsolationLevel::L0, &caps_all).is_ok());
    assert!(matches!(
        l0_backend.honors(IsolationLevel::L1, &caps_all),
        Err(SandboxInitError::IsolationUnavailable {
            required: IsolationLevel::L1,
            ..
        })
    ));

    let l2_native = NativeEngineBackend::new(IsolationLevel::L2);
    assert!(matches!(
        l2_native.honors(IsolationLevel::L2, &caps_all),
        Err(SandboxInitError::IsolationUnavailable {
            required: IsolationLevel::L2,
            ..
        })
    ));
}

#[test]
fn spawn_config_default_invariants() {
    let cfg = SpawnConfig::default();
    assert_eq!(cfg.isolation, IsolationLevel::L1);
    assert!(!cfg.allow_unisolated);
    assert!(!cfg.allow_prism_x64);
    assert!(cfg.enable_acg);
    assert!(cfg.enable_cet);
    assert!(cfg.require_userns);
    assert_eq!(cfg.cgroup_procs_path, None);
}

// ---------- Live spawn_streaming & L0 execution E2E tests ----------

#[test]
fn spawn_streaming_echo_roundtrip_stdin_to_stdout() {
    let tmp = TempDirGuard::new("stream_echo");
    let cfg = build_stdin_echo_cfg(tmp.path());

    let mut child = spawn_streaming(&cfg).expect("spawn_streaming echo");
    assert!(child.pid() > 0);

    {
        let mut stdin = child.take_stdin().expect("stdin handle");
        stdin.write_all(b"wardline-stream-ping-v3\n").unwrap();
        stdin.flush().unwrap();
    }

    let mut stdout = child.take_stdout().expect("stdout handle");
    let mut out_str = String::new();
    stdout.read_to_string(&mut out_str).unwrap();
    assert!(
        out_str.contains("wardline-stream-ping-v3"),
        "unexpected stdout: {out_str:?}"
    );

    let exit = child.poll_exit(3_000);
    assert!(exit.exited, "child did not exit cleanly: {exit:?}");
    assert_eq!(exit.exit_code, 0);
    assert_eq!(child.terminate(), EngineStatus::Ok);
}

#[test]
fn spawn_streaming_captures_both_stdout_and_stderr() {
    let tmp = TempDirGuard::new("stream_out_err");
    let mut cfg = base_l0_config(tmp.path());
    #[cfg(windows)]
    {
        let cmd = win_system32_exe("cmd.exe");
        cfg.cmdline = format!("\"{cmd}\" /c (echo stream-stdout-ok & echo stream-stderr-ok 1>&2)");
        cfg.executable = cmd;
    }
    #[cfg(unix)]
    {
        let sh = unix_bin(&["/bin/sh", "/usr/bin/sh"]);
        cfg.cmdline = format!("{sh}\0-c\0echo stream-stdout-ok; echo stream-stderr-ok >&2");
        cfg.argv = Some(vec![
            sh.clone(),
            "-c".into(),
            "echo stream-stdout-ok; echo stream-stderr-ok >&2".into(),
        ]);
        cfg.executable = sh;
    }

    let mut child = spawn_streaming(&cfg).expect("spawn_streaming stdout+stderr");
    let _ = child.take_stdin();

    let mut out_buf = String::new();
    child
        .take_stdout()
        .expect("stdout handle")
        .read_to_string(&mut out_buf)
        .unwrap();
    let mut err_buf = String::new();
    child
        .take_stderr()
        .expect("stderr handle")
        .read_to_string(&mut err_buf)
        .unwrap();

    let exit = child.poll_exit(3_000);
    assert!(exit.exited, "child did not exit: {exit:?}");
    assert_eq!(exit.exit_code, 0);
    assert!(out_buf.contains("stream-stdout-ok"), "stdout={out_buf:?}");
    assert!(err_buf.contains("stream-stderr-ok"), "stderr={err_buf:?}");
}

#[test]
fn spawn_streaming_propagates_zero_and_nonzero_exit_codes() {
    let tmp = TempDirGuard::new("stream_exit");

    let run_exit = |code: u32| -> u32 {
        let mut cfg = base_l0_config(tmp.path());
        #[cfg(windows)]
        {
            let cmd = win_system32_exe("cmd.exe");
            cfg.cmdline = format!("\"{cmd}\" /c exit {code}");
            cfg.executable = cmd;
        }
        #[cfg(unix)]
        {
            let sh = unix_bin(&["/bin/sh", "/usr/bin/sh"]);
            cfg.cmdline = format!("{sh}\0-c\0exit {code}");
            cfg.argv = Some(vec![sh.clone(), "-c".into(), format!("exit {code}")]);
            cfg.executable = sh;
        }
        let mut child = spawn_streaming(&cfg).expect("spawn_streaming exit test");
        let _ = child.take_stdin();
        let exit = child.poll_exit(3_000);
        assert!(
            exit.exited,
            "child failed to exit for code={code}: {exit:?}"
        );
        exit.exit_code
    };

    assert_eq!(run_exit(0), 0);
    assert_eq!(run_exit(7), 7);
}

#[test]
fn spawn_streaming_early_terminate_is_idempotent_with_double_terminate_and_drop() {
    let tmp = TempDirGuard::new("stream_term");
    let cfg = build_stdin_echo_cfg(tmp.path());

    // Keep stdin held inside SandboxedChild so findstr/cat blocks cleanly waiting for input.
    let mut child = spawn_streaming(&cfg).expect("spawn_streaming long-lived");
    assert!(child.pid() > 0);
    assert!(!child.detail().is_empty() || child.pid() > 0);

    let poll = child.poll_exit(20);
    assert!(
        !poll.exited,
        "expected blocking child to still be alive: {poll:?}"
    );

    assert_eq!(child.terminate(), EngineStatus::Ok);
    // Second terminate() must be idempotent and return Ok without double-closing handles.
    assert_eq!(child.terminate(), EngineStatus::Ok);
    drop(child);
}

#[test]
fn spawn_streaming_rejects_missing_executable_fail_closed() {
    let tmp = TempDirGuard::new("stream_missing");
    let mut cfg = base_l0_config(tmp.path());
    cfg.executable = tmp
        .path()
        .join("definitely_missing_binary_xyz")
        .to_string_lossy()
        .into_owned();
    cfg.cmdline = cfg.executable.clone();

    let res = spawn_streaming(&cfg);
    assert!(res.is_err(), "missing executable must fail closed");
}

#[test]
fn spawn_isolated_l0_env_sanitization_and_output_capture() {
    let tmp = TempDirGuard::new("iso_l0");
    let mut cfg = base_l0_config(tmp.path());
    cfg.env_pairs
        .push(("WARDLINE_TEST_MARKER".into(), "ok_v3".into()));

    #[cfg(windows)]
    {
        let cmd = win_system32_exe("cmd.exe");
        cfg.cmdline = format!("\"{cmd}\" /c echo %WARDLINE_TEST_MARKER%");
        cfg.executable = cmd;
    }
    #[cfg(unix)]
    {
        let sh = unix_bin(&["/bin/sh", "/usr/bin/sh"]);
        cfg.cmdline = format!("{sh}\0-c\0echo $WARDLINE_TEST_MARKER");
        cfg.argv = Some(vec![
            sh.clone(),
            "-c".into(),
            "echo $WARDLINE_TEST_MARKER".into(),
        ]);
        cfg.executable = sh;
    }

    let out = spawn_isolated(&cfg);
    assert_eq!(out.status, EngineStatus::Ok, "out={out:?}");
    assert_eq!(out.exit_code, 0);
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok_v3"));
}

#[test]
fn spawn_streaming_repeated_poll_exit_returns_cached_result_and_prevents_double_reap() {
    let tmp = TempDirGuard::new("stream_cached_exit");
    let mut cfg = base_l0_config(tmp.path());
    #[cfg(windows)]
    {
        let cmd = win_system32_exe("cmd.exe");
        cfg.cmdline = format!("\"{cmd}\" /c exit 7");
        cfg.executable = cmd;
    }
    #[cfg(unix)]
    {
        let sh = unix_bin(&["/bin/sh", "/usr/bin/sh"]);
        cfg.cmdline = format!("{sh}\0-c\0exit 7");
        cfg.argv = Some(vec![sh.clone(), "-c".into(), "exit 7".into()]);
        cfg.executable = sh;
    }

    let mut child = spawn_streaming(&cfg).expect("spawn_streaming exit 7");
    let original_pid = child.pid();
    assert!(original_pid > 0);
    let _ = child.take_stdin();

    let first = child.poll_exit(3_000);
    assert!(
        first.exited,
        "first poll_exit should observe exit: {first:?}"
    );
    assert_eq!(first.exit_code, 7);

    // Repeated poll_exit calls MUST return identical cached StreamExit without double-wait4.
    let second = child.poll_exit(0);
    assert_eq!(second, first);
    assert_eq!(child.pid(), original_pid);

    // terminate() and Drop after reaping MUST be no-ops returning Ok (zero PID-reuse kill).
    assert_eq!(child.terminate(), EngineStatus::Ok);
    assert_eq!(child.poll_exit(0), first);
}

#[test]
fn spawn_isolated_and_streaming_reject_nul_and_newline_path_injections() {
    let tmp = TempDirGuard::new("ffi_inject");
    let mut cfg = base_l0_config(tmp.path());
    cfg.executable = "probe\0evil".into();
    assert_eq!(spawn_isolated(&cfg).status, EngineStatus::InvalidArg);
    assert!(matches!(
        spawn_streaming(&cfg),
        Err(wardline_sandbox::SandboxError::Engine {
            status: EngineStatus::InvalidArg,
            ..
        })
    ));

    let mut cfg_nl = base_l0_config(tmp.path());
    cfg_nl.executable = "probe".into();
    cfg_nl.rw_paths = vec!["/allowed\n/etc".into()];
    assert_eq!(spawn_isolated(&cfg_nl).status, EngineStatus::InvalidArg);
    assert!(matches!(
        spawn_streaming(&cfg_nl),
        Err(wardline_sandbox::SandboxError::Engine {
            status: EngineStatus::InvalidArg,
            ..
        })
    ));

    let mut cfg_ro_cr = base_l0_config(tmp.path());
    cfg_ro_cr.executable = "probe".into();
    cfg_ro_cr.ro_paths = vec!["/allowed\r/etc".into()];
    assert_eq!(spawn_isolated(&cfg_ro_cr).status, EngineStatus::InvalidArg);
    assert!(matches!(
        spawn_streaming(&cfg_ro_cr),
        Err(wardline_sandbox::SandboxError::Engine {
            status: EngineStatus::InvalidArg,
            ..
        })
    ));

    // NativeEngineBackend must refuse Linux L1.5 to prevent silent downgrade to L1.
    let linux_l15 = synthetic_caps(
        2,
        TIER_BIT_L0 | TIER_BIT_L1 | wardline_sandbox::TIER_BIT_L1_5,
        0,
    );
    let native_l15 = NativeEngineBackend::new(IsolationLevel::L1_5);
    assert!(matches!(
        native_l15.honors(IsolationLevel::L1_5, &linux_l15),
        Err(SandboxInitError::IsolationUnavailable {
            required: IsolationLevel::L1_5,
            ..
        })
    ));
}

#[test]
fn cgroup_scope_skips_io_max_without_device_and_enables_parent_subtree_control() {
    let tmp = TempDirGuard::new("cg_m6");
    fs::write(tmp.path().join("cgroup.subtree_control"), "").unwrap();
    let scope = CgroupScope::create_under(
        tmp.path(),
        CgroupLimits {
            memory_max_bytes: 64 * 1024 * 1024,
            pids_max: 4,
            cpu_rate_percent: 20,
            io_bps_max: Some(1_000_000),
            io_device: None,
        },
    )
    .expect("create CgroupScope");
    assert_eq!(
        fs::read_to_string(tmp.path().join("cgroup.subtree_control"))
            .unwrap()
            .trim(),
        "+memory +pids +cpu"
    );
    assert!(
        !scope.leaf_dir().join("io.max").exists(),
        "io.max must not be written with invalid 'default ...' syntax when io_device is None"
    );
}
