#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use uuid::Uuid;
use wardline_core::IsolationLevel;
use wardline_sandbox::driver::{
    select_backend_for_tier, select_backend_for_tier_with_l2, IsolationBackend, L2RuntimeConfig,
    SandboxInitError,
};
use wardline_sandbox::golden_image::{
    sha256_file_hex, sign_golden_image_dir, validate_manifest_rel_filename, verify_golden_image_dir,
};
use wardline_sandbox::l15_gvisor::{
    build_oci_config_json, build_oci_config_json_checked, ensure_no_symlinks_under,
    find_runsc_binary, is_gvisor_platform_unavailable_error, is_gvisor_runtime_startup_error,
    prepare_rootfs_mountpoints, probe_runsc_version, resolve_gvisor_platforms_from,
    validate_and_normalize_gvisor_bind_path, GvisorBackend,
};
use wardline_sandbox::l2_bhyve::{
    parse_bhyve_runner_error_json, run_bhyve_helper_capped, saturating_bhyve_mem_mib, BhyveBackend,
    BhyveBootPlan,
};
use wardline_sandbox::l2_firecracker::{
    compute_vm_cid, format_http_uds_request, parse_http_uds_response, verify_snapshot_hash,
    FirecrackerBackend, FirecrackerBootPlan, WarmPool, WarmVmSlot, DEFAULT_VSOCK_AGENT_PORT,
};
use wardline_sandbox::l2_hcs::{
    build_hcs_uvm_config, find_hcs_runner_with, parse_hcs_runner_error_json, run_hcs_helper_capped,
    HcsBackend, HCS_RUNNER_FILENAME,
};
use wardline_sandbox::l2_vz::{
    build_vz_vm_spec, build_vz_vm_spec_with_port, find_vz_runner_with, parse_vz_runner_error_json,
    run_vz_helper_capped, VzBackend, VZ_RUNNER_FILENAME,
};
use wardline_sandbox::{
    HostCapabilitiesRaw, SpawnConfig, TIER_BIT_L0, TIER_BIT_L1, TIER_BIT_L1_5, TIER_BIT_L2,
    WARDLINE_ABI_VERSION,
};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "wardline_vm_test_{}_{}_{}",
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

fn synthetic_caps(os_kind: u8, tier_mask: u32, hv_available: u8) -> HostCapabilitiesRaw {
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
        hyperv_hcs_available: hv_available,
        appcontainer_supported: u8::from((tier_mask & TIER_BIT_L1) != 0),
        job_object_iocp_supported: 1,
        os_kind,
        arm64_ext_flags: 0,
        landlock_abi: 0,
        cgroup_v2_available: 0,
        reserved: [0; 6],
    }
}

fn create_signed_test_image(dir: &Path, seed: [u8; 32], with_snapshot: bool) -> [u8; 32] {
    fs::write(dir.join("vmlinux"), b"wardline-test-kernel-v2").unwrap();
    fs::write(dir.join("rootfs.img"), b"wardline-test-rootfs-v2").unwrap();
    let snap_name = if with_snapshot {
        fs::write(dir.join("vm.snap"), b"wardline-test-snapshot-v2").unwrap();
        Some("vm.snap")
    } else {
        None
    };
    sign_golden_image_dir(
        dir,
        "x64",
        "vmlinux",
        "rootfs.img",
        snap_name,
        1_750_000_000,
        seed,
    )
    .expect("sign golden image");
    SigningKey::from_bytes(&seed).verifying_key().to_bytes()
}

// ---------- L1.5 gVisor tests ----------

#[test]
fn gvisor_oci_spec_includes_ro_and_rw_bind_mounts_with_nosuid_nodev() {
    let cfg = SpawnConfig {
        executable: "/bin/echo".into(),
        working_dir: "/workspace".into(),
        ro_paths: vec!["/workspace/inputs".into(), "   ".into()],
        rw_paths: vec!["/workspace/outputs".into()],
        ..Default::default()
    };
    let spec = build_oci_config_json(&cfg, Path::new("/tmp/wl-rootfs"));
    assert_eq!(spec["ociVersion"], "1.0.2");
    assert_eq!(spec["root"]["readonly"], true);

    let mounts = spec["mounts"].as_array().unwrap();
    let ro_mount = mounts
        .iter()
        .find(|m| m["destination"] == "/workspace/inputs")
        .expect("ro bind mount present");
    assert_eq!(ro_mount["type"], "bind");
    let ro_opts: Vec<&str> = ro_mount["options"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(ro_opts.contains(&"ro"));
    assert!(ro_opts.contains(&"nosuid"));
    assert!(ro_opts.contains(&"nodev"));

    let rw_mount = mounts
        .iter()
        .find(|m| m["destination"] == "/workspace/outputs")
        .expect("rw bind mount present");
    assert_eq!(rw_mount["type"], "bind");
    let rw_opts: Vec<&str> = rw_mount["options"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(rw_opts.contains(&"rw"));
    assert!(rw_opts.contains(&"nosuid"));
    assert!(rw_opts.contains(&"nodev"));

    // Whitespace-only paths must be skipped
    assert!(!mounts.iter().any(|m| m["destination"] == "   "));
}

#[test]
fn gvisor_oci_spec_enforces_empty_linux_capabilities_and_no_new_privileges() {
    let cfg = SpawnConfig {
        executable: "/bin/true".into(),
        ..Default::default()
    };
    let spec = build_oci_config_json(&cfg, Path::new("/tmp/rootfs"));
    assert_eq!(spec["process"]["noNewPrivileges"], true);
    assert_eq!(spec["process"]["terminal"], false);

    let caps = &spec["process"]["capabilities"];
    for set_name in [
        "bounding",
        "effective",
        "inheritable",
        "permitted",
        "ambient",
    ] {
        assert!(
            caps[set_name].as_array().unwrap().is_empty(),
            "capability set {set_name} must be empty"
        );
    }
}

#[test]
fn gvisor_oci_spec_masks_proc_and_sys_paths_and_sets_readonly_paths() {
    let cfg = SpawnConfig {
        executable: "/bin/true".into(),
        ..Default::default()
    };
    let spec = build_oci_config_json(&cfg, Path::new("/tmp/rootfs"));

    let masked: Vec<&str> = spec["linux"]["maskedPaths"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(masked.contains(&"/proc/kcore"));
    assert!(masked.contains(&"/proc/timer_list"));
    assert!(masked.contains(&"/sys/firmware"));

    let readonly: Vec<&str> = spec["linux"]["readonlyPaths"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(readonly.contains(&"/proc/sys"));
    assert!(readonly.contains(&"/proc/sysrq-trigger"));
}

#[test]
fn gvisor_oci_spec_enforces_memory_pids_and_cpu_resource_limits_with_clamping() {
    let cfg = SpawnConfig {
        executable: "/bin/true".into(),
        max_memory_bytes: 256 * 1024 * 1024,
        max_processes: 12,
        cpu_rate_percent: 35,
        ..Default::default()
    };
    let spec = build_oci_config_json(&cfg, Path::new("/tmp/rootfs"));
    assert_eq!(
        spec["linux"]["resources"]["memory"]["limit"],
        256 * 1024 * 1024
    );
    assert_eq!(spec["linux"]["resources"]["pids"]["limit"], 12);
    assert_eq!(spec["linux"]["resources"]["cpu"]["period"], 100_000);
    assert_eq!(spec["linux"]["resources"]["cpu"]["quota"], 35_000);

    // Edge clamping: 0 values clamp to safe minimums (16 MiB, 1 pid, 1% cpu)
    let low_cfg = SpawnConfig {
        executable: "/bin/true".into(),
        max_memory_bytes: 0,
        max_processes: 0,
        cpu_rate_percent: 0,
        ..Default::default()
    };
    let low_spec = build_oci_config_json(&low_cfg, Path::new("/tmp/rootfs"));
    assert_eq!(
        low_spec["linux"]["resources"]["memory"]["limit"],
        16 * 1024 * 1024
    );
    assert_eq!(low_spec["linux"]["resources"]["pids"]["limit"], 1);
    assert_eq!(low_spec["linux"]["resources"]["cpu"]["quota"], 1_000);
}

#[test]
fn gvisor_oci_spec_uses_isolated_network_namespace_and_empty_devices() {
    let cfg = SpawnConfig {
        executable: "/bin/true".into(),
        ..Default::default()
    };
    let spec = build_oci_config_json(&cfg, Path::new("/tmp/rootfs"));
    assert!(spec["linux"]["devices"].as_array().unwrap().is_empty());

    let ns_types: Vec<&str> = spec["linux"]["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|n| n["type"].as_str())
        .collect();
    for expected in ["pid", "ipc", "uts", "mount", "network"] {
        assert!(ns_types.contains(&expected), "missing namespace {expected}");
    }
}

#[test]
fn gvisor_oci_spec_argv_and_cmdline_and_env_rendering() {
    let cfg_argv = SpawnConfig {
        executable: "/bin/echo".into(),
        argv: Some(vec!["/bin/echo".into(), "hello".into(), "world".into()]),
        working_dir: String::new(),
        env_pairs: vec![("PATH".into(), "/usr/bin:/bin".into())],
        ..Default::default()
    };
    let spec1 = build_oci_config_json(&cfg_argv, Path::new("/tmp/rootfs"));
    assert_eq!(
        spec1["process"]["args"],
        serde_json::json!(["/bin/echo", "hello", "world"])
    );
    assert_eq!(spec1["process"]["cwd"], "/");
    assert_eq!(
        spec1["process"]["env"],
        serde_json::json!(["PATH=/usr/bin:/bin"])
    );

    let cfg_cmd = SpawnConfig {
        executable: "/bin/echo".into(),
        cmdline: "/bin/echo\0alpha\0beta".into(),
        argv: None,
        ..Default::default()
    };
    let spec2 = build_oci_config_json(&cfg_cmd, Path::new("/tmp/rootfs"));
    assert_eq!(
        spec2["process"]["args"],
        serde_json::json!(["/bin/echo", "alpha", "beta"])
    );
}

#[test]
fn gvisor_honors_fail_closed_on_non_linux_or_missing_tier_or_l2_request() {
    let backend = GvisorBackend;
    assert_eq!(backend.tier(), IsolationLevel::L1_5);

    let win_caps = synthetic_caps(1, TIER_BIT_L0 | TIER_BIT_L1 | TIER_BIT_L1_5, 0);
    assert!(matches!(
        backend.honors(IsolationLevel::L1_5, &win_caps),
        Err(SandboxInitError::IsolationUnavailable {
            required: IsolationLevel::L1_5,
            ..
        })
    ));

    let linux_no_l15 = synthetic_caps(2, TIER_BIT_L0 | TIER_BIT_L1, 0);
    assert!(matches!(
        backend.honors(IsolationLevel::L1_5, &linux_no_l15),
        Err(SandboxInitError::IsolationUnavailable {
            required: IsolationLevel::L1_5,
            ..
        })
    ));

    let linux_l15 = synthetic_caps(2, TIER_BIT_L0 | TIER_BIT_L1 | TIER_BIT_L1_5, 0);
    assert!(backend.honors(IsolationLevel::L1_5, &linux_l15).is_ok());
    assert!(backend.honors(IsolationLevel::L1, &linux_l15).is_ok());
    assert!(matches!(
        backend.honors(IsolationLevel::L2, &linux_l15),
        Err(SandboxInitError::IsolationUnavailable {
            required: IsolationLevel::L2,
            ..
        })
    ));
}

#[test]
fn gvisor_execute_and_probe_fail_closed_when_runsc_missing() {
    if find_runsc_binary().is_none() {
        assert!(probe_runsc_version().is_none());
        let backend = GvisorBackend;
        let cfg = SpawnConfig {
            executable: "/bin/true".into(),
            isolation: IsolationLevel::L1_5,
            ..Default::default()
        };
        assert!(matches!(
            backend.execute(&cfg),
            Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L1_5,
                ..
            })
        ));
    }
}

#[test]
fn gvisor_ensure_no_symlinks_under_accepts_regular_path() {
    let tmp = TempDirGuard::new("gv_nosym");
    let nested = tmp.path().join("bundle").join("rootfs");
    fs::create_dir_all(&nested).unwrap();
    // Canonicalize so OS-level temp-dir symlinks (e.g. macOS `/var -> /private/var`) resolve first.
    let canonical = fs::canonicalize(&nested).unwrap();
    assert!(ensure_no_symlinks_under(&canonical).is_ok());
}

// ---------- L2 Firecracker tests ----------

#[test]
fn firecracker_compute_vm_cid_is_deterministic_and_always_gte_3() {
    let c1 = compute_vm_cid("wl-vm-deterministic");
    let c2 = compute_vm_cid("wl-vm-deterministic");
    assert_eq!(c1, c2);
    assert!(c1 >= 3);

    for sample in ["", "a", "0", "1", "2", "wl-vm-0", "wl-vm-max"] {
        assert!(compute_vm_cid(sample) >= 3, "CID < 3 for {sample:?}");
    }
}

#[test]
fn firecracker_compute_vm_cid_collision_free_across_100_distinct_vm_ids() {
    let mut seen = HashSet::with_capacity(100);
    for i in 0..100u32 {
        let cid = compute_vm_cid(&format!("wardline-fc-vm-{i:04}"));
        assert!(cid >= 3);
        assert!(
            seen.insert(cid),
            "CID collision detected at i={i}, cid={cid}"
        );
    }
    assert_eq!(seen.len(), 100);
}

#[test]
fn firecracker_format_http_uds_request_has_valid_headers_and_content_length() {
    let body = br#"{"vcpu_count":2,"mem_size_mib":256}"#;
    let raw = format_http_uds_request("PUT", "/machine-config", body);
    let text = String::from_utf8(raw).expect("valid UTF-8 HTTP request");
    assert!(text.starts_with("PUT /machine-config HTTP/1.1\r\n"));
    assert!(text.contains("Host: localhost\r\n"));
    assert!(text.contains("Content-Type: application/json\r\n"));
    assert!(text.contains(&format!("Content-Length: {}\r\n", body.len())));
    assert!(text.ends_with(&format!("\r\n\r\n{}", std::str::from_utf8(body).unwrap())));
}

#[test]
fn firecracker_parse_http_uds_response_handles_200_204_400_and_malformed_crlf() {
    let (c200, b200) = parse_http_uds_response(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":\"vm1\"}",
    )
    .unwrap();
    assert_eq!(c200, 200);
    assert_eq!(b200, "{\"id\":\"vm1\"}");

    let (c204, b204) =
        parse_http_uds_response(b"HTTP/1.1 204 No Content\r\nServer: Firecracker\r\n\r\n").unwrap();
    assert_eq!(c204, 204);
    assert!(b204.is_empty());

    let (c400, b400) = parse_http_uds_response(
        b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n\r\n{\"fault_message\":\"invalid\"}",
    )
    .unwrap();
    assert_eq!(c400, 400);
    assert!(b400.contains("invalid"));

    assert!(parse_http_uds_response(b"HTTP/1.1 200 OK\nNo-Crlf: 1\n\n").is_err());
    assert!(parse_http_uds_response(b"GARBAGE\r\n\r\n").is_err());
    assert!(parse_http_uds_response(b"HTTP/1.1 ABC OK\r\n\r\n").is_err());
}

#[test]
fn firecracker_boot_plan_rest_sequence_order_and_zero_network_nics() {
    let plan = FirecrackerBootPlan {
        vm_id: "wl-fc-seq-1".into(),
        kernel_image_path: PathBuf::from("/var/lib/wardline/vmlinux"),
        rootfs_path: PathBuf::from("/var/lib/wardline/rootfs.ext4"),
        vsock_uds_path: PathBuf::from("/tmp/wl-vsock.sock"),
        vcpu_count: 2,
        mem_size_mib: 512,
    };
    let steps = plan.rest_sequence();
    let paths: Vec<&str> = steps.iter().map(|s| s.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "/boot-source",
            "/machine-config",
            "/drives/rootfs",
            "/vsock",
            "/actions"
        ]
    );
    assert!(steps.iter().all(|s| s.method == "PUT"));
    assert!(!paths.iter().any(|p| p.contains("network")));
    assert_eq!(steps[3].body["guest_cid"], compute_vm_cid("wl-fc-seq-1"));
    assert_eq!(steps[4].body["action_type"], "InstanceStart");
    assert_eq!(DEFAULT_VSOCK_AGENT_PORT, 5000);
}

#[test]
fn firecracker_boot_plan_enforces_min_vcpu_and_min_memory_and_ro_rootfs() {
    let plan = FirecrackerBootPlan {
        vm_id: "wl-fc-min".into(),
        kernel_image_path: PathBuf::from("/k"),
        rootfs_path: PathBuf::from("/r"),
        vsock_uds_path: PathBuf::from("/v"),
        vcpu_count: 0,
        mem_size_mib: 16,
    };
    let steps = plan.rest_sequence();
    assert_eq!(steps[1].body["vcpu_count"], 1);
    assert_eq!(steps[1].body["mem_size_mib"], 64);
    assert_eq!(steps[1].body["smt"], false);
    assert_eq!(steps[2].body["is_root_device"], true);
    assert_eq!(steps[2].body["is_read_only"], true);
}

#[test]
fn firecracker_warm_pool_rejects_and_tears_down_dirty_and_torn_down_slots() {
    let tmp = TempDirGuard::new("fc_wp_dirty");
    let dirty_dir = tmp.path().join("dirty");
    let torn_dir = tmp.path().join("torn");
    fs::create_dir_all(&dirty_dir).unwrap();
    fs::create_dir_all(&torn_dir).unwrap();

    let mut pool = WarmPool::new(false);
    pool.push_ready(WarmVmSlot {
        vm_id: "vm-dirty".into(),
        socket_dir: dirty_dir.clone(),
        pid: None,
        torn_down: false,
        dirty: true,
    });
    pool.push_ready(WarmVmSlot {
        vm_id: "vm-torn".into(),
        socket_dir: torn_dir.clone(),
        pid: None,
        torn_down: true,
        dirty: false,
    });

    assert!(pool.is_empty());
    assert!(!dirty_dir.exists());
    assert!(!torn_dir.exists());
}

#[test]
fn firecracker_warm_pool_rejects_missing_or_tampered_snapshot_and_cleans_up_on_resume_error() {
    let tmp = TempDirGuard::new("fc_wp_snap");
    let sock_dir = tmp.path().join("slot-a");
    fs::create_dir_all(&sock_dir).unwrap();
    let snap_path = tmp.path().join("vm.snap");
    fs::write(&snap_path, b"clean-snapshot-bytes").unwrap();
    let good_hash = sha256_file_hex(&snap_path).unwrap();

    let mut pool = WarmPool::new(false);
    pool.push_ready(WarmVmSlot {
        vm_id: "vm-clean-a".into(),
        socket_dir: sock_dir.clone(),
        pid: None,
        torn_down: false,
        dirty: false,
    });
    assert_eq!(pool.len(), 1);

    // Missing snapshot fails ImageVerificationFailed without popping slot
    let missing = pool.claim_or_cleanup(&tmp.path().join("missing.snap"), &good_hash, |_| Ok(()));
    assert!(matches!(
        missing,
        Err(SandboxInitError::ImageVerificationFailed(_))
    ));
    assert_eq!(pool.len(), 1);

    // Wrong snapshot digest fails ImageVerificationFailed
    let bad_hash = pool.claim_or_cleanup(&snap_path, "deadbeef", |_| Ok(()));
    assert!(matches!(
        bad_hash,
        Err(SandboxInitError::ImageVerificationFailed(_))
    ));
    assert_eq!(pool.len(), 1);

    // Resume failure tears down socket_dir and leaves pool empty
    let resume_err = pool.claim_or_cleanup(&snap_path, &good_hash, |_| Err("vsock refused".into()));
    assert!(matches!(
        resume_err,
        Err(SandboxInitError::IsolationUnavailable { .. })
    ));
    assert!(pool.is_empty());
    assert!(!sock_dir.exists());

    // Empty pool returns IsolationUnavailable
    let empty_err = pool.claim_or_cleanup(&snap_path, &good_hash, |_| Ok(()));
    assert!(matches!(
        empty_err,
        Err(SandboxInitError::IsolationUnavailable { .. })
    ));
}

#[test]
fn firecracker_warm_pool_claim_succeeds_on_clean_slot_and_marks_dirty() {
    let tmp = TempDirGuard::new("fc_wp_ok");
    let sock_dir = tmp.path().join("slot-ok");
    fs::create_dir_all(&sock_dir).unwrap();
    let snap_path = tmp.path().join("clean.snap");
    fs::write(&snap_path, b"golden-snap-v1").unwrap();
    let hash = sha256_file_hex(&snap_path).unwrap();
    assert!(verify_snapshot_hash(&snap_path, &hash).is_ok());

    let mut pool = WarmPool::new(true);
    pool.push_ready(WarmVmSlot {
        vm_id: "vm-ready-1".into(),
        socket_dir: sock_dir.clone(),
        pid: None,
        torn_down: false,
        dirty: false,
    });

    let mut claimed = pool
        .claim_or_cleanup(&snap_path, &hash, |_| Ok(()))
        .unwrap();
    assert_eq!(claimed.vm_id, "vm-ready-1");
    assert!(claimed.dirty);
    assert!(!claimed.torn_down);

    // Re-pushing a claimed (now dirty) slot must tear it down and refuse reuse
    pool.push_ready(claimed.clone());
    assert!(pool.is_empty());
    assert!(!sock_dir.exists());
    WarmPool::teardown_slot(&mut claimed);
    assert!(claimed.torn_down);
}

#[test]
fn firecracker_warm_pool_snapshot_resume_sequence_format() {
    let seq = WarmPool::snapshot_resume_sequence(Path::new("/s/snap"), Path::new("/s/mem"));
    assert_eq!(seq.len(), 2);
    assert_eq!(seq[0].method, "PUT");
    assert_eq!(seq[0].path, "/snapshot/load");
    assert_eq!(seq[0].body["enable_diff_snapshots"], false);
    assert_eq!(seq[1].method, "PATCH");
    assert_eq!(seq[1].path, "/vm");
    assert_eq!(seq[1].body["state"], "Resumed");
}

#[test]
fn firecracker_backend_execute_rejects_missing_config_and_tampered_golden_image() {
    let cfg = SpawnConfig {
        executable: "/bin/true".into(),
        isolation: IsolationLevel::L2,
        ..Default::default()
    };

    let unconfigured = FirecrackerBackend::default();
    assert_eq!(unconfigured.tier(), IsolationLevel::L2);
    assert!(matches!(
        unconfigured.execute(&cfg),
        Err(SandboxInitError::InvalidConfig(_))
    ));

    let tmp = TempDirGuard::new("fc_img_tamp");
    let pubkey = create_signed_test_image(tmp.path(), [0x55u8; 32], false);
    fs::write(tmp.path().join("rootfs.img"), b"tampered-rootfs-bytes").unwrap();

    let backend = FirecrackerBackend {
        image_dir: Some(tmp.path().to_path_buf()),
        image_pubkey: Some(pubkey),
        vsock_port: None,
    };
    assert!(matches!(
        backend.execute(&cfg),
        Err(SandboxInitError::ImageVerificationFailed(_))
    ));
}

// ---------- L2 Windows HCS tests ----------

#[test]
fn hcs_uvm_config_has_hvsocket_only_and_zero_network_devices() {
    let cfg = SpawnConfig {
        max_memory_bytes: 512 * 1024 * 1024,
        ..Default::default()
    };
    let uvm = build_hcs_uvm_config(&cfg, Path::new(r"C:\wardline\golden"));
    assert_eq!(uvm["Owner"], "wardline");
    assert_eq!(uvm["ShouldTerminateOnLastHandleClosed"], true);
    assert_eq!(
        uvm["VirtualMachine"]["ComputeTopology"]["Memory"]["SizeInMB"],
        512
    );
    assert_eq!(
        uvm["VirtualMachine"]["ComputeTopology"]["Memory"]["AllowOvercommit"],
        false
    );

    let devices = uvm["VirtualMachine"]["Devices"].as_object().unwrap();
    assert_eq!(devices.len(), 1);
    assert!(devices.contains_key("HvSocket"));
    assert!(!devices.contains_key("NetworkAdapters"));
    assert!(!devices.contains_key("Networking"));
}

#[test]
fn hcs_backend_honors_fail_closed_when_hcs_unavailable_or_wrong_os() {
    let backend = HcsBackend::default();
    assert_eq!(backend.tier(), IsolationLevel::L2);

    let win_no_hcs = synthetic_caps(1, TIER_BIT_L0 | TIER_BIT_L1 | TIER_BIT_L2, 0);
    assert!(matches!(
        backend.honors(IsolationLevel::L2, &win_no_hcs),
        Err(SandboxInitError::IsolationUnavailable {
            required: IsolationLevel::L2,
            ..
        })
    ));

    let linux_caps = synthetic_caps(2, TIER_BIT_L0 | TIER_BIT_L1 | TIER_BIT_L2, 1);
    assert!(matches!(
        backend.honors(IsolationLevel::L2, &linux_caps),
        Err(SandboxInitError::IsolationUnavailable { .. })
    ));

    let win_hcs = synthetic_caps(1, TIER_BIT_L0 | TIER_BIT_L1 | TIER_BIT_L2, 1);
    assert!(backend.honors(IsolationLevel::L2, &win_hcs).is_ok());
}

#[test]
fn hcs_backend_execute_rejects_missing_or_tampered_golden_image() {
    let cfg = SpawnConfig {
        executable: "whoami.exe".into(),
        isolation: IsolationLevel::L2,
        ..Default::default()
    };
    assert!(matches!(
        HcsBackend::default().execute(&cfg),
        Err(SandboxInitError::InvalidConfig(_))
    ));

    let tmp = TempDirGuard::new("hcs_tamp");
    let pk = create_signed_test_image(tmp.path(), [0x66u8; 32], false);
    fs::write(tmp.path().join("vmlinux"), b"tampered-kernel").unwrap();
    let backend = HcsBackend {
        image_dir: Some(tmp.path().to_path_buf()),
        image_pubkey: Some(pk),
        runner_path: None,
        vsock_port: DEFAULT_VSOCK_AGENT_PORT,
    };
    assert!(matches!(
        backend.execute(&cfg),
        Err(SandboxInitError::ImageVerificationFailed(_))
    ));
}

// ---------- L2 macOS Virtualization.framework tests ----------

#[test]
fn vz_vm_spec_uses_virtio_vsock_only_and_zero_network_devices() {
    let cfg = SpawnConfig {
        max_memory_bytes: 256 * 1024 * 1024,
        ..Default::default()
    };
    let spec = build_vz_vm_spec(&cfg, Path::new("/opt/wardline/golden"));
    assert_eq!(spec["framework"], "Virtualization.framework");
    assert_eq!(spec["memory_size_bytes"], 256 * 1024 * 1024);
    assert_eq!(
        spec["boot_loader"]["command_line"],
        "console=hvc0 root=/dev/vda ro init=/init"
    );
    assert!(spec["network_devices"].as_array().unwrap().is_empty());
    let sockets = spec["socket_devices"].as_array().unwrap();
    assert_eq!(sockets.len(), 1);
    assert_eq!(sockets[0]["class"], "VZVirtioSocketDeviceConfiguration");
    assert_eq!(sockets[0]["port"], 5000);
}

#[test]
fn vz_backend_honors_fail_closed_on_non_macos_or_missing_hv() {
    let backend = VzBackend::default();
    assert_eq!(backend.tier(), IsolationLevel::L2);

    for non_macos_os in [1u8, 2, 4, 5] {
        let caps = synthetic_caps(non_macos_os, TIER_BIT_L2, 1);
        assert!(matches!(
            backend.honors(IsolationLevel::L2, &caps),
            Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L2,
                ..
            })
        ));
    }

    let mac_no_hv = synthetic_caps(3, TIER_BIT_L2, 0);
    assert!(backend.honors(IsolationLevel::L2, &mac_no_hv).is_err());

    let mac_ok = synthetic_caps(3, TIER_BIT_L2, 1);
    assert!(backend.honors(IsolationLevel::L2, &mac_ok).is_ok());
}

// ---------- L2 FreeBSD bhyve tests ----------

#[test]
fn bhyve_boot_plan_zero_nics_ro_virtio_blk_and_virtio_console() {
    let plan = BhyveBootPlan {
        vm_name: "wl-bhyve-1".into(),
        vcpu_count: 2,
        mem_size_mib: 256,
        rootfs_path: PathBuf::from("/var/db/wardline/rootfs.img"),
        console_sock: PathBuf::from("/tmp/wl-bhyve.sock"),
        kernel_path: None,
        bootrom_path: None,
    };
    let args = plan.build_bhyve_args();
    assert!(args
        .iter()
        .any(|a| a.contains("virtio-blk,") && a.ends_with(",ro")));
    assert!(args.iter().any(|a| a.contains("virtio-console,port0=")));
    assert!(!args
        .iter()
        .any(|a| a.contains("virtio-net") || a.contains("e1000")));
    assert_eq!(args.last().map(String::as_str), Some("wl-bhyve-1"));
}

#[test]
fn bhyve_backend_honors_fail_closed_on_non_freebsd_or_missing_vmm() {
    let backend = BhyveBackend::default();
    assert_eq!(backend.tier(), IsolationLevel::L2);

    for non_fbsd_os in [1u8, 2, 3, 5] {
        let caps = synthetic_caps(non_fbsd_os, TIER_BIT_L2, 1);
        assert!(matches!(
            backend.honors(IsolationLevel::L2, &caps),
            Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L2,
                ..
            })
        ));
    }

    let fbsd_no_vmm = synthetic_caps(4, TIER_BIT_L2, 0);
    assert!(backend.honors(IsolationLevel::L2, &fbsd_no_vmm).is_err());

    let fbsd_ok = synthetic_caps(4, TIER_BIT_L2, 1);
    assert!(backend.honors(IsolationLevel::L2, &fbsd_ok).is_ok());
}

// ---------- Cross-OS dispatch & golden image contract tests ----------

#[test]
fn select_backend_for_tier_l2_dispatches_across_os_kinds_1_2_3_4_and_rejects_unknown() {
    for os_kind in [1u8, 2, 3, 4] {
        let caps = synthetic_caps(os_kind, TIER_BIT_L0 | TIER_BIT_L1 | TIER_BIT_L2, 1);
        let backend = select_backend_for_tier(IsolationLevel::L2, &caps)
            .unwrap_or_else(|e| panic!("L2 dispatch failed for os_kind={os_kind}: {e}"));
        assert_eq!(backend.tier(), IsolationLevel::L2);
    }

    let unknown_os = synthetic_caps(5, TIER_BIT_L0 | TIER_BIT_L1 | TIER_BIT_L2, 1);
    assert!(matches!(
        select_backend_for_tier(IsolationLevel::L2, &unknown_os),
        Err(SandboxInitError::IsolationUnavailable {
            required: IsolationLevel::L2,
            ..
        })
    ));
}

#[test]
fn select_backend_for_tier_l1_5_dispatches_linux_gvisor_and_non_linux_native() {
    let linux_l15 = synthetic_caps(2, TIER_BIT_L0 | TIER_BIT_L1 | TIER_BIT_L1_5, 0);
    let b_linux = select_backend_for_tier(IsolationLevel::L1_5, &linux_l15).unwrap();
    assert_eq!(b_linux.tier(), IsolationLevel::L1_5);

    let win_l15 = synthetic_caps(1, TIER_BIT_L0 | TIER_BIT_L1 | TIER_BIT_L1_5, 0);
    let b_win = select_backend_for_tier(IsolationLevel::L1_5, &win_l15).unwrap();
    assert_eq!(b_win.tier(), IsolationLevel::L1_5);

    let no_l15 = synthetic_caps(2, TIER_BIT_L0 | TIER_BIT_L1, 0);
    assert!(matches!(
        select_backend_for_tier(IsolationLevel::L1_5, &no_l15),
        Err(SandboxInitError::IsolationUnavailable {
            required: IsolationLevel::L1_5,
            ..
        })
    ));
}

#[test]
fn golden_image_sign_and_verify_detects_kernel_rootfs_snapshot_tamper_and_wrong_key() {
    let tmp = TempDirGuard::new("golden_full");
    let pk = create_signed_test_image(tmp.path(), [0x77u8; 32], true);
    let wrong_pk = SigningKey::from_bytes(&[0x88u8; 32])
        .verifying_key()
        .to_bytes();

    let manifest = verify_golden_image_dir(tmp.path(), &pk).unwrap();
    assert_eq!(manifest.format_version, 2);
    assert_eq!(manifest.snapshot_file.as_deref(), Some("vm.snap"));

    // Wrong verifying pubkey rejected
    assert!(matches!(
        verify_golden_image_dir(tmp.path(), &wrong_pk),
        Err(SandboxInitError::ImageVerificationFailed(_))
    ));

    // Tampered snapshot rejected
    fs::write(tmp.path().join("vm.snap"), b"corrupted-snapshot").unwrap();
    assert!(matches!(
        verify_golden_image_dir(tmp.path(), &pk),
        Err(SandboxInitError::ImageVerificationFailed(_))
    ));
}

#[test]
fn gvisor_oci_spec_includes_tmpfs_and_prepares_rootfs_mountpoints() {
    let tmp = TempDirGuard::new("gv_rootfs_mp");
    let host_file = tmp.path().join("sample.conf");
    fs::write(&host_file, b"sample-config").unwrap();
    let rootfs = tmp.path().join("bundle").join("rootfs");

    let cfg = SpawnConfig {
        executable: "/bin/echo".into(),
        working_dir: "/workspace/sub".into(),
        ro_paths: vec!["/workspace/ro_dir".into()],
        rw_paths: vec!["/workspace/rw_dir".into()],
        ..Default::default()
    };
    let spec = build_oci_config_json(&cfg, &rootfs);
    let mounts = spec["mounts"].as_array().unwrap();
    let tmp_mount = mounts
        .iter()
        .find(|m| m["destination"] == "/tmp")
        .expect("default /tmp tmpfs mount present");
    assert_eq!(tmp_mount["type"], "tmpfs");
    let tmp_opts: Vec<&str> = tmp_mount["options"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(tmp_opts.contains(&"nosuid"));
    assert!(tmp_opts.contains(&"nodev"));
    assert!(tmp_opts.contains(&"noexec"));
    assert!(tmp_opts.contains(&"size=64m"));

    prepare_rootfs_mountpoints(&rootfs, &spec, &cfg.working_dir).unwrap();
    for expected_dir in [
        "proc",
        "dev",
        "tmp",
        "usr",
        "bin",
        "sbin",
        "lib",
        "lib64",
        "etc",
        "workspace/sub",
        "workspace/ro_dir",
        "workspace/rw_dir",
    ] {
        assert!(
            rootfs.join(expected_dir).is_dir(),
            "expected mountpoint directory '{expected_dir}' inside rootfs"
        );
    }

    // File bind mount destination must be created as an empty regular file, not a directory.
    let file_spec = serde_json::json!({
        "mounts": [
            {
                "destination": "/etc/custom.conf",
                "type": "bind",
                "source": host_file.display().to_string(),
                "options": ["bind", "ro", "nosuid", "nodev"]
            }
        ]
    });
    prepare_rootfs_mountpoints(&rootfs, &file_spec, "/").unwrap();
    assert!(rootfs.join("etc").join("custom.conf").is_file());

    // Traversal destination rejected fail-closed.
    let bad_spec = serde_json::json!({
        "mounts": [
            {
                "destination": "/workspace/../../escape",
                "type": "bind",
                "source": "/tmp",
                "options": ["rbind", "ro", "nosuid", "nodev"]
            }
        ]
    });
    assert!(matches!(
        prepare_rootfs_mountpoints(&rootfs, &bad_spec, "/"),
        Err(SandboxInitError::InvalidConfig(_))
    ));
}

#[test]
fn gvisor_platform_selection_and_error_classification() {
    assert_eq!(
        resolve_gvisor_platforms_from(None).unwrap(),
        vec!["systrap".to_string(), "ptrace".to_string()]
    );
    assert_eq!(
        resolve_gvisor_platforms_from(Some("  ")).unwrap(),
        vec!["systrap".to_string(), "ptrace".to_string()]
    );
    assert_eq!(
        resolve_gvisor_platforms_from(Some("ptrace")).unwrap(),
        vec!["ptrace".to_string()]
    );
    assert_eq!(
        resolve_gvisor_platforms_from(Some("SYSTRAP")).unwrap(),
        vec!["systrap".to_string()]
    );
    assert_eq!(
        resolve_gvisor_platforms_from(Some("kvm")).unwrap(),
        vec!["kvm".to_string()]
    );
    assert!(matches!(
        resolve_gvisor_platforms_from(Some("--bad-flag")),
        Err(SandboxInitError::InvalidConfig(_))
    ));

    assert!(is_gvisor_platform_unavailable_error(
        "creating container: error creating platform \"systrap\": operation not permitted"
    ));
    assert!(is_gvisor_platform_unavailable_error(
        "failed to create platform systrap: function not implemented"
    ));
    assert!(!is_gvisor_platform_unavailable_error(""));
    assert!(!is_gvisor_platform_unavailable_error(
        "cat: /nonexistent: No such file or directory"
    ));

    assert!(is_gvisor_runtime_startup_error(
        "running container: rootless requires user namespaces"
    ));
    assert!(!is_gvisor_runtime_startup_error(
        "normal guest stderr output"
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn gvisor_live_exec_enforces_isolation_when_runsc_present() {
    let require_live = std::env::var("WARDLINE_REQUIRE_LIVE_GVISOR").as_deref() == Ok("1");
    if find_runsc_binary().is_none() {
        if require_live {
            panic!("WARDLINE_REQUIRE_LIVE_GVISOR=1 but runsc binary was not found on host");
        }
        eprintln!("[gvisor-live] runsc not installed; skipping live Tier 1.5 test");
        return;
    }

    let echo_bin = if Path::new("/bin/echo").exists() {
        "/bin/echo"
    } else {
        "/usr/bin/echo"
    };
    let backend = GvisorBackend;
    let echo_cfg = SpawnConfig {
        executable: echo_bin.into(),
        argv: Some(vec![echo_bin.into(), "WARDLINE_GVISOR_LIVE_OK".into()]),
        working_dir: "/tmp".into(),
        env_pairs: vec![("PATH".into(), "/usr/bin:/bin".into())],
        isolation: IsolationLevel::L1_5,
        timeout_ms: 15_000,
        ..Default::default()
    };

    let echo_out = match backend.execute(&echo_cfg) {
        Ok(out) => out,
        Err(SandboxInitError::IsolationUnavailable { reason, .. }) => {
            if require_live {
                panic!("WARDLINE_REQUIRE_LIVE_GVISOR=1 but live gVisor execution failed: {reason}");
            }
            eprintln!(
                "[gvisor-live] skipping live gVisor assertions due to host kernel restriction: {reason}"
            );
            return;
        }
        Err(other) => panic!("unexpected gVisor init error: {other}"),
    };

    let echo_stdout = String::from_utf8_lossy(&echo_out.stdout);
    let echo_stderr = String::from_utf8_lossy(&echo_out.stderr);
    assert_eq!(
        echo_out.exit_code, 0,
        "live gVisor echo failed (detail={}, stdout={echo_stdout:?}, stderr={echo_stderr:?})",
        echo_out.detail
    );
    assert!(!echo_out.timed_out);
    assert!(!echo_out.effective_degraded);
    assert!(
        echo_stdout.contains("WARDLINE_GVISOR_LIVE_OK"),
        "expected marker in gVisor stdout, got {echo_stdout:?}"
    );

    // Verify network isolation (--network=none: only lo interface), RO rootfs, and writable /tmp.
    let net_probe_script = concat!(
        "set -ef\n",
        "non_lo=0\n",
        "while IFS=: read -r iface _rest; do\n",
        "  set -- $iface\n",
        "  iface=\"${1:-}\"\n",
        "  case \"$iface\" in\n",
        "    \"\"|Inter-*|face|lo) ;;\n",
        "    *) non_lo=1; echo \"UNEXPECTED_IFACE:$iface\" ;;\n",
        "  esac\n",
        "done < /proc/net/dev\n",
        "[ \"$non_lo\" -eq 0 ] || exit 42\n",
        "if (: > /wl_ro_escape) 2>/dev/null; then\n",
        "  echo \"ROOTFS_WRITABLE_ESCAPE\"\n",
        "  exit 43\n",
        "fi\n",
        "echo \"tmp_ok\" > /tmp/wl_probe\n",
        "echo \"WARDLINE_GVISOR_ISOLATED_OK\"\n"
    );
    let probe_cfg = SpawnConfig {
        executable: "/bin/sh".into(),
        argv: Some(vec!["/bin/sh".into(), "-c".into(), net_probe_script.into()]),
        working_dir: "/tmp".into(),
        env_pairs: vec![("PATH".into(), "/usr/bin:/bin".into())],
        isolation: IsolationLevel::L1_5,
        timeout_ms: 15_000,
        ..Default::default()
    };
    let probe_out = backend
        .execute(&probe_cfg)
        .expect("live gVisor network/rootfs probe should execute");
    let probe_stdout = String::from_utf8_lossy(&probe_out.stdout);
    let probe_stderr = String::from_utf8_lossy(&probe_out.stderr);
    assert_eq!(
        probe_out.exit_code, 0,
        "live gVisor isolation probe failed (detail={}, stdout={probe_stdout:?}, stderr={probe_stderr:?})",
        probe_out.detail
    );
    assert!(!probe_out.effective_degraded);
    assert!(
        probe_stdout.contains("WARDLINE_GVISOR_ISOLATED_OK"),
        "expected isolation marker in stdout, got {probe_stdout:?}"
    );
}

#[test]
fn hcs_and_vz_runner_auto_discovery_respects_precedence_and_fails_closed() {
    let tmp = TempDirGuard::new("l2_runner_disc");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    let fake_exe = bin_dir.join("wardline");
    fs::write(&fake_exe, b"fake-exe").unwrap();

    let explicit_hcs = tmp.path().join("explicit-hcs.exe");
    let env_hcs = tmp.path().join("env-hcs.exe");
    let sibling_hcs = bin_dir.join(HCS_RUNNER_FILENAME);
    fs::write(&explicit_hcs, b"explicit").unwrap();
    fs::write(&env_hcs, b"env").unwrap();
    fs::write(&sibling_hcs, b"sibling").unwrap();

    // 1. Explicit runner wins over env and sibling.
    assert_eq!(
        find_hcs_runner_with(Some(&explicit_hcs), Some(&env_hcs), Some(&fake_exe)),
        Some(explicit_hcs.clone())
    );
    // 2. Explicit missing path fails closed (never falls back to ambient env/sibling).
    let missing = tmp.path().join("missing-runner.exe");
    assert_eq!(
        find_hcs_runner_with(Some(&missing), Some(&env_hcs), Some(&fake_exe)),
        None
    );
    // 3. Env var wins over sibling when explicit is None.
    assert_eq!(
        find_hcs_runner_with(None, Some(&env_hcs), Some(&fake_exe)),
        Some(env_hcs.clone())
    );
    // 4. Sibling next to current_exe is auto-discovered when explicit and env are absent.
    assert_eq!(
        find_hcs_runner_with(None, None, Some(&fake_exe)),
        Some(sibling_hcs)
    );
    // 5. All absent -> None.
    assert_eq!(find_hcs_runner_with(None, None, None), None);

    // Same 3-tier precedence for macOS VZ runner.
    let explicit_vz = tmp.path().join("explicit-vz");
    let env_vz = tmp.path().join("env-vz");
    let sibling_vz = bin_dir.join(VZ_RUNNER_FILENAME);
    fs::write(&explicit_vz, b"explicit").unwrap();
    fs::write(&env_vz, b"env").unwrap();
    fs::write(&sibling_vz, b"sibling").unwrap();

    assert_eq!(
        find_vz_runner_with(Some(&explicit_vz), Some(&env_vz), Some(&fake_exe)),
        Some(explicit_vz)
    );
    assert_eq!(
        find_vz_runner_with(Some(&missing), Some(&env_vz), Some(&fake_exe)),
        None
    );
    assert_eq!(
        find_vz_runner_with(None, Some(&env_vz), Some(&fake_exe)),
        Some(env_vz)
    );
    assert_eq!(
        find_vz_runner_with(None, None, Some(&fake_exe)),
        Some(sibling_vz)
    );
    assert_eq!(find_vz_runner_with(None, None, None), None);

    // VzBackend::execute fails closed when configured runner_path does not exist.
    let img_dir = tmp.path().join("vz_img");
    fs::create_dir_all(&img_dir).unwrap();
    let pk = create_signed_test_image(&img_dir, [0x91u8; 32], false);
    let vz = VzBackend {
        image_dir: Some(img_dir),
        image_pubkey: Some(pk),
        runner_path: Some(missing),
        vsock_port: None,
    };
    let cfg = SpawnConfig {
        executable: "/bin/true".into(),
        isolation: IsolationLevel::L2,
        ..Default::default()
    };
    assert!(matches!(
        vz.execute(&cfg),
        Err(SandboxInitError::IsolationUnavailable {
            required: IsolationLevel::L2,
            ..
        })
    ));
}

#[test]
fn hcs_and_vz_helper_execution_propagates_truncation_and_fails_closed_on_missing_binary() {
    let tmp = TempDirGuard::new("l2_helper_cap");
    let missing_bin = tmp.path().join("does-not-exist-runner");
    let base_cfg = SpawnConfig {
        executable: "/bin/echo".into(),
        isolation: IsolationLevel::L2,
        max_output_bytes: 32,
        timeout_ms: 5_000,
        ..Default::default()
    };

    let hcs_cfg_json = build_hcs_uvm_config(&base_cfg, tmp.path());
    let vz_spec_json = build_vz_vm_spec(&base_cfg, tmp.path());
    assert!(matches!(
        run_hcs_helper_capped(&missing_bin, &hcs_cfg_json, &base_cfg),
        Err(SandboxInitError::IsolationUnavailable {
            required: IsolationLevel::L2,
            ..
        })
    ));
    assert!(matches!(
        run_vz_helper_capped(&missing_bin, &vz_spec_json, &base_cfg),
        Err(SandboxInitError::IsolationUnavailable {
            required: IsolationLevel::L2,
            ..
        })
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let helper = tmp.path().join("mock-l2-helper.sh");
        let script = concat!(
            "#!/bin/sh\n",
            "if [ \"$1\" != \"--hcs-config-json\" ] && [ \"$1\" != \"--vz-spec-json\" ]; then exit 21; fi\n",
            "if [ \"$3\" != \"--exec\" ]; then exit 22; fi\n",
            "printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'\n",
            "printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' 1>&2\n"
        );
        fs::write(&helper, script).unwrap();
        let mut perms = fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&helper, perms).unwrap();

        let hcs_out = run_hcs_helper_capped(&helper, &hcs_cfg_json, &base_cfg)
            .expect("capped HCS helper run");
        assert_eq!(hcs_out.exit_code, 0);
        assert_eq!(hcs_out.stdout.len(), 32);
        assert_eq!(hcs_out.stderr.len(), 32);
        assert!(hcs_out.stdout_truncated);
        assert!(hcs_out.stderr_truncated);
        assert!(!hcs_out.effective_degraded);

        // Full VzBackend::execute path with signed golden image + capped output propagation.
        let img_dir = tmp.path().join("signed_vz");
        fs::create_dir_all(&img_dir).unwrap();
        let pk = create_signed_test_image(&img_dir, [0x92u8; 32], false);
        let vz_backend = VzBackend {
            image_dir: Some(img_dir),
            image_pubkey: Some(pk),
            runner_path: Some(helper.clone()),
            vsock_port: None,
        };
        let vz_out = vz_backend
            .execute(&base_cfg)
            .expect("VzBackend execute with capped helper");
        assert_eq!(vz_out.exit_code, 0);
        assert_eq!(vz_out.stdout.len(), 32);
        assert_eq!(vz_out.stderr.len(), 32);
        assert!(vz_out.stdout_truncated);
        assert!(vz_out.stderr_truncated);
        assert!(!vz_out.effective_degraded);

        // Under-cap run reports stdout_truncated=false and stderr_truncated=false.
        let large_cfg = SpawnConfig {
            max_output_bytes: 4096,
            ..base_cfg.clone()
        };
        let uncapped = run_vz_helper_capped(&helper, &vz_spec_json, &large_cfg)
            .expect("uncapped VZ helper run");
        assert_eq!(uncapped.exit_code, 0);
        assert_eq!(uncapped.stdout.len(), 72);
        assert_eq!(uncapped.stderr.len(), 72);
        assert!(!uncapped.stdout_truncated);
        assert!(!uncapped.stderr_truncated);
    }

    #[cfg(windows)]
    {
        // Use the current test executable itself as a guaranteed native PE binary that prints
        // >16 bytes of diagnostic output on unrecognized flags without shell/batch quirks.
        let cur_exe = std::env::current_exe().expect("current test executable path");
        let tiny_cap_cfg = SpawnConfig {
            max_output_bytes: 16,
            ..base_cfg
        };
        let out = run_hcs_helper_capped(&cur_exe, &hcs_cfg_json, &tiny_cap_cfg)
            .expect("capped helper invocation on Windows");
        assert_ne!(out.exit_code, 0);
        assert!(out.stdout.len() <= 16);
        assert!(out.stderr.len() <= 16);
        assert!(
            out.stdout_truncated || out.stderr_truncated,
            "expected truncation flag when capping >16-byte diagnostic output to 16 bytes"
        );
        assert!(!out.effective_degraded);
    }
}

#[test]
fn gvisor_oci_spec_checked_rejects_critical_rw_roots_and_preserves_ro_over_rw_ordering() {
    let rootfs = Path::new("/tmp/wl-gvisor-rootfs");

    // (a) Critical host roots and unsafe paths MUST be rejected fail-closed for rw_paths.
    for blocked_rw in [
        "/",
        "///",
        "/etc",
        "/etc/",
        "/etc/passwd",
        "/proc",
        "/proc/self",
        "/dev",
        "/sys",
        "/usr",
        "/usr/local",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "relative/path",
        "/workspace/../etc",
        "/workspace\0evil",
    ] {
        assert!(
            matches!(
                validate_and_normalize_gvisor_bind_path(blocked_rw, true),
                Err(SandboxInitError::InvalidConfig(_))
            ),
            "expected validate_and_normalize_gvisor_bind_path({blocked_rw:?}, true) to fail closed"
        );
        let cfg = SpawnConfig {
            executable: "/bin/true".into(),
            rw_paths: vec![blocked_rw.into()],
            ..Default::default()
        };
        assert!(
            matches!(
                build_oci_config_json_checked(&cfg, rootfs),
                Err(SandboxInitError::InvalidConfig(_))
            ),
            "expected build_oci_config_json_checked to reject rw_paths=[{blocked_rw:?}]"
        );
    }

    // Bind mount onto "/" is also rejected fail-closed for ro_paths.
    let root_ro_cfg = SpawnConfig {
        executable: "/bin/true".into(),
        ro_paths: vec!["/".into()],
        ..Default::default()
    };
    assert!(matches!(
        build_oci_config_json_checked(&root_ro_cfg, rootfs),
        Err(SandboxInitError::InvalidConfig(_))
    ));

    // (b) Shallower RW parent MUST mount strictly BEFORE deeper RO child (RO-over-RW invariant),
    // exact collisions resolve to RO (RO-over-RW precedence), and trailing slashes / whitespace
    // are normalized cleanly.
    let cfg = SpawnConfig {
        executable: "/bin/true".into(),
        working_dir: " /workspace/ ".into(),
        ro_paths: vec![" /workspace/readonly/ ".into(), "/workspace/shared/".into()],
        rw_paths: vec![" /workspace/ ".into(), "/workspace/shared".into()],
        ..Default::default()
    };
    let spec = build_oci_config_json_checked(&cfg, rootfs).expect("valid normalized spec");
    assert_eq!(spec["process"]["cwd"], "/workspace");

    let mounts = spec["mounts"].as_array().unwrap();
    let ws_idx = mounts
        .iter()
        .position(|m| m["destination"] == "/workspace")
        .expect("/workspace mount present");
    let ro_child_idx = mounts
        .iter()
        .position(|m| m["destination"] == "/workspace/readonly")
        .expect("/workspace/readonly mount present");
    assert!(
        ws_idx < ro_child_idx,
        "shallower RW parent /workspace (idx={ws_idx}) must mount BEFORE deeper RO child /workspace/readonly (idx={ro_child_idx})"
    );
    let ws_opts: Vec<&str> = mounts[ws_idx]["options"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(ws_opts.contains(&"rw"));
    assert_eq!(mounts[ws_idx]["source"], "/workspace");

    let ro_child_opts: Vec<&str> = mounts[ro_child_idx]["options"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(ro_child_opts.contains(&"ro"));
    assert_eq!(mounts[ro_child_idx]["source"], "/workspace/readonly");

    // Exact collision deduplicated to single RO mount (RO ALWAYS wins over RW).
    let shared_mounts: Vec<_> = mounts
        .iter()
        .filter(|m| m["destination"] == "/workspace/shared")
        .collect();
    assert_eq!(shared_mounts.len(), 1);
    let shared_opts: Vec<&str> = shared_mounts[0]["options"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(
        shared_opts.contains(&"ro") && !shared_opts.contains(&"rw"),
        "expected RO to win over RW for /workspace/shared, got {shared_opts:?}"
    );

    // Host /tmp RW bind mount MUST be rejected fail-closed (protects host temp & bundle dirs).
    let tmp_rw_cfg = SpawnConfig {
        executable: "/bin/true".into(),
        rw_paths: vec!["/tmp/".into()],
        ..Default::default()
    };
    assert!(matches!(
        build_oci_config_json_checked(&tmp_rw_cfg, rootfs),
        Err(SandboxInitError::InvalidConfig(_))
    ));

    // Host /proc, /dev, /sys (and subpaths) MUST be rejected in RO mounts as well as RW mounts.
    for blocked_ro in [
        "/proc",
        "/proc/self",
        "/dev",
        "/dev/null",
        "/sys",
        "/sys/fs",
    ] {
        let ro_cfg = SpawnConfig {
            executable: "/bin/true".into(),
            ro_paths: vec![blocked_ro.into()],
            ..Default::default()
        };
        assert!(
            matches!(
                build_oci_config_json_checked(&ro_cfg, rootfs),
                Err(SandboxInitError::InvalidConfig(_))
            ),
            "expected RO mount {blocked_ro:?} to fail closed"
        );
    }

    // prepare_rootfs_mountpoints rejects "/" and non-absolute destinations fail-closed.
    let tmp = TempDirGuard::new("gv_mp_bad");
    let mp_root = tmp.path().join("rootfs");
    for bad_dest in ["/", "relative/path", ""] {
        let bad_spec = serde_json::json!({
            "mounts": [
                {
                    "destination": bad_dest,
                    "type": "bind",
                    "source": "/tmp",
                    "options": ["rbind", "ro", "nosuid", "nodev"]
                }
            ]
        });
        assert!(
            matches!(
                prepare_rootfs_mountpoints(&mp_root, &bad_spec, "/"),
                Err(SandboxInitError::InvalidConfig(_))
            ),
            "expected prepare_rootfs_mountpoints to reject destination {bad_dest:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn gvisor_oci_spec_checked_rejects_symlink_in_rw_ro_and_working_dir() {
    use std::os::unix::fs::symlink;

    let tmp = TempDirGuard::new("gv_sym_reject");
    let canonical_base = fs::canonicalize(tmp.path()).expect("canonicalize temp base");
    let real_dir = canonical_base.join("real_target");
    fs::create_dir_all(&real_dir).unwrap();
    let link_dir = canonical_base.join("sym_link");
    symlink(&real_dir, &link_dir).expect("create symlink");
    let link_str = link_dir.display().to_string();
    let nested_under_link = link_dir.join("child").display().to_string();
    let rootfs = canonical_base.join("rootfs");

    for bad_path in [&link_str, &nested_under_link] {
        let rw_cfg = SpawnConfig {
            executable: "/bin/true".into(),
            rw_paths: vec![bad_path.clone()],
            ..Default::default()
        };
        assert!(
            matches!(
                build_oci_config_json_checked(&rw_cfg, &rootfs),
                Err(SandboxInitError::InvalidConfig(_))
            ),
            "expected symlink path {bad_path:?} in rw_paths to be rejected fail-closed"
        );

        let ro_cfg = SpawnConfig {
            executable: "/bin/true".into(),
            ro_paths: vec![bad_path.clone()],
            ..Default::default()
        };
        assert!(
            matches!(
                build_oci_config_json_checked(&ro_cfg, &rootfs),
                Err(SandboxInitError::InvalidConfig(_))
            ),
            "expected symlink path {bad_path:?} in ro_paths to be rejected fail-closed"
        );

        let cwd_cfg = SpawnConfig {
            executable: "/bin/true".into(),
            working_dir: bad_path.clone(),
            ..Default::default()
        };
        assert!(
            matches!(
                build_oci_config_json_checked(&cwd_cfg, &rootfs),
                Err(SandboxInitError::InvalidConfig(_))
            ),
            "expected symlink path {bad_path:?} in working_dir to be rejected fail-closed"
        );
    }
}

#[test]
fn vz_and_hcs_helpers_fail_closed_on_json_error_and_forward_args_timeout() {
    // Structured JSON error parsers work cross-platform for all runner error codes.
    let vz_err = br#"{"status":"error","code":"vz_start_failed","message":"missing entitlement"}"#;
    let vz_reason = parse_vz_runner_error_json(vz_err).expect("parse vz_start_failed");
    assert!(vz_reason.contains("vz_start_failed"));
    assert!(vz_reason.contains("missing entitlement"));

    let hcs_err = concat!(
        "warning: fallback\n",
        r#"{"status":"error","code":"hcs_create_failed","hresult":"0x80070005","message":"access denied"}"#
    )
    .as_bytes();
    let hcs_reason = parse_hcs_runner_error_json(hcs_err).expect("parse hcs_create_failed");
    assert!(hcs_reason.contains("hcs_create_failed"));
    assert!(hcs_reason.contains("0x80070005"));

    assert!(parse_vz_runner_error_json(b"plain guest stderr message").is_none());
    assert!(parse_hcs_runner_error_json(br#"{"status":"ok"}"#).is_none());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDirGuard::new("l2_json_err");
        let err_helper = tmp.path().join("mock-vz-error.sh");
        let err_script = concat!(
            "#!/bin/sh\n",
            "printf '%s\\n' '{\"status\":\"error\",\"code\":\"vz_start_failed\",\"message\":\"entitlement missing\"}' 1>&2\n",
            "exit 1\n"
        );
        fs::write(&err_helper, err_script).unwrap();
        let mut perms = fs::metadata(&err_helper).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&err_helper, perms).unwrap();

        let cfg = SpawnConfig {
            executable: "/bin/echo".into(),
            argv: Some(vec!["/bin/echo".into(), "-n".into(), "hello".into()]),
            isolation: IsolationLevel::L2,
            timeout_ms: 7_500,
            max_output_bytes: 4096,
            ..Default::default()
        };
        let vz_spec = build_vz_vm_spec(&cfg, tmp.path());
        let vz_res = run_vz_helper_capped(&err_helper, &vz_spec, &cfg);
        assert!(
            matches!(
                vz_res,
                Err(SandboxInitError::IsolationUnavailable {
                    required: IsolationLevel::L2,
                    ref reason,
                }) if reason.contains("vz_start_failed")
            ),
            "expected VZ JSON error to fail closed with IsolationUnavailable, got {vz_res:?}"
        );

        let hcs_cfg = build_hcs_uvm_config(&cfg, tmp.path());
        let hcs_res = run_hcs_helper_capped(&err_helper, &hcs_cfg, &cfg);
        assert!(
            matches!(
                hcs_res,
                Err(SandboxInitError::IsolationUnavailable {
                    required: IsolationLevel::L2,
                    ref reason,
                }) if reason.contains("vz_start_failed")
            ),
            "expected HCS JSON error to fail closed with IsolationUnavailable, got {hcs_res:?}"
        );

        // Verify --args-json and --timeout-ms forwarding.
        let args_helper = tmp.path().join("mock-args-check.sh");
        let args_script = concat!(
            "#!/bin/sh\n",
            "if [ \"$5\" != \"--args-json\" ]; then echo \"bad5:$5\" 1>&2; exit 31; fi\n",
            "if [ \"$6\" != '[\"-n\",\"hello\"]' ]; then echo \"bad6:$6\" 1>&2; exit 32; fi\n",
            "if [ \"$7\" != \"--timeout-ms\" ]; then echo \"bad7:$7\" 1>&2; exit 33; fi\n",
            "if [ \"$8\" != \"7500\" ]; then echo \"bad8:$8\" 1>&2; exit 34; fi\n",
            "printf 'ARGS_OK'\n"
        );
        fs::write(&args_helper, args_script).unwrap();
        let mut perms2 = fs::metadata(&args_helper).unwrap().permissions();
        perms2.set_mode(0o755);
        fs::set_permissions(&args_helper, perms2).unwrap();

        let vz_ok = run_vz_helper_capped(&args_helper, &vz_spec, &cfg)
            .expect("VZ helper should forward --args-json and --timeout-ms");
        assert_eq!(vz_ok.exit_code, 0);
        assert_eq!(vz_ok.stdout, b"ARGS_OK");

        let hcs_ok = run_hcs_helper_capped(&args_helper, &hcs_cfg, &cfg)
            .expect("HCS helper should forward --args-json and --timeout-ms");
        assert_eq!(hcs_ok.exit_code, 0);
        assert_eq!(hcs_ok.stdout, b"ARGS_OK");
    }
}

#[test]
fn l2_helpers_fail_closed_on_truncated_json_error_forward_cmdline_args_and_propagate_vz_port() {
    let tmp = TempDirGuard::new("l2_s1b_reg");

    // VZ custom vsock_port + macOS L2 selector propagation
    let cfg_default = SpawnConfig::default();
    let custom_spec = build_vz_vm_spec_with_port(&cfg_default, tmp.path(), Some(6543));
    assert_eq!(custom_spec["socket_devices"][0]["port"], 6543);

    let mac_caps = synthetic_caps(3, TIER_BIT_L0 | TIER_BIT_L1 | TIER_BIT_L2, 1);
    let l2_cfg = L2RuntimeConfig {
        image_dir: Some(tmp.path().join("nonexistent_vz")),
        image_pubkey: Some([0x22u8; 32]),
        vsock_port: Some(6543),
    };
    let selected_vz =
        select_backend_for_tier_with_l2(IsolationLevel::L2, &mac_caps, Some(&l2_cfg)).unwrap();
    assert_eq!(selected_vz.tier(), IsolationLevel::L2);

    // bhyve saturating mem_size_mib + runner JSON error parser + console_sock cleanup on error
    assert_eq!(saturating_bhyve_mem_mib(u64::MAX), u32::MAX);
    assert_eq!(saturating_bhyve_mem_mib(0), 128);
    assert!(parse_bhyve_runner_error_json(
        br#"{"status":"error","code":"bhyve_start_failed","message":"vmm busy"}"#
    )
    .is_some());

    let sock_path = tmp.path().join("bhyve_cleanup.sock");
    fs::write(&sock_path, b"sock").unwrap();
    let plan = BhyveBootPlan {
        vm_name: "wl-bhyve-clean".into(),
        vcpu_count: 1,
        mem_size_mib: 256,
        rootfs_path: tmp.path().join("rootfs.img"),
        console_sock: sock_path.clone(),
        kernel_path: None,
        bootrom_path: None,
    };
    assert!(matches!(
        run_bhyve_helper_capped(
            &tmp.path().join("missing-bhyve-runner"),
            &plan,
            &SpawnConfig {
                executable: "/bin/true".into(),
                isolation: IsolationLevel::L2,
                ..Default::default()
            }
        ),
        Err(SandboxInitError::IsolationUnavailable {
            required: IsolationLevel::L2,
            ..
        })
    ));
    assert!(!sock_path.exists());

    // Golden image drive-prefix & non-regular file rejection
    assert!(matches!(
        validate_manifest_rel_filename(tmp.path(), "C:evil.img"),
        Err(SandboxInitError::ImageVerificationFailed(_))
    ));
    let dir_as_file = tmp.path().join("dir_not_file");
    fs::create_dir_all(&dir_as_file).unwrap();
    assert!(matches!(
        validate_manifest_rel_filename(tmp.path(), "dir_not_file"),
        Err(SandboxInitError::ImageVerificationFailed(_))
    ));

    // WarmPool Drop + mem_file digest verification
    let wp_sock = tmp.path().join("wp_drop_slot");
    fs::create_dir_all(&wp_sock).unwrap();
    let snap = tmp.path().join("wp.snap");
    let mem = tmp.path().join("wp.mem");
    fs::write(&snap, b"snap").unwrap();
    fs::write(&mem, b"mem").unwrap();
    let snap_sha = sha256_file_hex(&snap).unwrap();
    let mem_sha = sha256_file_hex(&mem).unwrap();
    {
        let mut pool = WarmPool::new(false);
        pool.push_ready(WarmVmSlot {
            vm_id: "vm-drop-1".into(),
            socket_dir: wp_sock.clone(),
            pid: None,
            torn_down: false,
            dirty: false,
        });
        assert!(matches!(
            pool.claim_or_cleanup_verified(&snap, &snap_sha, Some((&mem, "badhash")), |_| Ok(())),
            Err(SandboxInitError::ImageVerificationFailed(_))
        ));
        assert_eq!(pool.len(), 1);
        // Verify valid mem_sha succeeds on a separate slot, leaving wp_sock for Drop.
        let wp_sock2 = tmp.path().join("wp_claim_slot");
        fs::create_dir_all(&wp_sock2).unwrap();
        pool.push_ready(WarmVmSlot {
            vm_id: "vm-claim-2".into(),
            socket_dir: wp_sock2,
            pid: None,
            torn_down: false,
            dirty: false,
        });
        let claimed = pool
            .claim_or_cleanup_verified(&snap, &snap_sha, Some((&mem, &mem_sha)), |_| Ok(()))
            .expect("valid snapshot+mem claims slot");
        assert_eq!(claimed.vm_id, "vm-claim-2");
    }
    assert!(
        !wp_sock.exists(),
        "WarmPool Drop must clean up remaining slot"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // 1. Small max_output_bytes (32) STILL parses a 120-byte runner JSON error (drained up to 16 KiB).
        let small_cap_err_helper = tmp.path().join("mock-small-cap-err.sh");
        let small_cap_script = concat!(
            "#!/bin/sh\n",
            "printf '%s\\n' '{\"status\":\"error\",\"code\":\"hcs_init_failed\",\"message\":\"detailed hypervisor initialization error exceeding 32 bytes\"}' 1>&2\n",
            "exit 1\n"
        );
        fs::write(&small_cap_err_helper, small_cap_script).unwrap();
        let mut p1 = fs::metadata(&small_cap_err_helper).unwrap().permissions();
        p1.set_mode(0o755);
        fs::set_permissions(&small_cap_err_helper, p1).unwrap();

        let tiny_cfg = SpawnConfig {
            executable: "/bin/echo".into(),
            isolation: IsolationLevel::L2,
            max_output_bytes: 32,
            timeout_ms: 3_000,
            ..Default::default()
        };
        let hcs_cfg = build_hcs_uvm_config(&tiny_cfg, tmp.path());
        let vz_spec = build_vz_vm_spec(&tiny_cfg, tmp.path());
        assert!(matches!(
            run_hcs_helper_capped(&small_cap_err_helper, &hcs_cfg, &tiny_cfg),
            Err(SandboxInitError::IsolationUnavailable { ref reason, .. })
                if reason.contains("hcs_init_failed")
        ));
        assert!(matches!(
            run_vz_helper_capped(&small_cap_err_helper, &vz_spec, &tiny_cfg),
            Err(SandboxInitError::IsolationUnavailable { ref reason, .. })
                if reason.contains("hcs_init_failed")
        ));
        assert!(matches!(
            run_bhyve_helper_capped(&small_cap_err_helper, &plan, &tiny_cfg),
            Err(SandboxInitError::IsolationUnavailable { ref reason, .. })
                if reason.contains("hcs_init_failed")
        ));

        // 2. Oversized (>16 KiB) JSON error starting with {"status":"error" fails closed even when truncated!
        let huge_err_helper = tmp.path().join("mock-huge-err.sh");
        let huge_script = concat!(
            "#!/bin/sh\n",
            "printf '{\"status\":\"error\",\"code\":\"huge\",\"message\":\"' 1>&2\n",
            "i=0; while [ $i -lt 300 ]; do printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' 1>&2; i=$((i+1)); done\n",
            "printf '\"}\\n' 1>&2\n",
            "exit 1\n"
        );
        fs::write(&huge_err_helper, huge_script).unwrap();
        let mut p2 = fs::metadata(&huge_err_helper).unwrap().permissions();
        p2.set_mode(0o755);
        fs::set_permissions(&huge_err_helper, p2).unwrap();

        assert!(matches!(
            run_hcs_helper_capped(&huge_err_helper, &hcs_cfg, &tiny_cfg),
            Err(SandboxInitError::IsolationUnavailable { .. })
        ));
        assert!(matches!(
            run_vz_helper_capped(&huge_err_helper, &vz_spec, &tiny_cfg),
            Err(SandboxInitError::IsolationUnavailable { .. })
        ));
        assert!(matches!(
            run_bhyve_helper_capped(&huge_err_helper, &plan, &tiny_cfg),
            Err(SandboxInitError::IsolationUnavailable { .. })
        ));

        // 3. NUL-delimited cmdline args extracted when argv is None + bhyve capped output & sock cleanup.
        let nul_args_helper = tmp.path().join("mock-nul-args.sh");
        let nul_script = concat!(
            "#!/bin/sh\n",
            "if [ \"$5\" != \"--args-json\" ]; then exit 41; fi\n",
            "if [ \"$6\" != '[\"-n\",\"from-nul\"]' ]; then echo \"got:$6\" 1>&2; exit 42; fi\n",
            "printf '0123456789012345678901234567890123456789'\n"
        );
        fs::write(&nul_args_helper, nul_script).unwrap();
        let mut p3 = fs::metadata(&nul_args_helper).unwrap().permissions();
        p3.set_mode(0o755);
        fs::set_permissions(&nul_args_helper, p3).unwrap();

        let nul_cfg = SpawnConfig {
            executable: "/bin/echo".into(),
            argv: None,
            cmdline: "/bin/echo\0-n\0from-nul".into(),
            isolation: IsolationLevel::L2,
            max_output_bytes: 16,
            timeout_ms: 3_000,
            ..Default::default()
        };
        let bhyve_sock = tmp.path().join("bhyve_ok.sock");
        fs::write(&bhyve_sock, b"sock").unwrap();
        let bhyve_plan = BhyveBootPlan {
            vm_name: "wl-bhyve-ok".into(),
            vcpu_count: 1,
            mem_size_mib: 256,
            rootfs_path: tmp.path().join("rootfs.img"),
            console_sock: bhyve_sock.clone(),
            kernel_path: None,
            bootrom_path: None,
        };
        let bhyve_out = run_bhyve_helper_capped(&nul_args_helper, &bhyve_plan, &nul_cfg)
            .expect("bhyve helper forwards cmdline NUL args and caps output");
        assert_eq!(bhyve_out.exit_code, 0);
        assert_eq!(bhyve_out.stdout.len(), 16);
        assert!(bhyve_out.stdout_truncated);
        assert!(!bhyve_sock.exists());

        let hcs_nul_out = run_hcs_helper_capped(&nul_args_helper, &hcs_cfg, &nul_cfg)
            .expect("HCS helper forwards cmdline NUL args");
        assert_eq!(hcs_nul_out.exit_code, 0);
        let vz_nul_out = run_vz_helper_capped(&nul_args_helper, &vz_spec, &nul_cfg)
            .expect("VZ helper forwards cmdline NUL args");
        assert_eq!(vz_nul_out.exit_code, 0);

        // 4. VzBackend::execute passes custom vsock_port and canonicalized image_dir into spec JSON.
        let vz_img = tmp.path().join("vz_port_img");
        fs::create_dir_all(&vz_img).unwrap();
        let pk = create_signed_test_image(&vz_img, [0x93u8; 32], false);
        let port_check_helper = tmp.path().join("mock-vz-port-check.sh");
        fs::write(&port_check_helper, "#!/bin/sh\nprintf '%s' \"$2\"\n").unwrap();
        let mut p4 = fs::metadata(&port_check_helper).unwrap().permissions();
        p4.set_mode(0o755);
        fs::set_permissions(&port_check_helper, p4).unwrap();

        let vz_backend = VzBackend {
            image_dir: Some(vz_img.clone()),
            image_pubkey: Some(pk),
            runner_path: Some(port_check_helper),
            vsock_port: Some(6789),
        };
        let out_spec_raw = vz_backend
            .execute(&SpawnConfig {
                executable: "/bin/true".into(),
                isolation: IsolationLevel::L2,
                ..Default::default()
            })
            .expect("VzBackend execute echoes spec");
        let parsed_spec: serde_json::Value =
            serde_json::from_slice(&out_spec_raw.stdout).expect("valid echoed vz spec JSON");
        assert_eq!(parsed_spec["socket_devices"][0]["port"], 6789);
        let expected_canon = fs::canonicalize(&vz_img).unwrap();
        assert_eq!(
            parsed_spec["boot_loader"]["kernel_path"],
            expected_canon.join("vmlinux").display().to_string()
        );
    }
}
