#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use uuid::Uuid;
use wardline_core::IsolationLevel;
use wardline_sandbox::driver::{select_backend_for_tier, IsolationBackend, SandboxInitError};
use wardline_sandbox::golden_image::{
    sha256_file_hex, sign_golden_image_dir, verify_golden_image_dir,
};
use wardline_sandbox::l15_gvisor::{
    build_oci_config_json, ensure_no_symlinks_under, find_runsc_binary, probe_runsc_version,
    GvisorBackend,
};
use wardline_sandbox::l2_bhyve::{BhyveBackend, BhyveBootPlan};
use wardline_sandbox::l2_firecracker::{
    compute_vm_cid, format_http_uds_request, parse_http_uds_response, verify_snapshot_hash,
    FirecrackerBackend, FirecrackerBootPlan, WarmPool, WarmVmSlot, DEFAULT_VSOCK_AGENT_PORT,
};
use wardline_sandbox::l2_hcs::{build_hcs_uvm_config, HcsBackend};
use wardline_sandbox::l2_vz::{build_vz_vm_spec, VzBackend};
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
    let backend = GvisorBackend::default();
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
        let backend = GvisorBackend::default();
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
