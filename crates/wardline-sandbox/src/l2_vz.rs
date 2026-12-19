use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use wardline_core::IsolationLevel;

use crate::driver::{IsolationBackend, SandboxInitError};
use crate::golden_image::{validate_manifest_rel_filename, verify_golden_image_dir};
use crate::l15_gvisor::read_capped_and_drain;
use crate::l2_firecracker::{extract_guest_args, filter_guest_env, DEFAULT_VSOCK_AGENT_PORT};
use crate::l2_hcs::{
    has_runner_error_json_prefix, read_runner_result_file, RunnerResultFileGuard,
    HELPER_TIMEOUT_HEADROOM_MS, RUNNER_ERROR_PARSE_MIN_CAP,
};
use crate::{EngineStatus, HostCapabilitiesRaw, SpawnConfig, SpawnOutput};

pub const VZ_RUNNER_FILENAME: &str = "wardline-vz-runner";

/// Discovers the native macOS Virtualization.framework runner helper in deterministic precedence:
/// 1. Explicit `configured` (`runner_path`) — fail-closed if explicitly set to a missing path.
/// 2. `WARDLINE_VZ_RUNNER` environment variable.
/// 3. Sibling `wardline-vz-runner` next to `std::env::current_exe()`.
pub fn find_vz_runner(configured: Option<&Path>) -> Option<PathBuf> {
    let env_val = std::env::var_os("WARDLINE_VZ_RUNNER").map(PathBuf::from);
    let cur_exe = std::env::current_exe().ok();
    find_vz_runner_with(configured, env_val.as_deref(), cur_exe.as_deref())
}

pub fn find_vz_runner_with(
    configured: Option<&Path>,
    env_override: Option<&Path>,
    current_exe: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(p) = configured {
        return (!p.as_os_str().is_empty() && p.is_file()).then(|| p.to_path_buf());
    }
    if let Some(p) = env_override.filter(|p| !p.as_os_str().is_empty() && p.is_file()) {
        return Some(p.to_path_buf());
    }
    if let Some(sibling) = current_exe
        .and_then(Path::parent)
        .map(|dir| dir.join(VZ_RUNNER_FILENAME))
        .filter(|p| p.is_file())
    {
        return Some(sibling);
    }
    None
}

pub fn build_vz_vm_spec(cfg: &SpawnConfig, image_dir: &Path) -> Value {
    build_vz_vm_spec_with_port(cfg, image_dir, None)
}

pub fn build_vz_vm_spec_with_port(
    cfg: &SpawnConfig,
    image_dir: &Path,
    vsock_port: Option<u32>,
) -> Value {
    let mem_bytes = cfg.max_memory_bytes.max(128 * 1024 * 1024);
    let port = vsock_port.unwrap_or(DEFAULT_VSOCK_AGENT_PORT);
    let mut boot_loader = json!({
        "kind": "VZLinuxBootLoader",
        "kernel_path": image_dir.join("vmlinux").display().to_string(),
        "rootfs_path": image_dir.join("rootfs.img").display().to_string(),
        "command_line": "console=hvc0 root=/dev/vda ro init=/init"
    });
    for initrd_name in ["initrd.cpio.gz", "initrd.img", "initramfs.cpio.gz"] {
        let cand = image_dir.join(initrd_name);
        if cand.is_file() {
            boot_loader["initial_ramdisk_path"] = json!(cand.display().to_string());
            break;
        }
    }
    json!({
        "framework": "Virtualization.framework",
        "cpu_count": 2,
        "memory_size_bytes": mem_bytes,
        "boot_loader": boot_loader,
        "socket_devices": [
            { "class": "VZVirtioSocketDeviceConfiguration", "port": port }
        ],
        "network_devices": []
    })
}

/// Parses a structured JSON error payload emitted on stderr by an L2 MicroVM runner helper
/// (`{"status":"error","code":"...","message":"..."}`). Returns `Some(reason)` when present so
/// callers fail closed with `SandboxInitError::IsolationUnavailable` instead of masking VM launch
/// failure as a normal guest exit.
pub fn parse_vz_runner_error_json(stderr: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(stderr).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    let parsed = serde_json::from_str::<Value>(text).ok().or_else(|| {
        text.lines()
            .rev()
            .map(str::trim)
            .find(|line| line.starts_with('{'))
            .and_then(|line| serde_json::from_str::<Value>(line).ok())
    })?;
    if parsed.get("status").and_then(Value::as_str) != Some("error") {
        return None;
    }
    let code = parsed
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("vz_runner_error");
    let msg = parsed
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("macOS Virtualization.framework runner failed");
    Some(format!("{code}: {msg}"))
}

#[allow(clippy::too_many_arguments)]
fn finalize_vz_helper_output(
    result_file_path: &Path,
    required: IsolationLevel,
    cap: usize,
    mut exit_code: u32,
    mut timed_out: bool,
    stdout: Vec<u8>,
    mut stdout_truncated: bool,
    mut stderr: Vec<u8>,
    mut stderr_truncated: bool,
) -> Result<SpawnOutput, SandboxInitError> {
    if !timed_out {
        match read_runner_result_file(
            result_file_path,
            required,
            "macOS Virtualization.framework runner",
        )? {
            Some(meta) => {
                exit_code = meta.exit_code;
                timed_out = meta.timed_out;
                stdout_truncated |= meta.stdout_truncated;
                stderr_truncated |= meta.stderr_truncated;
            }
            None => {
                if exit_code != 0 && stdout.is_empty() {
                    if let Some(reason) = parse_vz_runner_error_json(&stderr) {
                        return Err(SandboxInitError::IsolationUnavailable {
                            required,
                            reason: format!(
                                "macOS Virtualization.framework runner failed: {reason}"
                            ),
                        });
                    }
                    if stderr_truncated && has_runner_error_json_prefix(&stderr) {
                        return Err(SandboxInitError::IsolationUnavailable {
                            required,
                            reason:
                                "macOS Virtualization.framework runner failed with truncated JSON error payload"
                                    .into(),
                        });
                    }
                }
            }
        }
    }
    if stderr.len() > cap {
        stderr.truncate(cap);
    }

    Ok(SpawnOutput {
        status: if timed_out {
            EngineStatus::TimeoutKilled
        } else {
            EngineStatus::Ok
        },
        win32_error: 0,
        exit_code,
        timed_out,
        oom_killed: false,
        emulation_detected: false,
        acg_applied: false,
        pid: 0,
        peak_memory_bytes: 0,
        cpu_time_us: 0,
        stdout,
        stderr,
        detail: "macOS Virtualization.framework L2 MicroVM execution completed".into(),
        stdout_truncated,
        stderr_truncated,
        effective_degraded: false,
    })
}

/// Invokes a macOS Virtualization.framework runner helper with bounded stdout/stderr draining and
/// timeout enforcement, propagating `stdout_truncated` and `stderr_truncated` cleanly according to
/// `cfg.max_output_bytes`.
pub fn run_vz_helper_capped(
    runner_bin: &Path,
    spec: &Value,
    cfg: &SpawnConfig,
) -> Result<SpawnOutput, SandboxInitError> {
    run_vz_helper_capped_with_headroom(runner_bin, spec, cfg, HELPER_TIMEOUT_HEADROOM_MS)
}

pub(crate) fn run_vz_helper_capped_with_headroom(
    runner_bin: &Path,
    spec: &Value,
    cfg: &SpawnConfig,
    headroom_ms: u64,
) -> Result<SpawnOutput, SandboxInitError> {
    if !runner_bin.is_file() {
        return Err(SandboxInitError::IsolationUnavailable {
            required: cfg.isolation,
            reason: format!(
                "WARDLINE_VZ_RUNNER helper '{}' does not exist",
                runner_bin.display()
            ),
        });
    }
    let result_guard = RunnerResultFileGuard::new("wl_vz_res")?;
    let spec_json =
        serde_json::to_string(spec).map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
    let exec_args = extract_guest_args(cfg);
    let args_json = serde_json::to_string(&exec_args)
        .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
    let filtered_env = filter_guest_env(&cfg.env_pairs);
    let env_json = serde_json::to_string(&filtered_env)
        .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
    let timeout_ms = cfg.timeout_ms.max(100);

    let mut child = Command::new(runner_bin)
        .arg("--vz-spec-json")
        .arg(spec_json)
        .arg("--exec")
        .arg(&cfg.executable)
        .arg("--args-json")
        .arg(args_json)
        .arg("--timeout-ms")
        .arg(timeout_ms.to_string())
        .arg("--env-json")
        .arg(env_json)
        .arg("--result-file")
        .arg(result_guard.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| SandboxInitError::IsolationUnavailable {
            required: cfg.isolation,
            reason: format!("failed executing WARDLINE_VZ_RUNNER: {e}"),
        })?;

    let cap = if cfg.max_output_bytes == 0 {
        4096
    } else {
        cfg.max_output_bytes
    };
    let err_cap = cap.max(RUNNER_ERROR_PARSE_MIN_CAP);
    let out_rx = child.stdout.take().map(|out| {
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(read_capped_and_drain(out, cap));
        });
        rx
    });
    let err_rx = child.stderr.take().map(|err| {
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(read_capped_and_drain(err, err_cap));
        });
        rx
    });

    let timeout = Duration::from_millis(u64::from(timeout_ms).saturating_add(headroom_ms));
    let start = Instant::now();
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(1) as u32,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break 137;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break 1;
            }
        }
    };

    let drain_deadline = Instant::now() + Duration::from_secs(5);
    let (stdout, stdout_truncated) = out_rx
        .and_then(|rx| {
            rx.recv_timeout(drain_deadline.saturating_duration_since(Instant::now()))
                .ok()
        })
        .unwrap_or_default();
    let (stderr, raw_stderr_truncated) = err_rx
        .and_then(|rx| {
            rx.recv_timeout(drain_deadline.saturating_duration_since(Instant::now()))
                .ok()
        })
        .unwrap_or_default();
    let stderr_truncated = raw_stderr_truncated || stderr.len() > cap;

    finalize_vz_helper_output(
        result_guard.path(),
        cfg.isolation,
        cap,
        exit_code,
        timed_out,
        stdout,
        stdout_truncated,
        stderr,
        stderr_truncated,
    )
}

#[derive(Debug, Default)]
pub struct VzBackend {
    pub image_dir: Option<PathBuf>,
    pub image_pubkey: Option<[u8; 32]>,
    pub runner_path: Option<PathBuf>,
    pub vsock_port: Option<u32>,
}

impl IsolationBackend for VzBackend {
    fn tier(&self) -> IsolationLevel {
        IsolationLevel::L2
    }

    fn honors(
        &self,
        required: IsolationLevel,
        caps: &HostCapabilitiesRaw,
    ) -> Result<(), SandboxInitError> {
        if caps.os_kind != 3
            || caps.hyperv_hcs_available == 0
            || !caps.supports_tier(IsolationLevel::L2)
        {
            return Err(SandboxInitError::IsolationUnavailable {
                required,
                reason: "macOS Virtualization.framework (kern.hv_support) unavailable".into(),
            });
        }
        Ok(())
    }

    fn execute(&self, cfg: &SpawnConfig) -> Result<SpawnOutput, SandboxInitError> {
        let dir = self.image_dir.as_ref().ok_or_else(|| {
            SandboxInitError::InvalidConfig("VZ image_dir must be configured".into())
        })?;
        let pk = self.image_pubkey.as_ref().ok_or_else(|| {
            SandboxInitError::InvalidConfig("VZ image pubkey must be configured".into())
        })?;
        let manifest = verify_golden_image_dir(dir, pk)?;
        let canon_dir = std::fs::canonicalize(dir).map_err(|e| {
            SandboxInitError::ImageVerificationFailed(format!(
                "failed canonicalizing VZ image_dir '{}': {e}",
                dir.display()
            ))
        })?;
        let kernel_path = validate_manifest_rel_filename(&canon_dir, &manifest.kernel_file)?;
        let rootfs_path = validate_manifest_rel_filename(&canon_dir, &manifest.rootfs_file)?;

        let mut spec = build_vz_vm_spec_with_port(cfg, &canon_dir, self.vsock_port);
        spec["boot_loader"]["kernel_path"] = json!(kernel_path.display().to_string());
        spec["boot_loader"]["rootfs_path"] = json!(rootfs_path.display().to_string());
        if let Some(bl) = spec["boot_loader"].as_object_mut() {
            bl.remove("initial_ramdisk_path");
            let rootfs_lower = manifest.rootfs_file.to_ascii_lowercase();
            if rootfs_lower.ends_with(".cpio.gz")
                || rootfs_lower.ends_with(".cpio")
                || rootfs_lower.ends_with(".initrd")
                || rootfs_lower.ends_with(".initramfs")
            {
                bl.insert(
                    "initial_ramdisk_path".into(),
                    json!(rootfs_path.display().to_string()),
                );
            }
        }
        let Some(runner_bin) = find_vz_runner(self.runner_path.as_deref()) else {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "Apple Virtualization.framework execution requires configured WARDLINE_VZ_RUNNER or sibling wardline-vz-runner helper".into(),
            });
        };

        run_vz_helper_capped(&runner_bin, &spec, cfg)
    }

    fn teardown(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vz_spec_uses_virtio_vsock_with_empty_network_devices_and_custom_port() {
        let cfg = SpawnConfig::default();
        let spec = build_vz_vm_spec(&cfg, Path::new("/opt/wardline/image"));
        assert_eq!(spec["network_devices"].as_array().unwrap().len(), 0);
        assert_eq!(
            spec["socket_devices"][0]["class"],
            "VZVirtioSocketDeviceConfiguration"
        );
        assert_eq!(spec["socket_devices"][0]["port"], 5000);
        assert_eq!(
            spec["boot_loader"]["rootfs_path"],
            Path::new("/opt/wardline/image")
                .join("rootfs.img")
                .display()
                .to_string()
        );
        assert!(
            spec["boot_loader"].get("initial_ramdisk_path").is_none(),
            "initial_ramdisk_path should be omitted when no real initrd file exists"
        );

        let custom = build_vz_vm_spec_with_port(&cfg, Path::new("/opt/wardline/image"), Some(6123));
        assert_eq!(custom["socket_devices"][0]["port"], 6123);
    }

    #[test]
    fn vz_result_file_prevents_guest_stderr_misclassification_and_maps_timeouts() {
        let guard = RunnerResultFileGuard::new("wl_vz_unit").expect("create result guard");

        // 1. Guest emits {"status":"error",...} on stderr with exit code 1, while --result-file
        //    authoritatively says status="ok", exit_code=1 -> MUST NOT become IsolationUnavailable!
        std::fs::write(
            guard.path(),
            r#"{"status":"ok","exit_code":1,"timed_out":false,"stdout_truncated":false,"stderr_truncated":false}"#,
        )
        .unwrap();
        let guest_err_stderr =
            br#"{"status":"error","code":"guest_app_failure","message":"from guest process"}"#
                .to_vec();
        let out_ok = finalize_vz_helper_output(
            guard.path(),
            IsolationLevel::L2,
            4096,
            1,
            false,
            Vec::new(),
            false,
            guest_err_stderr.clone(),
            false,
        )
        .expect("authoritative status=ok result-file must not misclassify guest stderr");
        assert_eq!(out_ok.status, EngineStatus::Ok);
        assert_eq!(out_ok.exit_code, 1);
        assert!(!out_ok.timed_out);
        assert_eq!(out_ok.stderr, guest_err_stderr);

        // 2. --result-file reports timed_out: true, exit_code: 124 -> EngineStatus::TimeoutKilled,
        //    timed_out: true, and propagates truncation flags.
        std::fs::write(
            guard.path(),
            r#"{"status":"ok","exit_code":124,"timed_out":true,"stdout_truncated":true,"stderr_truncated":false}"#,
        )
        .unwrap();
        let out_to = finalize_vz_helper_output(
            guard.path(),
            IsolationLevel::L2,
            4096,
            124,
            false,
            Vec::new(),
            false,
            Vec::new(),
            false,
        )
        .expect("timed_out result-file must return TimeoutKilled SpawnOutput");
        assert_eq!(out_to.status, EngineStatus::TimeoutKilled);
        assert!(out_to.timed_out);
        assert_eq!(out_to.exit_code, 124);
        assert!(out_to.stdout_truncated);
        assert!(!out_to.stderr_truncated);

        // 3. --result-file reports status="error" -> fails closed with IsolationUnavailable.
        std::fs::write(
            guard.path(),
            r#"{"status":"error","code":"vz_vsock_reset","message":"guest closed vsock"}"#,
        )
        .unwrap();
        let err = finalize_vz_helper_output(
            guard.path(),
            IsolationLevel::L2,
            4096,
            1,
            false,
            Vec::new(),
            false,
            Vec::new(),
            false,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            SandboxInitError::IsolationUnavailable { ref reason, .. }
                if reason.contains("vz_vsock_reset")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn vz_helper_forwards_env_json_and_honors_result_file_for_guest_stderr_and_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wardline_vz_res_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Case A: guest emits {"status":"error",...} on stderr + exit 1 while result-file says ok.
        let guest_err_helper = dir.join("mock-vz-guest-err.sh");
        let script_a = concat!(
            "#!/bin/sh\n",
            "env_json=''\n",
            "res_file=''\n",
            "while [ $# -gt 0 ]; do\n",
            "  case \"$1\" in\n",
            "    --env-json) env_json=\"$2\"; shift 2 ;;\n",
            "    --result-file) res_file=\"$2\"; shift 2 ;;\n",
            "    *) shift ;;\n",
            "  esac\n",
            "done\n",
            "if [ \"$env_json\" != '[[\"LANG\",\"C.UTF-8\"],[\"TOKEN\",\"secret:t1\"]]' ]; then\n",
            "  printf '{\"status\":\"error\",\"code\":\"bad_env\",\"message\":\"%s\"}\\n' \"$env_json\" > \"$res_file\"\n",
            "  exit 1\n",
            "fi\n",
            "printf '{\"status\":\"error\",\"code\":\"guest_err\",\"message\":\"normal guest stderr\"}\\n' 1>&2\n",
            "printf '{\"status\":\"ok\",\"exit_code\":1,\"timed_out\":false,\"stdout_truncated\":false,\"stderr_truncated\":false}' > \"$res_file\"\n",
            "exit 1\n"
        );
        std::fs::write(&guest_err_helper, script_a).unwrap();
        let mut p1 = std::fs::metadata(&guest_err_helper).unwrap().permissions();
        p1.set_mode(0o755);
        std::fs::set_permissions(&guest_err_helper, p1).unwrap();

        let cfg = SpawnConfig {
            executable: "/bin/false".into(),
            isolation: IsolationLevel::L2,
            env_pairs: vec![
                ("LANG".into(), "C.UTF-8".into()),
                ("LD_PRELOAD".into(), "/bad.so".into()),
                ("TOKEN".into(), "secret:t1".into()),
            ],
            timeout_ms: 2_000,
            ..Default::default()
        };
        let spec = build_vz_vm_spec(&cfg, &dir);
        let out_a = run_vz_helper_capped(&guest_err_helper, &spec, &cfg)
            .expect("guest stderr JSON must not be misclassified when result-file status=ok");
        assert_eq!(out_a.status, EngineStatus::Ok);
        assert_eq!(out_a.exit_code, 1);
        assert!(!out_a.timed_out);
        assert!(String::from_utf8_lossy(&out_a.stderr).contains("guest_err"));

        // Case B: result-file says timed_out=true, exit_code=124.
        let timeout_helper = dir.join("mock-vz-timeout.sh");
        let script_b = concat!(
            "#!/bin/sh\n",
            "res_file=''\n",
            "while [ $# -gt 0 ]; do\n",
            "  case \"$1\" in\n",
            "    --result-file) res_file=\"$2\"; shift 2 ;;\n",
            "    *) shift ;;\n",
            "  esac\n",
            "done\n",
            "printf '{\"status\":\"ok\",\"exit_code\":124,\"timed_out\":true,\"stdout_truncated\":true,\"stderr_truncated\":false}' > \"$res_file\"\n",
            "exit 124\n"
        );
        std::fs::write(&timeout_helper, script_b).unwrap();
        let mut p2 = std::fs::metadata(&timeout_helper).unwrap().permissions();
        p2.set_mode(0o755);
        std::fs::set_permissions(&timeout_helper, p2).unwrap();

        let out_b = run_vz_helper_capped(&timeout_helper, &spec, &cfg)
            .expect("timed_out result-file should return TimeoutKilled");
        assert_eq!(out_b.status, EngineStatus::TimeoutKilled);
        assert!(out_b.timed_out);
        assert_eq!(out_b.exit_code, 124);
        assert!(out_b.stdout_truncated);
        assert!(!out_b.stderr_truncated);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
