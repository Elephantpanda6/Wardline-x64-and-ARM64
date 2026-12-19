use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use wardline_core::IsolationLevel;

use crate::driver::{IsolationBackend, SandboxInitError};
use crate::golden_image::{validate_manifest_rel_filename, verify_golden_image_dir};
use crate::l15_gvisor::read_capped_and_drain;
use crate::l2_firecracker::{extract_guest_args, DEFAULT_VSOCK_AGENT_PORT};
use crate::l2_hcs::{
    has_runner_error_json_prefix, HELPER_TIMEOUT_HEADROOM_MS, RUNNER_ERROR_PARSE_MIN_CAP,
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
    json!({
        "framework": "Virtualization.framework",
        "cpu_count": 2,
        "memory_size_bytes": mem_bytes,
        "boot_loader": {
            "kind": "VZLinuxBootLoader",
            "kernel_path": image_dir.join("vmlinux").display().to_string(),
            "initial_ramdisk_path": image_dir.join("rootfs.img").display().to_string(),
            "command_line": "console=hvc0 root=/dev/vda ro init=/init"
        },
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
    let spec_json =
        serde_json::to_string(spec).map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
    let exec_args = extract_guest_args(cfg);
    let args_json = serde_json::to_string(&exec_args)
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
    let (mut stderr, raw_stderr_truncated) = err_rx
        .and_then(|rx| {
            rx.recv_timeout(drain_deadline.saturating_duration_since(Instant::now()))
                .ok()
        })
        .unwrap_or_default();
    let stderr_truncated = raw_stderr_truncated || stderr.len() > cap;

    if !timed_out && exit_code != 0 && stdout.is_empty() {
        if let Some(reason) = parse_vz_runner_error_json(&stderr) {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: format!("macOS Virtualization.framework runner failed: {reason}"),
            });
        }
        if stderr_truncated && has_runner_error_json_prefix(&stderr) {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason:
                    "macOS Virtualization.framework runner failed with truncated JSON error payload"
                        .into(),
            });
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
        spec["boot_loader"]["initial_ramdisk_path"] = json!(rootfs_path.display().to_string());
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

        let custom = build_vz_vm_spec_with_port(&cfg, Path::new("/opt/wardline/image"), Some(6123));
        assert_eq!(custom["socket_devices"][0]["port"], 6123);
    }
}
