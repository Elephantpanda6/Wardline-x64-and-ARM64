use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use wardline_core::IsolationLevel;

use crate::driver::{IsolationBackend, SandboxInitError};
use crate::golden_image::{validate_manifest_rel_filename, verify_golden_image_dir};
use crate::l15_gvisor::read_capped_and_drain;
use crate::l2_firecracker::extract_guest_args;
use crate::{EngineStatus, HostCapabilitiesRaw, SpawnConfig, SpawnOutput};

pub const HCS_RUNNER_FILENAME: &str = "wardline-hcs-runner.exe";
pub(crate) const RUNNER_ERROR_PARSE_MIN_CAP: usize = 16 * 1024;
pub(crate) const HELPER_TIMEOUT_HEADROOM_MS: u64 = 10_000;

/// Detects a runner JSON error payload prefix even if stderr was truncated before the closing brace.
pub(crate) fn has_runner_error_json_prefix(stderr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr);
    let is_err_line = |s: &str| {
        let t = s.trim_start();
        t.starts_with(r#"{"status":"error""#)
            || t.starts_with(r#"{"status": "error""#)
            || (t.starts_with(r#"{"code":"#) && t.contains("Virtualization.framework"))
    };
    is_err_line(&text) || text.lines().any(is_err_line)
}

/// Discovers the native Windows HCS runner helper in deterministic precedence order:
/// 1. Explicit `configured` (`runner_path`) — fail-closed if explicitly set to a missing path.
/// 2. `WARDLINE_HCS_RUNNER` environment variable.
/// 3. Sibling `wardline-hcs-runner.exe` next to `std::env::current_exe()`.
pub fn find_hcs_runner(configured: Option<&Path>) -> Option<PathBuf> {
    let env_val = std::env::var_os("WARDLINE_HCS_RUNNER").map(PathBuf::from);
    let cur_exe = std::env::current_exe().ok();
    find_hcs_runner_with(configured, env_val.as_deref(), cur_exe.as_deref())
}

pub fn find_hcs_runner_with(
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
        .map(|dir| dir.join(HCS_RUNNER_FILENAME))
        .filter(|p| p.is_file())
    {
        return Some(sibling);
    }
    None
}

pub fn build_hcs_uvm_config(cfg: &SpawnConfig, image_dir: &Path) -> Value {
    let mem_mb = (cfg.max_memory_bytes / (1024 * 1024)).max(128);
    json!({
        "SchemaVersion": { "Major": 2, "Minor": 1 },
        "Owner": "wardline",
        "ShouldTerminateOnLastHandleClosed": true,
        "VirtualMachine": {
            "StopOnReset": true,
            "Chipset": {
                "LinuxKernelDirect": {
                    "KernelFilePath": image_dir.join("vmlinux").display().to_string(),
                    "InitRdPath": image_dir.join("rootfs.img").display().to_string(),
                    "KernelCmdLine": "console=hvc0 init=/init quiet"
                }
            },
            "ComputeTopology": {
                "Memory": { "SizeInMB": mem_mb, "AllowOvercommit": false },
                "Processor": { "Count": 2 }
            },
            "Devices": {
                "HvSocket": {
                    "HvSocketConfig": {
                        "DefaultBindSecurityDescriptor": "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
                    }
                }
            }
        }
    })
}

pub fn probe_hcs_runtime() -> bool {
    #[cfg(windows)]
    {
        crate::probe_capabilities()
            .map(|c| c.hyperv_hcs_available != 0)
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Parses a structured JSON error payload emitted on stderr by the Windows HCS runner helper
/// (`{"status":"error","code":"...","message":"..."}`). Returns `Some(reason)` when present so
/// callers fail closed with `SandboxInitError::IsolationUnavailable` instead of masking VM launch
/// failure as a normal guest exit.
pub fn parse_hcs_runner_error_json(stderr: &[u8]) -> Option<String> {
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
        .unwrap_or("hcs_runner_error");
    let msg = parsed
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("Windows Hyper-V HCS runner failed");
    if let Some(hr) = parsed.get("hresult").and_then(Value::as_str) {
        Some(format!("{code} ({hr}): {msg}"))
    } else {
        Some(format!("{code}: {msg}"))
    }
}

/// Invokes a Windows HCS runner helper with bounded stdout/stderr draining and timeout enforcement,
/// propagating `stdout_truncated` and `stderr_truncated` cleanly according to `cfg.max_output_bytes`.
pub fn run_hcs_helper_capped(
    runner_bin: &Path,
    uvm_cfg: &Value,
    cfg: &SpawnConfig,
) -> Result<SpawnOutput, SandboxInitError> {
    run_hcs_helper_capped_with_headroom(runner_bin, uvm_cfg, cfg, HELPER_TIMEOUT_HEADROOM_MS)
}

pub(crate) fn run_hcs_helper_capped_with_headroom(
    runner_bin: &Path,
    uvm_cfg: &Value,
    cfg: &SpawnConfig,
    headroom_ms: u64,
) -> Result<SpawnOutput, SandboxInitError> {
    if !runner_bin.is_file() {
        return Err(SandboxInitError::IsolationUnavailable {
            required: cfg.isolation,
            reason: format!(
                "WARDLINE_HCS_RUNNER helper '{}' does not exist",
                runner_bin.display()
            ),
        });
    }
    let cfg_json = serde_json::to_string(uvm_cfg)
        .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
    let exec_args = extract_guest_args(cfg);
    let args_json = serde_json::to_string(&exec_args)
        .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
    let timeout_ms = cfg.timeout_ms.max(100);

    let mut child = Command::new(runner_bin)
        .arg("--hcs-config-json")
        .arg(cfg_json)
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
            reason: format!("failed executing WARDLINE_HCS_RUNNER: {e}"),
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
        if let Some(reason) = parse_hcs_runner_error_json(&stderr) {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: format!("Windows Hyper-V HCS runner failed: {reason}"),
            });
        }
        if stderr_truncated && has_runner_error_json_prefix(&stderr) {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "Windows Hyper-V HCS runner failed with truncated JSON error payload"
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
        detail: "Windows Hyper-V HCS L2 MicroVM execution completed".into(),
        stdout_truncated,
        stderr_truncated,
        effective_degraded: false,
    })
}

#[derive(Debug, Default)]
pub struct HcsBackend {
    pub image_dir: Option<PathBuf>,
    pub image_pubkey: Option<[u8; 32]>,
    pub runner_path: Option<PathBuf>,
}

impl IsolationBackend for HcsBackend {
    fn tier(&self) -> IsolationLevel {
        IsolationLevel::L2
    }

    fn honors(
        &self,
        required: IsolationLevel,
        caps: &HostCapabilitiesRaw,
    ) -> Result<(), SandboxInitError> {
        if caps.os_kind != 1
            || caps.hyperv_hcs_available == 0
            || !caps.supports_tier(IsolationLevel::L2)
        {
            return Err(SandboxInitError::IsolationUnavailable {
                required,
                reason: "Windows Hyper-V HCS (computecore.dll + vmcompute) L2 MicroVM runtime unavailable".into(),
            });
        }
        Ok(())
    }

    fn execute(&self, cfg: &SpawnConfig) -> Result<SpawnOutput, SandboxInitError> {
        let dir = self.image_dir.as_ref().ok_or_else(|| {
            SandboxInitError::InvalidConfig("HCS golden image_dir must be configured".into())
        })?;
        let pk = self.image_pubkey.as_ref().ok_or_else(|| {
            SandboxInitError::InvalidConfig("HCS image signing pubkey must be configured".into())
        })?;
        let manifest = verify_golden_image_dir(dir, pk)?;
        let kernel_path = validate_manifest_rel_filename(dir, &manifest.kernel_file)?;
        let rootfs_path = validate_manifest_rel_filename(dir, &manifest.rootfs_file)?;
        if !probe_hcs_runtime() {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "Windows Hyper-V Host Compute Service (vmcompute) is not running".into(),
            });
        }

        let mut uvm_cfg = build_hcs_uvm_config(cfg, dir);
        uvm_cfg["VirtualMachine"]["Chipset"]["LinuxKernelDirect"]["KernelFilePath"] =
            json!(kernel_path.display().to_string());
        uvm_cfg["VirtualMachine"]["Chipset"]["LinuxKernelDirect"]["InitRdPath"] =
            json!(rootfs_path.display().to_string());
        let Some(runner_bin) = find_hcs_runner(self.runner_path.as_deref()) else {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "HCS compute system launch requires configured WARDLINE_HCS_RUNNER or sibling wardline-hcs-runner.exe helper".into(),
            });
        };

        run_hcs_helper_capped(&runner_bin, &uvm_cfg, cfg)
    }

    fn teardown(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hcs_uvm_config_has_hvsocket_only_and_zero_network_devices() {
        let cfg = SpawnConfig::default();
        let uvm = build_hcs_uvm_config(&cfg, Path::new(r"C:\wardline\image"));
        let dev = uvm["VirtualMachine"]["Devices"].as_object().unwrap();
        assert!(dev.contains_key("HvSocket"));
        assert!(!dev.contains_key("NetworkAdapters"));
        assert!(!dev.contains_key("Networking"));
    }

    #[test]
    fn has_runner_error_json_prefix_detects_truncated_hcs_and_vz_error_payloads() {
        assert!(has_runner_error_json_prefix(
            br#"{"status":"error","code":"hcs_create_failed","message":"truncated..."#
        ));
        assert!(has_runner_error_json_prefix(
            br#"  {"status": "error", "code": "x""#
        ));
        assert!(has_runner_error_json_prefix(
            br#"{"code":"vz_start_failed","framework":"Virtualization.framework","message":"truncated..."#
        ));
        assert!(!has_runner_error_json_prefix(b"ordinary guest stderr"));
        assert!(!has_runner_error_json_prefix(br#"{"status":"ok"}"#));
    }

    #[cfg(unix)]
    #[test]
    fn hcs_helper_kills_hanging_child_on_timeout_with_headroom() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wardline_hcs_to_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let helper = dir.join("hang.sh");
        std::fs::write(&helper, "#!/bin/sh\nsleep 10\n").unwrap();
        let mut perms = std::fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&helper, perms).unwrap();

        let cfg = SpawnConfig {
            executable: "/bin/true".into(),
            isolation: IsolationLevel::L2,
            timeout_ms: 100,
            ..Default::default()
        };
        let uvm = build_hcs_uvm_config(&cfg, &dir);
        let out = run_hcs_helper_capped_with_headroom(&helper, &uvm, &cfg, 0)
            .expect("timed out helper returns TimeoutKilled SpawnOutput");
        assert!(out.timed_out);
        assert_eq!(out.status, EngineStatus::TimeoutKilled);
        assert_eq!(out.exit_code, 137);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
