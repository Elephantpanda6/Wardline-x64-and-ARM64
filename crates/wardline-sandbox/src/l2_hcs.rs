use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use wardline_core::IsolationLevel;

use crate::driver::{IsolationBackend, SandboxInitError};
use crate::golden_image::verify_golden_image_dir;
use crate::l15_gvisor::read_capped_and_drain;
use crate::{EngineStatus, HostCapabilitiesRaw, SpawnConfig, SpawnOutput};

pub const HCS_RUNNER_FILENAME: &str = "wardline-hcs-runner.exe";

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

/// Invokes a Windows HCS runner helper with bounded stdout/stderr draining and timeout enforcement,
/// propagating `stdout_truncated` and `stderr_truncated` cleanly according to `cfg.max_output_bytes`.
pub fn run_hcs_helper_capped(
    runner_bin: &Path,
    uvm_cfg: &Value,
    cfg: &SpawnConfig,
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

    let mut child = Command::new(runner_bin)
        .arg("--hcs-config-json")
        .arg(cfg_json)
        .arg("--exec")
        .arg(&cfg.executable)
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
            let _ = tx.send(read_capped_and_drain(err, cap));
        });
        rx
    });

    let timeout = Duration::from_millis(u64::from(cfg.timeout_ms.max(100)));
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
    let (stderr, stderr_truncated) = err_rx
        .and_then(|rx| {
            rx.recv_timeout(drain_deadline.saturating_duration_since(Instant::now()))
                .ok()
        })
        .unwrap_or_default();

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
        if !probe_hcs_runtime() {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "Windows Hyper-V Host Compute Service (vmcompute) is not running".into(),
            });
        }

        let mut uvm_cfg = build_hcs_uvm_config(cfg, dir);
        uvm_cfg["VirtualMachine"]["Chipset"]["LinuxKernelDirect"]["KernelFilePath"] =
            json!(dir.join(&manifest.kernel_file).display().to_string());
        uvm_cfg["VirtualMachine"]["Chipset"]["LinuxKernelDirect"]["InitRdPath"] =
            json!(dir.join(&manifest.rootfs_file).display().to_string());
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
}
