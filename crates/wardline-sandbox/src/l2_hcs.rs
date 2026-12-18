use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};
use wardline_core::IsolationLevel;

use crate::driver::{IsolationBackend, SandboxInitError};
use crate::golden_image::verify_golden_image_dir;
use crate::{EngineStatus, HostCapabilitiesRaw, SpawnConfig, SpawnOutput};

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
        let _manifest = verify_golden_image_dir(dir, pk)?;
        if !probe_hcs_runtime() {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "Windows Hyper-V Host Compute Service (vmcompute) is not running".into(),
            });
        }

        let uvm_cfg = build_hcs_uvm_config(cfg, dir);
        let runner = self
            .runner_path
            .clone()
            .or_else(|| std::env::var_os("WARDLINE_HCS_RUNNER").map(PathBuf::from));
        let Some(runner_bin) = runner.filter(|p| p.is_file()) else {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "HCS compute system launch requires configured WARDLINE_HCS_RUNNER Hyper-V helper".into(),
            });
        };

        let cfg_json = serde_json::to_string(&uvm_cfg)
            .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
        let out = Command::new(&runner_bin)
            .arg("--uvm-config-json")
            .arg(cfg_json)
            .arg("--exec")
            .arg(&cfg.executable)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: format!("failed executing WARDLINE_HCS_RUNNER: {e}"),
            })?;

        Ok(SpawnOutput {
            status: EngineStatus::Ok,
            win32_error: 0,
            exit_code: out.status.code().unwrap_or(1) as u32,
            timed_out: false,
            oom_killed: false,
            emulation_detected: false,
            acg_applied: false,
            pid: 0,
            peak_memory_bytes: 0,
            cpu_time_us: 0,
            stdout: out.stdout,
            stderr: out.stderr,
            detail: "Windows Hyper-V HCS L2 MicroVM execution completed".into(),
            stdout_truncated: false,
            stderr_truncated: false,
            effective_degraded: false,
        })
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
