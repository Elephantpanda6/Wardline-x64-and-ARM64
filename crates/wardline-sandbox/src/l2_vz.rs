use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};
use wardline_core::IsolationLevel;

use crate::driver::{IsolationBackend, SandboxInitError};
use crate::golden_image::verify_golden_image_dir;
use crate::{EngineStatus, HostCapabilitiesRaw, SpawnConfig, SpawnOutput};

pub fn build_vz_vm_spec(cfg: &SpawnConfig, image_dir: &Path) -> Value {
    let mem_bytes = cfg.max_memory_bytes.max(128 * 1024 * 1024);
    json!({
        "framework": "Virtualization.framework",
        "cpu_count": 2,
        "memory_size_bytes": mem_bytes,
        "boot_loader": {
            "kind": "VZLinuxBootLoader",
            "kernel_path": image_dir.join("vmlinux").display().to_string(),
            "initial_ramdisk_path": image_dir.join("rootfs.img").display().to_string(),
            "command_line": "console=hvc0 init=/init"
        },
        "socket_devices": [
            { "class": "VZVirtioSocketDeviceConfiguration", "port": 5000 }
        ],
        "network_devices": []
    })
}

#[derive(Debug, Default)]
pub struct VzBackend {
    pub image_dir: Option<PathBuf>,
    pub image_pubkey: Option<[u8; 32]>,
    pub runner_path: Option<PathBuf>,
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
        let _manifest = verify_golden_image_dir(dir, pk)?;

        let spec = build_vz_vm_spec(cfg, dir);
        let runner = self
            .runner_path
            .clone()
            .or_else(|| std::env::var_os("WARDLINE_VZ_RUNNER").map(PathBuf::from));
        let Some(runner_bin) = runner.filter(|p| p.is_file()) else {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "Apple Virtualization.framework execution requires configured WARDLINE_VZ_RUNNER helper".into(),
            });
        };

        let spec_json = serde_json::to_string(&spec)
            .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
        let out = Command::new(&runner_bin)
            .arg("--vz-spec-json")
            .arg(spec_json)
            .arg("--exec")
            .arg(&cfg.executable)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: format!("failed executing WARDLINE_VZ_RUNNER: {e}"),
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
            detail: "macOS Virtualization.framework L2 MicroVM execution completed".into(),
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
    fn vz_spec_uses_virtio_vsock_with_empty_network_devices() {
        let cfg = SpawnConfig::default();
        let spec = build_vz_vm_spec(&cfg, Path::new("/opt/wardline/image"));
        assert_eq!(spec["network_devices"].as_array().unwrap().len(), 0);
        assert_eq!(
            spec["socket_devices"][0]["class"],
            "VZVirtioSocketDeviceConfiguration"
        );
    }
}
