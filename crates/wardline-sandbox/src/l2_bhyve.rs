use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wardline_core::IsolationLevel;

use crate::driver::{IsolationBackend, SandboxInitError};
use crate::golden_image::verify_golden_image_dir;
use crate::{EngineStatus, HostCapabilitiesRaw, SpawnConfig, SpawnOutput};

const BHYVE_PATHS: &[&str] = &["/usr/sbin/bhyve", "/usr/local/sbin/bhyve"];

pub fn find_bhyve_binary() -> Option<PathBuf> {
    BHYVE_PATHS.iter().map(PathBuf::from).find(|p| p.is_file())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BhyveBootPlan {
    pub vm_name: String,
    pub vcpu_count: u8,
    pub mem_size_mib: u32,
    pub rootfs_path: PathBuf,
    pub console_sock: PathBuf,
}

impl BhyveBootPlan {
    /// Builds deterministic zero-NIC `bhyve` invocation arguments (`virtio-blk` RO rootfs +
    /// `virtio-console` host channel, ZERO `virtio-net`/`e1000` devices).
    pub fn build_bhyve_args(&self) -> Vec<String> {
        vec![
            "-A".into(),
            "-H".into(),
            "-P".into(),
            "-c".into(),
            self.vcpu_count.max(1).to_string(),
            "-m".into(),
            format!("{}M", self.mem_size_mib.max(128)),
            "-s".into(),
            "0:0,hostbridge".into(),
            "-s".into(),
            format!("2:0,virtio-blk,{},ro", self.rootfs_path.display()),
            "-s".into(),
            format!("3:0,virtio-console,port0={}", self.console_sock.display()),
            "-s".into(),
            "31:0,lpc".into(),
            self.vm_name.clone(),
        ]
    }
}

#[derive(Debug, Default)]
pub struct BhyveBackend {
    pub image_dir: Option<PathBuf>,
    pub image_pubkey: Option<[u8; 32]>,
    pub runner_path: Option<PathBuf>,
}

impl IsolationBackend for BhyveBackend {
    fn tier(&self) -> IsolationLevel {
        IsolationLevel::L2
    }

    fn honors(
        &self,
        required: IsolationLevel,
        caps: &HostCapabilitiesRaw,
    ) -> Result<(), SandboxInitError> {
        if caps.os_kind != 4
            || caps.hyperv_hcs_available == 0
            || !caps.supports_tier(IsolationLevel::L2)
        {
            return Err(SandboxInitError::IsolationUnavailable {
                required,
                reason: "FreeBSD bhyve (/dev/vmm) L2 MicroVM runtime unavailable".into(),
            });
        }
        Ok(())
    }

    fn execute(&self, cfg: &SpawnConfig) -> Result<SpawnOutput, SandboxInitError> {
        let dir = self.image_dir.as_ref().ok_or_else(|| {
            SandboxInitError::InvalidConfig("bhyve golden image_dir must be configured".into())
        })?;
        let pk = self.image_pubkey.as_ref().ok_or_else(|| {
            SandboxInitError::InvalidConfig("bhyve image signing pubkey must be configured".into())
        })?;
        let _manifest = verify_golden_image_dir(dir, pk)?;

        if find_bhyve_binary().is_none() || !Path::new("/dev/vmm").exists() {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "bhyve binary or /dev/vmm unavailable on host".into(),
            });
        }

        let runner = self
            .runner_path
            .clone()
            .or_else(|| std::env::var_os("WARDLINE_BHYVE_RUNNER").map(PathBuf::from));
        let Some(runner_bin) = runner.filter(|p| p.is_file()) else {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "bhyve VM execution requires configured WARDLINE_BHYVE_RUNNER guest bridge"
                    .into(),
            });
        };

        let vm_name = format!("wl-{}", Uuid::new_v4().simple());
        let plan = BhyveBootPlan {
            vm_name,
            vcpu_count: 1,
            mem_size_mib: ((cfg.max_memory_bytes / (1024 * 1024)) as u32).max(128),
            rootfs_path: dir.join("rootfs.img"),
            console_sock: std::env::temp_dir().join(format!("wl_bhyve_{}.sock", Uuid::new_v4())),
        };
        let plan_json = serde_json::to_string(&plan)
            .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;

        let out = Command::new(&runner_bin)
            .arg("--plan-json")
            .arg(plan_json)
            .arg("--exec")
            .arg(&cfg.executable)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: format!("failed executing WARDLINE_BHYVE_RUNNER: {e}"),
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
            detail: "FreeBSD bhyve L2 MicroVM execution completed".into(),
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
    fn bhyve_boot_plan_has_zero_network_nics_and_ro_rootfs() {
        let plan = BhyveBootPlan {
            vm_name: "wl-test".into(),
            vcpu_count: 2,
            mem_size_mib: 256,
            rootfs_path: PathBuf::from("/var/db/wardline/rootfs.img"),
            console_sock: PathBuf::from("/tmp/wl-test.sock"),
        };
        let args = plan.build_bhyve_args();
        assert!(args
            .iter()
            .any(|a| a.contains("virtio-blk") && a.ends_with(",ro")));
        assert!(args.iter().any(|a| a.contains("virtio-console")));
        assert!(!args
            .iter()
            .any(|a| a.contains("virtio-net") || a.contains("e1000")));
    }
}
