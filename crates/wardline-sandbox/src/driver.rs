#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wardline_core::IsolationLevel;

#[cfg(target_os = "linux")]
use crate::cgroup::{
    is_cgroup_v2_available, try_create_in_writable_slice, CgroupLimits, CgroupScope,
};
use crate::{
    probe_capabilities, spawn_isolated, BhyveBackend, FirecrackerBackend, GvisorBackend,
    HcsBackend, HostCapabilitiesRaw, SpawnConfig, SpawnOutput, VzBackend,
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SandboxInitError {
    #[error("required isolation tier {required:?} is unavailable on this host: {reason}")]
    IsolationUnavailable {
        required: IsolationLevel,
        reason: String,
    },
    #[error("policy forbids unisolated execution")]
    PolicyForbidsUnisolated,
    #[error("invalid sandbox driver configuration: {0}")]
    InvalidConfig(String),
    #[error("golden guest image verification failed: {0}")]
    ImageVerificationFailed(String),
}

pub trait IsolationBackend: Send + Sync {
    fn tier(&self) -> IsolationLevel;

    fn honors(
        &self,
        required: IsolationLevel,
        caps: &HostCapabilitiesRaw,
    ) -> Result<(), SandboxInitError>;

    fn execute(&self, cfg: &SpawnConfig) -> Result<SpawnOutput, SandboxInitError>;

    fn teardown(&mut self);
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NativeEngineBackend {
    pub target_tier: IsolationLevel,
    #[serde(default)]
    pub allow_degraded_linux_l1: bool,
    #[cfg(target_os = "linux")]
    #[serde(skip)]
    last_cgroup_telemetry: Arc<Mutex<Option<String>>>,
}

impl NativeEngineBackend {
    pub fn new(target_tier: IsolationLevel) -> Self {
        Self {
            target_tier,
            allow_degraded_linux_l1: false,
            #[cfg(target_os = "linux")]
            last_cgroup_telemetry: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_allow_degraded_linux_l1(mut self, allow: bool) -> Self {
        self.allow_degraded_linux_l1 = allow;
        self
    }

    #[cfg(target_os = "linux")]
    pub fn last_cgroup_telemetry(&self) -> Option<String> {
        self.last_cgroup_telemetry
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    #[cfg(target_os = "linux")]
    fn provision_linux_cgroup(
        &self,
        cfg: &SpawnConfig,
        caps: &HostCapabilitiesRaw,
    ) -> (String, Option<String>, Option<CgroupScope>) {
        if let Some(ref existing) = cfg.cgroup_procs_path {
            let telemetry = format!("cgroup_v2=external(procs={existing})");
            if let Ok(mut tguard) = self.last_cgroup_telemetry.lock() {
                *tguard = Some(telemetry.clone());
            }
            return (telemetry, None, None);
        }
        let limits = CgroupLimits::from_spawn_config(cfg);
        let (telemetry, procs_path, scope) =
            if is_cgroup_v2_available() || caps.cgroup_v2_available != 0 {
                if let Some(scope) = try_create_in_writable_slice(limits) {
                    let leaf = scope.leaf_dir().display().to_string();
                    let procs = scope.procs_path().to_string_lossy().into_owned();
                    (
                        format!(
                            "cgroup_v2=attached(leaf={leaf},memory_max={},pids_max={},cpu_pct={})",
                            limits.memory_max_bytes, limits.pids_max, limits.cpu_rate_percent
                        ),
                        Some(procs),
                        Some(scope),
                    )
                } else {
                    (
                        "cgroup_v2=delegation_unavailable(enforcing=landlock+seccomp+rlimit)"
                            .to_string(),
                        None,
                        None,
                    )
                }
            } else {
                (
                    "cgroup_v2=unavailable(enforcing=landlock+seccomp+rlimit)".to_string(),
                    None,
                    None,
                )
            };
        if let Ok(mut tguard) = self.last_cgroup_telemetry.lock() {
            *tguard = Some(telemetry.clone());
        }
        (telemetry, procs_path, scope)
    }
}

impl IsolationBackend for NativeEngineBackend {
    fn tier(&self) -> IsolationLevel {
        self.target_tier
    }

    fn honors(
        &self,
        required: IsolationLevel,
        caps: &HostCapabilitiesRaw,
    ) -> Result<(), SandboxInitError> {
        if required == IsolationLevel::Unisolated {
            return Err(SandboxInitError::PolicyForbidsUnisolated);
        }
        if self.target_tier < required {
            return Err(SandboxInitError::IsolationUnavailable {
                required,
                reason: format!(
                    "backend tier {:?} is weaker than required {:?}",
                    self.target_tier, required
                ),
            });
        }
        if required == IsolationLevel::L1_5 && caps.os_kind == 2 {
            return Err(SandboxInitError::IsolationUnavailable {
                required,
                reason:
                    "Linux L1.5 requires GvisorBackend (runsc); NativeEngineBackend cannot honor L1.5 on Linux"
                        .into(),
            });
        }
        if required == IsolationLevel::L2 {
            return Err(SandboxInitError::IsolationUnavailable {
                required,
                reason: "L2 requires dedicated Firecracker/HCS/Virtualization MicroVM driver"
                    .into(),
            });
        }
        if !caps.supports_tier(required) {
            let degraded_linux_l1_ok = caps.os_kind == 2
                && required == IsolationLevel::L1
                && self.allow_degraded_linux_l1
                && caps.landlock_abi >= 1
                && (caps.feature_flags & crate::FEAT_SECCOMP_BPF) != 0;
            if !degraded_linux_l1_ok {
                return Err(SandboxInitError::IsolationUnavailable {
                    required,
                    reason: format!(
                        "host OS={} tier_mask=0x{:x} does not support {:?}",
                        caps.os_name(),
                        caps.tier_support_mask,
                        required
                    ),
                });
            }
        }
        Ok(())
    }

    fn execute(&self, cfg: &SpawnConfig) -> Result<SpawnOutput, SandboxInitError> {
        if cfg.isolation == IsolationLevel::Unisolated && !cfg.allow_unisolated {
            return Err(SandboxInitError::PolicyForbidsUnisolated);
        }
        let caps = probe_capabilities().map_err(|rc| SandboxInitError::IsolationUnavailable {
            required: cfg.isolation,
            reason: format!("capability probe failed with status {rc}"),
        })?;
        self.honors(cfg.isolation, &caps)?;

        #[cfg(target_os = "linux")]
        {
            let (cgroup_telemetry, procs_path, _cg_guard) = self.provision_linux_cgroup(cfg, &caps);
            let mut eff_cfg = cfg.clone();
            if self.allow_degraded_linux_l1 {
                eff_cfg.require_userns = false;
            }
            if eff_cfg.cgroup_procs_path.is_none() {
                eff_cfg.cgroup_procs_path = procs_path;
            }
            let mut out = spawn_isolated(&eff_cfg);
            if out.detail.is_empty() {
                out.detail = cgroup_telemetry;
            } else {
                out.detail = format!("{}; {cgroup_telemetry}", out.detail);
            }
            Ok(out)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(spawn_isolated(cfg))
        }
    }

    fn teardown(&mut self) {}
}

#[derive(Debug, Clone, Default)]
pub struct L2RuntimeConfig {
    pub image_dir: Option<std::path::PathBuf>,
    pub image_pubkey: Option<[u8; 32]>,
    pub vsock_port: Option<u32>,
}

/// Fail-closed isolation driver selector. Never downgrades a stronger required tier to a weaker one.
pub fn select_backend_for_tier(
    required: IsolationLevel,
    caps: &HostCapabilitiesRaw,
) -> Result<Box<dyn IsolationBackend>, SandboxInitError> {
    select_backend_for_tier_configured(required, caps, None, false)
}

/// Fail-closed isolation driver selector with optional L2 MicroVM runtime configuration.
pub fn select_backend_for_tier_with_l2(
    required: IsolationLevel,
    caps: &HostCapabilitiesRaw,
    l2: Option<&L2RuntimeConfig>,
) -> Result<Box<dyn IsolationBackend>, SandboxInitError> {
    select_backend_for_tier_configured(required, caps, l2, false)
}

/// Fail-closed isolation driver selector with optional L2 MicroVM runtime configuration and
/// explicit opt-in for degraded Linux L1 (Landlock + seccomp-bpf without user/PID namespaces).
pub fn select_backend_for_tier_configured(
    required: IsolationLevel,
    caps: &HostCapabilitiesRaw,
    l2: Option<&L2RuntimeConfig>,
    allow_degraded_linux_l1: bool,
) -> Result<Box<dyn IsolationBackend>, SandboxInitError> {
    match required {
        IsolationLevel::Unisolated => Err(SandboxInitError::PolicyForbidsUnisolated),
        IsolationLevel::L0 | IsolationLevel::L1 => {
            let b = NativeEngineBackend::new(required)
                .with_allow_degraded_linux_l1(allow_degraded_linux_l1);
            b.honors(required, caps)?;
            Ok(Box::new(b))
        }
        IsolationLevel::L1_5 => {
            if caps.os_kind == 2 {
                let b = GvisorBackend;
                b.honors(IsolationLevel::L1_5, caps)?;
                Ok(Box::new(b))
            } else {
                let b = NativeEngineBackend::new(IsolationLevel::L1_5);
                b.honors(IsolationLevel::L1_5, caps)?;
                Ok(Box::new(b))
            }
        }
        IsolationLevel::L2 => match caps.os_kind {
            1 => {
                let mut b = HcsBackend::default();
                if let Some(cfg) = l2 {
                    b.image_dir = cfg.image_dir.clone();
                    b.image_pubkey = cfg.image_pubkey;
                    if let Some(port) = cfg.vsock_port {
                        b.vsock_port = port;
                    }
                }
                b.honors(IsolationLevel::L2, caps)?;
                Ok(Box::new(b))
            }
            2 => {
                let mut b = FirecrackerBackend::default();
                if let Some(cfg) = l2 {
                    b.image_dir = cfg.image_dir.clone();
                    b.image_pubkey = cfg.image_pubkey;
                    b.vsock_port = cfg.vsock_port;
                }
                b.honors(IsolationLevel::L2, caps)?;
                Ok(Box::new(b))
            }
            3 => {
                let mut b = VzBackend::default();
                if let Some(cfg) = l2 {
                    b.image_dir = cfg.image_dir.clone();
                    b.image_pubkey = cfg.image_pubkey;
                    b.vsock_port = cfg.vsock_port;
                }
                b.honors(IsolationLevel::L2, caps)?;
                Ok(Box::new(b))
            }
            4 => {
                let mut b = BhyveBackend::default();
                if let Some(cfg) = l2 {
                    b.image_dir = cfg.image_dir.clone();
                    b.image_pubkey = cfg.image_pubkey;
                }
                b.honors(IsolationLevel::L2, caps)?;
                Ok(Box::new(b))
            }
            _ => Err(SandboxInitError::IsolationUnavailable {
                required,
                reason: format!("no L2 MicroVM hypervisor driver on OS={}", caps.os_name()),
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_caps(os_kind: u8, tier_mask: u32) -> HostCapabilitiesRaw {
        HostCapabilitiesRaw {
            struct_size: 48,
            abi_version: crate::WARDLINE_ABI_VERSION,
            arch: 1,
            os_build_number: 26300,
            page_size: 4096,
            tier_support_mask: tier_mask,
            feature_flags: 0,
            is_wow64_emulated: 0,
            cet_shadow_stack_supported: 0,
            pac_bti_available: 0,
            hyperv_hcs_available: u8::from((tier_mask & crate::TIER_BIT_L2) != 0),
            appcontainer_supported: u8::from((tier_mask & crate::TIER_BIT_L1) != 0),
            job_object_iocp_supported: 1,
            os_kind,
            arm64_ext_flags: 0,
            landlock_abi: 0,
            cgroup_v2_available: 0,
            reserved: [0; 6],
        }
    }

    #[test]
    fn fail_closed_honors_prevents_silent_downgrade() {
        let l0_only = fake_caps(2, crate::TIER_BIT_L0);
        let l1_backend = NativeEngineBackend::new(IsolationLevel::L1);
        assert!(matches!(
            l1_backend.honors(IsolationLevel::L1, &l0_only),
            Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L1,
                ..
            })
        ));
        assert!(matches!(
            select_backend_for_tier(IsolationLevel::L2, &l0_only),
            Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L2,
                ..
            })
        ));
        assert!(matches!(
            select_backend_for_tier(IsolationLevel::Unisolated, &l0_only),
            Err(SandboxInitError::PolicyForbidsUnisolated)
        ));
    }

    #[test]
    fn select_backend_for_tier_with_l2_propagates_config_and_fails_closed() {
        let l2_cfg = L2RuntimeConfig {
            image_dir: Some(std::path::PathBuf::from("/nonexistent/wardline/l2")),
            image_pubkey: Some([0x11u8; 32]),
            vsock_port: Some(5050),
        };
        let linux_l2 = fake_caps(
            2,
            crate::TIER_BIT_L0 | crate::TIER_BIT_L1 | crate::TIER_BIT_L2,
        );
        let backend =
            select_backend_for_tier_with_l2(IsolationLevel::L2, &linux_l2, Some(&l2_cfg)).unwrap();
        assert_eq!(backend.tier(), IsolationLevel::L2);
        // Executing against the non-existent image_dir proves config was applied (reaches image verification instead of missing-config error).
        let exec_err = backend.execute(&SpawnConfig {
            executable: "/bin/true".into(),
            isolation: IsolationLevel::L2,
            ..Default::default()
        });
        assert!(matches!(
            exec_err,
            Err(SandboxInitError::ImageVerificationFailed(_))
        ));

        let no_l2 = fake_caps(2, crate::TIER_BIT_L0 | crate::TIER_BIT_L1);
        assert!(matches!(
            select_backend_for_tier_with_l2(IsolationLevel::L2, &no_l2, Some(&l2_cfg)),
            Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L2,
                ..
            })
        ));
    }

    #[test]
    fn degraded_linux_l1_fails_closed_by_default_and_honors_explicit_opt_in() {
        // Linux host with Landlock ABI 3 + seccomp-bpf, but userns disabled (so TIER_BIT_L1 is unset).
        let mut degraded_linux = fake_caps(2, crate::TIER_BIT_L0);
        degraded_linux.landlock_abi = 3;
        degraded_linux.feature_flags = crate::FEAT_LANDLOCK | crate::FEAT_SECCOMP_BPF;

        // Default selectors MUST fail closed.
        assert!(matches!(
            select_backend_for_tier(IsolationLevel::L1, &degraded_linux),
            Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L1,
                ..
            })
        ));
        assert!(matches!(
            select_backend_for_tier_with_l2(IsolationLevel::L1, &degraded_linux, None),
            Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L1,
                ..
            })
        ));
        assert!(matches!(
            select_backend_for_tier_configured(IsolationLevel::L1, &degraded_linux, None, false),
            Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L1,
                ..
            })
        ));

        // Explicit allow_degraded_linux_l1 = true permits L1 when Landlock >= 1 and seccomp-bpf exist.
        let b = select_backend_for_tier_configured(IsolationLevel::L1, &degraded_linux, None, true)
            .expect("explicit degraded Linux L1 opt-in should succeed");
        assert_eq!(b.tier(), IsolationLevel::L1);
        let native_opt_in =
            NativeEngineBackend::new(IsolationLevel::L1).with_allow_degraded_linux_l1(true);
        assert!(native_opt_in
            .honors(IsolationLevel::L1, &degraded_linux)
            .is_ok());

        // Missing Landlock or seccomp-bpf MUST still fail closed even when allow_degraded_linux_l1 = true.
        let mut no_landlock = degraded_linux;
        no_landlock.landlock_abi = 0;
        assert!(matches!(
            select_backend_for_tier_configured(IsolationLevel::L1, &no_landlock, None, true),
            Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L1,
                ..
            })
        ));

        let mut no_seccomp = degraded_linux;
        no_seccomp.feature_flags = crate::FEAT_LANDLOCK;
        assert!(matches!(
            select_backend_for_tier_configured(IsolationLevel::L1, &no_seccomp, None, true),
            Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L1,
                ..
            })
        ));

        // Non-Linux OS MUST NOT bypass strict tier_support_mask even with allow_degraded_linux_l1 = true.
        let mut win_no_l1 = fake_caps(1, crate::TIER_BIT_L0);
        win_no_l1.landlock_abi = 3;
        win_no_l1.feature_flags = crate::FEAT_LANDLOCK | crate::FEAT_SECCOMP_BPF;
        assert!(matches!(
            select_backend_for_tier_configured(IsolationLevel::L1, &win_no_l1, None, true),
            Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L1,
                ..
            })
        ));
    }

    #[test]
    fn native_engine_backend_rejects_linux_l1_5_to_prevent_silent_downgrade() {
        let linux_l15 = fake_caps(
            2,
            crate::TIER_BIT_L0 | crate::TIER_BIT_L1 | crate::TIER_BIT_L1_5,
        );
        let native = NativeEngineBackend::new(IsolationLevel::L1_5);
        assert!(matches!(
            native.honors(IsolationLevel::L1_5, &linux_l15),
            Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L1_5,
                ref reason,
            }) if reason.contains("GvisorBackend")
        ));

        // Non-Linux L1.5 (e.g., Windows LPAC) remains honored by NativeEngineBackend.
        let win_l15 = fake_caps(
            1,
            crate::TIER_BIT_L0 | crate::TIER_BIT_L1 | crate::TIER_BIT_L1_5,
        );
        assert!(native.honors(IsolationLevel::L1_5, &win_l15).is_ok());

        // Selector dispatches Linux L1.5 to GvisorBackend (not NativeEngineBackend).
        let selected = select_backend_for_tier(IsolationLevel::L1_5, &linux_l15).unwrap();
        assert_eq!(selected.tier(), IsolationLevel::L1_5);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_native_backend_provisions_per_call_raii_cgroup_and_skips_when_external_procs_set() {
        let sim_root = std::env::temp_dir().join(format!(
            "wardline_driver_cg_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&sim_root).unwrap();
        let cfg = SpawnConfig {
            max_memory_bytes: 64 * 1024 * 1024,
            max_processes: 4,
            cpu_rate_percent: 25,
            ..Default::default()
        };
        let limits = CgroupLimits::from_spawn_config(&cfg);
        let scope = CgroupScope::create_under(&sim_root, limits).unwrap();
        let leaf = scope.leaf_dir().to_path_buf();
        let _ = std::fs::remove_file(leaf.join("memory.max"));
        let _ = std::fs::remove_file(leaf.join("memory.swap.max"));
        let _ = std::fs::remove_file(leaf.join("memory.oom.group"));
        let _ = std::fs::remove_file(leaf.join("pids.max"));
        let _ = std::fs::remove_file(leaf.join("cpu.max"));
        drop(scope);
        let _ = std::fs::remove_file(leaf.join("cgroup.kill"));
        let _ = std::fs::remove_dir(&leaf);
        assert!(!leaf.exists());

        let backend = NativeEngineBackend::new(IsolationLevel::L1);
        let caps = fake_caps(2, crate::TIER_BIT_L0 | crate::TIER_BIT_L1);
        let (tel, _, _guard) = backend.provision_linux_cgroup(&cfg, &caps);
        assert!(tel.contains("cgroup_v2="));
        assert!(backend.last_cgroup_telemetry().is_some());

        // When cfg.cgroup_procs_path is already provided, provision_linux_cgroup skips creation.
        let mut ext_cfg = cfg.clone();
        ext_cfg.cgroup_procs_path = Some("/sys/fs/cgroup/external/cgroup.procs".into());
        let (ext_tel, ext_procs, ext_scope) = backend.provision_linux_cgroup(&ext_cfg, &caps);
        assert!(ext_tel.contains("cgroup_v2=external"));
        assert!(ext_procs.is_none());
        assert!(ext_scope.is_none());

        let _ = std::fs::remove_dir_all(&sim_root);
    }
}
