use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;
use wardline_core::IsolationLevel;

use crate::driver::{IsolationBackend, SandboxInitError};
use crate::golden_image::{validate_manifest_rel_filename, verify_golden_image_dir};
use crate::l15_gvisor::read_capped_and_drain;
use crate::l2_firecracker::extract_guest_args;
use crate::l2_hcs::{
    has_runner_error_json_prefix, HELPER_TIMEOUT_HEADROOM_MS, RUNNER_ERROR_PARSE_MIN_CAP,
};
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

struct ConsoleSockGuard {
    path: PathBuf,
}

impl Drop for ConsoleSockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Parses a structured JSON error payload emitted on stderr by the FreeBSD bhyve runner helper
/// (`{"status":"error","code":"...","message":"..."}`). Returns `Some(reason)` when present so
/// callers fail closed with `SandboxInitError::IsolationUnavailable` instead of masking VM launch
/// failure as a normal guest exit.
pub fn parse_bhyve_runner_error_json(stderr: &[u8]) -> Option<String> {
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
        .unwrap_or("bhyve_runner_error");
    let msg = parsed
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("FreeBSD bhyve runner failed");
    Some(format!("{code}: {msg}"))
}

pub fn saturating_bhyve_mem_mib(max_memory_bytes: u64) -> u32 {
    u32::try_from(max_memory_bytes / (1024 * 1024))
        .unwrap_or(u32::MAX)
        .max(128)
}

/// Invokes a FreeBSD bhyve runner helper with RAII `console_sock` cleanup, `--args-json` and
/// `--timeout-ms` forwarding, bounded stdout/stderr draining, timeout kill (with boot headroom),
/// and fail-closed runner JSON error parsing.
pub fn run_bhyve_helper_capped(
    runner_bin: &Path,
    plan: &BhyveBootPlan,
    cfg: &SpawnConfig,
) -> Result<SpawnOutput, SandboxInitError> {
    run_bhyve_helper_capped_with_headroom(runner_bin, plan, cfg, HELPER_TIMEOUT_HEADROOM_MS)
}

pub(crate) fn run_bhyve_helper_capped_with_headroom(
    runner_bin: &Path,
    plan: &BhyveBootPlan,
    cfg: &SpawnConfig,
    headroom_ms: u64,
) -> Result<SpawnOutput, SandboxInitError> {
    let _sock_guard = ConsoleSockGuard {
        path: plan.console_sock.clone(),
    };
    if !runner_bin.is_file() {
        return Err(SandboxInitError::IsolationUnavailable {
            required: cfg.isolation,
            reason: format!(
                "WARDLINE_BHYVE_RUNNER helper '{}' does not exist",
                runner_bin.display()
            ),
        });
    }

    let plan_json =
        serde_json::to_string(plan).map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
    let exec_args = extract_guest_args(cfg);
    let args_json = serde_json::to_string(&exec_args)
        .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
    let timeout_ms = cfg.timeout_ms.max(100);

    let mut child = Command::new(runner_bin)
        .arg("--plan-json")
        .arg(plan_json)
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
            reason: format!("failed executing WARDLINE_BHYVE_RUNNER: {e}"),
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
        if let Some(reason) = parse_bhyve_runner_error_json(&stderr) {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: format!("FreeBSD bhyve runner failed: {reason}"),
            });
        }
        if stderr_truncated && has_runner_error_json_prefix(&stderr) {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "FreeBSD bhyve runner failed with truncated JSON error payload".into(),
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
        detail: "FreeBSD bhyve L2 MicroVM execution completed".into(),
        stdout_truncated,
        stderr_truncated,
        effective_degraded: false,
    })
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
        let manifest = verify_golden_image_dir(dir, pk)?;
        let _kernel_path = validate_manifest_rel_filename(dir, &manifest.kernel_file)?;
        let rootfs_path = validate_manifest_rel_filename(dir, &manifest.rootfs_file)?;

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
        let tmp_base =
            std::fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        let plan = BhyveBootPlan {
            vm_name,
            vcpu_count: 1,
            mem_size_mib: saturating_bhyve_mem_mib(cfg.max_memory_bytes),
            rootfs_path,
            console_sock: tmp_base.join(format!("wl_bhyve_{}.sock", Uuid::new_v4())),
        };
        run_bhyve_helper_capped(&runner_bin, &plan, cfg)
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

    #[test]
    fn bhyve_saturating_mem_mib_and_console_sock_guard_cleanup_on_error() {
        assert_eq!(saturating_bhyve_mem_mib(0), 128);
        assert_eq!(saturating_bhyve_mem_mib(512 * 1024 * 1024), 512);
        assert_eq!(saturating_bhyve_mem_mib(u64::MAX), u32::MAX);

        let dir = std::env::temp_dir().join(format!(
            "wardline_bhyve_sock_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("console.sock");
        std::fs::write(&sock, b"placeholder").unwrap();
        assert!(sock.exists());

        let plan = BhyveBootPlan {
            vm_name: "wl-guard".into(),
            vcpu_count: 1,
            mem_size_mib: 256,
            rootfs_path: dir.join("rootfs.img"),
            console_sock: sock.clone(),
        };
        let cfg = SpawnConfig {
            executable: "/bin/true".into(),
            isolation: IsolationLevel::L2,
            ..Default::default()
        };
        // Missing runner fails closed AND Drop guard MUST remove console_sock.
        assert!(matches!(
            run_bhyve_helper_capped(&dir.join("missing-runner"), &plan, &cfg),
            Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L2,
                ..
            })
        ));
        assert!(
            !sock.exists(),
            "ConsoleSockGuard must remove console_sock on error"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bhyve_runner_error_json_parsing_works_and_ignores_plain_stderr() {
        let err = br#"{"status":"error","code":"bhyve_vmm_busy","message":"vm locked"}"#;
        let parsed = parse_bhyve_runner_error_json(err).expect("parse bhyve error json");
        assert!(parsed.contains("bhyve_vmm_busy"));
        assert!(parsed.contains("vm locked"));
        assert!(parse_bhyve_runner_error_json(b"plain guest stderr").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn bhyve_helper_kills_hanging_child_on_timeout_and_cleans_console_sock() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wardline_bhyve_to_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("console.sock");
        std::fs::write(&sock, b"sock").unwrap();
        let helper = dir.join("hang.sh");
        std::fs::write(&helper, "#!/bin/sh\nsleep 10\n").unwrap();
        let mut perms = std::fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&helper, perms).unwrap();

        let plan = BhyveBootPlan {
            vm_name: "wl-timeout".into(),
            vcpu_count: 1,
            mem_size_mib: 128,
            rootfs_path: dir.join("rootfs.img"),
            console_sock: sock.clone(),
        };
        let cfg = SpawnConfig {
            executable: "/bin/true".into(),
            isolation: IsolationLevel::L2,
            timeout_ms: 100,
            ..Default::default()
        };
        let out = run_bhyve_helper_capped_with_headroom(&helper, &plan, &cfg, 0)
            .expect("timed out bhyve helper returns TimeoutKilled");
        assert!(out.timed_out);
        assert_eq!(out.status, EngineStatus::TimeoutKilled);
        assert_eq!(out.exit_code, 137);
        assert!(
            !sock.exists(),
            "ConsoleSockGuard must clean up console_sock after timeout"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
