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
use crate::l2_firecracker::{extract_guest_args, filter_guest_env};
use crate::l2_hcs::{
    has_runner_error_json_prefix, read_runner_result_file, RunnerResultFileGuard,
    HELPER_TIMEOUT_HEADROOM_MS, RUNNER_ERROR_PARSE_MIN_CAP,
};
use crate::{EngineStatus, HostCapabilitiesRaw, SpawnConfig, SpawnOutput};

const BHYVE_PATHS: &[&str] = &["/usr/sbin/bhyve", "/usr/local/sbin/bhyve"];
pub const BHYVE_RUNNER_FILENAME: &str = "wardline-bhyve-runner";
/// FreeBSD kernel `VM_MAX_NAMELEN` (31 bytes, excluding NUL terminator).
pub const BHYVE_VM_MAX_NAMELEN: usize = 31;

pub fn find_bhyve_binary() -> Option<PathBuf> {
    BHYVE_PATHS.iter().map(PathBuf::from).find(|p| p.is_file())
}

pub fn is_bhyve_vmm_available() -> bool {
    Path::new("/dev/vmmctl").exists() || Path::new("/dev/vmm").exists()
}

/// Discovers the native FreeBSD bhyve runner helper in deterministic precedence order:
/// 1. Explicit `configured` (`runner_path`) — fail-closed if explicitly set to a missing path.
/// 2. `WARDLINE_BHYVE_RUNNER` environment variable.
/// 3. Sibling `wardline-bhyve-runner` next to `std::env::current_exe()`.
pub fn find_bhyve_runner(configured: Option<&Path>) -> Option<PathBuf> {
    let env_val = std::env::var_os("WARDLINE_BHYVE_RUNNER").map(PathBuf::from);
    let cur_exe = std::env::current_exe().ok();
    find_bhyve_runner_with(configured, env_val.as_deref(), cur_exe.as_deref())
}

pub fn find_bhyve_runner_with(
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
        .map(|dir| dir.join(BHYVE_RUNNER_FILENAME))
        .filter(|p| p.is_file())
    {
        return Some(sibling);
    }
    None
}

/// Generates a unique bhyve VM name strictly within FreeBSD `VM_MAX_NAMELEN` (27 bytes <= 31).
pub fn generate_bhyve_vm_name() -> String {
    let full = Uuid::new_v4().simple().to_string();
    format!("wl-{}", &full[..24])
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BhyveBootPlan {
    pub vm_name: String,
    pub vcpu_count: u8,
    pub mem_size_mib: u32,
    pub rootfs_path: PathBuf,
    pub console_sock: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootrom_path: Option<PathBuf>,
}

impl BhyveBootPlan {
    pub fn validate(&self) -> Result<(), SandboxInitError> {
        if self.vm_name.is_empty() || self.vm_name.len() > BHYVE_VM_MAX_NAMELEN {
            return Err(SandboxInitError::InvalidConfig(format!(
                "bhyve vm_name '{}' length {} must be in 1..={BHYVE_VM_MAX_NAMELEN}",
                self.vm_name,
                self.vm_name.len()
            )));
        }
        if !self
            .vm_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(SandboxInitError::InvalidConfig(format!(
                "bhyve vm_name '{}' contains disallowed characters",
                self.vm_name
            )));
        }
        Ok(())
    }

    /// Builds deterministic zero-NIC `bhyve` invocation arguments (`virtio-blk` RO rootfs +
    /// `virtio-console` host channel, ZERO `virtio-net`/`e1000` devices), branched by host
    /// CPU architecture (`x86_64` vs `aarch64`).
    pub fn build_bhyve_args(&self) -> Vec<String> {
        #[cfg(target_arch = "aarch64")]
        let is_aarch64 = true;
        #[cfg(not(target_arch = "aarch64"))]
        let is_aarch64 = false;
        self.build_bhyve_args_for_arch(is_aarch64)
    }

    pub(crate) fn build_bhyve_args_for_arch(&self, is_aarch64: bool) -> Vec<String> {
        let mut args = Vec::with_capacity(18);
        if !is_aarch64 {
            args.push("-A".into());
            args.push("-H".into());
            args.push("-P".into());
        }
        args.push("-c".into());
        args.push(self.vcpu_count.max(1).to_string());
        args.push("-m".into());
        args.push(format!("{}M", self.mem_size_mib.max(128)));
        args.push("-s".into());
        args.push("0:0,hostbridge".into());
        args.push("-s".into());
        args.push(format!("2:0,virtio-blk,{},ro", self.rootfs_path.display()));
        args.push("-s".into());
        args.push(format!(
            "3:0,virtio-console,port0={}",
            self.console_sock.display()
        ));
        if is_aarch64 {
            if let Some(ref bootrom) = self.bootrom_path {
                args.push("-o".into());
                args.push(format!("bootrom={}", bootrom.display()));
            }
        } else {
            args.push("-s".into());
            args.push("31:0,lpc".into());
            if let Some(ref bootrom) = self.bootrom_path {
                args.push("-l".into());
                args.push(format!("bootrom,{}", bootrom.display()));
            }
        }
        args.push(self.vm_name.clone());
        args
    }
}

struct BhyveVmGuard {
    console_sock: PathBuf,
    #[cfg(target_os = "freebsd")]
    vm_name: String,
    #[cfg(target_os = "freebsd")]
    destroy_vm: bool,
}

impl BhyveVmGuard {
    fn new(console_sock: PathBuf, vm_name: &str) -> Self {
        #[cfg(not(target_os = "freebsd"))]
        let _ = vm_name;
        Self {
            console_sock,
            #[cfg(target_os = "freebsd")]
            vm_name: vm_name.to_string(),
            #[cfg(target_os = "freebsd")]
            destroy_vm: false,
        }
    }

    fn arm_vm_destroy(&mut self) {
        #[cfg(target_os = "freebsd")]
        {
            self.destroy_vm = true;
        }
    }
}

impl Drop for BhyveVmGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.console_sock);
        #[cfg(target_os = "freebsd")]
        if self.destroy_vm && !self.vm_name.is_empty() && self.vm_name.len() <= BHYVE_VM_MAX_NAMELEN
        {
            let _ = Command::new("/usr/sbin/bhyvectl")
                .arg("--destroy")
                .arg(format!("--vm={}", self.vm_name))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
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

/// Invokes a FreeBSD bhyve runner helper with RAII `console_sock` and kernel VM cleanup,
/// `--args-json`, `--timeout-ms`, `--env-json`, and `--result-file` forwarding, bounded
/// stdout/stderr draining, timeout kill (with boot headroom), and fail-closed error handling.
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
    let mut vm_guard = BhyveVmGuard::new(plan.console_sock.clone(), &plan.vm_name);
    plan.validate()?;
    if !runner_bin.is_file() {
        return Err(SandboxInitError::IsolationUnavailable {
            required: cfg.isolation,
            reason: format!(
                "WARDLINE_BHYVE_RUNNER helper '{}' does not exist",
                runner_bin.display()
            ),
        });
    }

    let result_guard = RunnerResultFileGuard::new("wl_bhyve_res")?;
    let plan_json =
        serde_json::to_string(plan).map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
    let exec_args = extract_guest_args(cfg);
    let args_json = serde_json::to_string(&exec_args)
        .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
    let filtered_env = filter_guest_env(&cfg.env_pairs);
    let env_json = serde_json::to_string(&filtered_env)
        .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
    let timeout_ms = cfg.timeout_ms.max(100);

    vm_guard.arm_vm_destroy();
    let mut child = Command::new(runner_bin)
        .arg("--plan-json")
        .arg(plan_json)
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
    let mut exit_code = loop {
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
    let (stdout, mut stdout_truncated) = out_rx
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
    let mut stderr_truncated = raw_stderr_truncated || stderr.len() > cap;

    if !timed_out {
        match read_runner_result_file(result_guard.path(), cfg.isolation, "FreeBSD bhyve runner")? {
            Some(meta) => {
                exit_code = meta.exit_code;
                timed_out = meta.timed_out;
                stdout_truncated |= meta.stdout_truncated;
                stderr_truncated |= meta.stderr_truncated;
            }
            None => {
                if exit_code != 0 && stdout.is_empty() {
                    if let Some(reason) = parse_bhyve_runner_error_json(&stderr) {
                        return Err(SandboxInitError::IsolationUnavailable {
                            required: cfg.isolation,
                            reason: format!("FreeBSD bhyve runner failed: {reason}"),
                        });
                    }
                    if stderr_truncated && has_runner_error_json_prefix(&stderr) {
                        return Err(SandboxInitError::IsolationUnavailable {
                            required: cfg.isolation,
                            reason: "FreeBSD bhyve runner failed with truncated JSON error payload"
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
                reason: "FreeBSD bhyve (/dev/vmmctl / /dev/vmm) L2 MicroVM runtime unavailable"
                    .into(),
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
        let kernel_path = validate_manifest_rel_filename(dir, &manifest.kernel_file)?;
        let rootfs_path = validate_manifest_rel_filename(dir, &manifest.rootfs_file)?;

        if find_bhyve_binary().is_none() || !is_bhyve_vmm_available() {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "bhyve binary or /dev/vmmctl (/dev/vmm) unavailable on host".into(),
            });
        }

        let Some(runner_bin) = find_bhyve_runner(self.runner_path.as_deref()) else {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "bhyve VM execution requires configured WARDLINE_BHYVE_RUNNER or sibling wardline-bhyve-runner helper".into(),
            });
        };

        let vm_name = generate_bhyve_vm_name();
        let tmp_base =
            std::fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        let bootrom_path = manifest
            .kernel_file
            .to_ascii_lowercase()
            .ends_with(".fd")
            .then(|| kernel_path.clone());
        let plan = BhyveBootPlan {
            vm_name,
            vcpu_count: 1,
            mem_size_mib: saturating_bhyve_mem_mib(cfg.max_memory_bytes),
            rootfs_path,
            console_sock: tmp_base.join(format!("wl_bhyve_{}.sock", Uuid::new_v4())),
            kernel_path: Some(kernel_path),
            bootrom_path,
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
            kernel_path: Some(PathBuf::from("/var/db/wardline/vmlinux")),
            bootrom_path: None,
        };
        assert!(plan.validate().is_ok());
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
    fn bhyve_vm_name_enforces_freebsd_max_namelen_and_arch_specific_args() {
        for _ in 0..8 {
            let name = generate_bhyve_vm_name();
            assert!(name.starts_with("wl-"));
            assert_eq!(name.len(), 27);
            assert!(name.len() <= BHYVE_VM_MAX_NAMELEN);
        }

        let plan_with_rom = BhyveBootPlan {
            vm_name: generate_bhyve_vm_name(),
            vcpu_count: 2,
            mem_size_mib: 256,
            rootfs_path: PathBuf::from("/var/db/wardline/rootfs.img"),
            console_sock: PathBuf::from("/tmp/wl-arch.sock"),
            kernel_path: Some(PathBuf::from("/var/db/wardline/vmlinux")),
            bootrom_path: Some(PathBuf::from(
                "/usr/local/share/uefi-firmware/BHYVE_UEFI.fd",
            )),
        };
        assert!(plan_with_rom.validate().is_ok());

        // x86_64 emits -A -H -P, -s 31:0,lpc, and -l bootrom,<path>.
        let x64_args = plan_with_rom.build_bhyve_args_for_arch(false);
        assert!(x64_args.contains(&"-A".to_string()));
        assert!(x64_args.contains(&"-H".to_string()));
        assert!(x64_args.contains(&"-P".to_string()));
        assert!(x64_args.contains(&"31:0,lpc".to_string()));
        assert!(x64_args.contains(&"-l".to_string()));
        assert!(x64_args
            .iter()
            .any(|a| a.starts_with("bootrom,") && a.contains("BHYVE_UEFI.fd")));
        assert!(!x64_args.contains(&"-o".to_string()));

        // aarch64 omits x86-only -A/-H/-P and 31:0,lpc, and emits -o bootrom=<path>.
        let arm64_args = plan_with_rom.build_bhyve_args_for_arch(true);
        assert!(!arm64_args.contains(&"-A".to_string()));
        assert!(!arm64_args.contains(&"-H".to_string()));
        assert!(!arm64_args.contains(&"-P".to_string()));
        assert!(!arm64_args.contains(&"31:0,lpc".to_string()));
        assert!(!arm64_args.contains(&"-l".to_string()));
        assert!(arm64_args.contains(&"-o".to_string()));
        assert!(arm64_args
            .iter()
            .any(|a| a.starts_with("bootrom=") && a.contains("BHYVE_UEFI.fd")));

        // vm_name > 31 bytes (e.g. legacy 35-byte "wl-" + 32 hex) MUST fail validation.
        let mut too_long = plan_with_rom.clone();
        too_long.vm_name = format!("wl-{}", Uuid::new_v4().simple());
        assert_eq!(too_long.vm_name.len(), 35);
        assert!(matches!(
            too_long.validate(),
            Err(SandboxInitError::InvalidConfig(_))
        ));

        let mut empty_name = plan_with_rom;
        empty_name.vm_name = String::new();
        assert!(matches!(
            empty_name.validate(),
            Err(SandboxInitError::InvalidConfig(_))
        ));
    }

    #[test]
    fn bhyve_runner_auto_discovery_respects_precedence_and_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "wardline_bhyve_disc_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let bin_dir = dir.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let fake_exe = bin_dir.join("wardline");
        let explicit = dir.join("explicit-bhyve");
        let env_bin = dir.join("env-bhyve");
        let sibling = bin_dir.join(BHYVE_RUNNER_FILENAME);
        let missing = dir.join("missing-bhyve");
        std::fs::write(&fake_exe, b"exe").unwrap();
        std::fs::write(&explicit, b"exp").unwrap();
        std::fs::write(&env_bin, b"env").unwrap();
        std::fs::write(&sibling, b"sib").unwrap();

        assert_eq!(
            find_bhyve_runner_with(Some(&explicit), Some(&env_bin), Some(&fake_exe)),
            Some(explicit)
        );
        assert_eq!(
            find_bhyve_runner_with(Some(&missing), Some(&env_bin), Some(&fake_exe)),
            None
        );
        assert_eq!(
            find_bhyve_runner_with(None, Some(&env_bin), Some(&fake_exe)),
            Some(env_bin)
        );
        assert_eq!(
            find_bhyve_runner_with(None, None, Some(&fake_exe)),
            Some(sibling)
        );
        assert_eq!(find_bhyve_runner_with(None, None, None), None);

        let _ = std::fs::remove_dir_all(&dir);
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
            kernel_path: None,
            bootrom_path: None,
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
            "BhyveVmGuard must remove console_sock on error"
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
            kernel_path: None,
            bootrom_path: None,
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
            "BhyveVmGuard must clean up console_sock after timeout"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn bhyve_helper_forwards_env_json_and_honors_result_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wardline_bhyve_res_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("console.sock");
        std::fs::write(&sock, b"sock").unwrap();
        let helper = dir.join("mock-bhyve-res.sh");
        let script = concat!(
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
            "printf '%s' \"$env_json\"\n",
            "printf '{\"status\":\"ok\",\"exit_code\":124,\"timed_out\":true,\"stdout_truncated\":false,\"stderr_truncated\":true}' > \"$res_file\"\n",
            "exit 124\n"
        );
        std::fs::write(&helper, script).unwrap();
        let mut perms = std::fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&helper, perms).unwrap();

        let plan = BhyveBootPlan {
            vm_name: generate_bhyve_vm_name(),
            vcpu_count: 1,
            mem_size_mib: 128,
            rootfs_path: dir.join("rootfs.img"),
            console_sock: sock.clone(),
            kernel_path: Some(dir.join("vmlinux")),
            bootrom_path: None,
        };
        let cfg = SpawnConfig {
            executable: "/bin/true".into(),
            isolation: IsolationLevel::L2,
            env_pairs: vec![
                ("LANG".into(), "C".into()),
                ("HOME".into(), "/bad".into()),
                ("TOKEN".into(), "secret:b1".into()),
            ],
            timeout_ms: 2_000,
            ..Default::default()
        };
        let out = run_bhyve_helper_capped(&helper, &plan, &cfg)
            .expect("bhyve result-file timed_out returns TimeoutKilled");
        assert_eq!(out.status, EngineStatus::TimeoutKilled);
        assert!(out.timed_out);
        assert_eq!(out.exit_code, 124);
        assert!(out.stderr_truncated);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            r#"[["LANG","C"],["TOKEN","secret:b1"]]"#
        );
        assert!(!sock.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
