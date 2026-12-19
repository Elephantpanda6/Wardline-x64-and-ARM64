use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use uuid::Uuid;
use wardline_core::IsolationLevel;

use crate::driver::{IsolationBackend, SandboxInitError};
use crate::golden_image::{validate_manifest_rel_filename, verify_golden_image_dir};
use crate::l15_gvisor::read_capped_and_drain;
use crate::l2_firecracker::{extract_guest_args, filter_guest_env, DEFAULT_VSOCK_AGENT_PORT};
use crate::{EngineStatus, HostCapabilitiesRaw, SpawnConfig, SpawnOutput};

pub const HCS_RUNNER_FILENAME: &str = "wardline-hcs-runner.exe";
pub(crate) const RUNNER_ERROR_PARSE_MIN_CAP: usize = 16 * 1024;
pub(crate) const HELPER_TIMEOUT_HEADROOM_MS: u64 = 10_000;
const MAX_RESULT_FILE_BYTES: u64 = 64 * 1024;
const HCS_HVSOCKET_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

/// RAII temporary directory holding the per-invocation `--result-file` path passed to native
/// L2 MicroVM runner helpers (`wardline-hcs-runner`, `wardline-vz-runner`, `wardline-bhyve-runner`).
pub(crate) struct RunnerResultFileGuard {
    dir: PathBuf,
    path: PathBuf,
}

impl RunnerResultFileGuard {
    pub(crate) fn new(prefix: &str) -> Result<Self, SandboxInitError> {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(&dir).map_err(|e| {
                SandboxInitError::InvalidConfig(format!(
                    "failed creating L2 runner result dir '{}': {e}",
                    dir.display()
                ))
            })?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir(&dir).map_err(|e| {
                SandboxInitError::InvalidConfig(format!(
                    "failed creating L2 runner result dir '{}': {e}",
                    dir.display()
                ))
            })?;
        }
        let path = dir.join("result.json");
        Ok(Self { dir, path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for RunnerResultFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RunnerResultOk {
    pub exit_code: u32,
    pub timed_out: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

fn is_symlink_or_reparse_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Reads and parses the authoritative `--result-file` written by native L2 runners.
///
/// Returns:
/// - `Ok(None)` when the result file does not exist or is empty (backwards-compatible fallback
///   for legacy mock runner scripts/binaries).
/// - `Ok(Some(RunnerResultOk))` when the runner wrote `"status": "ok"`.
/// - `Err(SandboxInitError::IsolationUnavailable)` when the runner wrote `"status": "error"` or
///   malformed / non-regular result-file content.
pub(crate) fn read_runner_result_file(
    path: &Path,
    required: IsolationLevel,
    runner_label: &str,
) -> Result<Option<RunnerResultOk>, SandboxInitError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(SandboxInitError::IsolationUnavailable {
                required,
                reason: format!("{runner_label} result-file inspect failed: {e}"),
            });
        }
    };
    if is_symlink_or_reparse_meta(&meta) || !meta.is_file() {
        return Err(SandboxInitError::IsolationUnavailable {
            required,
            reason: format!("{runner_label} result-file is not a regular non-symlink file"),
        });
    }
    if meta.len() == 0 {
        return Ok(None);
    }

    let file = File::open(path).map_err(|e| SandboxInitError::IsolationUnavailable {
        required,
        reason: format!("{runner_label} result-file open failed: {e}"),
    })?;
    let mut raw = Vec::new();
    file.take(MAX_RESULT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| SandboxInitError::IsolationUnavailable {
            required,
            reason: format!("{runner_label} result-file read failed: {e}"),
        })?;
    if raw.is_empty() || raw.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    if raw.len() as u64 > MAX_RESULT_FILE_BYTES {
        return Err(SandboxInitError::IsolationUnavailable {
            required,
            reason: format!("{runner_label} result-file exceeded {MAX_RESULT_FILE_BYTES} bytes"),
        });
    }

    let parsed: Value =
        serde_json::from_slice(&raw).map_err(|e| SandboxInitError::IsolationUnavailable {
            required,
            reason: format!("{runner_label} wrote invalid result-file JSON: {e}"),
        })?;

    match parsed.get("status").and_then(Value::as_str) {
        Some("ok") => {
            let raw_exit = parsed
                .get("exit_code")
                .and_then(Value::as_i64)
                .ok_or_else(|| SandboxInitError::IsolationUnavailable {
                    required,
                    reason: format!("{runner_label} result-file missing integer exit_code"),
                })?;
            let exit_code =
                u32::try_from(raw_exit).map_err(|_| SandboxInitError::IsolationUnavailable {
                    required,
                    reason: format!(
                        "{runner_label} result-file exit_code out of u32 range: {raw_exit}"
                    ),
                })?;
            let timed_out = parsed
                .get("timed_out")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let stdout_truncated = parsed
                .get("stdout_truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let stderr_truncated = parsed
                .get("stderr_truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(Some(RunnerResultOk {
                exit_code,
                timed_out,
                stdout_truncated,
                stderr_truncated,
            }))
        }
        Some("error") => {
            let code = parsed
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("runner_error");
            let msg = parsed
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("runner execution failed");
            let detail = if let Some(hr) = parsed.get("hresult").and_then(Value::as_str) {
                format!("{runner_label} failed: {code} ({hr}): {msg}")
            } else {
                format!("{runner_label} failed: {code}: {msg}")
            };
            Err(SandboxInitError::IsolationUnavailable {
                required,
                reason: detail,
            })
        }
        other => Err(SandboxInitError::IsolationUnavailable {
            required,
            reason: format!("{runner_label} wrote unexpected result-file status {other:?}"),
        }),
    }
}

fn strip_win_verbatim_prefix(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path
}

/// Absolutizes a path for Windows HCS UVM configuration, preferring `fs::canonicalize` when the
/// path exists and falling back to `current_dir().join(path)` for relative paths while stripping
/// `\\?\` verbatim prefixes that Hyper-V HCS rejects.
pub fn absolutize_hcs_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return strip_win_verbatim_prefix(canon);
    }
    let raw = path.to_string_lossy();
    let bytes = raw.as_bytes();
    let is_win_abs = (bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/'))
        || raw.starts_with(r"\\");
    if path.is_absolute() || is_win_abs {
        return strip_win_verbatim_prefix(path.to_path_buf());
    }
    match std::env::current_dir() {
        Ok(cwd) => strip_win_verbatim_prefix(cwd.join(path)),
        Err(_) => strip_win_verbatim_prefix(path.to_path_buf()),
    }
}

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

/// Builds a Hyper-V HCS Schema v2.1 UVM configuration for explicit kernel, rootfs, and optional
/// initrd asset paths.
///
/// - Absolutizes all asset paths and strips `\\?\` verbatim prefixes.
/// - Configures BOTH `DefaultBindSecurityDescriptor` and `DefaultConnectSecurityDescriptor`.
/// - When `rootfs_path` ends with `.vhdx`, attaches it as a read-only `Scsi` `VirtualDisk`
///   instead of placing it into `InitRdPath`.
pub fn build_hcs_uvm_config_for_assets(
    cfg: &SpawnConfig,
    kernel_path: &Path,
    rootfs_path: &Path,
    initrd_path: Option<&Path>,
) -> Value {
    let mem_mb = (cfg.max_memory_bytes / (1024 * 1024)).max(128);
    let abs_kernel = absolutize_hcs_path(kernel_path);
    let abs_rootfs = absolutize_hcs_path(rootfs_path);
    let abs_initrd = initrd_path.map(absolutize_hcs_path);
    let is_vhdx = abs_rootfs
        .to_string_lossy()
        .to_ascii_lowercase()
        .ends_with(".vhdx");

    let mut linux_kernel_direct = json!({
        "KernelFilePath": abs_kernel.display().to_string(),
        "KernelCmdLine": if is_vhdx {
            "console=hvc0 root=/dev/sda ro init=/init quiet"
        } else {
            "console=hvc0 init=/init quiet"
        }
    });

    let mut devices = json!({
        "HvSocket": {
            "HvSocketConfig": {
                "DefaultBindSecurityDescriptor": HCS_HVSOCKET_SDDL,
                "DefaultConnectSecurityDescriptor": HCS_HVSOCKET_SDDL
            }
        }
    });

    if is_vhdx {
        if let Some(initrd) = abs_initrd {
            linux_kernel_direct["InitRdPath"] = json!(initrd.display().to_string());
        }
        devices["Scsi"] = json!({
            "rootfs": {
                "Attachments": {
                    "0": {
                        "Type": "VirtualDisk",
                        "Path": abs_rootfs.display().to_string(),
                        "ReadOnly": true
                    }
                }
            }
        });
    } else {
        let initrd_target = abs_initrd.unwrap_or(abs_rootfs);
        linux_kernel_direct["InitRdPath"] = json!(initrd_target.display().to_string());
    }

    json!({
        "SchemaVersion": { "Major": 2, "Minor": 1 },
        "Owner": "wardline",
        "ShouldTerminateOnLastHandleClosed": true,
        "VirtualMachine": {
            "StopOnReset": true,
            "Chipset": {
                "LinuxKernelDirect": linux_kernel_direct
            },
            "ComputeTopology": {
                "Memory": { "SizeInMB": mem_mb, "AllowOvercommit": false },
                "Processor": { "Count": 2 }
            },
            "Devices": devices
        }
    })
}

pub fn build_hcs_uvm_config(cfg: &SpawnConfig, image_dir: &Path) -> Value {
    let abs_dir = absolutize_hcs_path(image_dir);
    let kernel_path = abs_dir.join("vmlinux");
    let vhdx = abs_dir.join("rootfs.vhdx");
    let initrd_cpio = abs_dir.join("initrd.cpio.gz");
    let rootfs_cpio = abs_dir.join("rootfs.cpio.gz");
    let rootfs_initrd = abs_dir.join("rootfs.initrd");

    let (rootfs_path, initrd_path) = if vhdx.is_file() {
        let opt_initrd = if initrd_cpio.is_file() {
            Some(initrd_cpio)
        } else if rootfs_initrd.is_file() {
            Some(rootfs_initrd)
        } else {
            None
        };
        (vhdx, opt_initrd)
    } else if rootfs_cpio.is_file() {
        (rootfs_cpio, None)
    } else if rootfs_initrd.is_file() {
        (rootfs_initrd, None)
    } else {
        (abs_dir.join("rootfs.img"), None)
    };

    build_hcs_uvm_config_for_assets(cfg, &kernel_path, &rootfs_path, initrd_path.as_deref())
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
    run_hcs_helper_capped_with_options(
        runner_bin,
        uvm_cfg,
        cfg,
        DEFAULT_VSOCK_AGENT_PORT,
        HELPER_TIMEOUT_HEADROOM_MS,
    )
}

pub fn run_hcs_helper_capped_with_port(
    runner_bin: &Path,
    uvm_cfg: &Value,
    cfg: &SpawnConfig,
    vsock_port: u32,
) -> Result<SpawnOutput, SandboxInitError> {
    run_hcs_helper_capped_with_options(
        runner_bin,
        uvm_cfg,
        cfg,
        vsock_port,
        HELPER_TIMEOUT_HEADROOM_MS,
    )
}

#[cfg(all(unix, test))]
pub(crate) fn run_hcs_helper_capped_with_headroom(
    runner_bin: &Path,
    uvm_cfg: &Value,
    cfg: &SpawnConfig,
    headroom_ms: u64,
) -> Result<SpawnOutput, SandboxInitError> {
    run_hcs_helper_capped_with_options(
        runner_bin,
        uvm_cfg,
        cfg,
        DEFAULT_VSOCK_AGENT_PORT,
        headroom_ms,
    )
}

pub(crate) fn run_hcs_helper_capped_with_options(
    runner_bin: &Path,
    uvm_cfg: &Value,
    cfg: &SpawnConfig,
    vsock_port: u32,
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
    let result_guard = RunnerResultFileGuard::new("wl_hcs_res")?;
    let cfg_json = serde_json::to_string(uvm_cfg)
        .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
    let exec_args = extract_guest_args(cfg);
    let args_json = serde_json::to_string(&exec_args)
        .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
    let filtered_env = filter_guest_env(&cfg.env_pairs);
    let env_json = serde_json::to_string(&filtered_env)
        .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
    let timeout_ms = cfg.timeout_ms.max(100);
    let effective_port = if vsock_port == 0 {
        DEFAULT_VSOCK_AGENT_PORT
    } else {
        vsock_port
    };

    let mut child = Command::new(runner_bin)
        .arg("--hcs-config-json")
        .arg(cfg_json)
        .arg("--exec")
        .arg(&cfg.executable)
        .arg("--args-json")
        .arg(args_json)
        .arg("--timeout-ms")
        .arg(timeout_ms.to_string())
        .arg("--vsock-port")
        .arg(effective_port.to_string())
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
        match read_runner_result_file(
            result_guard.path(),
            cfg.isolation,
            "Windows Hyper-V HCS runner",
        )? {
            Some(meta) => {
                exit_code = meta.exit_code;
                timed_out = meta.timed_out;
                stdout_truncated |= meta.stdout_truncated;
                stderr_truncated |= meta.stderr_truncated;
            }
            None => {
                if exit_code != 0 && stdout.is_empty() {
                    if let Some(reason) = parse_hcs_runner_error_json(&stderr) {
                        return Err(SandboxInitError::IsolationUnavailable {
                            required: cfg.isolation,
                            reason: format!("Windows Hyper-V HCS runner failed: {reason}"),
                        });
                    }
                    if stderr_truncated && has_runner_error_json_prefix(&stderr) {
                        return Err(SandboxInitError::IsolationUnavailable {
                            required: cfg.isolation,
                            reason:
                                "Windows Hyper-V HCS runner failed with truncated JSON error payload"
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
        detail: "Windows Hyper-V HCS L2 MicroVM execution completed".into(),
        stdout_truncated,
        stderr_truncated,
        effective_degraded: false,
    })
}

#[derive(Debug)]
pub struct HcsBackend {
    pub image_dir: Option<PathBuf>,
    pub image_pubkey: Option<[u8; 32]>,
    pub runner_path: Option<PathBuf>,
    pub vsock_port: u32,
}

impl Default for HcsBackend {
    fn default() -> Self {
        Self {
            image_dir: None,
            image_pubkey: None,
            runner_path: None,
            vsock_port: DEFAULT_VSOCK_AGENT_PORT,
        }
    }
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
        let abs_dir = absolutize_hcs_path(dir);
        let kernel_path = validate_manifest_rel_filename(&abs_dir, &manifest.kernel_file)?;
        let rootfs_path = validate_manifest_rel_filename(&abs_dir, &manifest.rootfs_file)?;
        if !probe_hcs_runtime() {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "Windows Hyper-V Host Compute Service (vmcompute) is not running".into(),
            });
        }

        let uvm_cfg = build_hcs_uvm_config_for_assets(cfg, &kernel_path, &rootfs_path, None);
        let Some(runner_bin) = find_hcs_runner(self.runner_path.as_deref()) else {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "HCS compute system launch requires configured WARDLINE_HCS_RUNNER or sibling wardline-hcs-runner.exe helper".into(),
            });
        };

        run_hcs_helper_capped_with_port(&runner_bin, &uvm_cfg, cfg, self.vsock_port)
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
        let hv_cfg = &dev["HvSocket"]["HvSocketConfig"];
        assert_eq!(hv_cfg["DefaultBindSecurityDescriptor"], HCS_HVSOCKET_SDDL);
        assert_eq!(
            hv_cfg["DefaultConnectSecurityDescriptor"],
            HCS_HVSOCKET_SDDL
        );
    }

    #[test]
    fn hcs_uvm_config_absolutizes_relative_paths_and_handles_vhdx_scsi_attachment() {
        let cfg = SpawnConfig::default();
        assert_eq!(HcsBackend::default().vsock_port, 5000);

        // Relative path must be absolutized before joining kernel/rootfs paths, without \\?\ prefix.
        let rel_uvm = build_hcs_uvm_config(&cfg, Path::new("relative/hcs_image"));
        let kpath = rel_uvm["VirtualMachine"]["Chipset"]["LinuxKernelDirect"]["KernelFilePath"]
            .as_str()
            .unwrap();
        assert!(
            Path::new(kpath).is_absolute(),
            "expected absolute KernelFilePath, got {kpath:?}"
        );
        assert!(
            !kpath.starts_with(r"\\?\"),
            "must strip verbatim prefix: {kpath:?}"
        );
        assert_eq!(
            strip_win_verbatim_prefix(PathBuf::from(r"\\?\C:\wardline\vmlinux")),
            PathBuf::from(r"C:\wardline\vmlinux")
        );

        // .vhdx rootfs emits read-only Scsi VirtualDisk attachment instead of stuffing into InitRdPath.
        let vhdx_uvm = build_hcs_uvm_config_for_assets(
            &cfg,
            Path::new(r"C:\wardline\vmlinux"),
            Path::new(r"C:\wardline\rootfs.vhdx"),
            None,
        );
        let lkd = &vhdx_uvm["VirtualMachine"]["Chipset"]["LinuxKernelDirect"];
        assert!(
            lkd.get("InitRdPath").is_none(),
            ".vhdx must not be stuffed into InitRdPath"
        );
        let scsi = &vhdx_uvm["VirtualMachine"]["Devices"]["Scsi"]["rootfs"]["Attachments"]["0"];
        assert_eq!(scsi["Type"], "VirtualDisk");
        assert_eq!(scsi["ReadOnly"], true);
        assert_eq!(scsi["Path"], r"C:\wardline\rootfs.vhdx");
        assert!(vhdx_uvm["VirtualMachine"]["Devices"]
            .get("NetworkAdapters")
            .is_none());

        // .cpio.gz initrd uses InitRdPath and keeps Devices to HvSocket only.
        let cpio_uvm = build_hcs_uvm_config_for_assets(
            &cfg,
            Path::new(r"C:\wardline\vmlinux"),
            Path::new(r"C:\wardline\rootfs.cpio.gz"),
            None,
        );
        assert_eq!(
            cpio_uvm["VirtualMachine"]["Chipset"]["LinuxKernelDirect"]["InitRdPath"],
            r"C:\wardline\rootfs.cpio.gz"
        );
        assert!(cpio_uvm["VirtualMachine"]["Devices"].get("Scsi").is_none());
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

    #[test]
    fn runner_result_file_parser_handles_missing_ok_timeout_and_error() {
        let guard = RunnerResultFileGuard::new("wl_res_unit").expect("create guard");
        // Missing file -> Ok(None) fallback
        assert_eq!(
            read_runner_result_file(guard.path(), IsolationLevel::L2, "test runner").unwrap(),
            None
        );

        // Success with timeout + truncation flags
        fs::write(
            guard.path(),
            r#"{"status":"ok","exit_code":124,"timed_out":true,"stdout_truncated":true,"stderr_truncated":false}"#,
        )
        .unwrap();
        assert_eq!(
            read_runner_result_file(guard.path(), IsolationLevel::L2, "test runner").unwrap(),
            Some(RunnerResultOk {
                exit_code: 124,
                timed_out: true,
                stdout_truncated: true,
                stderr_truncated: false,
            })
        );

        // Runner error JSON -> IsolationUnavailable
        fs::write(
            guard.path(),
            r#"{"status":"error","code":"hvsocket_timeout","message":"guest unreachable"}"#,
        )
        .unwrap();
        assert!(matches!(
            read_runner_result_file(guard.path(), IsolationLevel::L2, "test runner"),
            Err(SandboxInitError::IsolationUnavailable { ref reason, .. })
                if reason.contains("hvsocket_timeout") && reason.contains("guest unreachable")
        ));

        let dir_path = guard.dir.clone();
        drop(guard);
        assert!(!dir_path.exists(), "RAII guard must remove result dir");
    }

    #[cfg(unix)]
    #[test]
    fn hcs_helper_passes_vsock_port_env_json_and_honors_result_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wardline_hcs_res_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let helper = dir.join("mock-hcs.sh");
        let script = concat!(
            "#!/bin/sh\n",
            "port=''\n",
            "env_json=''\n",
            "res_file=''\n",
            "while [ $# -gt 0 ]; do\n",
            "  case \"$1\" in\n",
            "    --vsock-port) port=\"$2\"; shift 2 ;;\n",
            "    --env-json) env_json=\"$2\"; shift 2 ;;\n",
            "    --result-file) res_file=\"$2\"; shift 2 ;;\n",
            "    *) shift ;;\n",
            "  esac\n",
            "done\n",
            "printf 'port=%s env=%s' \"$port\" \"$env_json\"\n",
            "printf '{\"status\":\"error\",\"code\":\"guest_app_err\",\"message\":\"from guest\"}\\n' 1>&2\n",
            "printf '{\"status\":\"ok\",\"exit_code\":1,\"timed_out\":false,\"stdout_truncated\":false,\"stderr_truncated\":true}' > \"$res_file\"\n",
            "exit 1\n"
        );
        fs::write(&helper, script).unwrap();
        let mut perms = fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&helper, perms).unwrap();

        let cfg = SpawnConfig {
            executable: "/bin/true".into(),
            isolation: IsolationLevel::L2,
            env_pairs: vec![
                ("LANG".into(), "C".into()),
                ("PATH".into(), "/bad".into()),
                ("API_TOKEN".into(), "secret:tok".into()),
            ],
            timeout_ms: 2_000,
            ..Default::default()
        };
        let uvm = build_hcs_uvm_config(&cfg, &dir);
        let out = run_hcs_helper_capped_with_port(&helper, &uvm, &cfg, 6123)
            .expect("result-file status=ok must prevent guest stderr misclassification");
        assert_eq!(out.status, EngineStatus::Ok);
        assert_eq!(out.exit_code, 1);
        assert!(!out.timed_out);
        assert!(out.stderr_truncated);
        let stdout_s = String::from_utf8_lossy(&out.stdout);
        assert!(stdout_s.contains("port=6123"), "stdout={stdout_s:?}");
        assert!(
            stdout_s.contains(r#"[["LANG","C"],["API_TOKEN","secret:tok"]]"#),
            "stdout={stdout_s:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn hcs_helper_kills_hanging_child_on_timeout_with_headroom() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wardline_hcs_to_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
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
