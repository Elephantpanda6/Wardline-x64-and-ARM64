use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wardline_core::IsolationLevel;

use crate::driver::{IsolationBackend, SandboxInitError};
pub use crate::golden_image::validate_manifest_rel_filename;
use crate::golden_image::{sha256_file_hex, verify_golden_image_dir};
use crate::{HostCapabilitiesRaw, SpawnConfig, SpawnOutput};

const FIRECRACKER_PATHS: &[&str] = &["/usr/bin/firecracker", "/usr/local/bin/firecracker"];
pub const DEFAULT_VSOCK_AGENT_PORT: u32 = 5000;

fn is_executable_file(p: &Path) -> bool {
    let Ok(meta) = fs::metadata(p) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

pub fn find_firecracker_binary() -> Option<PathBuf> {
    if let Some(p) = FIRECRACKER_PATHS
        .iter()
        .map(PathBuf::from)
        .find(|p| is_executable_file(p))
    {
        return Some(p);
    }
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                continue;
            }
            let cand = dir.join("firecracker");
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

pub fn probe_firecracker_version() -> Option<String> {
    let fc = find_firecracker_binary()?;
    let out = std::process::Command::new(fc)
        .arg("--version")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(ToOwned::to_owned)
}

const GUEST_SAFE_ENV_KEYS: &[&str] = &[
    "LC_ALL",
    "LANG",
    "TZ",
    "TERM",
    "NO_COLOR",
    "RUST_BACKTRACE",
    "CI",
];

fn is_forbidden_guest_env_key(k: &str) -> bool {
    let up = k.to_ascii_uppercase();
    up == "PATH"
        || up == "HOME"
        || up == "IFS"
        || up == "ENV"
        || up == "BASH_ENV"
        || up == "SHELLOPTS"
        || up == "PS4"
        || up == "SYSTEMROOT"
        || up == "WINDIR"
        || up.starts_with("LD_")
        || up.starts_with("DYLD_")
        || up.starts_with("PYTHON")
        || up.starts_with("NODE_OPTIONS")
}

pub(crate) fn extract_guest_args(cfg: &SpawnConfig) -> Vec<String> {
    if let Some(ref v) = cfg.argv {
        v.get(1..).unwrap_or(&[]).to_vec()
    } else if cfg.cmdline.contains('\0') {
        cfg.cmdline
            .split('\0')
            .skip(1)
            .map(ToOwned::to_owned)
            .collect()
    } else {
        Vec::new()
    }
}

pub(crate) fn filter_guest_env(env_pairs: &[(String, String)]) -> Vec<(String, String)> {
    env_pairs
        .iter()
        .filter(|(k, v)| {
            if k.is_empty()
                || k.contains(['\0', '=', '\r', '\n'])
                || v.contains(['\0', '\r', '\n'])
                || is_forbidden_guest_env_key(k)
            {
                return false;
            }
            let is_safe = GUEST_SAFE_ENV_KEYS
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(k));
            let is_secret_placeholder = v.starts_with("secret:") && v.len() > "secret:".len();
            is_safe || is_secret_placeholder
        })
        .cloned()
        .collect()
}

#[cfg(any(unix, test))]
pub(crate) fn build_guest_exec_request_json(cfg: &SpawnConfig, effective_timeout_ms: u32) -> Value {
    let args = extract_guest_args(cfg);
    let env = filter_guest_env(&cfg.env_pairs);
    json!({
        "op": "exec",
        "executable": cfg.executable,
        "args": args,
        "working_dir": Value::Null,
        "env": env,
        "timeout_ms": effective_timeout_ms,
    })
}

/// Deterministic, collision-resistant FNV-1a 32-bit guest vsock CID allocator.
/// Reserved CIDs `0`, `1`, `2` (hypervisor/loopback/host) are never emitted; always returns `>= 3`.
pub fn compute_vm_cid(vm_id: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for b in vm_id.as_bytes() {
        hash ^= u32::from(*b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    let cid = hash & 0x7fff_ffff;
    if cid < 3 {
        cid + 3
    } else {
        cid
    }
}

/// Formats an HTTP/1.1-over-Unix-Domain-Socket request for Firecracker's management API.
pub fn format_http_uds_request(method: &str, path: &str, body_json: &[u8]) -> Vec<u8> {
    let mut req = Vec::with_capacity(128 + body_json.len());
    req.extend_from_slice(
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_json.len()
        )
        .as_bytes(),
    );
    req.extend_from_slice(body_json);
    req
}

/// Parses an HTTP/1.1 response status code and body from Firecracker's UDS socket.
pub fn parse_http_uds_response(raw: &[u8]) -> Result<(u16, String), String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed Firecracker HTTP response (missing CRLFCRLF)".to_string())?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|e| format!("non-UTF8 Firecracker HTTP headers: {e}"))?;
    let status_line = head
        .lines()
        .next()
        .ok_or_else(|| "empty Firecracker HTTP status line".to_string())?;
    let code_str = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed Firecracker status line '{status_line}'"))?;
    let code: u16 = code_str
        .parse()
        .map_err(|_| format!("invalid HTTP status code '{code_str}'"))?;
    let body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    Ok((code, body))
}

#[cfg(unix)]
pub fn firecracker_http_over_uds(
    socket_path: &Path,
    step: &RestStep,
) -> Result<(u16, String), String> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let body = serde_json::to_vec(&step.body)
        .map_err(|e| format!("failed serializing Firecracker REST body: {e}"))?;
    let wire = format_http_uds_request(&step.method, &step.path, &body);
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("connect Firecracker UDS '{}': {e}", socket_path.display()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    stream
        .write_all(&wire)
        .map_err(|e| format!("write Firecracker UDS '{}': {e}", step.path))?;
    stream
        .flush()
        .map_err(|e| format!("flush Firecracker UDS '{}': {e}", step.path))?;

    let mut resp = Vec::new();
    stream
        .take(256 * 1024)
        .read_to_end(&mut resp)
        .map_err(|e| format!("read Firecracker UDS '{}': {e}", step.path))?;
    let (status, resp_body) = parse_http_uds_response(&resp)?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "Firecracker {} {} returned HTTP {}: {}",
            step.method, step.path, status, resp_body
        ));
    }
    Ok((status, resp_body))
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VsockExecError {
    /// Connection or Firecracker `CONNECT <port>` handshake failed BEFORE any `Exec` frame
    /// was transmitted (safe to retry while the guest agent is still booting).
    ConnectFailed(String),
    /// Failure occurred at or after transmitting the `Exec` request frame, or was returned by
    /// the guest agent (MUST NEVER be retried).
    ProtocolOrExecError(String),
}

#[cfg(unix)]
impl std::fmt::Display for VsockExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConnectFailed(s) | Self::ProtocolOrExecError(s) => f.write_str(s),
        }
    }
}

#[cfg(unix)]
impl std::error::Error for VsockExecError {}

#[cfg(unix)]
fn vsock_exec_over_uds_with_handshake_deadline(
    vsock_uds_path: &Path,
    port: u32,
    cfg: &SpawnConfig,
    handshake_deadline: Option<std::time::Instant>,
) -> Result<SpawnOutput, VsockExecError> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;

    let handshake_timeout = match handshake_deadline {
        Some(dl) => {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(VsockExecError::ConnectFailed(
                    "Firecracker vsock handshake deadline expired".into(),
                ));
            }
            rem
        }
        None => Duration::from_secs(5),
    };

    let mut stream = UnixStream::connect(vsock_uds_path).map_err(|e| {
        VsockExecError::ConnectFailed(format!(
            "connect Firecracker vsock '{}': {e}",
            vsock_uds_path.display()
        ))
    })?;
    let _ = stream.set_read_timeout(Some(handshake_timeout));
    let _ = stream.set_write_timeout(Some(handshake_timeout.min(Duration::from_secs(5))));

    // Firecracker host-initiated vsock handshake: "CONNECT <port>\n" -> "OK <local_port>\n"
    writeln!(stream, "CONNECT {port}")
        .map_err(|e| VsockExecError::ConnectFailed(format!("vsock CONNECT write: {e}")))?;
    stream
        .flush()
        .map_err(|e| VsockExecError::ConnectFailed(format!("vsock CONNECT flush: {e}")))?;

    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| VsockExecError::ConnectFailed(format!("vsock clone: {e}")))?,
    );
    let mut handshake = String::new();
    reader
        .read_line(&mut handshake)
        .map_err(|e| VsockExecError::ConnectFailed(format!("vsock handshake read: {e}")))?;
    if !handshake.starts_with("OK ") {
        return Err(VsockExecError::ConnectFailed(format!(
            "Firecracker vsock handshake rejected: '{}'",
            handshake.trim()
        )));
    }

    let effective_timeout_ms: u32 = if cfg.timeout_ms == 0 {
        30_000
    } else {
        cfg.timeout_ms
    };
    let exec_io_timeout =
        Duration::from_millis(u64::from(effective_timeout_ms).saturating_add(2_000));
    let _ = stream.set_read_timeout(Some(exec_io_timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let req_json = build_guest_exec_request_json(cfg, effective_timeout_ms);
    let req_bytes = serde_json::to_vec(&req_json).map_err(|e| {
        VsockExecError::ProtocolOrExecError(format!("guest exec JSON encode failed: {e}"))
    })?;
    let len_le = u32::try_from(req_bytes.len())
        .map_err(|_| VsockExecError::ProtocolOrExecError("guest request frame overflow".into()))?
        .to_le_bytes();

    // Point of no return: once the Exec frame write begins, NEVER classify errors as ConnectFailed.
    stream
        .write_all(&len_le)
        .and_then(|_| stream.write_all(&req_bytes))
        .and_then(|_| stream.flush())
        .map_err(|e| {
            VsockExecError::ProtocolOrExecError(format!("vsock guest frame write: {e}"))
        })?;

    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr).map_err(|e| {
        VsockExecError::ProtocolOrExecError(format!("vsock guest response header read: {e}"))
    })?;
    let resp_len = u32::from_le_bytes(hdr) as usize;
    if resp_len == 0 || resp_len > 4 * 1024 * 1024 {
        return Err(VsockExecError::ProtocolOrExecError(format!(
            "invalid guest response frame length {resp_len}"
        )));
    }
    let mut resp_buf = Vec::with_capacity(resp_len.min(64 * 1024));
    let bytes_read = reader
        .by_ref()
        .take(resp_len as u64)
        .read_to_end(&mut resp_buf)
        .map_err(|e| {
            VsockExecError::ProtocolOrExecError(format!("vsock guest response body read: {e}"))
        })?;
    if bytes_read != resp_len {
        return Err(VsockExecError::ProtocolOrExecError(format!(
            "truncated guest response frame: expected {resp_len} bytes, got {bytes_read}"
        )));
    }
    let resp: Value = serde_json::from_slice(&resp_buf).map_err(|e| {
        VsockExecError::ProtocolOrExecError(format!("guest response JSON decode: {e}"))
    })?;

    match resp.get("status").and_then(|v| v.as_str()) {
        Some("exec_result") => {
            let raw_exit = resp
                .get("exit_code")
                .and_then(|v| v.as_i64())
                .ok_or_else(|| {
                    VsockExecError::ProtocolOrExecError(
                        "missing or non-integer guest exit_code".into(),
                    )
                })?;
            let exit_code = u32::try_from(raw_exit).map_err(|_| {
                VsockExecError::ProtocolOrExecError(format!(
                    "invalid guest exit_code out of u32 range: {raw_exit}"
                ))
            })?;
            let timed_out = resp
                .get("timed_out")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let stdout_b64 = resp
                .get("stdout_b64")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    VsockExecError::ProtocolOrExecError(
                        "missing or non-string guest stdout_b64".into(),
                    )
                })?;
            let mut stdout = B64.decode(stdout_b64).map_err(|e| {
                VsockExecError::ProtocolOrExecError(format!(
                    "invalid base64 in guest stdout_b64: {e}"
                ))
            })?;
            let stderr_b64 = resp
                .get("stderr_b64")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    VsockExecError::ProtocolOrExecError(
                        "missing or non-string guest stderr_b64".into(),
                    )
                })?;
            let mut stderr = B64.decode(stderr_b64).map_err(|e| {
                VsockExecError::ProtocolOrExecError(format!(
                    "invalid base64 in guest stderr_b64: {e}"
                ))
            })?;
            let legacy_truncated = resp
                .get("truncated")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut stdout_truncated = resp
                .get("stdout_truncated")
                .and_then(|v| v.as_bool())
                .unwrap_or(legacy_truncated);
            let mut stderr_truncated = resp
                .get("stderr_truncated")
                .and_then(|v| v.as_bool())
                .unwrap_or(legacy_truncated);
            if cfg.max_output_bytes > 0 {
                if stdout.len() > cfg.max_output_bytes {
                    stdout.truncate(cfg.max_output_bytes);
                    stdout_truncated = true;
                }
                if stderr.len() > cfg.max_output_bytes {
                    stderr.truncate(cfg.max_output_bytes);
                    stderr_truncated = true;
                }
            }
            Ok(SpawnOutput {
                status: if timed_out {
                    crate::EngineStatus::TimeoutKilled
                } else {
                    crate::EngineStatus::Ok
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
                detail: "Firecracker L2 MicroVM vsock execution completed".into(),
                stdout_truncated,
                stderr_truncated,
                effective_degraded: false,
            })
        }
        Some("error") => Err(VsockExecError::ProtocolOrExecError(format!(
            "guest agent error ({}): {}",
            resp.get("code")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown"),
            resp.get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("no message")
        ))),
        other => Err(VsockExecError::ProtocolOrExecError(format!(
            "unexpected guest agent response status {other:?}"
        ))),
    }
}

#[cfg(unix)]
pub fn vsock_exec_over_uds_typed(
    vsock_uds_path: &Path,
    port: u32,
    cfg: &SpawnConfig,
) -> Result<SpawnOutput, VsockExecError> {
    vsock_exec_over_uds_with_handshake_deadline(vsock_uds_path, port, cfg, None)
}

#[cfg(unix)]
pub fn vsock_exec_over_uds(
    vsock_uds_path: &Path,
    port: u32,
    cfg: &SpawnConfig,
) -> Result<SpawnOutput, String> {
    vsock_exec_over_uds_typed(vsock_uds_path, port, cfg).map_err(|e| e.to_string())
}

#[cfg(unix)]
fn vsock_exec_with_connect_retry(
    vsock_uds_path: &Path,
    port: u32,
    cfg: &SpawnConfig,
    deadline: std::time::Instant,
    mut child: Option<&mut std::process::Child>,
) -> Result<SpawnOutput, VsockExecError> {
    use std::time::{Duration, Instant};

    loop {
        if let Some(ch) = child.as_deref_mut() {
            match ch.try_wait() {
                Ok(Some(status)) => {
                    return Err(VsockExecError::ProtocolOrExecError(format!(
                        "firecracker exited prematurely while waiting for guest vsock ({status})"
                    )));
                }
                Ok(None) => {}
                Err(e) => {
                    return Err(VsockExecError::ProtocolOrExecError(format!(
                        "failed polling firecracker process while waiting for guest vsock: {e}"
                    )));
                }
            }
        }
        match vsock_exec_over_uds_with_handshake_deadline(vsock_uds_path, port, cfg, Some(deadline))
        {
            Ok(out) => return Ok(out),
            Err(VsockExecError::ConnectFailed(_)) if Instant::now() < deadline => {
                if let Some(ch) = child.as_deref_mut() {
                    if let Ok(Some(status)) = ch.try_wait() {
                        return Err(VsockExecError::ProtocolOrExecError(format!(
                            "firecracker exited prematurely while waiting for guest vsock ({status})"
                        )));
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestStep {
    pub method: String,
    pub path: String,
    pub body: Value,
}

#[derive(Debug, Clone)]
pub struct FirecrackerBootPlan {
    pub vm_id: String,
    pub kernel_image_path: PathBuf,
    pub rootfs_path: PathBuf,
    pub vsock_uds_path: PathBuf,
    pub vcpu_count: u8,
    pub mem_size_mib: u32,
}

impl FirecrackerBootPlan {
    /// Returns the strict ordered Firecracker REST calls:
    /// `/boot-source` -> `/machine-config` -> `/drives/rootfs` -> `/vsock` -> `/actions`
    /// with zero virtual Ethernet `/network-interfaces` configured.
    pub fn rest_sequence(&self) -> Vec<RestStep> {
        let cid = compute_vm_cid(&self.vm_id);
        #[cfg(target_arch = "aarch64")]
        let boot_args = "console=ttyAMA0 reboot=k panic=1 init=/init";
        #[cfg(not(target_arch = "aarch64"))]
        let boot_args = "console=ttyS0 reboot=k panic=1 pci=off init=/init";
        vec![
            RestStep {
                method: "PUT".into(),
                path: "/boot-source".into(),
                body: json!({
                    "kernel_image_path": self.kernel_image_path.display().to_string(),
                    "boot_args": boot_args
                }),
            },
            RestStep {
                method: "PUT".into(),
                path: "/machine-config".into(),
                body: json!({
                    "vcpu_count": self.vcpu_count.max(1),
                    "mem_size_mib": self.mem_size_mib.max(64),
                    "smt": false
                }),
            },
            RestStep {
                method: "PUT".into(),
                path: "/drives/rootfs".into(),
                body: json!({
                    "drive_id": "rootfs",
                    "path_on_host": self.rootfs_path.display().to_string(),
                    "is_root_device": true,
                    "is_read_only": true
                }),
            },
            RestStep {
                method: "PUT".into(),
                path: "/vsock".into(),
                body: json!({
                    "guest_cid": cid,
                    "uds_path": self.vsock_uds_path.display().to_string()
                }),
            },
            RestStep {
                method: "PUT".into(),
                path: "/actions".into(),
                body: json!({
                    "action_type": "InstanceStart"
                }),
            },
        ]
    }
}

fn verify_asset_hash(
    asset_path: &Path,
    expected_sha256_hex: &str,
    label: &str,
) -> Result<(), SandboxInitError> {
    let actual = sha256_file_hex(asset_path)?;
    if !actual.eq_ignore_ascii_case(expected_sha256_hex.trim()) {
        return Err(SandboxInitError::ImageVerificationFailed(format!(
            "Firecracker {label} digest mismatch: expected {expected_sha256_hex}, got {actual}"
        )));
    }
    Ok(())
}

pub fn verify_snapshot_hash(
    snapshot_path: &Path,
    expected_sha256_hex: &str,
) -> Result<(), SandboxInitError> {
    verify_asset_hash(snapshot_path, expected_sha256_hex, "snapshot")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmVmSlot {
    pub vm_id: String,
    pub socket_dir: PathBuf,
    pub pid: Option<u32>,
    pub torn_down: bool,
    pub dirty: bool,
}

#[derive(Debug)]
pub struct WarmPool {
    slots: Vec<WarmVmSlot>,
    pub allow_cold_boot_fallback: bool,
}

impl WarmPool {
    pub fn new(allow_cold_boot_fallback: bool) -> Self {
        Self {
            slots: Vec::new(),
            allow_cold_boot_fallback,
        }
    }

    /// Enqueues a clean pre-warmed VM slot. Dirty slots (previously used for any action) are
    /// unconditionally torn down and rejected to guarantee zero cross-task memory leakage.
    pub fn push_ready(&mut self, mut slot: WarmVmSlot) {
        if slot.dirty || slot.torn_down {
            Self::teardown_slot(&mut slot);
            return;
        }
        self.slots.push(slot);
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Generates the exact snapshot resume REST sequence and guarantees failing slots are torn down.
    pub fn snapshot_resume_sequence(snapshot_path: &Path, mem_file_path: &Path) -> Vec<RestStep> {
        vec![
            RestStep {
                method: "PUT".into(),
                path: "/snapshot/load".into(),
                body: json!({
                    "snapshot_path": snapshot_path.display().to_string(),
                    "mem_backend": {
                        "backend_path": mem_file_path.display().to_string(),
                        "backend_type": "File"
                    },
                    "enable_diff_snapshots": false
                }),
            },
            RestStep {
                method: "PATCH".into(),
                path: "/vm".into(),
                body: json!({ "state": "Resumed" }),
            },
        ]
    }

    pub fn claim_or_cleanup<F>(
        &mut self,
        snapshot_path: &Path,
        expected_sha256: &str,
        resume_fn: F,
    ) -> Result<WarmVmSlot, SandboxInitError>
    where
        F: FnMut(&mut WarmVmSlot) -> Result<(), String>,
    {
        self.claim_or_cleanup_verified(snapshot_path, expected_sha256, None, resume_fn)
    }

    pub fn claim_or_cleanup_verified<F>(
        &mut self,
        snapshot_path: &Path,
        expected_snapshot_sha256: &str,
        mem_file: Option<(&Path, &str)>,
        mut resume_fn: F,
    ) -> Result<WarmVmSlot, SandboxInitError>
    where
        F: FnMut(&mut WarmVmSlot) -> Result<(), String>,
    {
        verify_snapshot_hash(snapshot_path, expected_snapshot_sha256)?;
        if let Some((mem_path, expected_mem_sha256)) = mem_file {
            verify_asset_hash(mem_path, expected_mem_sha256, "mem_file")?;
        }
        let Some(mut slot) = self.slots.pop() else {
            return Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L2,
                reason: if self.allow_cold_boot_fallback {
                    "warm pool empty (cold boot fallback eligible)".into()
                } else {
                    "warm pool exhausted and cold boot fallback disabled".into()
                },
            });
        };
        if slot.dirty || slot.torn_down {
            Self::teardown_slot(&mut slot);
            return Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L2,
                reason: "refused dirty warm VM slot (clean-snapshot-only invariant)".into(),
            });
        }

        if let Err(err) = resume_fn(&mut slot) {
            Self::teardown_slot(&mut slot);
            return Err(SandboxInitError::IsolationUnavailable {
                required: IsolationLevel::L2,
                reason: format!("warm VM resume failed (slot cleaned up): {err}"),
            });
        }
        slot.dirty = true;
        Ok(slot)
    }

    pub fn teardown_slot(slot: &mut WarmVmSlot) {
        slot.torn_down = true;
        slot.dirty = true;
        #[cfg(unix)]
        if let Some(pid) = slot.pid.take() {
            const SIGKILL: i32 = 9;
            const WNOHANG: i32 = 1;
            extern "C" {
                fn kill(pid: i32, sig: i32) -> i32;
                fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
            }
            if let Some(pid_i32) = i32::try_from(pid).ok().filter(|&p| p > 0) {
                unsafe {
                    let _ = kill(pid_i32, SIGKILL);
                }
                let mut status: i32 = 0;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
                loop {
                    let rc = unsafe { waitpid(pid_i32, &mut status, WNOHANG) };
                    if rc > 0 {
                        break;
                    }
                    if rc < 0 {
                        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                        {
                            continue;
                        }
                        break;
                    }
                    if std::time::Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        }
        #[cfg(not(unix))]
        {
            slot.pid = None;
        }
        let _ = fs::remove_dir_all(&slot.socket_dir);
    }
}

impl Drop for WarmPool {
    fn drop(&mut self) {
        for slot in &mut self.slots {
            Self::teardown_slot(slot);
        }
        self.slots.clear();
    }
}

#[cfg(unix)]
const FIRECRACKER_STDERR_CAP_BYTES: usize = 16 * 1024;

#[cfg(unix)]
fn spawn_bounded_stderr_capture(
    stderr: Option<std::process::ChildStderr>,
) -> (
    std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    Option<std::sync::mpsc::Receiver<()>>,
) {
    use std::io::Read;
    use std::sync::{mpsc, Arc, Mutex};

    let buf = Arc::new(Mutex::new(Vec::new()));
    let Some(mut pipe) = stderr else {
        return (buf, None);
    };
    let buf_clone = Arc::clone(&buf);
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut scratch = [0u8; 4096];
        loop {
            match pipe.read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => {
                    if let Ok(mut guard) = buf_clone.lock() {
                        let avail = FIRECRACKER_STDERR_CAP_BYTES.saturating_sub(guard.len());
                        let take = avail.min(n);
                        if take > 0 {
                            guard.extend_from_slice(&scratch[..take]);
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = done_tx.send(());
    });
    (buf, Some(done_rx))
}

#[cfg(unix)]
struct FirecrackerVmGuard {
    child: Option<std::process::Child>,
    stderr_buf: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    stderr_done: Option<std::sync::mpsc::Receiver<()>>,
    work_dir: PathBuf,
}

#[cfg(unix)]
impl FirecrackerVmGuard {
    fn attach_child(&mut self, mut child: std::process::Child) {
        let (buf, done_rx) = spawn_bounded_stderr_capture(child.stderr.take());
        self.stderr_buf = buf;
        self.stderr_done = done_rx;
        self.child = Some(child);
    }

    fn captured_stderr(&self, wait_briefly: bool) -> String {
        if wait_briefly {
            if let Some(ref rx) = self.stderr_done {
                let _ = rx.recv_timeout(std::time::Duration::from_millis(200));
            }
        }
        let bytes = self
            .stderr_buf
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        String::from_utf8_lossy(&bytes).trim().to_string()
    }

    fn format_stderr_suffix(&self, wait_briefly: bool) -> String {
        let s = self.captured_stderr(wait_briefly);
        if s.is_empty() {
            String::new()
        } else {
            format!("; firecracker stderr: {s}")
        }
    }
}

#[cfg(unix)]
impl Drop for FirecrackerVmGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        let _ = fs::remove_dir_all(&self.work_dir);
    }
}

#[cfg(unix)]
fn create_firecracker_work_dir(
    base_dir: &Path,
    vm_id: &str,
) -> Result<FirecrackerVmGuard, SandboxInitError> {
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::{Arc, Mutex};

    let tmp_base = fs::canonicalize(base_dir).unwrap_or_else(|_| base_dir.to_path_buf());
    let work_dir = tmp_base.join(vm_id);
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(&work_dir).map_err(|e| {
        SandboxInitError::InvalidConfig(format!(
            "failed creating Firecracker work_dir '{}': {e}",
            work_dir.display()
        ))
    })?;
    let guard = FirecrackerVmGuard {
        child: None,
        stderr_buf: Arc::new(Mutex::new(Vec::new())),
        stderr_done: None,
        work_dir,
    };
    wardline_platform::acl::protect_path_owner_only(&guard.work_dir).map_err(|e| {
        SandboxInitError::InvalidConfig(format!(
            "failed protecting Firecracker work_dir '{}': {e}",
            guard.work_dir.display()
        ))
    })?;
    Ok(guard)
}

#[derive(Debug, Default)]
pub struct FirecrackerBackend {
    pub image_dir: Option<PathBuf>,
    pub image_pubkey: Option<[u8; 32]>,
    pub vsock_port: Option<u32>,
}

impl IsolationBackend for FirecrackerBackend {
    fn tier(&self) -> IsolationLevel {
        IsolationLevel::L2
    }

    fn honors(
        &self,
        required: IsolationLevel,
        caps: &HostCapabilitiesRaw,
    ) -> Result<(), SandboxInitError> {
        if caps.os_kind != 2 || !caps.supports_tier(IsolationLevel::L2) {
            return Err(SandboxInitError::IsolationUnavailable {
                required,
                reason: "Firecracker + /dev/kvm L2 MicroVM runtime not available on host".into(),
            });
        }
        Ok(())
    }

    fn execute(&self, cfg: &SpawnConfig) -> Result<SpawnOutput, SandboxInitError> {
        let dir = self.image_dir.as_ref().ok_or_else(|| {
            SandboxInitError::InvalidConfig("Firecracker image_dir must be configured".into())
        })?;
        let pk = self.image_pubkey.as_ref().ok_or_else(|| {
            SandboxInitError::InvalidConfig(
                "Firecracker signed image verifying pubkey must be configured".into(),
            )
        })?;
        let manifest = verify_golden_image_dir(dir, pk)?;
        let kernel_image_path = validate_manifest_rel_filename(dir, &manifest.kernel_file)?;
        let rootfs_path = validate_manifest_rel_filename(dir, &manifest.rootfs_file)?;
        let Some(fc_bin) = find_firecracker_binary() else {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "firecracker binary unavailable on host".into(),
            });
        };
        #[cfg(unix)]
        let kvm_accessible = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok();
        #[cfg(not(unix))]
        let kvm_accessible = Path::new("/dev/kvm").exists();
        if !kvm_accessible {
            return Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "/dev/kvm unavailable or lacking read/write access on host".into(),
            });
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            use std::process::{Command, Stdio};
            use std::time::{Duration, Instant};

            let vm_id = format!("wl-fc-{}", uuid::Uuid::new_v4().simple());
            let mut guard = create_firecracker_work_dir(&std::env::temp_dir(), &vm_id)?;
            let api_sock = guard.work_dir.join("api.sock");
            let vsock_uds = guard.work_dir.join("vsock.sock");

            let child = Command::new(&fc_bin)
                .args(["--api-sock", &api_sock.display().to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| SandboxInitError::IsolationUnavailable {
                    required: cfg.isolation,
                    reason: format!("failed spawning firecracker: {e}"),
                })?;
            guard.attach_child(child);

            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                if let Ok(meta) = fs::symlink_metadata(&api_sock) {
                    if meta.file_type().is_symlink() {
                        return Err(SandboxInitError::IsolationUnavailable {
                            required: cfg.isolation,
                            reason: "firecracker API UDS path is a symlink (rejected)".into(),
                        });
                    }
                    if meta.file_type().is_socket() {
                        break;
                    }
                }
                let exited_status = if let Some(ref mut ch) = guard.child {
                    match ch.try_wait() {
                        Ok(Some(status)) => Some(status),
                        Ok(None) => None,
                        Err(e) => {
                            return Err(SandboxInitError::IsolationUnavailable {
                                required: cfg.isolation,
                                reason: format!("failed polling firecracker process: {e}"),
                            });
                        }
                    }
                } else {
                    None
                };
                if let Some(status) = exited_status {
                    guard.child = None;
                    let stderr_suffix = guard.format_stderr_suffix(true);
                    return Err(SandboxInitError::IsolationUnavailable {
                        required: cfg.isolation,
                        reason: format!(
                            "firecracker exited prematurely before creating API socket ({status}){stderr_suffix}"
                        ),
                    });
                }
                if Instant::now() >= deadline {
                    let stderr_suffix = guard.format_stderr_suffix(false);
                    return Err(SandboxInitError::IsolationUnavailable {
                        required: cfg.isolation,
                        reason: format!(
                            "firecracker API UDS socket did not appear within 3s{stderr_suffix}"
                        ),
                    });
                }
                std::thread::sleep(Duration::from_millis(10));
            }

            let plan = FirecrackerBootPlan {
                vm_id,
                kernel_image_path,
                rootfs_path,
                vsock_uds_path: vsock_uds.clone(),
                vcpu_count: 1,
                mem_size_mib: u32::try_from(cfg.max_memory_bytes / (1024 * 1024))
                    .unwrap_or(u32::MAX)
                    .max(128),
            };
            for step in plan.rest_sequence() {
                firecracker_http_over_uds(&api_sock, &step).map_err(|e| {
                    let stderr_suffix = guard.format_stderr_suffix(false);
                    SandboxInitError::IsolationUnavailable {
                        required: cfg.isolation,
                        reason: format!("{e}{stderr_suffix}"),
                    }
                })?;
            }

            let vsock_deadline = Instant::now() + Duration::from_secs(5);
            let port = self.vsock_port.unwrap_or(DEFAULT_VSOCK_AGENT_PORT);
            match vsock_exec_with_connect_retry(
                &vsock_uds,
                port,
                cfg,
                vsock_deadline,
                guard.child.as_mut(),
            ) {
                Ok(out) => Ok(out),
                Err(e) => {
                    let exited = guard
                        .child
                        .as_mut()
                        .and_then(|c| c.try_wait().ok().flatten())
                        .is_some();
                    if exited {
                        guard.child = None;
                    }
                    let err_msg = e.to_string();
                    let stderr_suffix = guard
                        .format_stderr_suffix(exited || err_msg.contains("exited prematurely"));
                    Err(SandboxInitError::IsolationUnavailable {
                        required: cfg.isolation,
                        reason: format!("{err_msg}{stderr_suffix}"),
                    })
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (fc_bin, kernel_image_path, rootfs_path);
            Err(SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: "Firecracker L2 MicroVM driver requires Linux host".into(),
            })
        }
    }

    fn teardown(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rest_sequence_order_collision_free_cid_and_zero_network_nics() {
        let plan = FirecrackerBootPlan {
            vm_id: "wl-vm-alpha".into(),
            kernel_image_path: PathBuf::from("/var/lib/wardline/vmlinux"),
            rootfs_path: PathBuf::from("/var/lib/wardline/rootfs.ext4"),
            vsock_uds_path: PathBuf::from("/tmp/fc.vsock"),
            vcpu_count: 1,
            mem_size_mib: 256,
        };
        let seq = plan.rest_sequence();
        let paths: Vec<&str> = seq.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/boot-source",
                "/machine-config",
                "/drives/rootfs",
                "/vsock",
                "/actions"
            ]
        );
        assert!(!paths.iter().any(|p| p.contains("network-interfaces")));

        let cid_a = compute_vm_cid("wl-vm-alpha");
        let cid_b = compute_vm_cid("wl-vm-beta");
        assert!(cid_a >= 3 && cid_b >= 3);
        assert_ne!(cid_a, cid_b);

        let wire =
            format_http_uds_request("PUT", "/actions", br#"{"action_type":"InstanceStart"}"#);
        let wire_s = String::from_utf8(wire).unwrap();
        assert!(wire_s.starts_with("PUT /actions HTTP/1.1\r\n"));
        assert!(wire_s.contains("Content-Length: 31\r\n"));

        let (code, body) =
            parse_http_uds_response(b"HTTP/1.1 204 No Content\r\nServer: Firecracker\r\n\r\n")
                .unwrap();
        assert_eq!(code, 204);
        assert!(body.is_empty());
    }

    #[test]
    fn warm_pool_enforces_clean_snapshot_only_and_cleans_up_on_failure() {
        let dir = std::env::temp_dir().join(format!("wardline_fc_wp_{}", std::process::id()));
        let sock_dir = dir.join("slot1");
        let dirty_dir = dir.join("dirty_slot");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&sock_dir).unwrap();
        fs::create_dir_all(&dirty_dir).unwrap();
        let snap = dir.join("snap.bin");
        fs::write(&snap, b"snapshot-state-v2").unwrap();
        let hash = sha256_file_hex(&snap).unwrap();

        let mut pool = WarmPool::new(false);
        // Dirty slot MUST be refused and torn down immediately by push_ready!
        pool.push_ready(WarmVmSlot {
            vm_id: "vm-dirty".into(),
            socket_dir: dirty_dir.clone(),
            pid: None,
            torn_down: false,
            dirty: true,
        });
        assert!(pool.is_empty());
        assert!(!dirty_dir.exists());

        pool.push_ready(WarmVmSlot {
            vm_id: "vm-1".into(),
            socket_dir: sock_dir.clone(),
            pid: None,
            torn_down: false,
            dirty: false,
        });

        let res = pool.claim_or_cleanup(&snap, "0000", |_| Ok(()));
        assert!(matches!(
            res,
            Err(SandboxInitError::ImageVerificationFailed(_))
        ));

        let res2 = pool.claim_or_cleanup(&snap, &hash, |_| Err("vsock dial timeout".into()));
        assert!(matches!(
            res2,
            Err(SandboxInitError::IsolationUnavailable { .. })
        ));
        assert!(!sock_dir.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_manifest_rel_filename_accepts_custom_names_and_rejects_traversal_and_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "wardline_fc_rel_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("vmlinux-6.1"), b"kern").unwrap();
        fs::write(dir.join("rootfs.ext4"), b"root").unwrap();

        assert_eq!(
            validate_manifest_rel_filename(&dir, "vmlinux-6.1").unwrap(),
            dir.join("vmlinux-6.1")
        );
        assert_eq!(
            validate_manifest_rel_filename(&dir, "rootfs.ext4").unwrap(),
            dir.join("rootfs.ext4")
        );

        for bad in [
            "",
            ".",
            "..",
            "../vmlinux-6.1",
            "sub/vmlinux-6.1",
            "sub\\vmlinux-6.1",
            "bad\0name",
            "missing.img",
        ] {
            assert!(
                matches!(
                    validate_manifest_rel_filename(&dir, bad),
                    Err(SandboxInitError::ImageVerificationFailed(_))
                ),
                "expected rejection for '{bad}'"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_path = dir.join("sym-kernel");
            symlink(dir.join("vmlinux-6.1"), &link_path).unwrap();
            assert!(matches!(
                validate_manifest_rel_filename(&dir, "sym-kernel"),
                Err(SandboxInitError::ImageVerificationFailed(_))
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn mock_uds_firecracker_http_executes_full_rest_sequence_and_handles_http_errors() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixListener;
        use std::thread;

        let tag_full = uuid::Uuid::new_v4().simple().to_string();
        let tag = &tag_full[..8];
        let sock_path = std::env::temp_dir().join(format!("wl_fc_h_{tag}.sock"));
        let _ = fs::remove_file(&sock_path);

        let listener = UnixListener::bind(&sock_path).expect("bind mock firecracker UDS");
        let plan = FirecrackerBootPlan {
            vm_id: "wl-mock-uds-vm".into(),
            kernel_image_path: PathBuf::from("/var/lib/wardline/vmlinux-6.1"),
            rootfs_path: PathBuf::from("/var/lib/wardline/rootfs.ext4"),
            vsock_uds_path: PathBuf::from("/tmp/wl-mock-vsock.sock"),
            vcpu_count: 2,
            mem_size_mib: 256,
        };
        let steps = plan.rest_sequence();
        let expected_step_count = steps.len();

        let srv = thread::spawn(move || {
            let mut recorded: Vec<(String, String, Value)> = Vec::new();
            for i in 0..(expected_step_count + 1) {
                let (mut stream, _) = listener.accept().expect("accept client");
                let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
                let mut req_line = String::new();
                reader.read_line(&mut req_line).expect("read request line");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();

                let mut content_len: usize = 0;
                loop {
                    let mut hdr = String::new();
                    reader.read_line(&mut hdr).expect("read header");
                    if hdr == "\r\n" || hdr.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = hdr.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body_buf = vec![0u8; content_len];
                reader.read_exact(&mut body_buf).expect("read body");
                let body_val: Value =
                    serde_json::from_slice(&body_buf).expect("valid JSON request body");
                recorded.push((method, path, body_val));

                if i < expected_step_count {
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                } else {
                    let fault = br#"{"fault_message":"invalid drive config"}"#;
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        fault.len()
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                    stream.write_all(fault).unwrap();
                }
                let _ = stream.flush();
            }
            recorded
        });

        for step in &steps {
            let (code, body) =
                firecracker_http_over_uds(&sock_path, step).expect("step succeeds over mock UDS");
            assert_eq!(code, 204);
            assert!(body.is_empty());
        }

        // Verify HTTP 400 error status is propagated cleanly as Err.
        let bad_step = RestStep {
            method: "PUT".into(),
            path: "/drives/rootfs".into(),
            body: json!({ "drive_id": "bad" }),
        };
        let err = firecracker_http_over_uds(&sock_path, &bad_step).unwrap_err();
        assert!(err.contains("HTTP 400"), "err={err}");
        assert!(err.contains("invalid drive config"), "err={err}");

        let recorded = srv.join().expect("server thread joined");
        let _ = fs::remove_file(&sock_path);

        assert_eq!(recorded.len(), expected_step_count + 1);
        let req_order: Vec<(&str, &str)> = recorded[..expected_step_count]
            .iter()
            .map(|(m, p, _)| (m.as_str(), p.as_str()))
            .collect();
        assert_eq!(
            req_order,
            vec![
                ("PUT", "/boot-source"),
                ("PUT", "/machine-config"),
                ("PUT", "/drives/rootfs"),
                ("PUT", "/vsock"),
                ("PUT", "/actions"),
            ]
        );
        assert_eq!(
            recorded[0].2["kernel_image_path"],
            "/var/lib/wardline/vmlinux-6.1"
        );
        assert_eq!(
            recorded[2].2["path_on_host"],
            "/var/lib/wardline/rootfs.ext4"
        );
        assert_eq!(recorded[3].2["guest_cid"], compute_vm_cid("wl-mock-uds-vm"));
        assert_eq!(recorded[4].2["action_type"], "InstanceStart");
    }

    #[test]
    fn guest_arg_extraction_and_env_filtering_enforce_wire_contract() {
        let cfg_argv = SpawnConfig {
            executable: "/bin/echo".into(),
            argv: Some(vec!["/bin/echo".into(), "a".into(), "b".into()]),
            cmdline: "/bin/echo\0ignored".into(),
            ..Default::default()
        };
        assert_eq!(extract_guest_args(&cfg_argv), vec!["a", "b"]);

        let cfg_nul = SpawnConfig {
            executable: "/bin/echo".into(),
            argv: None,
            cmdline: "/bin/echo\0hello\0world".into(),
            ..Default::default()
        };
        assert_eq!(extract_guest_args(&cfg_nul), vec!["hello", "world"]);

        let cfg_plain = SpawnConfig {
            executable: "/bin/echo".into(),
            argv: None,
            cmdline: "/bin/echo".into(),
            ..Default::default()
        };
        assert!(extract_guest_args(&cfg_plain).is_empty());

        let filtered = filter_guest_env(&[
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("PATH".into(), "secret:blocked".into()),
            ("HOME".into(), "/root".into()),
            ("LD_PRELOAD".into(), "secret:blocked".into()),
            ("HOST_SECRET".into(), "raw_value".into()),
            ("EMPTY_GRANT".into(), "secret:".into()),
            ("LC_ALL".into(), "C".into()),
            ("LANG".into(), "C.UTF-8".into()),
            ("TZ".into(), "UTC".into()),
            ("TERM".into(), "xterm".into()),
            ("NO_COLOR".into(), "1".into()),
            ("RUST_BACKTRACE".into(), "1".into()),
            ("CI".into(), "true".into()),
            ("GITHUB_TOKEN".into(), "secret:gh_ro".into()),
        ]);
        assert_eq!(
            filtered,
            vec![
                ("LC_ALL".into(), "C".into()),
                ("LANG".into(), "C.UTF-8".into()),
                ("TZ".into(), "UTC".into()),
                ("TERM".into(), "xterm".into()),
                ("NO_COLOR".into(), "1".into()),
                ("RUST_BACKTRACE".into(), "1".into()),
                ("CI".into(), "true".into()),
                ("GITHUB_TOKEN".into(), "secret:gh_ro".into()),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn mock_uds_vsock_exec_performs_handshake_framing_and_rejects_malformed_responses() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixListener;
        use std::thread;

        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;

        let tag_full = uuid::Uuid::new_v4().simple().to_string();
        let tag = &tag_full[..8];
        let sock_path = std::env::temp_dir().join(format!("wl_fc_v_{tag}.sock"));
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind mock vsock UDS");

        let srv = thread::spawn(move || {
            fn read_frame(reader: &mut BufReader<std::os::unix::net::UnixStream>) -> Value {
                let mut hdr = [0u8; 4];
                reader.read_exact(&mut hdr).expect("read req len");
                let len = u32::from_le_bytes(hdr) as usize;
                let mut buf = vec![0u8; len];
                reader.read_exact(&mut buf).expect("read req body");
                serde_json::from_slice(&buf).expect("valid req JSON")
            }

            // Case 1: valid handshake + argv + host absolute working_dir -> null + filtered env + per-stream truncation
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                assert_eq!(line, "CONNECT 5123\n");
                s.write_all(b"OK 1073741824\n").unwrap();
                s.flush().unwrap();

                let req = read_frame(&mut r);
                assert_eq!(req["op"], "exec");
                assert_eq!(req["executable"], "/bin/echo");
                assert_eq!(req["args"], json!(["hello-vsock"]));
                assert_eq!(req["working_dir"], Value::Null);
                assert_eq!(
                    req["env"],
                    json!([
                        ["LANG", "C.UTF-8"],
                        ["NO_COLOR", "1"],
                        ["GITHUB_TOKEN", "secret:gh_ro"]
                    ])
                );
                assert_eq!(req["timeout_ms"], 3000);

                let resp = serde_json::to_vec(&json!({
                    "status": "exec_result",
                    "exit_code": 0,
                    "timed_out": false,
                    "truncated": true,
                    "stdout_truncated": true,
                    "stderr_truncated": false,
                    "stdout_b64": B64.encode(b"guest-stdout-ok\n"),
                    "stderr_b64": B64.encode(b"guest-stderr-note\n"),
                }))
                .unwrap();
                s.write_all(&(resp.len() as u32).to_le_bytes()).unwrap();
                s.write_all(&resp).unwrap();
                s.flush().unwrap();
            }

            // Case 2: cmdline NUL-split args + legacy "truncated" fallback (no stdout_truncated/stderr_truncated)
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                s.write_all(b"OK 1073741824\n").unwrap();
                s.flush().unwrap();

                let req = read_frame(&mut r);
                assert_eq!(req["args"], json!(["from-cmdline", "arg2"]));
                assert_eq!(req["working_dir"], Value::Null);

                let resp = serde_json::to_vec(&json!({
                    "status": "exec_result",
                    "exit_code": 0,
                    "timed_out": false,
                    "truncated": true,
                    "stdout_b64": B64.encode(b"ok"),
                    "stderr_b64": B64.encode(b""),
                }))
                .unwrap();
                s.write_all(&(resp.len() as u32).to_le_bytes()).unwrap();
                s.write_all(&resp).unwrap();
                s.flush().unwrap();
            }

            // Case 3: rejected handshake
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                s.write_all(b"ERR no-guest-listener\n").unwrap();
                s.flush().unwrap();
            }

            // Case 4: oversized response frame (> 4 MiB)
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                s.write_all(b"OK 1073741825\n").unwrap();
                s.flush().unwrap();
                let _ = read_frame(&mut r);
                let huge_len: u32 = 5 * 1024 * 1024;
                s.write_all(&huge_len.to_le_bytes()).unwrap();
                s.flush().unwrap();
            }

            // Case 5: zero-length response frame
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                s.write_all(b"OK 1073741826\n").unwrap();
                s.flush().unwrap();
                let _ = read_frame(&mut r);
                s.write_all(&0u32.to_le_bytes()).unwrap();
                s.flush().unwrap();
            }

            // Case 6: malformed JSON response payload
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                s.write_all(b"OK 1073741827\n").unwrap();
                s.flush().unwrap();
                let _ = read_frame(&mut r);
                let bad = b"{not-valid-json";
                s.write_all(&(bad.len() as u32).to_le_bytes()).unwrap();
                s.write_all(bad).unwrap();
                s.flush().unwrap();
            }

            // Case 7: guest error response
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                s.write_all(b"OK 1073741828\n").unwrap();
                s.flush().unwrap();
                let _ = read_frame(&mut r);
                let resp = serde_json::to_vec(&json!({
                    "status": "error",
                    "code": "EACCES",
                    "message": "policy denied inside guest",
                }))
                .unwrap();
                s.write_all(&(resp.len() as u32).to_le_bytes()).unwrap();
                s.write_all(&resp).unwrap();
                s.flush().unwrap();
            }

            // Case 8: negative exit_code rejected (no wrap to u32::MAX)
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                s.write_all(b"OK 1073741829\n").unwrap();
                s.flush().unwrap();
                let _ = read_frame(&mut r);
                let resp = serde_json::to_vec(&json!({
                    "status": "exec_result",
                    "exit_code": -1,
                    "timed_out": false,
                    "stdout_b64": "",
                    "stderr_b64": "",
                }))
                .unwrap();
                s.write_all(&(resp.len() as u32).to_le_bytes()).unwrap();
                s.write_all(&resp).unwrap();
                s.flush().unwrap();
            }

            // Case 9: u32-overflowing exit_code rejected
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                s.write_all(b"OK 1073741830\n").unwrap();
                s.flush().unwrap();
                let _ = read_frame(&mut r);
                let resp = serde_json::to_vec(&json!({
                    "status": "exec_result",
                    "exit_code": 5_000_000_000i64,
                    "timed_out": false,
                    "stdout_b64": "",
                    "stderr_b64": "",
                }))
                .unwrap();
                s.write_all(&(resp.len() as u32).to_le_bytes()).unwrap();
                s.write_all(&resp).unwrap();
                s.flush().unwrap();
            }

            // Case 10: invalid base64 in stdout_b64 rejected
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                s.write_all(b"OK 1073741831\n").unwrap();
                s.flush().unwrap();
                let _ = read_frame(&mut r);
                let resp = serde_json::to_vec(&json!({
                    "status": "exec_result",
                    "exit_code": 0,
                    "timed_out": false,
                    "stdout_b64": "!!!not-valid-base64!!!",
                    "stderr_b64": "",
                }))
                .unwrap();
                s.write_all(&(resp.len() as u32).to_le_bytes()).unwrap();
                s.write_all(&resp).unwrap();
                s.flush().unwrap();
            }

            // Case 11: invalid base64 in stderr_b64 rejected
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                s.write_all(b"OK 1073741832\n").unwrap();
                s.flush().unwrap();
                let _ = read_frame(&mut r);
                let resp = serde_json::to_vec(&json!({
                    "status": "exec_result",
                    "exit_code": 0,
                    "timed_out": false,
                    "stdout_b64": "",
                    "stderr_b64": "***bad-base64***",
                }))
                .unwrap();
                s.write_all(&(resp.len() as u32).to_le_bytes()).unwrap();
                s.write_all(&resp).unwrap();
                s.flush().unwrap();
            }
        });

        let cfg = SpawnConfig {
            executable: "/bin/echo".into(),
            argv: Some(vec!["/bin/echo".into(), "hello-vsock".into()]),
            working_dir: "/host/abs/work".into(),
            env_pairs: vec![
                ("PATH".into(), "/usr/bin:/bin".into()),
                ("AWS_SECRET".into(), "raw_secret".into()),
                ("LANG".into(), "C.UTF-8".into()),
                ("NO_COLOR".into(), "1".into()),
                ("GITHUB_TOKEN".into(), "secret:gh_ro".into()),
                ("EMPTY_GRANT".into(), "secret:".into()),
            ],
            timeout_ms: 3000,
            ..Default::default()
        };

        // Case 1: success with per-stream truncation flags
        let out = vsock_exec_over_uds(&sock_path, 5123, &cfg).expect("vsock exec succeeds");
        assert_eq!(out.status, crate::EngineStatus::Ok);
        assert_eq!(out.exit_code, 0);
        assert!(!out.timed_out);
        assert!(out.stdout_truncated);
        assert!(!out.stderr_truncated);
        assert!(!out.effective_degraded);
        assert_eq!(out.stdout, b"guest-stdout-ok\n");
        assert_eq!(out.stderr, b"guest-stderr-note\n");

        // Case 2: cmdline NUL-split args + legacy "truncated" fallback
        let cfg_cmdline = SpawnConfig {
            executable: "/bin/echo".into(),
            argv: None,
            cmdline: "/bin/echo\0from-cmdline\0arg2".into(),
            working_dir: "/host/abs/work".into(),
            timeout_ms: 3000,
            ..Default::default()
        };
        let out2 =
            vsock_exec_over_uds(&sock_path, 5123, &cfg_cmdline).expect("cmdline exec succeeds");
        assert!(out2.stdout_truncated);
        assert!(out2.stderr_truncated);

        // Case 3: handshake error -> ConnectFailed
        let e3 = vsock_exec_over_uds_typed(&sock_path, 5123, &cfg).unwrap_err();
        assert!(
            matches!(e3, VsockExecError::ConnectFailed(ref s) if s.contains("handshake rejected")),
            "e3={e3:?}"
        );

        // Case 4: oversized frame -> ProtocolOrExecError
        let e4 = vsock_exec_over_uds_typed(&sock_path, 5123, &cfg).unwrap_err();
        assert!(
            matches!(e4, VsockExecError::ProtocolOrExecError(ref s) if s.contains("invalid guest response frame length")),
            "e4={e4:?}"
        );

        // Case 5: zero frame -> ProtocolOrExecError
        let e5 = vsock_exec_over_uds_typed(&sock_path, 5123, &cfg).unwrap_err();
        assert!(
            matches!(e5, VsockExecError::ProtocolOrExecError(ref s) if s.contains("invalid guest response frame length")),
            "e5={e5:?}"
        );

        // Case 6: malformed JSON -> ProtocolOrExecError
        let e6 = vsock_exec_over_uds_typed(&sock_path, 5123, &cfg).unwrap_err();
        assert!(
            matches!(e6, VsockExecError::ProtocolOrExecError(ref s) if s.contains("JSON decode")),
            "e6={e6:?}"
        );

        // Case 7: guest error -> ProtocolOrExecError
        let e7 = vsock_exec_over_uds_typed(&sock_path, 5123, &cfg).unwrap_err();
        assert!(
            matches!(e7, VsockExecError::ProtocolOrExecError(ref s) if s.contains("EACCES")),
            "e7={e7:?}"
        );

        // Case 8: negative exit_code rejected
        let e8 = vsock_exec_over_uds_typed(&sock_path, 5123, &cfg).unwrap_err();
        assert!(
            matches!(e8, VsockExecError::ProtocolOrExecError(ref s) if s.contains("exit_code")),
            "e8={e8:?}"
        );

        // Case 9: u32-overflowing exit_code rejected
        let e9 = vsock_exec_over_uds_typed(&sock_path, 5123, &cfg).unwrap_err();
        assert!(
            matches!(e9, VsockExecError::ProtocolOrExecError(ref s) if s.contains("exit_code")),
            "e9={e9:?}"
        );

        // Case 10: invalid stdout_b64 rejected
        let e10 = vsock_exec_over_uds_typed(&sock_path, 5123, &cfg).unwrap_err();
        assert!(
            matches!(e10, VsockExecError::ProtocolOrExecError(ref s) if s.contains("stdout_b64")),
            "e10={e10:?}"
        );

        // Case 11: invalid stderr_b64 rejected
        let e11 = vsock_exec_over_uds_typed(&sock_path, 5123, &cfg).unwrap_err();
        assert!(
            matches!(e11, VsockExecError::ProtocolOrExecError(ref s) if s.contains("stderr_b64")),
            "e11={e11:?}"
        );

        srv.join().expect("mock vsock server joined");
        let _ = fs::remove_file(&sock_path);
    }

    #[cfg(unix)]
    #[test]
    fn mock_uds_vsock_retry_retries_connect_but_never_retries_post_send_error() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixListener;
        use std::thread;
        use std::time::{Duration, Instant};

        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;

        let tag_full = uuid::Uuid::new_v4().simple().to_string();
        let tag = &tag_full[..8];
        let sock_path = std::env::temp_dir().join(format!("wl_fc_r_{tag}.sock"));
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind retry mock vsock UDS");

        let srv = thread::spawn(move || {
            // Attempt 1: guest not listening yet (handshake rejected -> ConnectFailed -> SHOULD retry)
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                s.write_all(b"ERR booting\n").unwrap();
                s.flush().unwrap();
            }
            // Attempt 2: guest ready -> succeeds
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                s.write_all(b"OK 1073741900\n").unwrap();
                s.flush().unwrap();
                let mut hdr = [0u8; 4];
                r.read_exact(&mut hdr).unwrap();
                let mut buf = vec![0u8; u32::from_le_bytes(hdr) as usize];
                r.read_exact(&mut buf).unwrap();
                let resp = serde_json::to_vec(&json!({
                    "status": "exec_result",
                    "exit_code": 0,
                    "timed_out": false,
                    "stdout_b64": B64.encode(b"booted-ok"),
                    "stderr_b64": "",
                }))
                .unwrap();
                s.write_all(&(resp.len() as u32).to_le_bytes()).unwrap();
                s.write_all(&resp).unwrap();
                s.flush().unwrap();
            }
            // Attempt 3: guest accepts Exec frame and returns error -> MUST NOT retry!
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                s.write_all(b"OK 1073741901\n").unwrap();
                s.flush().unwrap();
                let mut hdr = [0u8; 4];
                r.read_exact(&mut hdr).unwrap();
                let mut buf = vec![0u8; u32::from_le_bytes(hdr) as usize];
                r.read_exact(&mut buf).unwrap();
                let resp = serde_json::to_vec(&json!({
                    "status": "error",
                    "code": "spawn_failed",
                    "message": "command failed inside guest",
                }))
                .unwrap();
                s.write_all(&(resp.len() as u32).to_le_bytes()).unwrap();
                s.write_all(&resp).unwrap();
                s.flush().unwrap();
            }
        });

        let cfg = SpawnConfig {
            executable: "/bin/echo".into(),
            timeout_ms: 2000,
            ..Default::default()
        };

        // Part A: retries ConnectFailed and succeeds on attempt 2.
        let out = vsock_exec_with_connect_retry(
            &sock_path,
            5123,
            &cfg,
            Instant::now() + Duration::from_secs(2),
            None,
        )
        .expect("should succeed after pre-send retry");
        assert_eq!(out.stdout, b"booted-ok");

        // Part B: post-send guest error MUST fail immediately without retrying until deadline.
        let t0 = Instant::now();
        let err = vsock_exec_with_connect_retry(
            &sock_path,
            5123,
            &cfg,
            Instant::now() + Duration::from_secs(3),
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, VsockExecError::ProtocolOrExecError(ref s) if s.contains("spawn_failed")),
            "err={err:?}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "post-send error must not sleep/retry until deadline"
        );

        srv.join().expect("retry mock server joined");
        let _ = fs::remove_file(&sock_path);
    }

    #[cfg(unix)]
    #[test]
    fn warm_pool_teardown_slot_kills_and_reaps_live_pid_and_removes_socket_dir() {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let dir = std::env::temp_dir().join(format!(
            "wardline_fc_kill_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id();
        let mut slot = WarmVmSlot {
            vm_id: "vm-kill-test".into(),
            socket_dir: dir.clone(),
            pid: Some(pid),
            torn_down: false,
            dirty: false,
        };
        WarmPool::teardown_slot(&mut slot);
        // Process must be both killed AND reaped (not left as a zombie): kill(pid, 0) fails with ESRCH.
        let alive_rc = unsafe { kill(pid as i32, 0) };
        assert_eq!(alive_rc, -1, "expected child PID {pid} to be reaped");
        let _ = child.wait();
        assert!(slot.torn_down);
        assert!(slot.pid.is_none());
        assert!(!dir.exists());
    }

    #[test]
    fn warm_pool_drop_tears_down_remaining_slots_and_verifies_mem_file_hash() {
        let dir = std::env::temp_dir().join(format!(
            "wardline_fc_drop_mem_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        let sock_a = dir.join("slot_a");
        let sock_b = dir.join("slot_b");
        fs::create_dir_all(&sock_a).unwrap();
        fs::create_dir_all(&sock_b).unwrap();

        let snap = dir.join("vm.snap");
        let mem = dir.join("vm.mem");
        fs::write(&snap, b"snap-bytes").unwrap();
        fs::write(&mem, b"mem-bytes").unwrap();
        let snap_hash = sha256_file_hex(&snap).unwrap();
        let mem_hash = sha256_file_hex(&mem).unwrap();

        {
            let mut pool = WarmPool::new(false);
            pool.push_ready(WarmVmSlot {
                vm_id: "vm-a".into(),
                socket_dir: sock_a.clone(),
                pid: None,
                torn_down: false,
                dirty: false,
            });
            pool.push_ready(WarmVmSlot {
                vm_id: "vm-b".into(),
                socket_dir: sock_b.clone(),
                pid: None,
                torn_down: false,
                dirty: false,
            });

            // Bad mem_file digest fails closed before popping any slot.
            let bad_mem =
                pool.claim_or_cleanup_verified(&snap, &snap_hash, Some((&mem, "0000bad")), |_| {
                    Ok(())
                });
            assert!(matches!(
                bad_mem,
                Err(SandboxInitError::ImageVerificationFailed(_))
            ));
            assert_eq!(pool.len(), 2);

            // Valid snapshot + mem_file digest claims slot_b.
            let claimed = pool
                .claim_or_cleanup_verified(&snap, &snap_hash, Some((&mem, &mem_hash)), |_| Ok(()))
                .expect("valid snapshot+mem should claim slot");
            assert_eq!(claimed.vm_id, "vm-b");
            assert_eq!(pool.len(), 1);
            // pool drops here with slot_a still inside -> Drop MUST remove sock_a!
        }

        assert!(
            !sock_a.exists(),
            "WarmPool Drop must tear down remaining slot socket_dir"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn firecracker_work_dir_guard_sets_0700_and_cleans_up_on_drop() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!(
            "wardline_fc_wd_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let created_path;
        {
            let guard =
                create_firecracker_work_dir(&base, "wl-fc-test-guard").expect("create work_dir");
            created_path = guard.work_dir.clone();
            assert!(created_path.is_dir());
            let mode = fs::metadata(&created_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "work_dir must be owner-only 0o700");
        }
        assert!(
            !created_path.exists(),
            "work_dir must be removed when guard drops even if spawn never ran"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn vsock_exec_maps_zero_timeout_truncates_output_and_enforces_handshake_deadline() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixListener;
        use std::thread;
        use std::time::{Duration, Instant};

        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;

        let tag_full = uuid::Uuid::new_v4().simple().to_string();
        let tag = &tag_full[..8];
        let sock_path = std::env::temp_dir().join(format!("wl_fc_cap_{tag}.sock"));
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind mock vsock UDS");

        let srv = thread::spawn(move || {
            // Case 1: timeout_ms == 0 mapped to 30_000, large stdout/stderr truncated to max_output_bytes.
            {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                s.write_all(b"OK 1073742000\n").unwrap();
                s.flush().unwrap();

                let mut hdr = [0u8; 4];
                r.read_exact(&mut hdr).unwrap();
                let mut buf = vec![0u8; u32::from_le_bytes(hdr) as usize];
                r.read_exact(&mut buf).unwrap();
                let req: Value = serde_json::from_slice(&buf).unwrap();
                assert_eq!(req["timeout_ms"], 30_000);

                let resp = serde_json::to_vec(&json!({
                    "status": "exec_result",
                    "exit_code": 0,
                    "timed_out": false,
                    "stdout_truncated": false,
                    "stderr_truncated": false,
                    "stdout_b64": B64.encode(b"0123456789ABCDEF"),
                    "stderr_b64": B64.encode(b"ZYXWVUTSRQPONMLK"),
                }))
                .unwrap();
                s.write_all(&(resp.len() as u32).to_le_bytes()).unwrap();
                s.write_all(&resp).unwrap();
                s.flush().unwrap();
            }

            // Case 2: stalled handshake (never sends OK) must time out at remaining handshake deadline, NOT 32s!
            {
                let (_s, _) = listener.accept().unwrap();
                thread::sleep(Duration::from_millis(400));
            }
        });

        let cfg = SpawnConfig {
            executable: "/bin/echo".into(),
            timeout_ms: 0,
            max_output_bytes: 6,
            ..Default::default()
        };
        let out = vsock_exec_over_uds_typed(&sock_path, 5000, &cfg).expect("vsock exec ok");
        assert_eq!(out.stdout, b"012345");
        assert_eq!(out.stderr, b"ZYXWVU");
        assert!(out.stdout_truncated);
        assert!(out.stderr_truncated);

        let t0 = Instant::now();
        let err = vsock_exec_with_connect_retry(
            &sock_path,
            5000,
            &cfg,
            Instant::now() + Duration::from_millis(150),
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, VsockExecError::ConnectFailed(_)),
            "err={err:?}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "stalled handshake must respect remaining handshake deadline"
        );

        srv.join().expect("mock vsock server joined");
        let _ = fs::remove_file(&sock_path);
    }

    #[test]
    fn guest_exec_request_json_matches_guest_agent_wire_schema_with_null_working_dir() {
        let cfg = SpawnConfig {
            executable: "/usr/bin/env".into(),
            argv: Some(vec!["/usr/bin/env".into(), "-0".into()]),
            working_dir: "/host/abs/workspace".into(),
            env_pairs: vec![
                ("LANG".into(), "C".into()),
                ("PATH".into(), "/bad".into()),
                ("TOKEN".into(), "secret:tok1".into()),
            ],
            timeout_ms: 4200,
            ..Default::default()
        };
        let req = build_guest_exec_request_json(&cfg, 4200);
        let obj = req.as_object().expect("request must be JSON object");
        assert_eq!(obj.len(), 6);
        assert_eq!(obj["op"], "exec");
        assert_eq!(obj["executable"], "/usr/bin/env");
        assert_eq!(obj["args"], json!(["-0"]));
        assert_eq!(obj["working_dir"], Value::Null);
        assert_eq!(obj["env"], json!([["LANG", "C"], ["TOKEN", "secret:tok1"]]));
        assert_eq!(obj["timeout_ms"], 4200);
    }

    #[cfg(unix)]
    #[test]
    fn vsock_exec_rejects_truncated_max_frame_and_fails_fast_when_vmm_child_exits_with_stderr() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixListener;
        use std::process::{Command, Stdio};
        use std::thread;
        use std::time::{Duration, Instant};

        // 1. Truncated 4 MiB response header returns ProtocolOrExecError without allocating 4 MiB.
        let tag_full = uuid::Uuid::new_v4().simple().to_string();
        let tag = &tag_full[..8];
        let sock_path = std::env::temp_dir().join(format!("wl_fc_tr_{tag}.sock"));
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind truncated frame UDS");
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            s.write_all(b"OK 1073742100\n").unwrap();
            s.flush().unwrap();
            let mut hdr = [0u8; 4];
            r.read_exact(&mut hdr).unwrap();
            let mut req_buf = vec![0u8; u32::from_le_bytes(hdr) as usize];
            r.read_exact(&mut req_buf).unwrap();
            let max_len: u32 = 4 * 1024 * 1024;
            s.write_all(&max_len.to_le_bytes()).unwrap();
            s.flush().unwrap();
            // Immediately close connection without sending body bytes.
        });
        let cfg = SpawnConfig {
            executable: "/bin/true".into(),
            timeout_ms: 2000,
            ..Default::default()
        };
        let err = vsock_exec_over_uds_typed(&sock_path, 5000, &cfg).unwrap_err();
        assert!(
            matches!(err, VsockExecError::ProtocolOrExecError(ref s) if s.contains("truncated")),
            "expected truncated error, got {err:?}"
        );
        srv.join().expect("truncated frame server joined");
        let _ = fs::remove_file(&sock_path);

        // 2. Prematurely exiting VMM child causes vsock_exec_with_connect_retry to fail fast
        //    (<1s instead of 5s) and FirecrackerVmGuard captures bounded stderr.
        let work_base = std::env::temp_dir().join(format!(
            "wardline_fc_failfast_{}_{}",
            std::process::id(),
            tag
        ));
        fs::create_dir_all(&work_base).unwrap();
        let mut guard = create_firecracker_work_dir(&work_base, "vm-exit").expect("work_dir");
        let child = Command::new("/bin/sh")
            .args([
                "-c",
                "printf 'KVM_RUN_FAILED: permission denied\\n' 1>&2; exit 23",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn exiting mock firecracker");
        guard.attach_child(child);

        let missing_vsock = guard.work_dir.join("never_created.sock");
        let t0 = Instant::now();
        let fail_err = vsock_exec_with_connect_retry(
            &missing_vsock,
            5000,
            &cfg,
            Instant::now() + Duration::from_secs(5),
            guard.child.as_mut(),
        )
        .unwrap_err();
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "must fail fast when VMM exits prematurely, elapsed={:?}",
            t0.elapsed()
        );
        assert!(
            matches!(
                fail_err,
                VsockExecError::ProtocolOrExecError(ref s) if s.contains("exited prematurely")
            ),
            "unexpected error: {fail_err:?}"
        );
        let captured = guard.captured_stderr(true);
        assert!(
            captured.contains("KVM_RUN_FAILED: permission denied"),
            "captured stderr={captured:?}"
        );
        drop(guard);
        let _ = fs::remove_dir_all(&work_base);
    }
}
