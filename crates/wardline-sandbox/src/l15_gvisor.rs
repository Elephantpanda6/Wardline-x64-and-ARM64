use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use uuid::Uuid;
use wardline_core::IsolationLevel;

use crate::driver::{IsolationBackend, SandboxInitError};
use crate::{EngineStatus, HostCapabilitiesRaw, SpawnConfig, SpawnOutput};

const RUNSC_FIXED_PATHS: &[&str] = &["/usr/bin/runsc", "/usr/local/bin/runsc"];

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

pub fn find_runsc_binary() -> Option<PathBuf> {
    if let Some(p) = RUNSC_FIXED_PATHS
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
            let cand = dir.join("runsc");
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

pub fn probe_runsc_version() -> Option<String> {
    let runsc = find_runsc_binary()?;
    let out = Command::new(runsc).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

pub fn ensure_no_symlinks_under(path: &Path) -> Result<(), SandboxInitError> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(SandboxInitError::InvalidConfig(format!(
                    "symlink rejected in gVisor path '{}'",
                    cur.display()
                )));
            }
        }
    }
    Ok(())
}

/// Builds a hardened OCI 1.0.2 runtime spec for gVisor `runsc` with:
/// - Read-only rootfs + read-only host system bind mounts (`/usr`, `/bin`, `/lib`, `/lib64`)
/// - Explicit `ro_paths` (`rbind,ro,nosuid,nodev`) and `rw_paths` (`rbind,rw,nosuid,nodev`)
/// - Empty Linux capabilities & empty device list
/// - Strict resource limits (`memory`, `pids`, `cpu`) and isolated `network` namespace
pub fn build_oci_config_json(cfg: &SpawnConfig, rootfs_dir: &Path) -> Value {
    let mut args = if let Some(ref argv) = cfg.argv {
        if !argv.is_empty() {
            argv.clone()
        } else {
            vec![cfg.executable.clone()]
        }
    } else {
        let mut a = vec![cfg.executable.clone()];
        if !cfg.cmdline.is_empty() {
            for part in cfg.cmdline.split('\0').filter(|s| !s.is_empty()) {
                if a.len() == 1 && part == cfg.executable {
                    continue;
                }
                a.push(part.to_string());
            }
        }
        a
    };
    if args.is_empty() {
        args.push(cfg.executable.clone());
    }

    let env: Vec<String> = cfg
        .env_pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    let cwd = if cfg.working_dir.is_empty() {
        "/".to_string()
    } else {
        cfg.working_dir.clone()
    };

    let mut mounts = vec![
        json!({ "destination": "/proc", "type": "proc", "source": "proc" }),
        json!({
            "destination": "/dev",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]
        }),
    ];

    for sys_dir in ["/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache"] {
        if Path::new(sys_dir).exists() {
            mounts.push(json!({
                "destination": sys_dir,
                "type": "bind",
                "source": sys_dir,
                "options": ["rbind", "ro", "nosuid", "nodev"]
            }));
        }
    }
    for ro in &cfg.ro_paths {
        if !ro.trim().is_empty() {
            mounts.push(json!({
                "destination": ro,
                "type": "bind",
                "source": ro,
                "options": ["rbind", "ro", "nosuid", "nodev"]
            }));
        }
    }
    for rw in &cfg.rw_paths {
        if !rw.trim().is_empty() {
            mounts.push(json!({
                "destination": rw,
                "type": "bind",
                "source": rw,
                "options": ["rbind", "rw", "nosuid", "nodev"]
            }));
        }
    }

    let mem_limit = cfg.max_memory_bytes.max(16 * 1024 * 1024);
    let pids_limit = cfg.max_processes.max(1);
    let cpu_period: u64 = 100_000;
    let cpu_quota: u64 = (cpu_period * u64::from(cfg.cpu_rate_percent.clamp(1, 100))) / 100;

    json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": { "uid": 0, "gid": 0 },
            "args": args,
            "env": env,
            "cwd": cwd,
            "noNewPrivileges": true,
            "capabilities": {
                "bounding": [],
                "effective": [],
                "inheritable": [],
                "permitted": [],
                "ambient": []
            },
            "rlimits": [
                { "type": "RLIMIT_NOFILE", "hard": 256, "soft": 256 },
                { "type": "RLIMIT_CORE", "hard": 0, "soft": 0 }
            ]
        },
        "root": {
            "path": rootfs_dir.display().to_string(),
            "readonly": true
        },
        "mounts": mounts,
        "linux": {
            "devices": [],
            "resources": {
                "memory": { "limit": mem_limit },
                "pids": { "limit": pids_limit },
                "cpu": { "quota": cpu_quota, "period": cpu_period }
            },
            "namespaces": [
                { "type": "pid" },
                { "type": "ipc" },
                { "type": "uts" },
                { "type": "mount" },
                { "type": "network" }
            ],
            "maskedPaths": [
                "/proc/kcore",
                "/proc/latency_stats",
                "/proc/timer_list",
                "/proc/sched_debug",
                "/sys/firmware"
            ],
            "readonlyPaths": [
                "/proc/bus",
                "/proc/fs",
                "/proc/irq",
                "/proc/sys",
                "/proc/sysrq-trigger"
            ]
        }
    })
}

struct BundleCleanupGuard {
    runsc: PathBuf,
    cid: String,
    bundle: PathBuf,
}

impl Drop for BundleCleanupGuard {
    fn drop(&mut self) {
        let _ = Command::new(&self.runsc)
            .args(["--rootless", "delete", "--force", &self.cid])
            .status();
        let _ = fs::remove_dir_all(&self.bundle);
    }
}

/// Reads up to `cap` bytes from `reader` into a returned `Vec<u8>`, then continues draining
/// any remaining bytes until EOF so the child process never receives `SIGPIPE`/`EPIPE`.
/// Returns `(captured_bytes, truncated)`.
pub fn read_capped_and_drain<R: Read>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    let mut scratch = [0u8; 4096];
    let mut truncated = false;
    loop {
        match reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                let avail = cap.saturating_sub(buf.len());
                let take = avail.min(n);
                if take > 0 {
                    buf.extend_from_slice(&scratch[..take]);
                }
                if n > take {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (buf, truncated)
}

#[derive(Debug, Default)]
pub struct GvisorBackend {
    active_container: Option<String>,
}

impl IsolationBackend for GvisorBackend {
    fn tier(&self) -> IsolationLevel {
        IsolationLevel::L1_5
    }

    fn honors(
        &self,
        required: IsolationLevel,
        caps: &HostCapabilitiesRaw,
    ) -> Result<(), SandboxInitError> {
        if required > IsolationLevel::L1_5 {
            return Err(SandboxInitError::IsolationUnavailable {
                required,
                reason: "gVisor backend only provides L1.5 isolation".into(),
            });
        }
        if caps.os_kind != 2 || !caps.supports_tier(IsolationLevel::L1_5) {
            return Err(SandboxInitError::IsolationUnavailable {
                required,
                reason: "gVisor runsc runtime not available on host".into(),
            });
        }
        Ok(())
    }

    fn execute(&self, cfg: &SpawnConfig) -> Result<SpawnOutput, SandboxInitError> {
        let runsc = find_runsc_binary().ok_or_else(|| SandboxInitError::IsolationUnavailable {
            required: cfg.isolation,
            reason: "runsc binary not found at /usr/bin/runsc, /usr/local/bin/runsc, or in PATH"
                .into(),
        })?;
        let ver = probe_runsc_version().ok_or_else(|| SandboxInitError::IsolationUnavailable {
            required: cfg.isolation,
            reason: "runsc --version probe failed".into(),
        })?;

        let cid = format!("wl-{}", Uuid::new_v4());
        let tmp_base =
            fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        let bundle = tmp_base.join(&cid);
        ensure_no_symlinks_under(&bundle)?;
        let rootfs = bundle.join("rootfs");
        fs::create_dir_all(&rootfs).map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
        for sub in ["proc", "dev", "tmp", "usr", "bin", "lib", "lib64", "etc"] {
            let _ = fs::create_dir_all(rootfs.join(sub));
        }
        let _ = wardline_platform::acl::protect_path_owner_only(&bundle);

        let _cleanup = BundleCleanupGuard {
            runsc: runsc.clone(),
            cid: cid.clone(),
            bundle: bundle.clone(),
        };

        let oci = build_oci_config_json(cfg, &rootfs);
        let oci_bytes = serde_json::to_vec_pretty(&oci)
            .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;
        fs::write(bundle.join("config.json"), oci_bytes)
            .map_err(|e| SandboxInitError::InvalidConfig(e.to_string()))?;

        let mut child = Command::new(&runsc)
            .args([
                "--rootless",
                "--network=none",
                "run",
                "--bundle",
                &bundle.display().to_string(),
                &cid,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| SandboxInitError::IsolationUnavailable {
                required: cfg.isolation,
                reason: format!("failed spawning runsc: {e}"),
            })?;

        let cap = cfg.max_output_bytes.max(4096);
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
                        let _ = Command::new(&runsc)
                            .args(["--rootless", "kill", &cid, "SIGKILL"])
                            .status();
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
            detail: format!("gVisor runsc ({ver}) OCI execution finished"),
            stdout_truncated,
            stderr_truncated,
            effective_degraded: false,
        })
    }

    fn teardown(&mut self) {
        if let (Some(cid), Some(runsc)) = (self.active_container.take(), find_runsc_binary()) {
            let _ = Command::new(runsc)
                .args(["--rootless", "delete", "--force", &cid])
                .status();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oci_config_has_network_ns_masked_proc_empty_caps_resources_and_mounts() {
        let cfg = SpawnConfig {
            executable: "/bin/echo".into(),
            working_dir: "/workspace".into(),
            env_pairs: vec![("PATH".into(), "/usr/bin:/bin".into())],
            ro_paths: vec!["/workspace/ro".into()],
            rw_paths: vec!["/workspace/rw".into()],
            max_memory_bytes: 128 * 1024 * 1024,
            max_processes: 8,
            cpu_rate_percent: 40,
            ..Default::default()
        };
        let spec = build_oci_config_json(&cfg, Path::new("/tmp/rootfs"));
        assert_eq!(spec["ociVersion"], "1.0.2");
        assert_eq!(spec["root"]["readonly"], true);
        assert_eq!(spec["process"]["noNewPrivileges"], true);
        assert_eq!(
            spec["process"]["capabilities"]["bounding"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert_eq!(spec["linux"]["devices"].as_array().unwrap().len(), 0);
        assert_eq!(
            spec["linux"]["resources"]["memory"]["limit"],
            128 * 1024 * 1024
        );
        assert_eq!(spec["linux"]["resources"]["pids"]["limit"], 8);
        assert_eq!(spec["linux"]["resources"]["cpu"]["quota"], 40_000);
        let ns = spec["linux"]["namespaces"].as_array().unwrap();
        assert!(ns.iter().any(|n| n["type"] == "network"));
        let mounts = spec["mounts"].as_array().unwrap();
        assert!(mounts.iter().any(|m| m["destination"] == "/workspace/ro"));
        assert!(mounts.iter().any(|m| m["destination"] == "/workspace/rw"));
    }

    #[test]
    fn read_capped_and_drain_handles_under_exact_over_cap_and_eintr() {
        use std::io::Cursor;

        // Under cap
        let (buf, trunc) = read_capped_and_drain(Cursor::new(b"hello world"), 32);
        assert_eq!(buf, b"hello world");
        assert!(!trunc);

        // Exact cap
        let exact = vec![0x41u8; 4096];
        let (buf, trunc) = read_capped_and_drain(Cursor::new(exact.clone()), 4096);
        assert_eq!(buf, exact);
        assert!(!trunc);

        // Over cap: captures exactly cap bytes, marks truncated=true, and drains all remaining bytes to EOF.
        struct TrackingReader {
            data: Vec<u8>,
            pos: usize,
            eintr_once: bool,
        }
        impl Read for TrackingReader {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                if !self.eintr_once {
                    self.eintr_once = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "simulated EINTR",
                    ));
                }
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let n = out.len().min(self.data.len() - self.pos).min(1024);
                out[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        let payload: Vec<u8> = (0..(32 * 1024)).map(|i| (i % 251) as u8).collect();
        let mut reader = TrackingReader {
            data: payload.clone(),
            pos: 0,
            eintr_once: false,
        };
        let (buf, trunc) = read_capped_and_drain(&mut reader, 4096);
        assert!(trunc);
        assert_eq!(buf.len(), 4096);
        assert_eq!(buf, payload[..4096]);
        // Proves the entire stream was drained to EOF (no broken pipe / SIGPIPE for child).
        assert_eq!(reader.pos, payload.len());
    }
}
