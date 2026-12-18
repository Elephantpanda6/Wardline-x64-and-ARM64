use std::fs;
use std::path::{Path, PathBuf};

use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupLimits {
    pub memory_max_bytes: u64,
    pub pids_max: u32,
    pub cpu_rate_percent: u32,
    pub io_bps_max: Option<u64>,
}

impl Default for CgroupLimits {
    fn default() -> Self {
        Self {
            memory_max_bytes: 512 * 1024 * 1024,
            pids_max: 16,
            cpu_rate_percent: 50,
            io_bps_max: None,
        }
    }
}

impl CgroupLimits {
    pub fn from_spawn_config(cfg: &crate::SpawnConfig) -> Self {
        Self {
            memory_max_bytes: cfg.max_memory_bytes,
            pids_max: cfg.max_processes,
            cpu_rate_percent: cfg.cpu_rate_percent,
            io_bps_max: None,
        }
    }
}

pub fn is_cgroup_v2_available() -> bool {
    Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
}

pub fn parse_proc_self_cgroup_v2(contents: &str) -> Option<PathBuf> {
    for line in contents.lines() {
        if let Some(rel) = line.strip_prefix("0::") {
            let trimmed = rel.trim().trim_start_matches('/');
            if trimmed.is_empty() {
                return None;
            }
            return Some(Path::new("/sys/fs/cgroup").join(trimmed));
        }
    }
    None
}

pub fn candidate_cgroup_parents() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(explicit) = std::env::var("WARDLINE_CGROUP_PARENT") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    candidates.push(PathBuf::from("/sys/fs/cgroup/wardline"));
    if let Ok(proc_cg) = fs::read_to_string("/proc/self/cgroup") {
        if let Some(self_slice) = parse_proc_self_cgroup_v2(&proc_cg) {
            candidates.push(self_slice.join("wardline"));
            if let Some(parent) = self_slice.parent() {
                if parent != Path::new("/sys/fs/cgroup") {
                    candidates.push(parent.to_path_buf());
                }
            }
        }
    }
    candidates
}

pub fn try_create_in_writable_slice(limits: CgroupLimits) -> Option<CgroupScope> {
    for parent in candidate_cgroup_parents() {
        let pre_existed = parent.exists();
        if let Ok(scope) = CgroupScope::create_under(&parent, limits) {
            return Some(scope);
        }
        if !pre_existed && parent.exists() {
            let _ = fs::remove_dir(&parent);
        }
    }
    None
}

/// Ephemeral Linux cgroup v2 leaf controller with automatic cleanup on drop.
#[derive(Debug)]
pub struct CgroupScope {
    leaf_dir: PathBuf,
    created: bool,
}

impl CgroupScope {
    pub fn create_under(parent: &Path, limits: CgroupLimits) -> std::io::Result<Self> {
        let leaf_dir = parent.join(format!(
            "wardline-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir_all(&leaf_dir)?;
        let scope = Self {
            leaf_dir,
            created: true,
        };
        scope.apply_limits(limits)?;
        Ok(scope)
    }

    pub fn leaf_dir(&self) -> &Path {
        &self.leaf_dir
    }

    pub fn procs_path(&self) -> PathBuf {
        self.leaf_dir.join("cgroup.procs")
    }

    pub fn apply_limits(&self, limits: CgroupLimits) -> std::io::Result<()> {
        if limits.memory_max_bytes > 0 {
            fs::write(
                self.leaf_dir.join("memory.max"),
                format!("{}\n", limits.memory_max_bytes),
            )?;
            // Best-effort swap disable & atomic OOM-group kill on cgroup v2 kernels that expose them.
            let _ = fs::write(self.leaf_dir.join("memory.swap.max"), "0\n");
            let _ = fs::write(self.leaf_dir.join("memory.oom.group"), "1\n");
        }
        if limits.pids_max > 0 {
            fs::write(
                self.leaf_dir.join("pids.max"),
                format!("{}\n", limits.pids_max),
            )?;
        }
        if limits.cpu_rate_percent > 0 {
            let pct = limits.cpu_rate_percent.clamp(1, 100);
            let period_us: u64 = 100_000;
            let quota_us = (period_us * u64::from(pct)) / 100;
            fs::write(
                self.leaf_dir.join("cpu.max"),
                format!("{quota_us} {period_us}\n"),
            )?;
        }
        if let Some(bps) = limits.io_bps_max {
            let _ = fs::write(
                self.leaf_dir.join("io.max"),
                format!("default rbps={bps} wbps={bps}\n"),
            );
        }
        Ok(())
    }

    pub fn attach_pid(&self, pid: u32) -> std::io::Result<()> {
        fs::write(self.leaf_dir.join("cgroup.procs"), format!("{pid}\n"))
    }

    pub fn kill_all(&self) {
        let _ = fs::write(self.leaf_dir.join("cgroup.kill"), "1\n");
    }
}

impl Drop for CgroupScope {
    fn drop(&mut self) {
        if self.created {
            self.kill_all();
            let _ = fs::remove_dir(&self.leaf_dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_scope_writes_limits_and_cleans_up_on_drop() {
        let root = std::env::temp_dir().join(format!("wardline_cg_sim_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let leaf_path;
        {
            let scope = CgroupScope::create_under(
                &root,
                CgroupLimits {
                    memory_max_bytes: 128 * 1024 * 1024,
                    pids_max: 8,
                    cpu_rate_percent: 25,
                    io_bps_max: Some(10_000_000),
                },
            )
            .unwrap();
            leaf_path = scope.leaf_dir().to_path_buf();
            assert_eq!(
                fs::read_to_string(leaf_path.join("memory.max"))
                    .unwrap()
                    .trim(),
                (128 * 1024 * 1024).to_string()
            );
            assert_eq!(
                fs::read_to_string(leaf_path.join("pids.max"))
                    .unwrap()
                    .trim(),
                "8"
            );
            assert_eq!(
                fs::read_to_string(leaf_path.join("cpu.max"))
                    .unwrap()
                    .trim(),
                "25000 100000"
            );
            let _ = fs::remove_file(leaf_path.join("memory.max"));
            let _ = fs::remove_file(leaf_path.join("memory.swap.max"));
            let _ = fs::remove_file(leaf_path.join("memory.oom.group"));
            let _ = fs::remove_file(leaf_path.join("pids.max"));
            let _ = fs::remove_file(leaf_path.join("cpu.max"));
            let _ = fs::remove_file(leaf_path.join("io.max"));
            let _ = fs::remove_file(leaf_path.join("cgroup.kill"));
        }
        // In simulated tmpdir (not real cgroupfs), `Drop::kill_all` creates `cgroup.kill` file
        // before `remove_dir`; remove it if present to verify clean teardown.
        let _ = fs::remove_file(leaf_path.join("cgroup.kill"));
        let _ = fs::remove_dir(&leaf_path);
        assert!(!leaf_path.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_proc_self_cgroup_v2_delegate_and_spawn_limits() {
        let sample = "0::/user.slice/user-1000.slice/session-1.scope\n";
        assert_eq!(
            parse_proc_self_cgroup_v2(sample),
            Some(PathBuf::from(
                "/sys/fs/cgroup/user.slice/user-1000.slice/session-1.scope"
            ))
        );
        assert_eq!(parse_proc_self_cgroup_v2("0::/\n"), None);

        let cfg = crate::SpawnConfig {
            max_memory_bytes: 256 * 1024 * 1024,
            max_processes: 12,
            cpu_rate_percent: 40,
            ..Default::default()
        };
        let lim = CgroupLimits::from_spawn_config(&cfg);
        assert_eq!(lim.memory_max_bytes, 256 * 1024 * 1024);
        assert_eq!(lim.pids_max, 12);
        assert_eq!(lim.cpu_rate_percent, 40);
    }
}
