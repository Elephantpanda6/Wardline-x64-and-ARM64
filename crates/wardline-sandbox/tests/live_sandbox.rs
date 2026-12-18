use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::{Arc, Barrier};

use wardline_core::{IsolationLevel, TargetArch};
use wardline_sandbox::{
    engine_identity, harden_current_process_dacl, probe_capabilities, set_owner_only_dacl,
    spawn_isolated, spawn_streaming, EngineStatus, SpawnConfig, WARDLINE_ABI_VERSION,
};

#[cfg(target_os = "linux")]
use wardline_sandbox::{FEAT_LANDLOCK, FEAT_SECCOMP_BPF, FEAT_USERNS};

#[cfg(windows)]
use wardline_sandbox::create_hardened_pipe;

#[cfg(unix)]
mod unix_sys {
    pub const F_GETFD: i32 = 1;
    pub const F_SETFD: i32 = 2;
    pub const WNOHANG: i32 = 1;

    #[cfg(target_os = "linux")]
    pub const RLIMIT_NOFILE: i32 = 7;
    #[cfg(not(target_os = "linux"))]
    pub const RLIMIT_NOFILE: i32 = 8;

    #[repr(C)]
    pub struct RLimit {
        pub cur: u64,
        pub max: u64,
    }

    extern "C" {
        pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        pub fn dup(oldfd: i32) -> i32;
        pub fn dup2(oldfd: i32, newfd: i32) -> i32;
        pub fn pipe(fds: *mut i32) -> i32;
        pub fn write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
        pub fn close(fd: i32) -> i32;
        pub fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        pub fn getrlimit(resource: i32, rlim: *mut RLimit) -> i32;
        pub fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
    }
}

fn run_child_probe(mode: &str) -> i32 {
    match mode {
        "echo_env" => {
            let leak = std::env::var("WARDLINE_PARENT_SECRET").unwrap_or_default();
            let marker = std::env::var("WARDLINE_ALLOWED_VAR").unwrap_or_default();
            println!("leak={leak};marker={marker}");
            if leak.is_empty() && marker == "safe_ok" {
                0
            } else {
                2
            }
        }
        "net_block" => {
            let host_port: u16 = std::env::var("WARDLINE_HOST_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(9);
            let ext_res = TcpStream::connect_timeout(
                &"1.1.1.1:80".parse().unwrap(),
                Duration::from_millis(200),
            );
            let lo_res = TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], host_port)),
                Duration::from_millis(200),
            );
            match (ext_res, lo_res) {
                (Err(e1), Err(e2)) if e1.kind() == ErrorKind::PermissionDenied => {
                    println!(
                        "net_blocked=1 ext_err={} lo_kind={:?}",
                        e1.raw_os_error().unwrap_or(-1),
                        e2.kind()
                    );
                    0
                }
                #[cfg(unix)]
                (Err(e1), Err(e2)) => {
                    println!(
                        "net_blocked=1 ext_kind={:?} ext_err={} lo_kind={:?}",
                        e1.kind(),
                        e1.raw_os_error().unwrap_or(-1),
                        e2.kind()
                    );
                    0
                }
                other => {
                    eprintln!("SECURITY FAILURE inside L1 sandbox: {other:?}");
                    99
                }
            }
        }
        "fs_escape_check" => {
            let denied = std::env::var("WARDLINE_DENIED_FILE").unwrap();
            let allowed = std::env::var("WARDLINE_ALLOWED_DIR").unwrap();
            let read_denied = std::fs::read_to_string(&denied);
            let write_ok = std::fs::write(PathBuf::from(&allowed).join("ok.txt"), b"hello-ac");
            match (read_denied, write_ok) {
                (Err(e), Ok(())) => {
                    println!(
                        "fs_isolated=1 denied_err={}",
                        e.raw_os_error().unwrap_or(-1)
                    );
                    0
                }
                (Ok(_), _) => {
                    eprintln!("SECURITY FAILURE: L1 sandbox read ungranted file!");
                    98
                }
                (Err(e1), Err(e2)) => {
                    eprintln!("unexpected io error: denied={e1} allowed={e2}");
                    97
                }
            }
        }
        "sleep_hang" => {
            println!("child_sleeping");
            std::thread::sleep(Duration::from_secs(10));
            0
        }
        "alloc_oom" => {
            let mut chunks: Vec<Vec<u8>> = Vec::new();
            for _ in 0..128 {
                let mut v = vec![0xA5u8; 1024 * 1024];
                v[0] = 1;
                chunks.push(v);
            }
            0
        }
        "stream_echo" => {
            let stdin = std::io::stdin();
            let mut line = String::new();
            if stdin.lock().read_line(&mut line).is_ok() {
                eprintln!("stream_err_ready");
                println!("echo:{}", line.trim());
                0
            } else {
                3
            }
        }
        "echo_tag" => {
            let leak = std::env::var("WARDLINE_PARENT_SECRET").unwrap_or_default();
            let tag = std::env::var("WARDLINE_TAG").unwrap_or_default();
            println!("tag={tag};leak={leak}");
            if leak.is_empty() && !tag.is_empty() {
                0
            } else {
                4
            }
        }
        "stdin_eof_check" => {
            let mut buf = Vec::new();
            match std::io::stdin().read_to_end(&mut buf) {
                Ok(n) => {
                    println!("stdin_eof=1 bytes={n}");
                    if n == 0 {
                        0
                    } else {
                        94
                    }
                }
                Err(e) => {
                    eprintln!("stdin read error: {e}");
                    94
                }
            }
        }
        "large_stdout" => {
            let chunk = vec![b'A'; 128 * 1024];
            let mut out = std::io::stdout().lock();
            if out.write_all(&chunk).is_ok() && out.flush().is_ok() {
                0
            } else {
                93
            }
        }
        "overcap_stdout" => {
            // Emit 2 MiB (32 x 64 KiB) to verify drain-to-EOF without SIGPIPE or false OOM kill.
            let chunk = vec![b'B'; 64 * 1024];
            let mut out = std::io::stdout().lock();
            for _ in 0..32 {
                if out.write_all(&chunk).is_err() {
                    return 92;
                }
            }
            if out.flush().is_err() {
                return 92;
            }
            0
        }
        #[cfg(unix)]
        "fd_sanitize_check" => {
            let low: i32 = std::env::var("WARDLINE_LEAK_FD_LOW")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(-1);
            let high: Option<i32> = std::env::var("WARDLINE_LEAK_FD_HIGH")
                .ok()
                .and_then(|s| s.parse().ok());
            if low < 3 {
                eprintln!("invalid WARDLINE_LEAK_FD_LOW={low}");
                return 95;
            }
            let low_open = unsafe { unix_sys::fcntl(low, unix_sys::F_GETFD) } >= 0;
            let high_open = high
                .map(|h| unsafe { unix_sys::fcntl(h, unix_sys::F_GETFD) } >= 0)
                .unwrap_or(false);
            if low_open || high_open {
                eprintln!(
                    "SECURITY FAILURE: leaked non-CLOEXEC fd into child (low={low} open={low_open}, high={high:?} open={high_open})"
                );
                95
            } else {
                println!("fd_sanitized=1 low={low} high={high:?}");
                0
            }
        }
        #[cfg(unix)]
        "unix_sock_block" => {
            use std::os::unix::net::UnixStream;
            let sock = std::env::var("WARDLINE_UNIX_SOCK").unwrap_or_default();
            match UnixStream::connect(&sock) {
                Err(e) => {
                    #[cfg(target_os = "linux")]
                    if e.kind() != ErrorKind::PermissionDenied {
                        eprintln!("unexpected AF_UNIX error on Linux (expected EACCES): {e:?}");
                        return 96;
                    }
                    println!(
                        "unix_sock_blocked=1 kind={:?} err={}",
                        e.kind(),
                        e.raw_os_error().unwrap_or(-1)
                    );
                    0
                }
                Ok(_) => {
                    eprintln!("SECURITY FAILURE: AF_UNIX connect succeeded inside L1 sandbox!");
                    96
                }
            }
        }
        other => {
            eprintln!("unknown probe mode {other}");
            42
        }
    }
}

fn test_base_cfg(mode: &str) -> SpawnConfig {
    let exe = std::env::current_exe().unwrap();
    #[cfg(windows)]
    let (cmdline, env_pairs) = (
        format!("\"{}\"", exe.display()),
        vec![
            ("WARDLINE_PROBE_MODE".into(), mode.into()),
            ("SystemRoot".into(), r"C:\Windows".into()),
            ("PATH".into(), r"C:\Windows\System32".into()),
        ],
    );
    #[cfg(unix)]
    let (cmdline, env_pairs) = (
        exe.to_string_lossy().into_owned(),
        vec![
            ("WARDLINE_PROBE_MODE".into(), mode.into()),
            ("PATH".into(), "/usr/bin:/bin".into()),
        ],
    );
    SpawnConfig {
        executable: exe.to_string_lossy().into_owned(),
        cmdline,
        env_pairs,
        timeout_ms: 5_000,
        max_memory_bytes: 256 * 1024 * 1024,
        max_processes: 8,
        cpu_rate_percent: 80,
        ..Default::default()
    }
}

#[cfg(windows)]
fn run_windows_suite() {
    let (arch, abi) = engine_identity();
    assert_eq!(arch, TargetArch::host());
    assert_eq!(abi, WARDLINE_ABI_VERSION);

    let caps = probe_capabilities().expect("probe_capabilities");
    assert_eq!(caps.abi_version, WARDLINE_ABI_VERSION);
    assert_eq!(caps.struct_size, 48);
    assert!(caps.supports_tier(IsolationLevel::L0));
    assert!(caps.supports_tier(IsolationLevel::L1));
    assert_eq!(caps.os_name(), "windows");
    assert_eq!(caps.appcontainer_supported, 1);
    assert_eq!(caps.job_object_iocp_supported, 1);
    println!(
        "[PASS] probe_capabilities os_build={}",
        caps.os_build_number
    );

    std::env::set_var("WARDLINE_PARENT_SECRET", "top_secret_should_not_leak");
    let mut cfg_env = test_base_cfg("echo_env");
    cfg_env.isolation = IsolationLevel::L0;
    cfg_env
        .env_pairs
        .push(("WARDLINE_ALLOWED_VAR".into(), "safe_ok".into()));
    let out_env = spawn_isolated(&cfg_env);
    let stdout_env = String::from_utf8_lossy(&out_env.stdout);
    assert_eq!(out_env.status, EngineStatus::Ok, "env test: {out_env:?}");
    assert_eq!(out_env.exit_code, 0, "stdout={stdout_env}");
    assert!(stdout_env.contains("leak=;marker=safe_ok"), "{stdout_env}");
    println!("[PASS] L0 RestrictedJob env isolation + handle sanitization");

    let host_listener = TcpListener::bind("127.0.0.1:0").expect("bind host listener");
    let host_port = host_listener.local_addr().unwrap().port();
    let mut cfg_net = test_base_cfg("net_block");
    cfg_net.isolation = IsolationLevel::L1;
    cfg_net.container_name = format!("wardline.test.net.{}", std::process::id());
    cfg_net
        .env_pairs
        .push(("WARDLINE_HOST_PORT".into(), host_port.to_string()));
    let out_net = spawn_isolated(&cfg_net);
    drop(host_listener);
    let stdout_net = String::from_utf8_lossy(&out_net.stdout);
    assert_eq!(out_net.status, EngineStatus::Ok, "net test: {out_net:?}");
    assert_eq!(
        out_net.exit_code,
        0,
        "stdout={stdout_net} stderr={}",
        String::from_utf8_lossy(&out_net.stderr)
    );
    assert!(stdout_net.contains("net_blocked=1"), "{stdout_net}");
    println!("[PASS] L1 AppContainer zero-capability kernel network denial: {stdout_net}");

    let sandbox_root = std::env::temp_dir().join(format!("wardline_ac_fs_{}", std::process::id()));
    let secret_dir = sandbox_root.join("outside_secret");
    let work_dir = sandbox_root.join("granted_work");
    let _ = std::fs::remove_dir_all(&sandbox_root);
    std::fs::create_dir_all(&secret_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    let secret_file = secret_dir.join("key.txt");
    std::fs::write(&secret_file, b"TOP_SECRET").unwrap();
    set_owner_only_dacl(secret_dir.to_str().unwrap(), true).unwrap();
    set_owner_only_dacl(secret_file.to_str().unwrap(), false).unwrap();

    let mut cfg_fs = test_base_cfg("fs_escape_check");
    cfg_fs.isolation = IsolationLevel::L1;
    cfg_fs.container_name = format!("wardline.test.fs.{}", std::process::id());
    cfg_fs.rw_paths = vec![work_dir.to_string_lossy().into_owned()];
    cfg_fs.env_pairs.push((
        "WARDLINE_DENIED_FILE".into(),
        secret_file.to_string_lossy().into_owned(),
    ));
    cfg_fs.env_pairs.push((
        "WARDLINE_ALLOWED_DIR".into(),
        work_dir.to_string_lossy().into_owned(),
    ));
    let out_fs = spawn_isolated(&cfg_fs);
    let stdout_fs = String::from_utf8_lossy(&out_fs.stdout);
    assert_eq!(out_fs.status, EngineStatus::Ok, "fs test: {out_fs:?}");
    assert_eq!(
        out_fs.exit_code,
        0,
        "stdout={stdout_fs} stderr={}",
        String::from_utf8_lossy(&out_fs.stderr)
    );
    assert!(stdout_fs.contains("fs_isolated=1"), "{stdout_fs}");
    assert_eq!(std::fs::read(work_dir.join("ok.txt")).unwrap(), b"hello-ac");
    let _ = std::fs::remove_dir_all(&sandbox_root);
    println!("[PASS] L1 AppContainer filesystem isolation: {stdout_fs}");

    let mut cfg_to = test_base_cfg("sleep_hang");
    cfg_to.isolation = IsolationLevel::L0;
    cfg_to.timeout_ms = 300;
    let out_to = spawn_isolated(&cfg_to);
    assert!(out_to.timed_out, "expected timeout kill, got {out_to:?}");
    assert_eq!(out_to.status, EngineStatus::TimeoutKilled);
    println!("[PASS] JobObject IOCP timeout reaper killed hanging child cleanly");

    let mut cfg_oom = test_base_cfg("alloc_oom");
    cfg_oom.isolation = IsolationLevel::L0;
    cfg_oom.max_memory_bytes = 24 * 1024 * 1024;
    let out_oom = spawn_isolated(&cfg_oom);
    assert!(
        out_oom.oom_killed || out_oom.exit_code != 0,
        "expected OOM / non-zero exit under 24 MiB job cap, got {out_oom:?}"
    );
    println!(
        "[PASS] JobObject memory cap enforced: oom_killed={} exit={} peak={} bytes",
        out_oom.oom_killed, out_oom.exit_code, out_oom.peak_memory_bytes
    );

    let pipe_name = format!(r"\\.\pipe\wardline_test_{}", std::process::id());
    let _h1 = create_hardened_pipe(&pipe_name).expect("first pipe succeeds");
    assert!(
        create_hardened_pipe(&pipe_name).is_err(),
        "second pipe instance on same name must be rejected by FILE_FLAG_FIRST_PIPE_INSTANCE"
    );
    harden_current_process_dacl().expect("harden_current_process_dacl succeeds");
    println!("[PASS] FILE_FLAG_FIRST_PIPE_INSTANCE anti-squatting & process DACL hardened");

    let cfg_sys = SpawnConfig {
        executable: r"C:\Windows\System32\whoami.exe".into(),
        cmdline: "\"C:\\Windows\\System32\\whoami.exe\"".into(),
        working_dir: r"C:\Windows\System32".into(),
        env_pairs: vec![
            ("PATH".into(), r"C:\Windows\System32".into()),
            ("SystemRoot".into(), r"C:\Windows".into()),
        ],
        container_name: format!("wardline.test.sys.{}", std::process::id()),
        isolation: IsolationLevel::L1,
        timeout_ms: 5_000,
        max_memory_bytes: 128 * 1024 * 1024,
        max_processes: 8,
        cpu_rate_percent: 80,
        enable_acg: true,
        allow_arm64ec: true,
        ..Default::default()
    };
    let out_sys = spawn_isolated(&cfg_sys);
    let stdout_sys = String::from_utf8_lossy(&out_sys.stdout);
    assert_eq!(out_sys.status, EngineStatus::Ok, "sys test: {out_sys:?}");
    assert_eq!(
        out_sys.exit_code,
        0,
        "stdout={stdout_sys} stderr={}",
        String::from_utf8_lossy(&out_sys.stderr)
    );
    assert!(out_sys.acg_applied);
    assert!(!stdout_sys.trim().is_empty(), "{stdout_sys}");
    println!(
        "[PASS] L1 AppContainer System32 whoami.exe exit=0 (user={}) isolated desktop + ACG",
        stdout_sys.trim()
    );

    let mut cfg_over = test_base_cfg("overcap_stdout");
    cfg_over.isolation = IsolationLevel::L0;
    cfg_over.max_output_bytes = 1024 * 1024;
    let out_over = spawn_isolated(&cfg_over);
    assert_eq!(
        out_over.status,
        EngineStatus::Ok,
        "overcap test: {out_over:?}"
    );
    assert_eq!(out_over.exit_code, 0);
    assert!(!out_over.oom_killed);
    assert_eq!(out_over.stdout.len(), 1024 * 1024);
    assert!(out_over.stdout_truncated, "expected stdout_truncated=true");
    assert!(!out_over.stderr_truncated);
    println!("[PASS] Windows over-cap 2 MiB stdout sets stdout_truncated=true at 1 MiB cap");

    run_streaming_roundtrip_test();
}

fn run_streaming_roundtrip_test() {
    let mut cfg = test_base_cfg("stream_echo");
    cfg.isolation = IsolationLevel::L0;
    let mut child = spawn_streaming(&cfg).expect("spawn_streaming L0 succeeds");
    assert!(child.pid() > 0);
    {
        let mut stdin = child.take_stdin().expect("stdin pipe");
        stdin.write_all(b"ping-wardline-v3\n").unwrap();
        stdin.flush().unwrap();
    }
    let stdout = child.take_stdout().expect("stdout pipe");
    let mut out_reader = BufReader::new(stdout);
    let mut out_line = String::new();
    out_reader.read_line(&mut out_line).unwrap();
    assert_eq!(out_line.trim(), "echo:ping-wardline-v3");

    let mut stderr = child.take_stderr().expect("stderr pipe");
    let mut err_buf = String::new();
    stderr.read_to_string(&mut err_buf).unwrap();
    assert!(err_buf.contains("stream_err_ready"), "stderr={err_buf}");

    let exit = child.poll_exit(3_000);
    assert!(
        exit.exited,
        "streaming child did not exit cleanly: {exit:?}"
    );
    assert_eq!(exit.exit_code, 0);
    assert_eq!(child.terminate(), EngineStatus::Ok);
    println!("[PASS] C-ABI v4 spawn_streaming bidirectional stdin/stdout/stderr + RAII terminate");
}

#[cfg(unix)]
fn run_unix_suite() {
    use std::os::unix::fs::PermissionsExt;

    let (arch, abi) = engine_identity();
    assert_eq!(arch, TargetArch::host());
    assert_eq!(abi, WARDLINE_ABI_VERSION);

    let caps = probe_capabilities().expect("probe_capabilities");
    assert_eq!(caps.abi_version, WARDLINE_ABI_VERSION);
    assert_eq!(caps.struct_size, 48);
    assert!(caps.supports_tier(IsolationLevel::L0));
    assert!(caps.os_kind >= 2);
    assert!(caps.page_size >= 4096);
    assert_eq!(caps.job_object_iocp_supported, 1);
    println!(
        "[PASS] probe_capabilities os={} os_build={} page_size={} l1_supported={}",
        caps.os_name(),
        caps.os_build_number,
        caps.page_size,
        caps.appcontainer_supported
    );

    std::env::set_var("WARDLINE_PARENT_SECRET", "top_secret_should_not_leak");
    let mut cfg_env = test_base_cfg("echo_env");
    cfg_env.isolation = IsolationLevel::L0;
    cfg_env
        .env_pairs
        .push(("WARDLINE_ALLOWED_VAR".into(), "safe_ok".into()));
    let out_env = spawn_isolated(&cfg_env);
    let stdout_env = String::from_utf8_lossy(&out_env.stdout);
    assert_eq!(out_env.status, EngineStatus::Ok, "env test: {out_env:?}");
    assert_eq!(out_env.exit_code, 0, "stdout={stdout_env}");
    assert!(stdout_env.contains("leak=;marker=safe_ok"), "{stdout_env}");
    println!("[PASS] POSIX L0 env isolation");

    let probe_tier = if cfg!(target_os = "linux") && caps.supports_tier(IsolationLevel::L1) {
        IsolationLevel::L1
    } else {
        IsolationLevel::L0
    };

    // Genuine FD sanitization check: open BOTH a low non-CLOEXEC FD and a high (>= 1050) non-CLOEXEC FD.
    {
        use std::os::unix::io::AsRawFd;

        let mut rl = unix_sys::RLimit { cur: 0, max: 0 };
        if unsafe { unix_sys::getrlimit(unix_sys::RLIMIT_NOFILE, &mut rl) } == 0
            && rl.cur <= 1050
            && rl.max > 1050
        {
            let raised = unix_sys::RLimit {
                cur: rl.max.min(2048),
                max: rl.max,
            };
            unsafe {
                unix_sys::setrlimit(unix_sys::RLIMIT_NOFILE, &raised);
            }
        }

        let leak_file = std::fs::File::open("/dev/null").expect("open /dev/null for FD leak test");
        let low_fd = leak_file.as_raw_fd();
        assert_eq!(
            unsafe { unix_sys::fcntl(low_fd, unix_sys::F_SETFD, 0i32) },
            0,
            "clear FD_CLOEXEC on low_fd"
        );
        let high_target: i32 = 1050;
        let high_fd = if unsafe { unix_sys::dup2(low_fd, high_target) } == high_target {
            let _ = unsafe { unix_sys::fcntl(high_target, unix_sys::F_SETFD, 0i32) };
            Some(high_target)
        } else {
            None
        };

        let mut cfg_fd = test_base_cfg("fd_sanitize_check");
        cfg_fd.isolation = probe_tier;
        cfg_fd
            .env_pairs
            .push(("WARDLINE_LEAK_FD_LOW".into(), low_fd.to_string()));
        if let Some(h) = high_fd {
            cfg_fd
                .env_pairs
                .push(("WARDLINE_LEAK_FD_HIGH".into(), h.to_string()));
        }
        let out_fd = spawn_isolated(&cfg_fd);
        if let Some(h) = high_fd {
            unsafe {
                unix_sys::close(h);
            }
        }
        drop(leak_file);

        let stdout_fd = String::from_utf8_lossy(&out_fd.stdout);
        assert_eq!(out_fd.status, EngineStatus::Ok, "fd test: {out_fd:?}");
        assert_eq!(
            out_fd.exit_code,
            0,
            "stdout={stdout_fd} stderr={}",
            String::from_utf8_lossy(&out_fd.stderr)
        );
        assert!(stdout_fd.contains("fd_sanitized=1"), "{stdout_fd}");
        println!(
            "[PASS] POSIX {probe_tier:?} FD sanitization (low_fd={low_fd}, high_fd={high_fd:?}): {}",
            stdout_fd.trim()
        );
    }

    // Isolated stdin is /dev/null (immediate EOF), even when parent fd 0 has a live unread sentinel!
    {
        let mut pfd = [-1i32; 2];
        assert_eq!(
            unsafe { unix_sys::pipe(pfd.as_mut_ptr()) },
            0,
            "pipe() for stdin sentinel"
        );
        let sentinel = b"LEAKED-STDIN-SENTINEL\n";
        let nw = unsafe {
            unix_sys::write(
                pfd[1],
                sentinel.as_ptr() as *const std::ffi::c_void,
                sentinel.len(),
            )
        };
        assert_eq!(nw, sentinel.len() as isize, "write stdin sentinel");
        // Close write end so an accidental leak of fd 0 would deliver sentinel + EOF immediately.
        unsafe {
            unix_sys::close(pfd[1]);
        }

        let saved_stdin = unsafe { unix_sys::dup(0) };
        let dup_rc = unsafe { unix_sys::dup2(pfd[0], 0) };
        unsafe {
            unix_sys::close(pfd[0]);
        }
        assert_eq!(dup_rc, 0, "dup2(pipe_rd, 0) failed");

        let mut cfg_in = test_base_cfg("stdin_eof_check");
        cfg_in.isolation = probe_tier;
        cfg_in.timeout_ms = 2_000;
        let out_in = spawn_isolated(&cfg_in);

        // Always restore parent fd 0 before asserting.
        if saved_stdin >= 0 {
            let restore_rc = unsafe { unix_sys::dup2(saved_stdin, 0) };
            unsafe {
                unix_sys::close(saved_stdin);
            }
            assert_eq!(restore_rc, 0, "restore fd 0 failed");
        } else {
            unsafe {
                unix_sys::close(0);
            }
        }

        let stdout_in = String::from_utf8_lossy(&out_in.stdout);
        assert_eq!(out_in.status, EngineStatus::Ok, "stdin test: {out_in:?}");
        assert_eq!(out_in.exit_code, 0, "stdout={stdout_in}");
        assert!(!out_in.timed_out);
        assert!(stdout_in.contains("stdin_eof=1 bytes=0"), "{stdout_in}");
        println!(
            "[PASS] POSIX {probe_tier:?} isolated stdin is /dev/null (parent fd 0 sentinel NOT leaked)"
        );
    }

    // Large output (128 KiB > 64 KiB pipe buffer) completes without deadlock.
    {
        let mut cfg_big = test_base_cfg("large_stdout");
        cfg_big.isolation = probe_tier;
        cfg_big.max_output_bytes = 256 * 1024;
        cfg_big.timeout_ms = 5_000;
        let out_big = spawn_isolated(&cfg_big);
        assert_eq!(
            out_big.status,
            EngineStatus::Ok,
            "large stdout: {out_big:?}"
        );
        assert_eq!(out_big.exit_code, 0);
        assert!(!out_big.timed_out);
        assert_eq!(out_big.stdout.len(), 128 * 1024);
        assert!(!out_big.stdout_truncated);
        assert!(out_big.stdout.iter().all(|&b| b == b'A'));
        println!("[PASS] POSIX {probe_tier:?} 128 KiB stdout completes without pipe deadlock");
    }

    // Over-cap output (max_output_bytes = 1 MiB, child emits 2 MiB) drains cleanly with exit 0,
    // stdout_truncated == true, and oom_killed == false.
    {
        let mut cfg_over = test_base_cfg("overcap_stdout");
        cfg_over.isolation = probe_tier;
        cfg_over.max_output_bytes = 1024 * 1024;
        cfg_over.timeout_ms = 5_000;
        let out_over = spawn_isolated(&cfg_over);
        assert_eq!(
            out_over.status,
            EngineStatus::Ok,
            "overcap stdout: {out_over:?}"
        );
        assert_eq!(out_over.exit_code, 0);
        assert!(!out_over.timed_out);
        assert!(
            !out_over.oom_killed,
            "overcap drain must not set oom_killed"
        );
        assert_eq!(out_over.stdout.len(), 1024 * 1024);
        assert!(out_over.stdout_truncated, "expected stdout_truncated=true");
        assert!(!out_over.stderr_truncated);
        assert!(out_over.stdout.iter().all(|&b| b == b'B'));
        println!(
            "[PASS] POSIX {probe_tier:?} over-cap 2 MiB stdout drains cleanly at 1 MiB cap (exit=0, oom_killed=false)"
        );
    }

    // Multi-threaded concurrent spawns (4 workers + 2 background allocator-churn threads) without
    // FD bleed, clone3/fork lock deadlock, or heap corruption.
    {
        let stop_churn = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(6));
        let mut churn_handles = Vec::new();
        for cid in 0..2usize {
            let stop = Arc::clone(&stop_churn);
            let b = Arc::clone(&barrier);
            churn_handles.push(std::thread::spawn(move || {
                b.wait();
                let mut counter: usize = cid;
                while !stop.load(Ordering::Relaxed) {
                    let sz = 64 + (counter % 4096);
                    let mut v = Vec::<u8>::with_capacity(sz);
                    v.resize(sz, (counter & 0xFF) as u8);
                    std::hint::black_box(&v);
                    drop(v);
                    counter = counter.wrapping_add(37);
                }
            }));
        }

        let mut handles = Vec::new();
        for tid in 0..4usize {
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                for iter in 0..3usize {
                    let tag = format!("t{tid}_i{iter}");
                    let mut cfg = test_base_cfg("echo_tag");
                    cfg.isolation = probe_tier;
                    cfg.env_pairs.push(("WARDLINE_TAG".into(), tag.clone()));
                    let out = spawn_isolated(&cfg);
                    assert_eq!(
                        out.status,
                        EngineStatus::Ok,
                        "thread {tid} iter {iter}: {out:?}"
                    );
                    assert_eq!(out.exit_code, 0, "thread {tid} iter {iter}");
                    let s = String::from_utf8_lossy(&out.stdout);
                    assert_eq!(
                        s.trim(),
                        format!("tag={tag};leak="),
                        "cross-thread bleed detected in thread {tid} iter {iter}: {s:?}"
                    );
                }
            }));
        }
        let mut worker_panic = None;
        for h in handles {
            if let Err(e) = h.join() {
                worker_panic = Some(e);
            }
        }
        stop_churn.store(true, Ordering::Relaxed);
        for ch in churn_handles {
            ch.join().expect("allocator churn thread panicked");
        }
        if let Some(e) = worker_panic {
            std::panic::resume_unwind(e);
        }
        println!(
            "[PASS] POSIX {probe_tier:?} 4-thread concurrent spawns + 2 allocator-churn threads completed cleanly"
        );
    }

    // Fail-closed pre-exec failure path (nonexistent working_dir) returns non-Ok and leaves zero zombies.
    {
        let mut cfg_fail = test_base_cfg("echo_env");
        cfg_fail.isolation = probe_tier;
        cfg_fail.working_dir = "/nonexistent/wardline/definitely_missing_wd_99999".into();
        let out_fail = spawn_isolated(&cfg_fail);
        assert_ne!(
            out_fail.status,
            EngineStatus::Ok,
            "expected pre-exec failure for nonexistent working_dir, got {out_fail:?}"
        );
        let mut wst: i32 = 0;
        if out_fail.pid > 0 {
            let wr = unsafe { unix_sys::waitpid(out_fail.pid as i32, &mut wst, unix_sys::WNOHANG) };
            assert_eq!(
                wr, -1,
                "pre-exec failed child pid={} was not reaped (zombie detected!)",
                out_fail.pid
            );
        }
        let any_z = unsafe { unix_sys::waitpid(-1, &mut wst, unix_sys::WNOHANG) };
        assert!(
            any_z <= 0,
            "unexpected unreaped zombie child pid={any_z} after spawn_isolated pre-exec failure"
        );

        let stream_err = spawn_streaming(&cfg_fail);
        assert!(
            stream_err.is_err(),
            "expected spawn_streaming pre-exec failure for nonexistent working_dir"
        );
        let any_z_stream = unsafe { unix_sys::waitpid(-1, &mut wst, unix_sys::WNOHANG) };
        assert!(
            any_z_stream <= 0,
            "unexpected unreaped zombie child pid={any_z_stream} after spawn_streaming pre-exec failure"
        );
        println!(
            "[PASS] POSIX {probe_tier:?} pre-exec failure (missing working_dir) failed closed with {:?} and zero zombies",
            out_fail.status
        );
    }

    #[cfg(target_os = "linux")]
    {
        let userns_avail = (caps.feature_flags & FEAT_USERNS) != 0;
        if userns_avail && caps.supports_tier(IsolationLevel::L1) {
            let sh = ["/bin/sh", "/usr/bin/sh"]
                .into_iter()
                .find(|p| std::path::Path::new(p).is_file())
                .expect("/bin/sh exists on Linux");
            let parent_pid = std::process::id();
            let script = format!("echo $$; kill -0 {parent_pid} 2>/dev/null");
            let cfg_pid = SpawnConfig {
                executable: sh.into(),
                cmdline: format!("{sh}\0-c\0{script}"),
                argv: Some(vec![sh.into(), "-c".into(), script]),
                working_dir: "/tmp".into(),
                env_pairs: vec![("PATH".into(), "/usr/bin:/bin".into())],
                isolation: IsolationLevel::L1,
                timeout_ms: 5_000,
                max_memory_bytes: 128 * 1024 * 1024,
                max_processes: 8,
                cpu_rate_percent: 80,
                ..Default::default()
            };
            assert!(
                cfg_pid.require_userns,
                "require_userns must default to true"
            );
            let out_pid = spawn_isolated(&cfg_pid);
            let stdout_pid = String::from_utf8_lossy(&out_pid.stdout);
            assert_eq!(out_pid.status, EngineStatus::Ok, "pidns test: {out_pid:?}");
            assert!(!out_pid.effective_degraded);
            let first_line = stdout_pid.lines().next().unwrap_or("").trim();
            assert_eq!(
                first_line,
                "1",
                "expected child PID 1 inside isolated PID namespace, got stdout={stdout_pid:?} stderr={}",
                String::from_utf8_lossy(&out_pid.stderr)
            );
            assert_ne!(
                out_pid.exit_code, 0,
                "expected kill -0 {parent_pid} to fail inside isolated PID namespace"
            );
            println!(
                "[PASS] Linux L1 PID namespace (child pid=1, kill -0 parent_pid exited {})",
                out_pid.exit_code
            );
        } else {
            let mut cfg_req = test_base_cfg("echo_env");
            cfg_req.isolation = IsolationLevel::L1;
            cfg_req.require_userns = true;
            let out_req = spawn_isolated(&cfg_req);
            assert_eq!(
                out_req.status,
                EngineStatus::IsolationUnavailable,
                "expected fail-closed IsolationUnavailable when userns unavailable: {out_req:?}"
            );
            println!(
                "[PASS] Linux L1 fail-closed IsolationUnavailable when userns unavailable: {}",
                out_req.detail
            );

            if (caps.feature_flags & FEAT_LANDLOCK) != 0
                && (caps.feature_flags & FEAT_SECCOMP_BPF) != 0
            {
                let mut cfg_deg = test_base_cfg("echo_env");
                cfg_deg.isolation = IsolationLevel::L1;
                cfg_deg.require_userns = false;
                cfg_deg
                    .env_pairs
                    .push(("WARDLINE_ALLOWED_VAR".into(), "safe_ok".into()));
                let out_deg = spawn_isolated(&cfg_deg);
                assert_eq!(out_deg.status, EngineStatus::Ok, "degraded L1: {out_deg:?}");
                assert_eq!(out_deg.exit_code, 0);
                assert!(
                    out_deg.effective_degraded,
                    "expected effective_degraded=true when userns unavailable with require_userns=false"
                );
                println!("[PASS] Linux L1 explicit degraded mode (require_userns=false) marks effective_degraded=true");
            }
        }

        // AF_UNIX connect cutoff against a real listening UnixListener inside L1.
        if caps.supports_tier(IsolationLevel::L1)
            || ((caps.feature_flags & FEAT_LANDLOCK) != 0
                && (caps.feature_flags & FEAT_SECCOMP_BPF) != 0)
        {
            use std::os::unix::net::UnixListener;

            let sock_dir = std::env::temp_dir().join(format!("wl_ux_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&sock_dir);
            std::fs::create_dir_all(&sock_dir).expect("create sock_dir");
            let sock_path = sock_dir.join("host.sock");
            let _listener = UnixListener::bind(&sock_path).expect("bind host AF_UNIX listener");

            let mut cfg_ux = test_base_cfg("unix_sock_block");
            cfg_ux.isolation = IsolationLevel::L1;
            cfg_ux.require_userns = userns_avail;
            // Explicitly grant rw_paths on sock_dir so filesystem Landlock allows reaching the path,
            // proving seccomp socket/connect cutoff is what blocks AF_UNIX!
            cfg_ux.rw_paths = vec![sock_dir.to_string_lossy().into_owned()];
            cfg_ux.env_pairs.push((
                "WARDLINE_UNIX_SOCK".into(),
                sock_path.to_string_lossy().into_owned(),
            ));
            let out_ux = spawn_isolated(&cfg_ux);
            drop(_listener);
            let _ = std::fs::remove_dir_all(&sock_dir);

            let stdout_ux = String::from_utf8_lossy(&out_ux.stdout);
            assert_eq!(
                out_ux.status,
                EngineStatus::Ok,
                "unix sock test: {out_ux:?}"
            );
            assert_eq!(
                out_ux.exit_code,
                0,
                "stdout={stdout_ux} stderr={}",
                String::from_utf8_lossy(&out_ux.stderr)
            );
            assert!(stdout_ux.contains("unix_sock_blocked=1"), "{stdout_ux}");
            println!(
                "[PASS] Linux L1 AF_UNIX connect to real UnixListener blocked: {}",
                stdout_ux.trim()
            );
        }
    }

    if caps.supports_tier(IsolationLevel::L1) {
        let host_listener = TcpListener::bind("127.0.0.1:0").expect("bind host listener");
        let host_port = host_listener.local_addr().unwrap().port();
        let mut cfg_net = test_base_cfg("net_block");
        cfg_net.isolation = IsolationLevel::L1;
        cfg_net
            .env_pairs
            .push(("WARDLINE_HOST_PORT".into(), host_port.to_string()));
        let out_net = spawn_isolated(&cfg_net);
        drop(host_listener);
        let stdout_net = String::from_utf8_lossy(&out_net.stdout);
        assert_eq!(out_net.status, EngineStatus::Ok, "net test: {out_net:?}");
        assert_eq!(
            out_net.exit_code,
            0,
            "stdout={stdout_net} stderr={}",
            String::from_utf8_lossy(&out_net.stderr)
        );
        assert!(stdout_net.contains("net_blocked=1"), "{stdout_net}");
        println!(
            "[PASS] POSIX L1 kernel network denial: {}",
            stdout_net.trim()
        );
    } else {
        println!("[SKIP] POSIX L1 kernel network denial (host does not advertise L1)");
    }

    let sandbox_root =
        std::env::temp_dir().join(format!("wardline_unix_fs_{}", std::process::id()));
    let secret_dir = sandbox_root.join("outside_secret");
    let work_dir = sandbox_root.join("granted_work");
    let _ = std::fs::remove_dir_all(&sandbox_root);
    std::fs::create_dir_all(&secret_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    let secret_file = secret_dir.join("key.txt");
    std::fs::write(&secret_file, b"TOP_SECRET").unwrap();
    set_owner_only_dacl(secret_dir.to_str().unwrap(), true).unwrap();
    set_owner_only_dacl(secret_file.to_str().unwrap(), false).unwrap();
    assert_eq!(
        std::fs::metadata(&secret_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&secret_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );

    if cfg!(any(target_os = "linux", target_os = "macos")) && caps.supports_tier(IsolationLevel::L1)
    {
        let mut cfg_fs = test_base_cfg("fs_escape_check");
        cfg_fs.isolation = IsolationLevel::L1;
        cfg_fs.rw_paths = vec![work_dir.to_string_lossy().into_owned()];
        cfg_fs.env_pairs.push((
            "WARDLINE_DENIED_FILE".into(),
            secret_file.to_string_lossy().into_owned(),
        ));
        cfg_fs.env_pairs.push((
            "WARDLINE_ALLOWED_DIR".into(),
            work_dir.to_string_lossy().into_owned(),
        ));
        let out_fs = spawn_isolated(&cfg_fs);
        let stdout_fs = String::from_utf8_lossy(&out_fs.stdout);
        assert_eq!(out_fs.status, EngineStatus::Ok, "fs test: {out_fs:?}");
        assert_eq!(
            out_fs.exit_code,
            0,
            "stdout={stdout_fs} stderr={}",
            String::from_utf8_lossy(&out_fs.stderr)
        );
        assert!(stdout_fs.contains("fs_isolated=1"), "{stdout_fs}");
        assert_eq!(std::fs::read(work_dir.join("ok.txt")).unwrap(), b"hello-ac");
        println!("[PASS] POSIX L1 filesystem isolation: {}", stdout_fs.trim());
    } else if cfg!(any(target_os = "linux", target_os = "macos")) {
        println!("[SKIP] POSIX L1 filesystem isolation (host does not advertise L1)");
    }
    let _ = std::fs::remove_dir_all(&sandbox_root);

    let mut cfg_to = test_base_cfg("sleep_hang");
    cfg_to.isolation = probe_tier;
    cfg_to.timeout_ms = 300;
    let out_to = spawn_isolated(&cfg_to);
    assert!(out_to.timed_out, "expected timeout kill, got {out_to:?}");
    assert_eq!(out_to.status, EngineStatus::TimeoutKilled);
    assert!(!out_to.oom_killed, "timeout kill must not set oom_killed");
    println!(
        "[PASS] POSIX {probe_tier:?} process-group timeout reaper killed hanging child cleanly"
    );

    let mut cfg_oom = test_base_cfg("alloc_oom");
    cfg_oom.isolation = IsolationLevel::L0;
    cfg_oom.max_memory_bytes = 32 * 1024 * 1024;
    let out_oom = spawn_isolated(&cfg_oom);
    assert!(
        out_oom.oom_killed || out_oom.exit_code != 0,
        "expected OOM / non-zero exit under 32 MiB rlimit cap, got {out_oom:?}"
    );
    println!(
        "[PASS] POSIX memory rlimit cap enforced: oom_killed={} exit={} peak={} bytes",
        out_oom.oom_killed, out_oom.exit_code, out_oom.peak_memory_bytes
    );

    harden_current_process_dacl().expect("harden_current_process_dacl succeeds");
    println!("[PASS] POSIX owner-only modes (0600/0700) & dumpable=0 hardened");

    if caps.supports_tier(IsolationLevel::L1) {
        let sys_exe = ["/usr/bin/id", "/bin/echo", "/usr/bin/uname"]
            .into_iter()
            .find(|p| std::path::Path::new(p).is_file())
            .expect("standard Unix system binary exists");
        let cfg_sys = SpawnConfig {
            executable: sys_exe.into(),
            cmdline: sys_exe.into(),
            working_dir: "/tmp".into(),
            env_pairs: vec![("PATH".into(), "/usr/bin:/bin".into())],
            isolation: IsolationLevel::L1,
            timeout_ms: 5_000,
            max_memory_bytes: 128 * 1024 * 1024,
            max_processes: 8,
            cpu_rate_percent: 80,
            ..Default::default()
        };
        let out_sys = spawn_isolated(&cfg_sys);
        let stdout_sys = String::from_utf8_lossy(&out_sys.stdout);
        assert_eq!(out_sys.status, EngineStatus::Ok, "sys test: {out_sys:?}");
        assert_eq!(
            out_sys.exit_code,
            0,
            "stdout={stdout_sys} stderr={}",
            String::from_utf8_lossy(&out_sys.stderr)
        );
        assert!(!stdout_sys.trim().is_empty(), "{stdout_sys}");
        println!(
            "[PASS] POSIX L1 system binary ({sys_exe}) exit=0 output={}",
            stdout_sys.trim()
        );
    } else {
        println!("[SKIP] POSIX L1 system binary (host does not advertise L1)");
    }

    run_streaming_roundtrip_test();
}

fn main() {
    if let Ok(mode) = std::env::var("WARDLINE_PROBE_MODE") {
        std::process::exit(run_child_probe(&mode));
    }

    #[cfg(windows)]
    run_windows_suite();
    #[cfg(unix)]
    run_unix_suite();
}
