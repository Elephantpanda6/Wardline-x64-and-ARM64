const std = @import("std");
const builtin = @import("builtin");

// Wardline zero-dependency static Linux PID 1 init + AF_VSOCK / virtio-console bridge
// for wardline-guest-agent. Compiles cleanly for x86_64-linux-musl and aarch64-linux-musl
// without libc, while keeping pure-Zig unit tests runnable on Windows, macOS, and Linux.

pub const AF_VSOCK: u16 = 40;
pub const SOCK_STREAM_LINUX: u32 = 1;
pub const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;
pub const DEFAULT_VSOCK_PORT: u32 = 5000;
pub const DEFAULT_VIRTIO_CONSOLE_DEVICE: [:0]const u8 = "/dev/vport0p0";
pub const DEFAULT_AGENT_PATH: [:0]const u8 = "/usr/bin/wardline-guest-agent";
pub const DEFAULT_WORKSPACE_PATH: [:0]const u8 = "/workspace";

pub const LINUX_REBOOT_MAGIC1: u32 = 0xfee1dead;
pub const LINUX_REBOOT_MAGIC2: u32 = 672274793;
pub const LINUX_REBOOT_CMD_POWER_OFF: u32 = 0x4321fedc;

/// Linux kernel `struct sockaddr_vm` (<linux/vm_sockets.h>, 16 bytes).
pub const SockAddrVm = extern struct {
    svm_family: u16 = AF_VSOCK,
    svm_reserved1: u16 = 0,
    svm_port: u32 = DEFAULT_VSOCK_PORT,
    svm_cid: u32 = VMADDR_CID_ANY,
    svm_flags: u8 = 0,
    svm_zero: [3]u8 = .{ 0, 0, 0 },

    comptime {
        if (@sizeOf(SockAddrVm) != 16) {
            @compileError("SockAddrVm must be exactly 16 bytes");
        }
        if (@offsetOf(SockAddrVm, "svm_family") != 0 or
            @offsetOf(SockAddrVm, "svm_reserved1") != 2 or
            @offsetOf(SockAddrVm, "svm_port") != 4 or
            @offsetOf(SockAddrVm, "svm_cid") != 8 or
            @offsetOf(SockAddrVm, "svm_flags") != 12 or
            @offsetOf(SockAddrVm, "svm_zero") != 13)
        {
            @compileError("SockAddrVm field offsets do not match Linux ABI");
        }
    }

    pub fn initAnyCid(port: u32) SockAddrVm {
        return .{
            .svm_family = AF_VSOCK,
            .svm_reserved1 = 0,
            .svm_port = port,
            .svm_cid = VMADDR_CID_ANY,
            .svm_flags = 0,
            .svm_zero = .{ 0, 0, 0 },
        };
    }
};

pub const Config = struct {
    vsock_port: u32 = DEFAULT_VSOCK_PORT,
    device_path: ?[:0]const u8 = null,
    agent_path: [:0]const u8 = DEFAULT_AGENT_PATH,
    workspace_path: [:0]const u8 = DEFAULT_WORKSPACE_PATH,
    no_mount: bool = false,
    show_help: bool = false,
};

pub const ParseError = error{
    MissingValue,
    InvalidPort,
    InvalidPath,
    UnknownFlag,
    TooManyArgs,
};

fn validateNonEmptyPath(path: [:0]const u8) ParseError![:0]const u8 {
    if (path.len == 0) return error.InvalidPath;
    if (std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidPath;
    return path;
}

pub fn parseArgs(args: []const [:0]const u8) ParseError!Config {
    var cfg = Config{};
    var idx: usize = 0;
    while (idx < args.len) {
        const arg = args[idx];
        if (std.mem.eql(u8, arg, "--vsock-port")) {
            if (idx + 1 >= args.len) return error.MissingValue;
            const raw = args[idx + 1];
            const port = std.fmt.parseInt(u32, raw, 10) catch return error.InvalidPort;
            if (port == 0) return error.InvalidPort;
            cfg.vsock_port = port;
            idx += 2;
        } else if (std.mem.eql(u8, arg, "--device")) {
            if (idx + 1 >= args.len) return error.MissingValue;
            cfg.device_path = try validateNonEmptyPath(args[idx + 1]);
            idx += 2;
        } else if (std.mem.eql(u8, arg, "--agent")) {
            if (idx + 1 >= args.len) return error.MissingValue;
            cfg.agent_path = try validateNonEmptyPath(args[idx + 1]);
            idx += 2;
        } else if (std.mem.eql(u8, arg, "--workspace")) {
            if (idx + 1 >= args.len) return error.MissingValue;
            cfg.workspace_path = try validateNonEmptyPath(args[idx + 1]);
            idx += 2;
        } else if (std.mem.eql(u8, arg, "--no-mount")) {
            cfg.no_mount = true;
            idx += 1;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            cfg.show_help = true;
            idx += 1;
        } else {
            return error.UnknownFlag;
        }
    }
    return cfg;
}

const linux_runtime = if (builtin.os.tag == .linux) struct {
    const linux = std.os.linux;

    var shutdown_requested: std.atomic.Value(bool) = .init(false);

    fn handleShutdownSignal(_: linux.SIG) callconv(.c) void {
        shutdown_requested.store(true, .release);
    }

    fn handleSigchld(_: linux.SIG) callconv(.c) void {}

    fn writeAllFd(fd: linux.fd_t, data: []const u8) void {
        var off: usize = 0;
        while (off < data.len) {
            const rc = linux.write(fd, data[off..].ptr, data.len - off);
            const signed: isize = @bitCast(rc);
            if (signed < 0) {
                if (linux.errno(rc) == .INTR) continue;
                return;
            }
            if (signed == 0) return;
            off += @intCast(signed);
        }
    }

    fn logStderr(msg: []const u8) void {
        writeAllFd(2, "wardline-guest-init: ");
        writeAllFd(2, msg);
        writeAllFd(2, "\n");
    }

    fn sleepMs(ms: u64) void {
        const ts = linux.timespec{
            .sec = @intCast(ms / 1000),
            .nsec = @intCast((ms % 1000) * 1_000_000),
        };
        _ = linux.nanosleep(&ts, null);
    }

    fn installSignalHandlers() void {
        const ign_act = linux.Sigaction{
            .handler = .{ .handler = linux.SIG.IGN },
            .mask = linux.sigemptyset(),
            .flags = 0,
        };
        _ = linux.sigaction(.PIPE, &ign_act, null);

        const term_act = linux.Sigaction{
            .handler = .{ .handler = handleShutdownSignal },
            .mask = linux.sigemptyset(),
            .flags = 0,
        };
        _ = linux.sigaction(.TERM, &term_act, null);
        _ = linux.sigaction(.INT, &term_act, null);

        const chld_act = linux.Sigaction{
            .handler = .{ .handler = handleSigchld },
            .mask = linux.sigemptyset(),
            .flags = linux.SA.NOCLDSTOP,
        };
        _ = linux.sigaction(.CHLD, &chld_act, null);
    }

    fn resetChildSignals() void {
        const dfl_act = linux.Sigaction{
            .handler = .{ .handler = linux.SIG.DFL },
            .mask = linux.sigemptyset(),
            .flags = 0,
        };
        _ = linux.sigaction(.PIPE, &dfl_act, null);
        _ = linux.sigaction(.TERM, &dfl_act, null);
        _ = linux.sigaction(.INT, &dfl_act, null);
        _ = linux.sigaction(.CHLD, &dfl_act, null);
    }

    fn ensureDir(path: [*:0]const u8, mode: linux.mode_t) void {
        const rc = linux.mkdir(path, mode);
        const e = linux.errno(rc);
        if (e != .SUCCESS and e != .EXIST and e != .ROFS) {
            logStderr("mkdir mountpoint failed (continuing)");
        }
    }

    fn mountIgnoreBusy(
        special: [*:0]const u8,
        target: [*:0]const u8,
        fstype: [*:0]const u8,
        flags: u32,
        data: ?[*:0]const u8,
    ) void {
        const data_addr: usize = if (data) |d| @intFromPtr(d) else 0;
        const rc = linux.mount(special, target, fstype, flags, data_addr);
        const e = linux.errno(rc);
        if (e != .SUCCESS and e != .BUSY and e != .EXIST) {
            logStderr("mount syscall returned error");
        }
    }

    fn mountPid1Filesystems() void {
        ensureDir("/dev", 0o755);
        ensureDir("/proc", 0o555);
        ensureDir("/sys", 0o555);
        ensureDir("/tmp", 0o1777);
        ensureDir("/workspace", 0o755);

        mountIgnoreBusy("devtmpfs", "/dev", "devtmpfs", linux.MS.NOSUID, null);
        mountIgnoreBusy("proc", "/proc", "proc", linux.MS.NOSUID | linux.MS.NODEV | linux.MS.NOEXEC, null);
        mountIgnoreBusy("sysfs", "/sys", "sysfs", linux.MS.NOSUID | linux.MS.NODEV | linux.MS.NOEXEC, null);
        mountIgnoreBusy("tmpfs", "/tmp", "tmpfs", linux.MS.NOSUID | linux.MS.NODEV, "mode=1777,size=64m");
        mountIgnoreBusy("tmpfs", "/workspace", "tmpfs", linux.MS.NOSUID | linux.MS.NODEV, "mode=0755,size=256m");
    }

    fn dup2ClearCloexec(old_fd: linux.fd_t, new_fd: linux.fd_t) bool {
        if (old_fd == new_fd) {
            const rc = linux.fcntl(new_fd, linux.F.SETFD, 0);
            return linux.errno(rc) == .SUCCESS;
        }
        while (true) {
            const rc = linux.dup3(old_fd, new_fd, 0);
            const e = linux.errno(rc);
            if (e == .SUCCESS) return true;
            if (e == .INTR) continue;
            return false;
        }
    }

    fn execGuestAgent(cfg: *const Config, device_opt: ?[:0]const u8) noreturn {
        const minimal_env = [_:null]?[*:0]const u8{
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME=/workspace",
            "TMPDIR=/tmp",
            "TERM=dumb",
        };
        if (device_opt) |dev_path| {
            const argv = [_:null]?[*:0]const u8{
                cfg.agent_path.ptr,
                "--workspace",
                cfg.workspace_path.ptr,
                "--device",
                dev_path.ptr,
            };
            _ = linux.execve(cfg.agent_path.ptr, &argv, &minimal_env);
        } else {
            const argv = [_:null]?[*:0]const u8{
                cfg.agent_path.ptr,
                "--workspace",
                cfg.workspace_path.ptr,
            };
            _ = linux.execve(cfg.agent_path.ptr, &argv, &minimal_env);
        }
        logStderr("execve(wardline-guest-agent) failed");
        linux.exit_group(127);
    }

    fn reapZombies() void {
        var status: i32 = 0;
        while (true) {
            const rc = linux.waitpid(-1, &status, linux.W.NOHANG);
            const signed: isize = @bitCast(rc);
            if (signed <= 0) break;
        }
    }

    fn finishProcess(is_pid1: bool, exit_code: u8) noreturn {
        if (is_pid1) {
            _ = linux.kill(-1, .TERM);
            sleepMs(50);
            _ = linux.kill(-1, .KILL);
            reapZombies();
            linux.sync();
            _ = linux.reboot(.MAGIC1, .MAGIC2, .POWER_OFF, null);
            _ = linux.reboot(.MAGIC1, .MAGIC2, .HALT, null);
            while (true) {
                sleepMs(60_000);
            }
        }
        linux.exit_group(@intCast(exit_code));
    }

    fn openVirtioDevice(path: [*:0]const u8) ?linux.fd_t {
        var flags: linux.O = .{};
        flags.ACCMODE = .RDWR;
        flags.CLOEXEC = true;
        flags.NOCTTY = true;

        var attempt: usize = 0;
        while (attempt < 20 and !shutdown_requested.load(.acquire)) : (attempt += 1) {
            const rc = linux.open(path, flags, 0);
            const signed: isize = @bitCast(rc);
            if (signed >= 0) {
                return @intCast(signed);
            }
            const e = linux.errno(rc);
            if (e == .INTR) continue;
            if (e != .NOENT and e != .NXIO and e != .AGAIN) return null;
            sleepMs(50);
        }
        return null;
    }

    fn serveVirtioConsole(cfg: *const Config, dev_path: [:0]const u8) u8 {
        while (!shutdown_requested.load(.acquire)) {
            reapZombies();
            const dev_fd = openVirtioDevice(dev_path.ptr) orelse {
                if (shutdown_requested.load(.acquire)) return 0;
                logStderr("failed opening virtio-console device");
                return 1;
            };

            const fork_rc = linux.fork();
            const fork_s: isize = @bitCast(fork_rc);
            if (fork_s < 0) {
                _ = linux.close(dev_fd);
                logStderr("fork failed for virtio-console agent");
                sleepMs(100);
                continue;
            }
            if (fork_s == 0) {
                resetChildSignals();
                if (dev_fd > 1) {
                    _ = linux.close(dev_fd);
                }
                execGuestAgent(cfg, dev_path);
            }

            const child_pid: linux.pid_t = @intCast(fork_s);
            _ = linux.close(dev_fd);

            var status: i32 = 0;
            while (!shutdown_requested.load(.acquire)) {
                const wrc = linux.waitpid(child_pid, &status, 0);
                const ws: isize = @bitCast(wrc);
                if (ws < 0) {
                    const e = linux.errno(wrc);
                    if (e == .INTR) {
                        reapZombies();
                        continue;
                    }
                    break;
                }
                break;
            }
            reapZombies();
            if (shutdown_requested.load(.acquire)) {
                _ = linux.kill(child_pid, .TERM);
                sleepMs(50);
                _ = linux.kill(child_pid, .KILL);
                reapZombies();
                return 0;
            }
            sleepMs(50);
        }
        return 0;
    }

    fn serveVsock(cfg: *const Config) u8 {
        const sock_rc = linux.socket(AF_VSOCK, SOCK_STREAM_LINUX | linux.SOCK.CLOEXEC, 0);
        const sock_s: isize = @bitCast(sock_rc);
        if (sock_s < 0) {
            const e = linux.errno(sock_rc);
            if (e == .AFNOSUPPORT or e == .PROTONOSUPPORT) {
                if (openVirtioDevice(DEFAULT_VIRTIO_CONSOLE_DEVICE.ptr)) |probe_fd| {
                    _ = linux.close(probe_fd);
                    return serveVirtioConsole(cfg, DEFAULT_VIRTIO_CONSOLE_DEVICE);
                }
                logStderr("AF_VSOCK unsupported and /dev/vport0p0 unavailable");
                return 1;
            }
            logStderr("socket(AF_VSOCK) failed");
            return 1;
        }
        const listen_fd: linux.fd_t = @intCast(sock_s);
        defer _ = linux.close(listen_fd);

        const addr = SockAddrVm.initAnyCid(cfg.vsock_port);
        const bind_rc = linux.bind(listen_fd, @ptrCast(&addr), @sizeOf(SockAddrVm));
        if (linux.errno(bind_rc) != .SUCCESS) {
            logStderr("bind(AF_VSOCK) failed");
            return 1;
        }

        const listen_rc = linux.listen(listen_fd, 16);
        if (linux.errno(listen_rc) != .SUCCESS) {
            logStderr("listen(AF_VSOCK) failed");
            return 1;
        }

        while (!shutdown_requested.load(.acquire)) {
            reapZombies();
            const acc_rc = linux.accept4(listen_fd, null, null, linux.SOCK.CLOEXEC);
            const acc_s: isize = @bitCast(acc_rc);
            if (acc_s < 0) {
                const e = linux.errno(acc_rc);
                if (e == .INTR or e == .AGAIN or e == .CONNABORTED) continue;
                logStderr("accept4(AF_VSOCK) failed");
                return 1;
            }
            const conn_fd: linux.fd_t = @intCast(acc_s);

            const fork_rc = linux.fork();
            const fork_s: isize = @bitCast(fork_rc);
            if (fork_s < 0) {
                _ = linux.close(conn_fd);
                logStderr("fork failed for vsock connection");
                continue;
            }
            if (fork_s == 0) {
                resetChildSignals();
                if (!dup2ClearCloexec(conn_fd, 0) or !dup2ClearCloexec(conn_fd, 1)) {
                    linux.exit_group(126);
                }
                if (conn_fd > 1) {
                    _ = linux.close(conn_fd);
                }
                if (listen_fd > 1) {
                    _ = linux.close(listen_fd);
                }
                execGuestAgent(cfg, null);
            }

            _ = linux.close(conn_fd);
            reapZombies();
        }
        return 0;
    }

    pub fn run(init: std.process.Init.Minimal) u8 {
        const is_pid1 = linux.getpid() == 1;
        installSignalHandlers();

        var argv_buf: [64][:0]const u8 = undefined;
        var argc: usize = 0;
        var it = std.process.Args.Iterator.init(init.args);
        _ = it.next(); // skip argv[0]
        while (it.next()) |arg| {
            if (argc >= argv_buf.len) {
                logStderr("too many command-line arguments");
                finishProcess(is_pid1, 2);
            }
            argv_buf[argc] = arg;
            argc += 1;
        }

        const cfg = parseArgs(argv_buf[0..argc]) catch {
            logStderr("invalid command-line arguments");
            finishProcess(is_pid1, 2);
        };

        if (cfg.show_help) {
            writeAllFd(
                1,
                "Usage: wardline-guest-init [--vsock-port <port>] [--device <path>] [--agent <path>] [--workspace <path>] [--no-mount]\n",
            );
            finishProcess(is_pid1, 0);
        }

        if (is_pid1 and !cfg.no_mount) {
            mountPid1Filesystems();
        }

        const rc = if (cfg.device_path) |dev|
            serveVirtioConsole(&cfg, dev)
        else
            serveVsock(&cfg);

        finishProcess(is_pid1, rc);
    }
} else struct {
    pub fn run(_: std.process.Init.Minimal) u8 {
        return 1;
    }
};

pub fn main(init: std.process.Init.Minimal) u8 {
    return linux_runtime.run(init);
}

test "SockAddrVm ABI size, field offsets, and AF_VSOCK constants" {
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(SockAddrVm));
    try std.testing.expectEqual(@as(usize, 0), @offsetOf(SockAddrVm, "svm_family"));
    try std.testing.expectEqual(@as(usize, 2), @offsetOf(SockAddrVm, "svm_reserved1"));
    try std.testing.expectEqual(@as(usize, 4), @offsetOf(SockAddrVm, "svm_port"));
    try std.testing.expectEqual(@as(usize, 8), @offsetOf(SockAddrVm, "svm_cid"));
    try std.testing.expectEqual(@as(usize, 12), @offsetOf(SockAddrVm, "svm_flags"));
    try std.testing.expectEqual(@as(usize, 13), @offsetOf(SockAddrVm, "svm_zero"));

    try std.testing.expectEqual(@as(u16, 40), AF_VSOCK);
    try std.testing.expectEqual(@as(u32, 1), SOCK_STREAM_LINUX);
    try std.testing.expectEqual(@as(u32, 0xFFFF_FFFF), VMADDR_CID_ANY);
    try std.testing.expectEqual(@as(u32, 5000), DEFAULT_VSOCK_PORT);
    try std.testing.expectEqual(@as(u32, 0xfee1dead), LINUX_REBOOT_MAGIC1);
    try std.testing.expectEqual(@as(u32, 672274793), LINUX_REBOOT_MAGIC2);
    try std.testing.expectEqual(@as(u32, 0x4321fedc), LINUX_REBOOT_CMD_POWER_OFF);

    const addr = SockAddrVm.initAnyCid(6123);
    try std.testing.expectEqual(@as(u16, 40), addr.svm_family);
    try std.testing.expectEqual(@as(u16, 0), addr.svm_reserved1);
    try std.testing.expectEqual(@as(u32, 6123), addr.svm_port);
    try std.testing.expectEqual(@as(u32, 0xFFFF_FFFF), addr.svm_cid);
    try std.testing.expectEqual(@as(u8, 0), addr.svm_flags);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0 }, &addr.svm_zero);

    if (comptime builtin.os.tag == .linux) {
        try std.testing.expectEqual(@as(u16, std.os.linux.AF.VSOCK), AF_VSOCK);
        try std.testing.expectEqual(@as(u32, std.os.linux.SOCK.STREAM), SOCK_STREAM_LINUX);
        try std.testing.expectEqual(@as(u32, @intFromEnum(std.os.linux.LINUX_REBOOT.MAGIC1.MAGIC1)), LINUX_REBOOT_MAGIC1);
        try std.testing.expectEqual(@as(u32, @intFromEnum(std.os.linux.LINUX_REBOOT.MAGIC2.MAGIC2)), LINUX_REBOOT_MAGIC2);
        try std.testing.expectEqual(@as(u32, @intFromEnum(std.os.linux.LINUX_REBOOT.CMD.POWER_OFF)), LINUX_REBOOT_CMD_POWER_OFF);
    }
}

test "parseArgs defaults, explicit flags, and fail-closed validation" {
    const def = try parseArgs(&.{});
    try std.testing.expectEqual(@as(u32, 5000), def.vsock_port);
    try std.testing.expect(def.device_path == null);
    try std.testing.expectEqualStrings("/usr/bin/wardline-guest-agent", def.agent_path);
    try std.testing.expectEqualStrings("/workspace", def.workspace_path);
    try std.testing.expect(!def.no_mount);
    try std.testing.expect(!def.show_help);

    const custom = try parseArgs(&.{
        "--vsock-port",
        "7777",
        "--device",
        "/dev/vport0p0",
        "--agent",
        "/sbin/agent",
        "--workspace",
        "/tmp/ws",
        "--no-mount",
    });
    try std.testing.expectEqual(@as(u32, 7777), custom.vsock_port);
    try std.testing.expectEqualStrings("/dev/vport0p0", custom.device_path.?);
    try std.testing.expectEqualStrings("/sbin/agent", custom.agent_path);
    try std.testing.expectEqualStrings("/tmp/ws", custom.workspace_path);
    try std.testing.expect(custom.no_mount);

    const help_cfg = try parseArgs(&.{"--help"});
    try std.testing.expect(help_cfg.show_help);

    try std.testing.expectError(error.MissingValue, parseArgs(&.{"--vsock-port"}));
    try std.testing.expectError(error.MissingValue, parseArgs(&.{"--device"}));
    try std.testing.expectError(error.MissingValue, parseArgs(&.{"--agent"}));
    try std.testing.expectError(error.MissingValue, parseArgs(&.{"--workspace"}));
    try std.testing.expectError(error.InvalidPort, parseArgs(&.{ "--vsock-port", "0" }));
    try std.testing.expectError(error.InvalidPort, parseArgs(&.{ "--vsock-port", "abc" }));
    try std.testing.expectError(error.InvalidPath, parseArgs(&.{ "--device", "" }));
    try std.testing.expectError(error.InvalidPath, parseArgs(&.{ "--agent", "" }));
    try std.testing.expectError(error.InvalidPath, parseArgs(&.{ "--workspace", "" }));
    try std.testing.expectError(error.UnknownFlag, parseArgs(&.{"--bogus"}));
}
