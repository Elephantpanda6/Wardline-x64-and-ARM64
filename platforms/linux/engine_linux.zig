const std = @import("std");
const builtin = @import("builtin");
const common = @import("common");
const px = common.posix;
const linux = std.os.linux;
const c = std.c;

const AT_HWCAP: c_ulong = 16;
const AT_HWCAP2: c_ulong = 26;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

const LL_EXEC: u64 = 1 << 0;
const LL_WRITE_FILE: u64 = 1 << 1;
const LL_READ_FILE: u64 = 1 << 2;
const LL_READ_DIR: u64 = 1 << 3;
const LL_REMOVE_DIR: u64 = 1 << 4;
const LL_REMOVE_FILE: u64 = 1 << 5;
const LL_MAKE_CHAR: u64 = 1 << 6;
const LL_MAKE_DIR: u64 = 1 << 7;
const LL_MAKE_REG: u64 = 1 << 8;
const LL_MAKE_SOCK: u64 = 1 << 9;
const LL_MAKE_FIFO: u64 = 1 << 10;
const LL_MAKE_BLOCK: u64 = 1 << 11;
const LL_MAKE_SYM: u64 = 1 << 12;
const LL_REFER: u64 = 1 << 13;
const LL_TRUNCATE: u64 = 1 << 14;
const LL_IOCTL_DEV: u64 = 1 << 15;

const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;

const RulesetAttr = extern struct {
    handled_access_fs: u64,
};

const RulesetAttrV4 = extern struct {
    handled_access_fs: u64,
    handled_access_net: u64,
};

const RulesetAttrV6 = extern struct {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
};

const CloneArgs = extern struct {
    flags: u64 = 0,
    pidfd: u64 = 0,
    child_tid: u64 = 0,
    parent_tid: u64 = 0,
    exit_signal: u64 = 0,
    stack: u64 = 0,
    stack_size: u64 = 0,
    tls: u64 = 0,
    set_tid: u64 = 0,
    set_tid_size: u64 = 0,
    cgroup: u64 = 0,
};

const PathBeneathAttr = extern struct {
    allowed_access: u64 align(1),
    parent_fd: i32 align(1),
};

const SockFilter = extern struct {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
};

const SockFprog = extern struct {
    len: u16,
    filter: [*]const SockFilter,
};

fn bpfStmt(code: u16, k: u32) SockFilter {
    return .{ .code = code, .jt = 0, .jf = 0, .k = k };
}

fn bpfJump(code: u16, k: u32, jt: u8, jf: u8) SockFilter {
    return .{ .code = code, .jt = jt, .jf = jf, .k = k };
}

fn sysNum(comptime s: linux.SYS) u32 {
    return @intCast(@intFromEnum(s));
}

fn parseKernelVersionNumber() u32 {
    var flags: c.O = .{};
    flags.ACCMODE = .RDONLY;
    flags.CLOEXEC = true;
    const fd = c.open("/proc/sys/kernel/osrelease", flags);
    if (fd < 0) return 0;
    defer _ = c.close(fd);

    var buf: [64]u8 = undefined;
    const n = c.read(fd, &buf, buf.len);
    if (n <= 0) return 0;
    const raw = std.mem.trim(u8, buf[0..@intCast(n)], " \r\n\t");
    var it = std.mem.tokenizeAny(u8, raw, ".-+");
    const maj = std.fmt.parseInt(u32, it.next() orelse "0", 10) catch 0;
    const min = std.fmt.parseInt(u32, it.next() orelse "0", 10) catch 0;
    const pat = std.fmt.parseInt(u32, it.next() orelse "0", 10) catch 0;
    return maj * 10000 + min * 100 + pat;
}

fn fileExistsZ(path_z: [*:0]const u8) bool {
    return c.access(path_z, 0) == 0;
}

fn fileExecutableZ(path_z: [*:0]const u8) bool {
    if (c.access(path_z, 1) != 0) return false;
    var sx = std.mem.zeroes(linux.Statx);
    const rc_st = linux.statx(linux.AT.FDCWD, path_z, 0, .{ .TYPE = true }, &sx);
    const s_st: isize = @bitCast(rc_st);
    if (s_st == 0) {
        return (sx.mode & 0o170000) == 0o100000;
    }
    return true;
}

fn fileReadWriteZ(path_z: [*:0]const u8) bool {
    return c.access(path_z, 6) == 0;
}

fn probeBinaryOnPath(name: []const u8) bool {
    var buf: [512]u8 = undefined;
    const fixed_dirs = [_][]const u8{ "/usr/bin", "/usr/local/bin" };
    for (fixed_dirs) |dir| {
        if (std.fmt.bufPrint(buf[0 .. buf.len - 1], "{s}/{s}", .{ dir, name })) |slice| {
            buf[slice.len] = 0;
            if (fileExecutableZ(buf[0..slice.len :0].ptr)) return true;
        } else |_| {}
    }
    if (c.getenv("PATH")) |raw_path| {
        const path_slice = std.mem.span(raw_path);
        var it = std.mem.splitScalar(u8, path_slice, ':');
        while (it.next()) |raw_dir| {
            if (raw_dir.len == 0 or raw_dir[0] != '/') continue;
            const dir = std.mem.trimEnd(u8, raw_dir, "/");
            if (std.fmt.bufPrint(buf[0 .. buf.len - 1], "{s}/{s}", .{ dir, name })) |slice| {
                buf[slice.len] = 0;
                if (fileExecutableZ(buf[0..slice.len :0].ptr)) return true;
            } else |_| {}
        }
    }
    return false;
}

fn probeCgroupV2() u8 {
    return if (fileExistsZ("/sys/fs/cgroup/cgroup.controllers")) 1 else 0;
}

fn probeRunsc() bool {
    return probeBinaryOnPath("runsc");
}

fn probeFirecracker() bool {
    return probeBinaryOnPath("firecracker");
}

fn probeLandlockAbi() c_int {
    const rc = linux.syscall3(.landlock_create_ruleset, 0, 0, LANDLOCK_CREATE_RULESET_VERSION);
    const signed: isize = @bitCast(rc);
    if (signed < 0) return -1;
    return @intCast(signed);
}

var cached_userns_probe = std.atomic.Value(i8).init(-1);
var cached_seccomp_probe = std.atomic.Value(i8).init(-1);

fn cloneNamespaceChildRaw() isize {
    const ns_flags: u64 = linux.CLONE.NEWUSER |
        linux.CLONE.NEWPID |
        linux.CLONE.NEWNET |
        linux.CLONE.NEWIPC |
        linux.CLONE.NEWUTS |
        linux.CLONE.NEWNS;
    const sigchld: u64 = @intFromEnum(linux.SIG.CHLD);
    var args = CloneArgs{
        .flags = ns_flags,
        .exit_signal = sigchld,
    };
    const rc3 = linux.syscall2(.clone3, @intFromPtr(&args), @sizeOf(CloneArgs));
    const s3: isize = @bitCast(rc3);
    if (s3 >= 0) return s3;
    const e3 = linux.errno(rc3);
    if (e3 == .NOSYS or e3 == .PERM) {
        // Fallback for kernels < 5.5 or seccomp profiles blocking clone3 with EPERM.
        // With stack=0, ptid=0, ctid=0, tls=0, SYS_clone argument order is identical across x86_64 and aarch64.
        const legacy_flags: usize = @as(usize, @intCast(ns_flags)) | @as(usize, @intCast(sigchld));
        const rc_legacy = linux.syscall5(.clone, legacy_flags, 0, 0, 0, 0);
        return @bitCast(rc_legacy);
    }
    return s3;
}

fn cloneNamespaceChild() px.SpawnChildResult {
    const s = cloneNamespaceChildRaw();
    if (s < 0) {
        return .{
            .pid = -1,
            .errno_val = @intCast(@min(-s, 4095)),
        };
    }
    return .{
        .pid = @intCast(s),
        .errno_val = 0,
    };
}

fn probeX64CetCpuinfo() u8 {
    var flags: c.O = .{};
    flags.ACCMODE = .RDONLY;
    flags.CLOEXEC = true;
    const fd = c.open("/proc/cpuinfo", flags);
    if (fd < 0) return 0;
    defer _ = c.close(fd);
    var buf: [4096]u8 = undefined;
    const n = c.read(fd, &buf, buf.len);
    if (n <= 0) return 0;
    const txt = buf[0..@intCast(n)];
    if (std.mem.indexOf(u8, txt, "user_shstk") != null or std.mem.indexOf(u8, txt, "shstk") != null) {
        return 1;
    }
    return 0;
}

fn writeProcFile(path: [*:0]const u8, data: []const u8) bool {
    var flags: c.O = .{};
    flags.ACCMODE = .WRONLY;
    flags.CLOEXEC = true;
    const fd = c.open(path, flags);
    if (fd < 0) return false;
    defer _ = c.close(fd);
    var off: usize = 0;
    while (off < data.len) {
        const n = c.write(fd, data[off..].ptr, data.len - off);
        if (n < 0) {
            if (px.lastErrno() == @intFromEnum(c.E.INTR)) continue;
            return false;
        }
        if (n == 0) return false;
        off += @intCast(n);
    }
    return true;
}

fn formatProcPathZ(buf: *[64]u8, comptime fmt: []const u8, args: anytype) ?[*:0]const u8 {
    const slice = std.fmt.bufPrint(buf[0 .. buf.len - 1], fmt, args) catch return null;
    buf[slice.len] = 0;
    return buf[0..slice.len :0].ptr;
}

fn setupChildIdMaps(pid: c.pid_t, uid: u32, gid: u32) bool {
    var path_buf: [64]u8 = undefined;

    const sg_path = formatProcPathZ(&path_buf, "/proc/{d}/setgroups", .{pid}) orelse return false;
    if (!writeProcFile(sg_path, "deny")) return false;

    const uid_path = formatProcPathZ(&path_buf, "/proc/{d}/uid_map", .{pid}) orelse return false;
    var ubuf: [64]u8 = undefined;
    const uline = std.fmt.bufPrint(&ubuf, "{d} {d} 1\n", .{ uid, uid }) catch return false;
    if (!writeProcFile(uid_path, uline)) return false;

    const gid_path = formatProcPathZ(&path_buf, "/proc/{d}/gid_map", .{pid}) orelse return false;
    var gbuf: [64]u8 = undefined;
    const gline = std.fmt.bufPrint(&gbuf, "{d} {d} 1\n", .{ gid, gid }) catch return false;
    if (!writeProcFile(gid_path, gline)) return false;

    return true;
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;

const CapUserHeader = extern struct {
    version: u32,
    pid: i32,
};

const CapUserData = extern struct {
    effective: u32,
    permitted: u32,
    inheritable: u32,
};

fn dropAllCapabilities() px.PreExecResult {
    const PR_CAPBSET_DROP: i32 = @intFromEnum(linux.PR.CAPBSET_DROP);
    const PR_CAP_AMBIENT: i32 = 47;
    const PR_CAP_AMBIENT_CLEAR_ALL: usize = 4;
    _ = linux.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);

    var cap: usize = 0;
    while (cap < 64) : (cap += 1) {
        const rc = linux.prctl(PR_CAPBSET_DROP, cap, 0, 0, 0);
        const s: isize = @bitCast(rc);
        if (s < 0 and linux.errno(rc) == .INVAL) break;
    }

    var hdr = CapUserHeader{
        .version = LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    const zero_data = [2]CapUserData{
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
    };
    const rc_cap = linux.syscall2(.capset, @intFromPtr(&hdr), @intFromPtr(&zero_data));
    const s_cap: isize = @bitCast(rc_cap);
    if (s_cap < 0) {
        return .{
            .status = .appcontainer,
            .errno_val = @intCast(-s_cap),
            .detail = "capset(0) failed dropping capabilities before execve",
        };
    }
    return .{};
}

fn probeNamespaceStackReal() bool {
    const prev = cached_userns_probe.load(.acquire);
    if (prev >= 0) return prev == 1;

    var ready_pipe: [2]c.fd_t = .{ -1, -1 };
    var go_pipe: [2]c.fd_t = .{ -1, -1 };
    if (!px.createCloexecPipe(&ready_pipe)) return false;
    if (!px.createCloexecPipe(&go_pipe)) {
        _ = c.close(ready_pipe[0]);
        _ = c.close(ready_pipe[1]);
        return false;
    }

    const pid_s = cloneNamespaceChildRaw();
    if (pid_s < 0) {
        _ = c.close(ready_pipe[0]);
        _ = c.close(ready_pipe[1]);
        _ = c.close(go_pipe[0]);
        _ = c.close(go_pipe[1]);
        cached_userns_probe.store(0, .release);
        return false;
    }

    if (pid_s == 0) {
        _ = c.close(ready_pipe[0]);
        _ = c.close(go_pipe[1]);
        _ = linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), 1, 0, 0, 0);
        _ = c.close(ready_pipe[1]);
        var b: [1]u8 = .{0};
        while (true) {
            const n = c.read(go_pipe[0], &b, 1);
            if (n < 0 and px.lastErrno() == @intFromEnum(c.E.INTR)) continue;
            break;
        }
        _ = c.close(go_pipe[0]);
        c._exit(0);
    }

    const child_pid: c.pid_t = @intCast(pid_s);
    _ = c.close(ready_pipe[1]);
    _ = c.close(go_pipe[0]);

    var sink: [1]u8 = undefined;
    while (true) {
        const n = c.read(ready_pipe[0], &sink, 1);
        if (n < 0 and px.lastErrno() == @intFromEnum(c.E.INTR)) continue;
        break;
    }
    _ = c.close(ready_pipe[0]);

    const mapped = setupChildIdMaps(child_pid, c.geteuid(), c.getegid());
    if (mapped) {
        const go: [1]u8 = .{'G'};
        _ = c.write(go_pipe[1], &go, 1);
        _ = c.close(go_pipe[1]);
    } else {
        _ = c.close(go_pipe[1]);
        _ = c.kill(child_pid, c.SIG.KILL);
    }

    var wstatus: c_int = 0;
    while (true) {
        const w = c.wait4(child_pid, &wstatus, 0, null);
        if (w < 0 and px.lastErrno() == @intFromEnum(c.E.INTR)) continue;
        break;
    }
    const u_status: u32 = @bitCast(wstatus);
    const ok = mapped and c.W.IFEXITED(u_status) and c.W.EXITSTATUS(u_status) == 0;
    cached_userns_probe.store(if (ok) 1 else 0, .release);
    return ok;
}

fn probeSeccompReal() bool {
    const prev = cached_seccomp_probe.load(.acquire);
    if (prev >= 0) return prev == 1;

    const pid = c.fork();
    if (pid < 0) return false;
    if (pid == 0) {
        const nnp_rc = linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
        if (@as(isize, @bitCast(nnp_rc)) < 0) c._exit(1);

        const allow_filter = [1]SockFilter{
            bpfStmt(0x06, linux.SECCOMP.RET.ALLOW),
        };
        const prog = SockFprog{
            .len = allow_filter.len,
            .filter = &allow_filter,
        };
        const sc_rc = linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, 0, &prog);
        if (@as(isize, @bitCast(sc_rc)) < 0) c._exit(2);
        c._exit(0);
    }

    var wstatus: c_int = 0;
    while (true) {
        const w = c.wait4(pid, &wstatus, 0, null);
        if (w < 0 and px.lastErrno() == @intFromEnum(c.E.INTR)) continue;
        break;
    }
    const u_status: u32 = @bitCast(wstatus);
    const ok = c.W.IFEXITED(u_status) and c.W.EXITSTATUS(u_status) == 0;
    cached_seccomp_probe.store(if (ok) 1 else 0, .release);
    return ok;
}

fn remountRoBind(p: [*:0]const u8) void {
    const MS_RDONLY: usize = 1;
    const MS_NOSUID: usize = 2;
    const MS_NODEV: usize = 4;
    const MS_REMOUNT: usize = 32;
    const MS_BIND: usize = 4096;
    const MS_REC: usize = 16384;
    const p_addr = @intFromPtr(p);
    const bm = linux.syscall5(.mount, p_addr, p_addr, 0, MS_BIND | MS_REC, 0);
    const bm_s: isize = @bitCast(bm);
    if (bm_s == 0) {
        _ = linux.syscall5(
            .mount,
            0,
            p_addr,
            0,
            MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV,
            0,
        );
    }
}

fn applyMountNamespaceRoRemounts(ro_paths: []const [*:0]const u8) void {
    // Defense-in-depth read-only bind remounts inside mount namespace (on top of mandatory Landlock).
    const MS_REC: usize = 16384;
    const MS_PRIVATE: usize = 1 << 18;
    _ = linux.syscall5(.mount, 0, @intFromPtr("/"), 0, MS_REC | MS_PRIVATE, 0);
    const sys_ro_dirs = [_][*:0]const u8{ "/usr", "/bin", "/lib", "/lib64" };
    for (sys_ro_dirs) |p| {
        if (fileExistsZ(p)) {
            remountRoBind(p);
        }
    }
    for (ro_paths) |p| {
        remountRoBind(p);
    }
}

fn addLandlockPathRule(
    rs_fd: c_int,
    path_z: [*:0]const u8,
    dir_access: u64,
    file_access: u64,
    strict: bool,
) px.PreExecResult {
    var open_flags: linux.O = .{};
    open_flags.PATH = true;
    open_flags.CLOEXEC = true;
    const rc_open = linux.open(path_z, open_flags, 0);
    const s_open: isize = @bitCast(rc_open);
    if (s_open < 0) {
        // Non-existent optional system/workspace paths do not grant access anyway.
        return .{};
    }
    const pfd: i32 = @intCast(s_open);
    defer _ = c.close(pfd);

    var sx = std.mem.zeroes(linux.Statx);
    const AT_EMPTY_PATH: u32 = 0x1000;
    const rc_st = linux.statx(pfd, "", AT_EMPTY_PATH, .{ .TYPE = true }, &sx);
    const s_st: isize = @bitCast(rc_st);
    const is_dir = (s_st == 0) and ((sx.mode & 0o170000) == 0o040000);

    const attr = PathBeneathAttr{
        .allowed_access = if (is_dir) dir_access else file_access,
        .parent_fd = pfd,
    };
    if (attr.allowed_access == 0) return .{};
    const rc_add = linux.syscall4(
        .landlock_add_rule,
        @as(usize, @intCast(rs_fd)),
        LANDLOCK_RULE_PATH_BENEATH,
        @intFromPtr(&attr),
        0,
    );
    const s_add: isize = @bitCast(rc_add);
    if (s_add < 0 and strict) {
        return .{
            .status = .appcontainer,
            .errno_val = @intCast(-s_add),
            .detail = "landlock_add_rule failed for authorized workspace path",
        };
    }
    return .{};
}

fn applyLandlock(ctx: *const px.PreExecContext) px.PreExecResult {
    const abi = probeLandlockAbi();
    if (abi < 1) {
        return .{
            .status = .isolation_unavailable,
            .errno_val = 0,
            .detail = "Landlock ABI >= 1 is mandatory for Linux L1 isolation",
        };
    }

    var handled: u64 = LL_EXEC | LL_WRITE_FILE | LL_READ_FILE | LL_READ_DIR | LL_REMOVE_DIR |
        LL_REMOVE_FILE | LL_MAKE_CHAR | LL_MAKE_DIR | LL_MAKE_REG | LL_MAKE_SOCK |
        LL_MAKE_FIFO | LL_MAKE_BLOCK | LL_MAKE_SYM;
    if (abi >= 2) handled |= LL_REFER;
    if (abi >= 3) handled |= LL_TRUNCATE;
    if (abi >= 5) handled |= LL_IOCTL_DEV;

    const rs_fd: c_int = blk: {
        if (abi >= 6) {
            const attr_v6 = RulesetAttrV6{
                .handled_access_fs = handled,
                .handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP,
                .scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL,
            };
            const rc_rs = linux.syscall3(.landlock_create_ruleset, @intFromPtr(&attr_v6), @sizeOf(RulesetAttrV6), 0);
            const s_rs: isize = @bitCast(rc_rs);
            if (s_rs < 0) {
                return .{
                    .status = .appcontainer,
                    .errno_val = @intCast(-s_rs),
                    .detail = "landlock_create_ruleset(v6+) failed",
                };
            }
            break :blk @intCast(s_rs);
        } else if (abi >= 4) {
            const attr_v4 = RulesetAttrV4{
                .handled_access_fs = handled,
                .handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP,
            };
            const rc_rs = linux.syscall3(.landlock_create_ruleset, @intFromPtr(&attr_v4), @sizeOf(RulesetAttrV4), 0);
            const s_rs: isize = @bitCast(rc_rs);
            if (s_rs < 0) {
                return .{
                    .status = .appcontainer,
                    .errno_val = @intCast(-s_rs),
                    .detail = "landlock_create_ruleset(v4+) failed",
                };
            }
            break :blk @intCast(s_rs);
        } else {
            const attr = RulesetAttr{ .handled_access_fs = handled };
            const rc_rs = linux.syscall3(.landlock_create_ruleset, @intFromPtr(&attr), @sizeOf(RulesetAttr), 0);
            const s_rs: isize = @bitCast(rc_rs);
            if (s_rs < 0) {
                return .{
                    .status = .appcontainer,
                    .errno_val = @intCast(-s_rs),
                    .detail = "landlock_create_ruleset failed",
                };
            }
            break :blk @intCast(s_rs);
        }
    };
    defer _ = c.close(rs_fd);

    const ro_dir = (LL_READ_FILE | LL_READ_DIR | LL_EXEC) & handled;
    const ro_file = (LL_READ_FILE | LL_EXEC) & handled;
    const rw_dir = handled & ~LL_IOCTL_DEV;
    const rw_file = (LL_READ_FILE | LL_WRITE_FILE | LL_EXEC | LL_TRUNCATE) & handled;

    const sys_ro_paths = [_][*:0]const u8{
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/lib32",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/nsswitch.conf",
        "/etc/passwd",
        "/etc/group",
        "/etc/localtime",
        "/proc/self",
        "/dev/urandom",
        "/dev/zero",
    };
    for (sys_ro_paths) |sp| {
        _ = addLandlockPathRule(rs_fd, sp, ro_dir, ro_file, false);
    }
    _ = addLandlockPathRule(rs_fd, "/dev/null", ro_dir, rw_file, false);
    const exe_ll = addLandlockPathRule(rs_fd, ctx.exe_path_z, ro_dir, ro_file, true);
    if (exe_ll.status != .ok) return exe_ll;
    for (ctx.ro_paths) |p| {
        const r = addLandlockPathRule(rs_fd, p, ro_dir, ro_file, true);
        if (r.status != .ok) return r;
    }
    for (ctx.rw_paths) |p| {
        const r = addLandlockPathRule(rs_fd, p, rw_dir, rw_file, true);
        if (r.status != .ok) return r;
    }

    const rc_rest = linux.syscall2(.landlock_restrict_self, @as(usize, @intCast(rs_fd)), 0);
    const s_rest: isize = @bitCast(rc_rest);
    if (s_rest < 0) {
        return .{
            .status = .appcontainer,
            .errno_val = @intCast(-s_rest),
            .detail = "landlock_restrict_self failed",
        };
    }
    return .{};
}

const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const CANDIDATE_DENIED_SYSCALL_NAMES = [_][]const u8{
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "mount",
    "umount2",
    "kexec_load",
    "init_module",
    "finit_module",
    "bpf",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "keyctl",
    "add_key",
    "request_key",
    "userfaultfd",
    "perf_event_open",
    "chroot",
    "pivot_root",
    "unshare",
    "setns",
    "open_tree",
    "move_mount",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "mount_setattr",
    "kexec_file_load",
    "delete_module",
    "reboot",
    "swapon",
    "swapoff",
    "settimeofday",
    "clock_settime",
    "clock_adjtime",
    "acct",
    "syslog",
    "quotactl",
    "name_to_handle_at",
    "open_by_handle_at",
    "personality",
    "move_pages",
    "mbind",
    "set_mempolicy",
    "migrate_pages",
    "uselib",
    "vm86",
    "vm86old",
    "modify_ldt",
};

const CANDIDATE_DENIED_SOCKET_SYSCALL_NAMES = [_][]const u8{
    "socket",
    "socketpair",
    "connect",
    "bind",
    "listen",
    "accept",
    "accept4",
};

fn collectSyscalls(comptime SysEnum: type, comptime names: []const []const u8) []const u32 {
    return comptime blk: {
        @setEvalBranchQuota(10000);
        var list: []const u32 = &.{};
        for (names) |name| {
            if (@hasField(SysEnum, name)) {
                list = list ++ &[_]u32{@intCast(@intFromEnum(@field(SysEnum, name)))};
            }
        }
        break :blk list;
    };
}

const CLONE_NS_FLAGS: u32 = linux.CLONE.NEWUSER |
    linux.CLONE.NEWNS |
    linux.CLONE.NEWNET |
    linux.CLONE.NEWPID |
    linux.CLONE.NEWIPC |
    linux.CLONE.NEWUTS |
    linux.CLONE.NEWCGROUP;

const SECCOMP_ARG0_LO_OFFSET: u32 = @offsetOf(linux.SECCOMP.data, "arg0") +
    if (builtin.cpu.arch.endian() == .big) @as(u32, 4) else @as(u32, 0);

fn seccompFilterLenFor(comptime SysEnum: type) usize {
    return comptime blk: {
        const eperm_nrs = collectSyscalls(SysEnum, &CANDIDATE_DENIED_SYSCALL_NAMES);
        const eacces_nrs = collectSyscalls(SysEnum, &CANDIDATE_DENIED_SOCKET_SYSCALL_NAMES);
        const clone3_insns: usize = if (@hasField(SysEnum, "clone3")) 1 else 0;
        const clone_insns: usize = if (@hasField(SysEnum, "clone")) 3 else 0;
        break :blk 5 + eperm_nrs.len + eacces_nrs.len + clone3_insns + clone_insns + 5;
    };
}

pub fn buildSeccompFilterFor(comptime SysEnum: type, arch_const: u32) [seccompFilterLenFor(SysEnum)]SockFilter {
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JGE: u16 = 0x30;
    const BPF_JSET: u16 = 0x40;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const off_arch: u32 = @offsetOf(linux.SECCOMP.data, "arch");
    const off_nr: u32 = @offsetOf(linux.SECCOMP.data, "nr");

    const ret_kill: u32 = linux.SECCOMP.RET.KILL_PROCESS;
    const ret_allow: u32 = linux.SECCOMP.RET.ALLOW;
    const ret_eacces: u32 = linux.SECCOMP.RET.ERRNO | 13;
    const ret_eperm: u32 = linux.SECCOMP.RET.ERRNO | 1;
    const ret_enosys: u32 = linux.SECCOMP.RET.ERRNO | 38;

    const eperm_nrs = comptime collectSyscalls(SysEnum, &CANDIDATE_DENIED_SYSCALL_NAMES);
    const eacces_nrs = comptime collectSyscalls(SysEnum, &CANDIDATE_DENIED_SOCKET_SYSCALL_NAMES);
    const has_clone3 = comptime @hasField(SysEnum, "clone3");
    const has_clone = comptime @hasField(SysEnum, "clone");
    const n = eperm_nrs.len;
    const m = eacces_nrs.len;
    const clone3_start = 5 + n + m;
    const clone_start = clone3_start + (if (has_clone3) @as(usize, 1) else 0);
    const ret_base = clone_start + (if (has_clone) @as(usize, 3) else 0);
    const allow_idx = ret_base + 0;
    const eperm_idx = ret_base + 1;
    const eacces_idx = ret_base + 2;
    const enosys_idx = ret_base + 3;
    const kill_idx = ret_base + 4;

    var f: [seccompFilterLenFor(SysEnum)]SockFilter = undefined;
    f[0] = bpfStmt(BPF_LD | BPF_W | BPF_ABS, off_arch);
    f[1] = bpfJump(BPF_JMP | BPF_JEQ | BPF_K, arch_const, 1, 0);
    f[2] = bpfStmt(BPF_RET | BPF_K, ret_kill);
    f[3] = bpfStmt(BPF_LD | BPF_W | BPF_ABS, off_nr);
    // Reject x32 ABI syscalls (nr >= 0x40000000) and out-of-range numbers on all architectures.
    f[4] = bpfJump(
        BPF_JMP | BPF_JGE | BPF_K,
        X32_SYSCALL_BIT,
        @intCast(kill_idx - 5),
        0,
    );

    for (eperm_nrs, 0..) |nr, k| {
        const idx = 5 + k;
        f[idx] = bpfJump(
            BPF_JMP | BPF_JEQ | BPF_K,
            nr,
            @intCast(eperm_idx - (idx + 1)),
            0,
        );
    }

    for (eacces_nrs, 0..) |nr, j| {
        const idx = 5 + n + j;
        f[idx] = bpfJump(
            BPF_JMP | BPF_JEQ | BPF_K,
            nr,
            @intCast(eacces_idx - (idx + 1)),
            0,
        );
    }

    // Deny clone3 with ENOSYS so glibc/musl threads cleanly fall back to clone(2).
    if (comptime has_clone3) {
        const clone3_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "clone3")));
        f[clone3_start] = bpfJump(
            BPF_JMP | BPF_JEQ | BPF_K,
            clone3_nr,
            @intCast(enosys_idx - (clone3_start + 1)),
            0,
        );
    }

    // Inspect clone(flags, ...) arg0 (low 32 bits): deny namespace creation flags with EPERM
    // while allowing ordinary thread/fork clones.
    if (comptime has_clone) {
        const clone_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "clone")));
        f[clone_start + 0] = bpfJump(BPF_JMP | BPF_JEQ | BPF_K, clone_nr, 0, 2);
        f[clone_start + 1] = bpfStmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_ARG0_LO_OFFSET);
        f[clone_start + 2] = bpfJump(
            BPF_JMP | BPF_JSET | BPF_K,
            CLONE_NS_FLAGS,
            @intCast(eperm_idx - (clone_start + 3)),
            0,
        );
    }

    f[allow_idx] = bpfStmt(BPF_RET | BPF_K, ret_allow);
    f[eperm_idx] = bpfStmt(BPF_RET | BPF_K, ret_eperm);
    f[eacces_idx] = bpfStmt(BPF_RET | BPF_K, ret_eacces);
    f[enosys_idx] = bpfStmt(BPF_RET | BPF_K, ret_enosys);
    f[kill_idx] = bpfStmt(BPF_RET | BPF_K, ret_kill);
    return f;
}

pub fn buildSeccompFilter(arch_const: u32) [seccompFilterLenFor(linux.SYS)]SockFilter {
    return buildSeccompFilterFor(linux.SYS, arch_const);
}

fn evalBpfFilterForTest(filter: []const SockFilter, arch: u32, nr: u32, arg0: u32) u32 {
    const off_arch: u32 = @offsetOf(linux.SECCOMP.data, "arch");
    const off_nr: u32 = @offsetOf(linux.SECCOMP.data, "nr");
    var acc: u32 = 0;
    var pc: usize = 0;
    while (pc < filter.len) {
        const insn = filter[pc];
        switch (insn.code) {
            0x20 => { // BPF_LD | BPF_W | BPF_ABS
                acc = if (insn.k == off_arch) arch else if (insn.k == off_nr) nr else if (insn.k == SECCOMP_ARG0_LO_OFFSET) arg0 else 0;
                pc += 1;
            },
            0x15 => { // BPF_JMP | BPF_JEQ | BPF_K
                const delta: usize = if (acc == insn.k) insn.jt else insn.jf;
                pc += 1 + delta;
            },
            0x35 => { // BPF_JMP | BPF_JGE | BPF_K
                const delta: usize = if (acc >= insn.k) insn.jt else insn.jf;
                pc += 1 + delta;
            },
            0x45 => { // BPF_JMP | BPF_JSET | BPF_K
                const delta: usize = if ((acc & insn.k) != 0) insn.jt else insn.jf;
                pc += 1 + delta;
            },
            0x06 => return insn.k, // BPF_RET | BPF_K
            else => unreachable,
        }
    }
    unreachable;
}

fn applySeccomp() px.PreExecResult {
    const arch_const: u32 = if (builtin.cpu.arch == .aarch64)
        0xC000_00B7
    else
        0xC000_003E;

    const filter = buildSeccompFilter(arch_const);
    const prog = SockFprog{
        .len = filter.len,
        .filter = &filter,
    };
    const rc = linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, 0, &prog);
    const s: isize = @bitCast(rc);
    if (s < 0) {
        return .{
            .status = .appcontainer,
            .errno_val = @intCast(-s),
            .detail = "seccomp(SET_MODE_FILTER) failed",
        };
    }
    return .{};
}

fn linuxPreExec(
    ctx: *const px.PreExecContext,
    _: [*:null]const ?[*:0]const u8,
    _: [*:null]const ?[*:0]const u8,
) px.PreExecResult {
    const PR_SET_DUMPABLE: usize = 4;
    const PR_SET_NO_NEW_PRIVS: usize = 38;
    _ = linux.prctl(@intCast(PR_SET_DUMPABLE), 0, 0, 0, 0);

    if (ctx.isolation_level == @intFromEnum(common.WlIsolationLevel.l0_restricted_job)) {
        const rc_nnp = linux.prctl(@intCast(PR_SET_NO_NEW_PRIVS), 1, 0, 0, 0);
        const s_nnp: isize = @bitCast(rc_nnp);
        if (s_nnp < 0) {
            return .{
                .status = .token_restriction,
                .errno_val = @intCast(-s_nnp),
                .detail = "PR_SET_NO_NEW_PRIVS failed",
            };
        }
        return .{};
    }

    // L1: User+PID+Net+IPC+UTS+Mount namespaces were created via clone3/clone (and mapped by parent)
    // when ctx.in_userns is true. Apply mount-namespace RO bind remounts, then NO_NEW_PRIVS + Landlock + Seccomp.
    if (ctx.in_userns) {
        applyMountNamespaceRoRemounts(ctx.ro_paths);
    } else if (ctx.require_userns) {
        return .{
            .status = .isolation_unavailable,
            .errno_val = 1,
            .detail = "Linux L1 requires user+PID namespaces (require_userns=1) which are unavailable on this host",
        };
    }

    const rc_nnp = linux.prctl(@intCast(PR_SET_NO_NEW_PRIVS), 1, 0, 0, 0);
    const s_nnp: isize = @bitCast(rc_nnp);
    if (s_nnp < 0) {
        return .{
            .status = .appcontainer,
            .errno_val = @intCast(-s_nnp),
            .detail = "PR_SET_NO_NEW_PRIVS failed",
        };
    }

    const ll_res = applyLandlock(ctx);
    if (ll_res.status != .ok) return ll_res;

    if (ctx.parent_uid == 0 or c.geteuid() == 0 or ctx.in_userns) {
        const cap_res = dropAllCapabilities();
        if (cap_res.status != .ok) return cap_res;
    }

    const sc_res = applySeccomp();
    if (sc_res.status != .ok) return sc_res;

    return .{};
}

export fn wl_engine_abi_version() callconv(.c) u32 {
    return common.abi_version;
}

export fn wl_engine_arch() callconv(.c) u32 {
    return if (builtin.cpu.arch == .aarch64)
        @intFromEnum(common.WlArch.arm64)
    else
        @intFromEnum(common.WlArch.x64);
}

export fn wl_classify_pe(bytes_ptr: ?[*]const u8, bytes_len: usize) callconv(.c) u32 {
    const ptr = bytes_ptr orelse return @intFromEnum(common.WlPeClass.unknown);
    return @intFromEnum(common.classifyBinaryBytes(ptr[0..bytes_len]).arch);
}

export fn wl_probe_capabilities(out_caps: ?*common.WlHostCapabilities) callconv(.c) u32 {
    const caps = common.validateCapsPtr(out_caps) orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    const psize = px.pageSize();
    const kvm_ok: u8 = if (fileReadWriteZ("/dev/kvm")) 1 else 0;
    const ll_abi = probeLandlockAbi();
    const seccomp_ok = probeSeccompReal();
    const userns_ok = probeNamespaceStackReal();
    const cgroup_ok = probeCgroupV2();
    const runsc_ok = probeRunsc();
    const fc_ok = probeFirecracker();

    var pac_bti: u8 = 0;
    var cet: u8 = 0;
    var ext_flags: u8 = 0;

    if (builtin.cpu.arch == .aarch64) {
        const hwcap = c.getauxval(AT_HWCAP);
        const hwcap2 = c.getauxval(AT_HWCAP2);
        const pac_on = (hwcap & ((@as(c_ulong, 1) << 30) | (@as(c_ulong, 1) << 31))) != 0;
        const sve_on = (hwcap & (@as(c_ulong, 1) << 22)) != 0;
        const bti_on = (hwcap2 & (@as(c_ulong, 1) << 17)) != 0;
        const mte_on = (hwcap2 & (@as(c_ulong, 1) << 18)) != 0;
        const sve2_on = (hwcap2 & (@as(c_ulong, 1) << 1)) != 0;
        if (pac_on) ext_flags |= common.WL_ARM64_FEAT_PAC;
        if (bti_on) ext_flags |= common.WL_ARM64_FEAT_BTI;
        if (mte_on) ext_flags |= common.WL_ARM64_FEAT_MTE;
        if (sve_on) ext_flags |= common.WL_ARM64_FEAT_SVE;
        if (sve2_on) ext_flags |= common.WL_ARM64_FEAT_SVE2;
        if (psize > 4096) ext_flags |= common.WL_ARM64_FEAT_LARGE_PAGES;
        if (pac_on or bti_on) pac_bti = 1;
    } else {
        cet = probeX64CetCpuinfo();
    }

    const l1_ok = (ll_abi >= 1) and seccomp_ok and userns_ok;
    var tier_mask: u32 = common.WL_TIER_BIT_L0;
    if (l1_ok) tier_mask |= common.WL_TIER_BIT_L1;
    if (runsc_ok) tier_mask |= common.WL_TIER_BIT_L1_5;
    if (kvm_ok != 0 and fc_ok) tier_mask |= common.WL_TIER_BIT_L2;

    var feat: u64 = 0;
    if (ll_abi >= 1) feat |= common.WL_FEAT_LANDLOCK;
    if (seccomp_ok) feat |= common.WL_FEAT_SECCOMP_BPF;
    if (userns_ok) feat |= common.WL_FEAT_USERNS;
    if (cgroup_ok != 0) feat |= common.WL_FEAT_CGROUP_V2;
    if (runsc_ok) feat |= common.WL_FEAT_GVISOR_RUNSC;
    if (fc_ok) feat |= common.WL_FEAT_FIRECRACKER;
    if (kvm_ok != 0) feat |= common.WL_FEAT_KVM;

    caps.* = .{
        .struct_size = @sizeOf(common.WlHostCapabilities),
        .abi_version = common.abi_version,
        .arch = wl_engine_arch(),
        .os_build_number = parseKernelVersionNumber(),
        .page_size = psize,
        .tier_support_mask = tier_mask,
        .feature_flags = feat,
        .is_wow64_emulated = 0,
        .cet_shadow_stack_supported = cet,
        .pac_bti_available = pac_bti,
        .hyperv_hcs_available = if (kvm_ok != 0 and fc_ok) 1 else 0,
        .appcontainer_supported = if (l1_ok) 1 else 0,
        .job_object_iocp_supported = 1,
        .os_kind = @intFromEnum(common.WlOsKind.linux),
        .arm64_ext_flags = ext_flags,
        .landlock_abi = if (ll_abi > 0) @intCast(@min(ll_abi, 255)) else 0,
        .cgroup_v2_available = cgroup_ok,
        .reserved = @splat(0),
    };
    return @intFromEnum(common.WlStatusCode.ok);
}

pub fn evaluateLinuxSpawnPolicy(
    bin: common.WlBinaryInfo,
    host_arch: common.WlArch,
    allow_emulated_x64: bool,
) struct { status: common.WlStatusCode, emulation: bool, detail: []const u8 } {
    if (bin.format != .elf) {
        return .{ .status = .pe_disallowed_arch, .emulation = false, .detail = "non-ELF image rejected on Linux" };
    }
    return switch (host_arch) {
        .arm64 => switch (bin.arch) {
            .arm64 => .{ .status = .ok, .emulation = false, .detail = "native AArch64 ELF verified" },
            .amd64 => if (allow_emulated_x64)
                .{ .status = .ok, .emulation = true, .detail = "x86_64 ELF allowed under Linux emulation" }
            else
                .{ .status = .prism_blocked, .emulation = true, .detail = "x86_64 ELF blocked by default on linux-arm64" },
            else => .{ .status = .pe_disallowed_arch, .emulation = false, .detail = "unsupported ELF machine on linux-arm64" },
        },
        .x64 => switch (bin.arch) {
            .amd64 => .{ .status = .ok, .emulation = false, .detail = "native x86_64 ELF verified" },
            else => .{ .status = .pe_disallowed_arch, .emulation = false, .detail = "linux-x64 engine only permits native x86_64 ELF images" },
        },
        .unknown => .{ .status = .not_supported_arch, .emulation = false, .detail = "unknown host arch" },
    };
}

const linux_spawn_ops = px.PosixSpawnOps{
    .probe_userns_fn = probeNamespaceStackReal,
    .clone_userns_fn = cloneNamespaceChild,
    .parent_setup_fn = setupChildIdMaps,
};

export fn wl_spawn_isolated(
    req_opt: ?*const common.WlSpawnRequest,
    io_opt: ?*common.WlIoBuffers,
    res_opt: ?*common.WlSpawnResult,
) callconv(.c) u32 {
    const req = req_opt orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    const io = io_opt orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    const res = res_opt orelse return @intFromEnum(common.WlStatusCode.invalid_arg);

    if (!common.validateSpawnReq(req, io, res)) {
        return res.status_code;
    }
    if (req.isolation_level == @intFromEnum(common.WlIsolationLevel.l1_5_hardened)) {
        res.* = std.mem.zeroes(common.WlSpawnResult);
        res.struct_size = @sizeOf(common.WlSpawnResult);
        common.writeDetail(io, res, "Linux L1.5 hardened isolation requires gVisor (runsc) backend");
        res.status_code = @intFromEnum(common.WlStatusCode.isolation_unavailable);
        return res.status_code;
    }

    const exe_slice = if (req.executable_utf8) |p| p[0..req.executable_len] else "";
    const bin_info = px.inspectExecutableOnDisk(exe_slice);
    const host_arch: common.WlArch = if (builtin.cpu.arch == .aarch64) .arm64 else .x64;
    const eval = evaluateLinuxSpawnPolicy(bin_info, host_arch, req.allow_prism_x64 != 0);
    if (eval.status != .ok) {
        res.* = std.mem.zeroes(common.WlSpawnResult);
        res.struct_size = @sizeOf(common.WlSpawnResult);
        res.emulation_detected = if (eval.emulation) 1 else 0;
        common.writeDetail(io, res, eval.detail);
        res.status_code = @intFromEnum(eval.status);
        return res.status_code;
    }

    return px.executePosixIsolatedWithOps(req, io, res, linuxPreExec, eval.emulation, null, &linux_spawn_ops);
}

export fn wl_spawn_streaming(
    req_opt: ?*const common.WlSpawnRequest,
    out_handle_opt: ?*common.WlStreamHandle,
    detail_ptr: ?[*]u8,
    detail_cap: usize,
    out_detail_len: ?*usize,
) callconv(.c) u32 {
    const req = req_opt orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    const out_handle = out_handle_opt orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    if (!common.validateStreamReq(req, out_handle, detail_ptr, detail_cap, out_detail_len)) {
        return out_handle.status_code;
    }
    if (req.isolation_level == @intFromEnum(common.WlIsolationLevel.l1_5_hardened)) {
        out_handle.* = std.mem.zeroes(common.WlStreamHandle);
        out_handle.struct_size = @sizeOf(common.WlStreamHandle);
        out_handle.status_code = @intFromEnum(common.WlStatusCode.isolation_unavailable);
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, "Linux L1.5 hardened isolation requires gVisor (runsc) backend");
        return out_handle.status_code;
    }

    const exe_slice = if (req.executable_utf8) |p| p[0..req.executable_len] else "";
    const bin_info = px.inspectExecutableOnDisk(exe_slice);
    const host_arch: common.WlArch = if (builtin.cpu.arch == .aarch64) .arm64 else .x64;
    const eval = evaluateLinuxSpawnPolicy(bin_info, host_arch, req.allow_prism_x64 != 0);
    if (eval.status != .ok) {
        out_handle.* = std.mem.zeroes(common.WlStreamHandle);
        out_handle.struct_size = @sizeOf(common.WlStreamHandle);
        out_handle.status_code = @intFromEnum(eval.status);
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, eval.detail);
        return out_handle.status_code;
    }

    return px.executePosixStreamingWithOps(
        req,
        out_handle,
        detail_ptr,
        detail_cap,
        out_detail_len,
        linuxPreExec,
        eval.emulation,
        null,
        &linux_spawn_ops,
    );
}

export fn wl_stream_poll_or_wait(
    handle_opt: ?*const common.WlStreamHandle,
    wait_ms: u32,
    out_exit_opt: ?*common.WlStreamExit,
) callconv(.c) u32 {
    const handle = handle_opt orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    const out_exit = out_exit_opt orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    return px.pollOrWaitPosixStream(handle, wait_ms, out_exit);
}

export fn wl_stream_terminate(handle_opt: ?*common.WlStreamHandle) callconv(.c) u32 {
    const handle = handle_opt orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    return px.terminatePosixStream(handle);
}

export fn wl_create_hardened_pipe(
    _: ?[*]const u8,
    _: usize,
    _: ?*usize,
    out_win32_err: ?*u32,
) callconv(.c) u32 {
    if (out_win32_err) |e| e.* = 0;
    return @intFromEnum(common.WlStatusCode.not_supported_arch);
}

export fn wl_set_owner_only_dacl_utf8(
    path_utf8: ?[*]const u8,
    path_len: usize,
    is_dir: u8,
    out_win32_err: ?*u32,
) callconv(.c) u32 {
    const ptr = path_utf8 orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    const e = out_win32_err orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    return px.setOwnerOnlyMode(ptr[0..path_len], is_dir != 0, e);
}

export fn wl_harden_current_process_dacl(out_win32_err: ?*u32) callconv(.c) u32 {
    const e = out_win32_err orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    return px.hardenProcessCommon(e);
}

fn sweepSeccompArchTest(comptime SysEnum: type, arch_const: u32, foreign_arch: u32) !void {
    const f = buildSeccompFilterFor(SysEnum, arch_const);
    const eperm_nrs = comptime collectSyscalls(SysEnum, &CANDIDATE_DENIED_SYSCALL_NAMES);
    const eacces_nrs = comptime collectSyscalls(SysEnum, &CANDIDATE_DENIED_SOCKET_SYSCALL_NAMES);

    const read_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "read")));
    const write_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "write")));
    const exit_group_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "exit_group")));
    const execve_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "execve")));
    const socket_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "socket")));
    const socketpair_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "socketpair")));
    const connect_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "connect")));
    const bind_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "bind")));
    const listen_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "listen")));
    const accept_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "accept")));
    const accept4_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "accept4")));
    const ptrace_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "ptrace")));
    const mount_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "mount")));
    const uring_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "io_uring_setup")));
    const bpf_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "bpf")));
    const clone_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "clone")));
    const clone3_nr: u32 = @intCast(@intFromEnum(@field(SysEnum, "clone3")));

    // Foreign arch and x32 ABI syscalls MUST be killed immediately.
    try std.testing.expectEqual(linux.SECCOMP.RET.KILL_PROCESS, evalBpfFilterForTest(&f, 0xDEAD_BEEF, read_nr, 0));
    try std.testing.expectEqual(linux.SECCOMP.RET.KILL_PROCESS, evalBpfFilterForTest(&f, foreign_arch, read_nr, 0));
    try std.testing.expectEqual(linux.SECCOMP.RET.KILL_PROCESS, evalBpfFilterForTest(&f, arch_const, X32_SYSCALL_BIT | read_nr, 0));
    try std.testing.expectEqual(linux.SECCOMP.RET.KILL_PROCESS, evalBpfFilterForTest(&f, arch_const, X32_SYSCALL_BIT | ptrace_nr, 0));
    try std.testing.expectEqual(linux.SECCOMP.RET.KILL_PROCESS, evalBpfFilterForTest(&f, arch_const, X32_SYSCALL_BIT | socket_nr, 1));

    // Baseline allowed syscalls.
    try std.testing.expectEqual(linux.SECCOMP.RET.ALLOW, evalBpfFilterForTest(&f, arch_const, read_nr, 0));
    try std.testing.expectEqual(linux.SECCOMP.RET.ALLOW, evalBpfFilterForTest(&f, arch_const, write_nr, 0));
    try std.testing.expectEqual(linux.SECCOMP.RET.ALLOW, evalBpfFilterForTest(&f, arch_const, exit_group_nr, 0));
    try std.testing.expectEqual(linux.SECCOMP.RET.ALLOW, evalBpfFilterForTest(&f, arch_const, execve_nr, 0));

    // S1A-H4: clone3 must fail with ENOSYS (so libc falls back to clone), while clone permits
    // ordinary thread/fork flags and denies all namespace creation flags with EPERM.
    try std.testing.expectEqual(linux.SECCOMP.RET.ERRNO | 38, evalBpfFilterForTest(&f, arch_const, clone3_nr, 0));
    try std.testing.expectEqual(linux.SECCOMP.RET.ALLOW, evalBpfFilterForTest(&f, arch_const, clone_nr, 17)); // SIGCHLD
    const thread_flags: u32 = linux.CLONE.VM | linux.CLONE.FS | linux.CLONE.FILES | linux.CLONE.SIGHAND | linux.CLONE.THREAD;
    try std.testing.expectEqual(linux.SECCOMP.RET.ALLOW, evalBpfFilterForTest(&f, arch_const, clone_nr, thread_flags));
    const ns_flags = [_]u32{
        linux.CLONE.NEWUSER,
        linux.CLONE.NEWNS,
        linux.CLONE.NEWNET,
        linux.CLONE.NEWPID,
        linux.CLONE.NEWIPC,
        linux.CLONE.NEWUTS,
        linux.CLONE.NEWCGROUP,
    };
    for (ns_flags) |nf| {
        try std.testing.expectEqual(linux.SECCOMP.RET.ERRNO | 1, evalBpfFilterForTest(&f, arch_const, clone_nr, nf));
        try std.testing.expectEqual(linux.SECCOMP.RET.ERRNO | 1, evalBpfFilterForTest(&f, arch_const, clone_nr, thread_flags | nf));
    }

    // All socket syscalls (including AF_UNIX=1) denied unconditionally with EACCES.
    const sock_list = [_]u32{ socket_nr, socketpair_nr, connect_nr, bind_nr, listen_nr, accept_nr, accept4_nr };
    for (sock_list) |snr| {
        try std.testing.expectEqual(linux.SECCOMP.RET.ERRNO | 13, evalBpfFilterForTest(&f, arch_const, snr, 1));
        try std.testing.expectEqual(linux.SECCOMP.RET.ERRNO | 13, evalBpfFilterForTest(&f, arch_const, snr, 2));
        try std.testing.expectEqual(linux.SECCOMP.RET.ERRNO | 13, evalBpfFilterForTest(&f, arch_const, snr, 10));
    }

    // Key dangerous syscalls denied with EPERM.
    for ([_]u32{ ptrace_nr, mount_nr, uring_nr, bpf_nr }) |dnr| {
        try std.testing.expectEqual(linux.SECCOMP.RET.ERRNO | 1, evalBpfFilterForTest(&f, arch_const, dnr, 0));
    }

    // Exhaustive sweep over syscall numbers 0..512.
    var nr: u32 = 0;
    while (nr < 512) : (nr += 1) {
        var expected: u32 = linux.SECCOMP.RET.ALLOW;
        if (nr == clone3_nr) {
            expected = linux.SECCOMP.RET.ERRNO | 38;
        }
        if (expected == linux.SECCOMP.RET.ALLOW) {
            for (eperm_nrs) |d| {
                if (d == nr) {
                    expected = linux.SECCOMP.RET.ERRNO | 1;
                    break;
                }
            }
        }
        if (expected == linux.SECCOMP.RET.ALLOW) {
            for (eacces_nrs) |s| {
                if (s == nr) {
                    expected = linux.SECCOMP.RET.ERRNO | 13;
                    break;
                }
            }
        }
        try std.testing.expectEqual(expected, evalBpfFilterForTest(&f, arch_const, nr, 1));
    }
}

test "seccomp-bpf filter sweeps 0..512 on x86_64 and aarch64 and struct sizes match Linux UAPI" {
    try sweepSeccompArchTest(linux.syscalls.X64, 0xC000_003E, 0xC000_00B7);
    try sweepSeccompArchTest(linux.syscalls.Arm64, 0xC000_00B7, 0xC000_003E);

    const native_arch: u32 = if (builtin.cpu.arch == .aarch64) 0xC000_00B7 else 0xC000_003E;
    const f_native = buildSeccompFilter(native_arch);
    try std.testing.expectEqual(linux.SECCOMP.RET.ERRNO | 13, evalBpfFilterForTest(&f_native, native_arch, sysNum(.socket), 1));
    try std.testing.expectEqual(linux.SECCOMP.RET.ALLOW, evalBpfFilterForTest(&f_native, native_arch, sysNum(.read), 0));
    try std.testing.expectEqual(linux.SECCOMP.RET.ERRNO | 38, evalBpfFilterForTest(&f_native, native_arch, sysNum(.clone3), 0));
    try std.testing.expectEqual(linux.SECCOMP.RET.ERRNO | 1, evalBpfFilterForTest(&f_native, native_arch, sysNum(.clone), linux.CLONE.NEWUSER));

    try std.testing.expectEqual(@as(usize, 8), @sizeOf(RulesetAttr));
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(RulesetAttrV4));
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(RulesetAttrV6));
    try std.testing.expectEqual(@as(usize, 88), @sizeOf(CloneArgs));
    try std.testing.expectEqual(@as(usize, 8), @sizeOf(CapUserHeader));
    try std.testing.expectEqual(@as(usize, 12), @sizeOf(CapUserData));
}

test "Linux engine fails closed on direct L1.5 hardened requests (S1A-H4)" {
    var req = std.mem.zeroes(common.WlSpawnRequest);
    req.struct_size = @sizeOf(common.WlSpawnRequest);
    req.abi_version = common.abi_version;
    req.isolation_level = @intFromEnum(common.WlIsolationLevel.l1_5_hardened);

    var detail_buf: [128]u8 = @splat(0);
    var io = common.WlIoBuffers{
        .stdout_ptr = null,
        .stdout_cap = 0,
        .stderr_ptr = null,
        .stderr_cap = 0,
        .detail_ptr = &detail_buf,
        .detail_cap = detail_buf.len,
    };
    var res = std.mem.zeroes(common.WlSpawnResult);
    const st_iso = wl_spawn_isolated(&req, &io, &res);
    try std.testing.expectEqual(@intFromEnum(common.WlStatusCode.isolation_unavailable), st_iso);
    try std.testing.expectEqual(@intFromEnum(common.WlStatusCode.isolation_unavailable), res.status_code);

    var stream_h = std.mem.zeroes(common.WlStreamHandle);
    var detail_len: usize = 0;
    const st_stream = wl_spawn_streaming(&req, &stream_h, &detail_buf, detail_buf.len, &detail_len);
    try std.testing.expectEqual(@intFromEnum(common.WlStatusCode.isolation_unavailable), st_stream);
    try std.testing.expectEqual(@intFromEnum(common.WlStatusCode.isolation_unavailable), stream_h.status_code);
}
