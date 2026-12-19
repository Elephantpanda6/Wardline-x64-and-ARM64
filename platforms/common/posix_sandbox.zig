const std = @import("std");
const builtin = @import("builtin");
const common = @import("common.zig");
const c = std.c;

pub const alloc = std.heap.page_allocator;

pub const PreExecContext = struct {
    isolation_level: u32,
    ro_paths: []const [*:0]const u8,
    rw_paths: []const [*:0]const u8,
    exe_path_z: [*:0]const u8,
    exe_dir_z: ?[*:0]const u8,
    parent_uid: u32,
    parent_gid: u32,
    sbpl_profile_z: ?[*:0]const u8,
    timeout_ms: u32,
    require_userns: bool,
    in_userns: bool = false,
};

pub const SpawnChildResult = struct {
    pid: c.pid_t,
    errno_val: u32 = 0,
};

pub const PosixSpawnOps = struct {
    probe_userns_fn: *const fn () bool,
    clone_userns_fn: *const fn () SpawnChildResult,
    parent_setup_fn: *const fn (pid: c.pid_t, uid: u32, gid: u32) bool,
};

pub const PreExecResult = struct {
    status: common.WlStatusCode = .ok,
    errno_val: u32 = 0,
    detail: []const u8 = "",
};

pub const PreExecFn = *const fn (
    ctx: *const PreExecContext,
    argv_ptrs: [*:null]const ?[*:0]const u8,
    envp_ptrs: [*:null]const ?[*:0]const u8,
) PreExecResult;

const ChildErrPacket = extern struct {
    status_code: u32,
    errno_val: u32,
    msg_len: u32,
    msg: [128]u8,
};

pub fn lastErrno() u32 {
    const val = c._errno().*;
    return if (val < 0) 0 else @intCast(val);
}

pub fn dupeZ(bytes: []const u8) ![:0]u8 {
    const buf = try alloc.alloc(u8, bytes.len + 1);
    @memcpy(buf[0..bytes.len], bytes);
    buf[bytes.len] = 0;
    return buf[0..bytes.len :0];
}

pub fn pageSize() u32 {
    const sc_pagesize: c_int = @intFromEnum(c._SC.PAGESIZE);
    const sz = c.sysconf(sc_pagesize);
    if (sz <= 0) return 4096;
    return @intCast(sz);
}

pub fn inspectExecutableOnDisk(path_utf8: []const u8) common.WlBinaryInfo {
    const empty = common.WlBinaryInfo{
        .format = .unknown,
        .arch = .unknown,
        .has_arm64 = false,
        .has_amd64 = false,
    };
    const path_z = dupeZ(path_utf8) catch return empty;
    defer alloc.free(path_z);

    var flags: c.O = .{};
    flags.ACCMODE = .RDONLY;
    flags.CLOEXEC = true;
    // Note: Do not set O_NOFOLLOW here because distro binaries (e.g. /bin/echo, /usr/bin/id)
    // are frequently legitimate symlinks into /usr/lib or alternatives directories.
    const fd = c.open(path_z.ptr, flags);
    if (fd < 0) return empty;
    defer _ = c.close(fd);

    var buf: [4096]u8 = undefined;
    var filled: usize = 0;
    while (filled < buf.len) {
        const n = c.read(fd, buf[filled..].ptr, buf.len - filled);
        if (n < 0) {
            if (lastErrno() == @intFromEnum(c.E.INTR)) continue;
            break;
        }
        if (n == 0) break;
        filled += @intCast(n);
    }
    if (filled == 0) return empty;
    return common.classifyBinaryBytes(buf[0..filled]);
}

pub fn setOwnerOnlyMode(path_utf8: []const u8, is_dir: bool, out_err: *u32) u32 {
    const path_z = dupeZ(path_utf8) catch {
        out_err.* = 12;
        return @intFromEnum(common.WlStatusCode.acl);
    };
    defer alloc.free(path_z);

    const mode: c.mode_t = if (is_dir) 0o700 else 0o600;
    if (c.chmod(path_z.ptr, mode) != 0) {
        out_err.* = lastErrno();
        return @intFromEnum(common.WlStatusCode.acl);
    }
    out_err.* = 0;
    return @intFromEnum(common.WlStatusCode.ok);
}

pub fn hardenProcessCommon(out_err: *u32) u32 {
    const zero_core = c.rlimit{
        .cur = 0,
        .max = 0,
    };
    if (c.setrlimit(.CORE, &zero_core) != 0) {
        out_err.* = lastErrno();
        return @intFromEnum(common.WlStatusCode.acl);
    }
    if (builtin.os.tag == .linux) {
        const PR_SET_DUMPABLE: c_int = 4;
        if (c.prctl(PR_SET_DUMPABLE, @as(usize, 0), @as(usize, 0), @as(usize, 0), @as(usize, 0)) != 0) {
            out_err.* = lastErrno();
            return @intFromEnum(common.WlStatusCode.acl);
        }
    } else if (builtin.os.tag == .macos) {
        // PT_DENY_ATTACH (31) blocks debugger attachment on macOS; ignore benign errors.
        _ = c.ptrace(.DENY_ATTACH, 0, null, 0);
    } else if (builtin.os.tag == .freebsd) {
        const freebsd_ctl = struct {
            extern "c" fn procctl(idtype: c_int, id: i64, cmd: c_int, data: ?*anyopaque) c_int;
        };
        const P_PID: c_int = 0;
        const PROC_TRACE_CTL: c_int = 7;
        var mode: c_int = 2; // PROC_TRACE_CTL_DISABLE
        _ = freebsd_ctl.procctl(P_PID, @as(i64, c.getpid()), PROC_TRACE_CTL, &mode);
    }
    out_err.* = 0;
    return @intFromEnum(common.WlStatusCode.ok);
}

fn monotonicMs() u64 {
    var ts: c.timespec = undefined;
    if (c.clock_gettime(.MONOTONIC, &ts) != 0) return 0;
    const sec: u64 = if (ts.sec < 0) 0 else @intCast(ts.sec);
    const nsec: u64 = if (ts.nsec < 0) 0 else @intCast(ts.nsec);
    return sec *| 1000 +| (nsec / 1_000_000);
}

var macos_fork_mutex: if (builtin.os.tag == .macos) c.pthread_mutex_t else void =
    if (builtin.os.tag == .macos) c.PTHREAD_MUTEX_INITIALIZER else {};

fn lockMacosFork() void {
    if (comptime builtin.os.tag == .macos) {
        _ = c.pthread_mutex_lock(&macos_fork_mutex);
    }
}

fn unlockMacosFork() void {
    if (comptime builtin.os.tag == .macos) {
        _ = c.pthread_mutex_unlock(&macos_fork_mutex);
    }
}

fn setCloexec(fd: c.fd_t) void {
    const FD_CLOEXEC: c_int = 1;
    _ = c.fcntl(fd, c.F.SETFD, FD_CLOEXEC);
}

pub fn createCloexecPipe(fds: *[2]c.fd_t) bool {
    if (comptime builtin.os.tag == .linux) {
        const rc = std.os.linux.pipe2(fds, .{ .CLOEXEC = true });
        const s: isize = @bitCast(rc);
        if (s < 0) {
            c._errno().* = @intCast(@min(-s, 4095));
            return false;
        }
        return true;
    } else if (comptime builtin.os.tag == .freebsd) {
        var flags: c.O = .{};
        flags.CLOEXEC = true;
        return c.pipe2(fds, flags) == 0;
    } else {
        if (c.pipe(fds) != 0) return false;
        setCloexec(fds[0]);
        setCloexec(fds[1]);
        return true;
    }
}

fn dup2ClearCloexec(src: c.fd_t, dst: c.fd_t) void {
    if (src == dst) {
        _ = c.fcntl(dst, c.F.SETFD, @as(c_int, 0));
    } else {
        _ = c.dup2(src, dst);
    }
}

fn readGoByte(fd: c.fd_t) bool {
    var go_byte: [1]u8 = .{0};
    while (true) {
        const gn = c.read(fd, &go_byte, 1);
        if (gn < 0) {
            if (lastErrno() == @intFromEnum(c.E.INTR)) continue;
            return false;
        }
        return gn == 1 and go_byte[0] == 'G';
    }
}

fn waitReadyPipe(fd: c.fd_t) void {
    var sink: [1]u8 = undefined;
    while (true) {
        const n = c.read(fd, &sink, 1);
        if (n < 0 and lastErrno() == @intFromEnum(c.E.INTR)) continue;
        break;
    }
}

fn reapChildBlocking(pid: c.pid_t) void {
    var wst: c_int = 0;
    var ru_err = std.mem.zeroes(c.rusage);
    while (true) {
        const w = c.wait4(pid, &wst, 0, &ru_err);
        if (w < 0 and lastErrno() == @intFromEnum(c.E.INTR)) continue;
        break;
    }
}

fn setNonBlocking(fd: c.fd_t) void {
    const flags = c.fcntl(fd, c.F.GETFL, @as(c_int, 0));
    if (flags >= 0) {
        var o_nb: c.O = @bitCast(@as(c_int, flags));
        o_nb.NONBLOCK = true;
        const raw: c_int = @bitCast(o_nb);
        _ = c.fcntl(fd, c.F.SETFL, raw);
    }
}

fn closeFdIfOpen(fd: c.fd_t) void {
    if (fd >= 0) {
        _ = c.close(fd);
    }
}

fn writeFullFd(fd: c.fd_t, bytes: []const u8) void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = c.write(fd, bytes[off..].ptr, bytes.len - off);
        if (n <= 0) break;
        off += @intCast(n);
    }
}

fn sendChildError(fd: c.fd_t, status: common.WlStatusCode, errno_val: u32, detail: []const u8) void {
    var pkt = ChildErrPacket{
        .status_code = @intFromEnum(status),
        .errno_val = errno_val,
        .msg_len = @intCast(@min(detail.len, 128)),
        .msg = @splat(0),
    };
    @memcpy(pkt.msg[0..pkt.msg_len], detail[0..pkt.msg_len]);
    writeFullFd(fd, std.mem.asBytes(&pkt));
}

fn buildArgv(exe_z: [:0]const u8, cmdline: []const u8, argv_count: u32) !struct {
    owned: std.ArrayList([:0]u8),
    ptrs: std.ArrayList(?[*:0]const u8),
} {
    var owned: std.ArrayList([:0]u8) = .empty;
    errdefer {
        for (owned.items) |s| alloc.free(s);
        owned.deinit(alloc);
    }
    var ptrs: std.ArrayList(?[*:0]const u8) = .empty;
    errdefer ptrs.deinit(alloc);

    if (argv_count > 0) {
        var it = std.mem.splitScalar(u8, cmdline, 0);
        var taken: u32 = 0;
        while (taken < argv_count) : (taken += 1) {
            const part = it.next() orelse break;
            const z = try dupeZ(part);
            try owned.append(alloc, z);
            try ptrs.append(alloc, z.ptr);
        }
        if (ptrs.items.len == 0) {
            try ptrs.append(alloc, exe_z.ptr);
        }
    } else if (cmdline.len == 0) {
        try ptrs.append(alloc, exe_z.ptr);
    } else if (std.mem.indexOfScalar(u8, cmdline, 0) != null) {
        var it = std.mem.splitScalar(u8, cmdline, 0);
        while (it.next()) |part| {
            const z = try dupeZ(part);
            try owned.append(alloc, z);
            try ptrs.append(alloc, z.ptr);
        }
    } else if (std.mem.eql(u8, cmdline, exe_z) or std.mem.eql(u8, std.mem.trim(u8, cmdline, "\""), exe_z)) {
        try ptrs.append(alloc, exe_z.ptr);
    } else if (cmdline.len > exe_z.len and std.mem.startsWith(u8, cmdline, exe_z) and (cmdline[exe_z.len] == ' ' or cmdline[exe_z.len] == '\t')) {
        try ptrs.append(alloc, exe_z.ptr);
        var it = std.mem.tokenizeAny(u8, cmdline[exe_z.len + 1 ..], " \t");
        while (it.next()) |raw| {
            const tok = std.mem.trim(u8, raw, "\"");
            if (tok.len == 0) continue;
            const z = try dupeZ(tok);
            try owned.append(alloc, z);
            try ptrs.append(alloc, z.ptr);
        }
    } else {
        // Fallback for simple non-NUL command strings.
        var it = std.mem.tokenizeAny(u8, cmdline, " \t");
        var count: usize = 0;
        while (it.next()) |raw| {
            const tok = std.mem.trim(u8, raw, "\"");
            if (tok.len == 0) continue;
            const z = try dupeZ(tok);
            try owned.append(alloc, z);
            try ptrs.append(alloc, z.ptr);
            count += 1;
        }
        if (count == 0) {
            try ptrs.append(alloc, exe_z.ptr);
        }
    }
    try ptrs.append(alloc, null);
    return .{ .owned = owned, .ptrs = ptrs };
}

fn buildEnvp(env_block: []const u8) !struct {
    owned: std.ArrayList([:0]u8),
    ptrs: std.ArrayList(?[*:0]const u8),
} {
    var owned: std.ArrayList([:0]u8) = .empty;
    errdefer {
        for (owned.items) |s| alloc.free(s);
        owned.deinit(alloc);
    }
    var ptrs: std.ArrayList(?[*:0]const u8) = .empty;
    errdefer ptrs.deinit(alloc);

    var has_path = false;
    var it = std.mem.splitScalar(u8, env_block, 0);
    while (it.next()) |entry| {
        if (entry.len == 0) continue;
        if (std.mem.indexOfScalar(u8, entry, '=') == null) continue;
        if (entry.len >= 5 and std.ascii.eqlIgnoreCase(entry[0..5], "PATH=")) {
            has_path = true;
        }
        const z = try dupeZ(entry);
        try owned.append(alloc, z);
        try ptrs.append(alloc, z.ptr);
    }
    if (!has_path) {
        const default_path = try dupeZ("PATH=/usr/bin:/bin");
        try owned.append(alloc, default_path);
        try ptrs.append(alloc, default_path.ptr);
    }
    try ptrs.append(alloc, null);
    return .{ .owned = owned, .ptrs = ptrs };
}

fn splitNewlinePaths(raw: []const u8) !std.ArrayList([:0]u8) {
    var list: std.ArrayList([:0]u8) = .empty;
    errdefer {
        for (list.items) |s| alloc.free(s);
        list.deinit(alloc);
    }
    var it = std.mem.splitScalar(u8, raw, '\n');
    while (it.next()) |line| {
        const trimmed = std.mem.trim(u8, line, "\r \t");
        if (trimmed.len == 0) continue;
        const z = try dupeZ(trimmed);
        try list.append(alloc, z);
    }
    return list;
}

fn dirNameZ(path: []const u8) !?[:0]u8 {
    if (std.mem.lastIndexOfScalar(u8, path, '/')) |idx| {
        if (idx == 0) return try dupeZ("/");
        return try dupeZ(path[0..idx]);
    }
    return null;
}

fn applyChildRlimits(req: *const common.WlSpawnRequest) void {
    const zero_core = c.rlimit{ .cur = 0, .max = 0 };
    _ = c.setrlimit(.CORE, &zero_core);

    const nofile_lim = c.rlimit{ .cur = 256, .max = 256 };
    _ = c.setrlimit(.NOFILE, &nofile_lim);

    const stack_bytes: c.rlim_t = 2 * 1024 * 1024;
    var cur_stack: c.rlimit = undefined;
    if (c.getrlimit(.STACK, &cur_stack) == 0) {
        if (cur_stack.cur > stack_bytes) {
            const new_stack = c.rlimit{
                .cur = stack_bytes,
                .max = @min(cur_stack.max, stack_bytes),
            };
            _ = c.setrlimit(.STACK, &new_stack);
        }
    }

    if (req.timeout_ms > 0) {
        const secs: c.rlim_t = @intCast((@as(u64, req.timeout_ms) + 999) / 1000 + 2);
        const cpu_lim = c.rlimit{ .cur = secs, .max = secs };
        _ = c.setrlimit(.CPU, &cpu_lim);
    }

    if (req.max_memory_bytes > 0) {
        const cap_u64 = req.max_memory_bytes;
        const as_val: c.rlim_t = @intCast(@min(cap_u64, @as(u64, std.math.maxInt(i64))));
        const as_lim = c.rlimit{ .cur = as_val, .max = as_val };
        _ = c.setrlimit(.AS, &as_lim);
    }

    if (comptime @hasField(c.rlimit_resource, "NPROC")) {
        if (req.max_processes > 0) {
            var cur_nproc: c.rlimit = undefined;
            if (c.getrlimit(.NPROC, &cur_nproc) == 0) {
                // RLIMIT_NPROC is per-UID across the host; enforce strict cap in single-process
                // mode and a fork-bomb ceiling otherwise (per-sandbox PID caps use cgroup v2).
                // On macOS desktop/CI sessions, UID 501 routinely runs 250-600+ LaunchAgents/daemons,
                // so a 256 per-UID cap breaks legitimate fork() in shells/tools.
                const multi_proc_floor: u64 = if (builtin.os.tag == .macos) 1536 else 256;
                const desired: c.rlim_t = if (req.single_process_mode != 0)
                    @intCast(req.max_processes)
                else
                    @intCast(@max(@as(u64, req.max_processes), multi_proc_floor));
                if (cur_nproc.cur > desired) {
                    const nproc_lim = c.rlimit{
                        .cur = desired,
                        .max = @min(cur_nproc.max, desired),
                    };
                    _ = c.setrlimit(.NPROC, &nproc_lim);
                }
            }
        }
    }
}

fn closeRangeLinux(first: u32, last: u32) bool {
    if (first > last) return true;
    const rc = std.os.linux.syscall3(.close_range, first, last, 0);
    const s: isize = @bitCast(rc);
    return s == 0;
}

fn closeExtraFds2(keep_a: c.fd_t, keep_b: c.fd_t) void {
    if (comptime builtin.os.tag == .linux) {
        var keeps: [2]u32 = undefined;
        var count: usize = 0;
        if (keep_a >= 3) {
            keeps[count] = @intCast(keep_a);
            count += 1;
        }
        if (keep_b >= 3 and keep_b != keep_a) {
            keeps[count] = @intCast(keep_b);
            count += 1;
        }
        if (count == 2 and keeps[0] > keeps[1]) {
            const tmp = keeps[0];
            keeps[0] = keeps[1];
            keeps[1] = tmp;
        }

        var ok = true;
        var start: u32 = 3;
        for (keeps[0..count]) |k| {
            if (k > start) {
                if (!closeRangeLinux(start, k - 1)) {
                    ok = false;
                    break;
                }
            }
            start = k + 1;
        }
        if (ok and closeRangeLinux(start, std.math.maxInt(u32))) {
            return;
        }
    } else if (comptime builtin.os.tag == .freebsd) {
        const freebsd_fds = struct {
            extern "c" fn closefrom(lowfd: c_int) void;
        };
        const max_keep: c.fd_t = @max(@max(keep_a, keep_b), @as(c.fd_t, 2));
        if (max_keep < 65536) {
            var fd: c.fd_t = 3;
            while (fd <= max_keep) : (fd += 1) {
                if (fd != keep_a and fd != keep_b) {
                    _ = c.close(fd);
                }
            }
            freebsd_fds.closefrom(max_keep + 1);
            return;
        }
    }

    var max_fd: c.fd_t = 65536;
    var rl: c.rlimit = undefined;
    if (c.getrlimit(.NOFILE, &rl) == 0 and rl.cur > 0) {
        const capped = @min(@max(rl.cur, @as(c.rlim_t, 1024)), @as(c.rlim_t, 65536));
        max_fd = @intCast(capped);
    }
    var fd: c.fd_t = 3;
    while (fd < max_fd) : (fd += 1) {
        if (fd != keep_a and fd != keep_b) {
            _ = c.close(fd);
        }
    }
}

fn sleepMs(ms: u64) void {
    const req_ts = c.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    _ = c.nanosleep(&req_ts, null);
}

fn attachPidToCgroupProcs(cgroup_procs_path: []const u8, pid: c.pid_t) bool {
    if (cgroup_procs_path.len == 0) return true;
    const path_z = dupeZ(cgroup_procs_path) catch return false;
    defer alloc.free(path_z);

    var flags: c.O = .{};
    flags.ACCMODE = .WRONLY;
    flags.CLOEXEC = true;
    const fd = c.open(path_z.ptr, flags);
    if (fd < 0) return false;
    defer _ = c.close(fd);

    var buf: [32]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, "{d}\n", .{pid}) catch return false;
    var off: usize = 0;
    while (off < line.len) {
        const n = c.write(fd, line[off..].ptr, line.len - off);
        if (n < 0) {
            if (lastErrno() == @intFromEnum(c.E.INTR)) continue;
            return false;
        }
        if (n == 0) return false;
        off += @intCast(n);
    }
    return true;
}

fn drainFd(
    fd: c.fd_t,
    dst_ptr: ?[*]u8,
    dst_cap: usize,
    written: *usize,
    total_seen: *usize,
    flooded: *bool,
) bool {
    var tmp: [4096]u8 = undefined;
    const flood_limit = dst_cap +| (16 * 1024 * 1024);
    while (true) {
        const n = c.read(fd, &tmp, tmp.len);
        if (n < 0) {
            const err = lastErrno();
            if (err == @intFromEnum(c.E.INTR)) continue;
            if (err == @intFromEnum(c.E.AGAIN)) return false;
            return true;
        }
        if (n == 0) return true;
        const got: usize = @intCast(n);
        total_seen.* +|= got;
        if (dst_ptr) |p| {
            if (written.* < dst_cap) {
                const space = dst_cap - written.*;
                const copy_n = @min(space, got);
                @memcpy(p[written.* .. written.* + copy_n], tmp[0..copy_n]);
                written.* += copy_n;
            }
        }
        if (dst_cap > 0 and total_seen.* > flood_limit) {
            flooded.* = true;
            return true;
        }
    }
}

pub fn executePosixIsolated(
    req: *const common.WlSpawnRequest,
    io: *common.WlIoBuffers,
    res: *common.WlSpawnResult,
    pre_exec: PreExecFn,
    emulation_detected: bool,
    sbpl_profile_z: ?[*:0]const u8,
) u32 {
    return executePosixIsolatedWithOps(req, io, res, pre_exec, emulation_detected, sbpl_profile_z, null);
}

pub fn executePosixIsolatedWithOps(
    req: *const common.WlSpawnRequest,
    io: *common.WlIoBuffers,
    res: *common.WlSpawnResult,
    pre_exec: PreExecFn,
    emulation_detected: bool,
    sbpl_profile_z: ?[*:0]const u8,
    ops: ?*const PosixSpawnOps,
) u32 {
    res.* = std.mem.zeroes(common.WlSpawnResult);
    res.struct_size = @sizeOf(common.WlSpawnResult);
    res.emulation_detected = if (emulation_detected) 1 else 0;
    res.acg_applied = 0;

    if (req.isolation_level == @intFromEnum(common.WlIsolationLevel.l2_microvm)) {
        res.status_code = @intFromEnum(common.WlStatusCode.not_supported_arch);
        common.writeDetail(io, res, "L2 MicroVM backend not attached on this host");
        return res.status_code;
    }

    var use_userns = false;
    var degraded = false;
    if (ops) |sp_ops| {
        if (req.isolation_level >= @intFromEnum(common.WlIsolationLevel.l1_appcontainer)) {
            if (sp_ops.probe_userns_fn()) {
                use_userns = true;
            } else if (req.require_userns != 0) {
                res.status_code = @intFromEnum(common.WlStatusCode.isolation_unavailable);
                res.win32_error = 1;
                common.writeDetail(
                    io,
                    res,
                    "Linux L1 requires user+PID namespaces (require_userns=1) which are unavailable on this host",
                );
                return res.status_code;
            } else {
                degraded = true;
            }
        }
    }
    res.effective_degraded = if (degraded) 1 else 0;

    const exe_slice = if (req.executable_utf8) |p| p[0..req.executable_len] else "";
    if (exe_slice.len == 0) {
        res.status_code = @intFromEnum(common.WlStatusCode.invalid_arg);
        common.writeDetail(io, res, "empty executable path");
        return res.status_code;
    }

    const exe_z = dupeZ(exe_slice) catch {
        res.status_code = @intFromEnum(common.WlStatusCode.spawn);
        common.writeDetail(io, res, "out of memory duplicating executable path");
        return res.status_code;
    };
    defer alloc.free(exe_z);

    const exe_dir = dirNameZ(exe_slice) catch null;
    defer if (exe_dir) |d| alloc.free(d);

    const wd_slice = if (req.working_dir_utf8) |p| p[0..req.working_dir_len] else "";
    const wd_z: ?[:0]u8 = if (wd_slice.len > 0) dupeZ(wd_slice) catch null else null;
    defer if (wd_z) |w| alloc.free(w);

    const cmd_slice = if (req.cmdline_utf8) |p| p[0..req.cmdline_len] else "";
    var argv = buildArgv(exe_z, cmd_slice, req.argv_count) catch {
        res.status_code = @intFromEnum(common.WlStatusCode.spawn);
        common.writeDetail(io, res, "failed to allocate argv");
        return res.status_code;
    };
    defer {
        for (argv.owned.items) |s| alloc.free(s);
        argv.owned.deinit(alloc);
        argv.ptrs.deinit(alloc);
    }

    const env_slice = if (req.env_block_utf8) |p| p[0..req.env_block_len] else "";
    var envp = buildEnvp(env_slice) catch {
        res.status_code = @intFromEnum(common.WlStatusCode.spawn);
        common.writeDetail(io, res, "failed to allocate envp");
        return res.status_code;
    };
    defer {
        for (envp.owned.items) |s| alloc.free(s);
        envp.owned.deinit(alloc);
        envp.ptrs.deinit(alloc);
    }

    const ro_slice = if (req.ro_paths_utf8) |p| p[0..req.ro_paths_len] else "";
    var ro_owned = splitNewlinePaths(ro_slice) catch {
        res.status_code = @intFromEnum(common.WlStatusCode.spawn);
        return res.status_code;
    };
    defer {
        for (ro_owned.items) |s| alloc.free(s);
        ro_owned.deinit(alloc);
    }
    var ro_ptrs: std.ArrayList([*:0]const u8) = .empty;
    defer ro_ptrs.deinit(alloc);
    for (ro_owned.items) |s| ro_ptrs.append(alloc, s.ptr) catch {};

    const rw_slice = if (req.rw_paths_utf8) |p| p[0..req.rw_paths_len] else "";
    var rw_owned = splitNewlinePaths(rw_slice) catch {
        res.status_code = @intFromEnum(common.WlStatusCode.spawn);
        return res.status_code;
    };
    defer {
        for (rw_owned.items) |s| alloc.free(s);
        rw_owned.deinit(alloc);
    }
    var rw_ptrs: std.ArrayList([*:0]const u8) = .empty;
    defer rw_ptrs.deinit(alloc);
    for (rw_owned.items) |s| rw_ptrs.append(alloc, s.ptr) catch {};

    const parent_uid = c.geteuid();
    const parent_gid = c.getegid();

    const pre_ctx = PreExecContext{
        .isolation_level = req.isolation_level,
        .ro_paths = ro_ptrs.items,
        .rw_paths = rw_ptrs.items,
        .exe_path_z = exe_z.ptr,
        .exe_dir_z = if (exe_dir) |d| d.ptr else null,
        .parent_uid = parent_uid,
        .parent_gid = parent_gid,
        .sbpl_profile_z = sbpl_profile_z,
        .timeout_ms = req.timeout_ms,
        .require_userns = req.require_userns != 0,
        .in_userns = use_userns,
    };

    const argv_c: [*:null]const ?[*:0]const u8 = @ptrCast(argv.ptrs.items.ptr);
    const envp_c: [*:null]const ?[*:0]const u8 = @ptrCast(envp.ptrs.items.ptr);

    var out_pipe: [2]c.fd_t = .{ -1, -1 };
    var err_pipe: [2]c.fd_t = .{ -1, -1 };
    var exec_err_pipe: [2]c.fd_t = .{ -1, -1 };
    var go_pipe: [2]c.fd_t = .{ -1, -1 };
    var ready_pipe: [2]c.fd_t = .{ -1, -1 };

    lockMacosFork();
    const pipes_ok = createCloexecPipe(&out_pipe) and
        createCloexecPipe(&err_pipe) and
        createCloexecPipe(&exec_err_pipe) and
        createCloexecPipe(&go_pipe) and
        (!use_userns or createCloexecPipe(&ready_pipe));
    if (!pipes_ok) {
        const pipe_err = lastErrno();
        unlockMacosFork();
        closeFdIfOpen(out_pipe[0]);
        closeFdIfOpen(out_pipe[1]);
        closeFdIfOpen(err_pipe[0]);
        closeFdIfOpen(err_pipe[1]);
        closeFdIfOpen(exec_err_pipe[0]);
        closeFdIfOpen(exec_err_pipe[1]);
        closeFdIfOpen(go_pipe[0]);
        closeFdIfOpen(go_pipe[1]);
        closeFdIfOpen(ready_pipe[0]);
        closeFdIfOpen(ready_pipe[1]);
        res.status_code = @intFromEnum(common.WlStatusCode.pipe);
        res.win32_error = pipe_err;
        common.writeDetail(io, res, "pipe2/pipe() failed");
        return res.status_code;
    }

    var pid: c.pid_t = -1;
    var spawn_errno: u32 = 0;
    if (use_userns) {
        const cr = ops.?.clone_userns_fn();
        pid = cr.pid;
        spawn_errno = cr.errno_val;
    } else {
        pid = c.fork();
        if (pid < 0) spawn_errno = lastErrno();
    }
    if (pid != 0) {
        unlockMacosFork();
    }

    if (pid < 0) {
        res.status_code = @intFromEnum(common.WlStatusCode.spawn);
        res.win32_error = spawn_errno;
        closeFdIfOpen(out_pipe[0]);
        closeFdIfOpen(out_pipe[1]);
        closeFdIfOpen(err_pipe[0]);
        closeFdIfOpen(err_pipe[1]);
        closeFdIfOpen(exec_err_pipe[0]);
        closeFdIfOpen(exec_err_pipe[1]);
        closeFdIfOpen(go_pipe[0]);
        closeFdIfOpen(go_pipe[1]);
        closeFdIfOpen(ready_pipe[0]);
        closeFdIfOpen(ready_pipe[1]);
        common.writeDetail(io, res, if (use_userns) "clone3/clone() namespace spawn failed" else "fork() failed");
        return res.status_code;
    }

    if (pid == 0) {
        // Child: strictly async-signal-safe calls only.
        _ = c.close(out_pipe[0]);
        _ = c.close(err_pipe[0]);
        _ = c.close(exec_err_pipe[0]);
        _ = c.close(go_pipe[1]);
        if (use_userns) _ = c.close(ready_pipe[0]);

        _ = c.setsid();

        var dev_null_flags: c.O = .{};
        dev_null_flags.ACCMODE = .RDWR;
        const null_fd = c.open("/dev/null", dev_null_flags);
        if (null_fd >= 0) {
            dup2ClearCloexec(null_fd, 0);
            if (null_fd > 2) _ = c.close(null_fd);
        } else {
            _ = c.close(0);
        }
        dup2ClearCloexec(out_pipe[1], 1);
        dup2ClearCloexec(err_pipe[1], 2);
        if (out_pipe[1] > 2) _ = c.close(out_pipe[1]);
        if (err_pipe[1] > 2) _ = c.close(err_pipe[1]);

        if (comptime builtin.os.tag == .linux) {
            _ = std.os.linux.prctl(@intFromEnum(std.os.linux.PR.SET_PDEATHSIG), @intFromEnum(std.os.linux.SIG.KILL), 0, 0, 0);
            if (use_userns) {
                // Ensure /proc/<pid>/{setgroups,uid_map,gid_map} are owned by parent UID even if
                // parent previously set PR_SET_DUMPABLE=0; linuxPreExec restores dumpable=0 pre-exec.
                _ = std.os.linux.prctl(@intFromEnum(std.os.linux.PR.SET_DUMPABLE), 1, 0, 0, 0);
            }
        }
        if (use_userns) {
            _ = c.close(ready_pipe[1]);
        }

        closeExtraFds2(exec_err_pipe[1], go_pipe[0]);

        // Zero-race barrier: wait for parent to finish uid_map/gid_map and cgroup.procs attach before pre_exec/execve.
        const go_ok = readGoByte(go_pipe[0]);
        _ = c.close(go_pipe[0]);
        if (!go_ok) {
            c._exit(125);
        }

        if (comptime builtin.os.tag == .linux) {
            // Re-arm PR_SET_PDEATHSIG after uid_map credential transition.
            _ = std.os.linux.prctl(@intFromEnum(std.os.linux.PR.SET_PDEATHSIG), @intFromEnum(std.os.linux.SIG.KILL), 0, 0, 0);
        }

        if (wd_z) |wd| {
            if (c.chdir(wd.ptr) != 0) {
                sendChildError(exec_err_pipe[1], .spawn, lastErrno(), "chdir() to working_dir failed");
                c._exit(126);
            }
        }

        applyChildRlimits(req);

        const hook_res = pre_exec(&pre_ctx, argv_c, envp_c);
        if (hook_res.status != .ok) {
            sendChildError(exec_err_pipe[1], hook_res.status, hook_res.errno_val, hook_res.detail);
            c._exit(126);
        }

        _ = c.execve(exe_z.ptr, argv_c, envp_c);
        sendChildError(exec_err_pipe[1], .spawn, lastErrno(), "execve() failed");
        c._exit(127);
    }

    // Parent: apply child userns uid/gid maps and attach child PID to cgroup v2 BEFORE releasing child via go_pipe.
    _ = c.close(out_pipe[1]);
    _ = c.close(err_pipe[1]);
    _ = c.close(exec_err_pipe[1]);
    _ = c.close(go_pipe[0]);
    if (use_userns) {
        _ = c.close(ready_pipe[1]);
        waitReadyPipe(ready_pipe[0]);
        _ = c.close(ready_pipe[0]);
        if (!ops.?.parent_setup_fn(pid, parent_uid, parent_gid)) {
            const map_err = lastErrno();
            writeFullFd(go_pipe[1], "X");
            _ = c.close(go_pipe[1]);
            _ = c.kill(-pid, c.SIG.KILL);
            _ = c.kill(pid, c.SIG.KILL);
            _ = c.close(out_pipe[0]);
            _ = c.close(err_pipe[0]);
            _ = c.close(exec_err_pipe[0]);
            reapChildBlocking(pid);
            res.status_code = @intFromEnum(common.WlStatusCode.appcontainer);
            res.win32_error = map_err;
            common.writeDetail(io, res, "failed writing child /proc/<pid>/{setgroups,uid_map,gid_map} (fail-closed)");
            return res.status_code;
        }
    }

    const cgroup_slice = if (req.cgroup_procs_path_utf8) |p| p[0..req.cgroup_procs_path_len] else "";
    if (cgroup_slice.len > 0 and !attachPidToCgroupProcs(cgroup_slice, pid)) {
        const cg_err = lastErrno();
        writeFullFd(go_pipe[1], "X");
        _ = c.close(go_pipe[1]);
        _ = c.kill(-pid, c.SIG.KILL);
        _ = c.kill(pid, c.SIG.KILL);
        _ = c.close(out_pipe[0]);
        _ = c.close(err_pipe[0]);
        _ = c.close(exec_err_pipe[0]);
        reapChildBlocking(pid);
        res.status_code = @intFromEnum(common.WlStatusCode.job_creation);
        res.win32_error = cg_err;
        common.writeDetail(io, res, "failed attaching child PID to cgroup.procs (fail-closed)");
        return res.status_code;
    }
    writeFullFd(go_pipe[1], "G");
    _ = c.close(go_pipe[1]);

    res.pid = @intCast(pid);
    setNonBlocking(out_pipe[0]);
    setNonBlocking(err_pipe[0]);
    setNonBlocking(exec_err_pipe[0]);

    const timeout_ms: u64 = if (req.timeout_ms == 0) 30_000 else req.timeout_ms;
    const deadline_ms = monotonicMs() +| timeout_ms;

    var out_closed = false;
    var err_closed = false;
    var exec_closed = false;
    var out_seen: usize = 0;
    var err_seen: usize = 0;
    var output_flooded = false;
    var err_pkt_bytes: [@sizeOf(ChildErrPacket)]u8 align(@alignOf(ChildErrPacket)) = undefined;
    var err_pkt_len: usize = 0;

    while (!out_closed or !err_closed or !exec_closed) {
        const now = monotonicMs();
        if (now >= deadline_ms) {
            res.timed_out = 1;
            _ = c.kill(-pid, c.SIG.KILL);
            _ = c.kill(pid, c.SIG.KILL);
            break;
        }

        var pfds: [3]c.pollfd = undefined;
        var nfds: usize = 0;
        var idx_out: ?usize = null;
        var idx_err: ?usize = null;
        var idx_exec: ?usize = null;

        if (!out_closed) {
            idx_out = nfds;
            pfds[nfds] = .{ .fd = out_pipe[0], .events = c.POLL.IN, .revents = 0 };
            nfds += 1;
        }
        if (!err_closed) {
            idx_err = nfds;
            pfds[nfds] = .{ .fd = err_pipe[0], .events = c.POLL.IN, .revents = 0 };
            nfds += 1;
        }
        if (!exec_closed) {
            idx_exec = nfds;
            pfds[nfds] = .{ .fd = exec_err_pipe[0], .events = c.POLL.IN, .revents = 0 };
            nfds += 1;
        }

        const wait_ms: c_int = @intCast(@min(@as(u64, 50), deadline_ms - now));
        const prc = c.poll(&pfds, @intCast(nfds), wait_ms);
        if (prc < 0) {
            if (lastErrno() == @intFromEnum(c.E.INTR)) continue;
            break;
        }

        if (idx_out) |i| {
            if (pfds[i].revents != 0) {
                if (drainFd(out_pipe[0], io.stdout_ptr, io.stdout_cap, &res.stdout_len, &out_seen, &output_flooded)) {
                    out_closed = true;
                }
            }
        }
        if (idx_err) |i| {
            if (pfds[i].revents != 0) {
                if (drainFd(err_pipe[0], io.stderr_ptr, io.stderr_cap, &res.stderr_len, &err_seen, &output_flooded)) {
                    err_closed = true;
                }
            }
        }
        if (output_flooded) {
            _ = c.kill(-pid, c.SIG.KILL);
            _ = c.kill(pid, c.SIG.KILL);
            break;
        }
        if (idx_exec) |i| {
            if (pfds[i].revents != 0) {
                while (true) {
                    const rem = err_pkt_bytes.len - err_pkt_len;
                    if (rem == 0) {
                        var sink: [64]u8 = undefined;
                        const extra = c.read(exec_err_pipe[0], &sink, sink.len);
                        if (extra <= 0) {
                            if (extra == 0 or lastErrno() != @intFromEnum(c.E.AGAIN)) exec_closed = true;
                            break;
                        }
                    } else {
                        const n = c.read(exec_err_pipe[0], err_pkt_bytes[err_pkt_len..].ptr, rem);
                        if (n < 0) {
                            const e = lastErrno();
                            if (e == @intFromEnum(c.E.INTR)) continue;
                            if (e != @intFromEnum(c.E.AGAIN)) exec_closed = true;
                            break;
                        }
                        if (n == 0) {
                            exec_closed = true;
                            break;
                        }
                        err_pkt_len += @intCast(n);
                    }
                }
            }
        }
    }

    _ = c.close(out_pipe[0]);
    _ = c.close(err_pipe[0]);
    _ = c.close(exec_err_pipe[0]);
    res.stdout_truncated = if (io.stdout_ptr != null and out_seen > res.stdout_len) 1 else 0;
    res.stderr_truncated = if (io.stderr_ptr != null and err_seen > res.stderr_len) 1 else 0;

    // Bounded wait4(WNOHANG) loop so a child that closed stdout/stderr early still obeys timeout_ms!
    var wstatus: c_int = 0;
    var ru = std.mem.zeroes(c.rusage);
    var reaped = false;
    while (!reaped) {
        const w = c.wait4(pid, &wstatus, c.W.NOHANG, &ru);
        if (w == pid) {
            reaped = true;
            break;
        }
        if (w < 0) {
            if (lastErrno() == @intFromEnum(c.E.INTR)) continue;
            break;
        }
        if (res.timed_out != 0 or output_flooded or monotonicMs() >= deadline_ms) {
            if (!output_flooded and monotonicMs() >= deadline_ms) {
                res.timed_out = 1;
            }
            _ = c.kill(-pid, c.SIG.KILL);
            _ = c.kill(pid, c.SIG.KILL);
            while (true) {
                const bw = c.wait4(pid, &wstatus, 0, &ru);
                if (bw < 0 and lastErrno() == @intFromEnum(c.E.INTR)) continue;
                break;
            }
            reaped = true;
            break;
        }
        sleepMs(5);
    }

    const u_status: u32 = @bitCast(wstatus);
    if (c.W.IFEXITED(u_status)) {
        res.exit_code = c.W.EXITSTATUS(u_status);
    } else if (c.W.IFSIGNALED(u_status)) {
        const sig: u32 = @intCast(@intFromEnum(c.W.TERMSIG(u_status)));
        res.exit_code = 128 + sig;
    } else {
        res.exit_code = 1;
    }

    const maxrss: u64 = if (ru.maxrss < 0) 0 else @intCast(ru.maxrss);
    res.peak_memory_bytes = if (builtin.os.tag == .macos) maxrss else maxrss *| 1024;

    const u_sec: u64 = if (ru.utime.sec < 0) 0 else @intCast(ru.utime.sec);
    const u_usec: u64 = if (ru.utime.usec < 0) 0 else @intCast(ru.utime.usec);
    const s_sec: u64 = if (ru.stime.sec < 0) 0 else @intCast(ru.stime.sec);
    const s_usec: u64 = if (ru.stime.usec < 0) 0 else @intCast(ru.stime.usec);
    res.cpu_time_us = (u_sec +| s_sec) *| 1_000_000 +| u_usec +| s_usec;

    if (err_pkt_len >= @sizeOf(ChildErrPacket)) {
        const pkt: *const ChildErrPacket = @ptrCast(@alignCast(&err_pkt_bytes));
        res.status_code = pkt.status_code;
        res.win32_error = pkt.errno_val;
        const mlen = @min(@as(usize, pkt.msg_len), pkt.msg.len);
        common.writeDetail(io, res, pkt.msg[0..mlen]);
        return res.status_code;
    }

    if (res.timed_out != 0) {
        common.writeDetail(io, res, "process group terminated on timeout");
        res.status_code = @intFromEnum(common.WlStatusCode.timeout_killed);
        return res.status_code;
    }

    if (!output_flooded and res.timed_out == 0 and req.max_memory_bytes > 0 and c.W.IFSIGNALED(u_status)) {
        const sig = c.W.TERMSIG(u_status);
        if (sig == .ABRT or sig == .SEGV or sig == .KILL) {
            res.oom_killed = 1;
        }
    }
    if (!output_flooded and res.timed_out == 0 and req.max_memory_bytes > 0 and res.peak_memory_bytes > req.max_memory_bytes) {
        res.oom_killed = 1;
    }

    if (output_flooded) {
        common.writeDetail(io, res, "process group terminated on output flood cap");
        res.status_code = @intFromEnum(common.WlStatusCode.ok);
        return res.status_code;
    }

    common.writeDetail(io, res, "completed inside POSIX isolation boundary");
    res.status_code = @intFromEnum(common.WlStatusCode.ok);
    return res.status_code;
}

/// Spawns a long-lived POSIX sandboxed child returning bidirectional stdin/stdout/stderr pipes.
/// Ownership of stdin/stdout/stderr FDs transfers to caller (Rust `std::fs::File`);
/// process termination & reaping is performed via `terminatePosixStream`.
pub fn executePosixStreaming(
    req: *const common.WlSpawnRequest,
    out_handle: *common.WlStreamHandle,
    detail_ptr: ?[*]u8,
    detail_cap: usize,
    out_detail_len: ?*usize,
    pre_exec: PreExecFn,
    emulation_detected: bool,
    sbpl_profile_z: ?[*:0]const u8,
) u32 {
    return executePosixStreamingWithOps(
        req,
        out_handle,
        detail_ptr,
        detail_cap,
        out_detail_len,
        pre_exec,
        emulation_detected,
        sbpl_profile_z,
        null,
    );
}

pub fn executePosixStreamingWithOps(
    req: *const common.WlSpawnRequest,
    out_handle: *common.WlStreamHandle,
    detail_ptr: ?[*]u8,
    detail_cap: usize,
    out_detail_len: ?*usize,
    pre_exec: PreExecFn,
    emulation_detected: bool,
    sbpl_profile_z: ?[*:0]const u8,
    ops: ?*const PosixSpawnOps,
) u32 {
    out_handle.* = std.mem.zeroes(common.WlStreamHandle);
    out_handle.struct_size = @sizeOf(common.WlStreamHandle);
    if (emulation_detected) {
        out_handle.flags |= common.WL_STREAM_FLAG_EMULATION;
    }

    if (req.isolation_level == @intFromEnum(common.WlIsolationLevel.l2_microvm)) {
        out_handle.status_code = @intFromEnum(common.WlStatusCode.not_supported_arch);
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, "L2 MicroVM streaming requires guest agent channel");
        return out_handle.status_code;
    }

    var use_userns = false;
    var degraded = false;
    if (ops) |sp_ops| {
        if (req.isolation_level >= @intFromEnum(common.WlIsolationLevel.l1_appcontainer)) {
            if (sp_ops.probe_userns_fn()) {
                use_userns = true;
            } else if (req.require_userns != 0) {
                out_handle.status_code = @intFromEnum(common.WlStatusCode.isolation_unavailable);
                out_handle.win32_error = 1;
                common.writeDetailBuf(
                    detail_ptr,
                    detail_cap,
                    out_detail_len,
                    "Linux L1 requires user+PID namespaces (require_userns=1) which are unavailable on this host",
                );
                return out_handle.status_code;
            } else {
                degraded = true;
            }
        }
    }
    if (degraded) {
        out_handle.flags |= common.WL_STREAM_FLAG_DEGRADED;
    }

    const exe_slice = if (req.executable_utf8) |p| p[0..req.executable_len] else "";
    if (exe_slice.len == 0) {
        out_handle.status_code = @intFromEnum(common.WlStatusCode.invalid_arg);
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, "empty executable path");
        return out_handle.status_code;
    }

    const exe_z = dupeZ(exe_slice) catch {
        out_handle.status_code = @intFromEnum(common.WlStatusCode.spawn);
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, "out of memory duplicating executable path");
        return out_handle.status_code;
    };
    defer alloc.free(exe_z);

    const exe_dir = dirNameZ(exe_slice) catch null;
    defer if (exe_dir) |d| alloc.free(d);

    const wd_slice = if (req.working_dir_utf8) |p| p[0..req.working_dir_len] else "";
    const wd_z: ?[:0]u8 = if (wd_slice.len > 0) dupeZ(wd_slice) catch null else null;
    defer if (wd_z) |w| alloc.free(w);

    const cmd_slice = if (req.cmdline_utf8) |p| p[0..req.cmdline_len] else "";
    var argv = buildArgv(exe_z, cmd_slice, req.argv_count) catch {
        out_handle.status_code = @intFromEnum(common.WlStatusCode.spawn);
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, "failed to allocate argv");
        return out_handle.status_code;
    };
    defer {
        for (argv.owned.items) |s| alloc.free(s);
        argv.owned.deinit(alloc);
        argv.ptrs.deinit(alloc);
    }

    const env_slice = if (req.env_block_utf8) |p| p[0..req.env_block_len] else "";
    var envp = buildEnvp(env_slice) catch {
        out_handle.status_code = @intFromEnum(common.WlStatusCode.spawn);
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, "failed to allocate envp");
        return out_handle.status_code;
    };
    defer {
        for (envp.owned.items) |s| alloc.free(s);
        envp.owned.deinit(alloc);
        envp.ptrs.deinit(alloc);
    }

    const ro_slice = if (req.ro_paths_utf8) |p| p[0..req.ro_paths_len] else "";
    var ro_owned = splitNewlinePaths(ro_slice) catch {
        out_handle.status_code = @intFromEnum(common.WlStatusCode.spawn);
        return out_handle.status_code;
    };
    defer {
        for (ro_owned.items) |s| alloc.free(s);
        ro_owned.deinit(alloc);
    }
    var ro_ptrs: std.ArrayList([*:0]const u8) = .empty;
    defer ro_ptrs.deinit(alloc);
    for (ro_owned.items) |s| ro_ptrs.append(alloc, s.ptr) catch {};

    const rw_slice = if (req.rw_paths_utf8) |p| p[0..req.rw_paths_len] else "";
    var rw_owned = splitNewlinePaths(rw_slice) catch {
        out_handle.status_code = @intFromEnum(common.WlStatusCode.spawn);
        return out_handle.status_code;
    };
    defer {
        for (rw_owned.items) |s| alloc.free(s);
        rw_owned.deinit(alloc);
    }
    var rw_ptrs: std.ArrayList([*:0]const u8) = .empty;
    defer rw_ptrs.deinit(alloc);
    for (rw_owned.items) |s| rw_ptrs.append(alloc, s.ptr) catch {};

    const parent_uid = c.geteuid();
    const parent_gid = c.getegid();

    const pre_ctx = PreExecContext{
        .isolation_level = req.isolation_level,
        .ro_paths = ro_ptrs.items,
        .rw_paths = rw_ptrs.items,
        .exe_path_z = exe_z.ptr,
        .exe_dir_z = if (exe_dir) |d| d.ptr else null,
        .parent_uid = parent_uid,
        .parent_gid = parent_gid,
        .sbpl_profile_z = sbpl_profile_z,
        .timeout_ms = req.timeout_ms,
        .require_userns = req.require_userns != 0,
        .in_userns = use_userns,
    };
    const argv_c: [*:null]const ?[*:0]const u8 = @ptrCast(argv.ptrs.items.ptr);
    const envp_c: [*:null]const ?[*:0]const u8 = @ptrCast(envp.ptrs.items.ptr);

    var in_pipe: [2]c.fd_t = .{ -1, -1 };
    var out_pipe: [2]c.fd_t = .{ -1, -1 };
    var err_pipe: [2]c.fd_t = .{ -1, -1 };
    var exec_err_pipe: [2]c.fd_t = .{ -1, -1 };
    var go_pipe: [2]c.fd_t = .{ -1, -1 };
    var ready_pipe: [2]c.fd_t = .{ -1, -1 };

    lockMacosFork();
    const pipes_ok = createCloexecPipe(&in_pipe) and
        createCloexecPipe(&out_pipe) and
        createCloexecPipe(&err_pipe) and
        createCloexecPipe(&exec_err_pipe) and
        createCloexecPipe(&go_pipe) and
        (!use_userns or createCloexecPipe(&ready_pipe));
    if (!pipes_ok) {
        const pipe_err = lastErrno();
        unlockMacosFork();
        closeFdIfOpen(in_pipe[0]);
        closeFdIfOpen(in_pipe[1]);
        closeFdIfOpen(out_pipe[0]);
        closeFdIfOpen(out_pipe[1]);
        closeFdIfOpen(err_pipe[0]);
        closeFdIfOpen(err_pipe[1]);
        closeFdIfOpen(exec_err_pipe[0]);
        closeFdIfOpen(exec_err_pipe[1]);
        closeFdIfOpen(go_pipe[0]);
        closeFdIfOpen(go_pipe[1]);
        closeFdIfOpen(ready_pipe[0]);
        closeFdIfOpen(ready_pipe[1]);
        out_handle.status_code = @intFromEnum(common.WlStatusCode.pipe);
        out_handle.win32_error = pipe_err;
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, "pipe2/pipe() failed for streaming child");
        return out_handle.status_code;
    }

    var pid: c.pid_t = -1;
    var spawn_errno: u32 = 0;
    if (use_userns) {
        const cr = ops.?.clone_userns_fn();
        pid = cr.pid;
        spawn_errno = cr.errno_val;
    } else {
        pid = c.fork();
        if (pid < 0) spawn_errno = lastErrno();
    }
    if (pid != 0) {
        unlockMacosFork();
    }

    if (pid < 0) {
        closeFdIfOpen(in_pipe[0]);
        closeFdIfOpen(in_pipe[1]);
        closeFdIfOpen(out_pipe[0]);
        closeFdIfOpen(out_pipe[1]);
        closeFdIfOpen(err_pipe[0]);
        closeFdIfOpen(err_pipe[1]);
        closeFdIfOpen(exec_err_pipe[0]);
        closeFdIfOpen(exec_err_pipe[1]);
        closeFdIfOpen(go_pipe[0]);
        closeFdIfOpen(go_pipe[1]);
        closeFdIfOpen(ready_pipe[0]);
        closeFdIfOpen(ready_pipe[1]);
        out_handle.status_code = @intFromEnum(common.WlStatusCode.spawn);
        out_handle.win32_error = spawn_errno;
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, if (use_userns) "clone3/clone() namespace spawn failed for streaming child" else "fork() failed for streaming child");
        return out_handle.status_code;
    }

    if (pid == 0) {
        _ = c.close(in_pipe[1]);
        _ = c.close(out_pipe[0]);
        _ = c.close(err_pipe[0]);
        _ = c.close(exec_err_pipe[0]);
        _ = c.close(go_pipe[1]);
        if (use_userns) _ = c.close(ready_pipe[0]);

        _ = c.setsid();
        dup2ClearCloexec(in_pipe[0], 0);
        dup2ClearCloexec(out_pipe[1], 1);
        dup2ClearCloexec(err_pipe[1], 2);
        if (in_pipe[0] > 2) _ = c.close(in_pipe[0]);
        if (out_pipe[1] > 2) _ = c.close(out_pipe[1]);
        if (err_pipe[1] > 2) _ = c.close(err_pipe[1]);

        // Do NOT arm PR_SET_PDEATHSIG in streaming mode: on Linux, PDEATHSIG fires when
        // the spawning *thread* exits, which breaks thread-pool callers of spawn_streaming.
        if (comptime builtin.os.tag == .linux) {
            if (use_userns) {
                _ = std.os.linux.prctl(@intFromEnum(std.os.linux.PR.SET_DUMPABLE), 1, 0, 0, 0);
            }
        }
        if (use_userns) {
            _ = c.close(ready_pipe[1]);
        }

        closeExtraFds2(exec_err_pipe[1], go_pipe[0]);

        const go_ok = readGoByte(go_pipe[0]);
        _ = c.close(go_pipe[0]);
        if (!go_ok) {
            c._exit(125);
        }

        if (wd_z) |wd| {
            if (c.chdir(wd.ptr) != 0) {
                sendChildError(exec_err_pipe[1], .spawn, lastErrno(), "chdir() to working_dir failed");
                c._exit(126);
            }
        }

        applyChildRlimits(req);

        const hook_res = pre_exec(&pre_ctx, argv_c, envp_c);
        if (hook_res.status != .ok) {
            sendChildError(exec_err_pipe[1], hook_res.status, hook_res.errno_val, hook_res.detail);
            c._exit(126);
        }

        _ = c.execve(exe_z.ptr, argv_c, envp_c);
        sendChildError(exec_err_pipe[1], .spawn, lastErrno(), "execve() failed");
        c._exit(127);
    }

    _ = c.close(in_pipe[0]);
    _ = c.close(out_pipe[1]);
    _ = c.close(err_pipe[1]);
    _ = c.close(exec_err_pipe[1]);
    _ = c.close(go_pipe[0]);
    if (use_userns) {
        _ = c.close(ready_pipe[1]);
        waitReadyPipe(ready_pipe[0]);
        _ = c.close(ready_pipe[0]);
        if (!ops.?.parent_setup_fn(pid, parent_uid, parent_gid)) {
            const map_err = lastErrno();
            writeFullFd(go_pipe[1], "X");
            _ = c.close(go_pipe[1]);
            _ = c.kill(-pid, c.SIG.KILL);
            _ = c.kill(pid, c.SIG.KILL);
            _ = c.close(in_pipe[1]);
            _ = c.close(out_pipe[0]);
            _ = c.close(err_pipe[0]);
            _ = c.close(exec_err_pipe[0]);
            reapChildBlocking(pid);
            out_handle.status_code = @intFromEnum(common.WlStatusCode.appcontainer);
            out_handle.win32_error = map_err;
            common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, "failed writing streaming child /proc/<pid>/{setgroups,uid_map,gid_map} (fail-closed)");
            return out_handle.status_code;
        }
    }

    const cgroup_slice = if (req.cgroup_procs_path_utf8) |p| p[0..req.cgroup_procs_path_len] else "";
    if (cgroup_slice.len > 0 and !attachPidToCgroupProcs(cgroup_slice, pid)) {
        const cg_err = lastErrno();
        writeFullFd(go_pipe[1], "X");
        _ = c.close(go_pipe[1]);
        _ = c.kill(-pid, c.SIG.KILL);
        _ = c.kill(pid, c.SIG.KILL);
        _ = c.close(in_pipe[1]);
        _ = c.close(out_pipe[0]);
        _ = c.close(err_pipe[0]);
        _ = c.close(exec_err_pipe[0]);
        reapChildBlocking(pid);
        out_handle.status_code = @intFromEnum(common.WlStatusCode.job_creation);
        out_handle.win32_error = cg_err;
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, "failed attaching streaming child PID to cgroup.procs");
        return out_handle.status_code;
    }
    writeFullFd(go_pipe[1], "G");
    _ = c.close(go_pipe[1]);

    // Read exec_err_pipe until EOF (closed on successful execve via FD_CLOEXEC) or error packet.
    var err_pkt_bytes: [@sizeOf(ChildErrPacket)]u8 align(@alignOf(ChildErrPacket)) = undefined;
    var err_pkt_len: usize = 0;
    while (err_pkt_len < err_pkt_bytes.len) {
        const n = c.read(exec_err_pipe[0], err_pkt_bytes[err_pkt_len..].ptr, err_pkt_bytes.len - err_pkt_len);
        if (n < 0) {
            if (lastErrno() == @intFromEnum(c.E.INTR)) continue;
            break;
        }
        if (n == 0) break;
        err_pkt_len += @intCast(n);
    }
    _ = c.close(exec_err_pipe[0]);

    if (err_pkt_len >= @sizeOf(ChildErrPacket)) {
        const pkt: *const ChildErrPacket = @ptrCast(@alignCast(&err_pkt_bytes));
        _ = c.close(in_pipe[1]);
        _ = c.close(out_pipe[0]);
        _ = c.close(err_pipe[0]);
        reapChildBlocking(pid);
        out_handle.status_code = pkt.status_code;
        out_handle.win32_error = pkt.errno_val;
        const mlen = @min(@as(usize, pkt.msg_len), pkt.msg.len);
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, pkt.msg[0..mlen]);
        return out_handle.status_code;
    }

    out_handle.pid = @intCast(pid);
    out_handle.stdin_handle = @intCast(in_pipe[1]);
    out_handle.stdout_handle = @intCast(out_pipe[0]);
    out_handle.stderr_handle = @intCast(err_pipe[0]);
    out_handle.process_handle = 0;
    out_handle.aux_handle = 0;
    out_handle.status_code = @intFromEnum(common.WlStatusCode.ok);
    common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, "streaming child spawned inside POSIX isolation boundary");
    return out_handle.status_code;
}

pub fn pollOrWaitPosixStream(
    handle: *const common.WlStreamHandle,
    wait_ms: u32,
    out_exit: *common.WlStreamExit,
) u32 {
    out_exit.* = std.mem.zeroes(common.WlStreamExit);
    out_exit.struct_size = @sizeOf(common.WlStreamExit);
    if (handle.pid == 0) {
        out_exit.exited = 1;
        out_exit.status_code = @intFromEnum(common.WlStatusCode.ok);
        return out_exit.status_code;
    }
    const pid: c.pid_t = @intCast(handle.pid);
    const deadline = monotonicMs() +| wait_ms;
    var wstatus: c_int = 0;
    var ru = std.mem.zeroes(c.rusage);
    while (true) {
        const w = c.wait4(pid, &wstatus, c.W.NOHANG, &ru);
        if (w == pid) {
            out_exit.exited = 1;
            const u_status: u32 = @bitCast(wstatus);
            if (c.W.IFEXITED(u_status)) {
                out_exit.exit_code = c.W.EXITSTATUS(u_status);
            } else if (c.W.IFSIGNALED(u_status)) {
                out_exit.exit_code = 128 + @as(u32, @intCast(@intFromEnum(c.W.TERMSIG(u_status))));
            } else {
                out_exit.exit_code = 1;
            }
            const maxrss: u64 = if (ru.maxrss < 0) 0 else @intCast(ru.maxrss);
            out_exit.peak_memory_bytes = if (builtin.os.tag == .macos) maxrss else maxrss *| 1024;
            const u_sec: u64 = if (ru.utime.sec < 0) 0 else @intCast(ru.utime.sec);
            const u_usec: u64 = if (ru.utime.usec < 0) 0 else @intCast(ru.utime.usec);
            const s_sec: u64 = if (ru.stime.sec < 0) 0 else @intCast(ru.stime.sec);
            const s_usec: u64 = if (ru.stime.usec < 0) 0 else @intCast(ru.stime.usec);
            out_exit.cpu_time_us = (u_sec +| s_sec) *| 1_000_000 +| u_usec +| s_usec;
            out_exit.status_code = @intFromEnum(common.WlStatusCode.ok);
            return out_exit.status_code;
        }
        if (w < 0) {
            const err = lastErrno();
            if (err == @intFromEnum(c.E.INTR)) continue;
            if (err == @intFromEnum(c.E.CHILD)) {
                out_exit.exited = 1;
                out_exit.status_code = @intFromEnum(common.WlStatusCode.ok);
                return out_exit.status_code;
            }
            out_exit.win32_error = err;
            out_exit.status_code = @intFromEnum(common.WlStatusCode.io);
            return out_exit.status_code;
        }
        if (wait_ms == 0 or monotonicMs() >= deadline) {
            out_exit.exited = 0;
            out_exit.status_code = @intFromEnum(common.WlStatusCode.ok);
            return out_exit.status_code;
        }
        sleepMs(5);
    }
}

pub fn terminatePosixStream(handle: *common.WlStreamHandle) u32 {
    if (handle.pid == 0) {
        return @intFromEnum(common.WlStatusCode.ok);
    }
    const pid: c.pid_t = @intCast(handle.pid);
    _ = c.kill(-pid, c.SIG.KILL);
    _ = c.kill(pid, c.SIG.KILL);
    var wstatus: c_int = 0;
    var ru = std.mem.zeroes(c.rusage);
    while (true) {
        const w = c.wait4(pid, &wstatus, 0, &ru);
        if (w < 0 and lastErrno() == @intFromEnum(c.E.INTR)) continue;
        break;
    }
    handle.pid = 0;
    return @intFromEnum(common.WlStatusCode.ok);
}

test "buildArgv keeps executable path with spaces intact and respects argv_count" {
    const exe = "/opt/my tool/wardline helper";
    const exe_z = try dupeZ(exe);
    defer alloc.free(exe_z);

    var argv = try buildArgv(exe_z, exe, 0);
    defer {
        for (argv.owned.items) |s| alloc.free(s);
        argv.owned.deinit(alloc);
        argv.ptrs.deinit(alloc);
    }
    try std.testing.expectEqual(@as(usize, 2), argv.ptrs.items.len);
    try std.testing.expectEqualStrings(exe, std.mem.span(argv.ptrs.items[0].?));
    try std.testing.expect(argv.ptrs.items[1] == null);

    var argv_empty = try buildArgv(exe_z, "/bin/echo\x00\x00hello", 3);
    defer {
        for (argv_empty.owned.items) |s| alloc.free(s);
        argv_empty.owned.deinit(alloc);
        argv_empty.ptrs.deinit(alloc);
    }
    try std.testing.expectEqual(@as(usize, 4), argv_empty.ptrs.items.len);
    try std.testing.expectEqualStrings("", std.mem.span(argv_empty.ptrs.items[1].?));
    try std.testing.expectEqualStrings("hello", std.mem.span(argv_empty.ptrs.items[2].?));
}
