const std = @import("std");
const builtin = @import("builtin");

// Wardline native FreeBSD bhyve L2 MicroVM runner.
// Enforces zero-NIC bhyve argument allowlisting, strict VM name validation (<= 31 bytes),
// guaranteed bhyvectl --destroy cleanup on exit, AF_UNIX virtio-console GuestRequest/GuestResponse
// framing, strict base64 decoding, and out-of-band --result-file JSON reporting.
// Compiles cleanly for x86_64-freebsd and aarch64-freebsd, with cross-platform unit tests
// runnable on Windows, macOS, Linux, and FreeBSD.

pub const MAX_VM_NAME_LEN: usize = 31;
pub const MAX_GUEST_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const CONNECT_TIMEOUT_MS: u64 = 5_000;
pub const RCV_TIMEOUT_HEADROOM_MS: u64 = 2_500;

pub const EnvPair = struct {
    key: []u8,
    val: []u8,
};

pub const ValidationError = error{
    InvalidVmName,
    EmptyBhyveArgs,
    ForbiddenBhyveFlag,
    VmNameMismatch,
};

pub const FrameError = error{
    FrameTooLarge,
    EmptyFrame,
    OutOfMemory,
};

pub fn validateVmName(name: []const u8) bool {
    if (name.len == 0 or name.len > MAX_VM_NAME_LEN) return false;
    for (name) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '_' and ch != '-') {
            return false;
        }
    }
    return true;
}

fn containsAsciiIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or haystack.len < needle.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

fn isTapToken(tok: []const u8) bool {
    const trimmed = std.mem.trim(u8, tok, " \t");
    if (trimmed.len == 0) return false;
    if (std.ascii.eqlIgnoreCase(trimmed, "tap")) return true;
    if (trimmed.len > 3 and std.ascii.startsWithIgnoreCase(trimmed, "tap")) {
        const next = trimmed[3];
        if (std.ascii.isDigit(next) or next == ':' or next == '-' or next == ',') return true;
    }
    if (std.ascii.startsWithIgnoreCase(trimmed, "/dev/tap")) return true;
    return false;
}

pub fn isForbiddenBhyveArg(arg: []const u8) bool {
    if (std.mem.indexOfScalar(u8, arg, 0) != null) return true;

    const forbidden_substrings = [_][]const u8{
        "virtio-net",
        "e1000",
        "passthru",
        "vmnet",
        "slirp",
        "netgraph",
    };
    for (forbidden_substrings) |needle| {
        if (containsAsciiIgnoreCase(arg, needle)) return true;
    }

    var comma_it = std.mem.splitScalar(u8, arg, ',');
    while (comma_it.next()) |part| {
        if (isTapToken(part)) return true;
        var eq_it = std.mem.splitScalar(u8, part, '=');
        while (eq_it.next()) |sub| {
            if (isTapToken(sub)) return true;
        }
    }
    return false;
}

fn isBhyveFlagTakingValue(arg: []const u8) bool {
    const flags_with_val = [_][]const u8{
        "-B", "-c", "-G", "-k", "-l", "-m", "-o", "-p", "-r", "-s", "-U",
    };
    for (flags_with_val) |f| {
        if (std.mem.eql(u8, arg, f)) return true;
    }
    return false;
}

/// Validates every bhyve argument fail-closed and verifies trailing vm_name consistency.
/// Returns `true` if the runner should append `vm_name` as the final positional argument,
/// or `false` if `args` already ends with `vm_name`.
pub fn validateBhyveArgs(args: []const []const u8, vm_name: []const u8) ValidationError!bool {
    if (!validateVmName(vm_name)) return error.InvalidVmName;
    if (args.len == 0) return error.EmptyBhyveArgs;

    for (args) |arg| {
        if (isForbiddenBhyveArg(arg)) return error.ForbiddenBhyveFlag;
    }

    const last = args[args.len - 1];
    if (std.mem.eql(u8, last, vm_name)) {
        return false;
    }
    if (last.len > 0 and last[0] == '-') {
        return true;
    }
    if (args.len >= 2 and isBhyveFlagTakingValue(args[args.len - 2])) {
        return true;
    }
    return error.VmNameMismatch;
}

fn appendJsonEscaped(list: *std.ArrayList(u8), allocator: std.mem.Allocator, s: []const u8) !void {
    try list.append(allocator, '"');
    for (s) |c| {
        switch (c) {
            '"' => try list.appendSlice(allocator, "\\\""),
            '\\' => try list.appendSlice(allocator, "\\\\"),
            '\n' => try list.appendSlice(allocator, "\\n"),
            '\r' => try list.appendSlice(allocator, "\\r"),
            '\t' => try list.appendSlice(allocator, "\\t"),
            0x00...0x08, 0x0b, 0x0c, 0x0e...0x1f => {
                var hex_buf: [6]u8 = undefined;
                const esc = std.fmt.bufPrint(&hex_buf, "\\u{x:0>4}", .{c}) catch unreachable;
                try list.appendSlice(allocator, esc);
            },
            else => try list.append(allocator, c),
        }
    }
    try list.append(allocator, '"');
}

/// Encodes a 4-byte little-endian framed `GuestRequest::Exec` payload (`"working_dir": null`).
pub fn buildGuestExecFrame(
    allocator: std.mem.Allocator,
    executable: []const u8,
    exec_args: []const []const u8,
    env_pairs: []const EnvPair,
    timeout_ms: u64,
) FrameError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    // Reserve 4-byte little-endian frame length prefix.
    try out.appendSlice(allocator, &[_]u8{ 0, 0, 0, 0 });
    try out.appendSlice(allocator, "{\"op\":\"exec\",\"executable\":");
    try appendJsonEscaped(&out, allocator, executable);
    try out.appendSlice(allocator, ",\"args\":[");
    for (exec_args, 0..) |a, idx| {
        if (idx > 0) try out.append(allocator, ',');
        try appendJsonEscaped(&out, allocator, a);
    }
    try out.appendSlice(allocator, "],\"working_dir\":null,\"env\":[");
    for (env_pairs, 0..) |pair, idx| {
        if (idx > 0) try out.append(allocator, ',');
        try out.append(allocator, '[');
        try appendJsonEscaped(&out, allocator, pair.key);
        try out.append(allocator, ',');
        try appendJsonEscaped(&out, allocator, pair.val);
        try out.append(allocator, ']');
    }
    const guest_timeout: u32 = @intCast(@min(timeout_ms, @as(u64, std.math.maxInt(u32))));
    var to_buf: [32]u8 = undefined;
    const to_str = std.fmt.bufPrint(&to_buf, "],\"timeout_ms\":{d}}}", .{guest_timeout}) catch unreachable;
    try out.appendSlice(allocator, to_str);

    const payload_len = out.items.len - 4;
    if (payload_len == 0) return error.EmptyFrame;
    if (payload_len > MAX_GUEST_FRAME_BYTES) return error.FrameTooLarge;

    std.mem.writeInt(u32, out.items[0..4], @intCast(payload_len), .little);
    return out.toOwnedSlice(allocator);
}

pub fn decodeBase64Strict(allocator: std.mem.Allocator, encoded: []const u8) ![]u8 {
    if (encoded.len == 0) {
        return allocator.alloc(u8, 0);
    }
    const dec_len = try std.base64.standard.Decoder.calcSizeForSlice(encoded);
    const out = try allocator.alloc(u8, dec_len);
    errdefer allocator.free(out);
    try std.base64.standard.Decoder.decode(out, encoded);
    return out;
}

fn freeStringList(allocator: std.mem.Allocator, list: *std.ArrayList([]u8)) void {
    for (list.items) |s| allocator.free(s);
    list.deinit(allocator);
}

fn freeEnvList(allocator: std.mem.Allocator, list: *std.ArrayList(EnvPair)) void {
    for (list.items) |p| {
        allocator.free(p.key);
        allocator.free(p.val);
    }
    list.deinit(allocator);
}

fn parseStringArrayJson(allocator: std.mem.Allocator, raw: []const u8) !std.ArrayList([]u8) {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    defer parsed.deinit();
    if (parsed.value != .array) return error.InvalidJsonArray;

    var out: std.ArrayList([]u8) = .empty;
    errdefer freeStringList(allocator, &out);

    for (parsed.value.array.items) |item| {
        if (item != .string) return error.InvalidJsonArray;
        if (std.mem.indexOfScalar(u8, item.string, 0) != null) return error.InvalidJsonArray;
        try out.append(allocator, try allocator.dupe(u8, item.string));
    }
    return out;
}

fn parseEnvPairsJson(allocator: std.mem.Allocator, raw: []const u8) !std.ArrayList(EnvPair) {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    defer parsed.deinit();
    if (parsed.value != .array) return error.InvalidEnvJson;

    var out: std.ArrayList(EnvPair) = .empty;
    errdefer freeEnvList(allocator, &out);

    for (parsed.value.array.items) |item| {
        if (item != .array or item.array.items.len != 2) return error.InvalidEnvJson;
        const k_val = item.array.items[0];
        const v_val = item.array.items[1];
        if (k_val != .string or v_val != .string) return error.InvalidEnvJson;
        if (std.mem.indexOfScalar(u8, k_val.string, 0) != null or
            std.mem.indexOfScalar(u8, v_val.string, 0) != null)
        {
            return error.InvalidEnvJson;
        }
        const k_dup = try allocator.dupe(u8, k_val.string);
        errdefer allocator.free(k_dup);
        const v_dup = try allocator.dupe(u8, v_val.string);
        try out.append(allocator, .{ .key = k_dup, .val = v_dup });
    }
    return out;
}

const ParsedPlan = struct {
    vm_name: []u8,
    console_sock: []u8,
    bhyve_args: std.ArrayList([]u8),

    fn deinit(self: *ParsedPlan, allocator: std.mem.Allocator) void {
        allocator.free(self.vm_name);
        allocator.free(self.console_sock);
        freeStringList(allocator, &self.bhyve_args);
    }
};

fn parseBootPlanJson(allocator: std.mem.Allocator, raw: []const u8) !ParsedPlan {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidPlanJson;
    const obj = parsed.value.object;

    const vm_val = obj.get("vm_name") orelse return error.InvalidPlanJson;
    const sock_val = obj.get("console_sock") orelse return error.InvalidPlanJson;
    const rootfs_val = obj.get("rootfs_path") orelse return error.InvalidPlanJson;
    if (vm_val != .string or sock_val != .string or rootfs_val != .string) return error.InvalidPlanJson;

    const vcpu_u64: u64 = if (obj.get("vcpu_count")) |v| switch (v) {
        .integer => |n| if (n > 0) @intCast(n) else 1,
        else => return error.InvalidPlanJson,
    } else 1;
    const mem_u64: u64 = if (obj.get("mem_size_mib")) |v| switch (v) {
        .integer => |n| if (n >= 128) @intCast(n) else 128,
        else => return error.InvalidPlanJson,
    } else 128;

    const vm_name = try allocator.dupe(u8, vm_val.string);
    errdefer allocator.free(vm_name);
    const console_sock = try allocator.dupe(u8, sock_val.string);
    errdefer allocator.free(console_sock);

    var args: std.ArrayList([]u8) = .empty;
    errdefer freeStringList(allocator, &args);

    const is_aarch64 = builtin.cpu.arch == .aarch64;
    if (!is_aarch64) {
        try args.append(allocator, try allocator.dupe(u8, "-A"));
        try args.append(allocator, try allocator.dupe(u8, "-H"));
        try args.append(allocator, try allocator.dupe(u8, "-P"));
    }
    try args.append(allocator, try allocator.dupe(u8, "-c"));
    try args.append(allocator, try std.fmt.allocPrint(allocator, "{d}", .{vcpu_u64}));
    try args.append(allocator, try allocator.dupe(u8, "-m"));
    try args.append(allocator, try std.fmt.allocPrint(allocator, "{d}M", .{mem_u64}));
    try args.append(allocator, try allocator.dupe(u8, "-s"));
    try args.append(allocator, try allocator.dupe(u8, "0:0,hostbridge"));
    try args.append(allocator, try allocator.dupe(u8, "-s"));
    try args.append(allocator, try std.fmt.allocPrint(allocator, "2:0,virtio-blk,{s},ro", .{rootfs_val.string}));
    try args.append(allocator, try allocator.dupe(u8, "-s"));
    try args.append(allocator, try std.fmt.allocPrint(allocator, "3:0,virtio-console,port0={s}", .{sock_val.string}));
    const bootrom_opt: ?[]const u8 = if (obj.get("bootrom_path")) |br| switch (br) {
        .string => |s| if (s.len > 0) s else null,
        .null => null,
        else => return error.InvalidPlanJson,
    } else null;
    if (is_aarch64) {
        if (bootrom_opt) |bootrom| {
            try args.append(allocator, try allocator.dupe(u8, "-o"));
            try args.append(allocator, try std.fmt.allocPrint(allocator, "bootrom={s}", .{bootrom}));
        }
    } else {
        try args.append(allocator, try allocator.dupe(u8, "-s"));
        try args.append(allocator, try allocator.dupe(u8, "31:0,lpc"));
        if (bootrom_opt) |bootrom| {
            try args.append(allocator, try allocator.dupe(u8, "-l"));
            try args.append(allocator, try std.fmt.allocPrint(allocator, "bootrom,{s}", .{bootrom}));
        }
    }
    try args.append(allocator, try allocator.dupe(u8, vm_val.string));

    return .{
        .vm_name = vm_name,
        .console_sock = console_sock,
        .bhyve_args = args,
    };
}

fn writeStdout(io: std.Io, bytes: []const u8) void {
    std.Io.File.stdout().writeStreamingAll(io, bytes) catch {};
}

fn writeStderr(io: std.Io, bytes: []const u8) void {
    std.Io.File.stderr().writeStreamingAll(io, bytes) catch {};
}

fn writeResultFile(io: std.Io, path_opt: ?[]const u8, payload: []const u8) void {
    const path = path_opt orelse return;
    if (path.len == 0) return;
    std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = path,
        .data = payload,
    }) catch {};
}

fn emitErrorJson(
    io: std.Io,
    allocator: std.mem.Allocator,
    result_file: ?[]const u8,
    code: []const u8,
    message: []const u8,
) u8 {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    out.appendSlice(allocator, "{\"status\":\"error\",\"code\":") catch {
        const fallback = "{\"status\":\"error\",\"code\":\"oom\",\"message\":\"out of memory\"}\n";
        writeResultFile(io, result_file, fallback);
        writeStderr(io, fallback);
        return 1;
    };
    appendJsonEscaped(&out, allocator, code) catch return 1;
    out.appendSlice(allocator, ",\"message\":") catch return 1;
    appendJsonEscaped(&out, allocator, message) catch return 1;
    out.appendSlice(allocator, ",\"framework\":\"bhyve\"}\n") catch return 1;

    writeResultFile(io, result_file, out.items);
    writeStderr(io, out.items);
    return 1;
}

fn emitSuccessResultFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    result_file: ?[]const u8,
    exit_code: u32,
    timed_out: bool,
    stdout_truncated: bool,
    stderr_truncated: bool,
) void {
    const path = result_file orelse return;
    if (path.len == 0) return;
    const json = std.fmt.allocPrint(
        allocator,
        "{{\"status\":\"ok\",\"exit_code\":{d},\"timed_out\":{},\"stdout_truncated\":{},\"stderr_truncated\":{}}}\n",
        .{ exit_code, timed_out, stdout_truncated, stderr_truncated },
    ) catch return;
    defer allocator.free(json);
    writeResultFile(io, path, json);
}

const freebsd_runtime = if (builtin.os.tag == .freebsd) struct {
    const c = std.c;

    fn lastErrno() u32 {
        const val = c._errno().*;
        return if (val < 0) 0 else @intCast(val);
    }

    fn ignoreSigpipe() void {
        var mask: c.sigset_t = undefined;
        _ = c.sigemptyset(&mask);
        const ign = c.Sigaction{
            .handler = .{ .handler = c.SIG.IGN },
            .flags = 0,
            .mask = mask,
        };
        _ = c.sigaction(.PIPE, &ign, null);
    }

    fn monotonicMs() u64 {
        var ts: c.timespec = undefined;
        if (c.clock_gettime(.MONOTONIC, &ts) != 0) return 0;
        const sec: u64 = if (ts.sec < 0) 0 else @intCast(ts.sec);
        const nsec: u64 = if (ts.nsec < 0) 0 else @intCast(ts.nsec);
        return sec *| 1000 +| (nsec / 1_000_000);
    }

    fn sleepMs(ms: u64) void {
        const ts = c.timespec{
            .sec = @intCast(ms / 1000),
            .nsec = @intCast((ms % 1000) * 1_000_000),
        };
        _ = c.nanosleep(&ts, null);
    }

    fn findBhyveBinary() ?[*:0]const u8 {
        if (c.access("/usr/sbin/bhyve", 1) == 0) return "/usr/sbin/bhyve";
        if (c.access("/usr/local/sbin/bhyve", 1) == 0) return "/usr/local/sbin/bhyve";
        return null;
    }

    fn isVmmAvailable() bool {
        return c.access("/dev/vmmctl", 0) == 0 or c.access("/dev/vmm", 0) == 0;
    }

    pub fn handleCheck(io: std.Io, allocator: std.mem.Allocator) u8 {
        const bhyve_ok = findBhyveBinary() != null;
        const bhyvectl_ok = c.access("/usr/sbin/bhyvectl", 1) == 0;
        const vmm_ok = isVmmAvailable();
        const json = std.fmt.allocPrint(
            allocator,
            "{{\"framework\":\"bhyve\",\"bhyve_available\":{},\"bhyvectl_available\":{},\"vmm_available\":{},\"network_devices_allowed\":false}}\n",
            .{ bhyve_ok, bhyvectl_ok, vmm_ok },
        ) catch {
            writeStdout(io, "{\"framework\":\"bhyve\",\"bhyve_available\":false,\"vmm_available\":false,\"network_devices_allowed\":false}\n");
            return 0;
        };
        defer allocator.free(json);
        writeStdout(io, json);
        return 0;
    }

    fn destroyBhyveVm(allocator: std.mem.Allocator, vm_name: []const u8) void {
        const vm_flag = allocator.printSentinel("--vm={s}", .{vm_name}, 0) catch return;
        defer allocator.free(vm_flag);

        const pid = c.fork();
        if (pid < 0) return;
        if (pid == 0) {
            var dev_flags: c.O = .{};
            dev_flags.ACCMODE = .RDWR;
            const devnull = c.open("/dev/null", dev_flags);
            if (devnull >= 0) {
                _ = c.dup2(devnull, 0);
                _ = c.dup2(devnull, 1);
                _ = c.dup2(devnull, 2);
                if (devnull > 2) _ = c.close(devnull);
            }
            const argv = [_:null]?[*:0]const u8{
                "/usr/sbin/bhyvectl",
                "--destroy",
                vm_flag.ptr,
            };
            const envp = [_:null]?[*:0]const u8{
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
            };
            _ = c.execve("/usr/sbin/bhyvectl", &argv, &envp);
            c._exit(127);
        }

        var status: c_int = 0;
        while (true) {
            const w = c.waitpid(pid, &status, 0);
            if (w < 0 and lastErrno() == @intFromEnum(c.E.INTR)) continue;
            break;
        }
    }

    fn terminateChild(pid: c.pid_t, already_reaped: *bool) void {
        if (already_reaped.*) return;
        _ = c.kill(pid, .TERM);
        const deadline = monotonicMs() +| 500;
        var status: c_int = 0;
        while (monotonicMs() < deadline) {
            const w = c.waitpid(pid, &status, c.W.NOHANG);
            if (w > 0 or (w < 0 and lastErrno() != @intFromEnum(c.E.INTR))) {
                already_reaped.* = true;
                return;
            }
            sleepMs(20);
        }
        _ = c.kill(pid, .KILL);
        while (true) {
            const w = c.waitpid(pid, &status, 0);
            if (w < 0 and lastErrno() == @intFromEnum(c.E.INTR)) continue;
            break;
        }
        already_reaped.* = true;
    }

    fn configureConsoleSocket(fd: c.fd_t, timeout_ms: u64) bool {
        const no_sigpipe: c_int = 1;
        if (c.setsockopt(fd, c.SOL.SOCKET, c.SO.NOSIGPIPE, &no_sigpipe, @sizeOf(c_int)) != 0) {
            return false;
        }
        const fl = c.fcntl(fd, c.F.GETFL, @as(c_int, 0));
        if (fl < 0) return false;
        var o_flags: c.O = @bitCast(@as(u32, @bitCast(fl)));
        if (o_flags.NONBLOCK) {
            o_flags.NONBLOCK = false;
            const raw: c_int = @bitCast(@as(u32, @bitCast(o_flags)));
            if (c.fcntl(fd, c.F.SETFL, raw) != 0) return false;
        }

        const clamped = @max(@as(u64, 100), @min(timeout_ms, 3_600_000));
        const rcv_ms = clamped + RCV_TIMEOUT_HEADROOM_MS;
        const rcv_tv = c.timeval{
            .sec = @intCast(rcv_ms / 1000),
            .usec = @intCast((rcv_ms % 1000) * 1000),
        };
        if (c.setsockopt(fd, c.SOL.SOCKET, c.SO.RCVTIMEO, &rcv_tv, @sizeOf(c.timeval)) != 0) {
            return false;
        }
        const snd_tv = c.timeval{
            .sec = @intCast(clamped / 1000),
            .usec = @intCast((clamped % 1000) * 1000),
        };
        if (c.setsockopt(fd, c.SOL.SOCKET, c.SO.SNDTIMEO, &snd_tv, @sizeOf(c.timeval)) != 0) {
            return false;
        }
        return true;
    }

    fn writeAllFd(fd: c.fd_t, data: []const u8) bool {
        var off: usize = 0;
        while (off < data.len) {
            const n = c.write(fd, data[off..].ptr, data.len - off);
            if (n < 0) {
                if (lastErrno() == @intFromEnum(c.E.INTR)) continue;
                return false;
            }
            if (n == 0) return false;
            off += @intCast(n);
        }
        return true;
    }

    fn readExactBuf(fd: c.fd_t, buf: []u8) bool {
        var off: usize = 0;
        while (off < buf.len) {
            const n = c.read(fd, buf[off..].ptr, buf.len - off);
            if (n < 0) {
                if (lastErrno() == @intFromEnum(c.E.INTR)) continue;
                return false;
            }
            if (n == 0) return false;
            off += @intCast(n);
        }
        return true;
    }

    fn readFramedBodyIncremental(
        allocator: std.mem.Allocator,
        fd: c.fd_t,
        expected_len: usize,
    ) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        var scratch: [16384]u8 = undefined;
        while (out.items.len < expected_len) {
            const remaining = expected_len - out.items.len;
            const want = @min(remaining, scratch.len);
            const n = c.read(fd, &scratch, want);
            if (n < 0) {
                if (lastErrno() == @intFromEnum(c.E.INTR)) continue;
                return error.SocketReadFailed;
            }
            if (n == 0) return error.UnexpectedEof;
            try out.appendSlice(allocator, scratch[0..@intCast(n)]);
        }
        return out.toOwnedSlice(allocator);
    }

    pub fn runBhyve(
        io: std.Io,
        allocator: std.mem.Allocator,
        vm_name: []const u8,
        bhyve_args: []const []const u8,
        append_vm_name: bool,
        console_sock: []const u8,
        exec_cmd: []const u8,
        exec_args: []const []const u8,
        env_pairs: []const EnvPair,
        timeout_ms: u64,
        result_file: ?[]const u8,
    ) u8 {
        ignoreSigpipe();

        if (console_sock.len == 0 or console_sock.len >= 104 or std.mem.indexOfScalar(u8, console_sock, 0) != null) {
            return emitErrorJson(io, allocator, result_file, "invalid_console_sock", "console_sock path is empty, NUL-containing, or exceeds FreeBSD AF_UNIX limit (103 bytes)");
        }
        const bhyve_bin = findBhyveBinary() orelse {
            return emitErrorJson(io, allocator, result_file, "bhyve_unavailable", "/usr/sbin/bhyve binary not found on FreeBSD host");
        };
        if (!isVmmAvailable()) {
            return emitErrorJson(io, allocator, result_file, "vmm_unavailable", "/dev/vmmctl and /dev/vmm kernel module (vmm.ko) are not loaded or accessible");
        }

        const req_frame = buildGuestExecFrame(allocator, exec_cmd, exec_args, env_pairs, timeout_ms) catch |err| switch (err) {
            error.FrameTooLarge => return emitErrorJson(io, allocator, result_file, "request_too_large", "encoded guest exec request exceeds 4 MiB frame cap"),
            else => return emitErrorJson(io, allocator, result_file, "encode_failed", "failed encoding framed guest exec request"),
        };
        defer allocator.free(req_frame);

        var owned_z: std.ArrayList([:0]u8) = .empty;
        defer {
            for (owned_z.items) |z| allocator.free(z);
            owned_z.deinit(allocator);
        }
        var argv_ptrs: std.ArrayList(?[*:0]const u8) = .empty;
        defer argv_ptrs.deinit(allocator);

        argv_ptrs.append(allocator, bhyve_bin) catch return emitErrorJson(io, allocator, result_file, "oom", "failed allocating bhyve argv");
        for (bhyve_args) |arg| {
            const z = allocator.dupeSentinel(u8, arg, 0) catch return emitErrorJson(io, allocator, result_file, "oom", "failed allocating bhyve arg");
            owned_z.append(allocator, z) catch {
                allocator.free(z);
                return emitErrorJson(io, allocator, result_file, "oom", "failed appending bhyve arg");
            };
            argv_ptrs.append(allocator, z.ptr) catch return emitErrorJson(io, allocator, result_file, "oom", "failed appending bhyve arg ptr");
        }
        if (append_vm_name) {
            const vm_z = allocator.dupeSentinel(u8, vm_name, 0) catch return emitErrorJson(io, allocator, result_file, "oom", "failed allocating vm_name arg");
            owned_z.append(allocator, vm_z) catch {
                allocator.free(vm_z);
                return emitErrorJson(io, allocator, result_file, "oom", "failed appending vm_name arg");
            };
            argv_ptrs.append(allocator, vm_z.ptr) catch return emitErrorJson(io, allocator, result_file, "oom", "failed appending vm_name ptr");
        }
        argv_ptrs.append(allocator, null) catch return emitErrorJson(io, allocator, result_file, "oom", "failed terminating bhyve argv");

        const envp = [_:null]?[*:0]const u8{
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        };
        const argv_c: [*:null]const ?[*:0]const u8 = @ptrCast(argv_ptrs.items.ptr);

        const bhyve_pid = c.fork();
        if (bhyve_pid < 0) {
            return emitErrorJson(io, allocator, result_file, "bhyve_fork_failed", "fork() failed spawning /usr/sbin/bhyve");
        }
        if (bhyve_pid == 0) {
            var dev_flags: c.O = .{};
            dev_flags.ACCMODE = .RDWR;
            const devnull = c.open("/dev/null", dev_flags);
            if (devnull >= 0) {
                _ = c.dup2(devnull, 0);
                _ = c.dup2(devnull, 1);
                _ = c.dup2(devnull, 2);
                if (devnull > 2) _ = c.close(devnull);
            }
            _ = c.execve(bhyve_bin, argv_c, &envp);
            c._exit(127);
        }

        var child_reaped = false;
        defer {
            terminateChild(bhyve_pid, &child_reaped);
            destroyBhyveVm(allocator, vm_name);
        }

        var sock_addr = c.sockaddr.un{
            .len = @sizeOf(c.sockaddr.un),
            .family = c.AF.UNIX,
            .path = @splat(0),
        };
        @memcpy(sock_addr.path[0..console_sock.len], console_sock);

        var conn_fd: c.fd_t = -1;
        const deadline = monotonicMs() +| CONNECT_TIMEOUT_MS;
        while (monotonicMs() < deadline) {
            var wstatus: c_int = 0;
            const w = c.waitpid(bhyve_pid, &wstatus, c.W.NOHANG);
            if (w > 0) {
                child_reaped = true;
                return emitErrorJson(io, allocator, result_file, "bhyve_exited_early", "bhyve process exited before virtio-console socket became ready");
            }

            const fd = c.socket(c.AF.UNIX, c.SOCK.STREAM | c.SOCK.CLOEXEC, 0);
            if (fd >= 0) {
                const rc = c.connect(fd, @ptrCast(&sock_addr), @sizeOf(c.sockaddr.un));
                if (rc == 0) {
                    conn_fd = fd;
                    break;
                }
                _ = c.close(fd);
            }
            sleepMs(25);
        }

        if (conn_fd < 0) {
            return emitErrorJson(io, allocator, result_file, "console_connect_failed", "timed out after 5000ms connecting to bhyve virtio-console socket");
        }
        defer _ = c.close(conn_fd);

        if (!configureConsoleSocket(conn_fd, timeout_ms)) {
            return emitErrorJson(io, allocator, result_file, "console_sockopt_failed", "failed configuring timeouts and blocking mode on bhyve console socket");
        }

        if (!writeAllFd(conn_fd, req_frame)) {
            return emitErrorJson(io, allocator, result_file, "console_write_failed", "failed writing guest exec request frame to bhyve virtio-console");
        }

        var resp_hdr: [4]u8 = undefined;
        if (!readExactBuf(conn_fd, &resp_hdr)) {
            return emitErrorJson(io, allocator, result_file, "console_read_failed", "failed reading 4-byte response header from guest agent");
        }
        const resp_len: usize = @intCast(std.mem.readInt(u32, &resp_hdr, .little));
        if (resp_len == 0 or resp_len > MAX_GUEST_FRAME_BYTES) {
            return emitErrorJson(io, allocator, result_file, "console_protocol_error", "guest agent response frame length outside 1..=4MiB bounds");
        }

        const resp_body = readFramedBodyIncremental(allocator, conn_fd, resp_len) catch {
            return emitErrorJson(io, allocator, result_file, "console_read_failed", "failed reading framed response body from guest agent");
        };
        defer allocator.free(resp_body);

        var parsed_resp = std.json.parseFromSlice(std.json.Value, allocator, resp_body, .{}) catch {
            return emitErrorJson(io, allocator, result_file, "console_protocol_error", "guest agent returned invalid JSON response");
        };
        defer parsed_resp.deinit();
        if (parsed_resp.value != .object) {
            return emitErrorJson(io, allocator, result_file, "console_protocol_error", "guest agent response root is not a JSON object");
        }
        const resp_obj = parsed_resp.value.object;
        const status_val = resp_obj.get("status") orelse {
            return emitErrorJson(io, allocator, result_file, "console_protocol_error", "guest agent response missing status field");
        };
        if (status_val != .string or !std.mem.eql(u8, status_val.string, "exec_result")) {
            const msg: []const u8 = if (resp_obj.get("message")) |m|
                (if (m == .string) m.string else "guest agent returned error")
            else
                "guest agent returned non-exec_result status";
            return emitErrorJson(io, allocator, result_file, "guest_exec_error", msg);
        }

        const out_b64: []const u8 = if (resp_obj.get("stdout_b64")) |v|
            (if (v == .string) v.string else return emitErrorJson(io, allocator, result_file, "invalid_guest_base64", "stdout_b64 is not a string"))
        else
            "";
        const err_b64: []const u8 = if (resp_obj.get("stderr_b64")) |v|
            (if (v == .string) v.string else return emitErrorJson(io, allocator, result_file, "invalid_guest_base64", "stderr_b64 is not a string"))
        else
            "";

        const stdout_bytes = decodeBase64Strict(allocator, out_b64) catch {
            return emitErrorJson(io, allocator, result_file, "invalid_guest_base64", "guest agent returned invalid base64 in stdout_b64");
        };
        defer allocator.free(stdout_bytes);

        const stderr_bytes = decodeBase64Strict(allocator, err_b64) catch {
            return emitErrorJson(io, allocator, result_file, "invalid_guest_base64", "guest agent returned invalid base64 in stderr_b64");
        };
        defer allocator.free(stderr_bytes);

        const timed_out: bool = if (resp_obj.get("timed_out")) |v| (v == .bool and v.bool) else false;
        const stdout_truncated: bool = if (resp_obj.get("stdout_truncated")) |v| (v == .bool and v.bool) else false;
        const stderr_truncated: bool = if (resp_obj.get("stderr_truncated")) |v| (v == .bool and v.bool) else false;
        const raw_exit: i32 = if (resp_obj.get("exit_code")) |v|
            (if (v == .integer) @intCast(std.math.clamp(v.integer, std.math.minInt(i32), std.math.maxInt(i32))) else 1)
        else
            (if (timed_out) 124 else 1);

        if (stdout_bytes.len > 0) writeStdout(io, stdout_bytes);
        if (stderr_bytes.len > 0) writeStderr(io, stderr_bytes);

        const result_exit_code: u32 = if (timed_out)
            124
        else if (raw_exit >= 0)
            @intCast(raw_exit)
        else blk: {
            const m: u32 = @as(u32, @bitCast(raw_exit)) & 0xFF;
            break :blk if (m == 0) 1 else m;
        };
        emitSuccessResultFile(io, allocator, result_file, result_exit_code, timed_out, stdout_truncated, stderr_truncated);

        if (timed_out) return 124;
        if (raw_exit == 0) return 0;
        const masked: u8 = @intCast(@as(u32, @bitCast(raw_exit)) & 0xFF);
        return if (masked == 0) 1 else masked;
    }
} else struct {
    pub fn handleCheck(io: std.Io, _: std.mem.Allocator) u8 {
        writeStdout(io, "{\"framework\":\"bhyve\",\"bhyve_available\":false,\"bhyvectl_available\":false,\"vmm_available\":false,\"network_devices_allowed\":false}\n");
        return 0;
    }

    pub fn runBhyve(
        io: std.Io,
        allocator: std.mem.Allocator,
        _: []const u8,
        _: []const []const u8,
        _: bool,
        _: []const u8,
        _: []const u8,
        _: []const []const u8,
        _: []const EnvPair,
        _: u64,
        result_file: ?[]const u8,
    ) u8 {
        return emitErrorJson(io, allocator, result_file, "bhyve_unsupported_os", "wardline-bhyve-runner requires FreeBSD with /dev/vmm");
    }
};

pub fn main(init: std.process.Init) !u8 {
    const allocator = init.gpa;
    const io = init.io;

    var args_it = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args_it.deinit();
    _ = args_it.next(); // skip argv[0]

    var raw_args: std.ArrayList([]const u8) = .empty;
    defer raw_args.deinit(allocator);
    while (args_it.next()) |a| {
        try raw_args.append(allocator, a);
    }

    // Pre-scan for --result-file so argument validation errors also populate the result file.
    var result_file: ?[]const u8 = null;
    {
        var scan_i: usize = 0;
        while (scan_i + 1 < raw_args.items.len) : (scan_i += 1) {
            if (std.mem.eql(u8, raw_args.items[scan_i], "--result-file")) {
                result_file = raw_args.items[scan_i + 1];
                break;
            }
        }
    }

    var check_mode = false;
    var vm_name_arg: ?[]const u8 = null;
    var bhyve_args_json: ?[]const u8 = null;
    var console_sock_arg: ?[]const u8 = null;
    var plan_json_arg: ?[]const u8 = null;
    var exec_cmd_arg: ?[]const u8 = null;
    var args_json_arg: ?[]const u8 = null;
    var env_json_arg: ?[]const u8 = null;
    var timeout_ms: u64 = 15_000;

    var idx: usize = 0;
    while (idx < raw_args.items.len) {
        const arg = raw_args.items[idx];
        if (std.mem.eql(u8, arg, "--check")) {
            check_mode = true;
            idx += 1;
        } else if (std.mem.eql(u8, arg, "--vm-name")) {
            if (idx + 1 >= raw_args.items.len) return emitErrorJson(io, allocator, result_file, "invalid_args", "--vm-name requires a value");
            vm_name_arg = raw_args.items[idx + 1];
            idx += 2;
        } else if (std.mem.eql(u8, arg, "--bhyve-args-json")) {
            if (idx + 1 >= raw_args.items.len) return emitErrorJson(io, allocator, result_file, "invalid_args", "--bhyve-args-json requires a JSON array argument");
            bhyve_args_json = raw_args.items[idx + 1];
            idx += 2;
        } else if (std.mem.eql(u8, arg, "--console-sock")) {
            if (idx + 1 >= raw_args.items.len) return emitErrorJson(io, allocator, result_file, "invalid_args", "--console-sock requires a path argument");
            console_sock_arg = raw_args.items[idx + 1];
            idx += 2;
        } else if (std.mem.eql(u8, arg, "--plan-json")) {
            if (idx + 1 >= raw_args.items.len) return emitErrorJson(io, allocator, result_file, "invalid_args", "--plan-json requires a JSON object argument");
            plan_json_arg = raw_args.items[idx + 1];
            idx += 2;
        } else if (std.mem.eql(u8, arg, "--exec")) {
            if (idx + 1 >= raw_args.items.len) return emitErrorJson(io, allocator, result_file, "invalid_args", "--exec requires a command argument");
            exec_cmd_arg = raw_args.items[idx + 1];
            idx += 2;
        } else if (std.mem.eql(u8, arg, "--args-json")) {
            if (idx + 1 >= raw_args.items.len) return emitErrorJson(io, allocator, result_file, "invalid_args", "--args-json requires a JSON array argument");
            args_json_arg = raw_args.items[idx + 1];
            idx += 2;
        } else if (std.mem.eql(u8, arg, "--env-json")) {
            if (idx + 1 >= raw_args.items.len) return emitErrorJson(io, allocator, result_file, "invalid_args", "--env-json requires a JSON array argument");
            env_json_arg = raw_args.items[idx + 1];
            idx += 2;
        } else if (std.mem.eql(u8, arg, "--timeout-ms")) {
            if (idx + 1 >= raw_args.items.len) return emitErrorJson(io, allocator, result_file, "invalid_args", "--timeout-ms requires a millisecond integer argument");
            const parsed_ms = std.fmt.parseInt(u64, raw_args.items[idx + 1], 10) catch {
                return emitErrorJson(io, allocator, result_file, "invalid_args", "--timeout-ms must be a positive unsigned integer");
            };
            if (parsed_ms == 0) {
                return emitErrorJson(io, allocator, result_file, "invalid_args", "--timeout-ms must be > 0");
            }
            timeout_ms = parsed_ms;
            idx += 2;
        } else if (std.mem.eql(u8, arg, "--result-file")) {
            if (idx + 1 >= raw_args.items.len) return emitErrorJson(io, allocator, result_file, "invalid_args", "--result-file requires a path argument");
            result_file = raw_args.items[idx + 1];
            idx += 2;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            writeStdout(
                io,
                "Usage: wardline-bhyve-runner [--check | (--vm-name <name> --bhyve-args-json <json> --console-sock <path> | --plan-json <json>) --exec <cmd> [--args-json <json>] [--env-json <json>] [--timeout-ms <ms>] [--result-file <path>]]\n",
            );
            return 0;
        } else {
            return emitErrorJson(io, allocator, result_file, "invalid_args", "unrecognized CLI argument");
        }
    }

    if (check_mode) {
        return freebsd_runtime.handleCheck(io, allocator);
    }

    var parsed_plan: ?ParsedPlan = null;
    defer if (parsed_plan) |*p| p.deinit(allocator);
    if (plan_json_arg) |pj| {
        parsed_plan = parseBootPlanJson(allocator, pj) catch {
            return emitErrorJson(io, allocator, result_file, "invalid_plan", "failed decoding --plan-json BhyveBootPlan object");
        };
    }

    const vm_name: []const u8 = vm_name_arg orelse
        (if (parsed_plan) |p| p.vm_name else return emitErrorJson(io, allocator, result_file, "invalid_args", "missing required --vm-name argument"));
    const console_sock: []const u8 = console_sock_arg orelse
        (if (parsed_plan) |p| p.console_sock else return emitErrorJson(io, allocator, result_file, "invalid_args", "missing required --console-sock argument"));
    const exec_cmd: []const u8 = exec_cmd_arg orelse
        return emitErrorJson(io, allocator, result_file, "invalid_args", "missing required --exec argument");
    if (exec_cmd.len == 0) {
        return emitErrorJson(io, allocator, result_file, "invalid_args", "--exec must be non-empty");
    }

    var explicit_bhyve_args: ?std.ArrayList([]u8) = null;
    defer if (explicit_bhyve_args) |*l| freeStringList(allocator, l);
    if (bhyve_args_json) |baj| {
        explicit_bhyve_args = parseStringArrayJson(allocator, baj) catch {
            return emitErrorJson(io, allocator, result_file, "invalid_args", "--bhyve-args-json must be a JSON array of NUL-free strings");
        };
    }

    const bhyve_args_owned: []const []u8 = if (explicit_bhyve_args) |l|
        l.items
    else if (parsed_plan) |p|
        p.bhyve_args.items
    else
        return emitErrorJson(io, allocator, result_file, "invalid_args", "missing required --bhyve-args-json (or --plan-json) argument");

    var bhyve_args_slices: std.ArrayList([]const u8) = .empty;
    defer bhyve_args_slices.deinit(allocator);
    for (bhyve_args_owned) |a| try bhyve_args_slices.append(allocator, a);

    const append_vm_name = validateBhyveArgs(bhyve_args_slices.items, vm_name) catch |err| switch (err) {
        error.InvalidVmName => return emitErrorJson(io, allocator, result_file, "invalid_vm_name", "vm_name must be 1..=31 bytes of [A-Za-z0-9_-]"),
        error.EmptyBhyveArgs => return emitErrorJson(io, allocator, result_file, "invalid_args", "bhyve argument list must be non-empty"),
        error.ForbiddenBhyveFlag => return emitErrorJson(io, allocator, result_file, "network_forbidden", "bhyve arguments rejected fail-closed: NIC/passthru devices are prohibited"),
        error.VmNameMismatch => return emitErrorJson(io, allocator, result_file, "vm_name_mismatch", "bhyve trailing positional VM name does not match --vm-name"),
    };

    var exec_args_owned: std.ArrayList([]u8) = .empty;
    defer freeStringList(allocator, &exec_args_owned);
    if (args_json_arg) |aj| {
        exec_args_owned = parseStringArrayJson(allocator, aj) catch {
            return emitErrorJson(io, allocator, result_file, "invalid_args", "--args-json must be a JSON array of strings");
        };
    }
    var exec_args_slices: std.ArrayList([]const u8) = .empty;
    defer exec_args_slices.deinit(allocator);
    for (exec_args_owned.items) |a| try exec_args_slices.append(allocator, a);

    var env_pairs: std.ArrayList(EnvPair) = .empty;
    defer freeEnvList(allocator, &env_pairs);
    if (env_json_arg) |ej| {
        env_pairs = parseEnvPairsJson(allocator, ej) catch {
            return emitErrorJson(io, allocator, result_file, "invalid_args", "--env-json must be a JSON array of [key, value] string pairs");
        };
    }

    return freebsd_runtime.runBhyve(
        io,
        allocator,
        vm_name,
        bhyve_args_slices.items,
        append_vm_name,
        console_sock,
        exec_cmd,
        exec_args_slices.items,
        env_pairs.items,
        timeout_ms,
        result_file,
    );
}

test "validateVmName enforces 1..=31 bytes and [A-Za-z0-9_-] allowlist" {
    try std.testing.expect(validateVmName("a"));
    try std.testing.expect(validateVmName("wl-vm_0123456789"));
    try std.testing.expect(validateVmName("0123456789012345678901234567890")); // exact 31 bytes
    try std.testing.expect(!validateVmName(""));
    try std.testing.expect(!validateVmName("01234567890123456789012345678901")); // 32 bytes > 31
    try std.testing.expect(!validateVmName("wl/escape"));
    try std.testing.expect(!validateVmName("wl bad"));
    try std.testing.expect(!validateVmName("wl;destroy"));
    try std.testing.expect(!validateVmName("wl.dot"));
}

test "validateBhyveArgs rejects forbidden NIC/passthru flags and accepts zero-NIC config" {
    const valid_with_name = [_][]const u8{
        "-A",
        "-H",
        "-P",
        "-c",
        "2",
        "-m",
        "256M",
        "-s",
        "0:0,hostbridge",
        "-s",
        "2:0,virtio-blk,/var/db/bootstrap/rootfs.ext4,ro",
        "-s",
        "3:0,virtio-console,port0=/tmp/wl_bhyve.sock",
        "-s",
        "31:0,lpc",
        "wl-test-01",
    };
    try std.testing.expectEqual(false, try validateBhyveArgs(&valid_with_name, "wl-test-01"));

    // Omitting trailing vm_name after flag-value pair requests runner to append vm_name.
    try std.testing.expectEqual(true, try validateBhyveArgs(valid_with_name[0 .. valid_with_name.len - 1], "wl-test-01"));

    // Trailing positional mismatch fails closed so bhyvectl --destroy cannot miss the real VM.
    try std.testing.expectError(error.VmNameMismatch, validateBhyveArgs(&valid_with_name, "wl-other"));

    const forbidden_cases = [_][]const u8{
        "4:0,virtio-net,tap0",
        "4:0,VIRTIO-NET,foo",
        "4:0,e1000,tap1",
        "5:0,passthru,1/2/0",
        "4:0,custom,tap0",
        "4:0,custom,tap",
        "/dev/tap0",
        "4:0,virtio-net,vmnet0",
        "4:0,custom,vmnet1",
        "4:0,custom,slirp",
        "4:0,custom,netgraph,path=ng0",
    };
    for (forbidden_cases) |bad| {
        const bad_args = [_][]const u8{ "-A", "-s", bad, "wl-test-01" };
        try std.testing.expectError(error.ForbiddenBhyveFlag, validateBhyveArgs(&bad_args, "wl-test-01"));
    }
}

test "buildGuestExecFrame produces 4-byte LE framed JSON with null working_dir and env" {
    const alloc = std.testing.allocator;
    const args = [_][]const u8{ "-c", "echo \"hi\"" };
    const k = try alloc.dupe(u8, "LANG");
    defer alloc.free(k);
    const v = try alloc.dupe(u8, "C");
    defer alloc.free(v);
    const env = [_]EnvPair{.{ .key = k, .val = v }};

    const frame = try buildGuestExecFrame(alloc, "/bin/sh", &args, &env, 5_000);
    defer alloc.free(frame);

    try std.testing.expect(frame.len > 4);
    const wire_len = std.mem.readInt(u32, frame[0..4], .little);
    try std.testing.expectEqual(@as(usize, wire_len), frame.len - 4);

    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, frame[4..], .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expectEqualStrings("exec", obj.get("op").?.string);
    try std.testing.expectEqualStrings("/bin/sh", obj.get("executable").?.string);
    try std.testing.expect(obj.get("working_dir").? == .null);
    try std.testing.expectEqual(@as(i64, 5_000), obj.get("timeout_ms").?.integer);
    try std.testing.expectEqual(@as(usize, 2), obj.get("args").?.array.items.len);
    try std.testing.expectEqualStrings("-c", obj.get("args").?.array.items[0].string);
    try std.testing.expectEqualStrings("echo \"hi\"", obj.get("args").?.array.items[1].string);
    try std.testing.expectEqual(@as(usize, 1), obj.get("env").?.array.items.len);
    try std.testing.expectEqualStrings("LANG", obj.get("env").?.array.items[0].array.items[0].string);
    try std.testing.expectEqualStrings("C", obj.get("env").?.array.items[0].array.items[1].string);
}

test "decodeBase64Strict decodes valid payloads and rejects malformed base64" {
    const alloc = std.testing.allocator;
    const ok = try decodeBase64Strict(alloc, "aGVsbG8gd29ybGQ=");
    defer alloc.free(ok);
    try std.testing.expectEqualStrings("hello world", ok);

    const empty = try decodeBase64Strict(alloc, "");
    defer alloc.free(empty);
    try std.testing.expectEqual(@as(usize, 0), empty.len);

    try std.testing.expectError(error.InvalidCharacter, decodeBase64Strict(alloc, "!!!!"));
    try std.testing.expectError(error.InvalidPadding, decodeBase64Strict(alloc, "abc"));
}
