const std = @import("std");
const builtin = @import("builtin");

// Wardline native Windows Hyper-V HCS (Host Compute Service) L2 MicroVM runner.
// Dynamically resolves computecore.dll and ws2_32.dll exports from System32 via LoadLibraryExW
// (LOAD_LIBRARY_SEARCH_SYSTEM32), enforces strict HvSocket + read-only VirtualDisk Scsi allowlist,
// mandatory ShouldTerminateOnLastHandleClosed, absolute non-reparse image paths fail-closed,
// and executes guest commands over Hyper-V AF_HYPERV vsock framing.

const w = std.os.windows;
const HRESULT = i32;
const HCS_OPERATION = ?*anyopaque;
const HCS_SYSTEM = ?*anyopaque;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x00000800;
const FILE_ATTRIBUTE_REPARSE_POINT: w.DWORD = 0x00000400;
const INVALID_FILE_ATTRIBUTES: w.DWORD = 0xFFFFFFFF;

const DEFAULT_VSOCK_PORT: u32 = 5000;
const MAX_GUEST_FRAME_BYTES: usize = 4 * 1024 * 1024;
const VSOCK_CONNECT_DEADLINE_MS: u64 = 5_000;
const VSOCK_CONNECT_BACKOFF_MS: w.DWORD = 25;
const VSOCK_SEND_TIMEOUT_MS: u32 = 5_000;
const VSOCK_RECV_HEADROOM_MS: u64 = 2_500;

const AF_HYPERV: u16 = 34;
const SOCK_STREAM: i32 = 1;
const HV_PROTOCOL_RAW: i32 = 1;
const SOL_SOCKET: i32 = 0xFFFF;
const SO_SNDTIMEO: i32 = 0x1005;
const SO_RCVTIMEO: i32 = 0x1006;

const SOCKET = usize;
const INVALID_SOCKET: SOCKET = std.math.maxInt(usize);
const SOCKET_ERROR: i32 = -1;

pub const GUID = extern struct {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [8]u8,
};

pub const SOCKADDR_HV = extern struct {
    family: u16 = AF_HYPERV,
    reserved: u16 = 0,
    vm_id: GUID,
    service_id: GUID,
};

pub fn vsockServiceGuid(vsock_port: u32) GUID {
    return .{
        .data1 = vsock_port,
        .data2 = 0xfacb,
        .data3 = 0x11e6,
        .data4 = .{ 0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3 },
    };
}

const UuidV4 = struct {
    guid: GUID,
    text: [36]u8,
};

fn uuidV4FromBytes(raw: [16]u8) UuidV4 {
    var b = raw;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;

    const guid = GUID{
        .data1 = std.mem.readInt(u32, b[0..4], .big),
        .data2 = std.mem.readInt(u16, b[4..6], .big),
        .data3 = std.mem.readInt(u16, b[6..8], .big),
        .data4 = b[8..16].*,
    };
    var text: [36]u8 = undefined;
    _ = std.fmt.bufPrint(
        &text,
        "{x:0>8}-{x:0>4}-{x:0>4}-{x:0>2}{x:0>2}-{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}",
        .{
            guid.data1,
            guid.data2,
            guid.data3,
            guid.data4[0],
            guid.data4[1],
            guid.data4[2],
            guid.data4[3],
            guid.data4[4],
            guid.data4[5],
            guid.data4[6],
            guid.data4[7],
        },
    ) catch unreachable;
    return .{ .guid = guid, .text = text };
}

fn generateUuidV4(io: std.Io) UuidV4 {
    var raw: [16]u8 = undefined;
    io.random(&raw);
    return uuidV4FromBytes(raw);
}

fn parseHexByte(s: []const u8) ?u8 {
    if (s.len != 2) return null;
    return std.fmt.parseInt(u8, s, 16) catch null;
}

fn parseGuid(raw: []const u8) ?GUID {
    var s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len == 38 and s[0] == '{' and s[37] == '}') {
        s = s[1..37];
    }
    if (s.len != 36) return null;
    if (s[8] != '-' or s[13] != '-' or s[18] != '-' or s[23] != '-') return null;

    const data1 = std.fmt.parseInt(u32, s[0..8], 16) catch return null;
    const data2 = std.fmt.parseInt(u16, s[9..13], 16) catch return null;
    const data3 = std.fmt.parseInt(u16, s[14..18], 16) catch return null;

    var data4: [8]u8 = undefined;
    data4[0] = parseHexByte(s[19..21]) orelse return null;
    data4[1] = parseHexByte(s[21..23]) orelse return null;
    data4[2] = parseHexByte(s[24..26]) orelse return null;
    data4[3] = parseHexByte(s[26..28]) orelse return null;
    data4[4] = parseHexByte(s[28..30]) orelse return null;
    data4[5] = parseHexByte(s[30..32]) orelse return null;
    data4[6] = parseHexByte(s[32..34]) orelse return null;
    data4[7] = parseHexByte(s[34..36]) orelse return null;

    return .{
        .data1 = data1,
        .data2 = data2,
        .data3 = data3,
        .data4 = data4,
    };
}

extern "kernel32" fn LoadLibraryExW(
    lpLibFileName: [*:0]const u16,
    hFile: ?*anyopaque,
    dwFlags: u32,
) callconv(.winapi) ?w.HMODULE;
extern "kernel32" fn GetFileAttributesW(lpFileName: w.LPCWSTR) callconv(.winapi) w.DWORD;
extern "kernel32" fn GetProcAddress(hModule: w.HMODULE, lpProcName: [*:0]const u8) callconv(.winapi) ?*anyopaque;
extern "kernel32" fn FreeLibrary(hLibModule: w.HMODULE) callconv(.winapi) w.BOOL;
extern "kernel32" fn LocalFree(hMem: ?*anyopaque) callconv(.winapi) ?*anyopaque;
extern "kernel32" fn GetTickCount64() callconv(.winapi) u64;
extern "kernel32" fn Sleep(dwMilliseconds: w.DWORD) callconv(.winapi) void;

const FnHcsCreateOperation = *const fn (
    context: ?*anyopaque,
    callback: ?*anyopaque,
) callconv(.winapi) HCS_OPERATION;

const FnHcsCloseOperation = *const fn (
    operation: HCS_OPERATION,
) callconv(.winapi) void;

const FnHcsWaitForOperationResult = *const fn (
    operation: HCS_OPERATION,
    timeoutMs: w.DWORD,
    resultDocument: *?w.LPWSTR,
) callconv(.winapi) HRESULT;

const FnHcsCreateComputeSystem = *const fn (
    id: w.LPCWSTR,
    configuration: w.LPCWSTR,
    operation: HCS_OPERATION,
    securityDescriptor: ?*const anyopaque,
    computeSystem: *HCS_SYSTEM,
) callconv(.winapi) HRESULT;

const FnHcsStartComputeSystem = *const fn (
    computeSystem: HCS_SYSTEM,
    operation: HCS_OPERATION,
    options: ?w.LPCWSTR,
) callconv(.winapi) HRESULT;

const FnHcsGetComputeSystemProperties = *const fn (
    computeSystem: HCS_SYSTEM,
    operation: HCS_OPERATION,
    propertyQuery: ?w.LPCWSTR,
) callconv(.winapi) HRESULT;

const FnHcsTerminateComputeSystem = *const fn (
    computeSystem: HCS_SYSTEM,
    operation: HCS_OPERATION,
    options: ?w.LPCWSTR,
) callconv(.winapi) HRESULT;

const FnHcsCloseComputeSystem = *const fn (
    computeSystem: HCS_SYSTEM,
) callconv(.winapi) void;

const REQUIRED_EXPORTS_COUNT: usize = 7;

const HcsApi = struct {
    module: ?w.HMODULE = null,
    create_compute_system: ?FnHcsCreateComputeSystem = null,
    start_compute_system: ?FnHcsStartComputeSystem = null,
    get_compute_system_properties: ?FnHcsGetComputeSystemProperties = null,
    terminate_compute_system: ?FnHcsTerminateComputeSystem = null,
    close_compute_system: ?FnHcsCloseComputeSystem = null,
    create_operation: ?FnHcsCreateOperation = null,
    wait_for_operation_result: ?FnHcsWaitForOperationResult = null,
    close_operation: ?FnHcsCloseOperation = null,
    resolved_count: usize = 0,

    fn resolveFn(comptime T: type, mod: w.HMODULE, name: [*:0]const u8) ?T {
        const raw = GetProcAddress(mod, name) orelse return null;
        return @ptrCast(@alignCast(raw));
    }

    pub fn load() HcsApi {
        if (comptime builtin.os.tag != .windows) {
            return .{};
        }
        const dll_w = std.unicode.wtf8ToWtf16LeStringLiteral("computecore.dll");
        const mod = LoadLibraryExW(dll_w, null, LOAD_LIBRARY_SEARCH_SYSTEM32) orelse return .{};

        var api = HcsApi{ .module = mod };
        if (resolveFn(FnHcsCreateComputeSystem, mod, "HcsCreateComputeSystem")) |f| {
            api.create_compute_system = f;
            api.resolved_count += 1;
        }
        if (resolveFn(FnHcsStartComputeSystem, mod, "HcsStartComputeSystem")) |f| {
            api.start_compute_system = f;
            api.resolved_count += 1;
        }
        if (resolveFn(FnHcsTerminateComputeSystem, mod, "HcsTerminateComputeSystem")) |f| {
            api.terminate_compute_system = f;
            api.resolved_count += 1;
        }
        if (resolveFn(FnHcsCloseComputeSystem, mod, "HcsCloseComputeSystem")) |f| {
            api.close_compute_system = f;
            api.resolved_count += 1;
        }
        if (resolveFn(FnHcsCreateOperation, mod, "HcsCreateOperation")) |f| {
            api.create_operation = f;
            api.resolved_count += 1;
        }
        if (resolveFn(FnHcsWaitForOperationResult, mod, "HcsWaitForOperationResult")) |f| {
            api.wait_for_operation_result = f;
            api.resolved_count += 1;
        }
        if (resolveFn(FnHcsCloseOperation, mod, "HcsCloseOperation")) |f| {
            api.close_operation = f;
            api.resolved_count += 1;
        }
        api.get_compute_system_properties = resolveFn(
            FnHcsGetComputeSystemProperties,
            mod,
            "HcsGetComputeSystemProperties",
        );
        return api;
    }

    pub fn allExportsResolved(self: *const HcsApi) bool {
        return self.module != null and self.resolved_count == REQUIRED_EXPORTS_COUNT;
    }

    pub fn deinit(self: *HcsApi) void {
        if (self.module) |mod| {
            _ = FreeLibrary(mod);
            self.module = null;
        }
    }
};

const FnWSAStartup = *const fn (wVersionRequested: u16, lpWSAData: *anyopaque) callconv(.winapi) i32;
const FnWSACleanup = *const fn () callconv(.winapi) i32;
const FnWSAGetLastError = *const fn () callconv(.winapi) i32;
const FnSocket = *const fn (af: i32, sock_type: i32, protocol: i32) callconv(.winapi) SOCKET;
const FnSetsockopt = *const fn (s: SOCKET, level: i32, optname: i32, optval: [*]const u8, optlen: i32) callconv(.winapi) i32;
const FnConnect = *const fn (s: SOCKET, name: *const SOCKADDR_HV, namelen: i32) callconv(.winapi) i32;
const FnSend = *const fn (s: SOCKET, buf: [*]const u8, len: i32, flags: i32) callconv(.winapi) i32;
const FnRecv = *const fn (s: SOCKET, buf: [*]u8, len: i32, flags: i32) callconv(.winapi) i32;
const FnClosesocket = *const fn (s: SOCKET) callconv(.winapi) i32;

const Ws2Api = struct {
    module: ?w.HMODULE = null,
    wsa_started: bool = false,
    wsa_startup: ?FnWSAStartup = null,
    wsa_cleanup: ?FnWSACleanup = null,
    wsa_get_last_error: ?FnWSAGetLastError = null,
    socket_fn: ?FnSocket = null,
    setsockopt_fn: ?FnSetsockopt = null,
    connect_fn: ?FnConnect = null,
    send_fn: ?FnSend = null,
    recv_fn: ?FnRecv = null,
    closesocket_fn: ?FnClosesocket = null,

    fn resolveFn(comptime T: type, mod: w.HMODULE, name: [*:0]const u8) ?T {
        const raw = GetProcAddress(mod, name) orelse return null;
        return @ptrCast(@alignCast(raw));
    }

    pub fn loadAndInit() ?Ws2Api {
        if (comptime builtin.os.tag != .windows) return null;
        const dll_w = std.unicode.wtf8ToWtf16LeStringLiteral("ws2_32.dll");
        const mod = LoadLibraryExW(dll_w, null, LOAD_LIBRARY_SEARCH_SYSTEM32) orelse return null;

        var api = Ws2Api{
            .module = mod,
            .wsa_startup = resolveFn(FnWSAStartup, mod, "WSAStartup"),
            .wsa_cleanup = resolveFn(FnWSACleanup, mod, "WSACleanup"),
            .wsa_get_last_error = resolveFn(FnWSAGetLastError, mod, "WSAGetLastError"),
            .socket_fn = resolveFn(FnSocket, mod, "socket"),
            .setsockopt_fn = resolveFn(FnSetsockopt, mod, "setsockopt"),
            .connect_fn = resolveFn(FnConnect, mod, "connect"),
            .send_fn = resolveFn(FnSend, mod, "send"),
            .recv_fn = resolveFn(FnRecv, mod, "recv"),
            .closesocket_fn = resolveFn(FnClosesocket, mod, "closesocket"),
        };
        if (api.wsa_startup == null or
            api.wsa_cleanup == null or
            api.wsa_get_last_error == null or
            api.socket_fn == null or
            api.setsockopt_fn == null or
            api.connect_fn == null or
            api.send_fn == null or
            api.recv_fn == null or
            api.closesocket_fn == null)
        {
            api.deinit();
            return null;
        }
        var wsa_data: [512]u8 align(8) = @splat(0);
        if (api.wsa_startup.?(0x0202, &wsa_data) != 0) {
            api.deinit();
            return null;
        }
        api.wsa_started = true;
        return api;
    }

    pub fn deinit(self: *Ws2Api) void {
        if (self.wsa_started) {
            if (self.wsa_cleanup) |cleanup| _ = cleanup();
            self.wsa_started = false;
        }
        if (self.module) |mod| {
            _ = FreeLibrary(mod);
            self.module = null;
        }
    }
};

fn writeStdout(io: std.Io, bytes: []const u8) void {
    std.Io.File.stdout().writeStreamingAll(io, bytes) catch {};
}

fn writeStderr(io: std.Io, bytes: []const u8) void {
    std.Io.File.stderr().writeStreamingAll(io, bytes) catch {};
}

fn writeResultFileBestEffort(io: std.Io, path_opt: ?[]const u8, bytes: []const u8) void {
    const path = path_opt orelse return;
    if (path.len == 0) return;
    std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = bytes }) catch {};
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

fn emitErrorJson(
    io: std.Io,
    allocator: std.mem.Allocator,
    result_file: ?[]const u8,
    code: []const u8,
    message: []const u8,
    hresult: ?HRESULT,
    detail: ?[]const u8,
) u8 {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    out.appendSlice(allocator, "{\"status\":\"error\",\"code\":") catch {
        const fallback = "{\"status\":\"error\",\"code\":\"oom\"}\n";
        writeResultFileBestEffort(io, result_file, fallback);
        writeStderr(io, fallback);
        return 1;
    };
    appendJsonEscaped(&out, allocator, code) catch return 1;
    out.appendSlice(allocator, ",\"message\":") catch return 1;
    appendJsonEscaped(&out, allocator, message) catch return 1;
    if (hresult) |hr| {
        const hr_u32: u32 = @bitCast(hr);
        var hr_buf: [32]u8 = undefined;
        const hr_str = std.fmt.bufPrint(&hr_buf, ",\"hresult\":\"0x{x:0>8}\"", .{hr_u32}) catch "";
        out.appendSlice(allocator, hr_str) catch return 1;
    }
    if (detail) |d| {
        if (d.len > 0) {
            out.appendSlice(allocator, ",\"hcs_detail\":") catch return 1;
            appendJsonEscaped(&out, allocator, d) catch return 1;
        }
    }
    out.appendSlice(allocator, "}\n") catch return 1;
    writeResultFileBestEffort(io, result_file, out.items);
    writeStderr(io, out.items);
    return 1;
}

fn containsAsciiIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or haystack.len < needle.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

fn isForbiddenNetworkKey(key: []const u8) bool {
    return std.ascii.eqlIgnoreCase(key, "Networking") or
        std.ascii.eqlIgnoreCase(key, "NetworkAdapters") or
        std.ascii.eqlIgnoreCase(key, "NetworkAdapter") or
        std.ascii.eqlIgnoreCase(key, "Nic") or
        std.ascii.eqlIgnoreCase(key, "Nics") or
        std.ascii.eqlIgnoreCase(key, "Network") or
        std.ascii.eqlIgnoreCase(key, "NetworkEndpoints") or
        containsAsciiIgnoreCase(key, "Networking") or
        containsAsciiIgnoreCase(key, "NetworkAdapter");
}

fn hasForbiddenNetworkKey(val: std.json.Value) bool {
    switch (val) {
        .object => |obj| {
            var it = obj.iterator();
            while (it.next()) |entry| {
                if (isForbiddenNetworkKey(entry.key_ptr.*)) return true;
                if (hasForbiddenNetworkKey(entry.value_ptr.*)) return true;
            }
            return false;
        },
        .array => |arr| {
            for (arr.items) |item| {
                if (hasForbiddenNetworkKey(item)) return true;
            }
            return false;
        },
        else => return false,
    }
}

const ConfigValidationError = error{
    InvalidJson,
    RootNotObject,
    MissingTerminateOnLastHandleClosed,
    MissingVirtualMachine,
    ForbiddenNetworkConfig,
    ForbiddenDeviceConfig,
    InvalidImagePath,
    ReparsePointRejected,
    OutOfMemory,
};

fn checkPathAttrsNotReparse(allocator: std.mem.Allocator, prefix: []const u8) ConfigValidationError!void {
    const path_w = utf8ToWideZ(allocator, prefix) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidImagePath,
    };
    defer allocator.free(path_w);
    const attrs = GetFileAttributesW(path_w.ptr);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return error.InvalidImagePath;
    }
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return error.ReparsePointRejected;
    }
}

fn rejectIfReparsePoint(allocator: std.mem.Allocator, raw_path: []const u8) ConfigValidationError!void {
    const trimmed = std.mem.trim(u8, raw_path, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidImagePath;
    if (std.mem.indexOfScalar(u8, trimmed, 0) != null) return error.InvalidImagePath;

    const norm = try allocator.alloc(u8, trimmed.len);
    defer allocator.free(norm);
    for (trimmed, 0..) |ch, idx| {
        norm[idx] = if (ch == '/') '\\' else ch;
    }

    // Strictly require an absolute local Windows drive path (`X:\...`) or extended-length
    // drive path (`\\?\X:\...`). Reject relative paths, drive-relative paths, UNC shares,
    // and Win32 device namespaces fail-closed.
    var start_idx: usize = 0;
    if (norm.len > 7 and
        std.mem.startsWith(u8, norm, "\\\\?\\") and
        std.ascii.isAlphabetic(norm[4]) and
        norm[5] == ':' and
        norm[6] == '\\')
    {
        start_idx = 7;
    } else if (norm.len > 3 and
        std.ascii.isAlphabetic(norm[0]) and
        norm[1] == ':' and
        norm[2] == '\\')
    {
        start_idx = 3;
    } else {
        return error.InvalidImagePath;
    }

    // Reject parent-directory traversal (`..`) and verify at least one path component exists.
    var scan_pos = start_idx;
    var component_count: usize = 0;
    while (scan_pos < norm.len) {
        while (scan_pos < norm.len and norm[scan_pos] == '\\') : (scan_pos += 1) {}
        if (scan_pos >= norm.len) break;
        const next_sep = std.mem.indexOfScalarPos(u8, norm, scan_pos, '\\') orelse norm.len;
        const comp = norm[scan_pos..next_sep];
        if (std.mem.eql(u8, comp, "..")) return error.InvalidImagePath;
        component_count += 1;
        scan_pos = next_sep;
    }
    if (component_count == 0) return error.InvalidImagePath;

    if (comptime builtin.os.tag == .windows) {
        try checkPathAttrsNotReparse(allocator, norm[0..start_idx]);
        var pos = start_idx;
        var checked_leaf = false;
        while (pos < norm.len) {
            while (pos < norm.len and norm[pos] == '\\') : (pos += 1) {}
            if (pos >= norm.len) break;
            const next_sep = std.mem.indexOfScalarPos(u8, norm, pos, '\\') orelse norm.len;
            try checkPathAttrsNotReparse(allocator, norm[0..next_sep]);
            if (next_sep == norm.len) checked_leaf = true;
            pos = next_sep;
        }
        if (!checked_leaf) {
            try checkPathAttrsNotReparse(allocator, norm);
        }
    }
}

fn validateImagePathsInValue(allocator: std.mem.Allocator, val: std.json.Value) ConfigValidationError!void {
    switch (val) {
        .object => |obj| {
            var it = obj.iterator();
            while (it.next()) |entry| {
                const key = entry.key_ptr.*;
                if (std.ascii.eqlIgnoreCase(key, "KernelFilePath") or
                    std.ascii.eqlIgnoreCase(key, "InitRdPath"))
                {
                    if (entry.value_ptr.* != .string) return error.InvalidImagePath;
                    try rejectIfReparsePoint(allocator, entry.value_ptr.string);
                } else {
                    try validateImagePathsInValue(allocator, entry.value_ptr.*);
                }
            }
        },
        .array => |arr| {
            for (arr.items) |item| {
                try validateImagePathsInValue(allocator, item);
            }
        },
        else => {},
    }
}

fn validateScsiAttachment(allocator: std.mem.Allocator, att_obj: std.json.ObjectMap) ConfigValidationError!void {
    var seen_type = false;
    var seen_read_only = false;
    var seen_path = false;
    var seen_caching = false;
    var seen_ignore_flushes = false;
    var path_str: []const u8 = "";

    var it = att_obj.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        const val = entry.value_ptr.*;
        if (std.ascii.eqlIgnoreCase(key, "Type")) {
            if (seen_type) return error.ForbiddenDeviceConfig;
            if (val != .string or !std.ascii.eqlIgnoreCase(val.string, "VirtualDisk")) {
                return error.ForbiddenDeviceConfig;
            }
            seen_type = true;
        } else if (std.ascii.eqlIgnoreCase(key, "ReadOnly")) {
            if (seen_read_only) return error.ForbiddenDeviceConfig;
            if (val != .bool or !val.bool) {
                return error.ForbiddenDeviceConfig;
            }
            seen_read_only = true;
        } else if (std.ascii.eqlIgnoreCase(key, "Path")) {
            if (seen_path) return error.ForbiddenDeviceConfig;
            if (val != .string) return error.InvalidImagePath;
            path_str = val.string;
            seen_path = true;
        } else if (std.ascii.eqlIgnoreCase(key, "CachingMode")) {
            if (seen_caching) return error.ForbiddenDeviceConfig;
            if (val != .string) return error.ForbiddenDeviceConfig;
            if (!std.ascii.eqlIgnoreCase(val.string, "None") and
                !std.ascii.eqlIgnoreCase(val.string, "ReadOnly"))
            {
                return error.ForbiddenDeviceConfig;
            }
            seen_caching = true;
        } else if (std.ascii.eqlIgnoreCase(key, "IgnoreFlushes")) {
            if (seen_ignore_flushes) return error.ForbiddenDeviceConfig;
            if (val != .bool) return error.ForbiddenDeviceConfig;
            seen_ignore_flushes = true;
        } else {
            if (isForbiddenNetworkKey(key)) return error.ForbiddenNetworkConfig;
            return error.ForbiddenDeviceConfig;
        }
    }

    if (!seen_type or !seen_read_only) return error.ForbiddenDeviceConfig;
    if (!seen_path) return error.InvalidImagePath;
    try rejectIfReparsePoint(allocator, path_str);
}

fn validateScsiDevice(allocator: std.mem.Allocator, scsi_obj: std.json.ObjectMap) ConfigValidationError!void {
    if (scsi_obj.count() == 0) return error.ForbiddenDeviceConfig;
    var ctrl_it = scsi_obj.iterator();
    while (ctrl_it.next()) |ctrl_entry| {
        if (ctrl_entry.value_ptr.* != .object) return error.ForbiddenDeviceConfig;
        const ctrl_obj = ctrl_entry.value_ptr.object;
        var attachments_opt: ?std.json.ObjectMap = null;
        var field_it = ctrl_obj.iterator();
        while (field_it.next()) |f_entry| {
            if (std.ascii.eqlIgnoreCase(f_entry.key_ptr.*, "Attachments")) {
                if (attachments_opt != null) return error.ForbiddenDeviceConfig;
                if (f_entry.value_ptr.* != .object) return error.ForbiddenDeviceConfig;
                attachments_opt = f_entry.value_ptr.object;
            } else {
                if (isForbiddenNetworkKey(f_entry.key_ptr.*)) return error.ForbiddenNetworkConfig;
                return error.ForbiddenDeviceConfig;
            }
        }
        const attachments = attachments_opt orelse return error.ForbiddenDeviceConfig;
        if (attachments.count() == 0) return error.ForbiddenDeviceConfig;
        var att_it = attachments.iterator();
        while (att_it.next()) |att_entry| {
            if (att_entry.value_ptr.* != .object) return error.ForbiddenDeviceConfig;
            try validateScsiAttachment(allocator, att_entry.value_ptr.object);
        }
    }
}

fn validateAllowedDevices(allocator: std.mem.Allocator, vm_obj: std.json.ObjectMap) ConfigValidationError!void {
    var devices_obj_opt: ?std.json.ObjectMap = null;
    var vm_it = vm_obj.iterator();
    while (vm_it.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "Devices")) {
            if (devices_obj_opt != null) return error.ForbiddenDeviceConfig;
            if (entry.value_ptr.* != .object) return error.ForbiddenDeviceConfig;
            devices_obj_opt = entry.value_ptr.object;
        }
    }
    const devices_obj = devices_obj_opt orelse return;
    var hvsocket_seen = false;
    var scsi_seen = false;
    var it = devices_obj.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        if (std.ascii.eqlIgnoreCase(key, "HvSocket")) {
            if (hvsocket_seen) return error.ForbiddenDeviceConfig;
            if (entry.value_ptr.* != .object) return error.ForbiddenDeviceConfig;
            hvsocket_seen = true;
        } else if (std.ascii.eqlIgnoreCase(key, "Scsi")) {
            if (scsi_seen) return error.ForbiddenDeviceConfig;
            if (entry.value_ptr.* != .object) return error.ForbiddenDeviceConfig;
            try validateScsiDevice(allocator, entry.value_ptr.object);
            scsi_seen = true;
        } else {
            if (isForbiddenNetworkKey(key)) return error.ForbiddenNetworkConfig;
            return error.ForbiddenDeviceConfig;
        }
    }
}

fn validateHcsConfigJson(allocator: std.mem.Allocator, raw: []const u8) ConfigValidationError!void {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{
        .duplicate_field_behavior = .@"error",
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidJson,
    };
    defer parsed.deinit();

    if (parsed.value != .object) return error.RootNotObject;

    var vm_val_opt: ?std.json.Value = null;
    var terminate_on_close_seen = false;
    var terminate_on_close_val = false;

    var root_it = parsed.value.object.iterator();
    while (root_it.next()) |entry| {
        const key = entry.key_ptr.*;
        if (std.ascii.eqlIgnoreCase(key, "VirtualMachine")) {
            if (vm_val_opt != null) return error.InvalidJson;
            if (entry.value_ptr.* != .object) return error.MissingVirtualMachine;
            vm_val_opt = entry.value_ptr.*;
        } else if (std.ascii.eqlIgnoreCase(key, "ShouldTerminateOnLastHandleClosed")) {
            if (terminate_on_close_seen) return error.InvalidJson;
            if (entry.value_ptr.* != .bool) return error.MissingTerminateOnLastHandleClosed;
            terminate_on_close_seen = true;
            terminate_on_close_val = entry.value_ptr.bool;
        }
    }

    if (!terminate_on_close_seen or !terminate_on_close_val) {
        return error.MissingTerminateOnLastHandleClosed;
    }
    const vm_val = vm_val_opt orelse return error.MissingVirtualMachine;
    if (hasForbiddenNetworkKey(parsed.value)) return error.ForbiddenNetworkConfig;
    try validateAllowedDevices(allocator, vm_val.object);
    try validateImagePathsInValue(allocator, vm_val);
}

const EnvPair = struct {
    key: []u8,
    val: []u8,
};

const OwnedStringList = struct {
    items: std.ArrayList([]u8) = .empty,

    fn deinit(self: *OwnedStringList, allocator: std.mem.Allocator) void {
        for (self.items.items) |s| allocator.free(s);
        self.items.deinit(allocator);
    }
};

const OwnedEnvList = struct {
    items: std.ArrayList(EnvPair) = .empty,

    fn deinit(self: *OwnedEnvList, allocator: std.mem.Allocator) void {
        for (self.items.items) |p| {
            allocator.free(p.key);
            allocator.free(p.val);
        }
        self.items.deinit(allocator);
    }
};

fn parseArgsJsonAlloc(allocator: std.mem.Allocator, raw: []const u8) !OwnedStringList {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch
        return error.InvalidArgsJson;
    defer parsed.deinit();
    if (parsed.value != .array) return error.InvalidArgsJson;

    var out = OwnedStringList{};
    errdefer out.deinit(allocator);
    for (parsed.value.array.items) |item| {
        if (item != .string) return error.InvalidArgsJson;
        if (std.mem.indexOfScalar(u8, item.string, 0) != null) return error.InvalidArgsJson;
        const dup = try allocator.dupe(u8, item.string);
        errdefer allocator.free(dup);
        try out.items.append(allocator, dup);
    }
    return out;
}

fn parseEnvJsonAlloc(allocator: std.mem.Allocator, raw: []const u8) !OwnedEnvList {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch
        return error.InvalidEnvJson;
    defer parsed.deinit();

    var out = OwnedEnvList{};
    errdefer out.deinit(allocator);

    switch (parsed.value) {
        .array => |arr| {
            for (arr.items) |item| {
                if (item != .array or item.array.items.len != 2) return error.InvalidEnvJson;
                const k_val = item.array.items[0];
                const v_val = item.array.items[1];
                if (k_val != .string or v_val != .string) return error.InvalidEnvJson;
                if (k_val.string.len == 0 or
                    std.mem.indexOfAny(u8, k_val.string, "\x00=\r\n") != null or
                    std.mem.indexOfAny(u8, v_val.string, "\x00\r\n") != null)
                {
                    return error.InvalidEnvJson;
                }
                const k_dup = try allocator.dupe(u8, k_val.string);
                errdefer allocator.free(k_dup);
                const v_dup = try allocator.dupe(u8, v_val.string);
                errdefer allocator.free(v_dup);
                try out.items.append(allocator, .{ .key = k_dup, .val = v_dup });
            }
        },
        .object => |obj| {
            var it = obj.iterator();
            while (it.next()) |entry| {
                const k = entry.key_ptr.*;
                const v_val = entry.value_ptr.*;
                if (v_val != .string) return error.InvalidEnvJson;
                if (k.len == 0 or
                    std.mem.indexOfAny(u8, k, "\x00=\r\n") != null or
                    std.mem.indexOfAny(u8, v_val.string, "\x00\r\n") != null)
                {
                    return error.InvalidEnvJson;
                }
                const k_dup = try allocator.dupe(u8, k);
                errdefer allocator.free(k_dup);
                const v_dup = try allocator.dupe(u8, v_val.string);
                errdefer allocator.free(v_dup);
                try out.items.append(allocator, .{ .key = k_dup, .val = v_dup });
            }
        },
        else => return error.InvalidEnvJson,
    }
    return out;
}

fn validateArgsJsonArray(allocator: std.mem.Allocator, raw: []const u8) bool {
    var list = parseArgsJsonAlloc(allocator, raw) catch return false;
    list.deinit(allocator);
    return true;
}

/// Serializes `GuestRequest::Exec` matching `crates/wardline-guest-agent/src/protocol.rs`
/// (`#[serde(tag = "op", rename_all = "snake_case")]`) with `"working_dir":null`.
fn buildGuestExecRequestJson(
    allocator: std.mem.Allocator,
    executable: []const u8,
    exec_args: []const []const u8,
    env_pairs: []const EnvPair,
    timeout_ms: u64,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    try out.appendSlice(allocator, "{\"op\":\"exec\",\"executable\":");
    try appendJsonEscaped(&out, allocator, executable);
    try out.appendSlice(allocator, ",\"args\":[");
    for (exec_args, 0..) |a, idx| {
        if (idx > 0) try out.append(allocator, ',');
        try appendJsonEscaped(&out, allocator, a);
    }
    try out.appendSlice(allocator, "],\"env\":[");
    for (env_pairs, 0..) |pair, idx| {
        if (idx > 0) try out.append(allocator, ',');
        try out.append(allocator, '[');
        try appendJsonEscaped(&out, allocator, pair.key);
        try out.append(allocator, ',');
        try appendJsonEscaped(&out, allocator, pair.val);
        try out.append(allocator, ']');
    }
    const guest_timeout_u32: u32 = @intCast(@min(timeout_ms, @as(u64, std.math.maxInt(u32))));
    var tail_buf: [64]u8 = undefined;
    const tail = std.fmt.bufPrint(&tail_buf, "],\"working_dir\":null,\"timeout_ms\":{d}}}", .{guest_timeout_u32}) catch unreachable;
    try out.appendSlice(allocator, tail);

    if (out.items.len == 0 or out.items.len > MAX_GUEST_FRAME_BYTES) {
        return error.FrameTooLarge;
    }
    return try out.toOwnedSlice(allocator);
}

fn decodeBase64Strict(allocator: std.mem.Allocator, b64: []const u8) ![]u8 {
    const dec_len = std.base64.standard.Decoder.calcSizeForSlice(b64) catch return error.InvalidBase64;
    const buf = try allocator.alloc(u8, dec_len);
    errdefer allocator.free(buf);
    std.base64.standard.Decoder.decode(buf, b64) catch return error.InvalidBase64;
    return buf;
}

const ParsedExecResult = struct {
    exit_code: i32,
    stdout_bytes: []u8,
    stderr_bytes: []u8,
    timed_out: bool,
    stdout_truncated: bool,
    stderr_truncated: bool,

    fn deinit(self: *ParsedExecResult, allocator: std.mem.Allocator) void {
        allocator.free(self.stdout_bytes);
        allocator.free(self.stderr_bytes);
    }
};

const GuestResponseOutcome = union(enum) {
    exec_result: ParsedExecResult,
    guest_error: struct {
        code: []u8,
        message: []u8,
    },
};

fn parseGuestResponseJson(allocator: std.mem.Allocator, raw: []const u8) !GuestResponseOutcome {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch
        return error.InvalidGuestResponseJson;
    defer parsed.deinit();

    if (parsed.value != .object) return error.InvalidGuestResponseJson;
    const obj = parsed.value.object;
    const status_val = obj.get("status") orelse return error.InvalidGuestResponseJson;
    if (status_val != .string) return error.InvalidGuestResponseJson;

    if (std.mem.eql(u8, status_val.string, "error")) {
        const code_str = if (obj.get("code")) |v| (if (v == .string) v.string else "guest_error") else "guest_error";
        const msg_str = if (obj.get("message")) |v| (if (v == .string) v.string else "guest agent error") else "guest agent error";
        const code_dup = try allocator.dupe(u8, code_str);
        errdefer allocator.free(code_dup);
        const msg_dup = try allocator.dupe(u8, msg_str);
        errdefer allocator.free(msg_dup);
        return .{ .guest_error = .{ .code = code_dup, .message = msg_dup } };
    }

    if (!std.mem.eql(u8, status_val.string, "exec_result")) {
        return error.UnexpectedGuestResponseStatus;
    }

    const exit_val = obj.get("exit_code") orelse return error.InvalidGuestResponseJson;
    if (exit_val != .integer) return error.InvalidGuestResponseJson;
    if (exit_val.integer < std.math.minInt(i32) or exit_val.integer > std.math.maxInt(i32)) {
        return error.InvalidGuestResponseJson;
    }
    const exit_code: i32 = @intCast(exit_val.integer);

    const out_b64_val = obj.get("stdout_b64") orelse return error.InvalidGuestResponseJson;
    if (out_b64_val != .string) return error.InvalidGuestResponseJson;
    const err_b64_val = obj.get("stderr_b64") orelse return error.InvalidGuestResponseJson;
    if (err_b64_val != .string) return error.InvalidGuestResponseJson;

    const timed_out = if (obj.get("timed_out")) |v| blk: {
        if (v != .bool) return error.InvalidGuestResponseJson;
        break :blk v.bool;
    } else false;

    const legacy_truncated = if (obj.get("truncated")) |v| blk: {
        if (v != .bool) return error.InvalidGuestResponseJson;
        break :blk v.bool;
    } else false;

    const stdout_truncated = if (obj.get("stdout_truncated")) |v| blk: {
        if (v != .bool) return error.InvalidGuestResponseJson;
        break :blk v.bool;
    } else legacy_truncated;

    const stderr_truncated = if (obj.get("stderr_truncated")) |v| blk: {
        if (v != .bool) return error.InvalidGuestResponseJson;
        break :blk v.bool;
    } else legacy_truncated;

    const stdout_bytes = try decodeBase64Strict(allocator, out_b64_val.string);
    errdefer allocator.free(stdout_bytes);
    const stderr_bytes = try decodeBase64Strict(allocator, err_b64_val.string);
    errdefer allocator.free(stderr_bytes);

    return .{
        .exec_result = .{
            .exit_code = exit_code,
            .stdout_bytes = stdout_bytes,
            .stderr_bytes = stderr_bytes,
            .timed_out = timed_out,
            .stdout_truncated = stdout_truncated,
            .stderr_truncated = stderr_truncated,
        },
    };
}

fn sendAllSocket(ws2: *const Ws2Api, sock: SOCKET, data: []const u8) bool {
    var off: usize = 0;
    while (off < data.len) {
        const chunk_len: i32 = @intCast(@min(data.len - off, 64 * 1024));
        const n = ws2.send_fn.?(sock, data[off..].ptr, chunk_len, 0);
        if (n <= 0) return false;
        off += @intCast(n);
    }
    return true;
}

fn recvExactSocket(ws2: *const Ws2Api, sock: SOCKET, buf: []u8) bool {
    var off: usize = 0;
    while (off < buf.len) {
        const chunk_len: i32 = @intCast(@min(buf.len - off, 64 * 1024));
        const n = ws2.recv_fn.?(sock, buf[off..].ptr, chunk_len, 0);
        if (n <= 0) return false;
        off += @intCast(n);
    }
    return true;
}

fn recvFramedPayloadIncremental(
    ws2: *const Ws2Api,
    sock: SOCKET,
    allocator: std.mem.Allocator,
    expected_len: usize,
) ![]u8 {
    if (expected_len == 0 or expected_len > MAX_GUEST_FRAME_BYTES) {
        return error.InvalidFrameLength;
    }
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var chunk: [64 * 1024]u8 = undefined;
    while (out.items.len < expected_len) {
        const rem = expected_len - out.items.len;
        const to_read: i32 = @intCast(@min(rem, chunk.len));
        const n = ws2.recv_fn.?(sock, &chunk, to_read, 0);
        if (n <= 0) return error.RecvFailed;
        const got: usize = @intCast(n);
        try out.appendSlice(allocator, chunk[0..got]);
    }
    return try out.toOwnedSlice(allocator);
}

fn utf8ToWideZ(allocator: std.mem.Allocator, bytes: []const u8) ![:0]u16 {
    const wide_len = std.unicode.calcUtf16LeLen(bytes) catch return error.InvalidUtf8;
    const buf = try allocator.alloc(u16, wide_len + 1);
    errdefer allocator.free(buf);
    const written = std.unicode.utf8ToUtf16Le(buf[0..wide_len], bytes) catch return error.InvalidUtf8;
    buf[written] = 0;
    return buf[0..written :0];
}

fn wideResultToUtf8AndFree(allocator: std.mem.Allocator, doc_opt: ?w.LPWSTR) ?[]u8 {
    const doc = doc_opt orelse return null;
    defer _ = LocalFree(@ptrCast(doc));
    const span = std.mem.span(@as([*:0]const u16, @ptrCast(doc)));
    return std.unicode.utf16LeToUtf8Alloc(allocator, span) catch null;
}

fn queryRuntimeVmGuid(api: *const HcsApi, allocator: std.mem.Allocator, system: HCS_SYSTEM) ?GUID {
    const get_props = api.get_compute_system_properties orelse return null;
    const create_op = api.create_operation orelse return null;
    const close_op = api.close_operation orelse return null;
    const wait_op = api.wait_for_operation_result orelse return null;

    const op = create_op(null, null) orelse return null;
    defer close_op(op);

    const hr = get_props(system, op, null);
    if (hr < 0) return null;

    var doc_w: ?w.LPWSTR = null;
    const hr_wait = wait_op(op, 5_000, &doc_w);
    const doc_utf8 = wideResultToUtf8AndFree(allocator, doc_w) orelse return null;
    defer allocator.free(doc_utf8);
    if (hr_wait < 0) return null;

    var parsed = std.json.parseFromSlice(std.json.Value, allocator, doc_utf8, .{}) catch return null;
    defer parsed.deinit();
    if (parsed.value != .object) return null;

    var it = parsed.value.object.iterator();
    while (it.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "RuntimeId")) {
            if (entry.value_ptr.* == .string) {
                return parseGuid(entry.value_ptr.string);
            }
        }
    }
    return null;
}

fn handleCheck(io: std.Io, allocator: std.mem.Allocator) u8 {
    var api = HcsApi.load();
    defer api.deinit();

    const dll_loaded = api.module != null;
    const exports_resolved = api.allExportsResolved();
    const json = std.fmt.allocPrint(
        allocator,
        "{{\"hcs_dll_loaded\":{},\"exports_resolved\":{},\"resolved_count\":{d},\"required_count\":{d},\"network_devices_allowed\":false}}\n",
        .{ dll_loaded, exports_resolved, api.resolved_count, REQUIRED_EXPORTS_COUNT },
    ) catch {
        writeStdout(io, "{\"hcs_dll_loaded\":false,\"exports_resolved\":false}\n");
        return 0;
    };
    defer allocator.free(json);
    writeStdout(io, json);
    return 0;
}

fn terminateAndCloseSystem(api: *const HcsApi, system: HCS_SYSTEM) void {
    const create_op = api.create_operation.?;
    const close_op = api.close_operation.?;
    const wait_op = api.wait_for_operation_result.?;
    const term_sys = api.terminate_compute_system.?;
    const close_sys = api.close_compute_system.?;

    if (create_op(null, null)) |term_op| {
        defer close_op(term_op);
        const hr_term = term_sys(system, term_op, null);
        if (hr_term >= 0) {
            var term_doc: ?w.LPWSTR = null;
            _ = wait_op(term_op, 10_000, &term_doc);
            if (term_doc) |d| _ = LocalFree(@ptrCast(d));
        }
    }
    close_sys(system);
}

fn runHcsComputeSystem(
    io: std.Io,
    allocator: std.mem.Allocator,
    config_json: []const u8,
    executable: []const u8,
    exec_args: []const []const u8,
    env_pairs: []const EnvPair,
    vsock_port: u32,
    result_file: ?[]const u8,
    timeout_ms: u64,
) u8 {
    validateHcsConfigJson(allocator, config_json) catch |err| switch (err) {
        error.InvalidJson => return emitErrorJson(io, allocator, result_file, "invalid_json", "HCS configuration is not valid JSON", null, null),
        error.RootNotObject => return emitErrorJson(io, allocator, result_file, "invalid_config", "HCS configuration root must be a JSON object", null, null),
        error.MissingTerminateOnLastHandleClosed => return emitErrorJson(io, allocator, result_file, "missing_terminate_on_last_handle", "HCS configuration rejected fail-closed: ShouldTerminateOnLastHandleClosed must be true", null, null),
        error.MissingVirtualMachine => return emitErrorJson(io, allocator, result_file, "missing_virtual_machine", "HCS configuration must contain a VirtualMachine object", null, null),
        error.ForbiddenNetworkConfig => return emitErrorJson(io, allocator, result_file, "network_forbidden", "HCS configuration rejected fail-closed: Networking/Nic devices are prohibited", null, null),
        error.ForbiddenDeviceConfig => return emitErrorJson(io, allocator, result_file, "device_forbidden", "HCS configuration rejected fail-closed: only HvSocket and read-only VirtualDisk Scsi attachments are permitted in VirtualMachine.Devices", null, null),
        error.InvalidImagePath => return emitErrorJson(io, allocator, result_file, "invalid_image_path", "HCS configuration rejected fail-closed: KernelFilePath/InitRdPath/Scsi.Path must be valid absolute Windows drive paths without '..'", null, null),
        error.ReparsePointRejected => return emitErrorJson(io, allocator, result_file, "reparse_point_rejected", "HCS configuration rejected fail-closed: KernelFilePath/InitRdPath/Scsi.Path must not be a symlink or reparse point", null, null),
        error.OutOfMemory => return emitErrorJson(io, allocator, result_file, "oom", "out of memory validating HCS configuration", null, null),
    };

    const req_payload = buildGuestExecRequestJson(allocator, executable, exec_args, env_pairs, timeout_ms) catch |err| switch (err) {
        error.FrameTooLarge => return emitErrorJson(io, allocator, result_file, "frame_too_large", "serialized GuestRequest::Exec exceeds 4 MiB frame limit", null, null),
        error.OutOfMemory => return emitErrorJson(io, allocator, result_file, "oom", "out of memory encoding GuestRequest::Exec", null, null),
    };
    defer allocator.free(req_payload);

    const op_wait_ms: w.DWORD = @intCast(@min(@max(timeout_ms, 1_000), 3_600_000));

    var api = HcsApi.load();
    defer api.deinit();
    if (!api.allExportsResolved()) {
        return emitErrorJson(
            io,
            allocator,
            result_file,
            "hcs_unavailable",
            "computecore.dll or required HCS API exports are unavailable on this Windows host",
            null,
            null,
        );
    }

    var ws2 = Ws2Api.loadAndInit() orelse {
        return emitErrorJson(
            io,
            allocator,
            result_file,
            "winsock_unavailable",
            "ws2_32.dll or WSAStartup(2.2) failed for AF_HYPERV guest transport",
            null,
            null,
        );
    };
    defer ws2.deinit();

    const create_op = api.create_operation.?;
    const close_op = api.close_operation.?;
    const wait_op = api.wait_for_operation_result.?;
    const create_sys = api.create_compute_system.?;
    const start_sys = api.start_compute_system.?;

    const vm_uuid = generateUuidV4(io);
    const vm_id_w = utf8ToWideZ(allocator, &vm_uuid.text) catch
        return emitErrorJson(io, allocator, result_file, "invalid_utf8", "failed encoding HCS VM UUID to UTF-16", null, null);
    defer allocator.free(vm_id_w);

    const cfg_w = utf8ToWideZ(allocator, config_json) catch
        return emitErrorJson(io, allocator, result_file, "invalid_utf8", "failed encoding HCS config JSON to UTF-16", null, null);
    defer allocator.free(cfg_w);

    const op_create = create_op(null, null) orelse
        return emitErrorJson(io, allocator, result_file, "hcs_op_failed", "HcsCreateOperation returned null handle", null, null);
    defer close_op(op_create);

    var system: HCS_SYSTEM = null;
    const hr_create = create_sys(vm_id_w.ptr, cfg_w.ptr, op_create, null, &system);
    if (hr_create < 0) {
        return emitErrorJson(
            io,
            allocator,
            result_file,
            "hcs_create_failed",
            "HcsCreateComputeSystem failed (Hyper-V feature, vmcompute service, or administrator privilege may be missing)",
            hr_create,
            null,
        );
    }

    var create_doc_w: ?w.LPWSTR = null;
    const hr_create_wait = wait_op(op_create, op_wait_ms, &create_doc_w);
    const create_detail = wideResultToUtf8AndFree(allocator, create_doc_w);
    defer if (create_detail) |d| allocator.free(d);

    if (hr_create_wait < 0 or system == null) {
        if (system != null) {
            terminateAndCloseSystem(&api, system);
        }
        return emitErrorJson(
            io,
            allocator,
            result_file,
            "hcs_create_wait_failed",
            "HcsCreateComputeSystem operation failed (check Hyper-V feature, vmcompute service, and golden kernel/rootfs paths)",
            hr_create_wait,
            create_detail,
        );
    }
    defer terminateAndCloseSystem(&api, system);

    const op_start = create_op(null, null) orelse
        return emitErrorJson(io, allocator, result_file, "hcs_op_failed", "HcsCreateOperation failed for VM start", null, null);
    defer close_op(op_start);

    const hr_start = start_sys(system, op_start, null);
    if (hr_start < 0) {
        return emitErrorJson(
            io,
            allocator,
            result_file,
            "hcs_start_failed",
            "HcsStartComputeSystem failed",
            hr_start,
            null,
        );
    }

    var start_doc_w: ?w.LPWSTR = null;
    const hr_start_wait = wait_op(op_start, op_wait_ms, &start_doc_w);
    const start_detail = wideResultToUtf8AndFree(allocator, start_doc_w);
    defer if (start_detail) |d| allocator.free(d);

    if (hr_start_wait < 0) {
        return emitErrorJson(
            io,
            allocator,
            result_file,
            "hcs_start_wait_failed",
            "HcsStartComputeSystem operation failed",
            hr_start_wait,
            start_detail,
        );
    }

    const runtime_vm_guid = queryRuntimeVmGuid(&api, allocator, system) orelse vm_uuid.guid;
    const hv_addr = SOCKADDR_HV{
        .family = AF_HYPERV,
        .reserved = 0,
        .vm_id = runtime_vm_guid,
        .service_id = vsockServiceGuid(vsock_port),
    };

    const connect_deadline = GetTickCount64() + VSOCK_CONNECT_DEADLINE_MS;
    var connected_sock: SOCKET = INVALID_SOCKET;
    var last_wsa_err: i32 = 0;

    while (true) {
        const sock = ws2.socket_fn.?(@as(i32, AF_HYPERV), SOCK_STREAM, HV_PROTOCOL_RAW);
        if (sock == INVALID_SOCKET) {
            last_wsa_err = ws2.wsa_get_last_error.?();
        } else {
            if (ws2.connect_fn.?(sock, &hv_addr, @sizeOf(SOCKADDR_HV)) == 0) {
                connected_sock = sock;
                break;
            }
            last_wsa_err = ws2.wsa_get_last_error.?();
            _ = ws2.closesocket_fn.?(sock);
        }
        if (GetTickCount64() >= connect_deadline) break;
        Sleep(VSOCK_CONNECT_BACKOFF_MS);
    }

    if (connected_sock == INVALID_SOCKET) {
        var detail_buf: [128]u8 = undefined;
        const wsa_detail = std.fmt.bufPrint(&detail_buf, "AF_HYPERV connect port={d} wsa_error={d}", .{ vsock_port, last_wsa_err }) catch null;
        return emitErrorJson(
            io,
            allocator,
            result_file,
            "hvsocket_connect_failed",
            "failed connecting to guest agent over AF_HYPERV vsock before deadline",
            null,
            wsa_detail,
        );
    }
    defer _ = ws2.closesocket_fn.?(connected_sock);

    const rcv_timeout_ms: u32 = @intCast(@min(timeout_ms +| VSOCK_RECV_HEADROOM_MS, @as(u64, std.math.maxInt(u32))));
    const snd_timeout_ms: u32 = VSOCK_SEND_TIMEOUT_MS;
    if (ws2.setsockopt_fn.?(connected_sock, SOL_SOCKET, SO_RCVTIMEO, std.mem.asBytes(&rcv_timeout_ms), @sizeOf(u32)) == SOCKET_ERROR or
        ws2.setsockopt_fn.?(connected_sock, SOL_SOCKET, SO_SNDTIMEO, std.mem.asBytes(&snd_timeout_ms), @sizeOf(u32)) == SOCKET_ERROR)
    {
        return emitErrorJson(
            io,
            allocator,
            result_file,
            "hvsocket_sockopt_failed",
            "failed setting SO_RCVTIMEO/SO_SNDTIMEO on AF_HYPERV socket",
            null,
            null,
        );
    }

    var req_hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &req_hdr, @intCast(req_payload.len), .little);
    if (!sendAllSocket(&ws2, connected_sock, &req_hdr) or !sendAllSocket(&ws2, connected_sock, req_payload)) {
        return emitErrorJson(
            io,
            allocator,
            result_file,
            "hvsocket_send_failed",
            "failed sending framed GuestRequest::Exec payload over AF_HYPERV vsock",
            null,
            null,
        );
    }

    var resp_hdr: [4]u8 = undefined;
    if (!recvExactSocket(&ws2, connected_sock, &resp_hdr)) {
        return emitErrorJson(
            io,
            allocator,
            result_file,
            "hvsocket_recv_header_failed",
            "failed reading 4-byte GuestResponse frame header over AF_HYPERV vsock",
            null,
            null,
        );
    }
    const resp_len: usize = std.mem.readInt(u32, &resp_hdr, .little);
    const resp_body = recvFramedPayloadIncremental(&ws2, connected_sock, allocator, resp_len) catch |err| switch (err) {
        error.InvalidFrameLength => return emitErrorJson(io, allocator, result_file, "hvsocket_invalid_frame_len", "GuestResponse frame length outside 1..=4MiB", null, null),
        error.OutOfMemory => return emitErrorJson(io, allocator, result_file, "oom", "out of memory reading GuestResponse frame", null, null),
        else => return emitErrorJson(io, allocator, result_file, "hvsocket_recv_body_failed", "failed reading GuestResponse frame body over AF_HYPERV vsock", null, null),
    };
    defer allocator.free(resp_body);

    var outcome = parseGuestResponseJson(allocator, resp_body) catch |err| switch (err) {
        error.InvalidBase64 => return emitErrorJson(io, allocator, result_file, "invalid_base64", "GuestResponse stdout_b64/stderr_b64 failed strict base64 decoding", null, null),
        error.OutOfMemory => return emitErrorJson(io, allocator, result_file, "oom", "out of memory decoding GuestResponse", null, null),
        else => return emitErrorJson(io, allocator, result_file, "guest_protocol_error", "malformed or unexpected GuestResponse JSON from guest agent", null, null),
    };

    switch (outcome) {
        .guest_error => |ge| {
            defer allocator.free(ge.code);
            defer allocator.free(ge.message);
            return emitErrorJson(io, allocator, result_file, ge.code, ge.message, null, null);
        },
        .exec_result => |*exec_res| {
            defer exec_res.deinit(allocator);
            if (exec_res.stdout_bytes.len > 0) {
                writeStdout(io, exec_res.stdout_bytes);
            }
            if (exec_res.stderr_bytes.len > 0) {
                writeStderr(io, exec_res.stderr_bytes);
            }
            if (result_file) |rf_path| {
                const res_json = std.fmt.allocPrint(
                    allocator,
                    "{{\"status\":\"ok\",\"exit_code\":{d},\"timed_out\":{},\"stdout_truncated\":{},\"stderr_truncated\":{}}}\n",
                    .{
                        exec_res.exit_code,
                        exec_res.timed_out,
                        exec_res.stdout_truncated,
                        exec_res.stderr_truncated,
                    },
                ) catch return emitErrorJson(io, allocator, null, "oom", "out of memory formatting result file JSON", null, null);
                defer allocator.free(res_json);

                std.Io.Dir.cwd().writeFile(io, .{ .sub_path = rf_path, .data = res_json }) catch {
                    return emitErrorJson(io, allocator, null, "result_file_write_failed", "failed writing structured execution result to --result-file", null, rf_path);
                };
            }
            if (exec_res.timed_out) return 124;
            if (exec_res.exit_code == 0) return 0;
            const masked: u8 = @truncate(@as(u32, @bitCast(exec_res.exit_code)));
            return if (masked == 0) 1 else masked;
        },
    }
}

pub fn main(init: std.process.Init) !u8 {
    const allocator = init.gpa;
    const io = init.io;

    var args_it = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args_it.deinit();

    // Skip argv[0] executable path.
    _ = args_it.next();

    var check_mode = false;
    var inline_config_json: ?[]const u8 = null;
    var config_path: ?[]const u8 = null;
    var exec_cmd: ?[]const u8 = null;
    var args_json: ?[]const u8 = null;
    var env_json: ?[]const u8 = null;
    var vsock_port: u32 = DEFAULT_VSOCK_PORT;
    var result_file: ?[]const u8 = null;
    var timeout_ms: u64 = 15_000;

    while (args_it.next()) |arg| {
        if (std.mem.eql(u8, arg, "--check")) {
            check_mode = true;
        } else if (std.mem.eql(u8, arg, "--hcs-config-json") or std.mem.eql(u8, arg, "--uvm-config-json")) {
            inline_config_json = args_it.next() orelse
                return emitErrorJson(io, allocator, result_file, "invalid_args", "--hcs-config-json requires a JSON argument", null, null);
        } else if (std.mem.eql(u8, arg, "--config")) {
            config_path = args_it.next() orelse
                return emitErrorJson(io, allocator, result_file, "invalid_args", "--config requires a file path argument", null, null);
        } else if (std.mem.eql(u8, arg, "--exec")) {
            exec_cmd = args_it.next() orelse
                return emitErrorJson(io, allocator, result_file, "invalid_args", "--exec requires a command argument", null, null);
        } else if (std.mem.eql(u8, arg, "--args-json")) {
            args_json = args_it.next() orelse
                return emitErrorJson(io, allocator, result_file, "invalid_args", "--args-json requires a JSON array argument", null, null);
        } else if (std.mem.eql(u8, arg, "--env-json")) {
            env_json = args_it.next() orelse
                return emitErrorJson(io, allocator, result_file, "invalid_args", "--env-json requires a JSON argument", null, null);
        } else if (std.mem.eql(u8, arg, "--vsock-port")) {
            const raw_port = args_it.next() orelse
                return emitErrorJson(io, allocator, result_file, "invalid_args", "--vsock-port requires a positive integer argument", null, null);
            const parsed_port = std.fmt.parseInt(u32, raw_port, 10) catch
                return emitErrorJson(io, allocator, result_file, "invalid_args", "--vsock-port must be a valid unsigned 32-bit integer", null, raw_port);
            if (parsed_port == 0) {
                return emitErrorJson(io, allocator, result_file, "invalid_args", "--vsock-port must be > 0", null, raw_port);
            }
            vsock_port = parsed_port;
        } else if (std.mem.eql(u8, arg, "--result-file")) {
            result_file = args_it.next() orelse
                return emitErrorJson(io, allocator, result_file, "invalid_args", "--result-file requires a file path argument", null, null);
        } else if (std.mem.eql(u8, arg, "--timeout-ms")) {
            const raw_timeout = args_it.next() orelse
                return emitErrorJson(io, allocator, result_file, "invalid_args", "--timeout-ms requires a positive integer argument", null, null);
            const parsed_timeout = std.fmt.parseInt(u64, raw_timeout, 10) catch
                return emitErrorJson(io, allocator, result_file, "invalid_args", "--timeout-ms must be a valid unsigned integer", null, raw_timeout);
            if (parsed_timeout == 0) {
                return emitErrorJson(io, allocator, result_file, "invalid_args", "--timeout-ms must be > 0", null, raw_timeout);
            }
            timeout_ms = parsed_timeout;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            writeStdout(io, "Usage: wardline-hcs-runner.exe [--check | (--hcs-config-json <json> | --config <path>) [--exec <cmd>] [--args-json <json-array>] [--env-json <json>] [--vsock-port <u32>] [--result-file <path>] [--timeout-ms <ms>]]\n");
            return 0;
        } else {
            return emitErrorJson(io, allocator, result_file, "invalid_args", "unrecognized CLI flag", null, arg);
        }
    }

    if (check_mode) {
        return handleCheck(io, allocator);
    }

    if (inline_config_json != null and config_path != null) {
        return emitErrorJson(io, allocator, result_file, "invalid_args", "specify either --hcs-config-json or --config, not both", null, null);
    }

    var file_config_owned: ?[]u8 = null;
    defer if (file_config_owned) |buf| allocator.free(buf);

    const cfg: []const u8 = if (inline_config_json) |c|
        c
    else if (config_path) |p| blk: {
        if (p.len == 0) {
            return emitErrorJson(io, allocator, result_file, "invalid_args", "--config path must be non-empty", null, null);
        }
        const loaded = std.Io.Dir.cwd().readFileAlloc(io, p, allocator, std.Io.Limit.limited(1024 * 1024)) catch {
            return emitErrorJson(io, allocator, result_file, "config_read_failed", "failed reading HCS config file from --config", null, p);
        };
        file_config_owned = loaded;
        break :blk loaded;
    } else {
        return emitErrorJson(io, allocator, result_file, "invalid_args", "missing required --hcs-config-json or --config argument", null, null);
    };

    if (cfg.len == 0) {
        return emitErrorJson(io, allocator, result_file, "invalid_args", "HCS config JSON must be non-empty", null, null);
    }

    var parsed_args = OwnedStringList{};
    defer parsed_args.deinit(allocator);
    if (args_json) |aj| {
        parsed_args = parseArgsJsonAlloc(allocator, aj) catch
            return emitErrorJson(io, allocator, result_file, "invalid_args", "--args-json must be a JSON array of strings", null, null);
    }

    var parsed_env = OwnedEnvList{};
    defer parsed_env.deinit(allocator);
    if (env_json) |ej| {
        parsed_env = parseEnvJsonAlloc(allocator, ej) catch
            return emitErrorJson(io, allocator, result_file, "invalid_args", "--env-json must be a JSON array of [key,val] string pairs or string map", null, null);
    }

    var executable: []const u8 = "";
    var arg_slices: std.ArrayList([]const u8) = .empty;
    defer arg_slices.deinit(allocator);

    if (exec_cmd) |cmd| {
        if (cmd.len == 0) {
            return emitErrorJson(io, allocator, result_file, "invalid_args", "--exec must be non-empty", null, null);
        }
        executable = cmd;
        for (parsed_args.items.items) |s| {
            try arg_slices.append(allocator, s);
        }
    } else if (parsed_args.items.items.len > 0) {
        executable = parsed_args.items.items[0];
        if (executable.len == 0) {
            return emitErrorJson(io, allocator, result_file, "invalid_args", "--args-json[0] executable must be non-empty", null, null);
        }
        for (parsed_args.items.items[1..]) |s| {
            try arg_slices.append(allocator, s);
        }
    } else {
        return emitErrorJson(io, allocator, result_file, "invalid_args", "missing required --exec or non-empty --args-json argument", null, null);
    }

    return runHcsComputeSystem(
        io,
        allocator,
        cfg,
        executable,
        arg_slices.items,
        parsed_env.items.items,
        vsock_port,
        result_file,
        timeout_ms,
    );
}

test "SOCKADDR_HV layout is 36 bytes and HV_GUID_VSOCK_TEMPLATE encodes port 5000 (I1-06)" {
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(GUID));
    try std.testing.expectEqual(@as(usize, 36), @sizeOf(SOCKADDR_HV));
    try std.testing.expectEqual(@as(usize, 0), @offsetOf(SOCKADDR_HV, "family"));
    try std.testing.expectEqual(@as(usize, 2), @offsetOf(SOCKADDR_HV, "reserved"));
    try std.testing.expectEqual(@as(usize, 4), @offsetOf(SOCKADDR_HV, "vm_id"));
    try std.testing.expectEqual(@as(usize, 20), @offsetOf(SOCKADDR_HV, "service_id"));

    const svc = vsockServiceGuid(5000);
    try std.testing.expectEqual(@as(u32, 5000), svc.data1);
    try std.testing.expectEqual(@as(u16, 0xfacb), svc.data2);
    try std.testing.expectEqual(@as(u16, 0x11e6), svc.data3);
    try std.testing.expectEqualSlices(u8, &.{ 0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3 }, &svc.data4);

    const parsed_svc = parseGuid("00001388-facb-11e6-bd58-64006a7986d3") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(svc, parsed_svc);
    const parsed_braced = parseGuid("{00001388-FACB-11E6-BD58-64006A7986D3}") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(svc, parsed_braced);

    const u = uuidV4FromBytes(.{ 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 });
    try std.testing.expectEqual(@as(u8, '4'), u.text[14]);
    try std.testing.expect(u.text[19] == '8' or u.text[19] == '9' or u.text[19] == 'a' or u.text[19] == 'b');
    const roundtrip = parseGuid(&u.text) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(u.guid, roundtrip);
}

test "validateHcsConfigJson accepts read-only Scsi VHDX with ShouldTerminateOnLastHandleClosed and absolute paths (I1-05)" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "vmlinux", .data = "kernel" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "initrd.img", .data = "initrd" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "rootfs.vhdx", .data = "vhdx" });

    const kernel_path = if (comptime builtin.os.tag == .windows)
        try tmp.dir.realPathFileAlloc(std.testing.io, "vmlinux", std.testing.allocator)
    else
        try std.testing.allocator.dupeZ(u8, "C:\\wardline\\vmlinux");
    defer std.testing.allocator.free(kernel_path);

    const initrd_path = if (comptime builtin.os.tag == .windows)
        try tmp.dir.realPathFileAlloc(std.testing.io, "initrd.img", std.testing.allocator)
    else
        try std.testing.allocator.dupeZ(u8, "C:\\wardline\\initrd.img");
    defer std.testing.allocator.free(initrd_path);

    const vhdx_path = if (comptime builtin.os.tag == .windows)
        try tmp.dir.realPathFileAlloc(std.testing.io, "rootfs.vhdx", std.testing.allocator)
    else
        try std.testing.allocator.dupeZ(u8, "\\\\?\\C:\\wardline\\rootfs.vhdx");
    defer std.testing.allocator.free(vhdx_path);

    var cfg: std.ArrayList(u8) = .empty;
    defer cfg.deinit(std.testing.allocator);
    try cfg.appendSlice(std.testing.allocator, "{\"Owner\":\"wardline\",\"ShouldTerminateOnLastHandleClosed\":true,\"VirtualMachine\":{\"Chipset\":{\"LinuxKernelDirect\":{\"KernelFilePath\":");
    try appendJsonEscaped(&cfg, std.testing.allocator, kernel_path);
    try cfg.appendSlice(std.testing.allocator, ",\"InitRdPath\":");
    try appendJsonEscaped(&cfg, std.testing.allocator, initrd_path);
    try cfg.appendSlice(std.testing.allocator, "}},\"Devices\":{\"HvSocket\":{},\"Scsi\":{\"0\":{\"Attachments\":{\"0\":{\"Type\":\"VirtualDisk\",\"Path\":");
    try appendJsonEscaped(&cfg, std.testing.allocator, vhdx_path);
    try cfg.appendSlice(std.testing.allocator, ",\"ReadOnly\":true}}}}}}}");

    try validateHcsConfigJson(std.testing.allocator, cfg.items);
}

test "validateHcsConfigJson rejects writable Scsi, relative paths, missing ShouldTerminateOnLastHandleClosed, and forbidden devices (I1-05)" {
    const valid_json =
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"HvSocket":{}}}}
    ;
    try validateHcsConfigJson(std.testing.allocator, valid_json);

    // Missing or false ShouldTerminateOnLastHandleClosed must fail closed.
    const missing_term =
        \\{"Owner":"wardline","VirtualMachine":{"Devices":{"HvSocket":{}}}}
    ;
    try std.testing.expectError(
        error.MissingTerminateOnLastHandleClosed,
        validateHcsConfigJson(std.testing.allocator, missing_term),
    );
    const false_term =
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":false,"VirtualMachine":{"Devices":{"HvSocket":{}}}}
    ;
    try std.testing.expectError(
        error.MissingTerminateOnLastHandleClosed,
        validateHcsConfigJson(std.testing.allocator, false_term),
    );

    // Writable Scsi (ReadOnly: false or missing) and non-VirtualDisk Scsi must fail closed.
    const writable_scsi =
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"HvSocket":{},"Scsi":{"0":{"Attachments":{"0":{"Type":"VirtualDisk","Path":"C:\\wardline\\rootfs.vhdx","ReadOnly":false}}}}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenDeviceConfig,
        validateHcsConfigJson(std.testing.allocator, writable_scsi),
    );
    const missing_ro_scsi =
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"HvSocket":{},"Scsi":{"0":{"Attachments":{"0":{"Type":"VirtualDisk","Path":"C:\\wardline\\rootfs.vhdx"}}}}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenDeviceConfig,
        validateHcsConfigJson(std.testing.allocator, missing_ro_scsi),
    );
    const passthru_scsi =
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"HvSocket":{},"Scsi":{"0":{"Attachments":{"0":{"Type":"PassThru","Path":"C:\\wardline\\rootfs.vhdx","ReadOnly":true}}}}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenDeviceConfig,
        validateHcsConfigJson(std.testing.allocator, passthru_scsi),
    );

    // Relative and parent-traversal paths in KernelFilePath, InitRdPath, and Scsi.Path must fail closed.
    const bad_paths = [_][]const u8{
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Chipset":{"LinuxKernelDirect":{"KernelFilePath":"relative\\vmlinux"}},"Devices":{"HvSocket":{}}}}
        ,
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Chipset":{"LinuxKernelDirect":{"InitRdPath":"C:\\wardline\\..\\escape\\initrd"}},"Devices":{"HvSocket":{}}}}
        ,
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"HvSocket":{},"Scsi":{"0":{"Attachments":{"0":{"Type":"VirtualDisk","Path":"..\\rootfs.vhdx","ReadOnly":true}}}}}}}
        ,
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Chipset":{"LinuxKernelDirect":{"KernelFilePath":"   "}},"Devices":{"HvSocket":{}}}}
        ,
    };
    for (bad_paths) |bp| {
        try std.testing.expectError(
            error.InvalidImagePath,
            validateHcsConfigJson(std.testing.allocator, bp),
        );
    }

    // Network, Plan9, PCI, VirtualSmb, ComPorts, and empty Scsi must fail closed.
    const net_json =
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"Networking":{}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenNetworkConfig,
        validateHcsConfigJson(std.testing.allocator, net_json),
    );

    const nic_json =
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"Nic":{"Id":"eth0"}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenNetworkConfig,
        validateHcsConfigJson(std.testing.allocator, nic_json),
    );

    const forbidden_devices = [_][]const u8{
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"HvSocket":{},"VirtualSmb":{}}}}
        ,
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"Plan9":{}}}}
        ,
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"Scsi":{}}}}
        ,
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"VirtualPci":{}}}}
        ,
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"ComPorts":{}}}}
        ,
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":[]}}
        ,
    };
    for (forbidden_devices) |bad_dev| {
        try std.testing.expectError(
            error.ForbiddenDeviceConfig,
            validateHcsConfigJson(std.testing.allocator, bad_dev),
        );
    }

    const no_vm_json =
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"Container":{}}
    ;
    try std.testing.expectError(
        error.MissingVirtualMachine,
        validateHcsConfigJson(std.testing.allocator, no_vm_json),
    );

    try std.testing.expect(validateArgsJsonArray(std.testing.allocator, "[]"));
    try std.testing.expect(validateArgsJsonArray(std.testing.allocator, "[\"-c\",\"echo hi\"]"));
    try std.testing.expect(!validateArgsJsonArray(std.testing.allocator, "{\"a\":1}"));
    try std.testing.expect(!validateArgsJsonArray(std.testing.allocator, "[123]"));
}

test "validateHcsConfigJson enforces case-insensitive key checks, duplicate rejection, and fail-closed image paths (S1A-M1)" {
    const lower_devices_forbidden =
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"devices":{"VirtualSmb":{}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenDeviceConfig,
        validateHcsConfigJson(std.testing.allocator, lower_devices_forbidden),
    );

    const lower_vm_and_devices_forbidden =
        \\{"Owner":"wardline","shouldterminateonlasthandleclosed":true,"virtualmachine":{"devices":{"Plan9":{}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenDeviceConfig,
        validateHcsConfigJson(std.testing.allocator, lower_vm_and_devices_forbidden),
    );

    const dup_devices =
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"HvSocket":{}},"devices":{"HvSocket":{}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenDeviceConfig,
        validateHcsConfigJson(std.testing.allocator, dup_devices),
    );

    const dup_hvsocket =
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"HvSocket":{},"hvsocket":{}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenDeviceConfig,
        validateHcsConfigJson(std.testing.allocator, dup_hvsocket),
    );

    const non_object_hvsocket =
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"HvSocket":[]}}}
    ;
    try std.testing.expectError(
        error.ForbiddenDeviceConfig,
        validateHcsConfigJson(std.testing.allocator, non_object_hvsocket),
    );

    const dup_vm =
        \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Devices":{"HvSocket":{}}},"virtualmachine":{"Devices":{"HvSocket":{}}}}
    ;
    try std.testing.expectError(
        error.InvalidJson,
        validateHcsConfigJson(std.testing.allocator, dup_vm),
    );

    const valid_lower_hvsocket =
        \\{"Owner":"wardline","shouldterminateonlasthandleclosed":true,"virtualmachine":{"devices":{"hvsocket":{}}}}
    ;
    try validateHcsConfigJson(std.testing.allocator, valid_lower_hvsocket);

    if (comptime builtin.os.tag == .windows) {
        const missing_kernel =
            \\{"Owner":"wardline","ShouldTerminateOnLastHandleClosed":true,"VirtualMachine":{"Chipset":{"LinuxKernelDirect":{"KernelFilePath":"C:\\wardline_nonexistent_ancestor_9f8e7d\\vmlinux"}},"Devices":{"HvSocket":{}}}}
        ;
        try std.testing.expectError(
            error.InvalidImagePath,
            validateHcsConfigJson(std.testing.allocator, missing_kernel),
        );
    }
}

test "GuestRequest::Exec serialization emits working_dir:null and GuestResponse decodes base64 fail-closed (I1-06)" {
    var env_list = try parseEnvJsonAlloc(std.testing.allocator, "[[\"LANG\",\"C\"],[\"CI\",\"1\"]]");
    defer env_list.deinit(std.testing.allocator);

    const req_args = [_][]const u8{ "-n", "hello" };
    const req_json = try buildGuestExecRequestJson(
        std.testing.allocator,
        "/bin/echo",
        &req_args,
        env_list.items.items,
        5000,
    );
    defer std.testing.allocator.free(req_json);

    try std.testing.expect(std.mem.indexOf(u8, req_json, "\"working_dir\":null") != null);
    try std.testing.expect(std.mem.indexOf(u8, req_json, "\"op\":\"exec\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, req_json, "\"executable\":\"/bin/echo\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, req_json, "\"args\":[\"-n\",\"hello\"]") != null);
    try std.testing.expect(std.mem.indexOf(u8, req_json, "\"env\":[[\"LANG\",\"C\"],[\"CI\",\"1\"]]") != null);
    try std.testing.expect(std.mem.indexOf(u8, req_json, "\"timeout_ms\":5000") != null);

    var parsed_req = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, req_json, .{});
    defer parsed_req.deinit();
    try std.testing.expect(parsed_req.value.object.get("working_dir").? == .null);

    const valid_resp =
        \\{"status":"exec_result","exit_code":0,"stdout_b64":"aGVsbG8K","stderr_b64":"","timed_out":false,"stdout_truncated":false,"stderr_truncated":false}
    ;
    var ok_outcome = try parseGuestResponseJson(std.testing.allocator, valid_resp);
    switch (ok_outcome) {
        .exec_result => |*r| {
            defer r.deinit(std.testing.allocator);
            try std.testing.expectEqual(@as(i32, 0), r.exit_code);
            try std.testing.expectEqualStrings("hello\n", r.stdout_bytes);
            try std.testing.expectEqualStrings("", r.stderr_bytes);
            try std.testing.expect(!r.timed_out);
        },
        else => return error.TestUnexpectedResult,
    }

    const bad_b64_resp =
        \\{"status":"exec_result","exit_code":0,"stdout_b64":"!!!invalid!!!","stderr_b64":"","timed_out":false}
    ;
    try std.testing.expectError(
        error.InvalidBase64,
        parseGuestResponseJson(std.testing.allocator, bad_b64_resp),
    );
}
