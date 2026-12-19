const std = @import("std");
const builtin = @import("builtin");

// Wardline native Windows Hyper-V HCS (Host Compute Service) L2 MicroVM runner.
// Dynamically resolves computecore.dll exports from System32 via LoadLibraryExW
// (LOAD_LIBRARY_SEARCH_SYSTEM32), enforces strict HvSocket-only device allowlist
// and non-reparse image paths fail-closed, and manages HCS compute system handles cleanly.

const w = std.os.windows;
const HRESULT = i32;
const HCS_OPERATION = ?*anyopaque;
const HCS_SYSTEM = ?*anyopaque;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x00000800;
const FILE_ATTRIBUTE_REPARSE_POINT: w.DWORD = 0x00000400;
const INVALID_FILE_ATTRIBUTES: w.DWORD = 0xFFFFFFFF;

extern "kernel32" fn LoadLibraryExW(
    lpLibFileName: [*:0]const u16,
    hFile: ?*anyopaque,
    dwFlags: u32,
) callconv(.winapi) ?w.HMODULE;
extern "kernel32" fn GetFileAttributesW(lpFileName: w.LPCWSTR) callconv(.winapi) w.DWORD;
extern "kernel32" fn GetProcAddress(hModule: w.HMODULE, lpProcName: [*:0]const u8) callconv(.winapi) ?*anyopaque;
extern "kernel32" fn FreeLibrary(hLibModule: w.HMODULE) callconv(.winapi) w.BOOL;
extern "kernel32" fn LocalFree(hMem: ?*anyopaque) callconv(.winapi) ?*anyopaque;
extern "kernel32" fn GetCurrentProcessId() callconv(.winapi) w.DWORD;
extern "kernel32" fn GetTickCount64() callconv(.winapi) u64;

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

fn writeStdout(io: std.Io, bytes: []const u8) void {
    std.Io.File.stdout().writeStreamingAll(io, bytes) catch {};
}

fn writeStderr(io: std.Io, bytes: []const u8) void {
    std.Io.File.stderr().writeStreamingAll(io, bytes) catch {};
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
    code: []const u8,
    message: []const u8,
    hresult: ?HRESULT,
    detail: ?[]const u8,
) u8 {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    out.appendSlice(allocator, "{\"status\":\"error\",\"code\":") catch {
        writeStderr(io, "{\"status\":\"error\",\"code\":\"oom\"}\n");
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
    if (comptime builtin.os.tag == .windows) {
        const norm = try allocator.alloc(u8, trimmed.len);
        defer allocator.free(norm);
        for (trimmed, 0..) |ch, idx| {
            norm[idx] = if (ch == '/') '\\' else ch;
        }

        var start_idx: usize = 0;
        if (norm.len >= 7 and std.mem.startsWith(u8, norm, "\\\\?\\") and std.ascii.isAlphabetic(norm[4]) and norm[5] == ':' and norm[6] == '\\') {
            try checkPathAttrsNotReparse(allocator, norm[0..7]);
            start_idx = 7;
        } else if (norm.len >= 8 and std.ascii.startsWithIgnoreCase(norm, "\\\\?\\UNC\\")) {
            const after = norm[8..];
            const s1 = std.mem.indexOfScalar(u8, after, '\\') orelse return error.InvalidImagePath;
            const after_s1 = after[s1 + 1 ..];
            const s2 = std.mem.indexOfScalar(u8, after_s1, '\\') orelse after_s1.len;
            if (s1 == 0 or s2 == 0) return error.InvalidImagePath;
            const share_end = 8 + s1 + 1 + s2;
            try checkPathAttrsNotReparse(allocator, norm[0..share_end]);
            start_idx = if (share_end < norm.len) share_end + 1 else norm.len;
        } else if (std.mem.startsWith(u8, norm, "\\\\?\\") or std.mem.startsWith(u8, norm, "\\\\.\\")) {
            return error.InvalidImagePath;
        } else if (norm.len >= 2 and norm[0] == '\\' and norm[1] == '\\') {
            const after = norm[2..];
            const s1 = std.mem.indexOfScalar(u8, after, '\\') orelse return error.InvalidImagePath;
            const after_s1 = after[s1 + 1 ..];
            const s2 = std.mem.indexOfScalar(u8, after_s1, '\\') orelse after_s1.len;
            if (s1 == 0 or s2 == 0) return error.InvalidImagePath;
            const share_end = 2 + s1 + 1 + s2;
            try checkPathAttrsNotReparse(allocator, norm[0..share_end]);
            start_idx = if (share_end < norm.len) share_end + 1 else norm.len;
        } else if (norm.len >= 3 and std.ascii.isAlphabetic(norm[0]) and norm[1] == ':' and norm[2] == '\\') {
            try checkPathAttrsNotReparse(allocator, norm[0..3]);
            start_idx = 3;
        } else if (norm.len >= 2 and std.ascii.isAlphabetic(norm[0]) and norm[1] == ':') {
            return error.InvalidImagePath;
        } else if (norm[0] == '\\') {
            start_idx = 1;
        }

        var pos = start_idx;
        var checked_leaf = false;
        while (pos < norm.len) {
            while (pos < norm.len and norm[pos] == '\\') : (pos += 1) {}
            if (pos >= norm.len) break;
            const next_sep = std.mem.indexOfScalarPos(u8, norm, pos, '\\') orelse norm.len;
            const comp = norm[pos..next_sep];
            if (std.mem.eql(u8, comp, "..")) return error.InvalidImagePath;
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

fn validateAllowedDevices(vm_obj: std.json.ObjectMap) ConfigValidationError!void {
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
    var it = devices_obj.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        if (std.ascii.eqlIgnoreCase(key, "HvSocket")) {
            if (hvsocket_seen) return error.ForbiddenDeviceConfig;
            if (entry.value_ptr.* != .object) return error.ForbiddenDeviceConfig;
            hvsocket_seen = true;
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
    var root_it = parsed.value.object.iterator();
    while (root_it.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "VirtualMachine")) {
            if (vm_val_opt != null) return error.InvalidJson;
            if (entry.value_ptr.* != .object) return error.MissingVirtualMachine;
            vm_val_opt = entry.value_ptr.*;
        }
    }
    const vm_val = vm_val_opt orelse return error.MissingVirtualMachine;
    if (hasForbiddenNetworkKey(parsed.value)) return error.ForbiddenNetworkConfig;
    try validateAllowedDevices(vm_val.object);
    try validateImagePathsInValue(allocator, vm_val);
}

fn validateArgsJsonArray(allocator: std.mem.Allocator, raw: []const u8) bool {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch return false;
    defer parsed.deinit();
    if (parsed.value != .array) return false;
    for (parsed.value.array.items) |item| {
        if (item != .string) return false;
    }
    return true;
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
    exec_cmd: []const u8,
    timeout_ms: u64,
) u8 {
    validateHcsConfigJson(allocator, config_json) catch |err| switch (err) {
        error.InvalidJson => return emitErrorJson(io, allocator, "invalid_json", "HCS configuration is not valid JSON", null, null),
        error.RootNotObject => return emitErrorJson(io, allocator, "invalid_config", "HCS configuration root must be a JSON object", null, null),
        error.MissingVirtualMachine => return emitErrorJson(io, allocator, "missing_virtual_machine", "HCS configuration must contain a VirtualMachine object", null, null),
        error.ForbiddenNetworkConfig => return emitErrorJson(io, allocator, "network_forbidden", "HCS configuration rejected fail-closed: Networking/Nic devices are prohibited", null, null),
        error.ForbiddenDeviceConfig => return emitErrorJson(io, allocator, "device_forbidden", "HCS configuration rejected fail-closed: only HvSocket is permitted in VirtualMachine.Devices", null, null),
        error.InvalidImagePath => return emitErrorJson(io, allocator, "invalid_image_path", "HCS configuration rejected fail-closed: KernelFilePath/InitRdPath must be a valid non-empty path string", null, null),
        error.ReparsePointRejected => return emitErrorJson(io, allocator, "reparse_point_rejected", "HCS configuration rejected fail-closed: KernelFilePath/InitRdPath must not be a symlink or reparse point", null, null),
        error.OutOfMemory => return emitErrorJson(io, allocator, "oom", "out of memory validating HCS configuration", null, null),
    };

    const op_wait_ms: w.DWORD = @intCast(@min(@max(timeout_ms, 1_000), 3_600_000));

    var api = HcsApi.load();
    defer api.deinit();
    if (!api.allExportsResolved()) {
        return emitErrorJson(
            io,
            allocator,
            "hcs_unavailable",
            "computecore.dll or required HCS API exports are unavailable on this Windows host",
            null,
            null,
        );
    }

    const create_op = api.create_operation.?;
    const close_op = api.close_operation.?;
    const wait_op = api.wait_for_operation_result.?;
    const create_sys = api.create_compute_system.?;
    const start_sys = api.start_compute_system.?;

    const vm_id_utf8 = std.fmt.allocPrint(
        allocator,
        "wardline-uvm-{d}-{d}",
        .{ GetCurrentProcessId(), GetTickCount64() },
    ) catch return emitErrorJson(io, allocator, "oom", "failed allocating HCS VM identifier", null, null);
    defer allocator.free(vm_id_utf8);

    const vm_id_w = utf8ToWideZ(allocator, vm_id_utf8) catch
        return emitErrorJson(io, allocator, "invalid_utf8", "failed encoding HCS VM identifier to UTF-16", null, null);
    defer allocator.free(vm_id_w);

    const cfg_w = utf8ToWideZ(allocator, config_json) catch
        return emitErrorJson(io, allocator, "invalid_utf8", "failed encoding HCS config JSON to UTF-16", null, null);
    defer allocator.free(cfg_w);

    const op_create = create_op(null, null) orelse
        return emitErrorJson(io, allocator, "hcs_op_failed", "HcsCreateOperation returned null handle", null, null);
    defer close_op(op_create);

    var system: HCS_SYSTEM = null;
    const hr_create = create_sys(vm_id_w.ptr, cfg_w.ptr, op_create, null, &system);
    if (hr_create < 0) {
        return emitErrorJson(
            io,
            allocator,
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
            "hcs_create_wait_failed",
            "HcsCreateComputeSystem operation failed (check Hyper-V feature, vmcompute service, and golden kernel/rootfs paths)",
            hr_create_wait,
            create_detail,
        );
    }
    defer terminateAndCloseSystem(&api, system);

    const op_start = create_op(null, null) orelse
        return emitErrorJson(io, allocator, "hcs_op_failed", "HcsCreateOperation failed for VM start", null, null);
    defer close_op(op_start);

    const hr_start = start_sys(system, op_start, null);
    if (hr_start < 0) {
        return emitErrorJson(
            io,
            allocator,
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
            "hcs_start_wait_failed",
            "HcsStartComputeSystem operation failed",
            hr_start_wait,
            start_detail,
        );
    }

    const msg_alloc = std.fmt.allocPrint(
        allocator,
        "HCS UVM started and terminated cleanly; HvSocket guest-agent channel for '{s}' requires a booted Wardline guest listener",
        .{exec_cmd},
    ) catch null;
    defer if (msg_alloc) |m| allocator.free(m);
    const msg: []const u8 = msg_alloc orelse
        "HCS UVM started and terminated cleanly; HvSocket guest-agent listener not attached";

    return emitErrorJson(io, allocator, "hvsocket_guest_unattached", msg, null, start_detail);
}

pub fn main(init: std.process.Init) !u8 {
    const allocator = init.gpa;
    const io = init.io;

    var args_it = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args_it.deinit();

    // Skip argv[0] executable path.
    _ = args_it.next();

    var check_mode = false;
    var config_json: ?[]const u8 = null;
    var exec_cmd: ?[]const u8 = null;
    var args_json: ?[]const u8 = null;
    var timeout_ms: u64 = 15_000;

    while (args_it.next()) |arg| {
        if (std.mem.eql(u8, arg, "--check")) {
            check_mode = true;
        } else if (std.mem.eql(u8, arg, "--hcs-config-json") or std.mem.eql(u8, arg, "--uvm-config-json")) {
            config_json = args_it.next() orelse
                return emitErrorJson(io, allocator, "invalid_args", "--hcs-config-json requires a JSON argument", null, null);
        } else if (std.mem.eql(u8, arg, "--exec")) {
            exec_cmd = args_it.next() orelse
                return emitErrorJson(io, allocator, "invalid_args", "--exec requires a command argument", null, null);
        } else if (std.mem.eql(u8, arg, "--args-json")) {
            args_json = args_it.next() orelse
                return emitErrorJson(io, allocator, "invalid_args", "--args-json requires a JSON array argument", null, null);
        } else if (std.mem.eql(u8, arg, "--timeout-ms")) {
            const raw_timeout = args_it.next() orelse
                return emitErrorJson(io, allocator, "invalid_args", "--timeout-ms requires a positive integer argument", null, null);
            const parsed_timeout = std.fmt.parseInt(u64, raw_timeout, 10) catch
                return emitErrorJson(io, allocator, "invalid_args", "--timeout-ms must be a valid unsigned integer", null, raw_timeout);
            if (parsed_timeout == 0) {
                return emitErrorJson(io, allocator, "invalid_args", "--timeout-ms must be > 0", null, raw_timeout);
            }
            timeout_ms = parsed_timeout;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            writeStdout(io, "Usage: wardline-hcs-runner.exe [--check | --hcs-config-json <json> --exec <cmd> [--args-json <json-array>] [--timeout-ms <ms>]]\n");
            return 0;
        } else {
            return emitErrorJson(io, allocator, "invalid_args", "unrecognized CLI flag", null, arg);
        }
    }

    if (check_mode) {
        return handleCheck(io, allocator);
    }
    const cfg = config_json orelse
        return emitErrorJson(io, allocator, "invalid_args", "missing required --hcs-config-json argument", null, null);
    const cmd = exec_cmd orelse
        return emitErrorJson(io, allocator, "invalid_args", "missing required --exec argument", null, null);
    if (cfg.len == 0 or cmd.len == 0) {
        return emitErrorJson(io, allocator, "invalid_args", "--hcs-config-json and --exec must be non-empty", null, null);
    }
    if (args_json) |aj| {
        if (!validateArgsJsonArray(allocator, aj)) {
            return emitErrorJson(io, allocator, "invalid_args", "--args-json must be a JSON array of strings", null, null);
        }
    }

    return runHcsComputeSystem(io, allocator, cfg, cmd, timeout_ms);
}

test "validateHcsConfigJson accepts HvSocket-only VirtualMachine and rejects non-HvSocket devices" {
    const valid_json =
        \\{"Owner":"wardline","VirtualMachine":{"Devices":{"HvSocket":{}}}}
    ;
    try validateHcsConfigJson(std.testing.allocator, valid_json);

    const net_json =
        \\{"Owner":"wardline","VirtualMachine":{"Devices":{"Networking":{}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenNetworkConfig,
        validateHcsConfigJson(std.testing.allocator, net_json),
    );

    const nic_json =
        \\{"Owner":"wardline","VirtualMachine":{"Devices":{"Nic":{"Id":"eth0"}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenNetworkConfig,
        validateHcsConfigJson(std.testing.allocator, nic_json),
    );

    const forbidden_devices = [_][]const u8{
        \\{"Owner":"wardline","VirtualMachine":{"Devices":{"HvSocket":{},"VirtualSmb":{}}}}
        ,
        \\{"Owner":"wardline","VirtualMachine":{"Devices":{"Plan9":{}}}}
        ,
        \\{"Owner":"wardline","VirtualMachine":{"Devices":{"Scsi":{}}}}
        ,
        \\{"Owner":"wardline","VirtualMachine":{"Devices":{"VirtualPci":{}}}}
        ,
        \\{"Owner":"wardline","VirtualMachine":{"Devices":{"ComPorts":{}}}}
        ,
        \\{"Owner":"wardline","VirtualMachine":{"Devices":[]}}
        ,
    };
    for (forbidden_devices) |bad_dev| {
        try std.testing.expectError(
            error.ForbiddenDeviceConfig,
            validateHcsConfigJson(std.testing.allocator, bad_dev),
        );
    }

    const empty_kernel_json =
        \\{"Owner":"wardline","VirtualMachine":{"Chipset":{"LinuxKernelDirect":{"KernelFilePath":"   "}},"Devices":{"HvSocket":{}}}}
    ;
    try std.testing.expectError(
        error.InvalidImagePath,
        validateHcsConfigJson(std.testing.allocator, empty_kernel_json),
    );

    const no_vm_json =
        \\{"Owner":"wardline","Container":{}}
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
    // Lowercase "devices" must not bypass VirtualMachine.Devices allowlist.
    const lower_devices_forbidden =
        \\{"Owner":"wardline","VirtualMachine":{"devices":{"VirtualSmb":{}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenDeviceConfig,
        validateHcsConfigJson(std.testing.allocator, lower_devices_forbidden),
    );

    const lower_vm_and_devices_forbidden =
        \\{"Owner":"wardline","virtualmachine":{"devices":{"Plan9":{}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenDeviceConfig,
        validateHcsConfigJson(std.testing.allocator, lower_vm_and_devices_forbidden),
    );

    // Duplicate case-variant keys must fail closed.
    const dup_devices =
        \\{"Owner":"wardline","VirtualMachine":{"Devices":{"HvSocket":{}},"devices":{"HvSocket":{}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenDeviceConfig,
        validateHcsConfigJson(std.testing.allocator, dup_devices),
    );

    const dup_hvsocket =
        \\{"Owner":"wardline","VirtualMachine":{"Devices":{"HvSocket":{},"hvsocket":{}}}}
    ;
    try std.testing.expectError(
        error.ForbiddenDeviceConfig,
        validateHcsConfigJson(std.testing.allocator, dup_hvsocket),
    );

    const non_object_hvsocket =
        \\{"Owner":"wardline","VirtualMachine":{"Devices":{"HvSocket":[]}}}
    ;
    try std.testing.expectError(
        error.ForbiddenDeviceConfig,
        validateHcsConfigJson(std.testing.allocator, non_object_hvsocket),
    );

    const dup_vm =
        \\{"Owner":"wardline","VirtualMachine":{"Devices":{"HvSocket":{}}},"virtualmachine":{"Devices":{"HvSocket":{}}}}
    ;
    try std.testing.expectError(
        error.InvalidJson,
        validateHcsConfigJson(std.testing.allocator, dup_vm),
    );

    // Lowercase HvSocket-only object is valid.
    const valid_lower_hvsocket =
        \\{"Owner":"wardline","virtualmachine":{"devices":{"hvsocket":{}}}}
    ;
    try validateHcsConfigJson(std.testing.allocator, valid_lower_hvsocket);

    // On Windows, missing image paths (INVALID_FILE_ATTRIBUTES) must fail closed.
    if (comptime builtin.os.tag == .windows) {
        const missing_kernel =
            \\{"Owner":"wardline","VirtualMachine":{"Chipset":{"LinuxKernelDirect":{"KernelFilePath":"C:\\wardline_nonexistent_ancestor_9f8e7d\\vmlinux"}},"Devices":{"HvSocket":{}}}}
        ;
        try std.testing.expectError(
            error.InvalidImagePath,
            validateHcsConfigJson(std.testing.allocator, missing_kernel),
        );
    }
}
