const std = @import("std");
const common = @import("common.zig");
const w = @import("win32_ffi.zig");

pub const alloc = std.heap.page_allocator;

const OsMutex = struct {
    srw: std.os.windows.SRWLOCK = .{},

    fn lock(self: *OsMutex) void {
        std.os.windows.ntdll.RtlAcquireSRWLockExclusive(&self.srw);
    }

    fn unlock(self: *OsMutex) void {
        std.os.windows.ntdll.RtlReleaseSRWLockExclusive(&self.srw);
    }
};

var acl_mutex: OsMutex = .{};
var spawn_handle_mutex: OsMutex = .{};
var default_container_seq = std.atomic.Value(u64).init(1);

extern "kernel32" fn GetCurrentProcessId() callconv(.winapi) w.DWORD;
extern "kernel32" fn CancelSynchronousIo(hThread: w.HANDLE) callconv(.winapi) w.BOOL;

fn isDefaultContainerName(name: []const u8) bool {
    return name.len == 0 or
        std.mem.eql(u8, name, "wardline.sandbox.default") or
        std.mem.eql(u8, name, "wardline.sandbox.stream") or
        std.mem.eql(u8, name, "wardline.sandbox.session");
}

fn resolveUniqueContainerNameAlloc(raw_name: []const u8, default_tag: []const u8) ![]u8 {
    if (!isDefaultContainerName(raw_name)) {
        return try alloc.dupe(u8, raw_name);
    }
    const base = if (raw_name.len == 0) default_tag else raw_name;
    const pid = GetCurrentProcessId();
    const seq = default_container_seq.fetchAdd(1, .monotonic);
    return try std.fmt.allocPrint(alloc, "{s}.{d}.{d}", .{ base, pid, seq });
}

pub fn utf8ToWideZ(bytes: []const u8) ![:0]u16 {
    const wide_len = std.unicode.calcUtf16LeLen(bytes) catch return error.InvalidUtf8;
    const tmp = try alloc.alloc(u16, wide_len + 1);
    errdefer alloc.free(tmp);
    const written = std.unicode.utf8ToUtf16Le(tmp[0..wide_len], bytes) catch return error.InvalidUtf8;
    tmp[written] = 0;
    return tmp[0..written :0];
}

fn startsWithIgnoreCase(haystack: []const u8, prefix: []const u8) bool {
    if (haystack.len < prefix.len) return false;
    return std.ascii.eqlIgnoreCase(haystack[0..prefix.len], prefix);
}

fn envKeyLessThan(_: void, a: []const u8, b: []const u8) bool {
    const a_eq = std.mem.indexOfScalar(u8, a, '=') orelse a.len;
    const b_eq = std.mem.indexOfScalar(u8, b, '=') orelse b.len;
    const ka = a[0..a_eq];
    const kb = b[0..b_eq];
    const n = @min(ka.len, kb.len);
    for (0..n) |i| {
        const ca = std.ascii.toUpper(ka[i]);
        const cb = std.ascii.toUpper(kb[i]);
        if (ca != cb) return ca < cb;
    }
    return ka.len < kb.len;
}

/// Always ensures baseline `SystemRoot` and `PATH`, plus `LOCALAPPDATA` when launching an AppContainer
/// (required by Windows `CreateProcessW` to avoid `ERROR_ENVVAR_NOT_FOUND` 203).
pub fn buildSanitizedEnvBlockW(bytes: []const u8, require_localappdata: bool) ![:0]u16 {
    var entries: std.ArrayList([]const u8) = .empty;
    defer entries.deinit(alloc);

    var has_system_root = false;
    var has_path = false;
    var has_local_appdata = false;

    var it = std.mem.splitScalar(u8, bytes, 0);
    while (it.next()) |entry| {
        if (entry.len == 0) continue;
        const eq_idx = std.mem.indexOfScalar(u8, entry, '=') orelse continue;
        if (eq_idx == 0) continue;
        if (std.mem.indexOfAny(u8, entry, "\r\n") != null) continue;
        if (startsWithIgnoreCase(entry, "SystemRoot=")) has_system_root = true;
        if (startsWithIgnoreCase(entry, "PATH=")) has_path = true;
        if (startsWithIgnoreCase(entry, "LOCALAPPDATA=")) has_local_appdata = true;
        try entries.append(alloc, entry);
    }

    if (!has_system_root) try entries.append(alloc, "SystemRoot=C:\\Windows");
    if (!has_path) try entries.append(alloc, "PATH=C:\\Windows\\System32");
    if (require_localappdata and !has_local_appdata) {
        try entries.append(alloc, "LOCALAPPDATA=C:\\Users\\Default\\AppData\\Local");
    }

    std.mem.sort([]const u8, entries.items, {}, envKeyLessThan);

    var list: std.ArrayList(u16) = .empty;
    errdefer list.deinit(alloc);
    for (entries.items) |entry| {
        const w_entry = try utf8ToWideZ(entry);
        defer alloc.free(w_entry);
        try list.appendSlice(alloc, w_entry);
        try list.append(alloc, 0);
    }
    try list.append(alloc, 0);
    const slice = try list.toOwnedSlice(alloc);
    return slice[0 .. slice.len - 1 :0];
}

pub fn inspectExecutablePeOnDisk(executable_utf8: []const u8) common.WlPeClass {
    const path_w = utf8ToWideZ(executable_utf8) catch return .unknown;
    defer alloc.free(path_w);

    const handle = w.CreateFileW(
        path_w.ptr,
        w.GENERIC_READ,
        w.FILE_SHARE_READ | w.FILE_SHARE_DELETE,
        null,
        w.OPEN_EXISTING,
        w.FILE_ATTRIBUTE_NORMAL,
        null,
    );
    if (handle == w.INVALID_HANDLE_VALUE) return .unknown;
    defer _ = w.CloseHandle(handle);

    var buf: [4096]u8 = undefined;
    var read_bytes: w.DWORD = 0;
    if (w.ReadFile(handle, &buf, buf.len, &read_bytes, null) == w.FALSE) {
        return .unknown;
    }
    return common.classifyPeBytes(buf[0..read_bytes]);
}

pub fn currentUserSidUtf8() ![]u8 {
    var token: w.HANDLE = undefined;
    if (w.OpenProcessToken(w.GetCurrentProcess(), w.TOKEN_QUERY, &token) == w.FALSE) {
        return error.TokenOpenFailed;
    }
    defer _ = w.CloseHandle(token);

    var needed: w.DWORD = 0;
    _ = w.GetTokenInformation(token, w.TokenUser, null, 0, &needed);
    if (needed == 0) return error.TokenQueryFailed;

    const buf = try alloc.alloc(u8, needed);
    defer alloc.free(buf);
    if (w.GetTokenInformation(token, w.TokenUser, buf.ptr, needed, &needed) == w.FALSE) {
        return error.TokenQueryFailed;
    }

    const token_user: *const w.TOKEN_USER = @ptrCast(@alignCast(buf.ptr));
    var sid_w: w.LPWSTR = undefined;
    if (w.ConvertSidToStringSidW(token_user.User.Sid, &sid_w) == w.FALSE) {
        return error.SidConvertFailed;
    }
    defer _ = w.LocalFree(@ptrCast(sid_w));

    const span = std.mem.span(@as([*:0]const u16, @ptrCast(sid_w)));
    return try std.unicode.utf16LeToUtf8Alloc(alloc, span);
}

fn buildOwnerOnlySecurityDescriptor() !w.PSECURITY_DESCRIPTOR {
    const sid = try currentUserSidUtf8();
    defer alloc.free(sid);

    const sddl_utf8 = try std.fmt.allocPrint(alloc, "D:P(A;OICI;GA;;;{s})(A;OICI;GA;;;SY)", .{sid});
    defer alloc.free(sddl_utf8);
    const sddl_w = try utf8ToWideZ(sddl_utf8);
    defer alloc.free(sddl_w);

    var sd: w.PSECURITY_DESCRIPTOR = null;
    if (w.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_w.ptr, w.SDDL_REVISION_1, &sd, null) == w.FALSE or sd == null) {
        return error.SddlFailed;
    }
    return sd;
}

pub fn createHardenedPipeImpl(name_utf8: []const u8, out_handle: *usize, out_err: *u32) u32 {
    out_err.* = 0;
    const name_w = utf8ToWideZ(name_utf8) catch return @intFromEnum(common.WlStatusCode.invalid_arg);
    defer alloc.free(name_w);

    const sd = buildOwnerOnlySecurityDescriptor() catch {
        out_err.* = w.GetLastError();
        return @intFromEnum(common.WlStatusCode.acl);
    };
    defer _ = w.LocalFree(sd);

    var sa = w.SECURITY_ATTRIBUTES{
        .nLength = @sizeOf(w.SECURITY_ATTRIBUTES),
        .lpSecurityDescriptor = sd,
        .bInheritHandle = w.FALSE,
    };

    const pipe = w.CreateNamedPipeW(
        name_w.ptr,
        w.PIPE_ACCESS_DUPLEX | w.FILE_FLAG_FIRST_PIPE_INSTANCE | w.FILE_FLAG_OVERLAPPED,
        w.PIPE_TYPE_BYTE | w.PIPE_READMODE_BYTE | w.PIPE_WAIT | w.PIPE_REJECT_REMOTE_CLIENTS,
        16,
        65536,
        65536,
        0,
        &sa,
    );
    if (pipe == w.INVALID_HANDLE_VALUE) {
        out_err.* = w.GetLastError();
        return @intFromEnum(common.WlStatusCode.pipe);
    }
    out_handle.* = @intFromPtr(pipe);
    return @intFromEnum(common.WlStatusCode.ok);
}

pub fn setOwnerOnlyDaclImpl(path_utf8: []const u8, out_err: *u32) u32 {
    out_err.* = 0;
    const path_w = utf8ToWideZ(path_utf8) catch return @intFromEnum(common.WlStatusCode.invalid_arg);
    defer alloc.free(path_w);

    const sd = buildOwnerOnlySecurityDescriptor() catch {
        out_err.* = w.GetLastError();
        return @intFromEnum(common.WlStatusCode.acl);
    };
    defer _ = w.LocalFree(sd);

    var dacl_present: w.BOOL = w.FALSE;
    var dacl: w.PACL = null;
    var dacl_defaulted: w.BOOL = w.FALSE;
    if (w.GetSecurityDescriptorDacl(sd, &dacl_present, &dacl, &dacl_defaulted) == w.FALSE or dacl_present == w.FALSE) {
        out_err.* = w.GetLastError();
        return @intFromEnum(common.WlStatusCode.acl);
    }

    const res = w.SetNamedSecurityInfoW(
        path_w.ptr,
        w.SE_FILE_OBJECT,
        w.DACL_SECURITY_INFORMATION | w.PROTECTED_DACL_SECURITY_INFORMATION,
        null,
        null,
        dacl,
        null,
    );
    if (res != w.ERROR_SUCCESS) {
        out_err.* = res;
        return @intFromEnum(common.WlStatusCode.acl);
    }
    return @intFromEnum(common.WlStatusCode.ok);
}

pub fn hardenCurrentProcessDaclImpl(out_err: *u32) u32 {
    out_err.* = 0;
    const sd = buildOwnerOnlySecurityDescriptor() catch {
        out_err.* = w.GetLastError();
        return @intFromEnum(common.WlStatusCode.acl);
    };
    defer _ = w.LocalFree(sd);

    var dacl_present: w.BOOL = w.FALSE;
    var dacl: w.PACL = null;
    var dacl_defaulted: w.BOOL = w.FALSE;
    if (w.GetSecurityDescriptorDacl(sd, &dacl_present, &dacl, &dacl_defaulted) == w.FALSE or dacl_present == w.FALSE) {
        out_err.* = w.GetLastError();
        return @intFromEnum(common.WlStatusCode.acl);
    }

    const res = w.SetSecurityInfo(
        w.GetCurrentProcess(),
        w.SE_KERNEL_OBJECT,
        w.DACL_SECURITY_INFORMATION | w.PROTECTED_DACL_SECURITY_INFORMATION,
        null,
        null,
        dacl,
        null,
    );
    if (res != w.ERROR_SUCCESS) {
        out_err.* = res;
        return @intFromEnum(common.WlStatusCode.acl);
    }
    return @intFromEnum(common.WlStatusCode.ok);
}

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x00000800;

extern "kernel32" fn LoadLibraryExW(
    lpLibFileName: [*:0]const u16,
    hFile: ?*anyopaque,
    dwFlags: u32,
) callconv(.winapi) ?w.HMODULE;

const FnHcsGetServiceProperties = *const fn (
    propertyQuery: ?[*:0]const u16,
    result: *?[*:0]u16,
) callconv(.winapi) w.HRESULT;

/// Verifies `computecore.dll` HCS entry points, a running Hyper-V Host Compute Service
/// (`vmcompute`), AND an authorized `HcsGetServiceProperties` probe so Windows Home /
/// non-elevated tokens (where HCS returns `HCS_E_ACCESS_DENIED`) do not false-positive L2 support.
pub fn checkHcsServiceRunning() u8 {
    const dll_w = std.unicode.wtf8ToWtf16LeStringLiteral("computecore.dll");
    const h = LoadLibraryExW(dll_w, null, LOAD_LIBRARY_SEARCH_SYSTEM32) orelse return 0;
    defer _ = w.FreeLibrary(h);
    if (w.GetProcAddress(h, "HcsCreateComputeSystem") == null or
        w.GetProcAddress(h, "HcsEnumerateComputeSystems") == null)
    {
        return 0;
    }
    const get_props_raw = w.GetProcAddress(h, "HcsGetServiceProperties") orelse return 0;
    const get_props: FnHcsGetServiceProperties = @ptrCast(@alignCast(get_props_raw));

    const scm = w.OpenSCManagerW(null, null, w.SC_MANAGER_CONNECT) orelse return 0;
    defer _ = w.CloseServiceHandle(scm);
    const svc_w = std.unicode.wtf8ToWtf16LeStringLiteral("vmcompute");
    const svc = w.OpenServiceW(scm, svc_w, w.SERVICE_QUERY_STATUS) orelse return 0;
    defer _ = w.CloseServiceHandle(svc);
    var status = std.mem.zeroes(w.SERVICE_STATUS);
    if (w.QueryServiceStatus(svc, &status) == w.FALSE) return 0;
    if (status.dwCurrentState != w.SERVICE_RUNNING) return 0;

    const query_w = std.unicode.wtf8ToWtf16LeStringLiteral("{\"PropertyTypes\":[\"Basic\"]}");
    var result_w: ?[*:0]u16 = null;
    const hr = get_props(query_w, &result_w);
    if (result_w) |res_ptr| {
        _ = w.LocalFree(@ptrCast(res_ptr));
    }
    return if (hr >= 0) 1 else 0;
}

fn containsIgnoreCaseAscii(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or haystack.len < needle.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

// Explicit write/delete/ACL-mutation rights denied on RO/exe paths that overlap or sit inside an RW path.
// Intentionally excludes GENERIC_WRITE because NTFS expands GENERIC_WRITE to include READ_CONTROL and
// SYNCHRONIZE, which would also break GENERIC_READ / GENERIC_EXECUTE access on those paths.
const CONTAINER_RO_WRITE_DENY_MASK: w.DWORD =
    w.FILE_WRITE_DATA |
    w.FILE_APPEND_DATA |
    w.FILE_WRITE_EA |
    w.FILE_WRITE_ATTRIBUTES |
    w.DELETE |
    w.FILE_DELETE_CHILD |
    w.WRITE_DAC |
    w.WRITE_OWNER;

fn isPathSep(ch: u8) bool {
    return ch == '\\' or ch == '/';
}

fn normalizePathForCompare(raw: []const u8) []const u8 {
    var s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len >= 6 and
        isPathSep(s[0]) and isPathSep(s[1]) and s[2] == '?' and isPathSep(s[3]) and
        std.ascii.isAlphabetic(s[4]) and s[5] == ':')
    {
        s = s[4..];
    }
    const min_len: usize = if (s.len >= 2 and s[1] == ':') 3 else 1;
    while (s.len > min_len and isPathSep(s[s.len - 1])) {
        s = s[0 .. s.len - 1];
    }
    return s;
}

fn pathEqualOrNested(child_raw: []const u8, parent_raw: []const u8) bool {
    const child = normalizePathForCompare(child_raw);
    const parent = normalizePathForCompare(parent_raw);
    if (child.len == 0 or parent.len == 0) return false;
    if (child.len < parent.len) return false;

    for (0..parent.len) |i| {
        const ca = child[i];
        const cb = parent[i];
        if (isPathSep(ca) and isPathSep(cb)) continue;
        if (std.ascii.toLower(ca) != std.ascii.toLower(cb)) return false;
    }

    if (child.len == parent.len) return true;
    if (isPathSep(parent[parent.len - 1])) return true;
    return isPathSep(child[parent.len]);
}

fn isPathEqualOrUnderAny(candidate: []const u8, base_list_utf8: []const u8) bool {
    var it = std.mem.splitScalar(u8, base_list_utf8, '\n');
    while (it.next()) |raw_base| {
        const base = std.mem.trim(u8, raw_base, " \t\r\n");
        if (base.len == 0) continue;
        if (pathEqualOrNested(candidate, base)) return true;
    }
    return false;
}

fn revokeSidFromDacl(path_w: [:0]u16, old_dacl: w.PACL, app_sid: w.PSID) void {
    const src_acl = old_dacl orelse return;
    if (app_sid == null) return;

    var size_info = std.mem.zeroes(w.ACL_SIZE_INFORMATION);
    if (w.GetAclInformation(
        src_acl,
        &size_info,
        @sizeOf(w.ACL_SIZE_INFORMATION),
        w.AclSizeInformation,
    ) == w.FALSE) return;

    if (size_info.AceCount == 0) return;
    const total_bytes: usize = @as(usize, size_info.AclBytesInUse) + @as(usize, size_info.AclBytesFree);
    if (total_bytes < 8 or total_bytes > 65536) return;

    const word_count = (total_bytes + 3) / 4;
    const acl_words = alloc.alloc(u32, word_count) catch return;
    defer alloc.free(acl_words);

    const dst_bytes: [*]u8 = @ptrCast(acl_words.ptr);
    const src_bytes: [*]const u8 = @ptrCast(src_acl);
    @memcpy(dst_bytes[0..total_bytes], src_bytes[0..total_bytes]);
    const copy_dacl: w.PACL = @ptrCast(acl_words.ptr);

    var removed = false;
    var idx: w.DWORD = size_info.AceCount;
    while (idx > 0) {
        idx -= 1;
        var ace_opt: ?*anyopaque = null;
        if (w.GetAce(copy_dacl, idx, &ace_opt) == w.FALSE) continue;
        const ace_raw = ace_opt orelse continue;
        const hdr: *const w.ACE_HEADER = @ptrCast(@alignCast(ace_raw));
        if ((hdr.AceFlags & w.INHERITED_ACE) != 0) continue;
        if (hdr.AceType != w.ACCESS_ALLOWED_ACE_TYPE and hdr.AceType != w.ACCESS_DENIED_ACE_TYPE) continue;
        if (hdr.AceSize < @sizeOf(w.ACCESS_ALLOWED_ACE)) continue;

        const ace_sid: w.PSID = @ptrFromInt(@intFromPtr(ace_raw) + @offsetOf(w.ACCESS_ALLOWED_ACE, "SidStart"));
        if (w.EqualSid(ace_sid, app_sid) != w.FALSE) {
            if (w.DeleteAce(copy_dacl, idx) != w.FALSE) {
                removed = true;
            }
        }
    }

    if (removed) {
        _ = w.SetNamedSecurityInfoW(
            path_w.ptr,
            w.SE_FILE_OBJECT,
            w.DACL_SECURITY_INFORMATION,
            null,
            null,
            copy_dacl,
            null,
        );
    }
}

fn modifyContainerAces(
    paths_utf8: []const u8,
    app_sid: w.PSID,
    access_mask: w.DWORD,
    deny_write_under_utf8: []const u8,
    revoke: bool,
) void {
    acl_mutex.lock();
    defer acl_mutex.unlock();

    var it = std.mem.splitScalar(u8, paths_utf8, '\n');
    while (it.next()) |raw| {
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        if (trimmed.len == 0) continue;
        const cmp_path = normalizePathForCompare(trimmed);
        // Skip drive roots and Windows system directories; ALL APPLICATION PACKAGES already has read/execute there.
        if (cmp_path.len >= 2 and cmp_path.len <= 3 and cmp_path[1] == ':') continue;
        if (containsIgnoreCaseAscii(trimmed, "\\windows\\") or std.ascii.endsWithIgnoreCase(trimmed, "\\windows")) continue;

        const path_w = utf8ToWideZ(trimmed) catch continue;
        defer alloc.free(path_w);

        const attrs = w.GetFileAttributesW(path_w.ptr);
        if (attrs == w.INVALID_FILE_ATTRIBUTES or (attrs & w.FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;
        const is_dir = (attrs & w.FILE_ATTRIBUTE_DIRECTORY) != 0;

        var old_dacl: w.PACL = null;
        var old_sd: w.PSECURITY_DESCRIPTOR = null;
        if (w.GetNamedSecurityInfoW(
            path_w.ptr,
            w.SE_FILE_OBJECT,
            w.DACL_SECURITY_INFORMATION,
            null,
            null,
            &old_dacl,
            null,
            &old_sd,
        ) != w.ERROR_SUCCESS) continue;
        defer _ = w.LocalFree(old_sd);

        if (revoke) {
            // SetEntriesInAclW(REVOKE_ACCESS) only strips ACCESS_ALLOWED_ACEs and leaves
            // ACCESS_DENIED_ACEs behind; explicitly remove all explicit ACEs matching app_sid.
            revokeSidFromDacl(path_w, old_dacl, app_sid);
            continue;
        }

        const inherit_flags: w.DWORD = if (is_dir) w.SUB_CONTAINERS_AND_OBJECTS_INHERIT else w.NO_INHERITANCE;
        var ea_allow = w.EXPLICIT_ACCESS_W{
            .grfAccessPermissions = access_mask,
            .grfAccessMode = w.SET_ACCESS,
            .grfInheritance = inherit_flags,
            .Trustee = .{
                .pMultipleTrustee = null,
                .MultipleTrusteeOperation = w.NO_MULTIPLE_TRUSTEE,
                .TrusteeForm = w.TRUSTEE_IS_SID,
                .TrusteeType = w.TRUSTEE_IS_WELL_KNOWN_GROUP,
                .ptstrName = app_sid,
            },
        };
        var mid_dacl: w.PACL = null;
        if (w.SetEntriesInAclW(1, &ea_allow, old_dacl, &mid_dacl) != w.ERROR_SUCCESS or mid_dacl == null) {
            continue;
        }
        defer _ = w.LocalFree(mid_dacl);

        const need_deny_write = deny_write_under_utf8.len > 0 and isPathEqualOrUnderAny(trimmed, deny_write_under_utf8);
        var final_dacl: w.PACL = mid_dacl;
        var deny_dacl: w.PACL = null;
        defer if (deny_dacl != null) {
            _ = w.LocalFree(deny_dacl);
        };

        if (need_deny_write) {
            var ea_deny = w.EXPLICIT_ACCESS_W{
                .grfAccessPermissions = CONTAINER_RO_WRITE_DENY_MASK,
                .grfAccessMode = w.DENY_ACCESS,
                .grfInheritance = inherit_flags,
                .Trustee = .{
                    .pMultipleTrustee = null,
                    .MultipleTrusteeOperation = w.NO_MULTIPLE_TRUSTEE,
                    .TrusteeForm = w.TRUSTEE_IS_SID,
                    .TrusteeType = w.TRUSTEE_IS_WELL_KNOWN_GROUP,
                    .ptstrName = app_sid,
                },
            };
            if (w.SetEntriesInAclW(1, &ea_deny, mid_dacl, &deny_dacl) != w.ERROR_SUCCESS or deny_dacl == null) {
                continue;
            }
            final_dacl = deny_dacl;
        }

        _ = w.SetNamedSecurityInfoW(
            path_w.ptr,
            w.SE_FILE_OBJECT,
            w.DACL_SECURITY_INFORMATION,
            null,
            null,
            final_dacl,
            null,
        );
    }
}

const PipeDrainContext = struct {
    handle: w.HANDLE,
    buf: ?[*]u8,
    cap: usize,
    written: usize,
    truncated: bool = false,
    cancelled: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
};

fn pipeDrainThread(ctx: *PipeDrainContext) void {
    var tmp: [4096]u8 = undefined;
    while (!ctx.cancelled.load(.acquire)) {
        var n: w.DWORD = 0;
        const ok = w.ReadFile(ctx.handle, &tmp, tmp.len, &n, null);
        if (ok == w.FALSE or n == 0) break;
        if (ctx.buf) |dst| {
            const avail = ctx.cap -| ctx.written;
            const take = @min(avail, @as(usize, n));
            if (take > 0) {
                @memcpy(dst[ctx.written .. ctx.written + take], tmp[0..take]);
                ctx.written += take;
            }
            if (@as(usize, n) > take) {
                ctx.truncated = true;
            }
        }
    }
}

fn joinPipeDrainBounded(thr_opt: ?std.Thread, ctx: *PipeDrainContext, grace_ms: w.DWORD) void {
    const thr = thr_opt orelse return;
    const h = thr.getHandle();
    if (w.WaitForSingleObject(h, grace_ms) == w.WAIT_TIMEOUT) {
        ctx.cancelled.store(true, .release);
        var attempt: usize = 0;
        while (attempt < 20) : (attempt += 1) {
            _ = CancelSynchronousIo(h);
            if (w.WaitForSingleObject(h, 50) == w.WAIT_OBJECT_0) break;
        }
    }
    thr.join();
}

fn createLowRestrictedToken() !w.HANDLE {
    var self_token: w.HANDLE = undefined;
    if (w.OpenProcessToken(
        w.GetCurrentProcess(),
        w.TOKEN_DUPLICATE | w.TOKEN_ASSIGN_PRIMARY | w.TOKEN_QUERY | w.TOKEN_ADJUST_DEFAULT | w.TOKEN_ADJUST_PRIVILEGES,
        &self_token,
    ) == w.FALSE) {
        return error.OpenTokenFailed;
    }
    defer _ = w.CloseHandle(self_token);

    var restricted: w.HANDLE = undefined;
    if (w.CreateRestrictedToken(self_token, w.DISABLE_MAX_PRIVILEGE, 0, null, 0, null, 0, null, &restricted) == w.FALSE) {
        return error.RestrictTokenFailed;
    }
    errdefer _ = w.CloseHandle(restricted);

    var sid_buf: [68]u8 align(4) = undefined;
    var sid_size: w.DWORD = sid_buf.len;
    if (w.CreateWellKnownSid(w.WinLowLabelSid, null, &sid_buf, &sid_size) == w.FALSE) {
        return error.LowIntegrityTokenFailed;
    }
    var tml = w.TOKEN_MANDATORY_LABEL{
        .Label = .{
            .Sid = &sid_buf,
            .Attributes = w.SE_GROUP_INTEGRITY | w.SE_GROUP_INTEGRITY_ENABLED,
        },
    };
    if (w.SetTokenInformation(restricted, w.TokenIntegrityLevel, &tml, @sizeOf(w.TOKEN_MANDATORY_LABEL) + sid_size) == w.FALSE) {
        return error.LowIntegrityTokenFailed;
    }

    return restricted;
}

pub fn executeIsolatedChild(
    req: *const common.WlSpawnRequest,
    io: *common.WlIoBuffers,
    res: *common.WlSpawnResult,
    mitigations: [2]u64,
    mitigation_qwords: usize,
    emulation_detected: bool,
    acg_applied: bool,
) u32 {
    res.* = std.mem.zeroes(common.WlSpawnResult);
    res.struct_size = @sizeOf(common.WlSpawnResult);
    res.emulation_detected = if (emulation_detected) 1 else 0;
    res.acg_applied = if (acg_applied) 1 else 0;

    if (req.isolation_level == @intFromEnum(common.WlIsolationLevel.l2_microvm)) {
        common.writeDetail(io, res, "L2 MicroVM isolation requires HCS/WHPX guest runner (probed only in L2 phase)");
        res.status_code = @intFromEnum(common.WlStatusCode.not_supported_arch);
        return res.status_code;
    }

    const exe_slice = if (req.executable_utf8) |p| p[0..req.executable_len] else "";
    const cmd_slice = if (req.cmdline_utf8) |p| p[0..req.cmdline_len] else exe_slice;
    const cwd_slice = if (req.working_dir_utf8) |p| p[0..req.working_dir_len] else "";
    const env_slice = if (req.env_block_utf8) |p| p[0..req.env_block_len] else "";
    const rw_slice = if (req.rw_paths_utf8) |p| p[0..req.rw_paths_len] else "";
    const ro_slice = if (req.ro_paths_utf8) |p| p[0..req.ro_paths_len] else "";
    const raw_ac_name = if (req.container_name_utf8) |p| p[0..req.container_name_len] else "";

    const use_appcontainer = req.isolation_level >= @intFromEnum(common.WlIsolationLevel.l1_appcontainer);
    const exe_w = utf8ToWideZ(exe_slice) catch return failResult(io, res, .invalid_arg, 0, "invalid executable UTF-8");
    defer alloc.free(exe_w);
    const cmd_w = utf8ToWideZ(cmd_slice) catch return failResult(io, res, .invalid_arg, 0, "invalid cmdline UTF-8");
    defer alloc.free(cmd_w);
    const cwd_w: ?[:0]u16 = if (cwd_slice.len > 0) (utf8ToWideZ(cwd_slice) catch return failResult(io, res, .invalid_arg, 0, "invalid working_dir UTF-8")) else null;
    defer if (cwd_w) |c| alloc.free(c);
    const env_w = buildSanitizedEnvBlockW(env_slice, use_appcontainer) catch return failResult(io, res, .invalid_arg, 0, "invalid env UTF-8");
    defer alloc.free(env_w);

    const job = w.CreateJobObjectW(null, null) orelse return failResult(io, res, .job_creation, w.GetLastError(), "CreateJobObjectW failed");
    defer _ = w.CloseHandle(job);

    var ext_lim = std.mem.zeroes(w.JOBOBJECT_EXTENDED_LIMIT_INFORMATION);
    ext_lim.BasicLimitInformation.LimitFlags =
        w.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        w.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if (req.single_process_mode != 0) {
        ext_lim.BasicLimitInformation.LimitFlags |= w.JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext_lim.BasicLimitInformation.ActiveProcessLimit = 1;
    } else if (req.max_processes > 0) {
        ext_lim.BasicLimitInformation.LimitFlags |= w.JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext_lim.BasicLimitInformation.ActiveProcessLimit = req.max_processes;
    }
    if (req.max_memory_bytes > 0) {
        ext_lim.BasicLimitInformation.LimitFlags |= w.JOB_OBJECT_LIMIT_JOB_MEMORY;
        ext_lim.JobMemoryLimit = req.max_memory_bytes;
    }
    if (w.SetInformationJobObject(job, w.JobObjectExtendedLimitInformation, &ext_lim, @sizeOf(w.JOBOBJECT_EXTENDED_LIMIT_INFORMATION)) == w.FALSE) {
        return failResult(io, res, .job_creation, w.GetLastError(), "SetInformationJobObject(ExtendedLimit) failed");
    }

    if (req.cpu_rate_percent > 0 and req.cpu_rate_percent <= 100) {
        var cpu_lim = w.JOBOBJECT_CPU_RATE_CONTROL_INFORMATION{
            .ControlFlags = w.JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | w.JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
            .CpuRate = req.cpu_rate_percent * 100,
        };
        _ = w.SetInformationJobObject(job, w.JobObjectCpuRateControlInformation, &cpu_lim, @sizeOf(w.JOBOBJECT_CPU_RATE_CONTROL_INFORMATION));
    }

    const iocp = w.CreateIoCompletionPort(w.INVALID_HANDLE_VALUE, null, 0, 1) orelse
        return failResult(io, res, .job_creation, w.GetLastError(), "CreateIoCompletionPort failed");
    defer _ = w.CloseHandle(iocp);

    var assoc = w.JOBOBJECT_ASSOCIATE_COMPLETION_PORT{
        .CompletionKey = job,
        .CompletionPort = iocp,
    };
    if (w.SetInformationJobObject(job, w.JobObjectAssociateCompletionPortInformation, &assoc, @sizeOf(w.JOBOBJECT_ASSOCIATE_COMPLETION_PORT)) == w.FALSE) {
        return failResult(io, res, .job_creation, w.GetLastError(), "JobObjectAssociateCompletionPort failed");
    }

    var pipe_sa = w.SECURITY_ATTRIBUTES{
        .nLength = @sizeOf(w.SECURITY_ATTRIBUTES),
        .lpSecurityDescriptor = null,
        .bInheritHandle = w.FALSE,
    };
    var stdout_rd: w.HANDLE = undefined;
    var stdout_wr: w.HANDLE = undefined;
    var stderr_rd: w.HANDLE = undefined;
    var stderr_wr: w.HANDLE = undefined;
    if (w.CreatePipe(&stdout_rd, &stdout_wr, &pipe_sa, 65536) == w.FALSE) {
        return failResult(io, res, .pipe, w.GetLastError(), "CreatePipe(stdout) failed");
    }
    defer _ = w.CloseHandle(stdout_rd);
    var stdout_wr_open = true;
    defer if (stdout_wr_open) {
        _ = w.CloseHandle(stdout_wr);
    };

    if (w.CreatePipe(&stderr_rd, &stderr_wr, &pipe_sa, 65536) == w.FALSE) {
        return failResult(io, res, .pipe, w.GetLastError(), "CreatePipe(stderr) failed");
    }
    defer _ = w.CloseHandle(stderr_rd);
    var stderr_wr_open = true;
    defer if (stderr_wr_open) {
        _ = w.CloseHandle(stderr_wr);
    };

    var app_sid: w.PSID = null;
    var ac_name_w: ?[:0]u16 = null;
    defer if (ac_name_w) |n| alloc.free(n);
    defer if (app_sid != null) {
        if (rw_slice.len > 0) modifyContainerAces(rw_slice, app_sid, 0, "", true);
        if (ro_slice.len > 0) modifyContainerAces(ro_slice, app_sid, 0, "", true);
        if (exe_slice.len > 0) {
            modifyContainerAces(exe_slice, app_sid, 0, "", true);
        }
        _ = w.FreeSid(app_sid);
        if (ac_name_w) |n| {
            _ = w.DeleteAppContainerProfile(n.ptr);
        }
    };

    var sec_caps = std.mem.zeroes(w.SECURITY_CAPABILITIES);
    if (use_appcontainer) {
        const ac_name_slice = resolveUniqueContainerNameAlloc(raw_ac_name, "wardline.sandbox.default") catch
            return failResult(io, res, .appcontainer, 0, "container name alloc failed");
        defer alloc.free(ac_name_slice);
        const wname = utf8ToWideZ(ac_name_slice) catch return failResult(io, res, .invalid_arg, 0, "invalid container name UTF-8");
        ac_name_w = wname;
        const hr = w.CreateAppContainerProfile(wname.ptr, wname.ptr, wname.ptr, null, 0, &app_sid);
        if (hr < 0) {
            if (w.DeriveAppContainerSidFromAppContainerName(wname.ptr, &app_sid) < 0 or app_sid == null) {
                return failResult(io, res, .appcontainer, @bitCast(hr), "CreateAppContainerProfile failed");
            }
        }
        sec_caps.AppContainerSid = app_sid;
        sec_caps.Capabilities = null;
        sec_caps.CapabilityCount = 0;

        // Apply RWX first, then RO and exe with explicit write/delete DENY ACEs when equal to or
        // nested inside an RW path so inherited RWX permissions cannot override RO (R1-H5).
        if (rw_slice.len > 0) modifyContainerAces(rw_slice, app_sid, w.GENERIC_READ | w.GENERIC_WRITE | w.GENERIC_EXECUTE, "", false);
        if (ro_slice.len > 0) modifyContainerAces(ro_slice, app_sid, w.GENERIC_READ | w.GENERIC_EXECUTE, rw_slice, false);
        if (exe_slice.len > 0) {
            modifyContainerAces(exe_slice, app_sid, w.GENERIC_READ | w.GENERIC_EXECUTE, rw_slice, false);
        }
    }

    const want_lpac = use_appcontainer and ((req.enable_lpac != 0) or (req.isolation_level == @intFromEnum(common.WlIsolationLevel.l1_5_hardened)));
    const want_single_proc = req.single_process_mode != 0;
    var attr_count: w.DWORD = 2;
    if (use_appcontainer) attr_count += 1;
    if (want_lpac) attr_count += 1;
    if (want_single_proc) attr_count += 1;

    var attr_size: w.SIZE_T = 0;
    _ = w.InitializeProcThreadAttributeList(null, attr_count, 0, &attr_size);
    const attr_mem = alloc.alloc(u8, attr_size) catch return failResult(io, res, .spawn, 0, "attr list alloc failed");
    defer alloc.free(attr_mem);
    if (w.InitializeProcThreadAttributeList(attr_mem.ptr, attr_count, 0, &attr_size) == w.FALSE) {
        return failResult(io, res, .spawn, w.GetLastError(), "InitializeProcThreadAttributeList failed");
    }
    defer w.DeleteProcThreadAttributeList(attr_mem.ptr);

    var handle_list = [2]w.HANDLE{ stdout_wr, stderr_wr };
    var mitigation_buf = mitigations;
    var lpac_val: w.DWORD = w.PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
    var child_proc_policy: w.DWORD = w.PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;

    if (w.UpdateProcThreadAttribute(
        attr_mem.ptr,
        0,
        w.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        &handle_list,
        @sizeOf([2]w.HANDLE),
        null,
        null,
    ) == w.FALSE) {
        return failResult(io, res, .spawn, w.GetLastError(), "UpdateProcThreadAttribute(HANDLE_LIST) failed");
    }

    const mitigation_bytes = mitigation_qwords * @sizeOf(u64);
    if (w.UpdateProcThreadAttribute(
        attr_mem.ptr,
        0,
        w.PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
        &mitigation_buf,
        mitigation_bytes,
        null,
        null,
    ) == w.FALSE) {
        // Retry once with single-QWORD baseline mitigations if OS rejects extended QWORD flags (e.g. CET unsupported).
        if (w.UpdateProcThreadAttribute(
            attr_mem.ptr,
            0,
            w.PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            &mitigation_buf[0],
            @sizeOf(u64),
            null,
            null,
        ) == w.FALSE) {
            return failResult(io, res, .spawn, w.GetLastError(), "UpdateProcThreadAttribute(MITIGATION_POLICY) failed");
        }
    }

    if (use_appcontainer) {
        if (w.UpdateProcThreadAttribute(
            attr_mem.ptr,
            0,
            w.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            &sec_caps,
            @sizeOf(w.SECURITY_CAPABILITIES),
            null,
            null,
        ) == w.FALSE) {
            return failResult(io, res, .appcontainer, w.GetLastError(), "UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed");
        }
        if (want_lpac) {
            if (w.UpdateProcThreadAttribute(
                attr_mem.ptr,
                0,
                w.PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
                &lpac_val,
                @sizeOf(w.DWORD),
                null,
                null,
            ) == w.FALSE) {
                return failResult(io, res, .appcontainer, w.GetLastError(), "UpdateProcThreadAttribute(ALL_APPLICATION_PACKAGES_POLICY) failed");
            }
        }
    }

    if (want_single_proc) {
        if (w.UpdateProcThreadAttribute(
            attr_mem.ptr,
            0,
            w.PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
            &child_proc_policy,
            @sizeOf(w.DWORD),
            null,
            null,
        ) == w.FALSE) {
            return failResult(io, res, .spawn, w.GetLastError(), "UpdateProcThreadAttribute(CHILD_PROCESS_POLICY) failed");
        }
    }

    // Empty lpDesktop isolates the sandboxed child from WinSta0\Default AND avoids 0xC0000142
    // USER32 DLL init failures when running Low-IL or AppContainer children cleanly.
    var empty_desktop = [1]u16{0};
    var si_ex = w.STARTUPINFOEXW{
        .StartupInfo = .{
            .cb = @sizeOf(w.STARTUPINFOEXW),
            .lpDesktop = @ptrCast(&empty_desktop),
            .dwFlags = 0x00000101,
            .hStdInput = null,
            .hStdOutput = stdout_wr,
            .hStdError = stderr_wr,
        },
        .lpAttributeList = attr_mem.ptr,
    };

    var restricted_tok: ?w.HANDLE = null;
    if (!use_appcontainer) {
        restricted_tok = createLowRestrictedToken() catch {
            return failResult(io, res, .token_restriction, w.GetLastError(), "CreateRestrictedToken failed");
        };
    }
    defer if (restricted_tok) |tok| {
        _ = w.CloseHandle(tok);
    };

    var pi = std.mem.zeroes(w.PROCESS_INFORMATION);
    const creation_flags = w.CREATE_SUSPENDED | w.CREATE_UNICODE_ENVIRONMENT | w.CREATE_NO_WINDOW | w.EXTENDED_STARTUPINFO_PRESENT;

    {
        spawn_handle_mutex.lock();
        defer spawn_handle_mutex.unlock();

        if (w.SetHandleInformation(stdout_wr, w.HANDLE_FLAG_INHERIT, w.HANDLE_FLAG_INHERIT) == w.FALSE or
            w.SetHandleInformation(stderr_wr, w.HANDLE_FLAG_INHERIT, w.HANDLE_FLAG_INHERIT) == w.FALSE)
        {
            const err = w.GetLastError();
            _ = w.SetHandleInformation(stdout_wr, w.HANDLE_FLAG_INHERIT, 0);
            _ = w.SetHandleInformation(stderr_wr, w.HANDLE_FLAG_INHERIT, 0);
            return failResult(io, res, .pipe, err, "SetHandleInformation(HANDLE_FLAG_INHERIT) failed");
        }
        defer {
            if (stdout_wr_open) _ = w.SetHandleInformation(stdout_wr, w.HANDLE_FLAG_INHERIT, 0);
            if (stderr_wr_open) _ = w.SetHandleInformation(stderr_wr, w.HANDLE_FLAG_INHERIT, 0);
        }

        if (use_appcontainer) {
            if (w.CreateProcessW(
                exe_w.ptr,
                cmd_w.ptr,
                null,
                null,
                w.TRUE,
                creation_flags,
                env_w.ptr,
                if (cwd_w) |c| c.ptr else null,
                &si_ex.StartupInfo,
                &pi,
            ) == w.FALSE) {
                return failResult(io, res, .appcontainer, w.GetLastError(), "CreateProcessW(AppContainer) failed");
            }
        } else {
            if (w.CreateProcessAsUserW(
                restricted_tok.?,
                exe_w.ptr,
                cmd_w.ptr,
                null,
                null,
                w.TRUE,
                creation_flags,
                env_w.ptr,
                if (cwd_w) |c| c.ptr else null,
                &si_ex.StartupInfo,
                &pi,
            ) == w.FALSE) {
                return failResult(io, res, .spawn, w.GetLastError(), "CreateProcessAsUserW(RestrictedToken) failed");
            }
        }

        _ = w.CloseHandle(stdout_wr);
        stdout_wr_open = false;
        _ = w.CloseHandle(stderr_wr);
        stderr_wr_open = false;
    }

    const child_proc = pi.hProcess.?;
    const child_thread = pi.hThread.?;
    defer _ = w.CloseHandle(child_proc);
    defer _ = w.CloseHandle(child_thread);
    res.pid = pi.dwProcessId;

    if (w.AssignProcessToJobObject(job, child_proc) == w.FALSE) {
        const err = w.GetLastError();
        _ = w.TerminateProcess(child_proc, 1);
        return failResult(io, res, .job_creation, err, "AssignProcessToJobObject failed");
    }

    var stdout_ctx = PipeDrainContext{
        .handle = stdout_rd,
        .buf = io.stdout_ptr,
        .cap = io.stdout_cap,
        .written = 0,
    };
    var stderr_ctx = PipeDrainContext{
        .handle = stderr_rd,
        .buf = io.stderr_ptr,
        .cap = io.stderr_cap,
        .written = 0,
    };
    const out_thr = std.Thread.spawn(.{}, pipeDrainThread, .{&stdout_ctx}) catch null;
    const err_thr = std.Thread.spawn(.{}, pipeDrainThread, .{&stderr_ctx}) catch null;

    _ = w.ResumeThread(child_thread);

    const timeout_ms: u64 = if (req.timeout_ms == 0) 30_000 else req.timeout_ms;
    const deadline_ms = w.GetTickCount64() + timeout_ms;
    var tree_done = false;
    while (!tree_done) {
        const now_ms = w.GetTickCount64();
        if (now_ms >= deadline_ms) {
            res.timed_out = 1;
            _ = w.TerminateJobObject(job, 0xC000013A);
            break;
        }
        const slice: w.DWORD = @intCast(@min(@as(u64, 50), deadline_ms - now_ms));
        var msg_id: w.DWORD = 0;
        var key: w.ULONG_PTR = 0;
        var ov: ?*anyopaque = null;
        if (w.GetQueuedCompletionStatus(iocp, &msg_id, &key, &ov, slice) != w.FALSE) {
            if (msg_id == w.JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT or msg_id == w.JOB_OBJECT_MSG_JOB_MEMORY_LIMIT) {
                res.oom_killed = 1;
                _ = w.TerminateJobObject(job, 0xC0000017);
                tree_done = true;
            } else if (msg_id == w.JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) {
                tree_done = true;
            }
        }
    }

    if (res.timed_out != 0 or res.oom_killed != 0) {
        _ = w.WaitForSingleObject(child_proc, 2000);
    }

    const drain_deadline = w.GetTickCount64() + 2000;
    const out_grace: w.DWORD = @intCast(drain_deadline -| w.GetTickCount64());
    joinPipeDrainBounded(out_thr, &stdout_ctx, out_grace);
    const err_rem = drain_deadline -| w.GetTickCount64();
    const err_grace: w.DWORD = @intCast(@max(err_rem, @as(u64, 50)));
    joinPipeDrainBounded(err_thr, &stderr_ctx, err_grace);
    res.stdout_len = stdout_ctx.written;
    res.stderr_len = stderr_ctx.written;
    res.stdout_truncated = if (stdout_ctx.truncated) 1 else 0;
    res.stderr_truncated = if (stderr_ctx.truncated) 1 else 0;

    var code: w.DWORD = 1;
    if (w.GetExitCodeProcess(child_proc, &code) != w.FALSE) {
        res.exit_code = code;
    }

    var acct = std.mem.zeroes(w.JOBOBJECT_BASIC_ACCOUNTING_INFORMATION);
    if (w.QueryInformationJobObject(job, w.JobObjectBasicAccountingInformation, &acct, @sizeOf(w.JOBOBJECT_BASIC_ACCOUNTING_INFORMATION), null) != w.FALSE) {
        const hundred_ns: u64 = @intCast(@max(0, acct.TotalUserTime + acct.TotalKernelTime));
        res.cpu_time_us = hundred_ns / 10;
    }
    var final_lim = std.mem.zeroes(w.JOBOBJECT_EXTENDED_LIMIT_INFORMATION);
    if (w.QueryInformationJobObject(job, w.JobObjectExtendedLimitInformation, &final_lim, @sizeOf(w.JOBOBJECT_EXTENDED_LIMIT_INFORMATION), null) != w.FALSE) {
        res.peak_memory_bytes = final_lim.PeakJobMemoryUsed;
    }

    if (res.timed_out != 0) {
        common.writeDetail(io, res, "process tree terminated on timeout");
        res.status_code = @intFromEnum(common.WlStatusCode.timeout_killed);
    } else if (res.oom_killed != 0) {
        common.writeDetail(io, res, "process tree terminated on job memory limit");
        res.status_code = @intFromEnum(common.WlStatusCode.memory_limit);
    } else {
        common.writeDetail(io, res, "completed inside Windows isolation boundary");
        res.status_code = @intFromEnum(common.WlStatusCode.ok);
    }
    return res.status_code;
}

fn failStream(
    out_handle: *common.WlStreamHandle,
    detail_ptr: ?[*]u8,
    detail_cap: usize,
    out_detail_len: ?*usize,
    code: common.WlStatusCode,
    win32_err: u32,
    msg: []const u8,
) u32 {
    out_handle.status_code = @intFromEnum(code);
    out_handle.win32_error = win32_err;
    common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, msg);
    return out_handle.status_code;
}

const StreamCleanupCtx = struct {
    job: ?w.HANDLE = null,
    app_sid: w.PSID = null,
    ac_name_w: ?[:0]u16 = null,
    exe_utf8: ?[]u8 = null,
    ro_utf8: ?[]u8 = null,
    rw_utf8: ?[]u8 = null,

    fn cleanupAndDestroy(self: *StreamCleanupCtx, terminate_job: bool) void {
        if (self.job) |job| {
            if (terminate_job) {
                _ = w.TerminateJobObject(job, 1);
            }
            _ = w.CloseHandle(job);
            self.job = null;
        }
        if (self.app_sid != null) {
            if (self.rw_utf8) |rw| {
                if (rw.len > 0) modifyContainerAces(rw, self.app_sid, 0, "", true);
            }
            if (self.ro_utf8) |ro| {
                if (ro.len > 0) modifyContainerAces(ro, self.app_sid, 0, "", true);
            }
            if (self.exe_utf8) |exe| {
                if (exe.len > 0) modifyContainerAces(exe, self.app_sid, 0, "", true);
            }
            _ = w.FreeSid(self.app_sid);
            self.app_sid = null;
            if (self.ac_name_w) |n| {
                _ = w.DeleteAppContainerProfile(n.ptr);
            }
        }
        if (self.ac_name_w) |n| {
            alloc.free(n);
            self.ac_name_w = null;
        }
        if (self.exe_utf8) |s| {
            alloc.free(s);
            self.exe_utf8 = null;
        }
        if (self.ro_utf8) |s| {
            alloc.free(s);
            self.ro_utf8 = null;
        }
        if (self.rw_utf8) |s| {
            alloc.free(s);
            self.rw_utf8 = null;
        }
        alloc.destroy(self);
    }
};

pub fn spawnStreamingChild(
    req: *const common.WlSpawnRequest,
    out_handle: *common.WlStreamHandle,
    detail_ptr: ?[*]u8,
    detail_cap: usize,
    out_detail_len: ?*usize,
    mitigations: [2]u64,
    mitigation_qwords: usize,
    emulation_detected: bool,
    acg_applied: bool,
) u32 {
    out_handle.* = std.mem.zeroes(common.WlStreamHandle);
    out_handle.struct_size = @sizeOf(common.WlStreamHandle);
    if (emulation_detected) out_handle.flags |= common.WL_STREAM_FLAG_EMULATION;
    if (acg_applied) out_handle.flags |= common.WL_STREAM_FLAG_ACG;

    if (req.isolation_level == @intFromEnum(common.WlIsolationLevel.l2_microvm)) {
        return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .not_supported_arch, 0, "L2 MicroVM streaming requires HCS guest channel");
    }

    const exe_slice = if (req.executable_utf8) |p| p[0..req.executable_len] else "";
    const cmd_slice = if (req.cmdline_utf8) |p| p[0..req.cmdline_len] else exe_slice;
    const cwd_slice = if (req.working_dir_utf8) |p| p[0..req.working_dir_len] else "";
    const env_slice = if (req.env_block_utf8) |p| p[0..req.env_block_len] else "";
    const rw_slice = if (req.rw_paths_utf8) |p| p[0..req.rw_paths_len] else "";
    const ro_slice = if (req.ro_paths_utf8) |p| p[0..req.ro_paths_len] else "";
    const raw_ac_name = if (req.container_name_utf8) |p| p[0..req.container_name_len] else "";

    const use_appcontainer = req.isolation_level >= @intFromEnum(common.WlIsolationLevel.l1_appcontainer);
    const exe_w = utf8ToWideZ(exe_slice) catch return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .invalid_arg, 0, "invalid executable UTF-8");
    defer alloc.free(exe_w);
    const cmd_w = utf8ToWideZ(cmd_slice) catch return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .invalid_arg, 0, "invalid cmdline UTF-8");
    defer alloc.free(cmd_w);
    const cwd_w: ?[:0]u16 = if (cwd_slice.len > 0) (utf8ToWideZ(cwd_slice) catch return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .invalid_arg, 0, "invalid working_dir UTF-8")) else null;
    defer if (cwd_w) |c| alloc.free(c);
    const env_w = buildSanitizedEnvBlockW(env_slice, use_appcontainer) catch return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .invalid_arg, 0, "invalid env UTF-8");
    defer alloc.free(env_w);

    const cleanup_ctx = alloc.create(StreamCleanupCtx) catch
        return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .spawn, 0, "stream cleanup ctx alloc failed");
    cleanup_ctx.* = .{};
    var cleanup_owned = true;
    defer if (cleanup_owned) {
        cleanup_ctx.cleanupAndDestroy(false);
    };

    const job = w.CreateJobObjectW(null, null) orelse return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .job_creation, w.GetLastError(), "CreateJobObjectW failed");
    cleanup_ctx.job = job;

    var ext_lim = std.mem.zeroes(w.JOBOBJECT_EXTENDED_LIMIT_INFORMATION);
    ext_lim.BasicLimitInformation.LimitFlags =
        w.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        w.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if (req.single_process_mode != 0) {
        ext_lim.BasicLimitInformation.LimitFlags |= w.JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext_lim.BasicLimitInformation.ActiveProcessLimit = 1;
    } else if (req.max_processes > 0) {
        ext_lim.BasicLimitInformation.LimitFlags |= w.JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext_lim.BasicLimitInformation.ActiveProcessLimit = req.max_processes;
    }
    if (req.max_memory_bytes > 0) {
        ext_lim.BasicLimitInformation.LimitFlags |= w.JOB_OBJECT_LIMIT_JOB_MEMORY;
        ext_lim.JobMemoryLimit = req.max_memory_bytes;
    }
    if (w.SetInformationJobObject(job, w.JobObjectExtendedLimitInformation, &ext_lim, @sizeOf(w.JOBOBJECT_EXTENDED_LIMIT_INFORMATION)) == w.FALSE) {
        return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .job_creation, w.GetLastError(), "SetInformationJobObject failed");
    }
    if (req.cpu_rate_percent > 0 and req.cpu_rate_percent <= 100) {
        var cpu_lim = w.JOBOBJECT_CPU_RATE_CONTROL_INFORMATION{
            .ControlFlags = w.JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | w.JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
            .CpuRate = req.cpu_rate_percent * 100,
        };
        _ = w.SetInformationJobObject(job, w.JobObjectCpuRateControlInformation, &cpu_lim, @sizeOf(w.JOBOBJECT_CPU_RATE_CONTROL_INFORMATION));
    }

    var pipe_sa = w.SECURITY_ATTRIBUTES{
        .nLength = @sizeOf(w.SECURITY_ATTRIBUTES),
        .lpSecurityDescriptor = null,
        .bInheritHandle = w.FALSE,
    };
    var stdin_rd: w.HANDLE = undefined;
    var stdin_wr: w.HANDLE = undefined;
    var stdout_rd: w.HANDLE = undefined;
    var stdout_wr: w.HANDLE = undefined;
    var stderr_rd: w.HANDLE = undefined;
    var stderr_wr: w.HANDLE = undefined;

    if (w.CreatePipe(&stdin_rd, &stdin_wr, &pipe_sa, 65536) == w.FALSE) {
        return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .pipe, w.GetLastError(), "CreatePipe(stdin) failed");
    }
    var stdin_rd_open = true;
    var stdin_wr_open = true;
    defer if (stdin_rd_open) {
        _ = w.CloseHandle(stdin_rd);
    };
    defer if (stdin_wr_open) {
        _ = w.CloseHandle(stdin_wr);
    };

    if (w.CreatePipe(&stdout_rd, &stdout_wr, &pipe_sa, 65536) == w.FALSE) {
        return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .pipe, w.GetLastError(), "CreatePipe(stdout) failed");
    }
    var stdout_rd_open = true;
    var stdout_wr_open = true;
    defer if (stdout_rd_open) {
        _ = w.CloseHandle(stdout_rd);
    };
    defer if (stdout_wr_open) {
        _ = w.CloseHandle(stdout_wr);
    };

    if (w.CreatePipe(&stderr_rd, &stderr_wr, &pipe_sa, 65536) == w.FALSE) {
        return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .pipe, w.GetLastError(), "CreatePipe(stderr) failed");
    }
    var stderr_rd_open = true;
    var stderr_wr_open = true;
    defer if (stderr_rd_open) {
        _ = w.CloseHandle(stderr_rd);
    };
    defer if (stderr_wr_open) {
        _ = w.CloseHandle(stderr_wr);
    };

    var sec_caps = std.mem.zeroes(w.SECURITY_CAPABILITIES);
    if (use_appcontainer) {
        const ac_name_slice = resolveUniqueContainerNameAlloc(raw_ac_name, "wardline.sandbox.stream") catch
            return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .appcontainer, 0, "container name alloc failed");
        defer alloc.free(ac_name_slice);
        const wname = utf8ToWideZ(ac_name_slice) catch return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .invalid_arg, 0, "invalid container name UTF-8");
        cleanup_ctx.ac_name_w = wname;
        if (exe_slice.len > 0) {
            cleanup_ctx.exe_utf8 = alloc.dupe(u8, exe_slice) catch return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .spawn, 0, "stream exe path alloc failed");
        }
        if (ro_slice.len > 0) {
            cleanup_ctx.ro_utf8 = alloc.dupe(u8, ro_slice) catch return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .spawn, 0, "stream ro paths alloc failed");
        }
        if (rw_slice.len > 0) {
            cleanup_ctx.rw_utf8 = alloc.dupe(u8, rw_slice) catch return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .spawn, 0, "stream rw paths alloc failed");
        }

        var app_sid: w.PSID = null;
        const hr = w.CreateAppContainerProfile(wname.ptr, wname.ptr, wname.ptr, null, 0, &app_sid);
        if (hr < 0) {
            if (w.DeriveAppContainerSidFromAppContainerName(wname.ptr, &app_sid) < 0 or app_sid == null) {
                return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .appcontainer, @bitCast(hr), "CreateAppContainerProfile failed");
            }
        }
        cleanup_ctx.app_sid = app_sid;
        sec_caps.AppContainerSid = app_sid;
        // Apply RWX first, then RO and exe with explicit write/delete DENY ACEs when equal to or
        // nested inside an RW path so inherited RWX permissions cannot override RO (R1-H5).
        if (rw_slice.len > 0) modifyContainerAces(rw_slice, app_sid, w.GENERIC_READ | w.GENERIC_WRITE | w.GENERIC_EXECUTE, "", false);
        if (ro_slice.len > 0) modifyContainerAces(ro_slice, app_sid, w.GENERIC_READ | w.GENERIC_EXECUTE, rw_slice, false);
        if (exe_slice.len > 0) modifyContainerAces(exe_slice, app_sid, w.GENERIC_READ | w.GENERIC_EXECUTE, rw_slice, false);
    }

    const want_lpac = use_appcontainer and ((req.enable_lpac != 0) or (req.isolation_level == @intFromEnum(common.WlIsolationLevel.l1_5_hardened)));
    const want_single_proc = req.single_process_mode != 0;
    var attr_count: w.DWORD = 2;
    if (use_appcontainer) attr_count += 1;
    if (want_lpac) attr_count += 1;
    if (want_single_proc) attr_count += 1;

    var attr_size: w.SIZE_T = 0;
    _ = w.InitializeProcThreadAttributeList(null, attr_count, 0, &attr_size);
    const attr_mem = alloc.alloc(u8, attr_size) catch return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .spawn, 0, "attr list alloc failed");
    defer alloc.free(attr_mem);
    if (w.InitializeProcThreadAttributeList(attr_mem.ptr, attr_count, 0, &attr_size) == w.FALSE) {
        return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .spawn, w.GetLastError(), "InitializeProcThreadAttributeList failed");
    }
    defer w.DeleteProcThreadAttributeList(attr_mem.ptr);

    var handle_list = [3]w.HANDLE{ stdin_rd, stdout_wr, stderr_wr };
    var mitigation_buf = mitigations;
    var lpac_val: w.DWORD = w.PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
    var child_proc_policy: w.DWORD = w.PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;

    if (w.UpdateProcThreadAttribute(attr_mem.ptr, 0, w.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handle_list, @sizeOf([3]w.HANDLE), null, null) == w.FALSE) {
        return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .spawn, w.GetLastError(), "UpdateProcThreadAttribute(HANDLE_LIST) failed");
    }

    if (w.UpdateProcThreadAttribute(attr_mem.ptr, 0, w.PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigation_buf, mitigation_qwords * @sizeOf(u64), null, null) == w.FALSE) {
        if (w.UpdateProcThreadAttribute(attr_mem.ptr, 0, w.PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigation_buf[0], @sizeOf(u64), null, null) == w.FALSE) {
            return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .spawn, w.GetLastError(), "UpdateProcThreadAttribute(MITIGATION_POLICY) failed");
        }
    }

    if (use_appcontainer) {
        if (w.UpdateProcThreadAttribute(attr_mem.ptr, 0, w.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &sec_caps, @sizeOf(w.SECURITY_CAPABILITIES), null, null) == w.FALSE) {
            return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .appcontainer, w.GetLastError(), "UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed");
        }
        if (want_lpac) {
            if (w.UpdateProcThreadAttribute(attr_mem.ptr, 0, w.PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, &lpac_val, @sizeOf(w.DWORD), null, null) == w.FALSE) {
                return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .appcontainer, w.GetLastError(), "UpdateProcThreadAttribute(ALL_APPLICATION_PACKAGES_POLICY) failed");
            }
            out_handle.flags |= common.WL_STREAM_FLAG_LPAC;
        }
    }

    if (want_single_proc) {
        if (w.UpdateProcThreadAttribute(attr_mem.ptr, 0, w.PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &child_proc_policy, @sizeOf(w.DWORD), null, null) == w.FALSE) {
            return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .spawn, w.GetLastError(), "UpdateProcThreadAttribute(CHILD_PROCESS_POLICY) failed");
        }
    }

    var empty_desktop = [1]u16{0};
    var si_ex = w.STARTUPINFOEXW{
        .StartupInfo = .{
            .cb = @sizeOf(w.STARTUPINFOEXW),
            .lpDesktop = @ptrCast(&empty_desktop),
            .dwFlags = 0x00000101,
            .hStdInput = stdin_rd,
            .hStdOutput = stdout_wr,
            .hStdError = stderr_wr,
        },
        .lpAttributeList = attr_mem.ptr,
    };

    var restricted_tok: ?w.HANDLE = null;
    if (!use_appcontainer) {
        restricted_tok = createLowRestrictedToken() catch {
            return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .token_restriction, w.GetLastError(), "CreateRestrictedToken failed");
        };
    }
    defer if (restricted_tok) |tok| {
        _ = w.CloseHandle(tok);
    };

    var pi = std.mem.zeroes(w.PROCESS_INFORMATION);
    const creation_flags = w.CREATE_SUSPENDED | w.CREATE_UNICODE_ENVIRONMENT | w.CREATE_NO_WINDOW | w.EXTENDED_STARTUPINFO_PRESENT;

    {
        spawn_handle_mutex.lock();
        defer spawn_handle_mutex.unlock();

        if (w.SetHandleInformation(stdin_rd, w.HANDLE_FLAG_INHERIT, w.HANDLE_FLAG_INHERIT) == w.FALSE or
            w.SetHandleInformation(stdout_wr, w.HANDLE_FLAG_INHERIT, w.HANDLE_FLAG_INHERIT) == w.FALSE or
            w.SetHandleInformation(stderr_wr, w.HANDLE_FLAG_INHERIT, w.HANDLE_FLAG_INHERIT) == w.FALSE)
        {
            const err = w.GetLastError();
            _ = w.SetHandleInformation(stdin_rd, w.HANDLE_FLAG_INHERIT, 0);
            _ = w.SetHandleInformation(stdout_wr, w.HANDLE_FLAG_INHERIT, 0);
            _ = w.SetHandleInformation(stderr_wr, w.HANDLE_FLAG_INHERIT, 0);
            return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .pipe, err, "SetHandleInformation(HANDLE_FLAG_INHERIT) failed");
        }
        defer {
            if (stdin_rd_open) _ = w.SetHandleInformation(stdin_rd, w.HANDLE_FLAG_INHERIT, 0);
            if (stdout_wr_open) _ = w.SetHandleInformation(stdout_wr, w.HANDLE_FLAG_INHERIT, 0);
            if (stderr_wr_open) _ = w.SetHandleInformation(stderr_wr, w.HANDLE_FLAG_INHERIT, 0);
        }

        if (use_appcontainer) {
            if (w.CreateProcessW(exe_w.ptr, cmd_w.ptr, null, null, w.TRUE, creation_flags, env_w.ptr, if (cwd_w) |c| c.ptr else null, &si_ex.StartupInfo, &pi) == w.FALSE) {
                return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .appcontainer, w.GetLastError(), "CreateProcessW(AppContainer streaming) failed");
            }
        } else {
            if (w.CreateProcessAsUserW(restricted_tok.?, exe_w.ptr, cmd_w.ptr, null, null, w.TRUE, creation_flags, env_w.ptr, if (cwd_w) |c| c.ptr else null, &si_ex.StartupInfo, &pi) == w.FALSE) {
                return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .spawn, w.GetLastError(), "CreateProcessAsUserW(streaming) failed");
            }
        }

        _ = w.CloseHandle(stdin_rd);
        stdin_rd_open = false;
        _ = w.CloseHandle(stdout_wr);
        stdout_wr_open = false;
        _ = w.CloseHandle(stderr_wr);
        stderr_wr_open = false;
    }

    const child_proc = pi.hProcess.?;
    const child_thread = pi.hThread.?;
    defer _ = w.CloseHandle(child_thread);

    if (w.AssignProcessToJobObject(job, child_proc) == w.FALSE) {
        const err = w.GetLastError();
        _ = w.TerminateProcess(child_proc, 1);
        _ = w.WaitForSingleObject(child_proc, 1000);
        _ = w.CloseHandle(child_proc);
        return failStream(out_handle, detail_ptr, detail_cap, out_detail_len, .job_creation, err, "AssignProcessToJobObject failed");
    }

    _ = w.ResumeThread(child_thread);

    // Transfer handle ownership cleanly:
    // stdin_wr/stdout_rd/stderr_rd -> Rust std::fs::File; child_proc/cleanup_ctx -> terminateStreamingChild.
    stdin_wr_open = false;
    stdout_rd_open = false;
    stderr_rd_open = false;
    cleanup_owned = false;

    out_handle.pid = pi.dwProcessId;
    out_handle.stdin_handle = @intFromPtr(stdin_wr);
    out_handle.stdout_handle = @intFromPtr(stdout_rd);
    out_handle.stderr_handle = @intFromPtr(stderr_rd);
    out_handle.process_handle = @intFromPtr(child_proc);
    out_handle.aux_handle = @intFromPtr(cleanup_ctx);
    out_handle.status_code = @intFromEnum(common.WlStatusCode.ok);
    common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, "streaming child spawned inside Windows isolation boundary");
    return out_handle.status_code;
}

pub fn pollOrWaitStreamingChild(
    handle: *const common.WlStreamHandle,
    wait_ms: u32,
    out_exit: *common.WlStreamExit,
) u32 {
    out_exit.* = std.mem.zeroes(common.WlStreamExit);
    out_exit.struct_size = @sizeOf(common.WlStreamExit);
    if (handle.process_handle == 0) {
        out_exit.exited = 1;
        out_exit.status_code = @intFromEnum(common.WlStatusCode.ok);
        return out_exit.status_code;
    }
    const proc: w.HANDLE = @ptrFromInt(handle.process_handle);
    const wr = w.WaitForSingleObject(proc, wait_ms);
    if (wr == w.WAIT_TIMEOUT) {
        out_exit.exited = 0;
        out_exit.status_code = @intFromEnum(common.WlStatusCode.ok);
        return out_exit.status_code;
    }
    if (wr == w.WAIT_OBJECT_0) {
        out_exit.exited = 1;
        var code: w.DWORD = 1;
        if (w.GetExitCodeProcess(proc, &code) != w.FALSE) {
            out_exit.exit_code = code;
        }
        if (handle.aux_handle != 0) {
            const ctx: *const StreamCleanupCtx = @ptrFromInt(handle.aux_handle);
            if (ctx.job) |job| {
                var acct = std.mem.zeroes(w.JOBOBJECT_BASIC_ACCOUNTING_INFORMATION);
                if (w.QueryInformationJobObject(job, w.JobObjectBasicAccountingInformation, &acct, @sizeOf(w.JOBOBJECT_BASIC_ACCOUNTING_INFORMATION), null) != w.FALSE) {
                    const hundred_ns: u64 = @intCast(@max(0, acct.TotalUserTime + acct.TotalKernelTime));
                    out_exit.cpu_time_us = hundred_ns / 10;
                }
                var final_lim = std.mem.zeroes(w.JOBOBJECT_EXTENDED_LIMIT_INFORMATION);
                if (w.QueryInformationJobObject(job, w.JobObjectExtendedLimitInformation, &final_lim, @sizeOf(w.JOBOBJECT_EXTENDED_LIMIT_INFORMATION), null) != w.FALSE) {
                    out_exit.peak_memory_bytes = final_lim.PeakJobMemoryUsed;
                }
            }
        }
        out_exit.status_code = @intFromEnum(common.WlStatusCode.ok);
        return out_exit.status_code;
    }
    out_exit.win32_error = w.GetLastError();
    out_exit.status_code = @intFromEnum(common.WlStatusCode.io);
    return out_exit.status_code;
}

pub fn terminateStreamingChild(handle: *common.WlStreamHandle) u32 {
    const ctx_opt: ?*StreamCleanupCtx = if (handle.aux_handle != 0) @ptrFromInt(handle.aux_handle) else null;
    handle.aux_handle = 0;

    if (ctx_opt) |ctx| {
        if (ctx.job) |job| {
            _ = w.TerminateJobObject(job, 1);
        }
    }
    if (handle.process_handle != 0) {
        const proc: w.HANDLE = @ptrFromInt(handle.process_handle);
        _ = w.TerminateProcess(proc, 1);
        _ = w.WaitForSingleObject(proc, 1000);
        _ = w.CloseHandle(proc);
        handle.process_handle = 0;
    }
    if (ctx_opt) |ctx| {
        ctx.cleanupAndDestroy(false);
    }
    handle.pid = 0;
    return @intFromEnum(common.WlStatusCode.ok);
}

fn failResult(
    io: *common.WlIoBuffers,
    res: *common.WlSpawnResult,
    code: common.WlStatusCode,
    win32_err: u32,
    msg: []const u8,
) u32 {
    res.status_code = @intFromEnum(code);
    res.win32_error = win32_err;
    common.writeDetail(io, res, msg);
    return res.status_code;
}

test "Windows RO-over-RW path prefix matching and write-deny mask disjointness (R1-H5)" {
    try std.testing.expect(pathEqualOrNested("C:\\work\\ro", "C:\\work"));
    try std.testing.expect(pathEqualOrNested("c:/work/ro/", "C:\\work\\"));
    try std.testing.expect(pathEqualOrNested("\\\\?\\C:\\work\\ro\\sub", "C:\\work"));
    try std.testing.expect(pathEqualOrNested("C:\\work\\ro", "\\\\?\\C:\\work\\"));
    try std.testing.expect(pathEqualOrNested("C:\\work", "C:\\work\\"));
    try std.testing.expect(!pathEqualOrNested("C:\\work2", "C:\\work"));
    try std.testing.expect(!pathEqualOrNested("C:\\work", "C:\\work\\ro"));
    try std.testing.expect(!pathEqualOrNested("C:\\other\\ro", "C:\\work"));
    try std.testing.expect(isPathEqualOrUnderAny("C:\\work\\bin\\tool.exe", "D:\\tmp\nC:\\work"));
    try std.testing.expect(!isPathEqualOrUnderAny("C:\\work2\\bin\\tool.exe", "D:\\tmp\nC:\\work"));

    // DENY mask must block all write/delete rights while remaining strictly disjoint from
    // FILE_GENERIC_READ | FILE_GENERIC_EXECUTE (including READ_CONTROL=0x00020000 & SYNCHRONIZE=0x00100000).
    const file_generic_rx: w.DWORD = 0x001200A9;
    try std.testing.expectEqual(@as(w.DWORD, 0), CONTAINER_RO_WRITE_DENY_MASK & file_generic_rx);
    try std.testing.expect((CONTAINER_RO_WRITE_DENY_MASK & w.FILE_WRITE_DATA) != 0);
    try std.testing.expect((CONTAINER_RO_WRITE_DENY_MASK & w.FILE_APPEND_DATA) != 0);
    try std.testing.expect((CONTAINER_RO_WRITE_DENY_MASK & w.FILE_WRITE_EA) != 0);
    try std.testing.expect((CONTAINER_RO_WRITE_DENY_MASK & w.FILE_WRITE_ATTRIBUTES) != 0);
    try std.testing.expect((CONTAINER_RO_WRITE_DENY_MASK & w.DELETE) != 0);
    try std.testing.expect((CONTAINER_RO_WRITE_DENY_MASK & w.FILE_DELETE_CHILD) != 0);

    // Verify Win32 ACL/ACE struct layouts match <winnt.h>.
    try std.testing.expectEqual(@as(usize, 12), @sizeOf(w.ACL_SIZE_INFORMATION));
    try std.testing.expectEqual(@as(usize, 4), @sizeOf(w.ACE_HEADER));
    try std.testing.expectEqual(@as(usize, 12), @sizeOf(w.ACCESS_ALLOWED_ACE));
    try std.testing.expectEqual(@as(usize, 8), @offsetOf(w.ACCESS_ALLOWED_ACE, "SidStart"));
}

test "Default AppContainer container_name generates unique <=64-char names and OsMutex locks cleanly (I6-P1)" {
    var m: OsMutex = .{};
    m.lock();
    m.unlock();

    const a = try resolveUniqueContainerNameAlloc("", "wardline.sandbox.default");
    defer alloc.free(a);
    const b = try resolveUniqueContainerNameAlloc("wardline.sandbox.default", "wardline.sandbox.default");
    defer alloc.free(b);
    const s1 = try resolveUniqueContainerNameAlloc("wardline.sandbox.stream", "wardline.sandbox.stream");
    defer alloc.free(s1);
    const s2 = try resolveUniqueContainerNameAlloc("wardline.sandbox.session", "wardline.sandbox.default");
    defer alloc.free(s2);
    const custom = try resolveUniqueContainerNameAlloc("wardline.custom.tenant42", "wardline.sandbox.default");
    defer alloc.free(custom);

    try std.testing.expect(!std.mem.eql(u8, a, b));
    try std.testing.expect(!std.mem.eql(u8, b, s1));
    try std.testing.expect(!std.mem.eql(u8, s1, s2));
    try std.testing.expect(a.len <= 64);
    try std.testing.expect(b.len <= 64);
    try std.testing.expect(s1.len <= 64);
    try std.testing.expect(s2.len <= 64);
    try std.testing.expect(std.mem.startsWith(u8, a, "wardline.sandbox.default."));
    try std.testing.expect(std.mem.startsWith(u8, s1, "wardline.sandbox.stream."));
    try std.testing.expect(std.mem.startsWith(u8, s2, "wardline.sandbox.session."));
    try std.testing.expectEqualStrings("wardline.custom.tenant42", custom);
}
