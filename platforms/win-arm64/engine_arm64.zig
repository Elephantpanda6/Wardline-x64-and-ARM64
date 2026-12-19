const std = @import("std");
const common = @import("common");
const w = common.win32;
const sandbox = common.sandbox;

fn checkHcsAvailable() u8 {
    return sandbox.checkHcsServiceRunning();
}

fn checkArm64PacSupported() bool {
    var pac_policy: u32 = 0;
    if (w.GetProcessMitigationPolicy(w.GetCurrentProcess(), w.ProcessUserPointerAuthPolicy, &pac_policy, @sizeOf(u32)) != w.FALSE) {
        if ((pac_policy & 0x1) != 0) return true;
    }
    return false;
}

fn checkArm64BtiSupported() bool {
    // Windows does not expose a user-mode BTI feature query; return false until supported.
    return false;
}

pub fn evaluateArm64SpawnPolicy(
    pe_class: common.WlPeClass,
    allow_arm64ec: bool,
    allow_prism_x64: bool,
    req_acg: bool,
) struct { status: common.WlStatusCode, emulation: bool, apply_acg: bool, detail: []const u8 } {
    return switch (pe_class) {
        .arm64 => .{
            .status = .ok,
            .emulation = false,
            .apply_acg = req_acg,
            .detail = "native ARM64 PE verified",
        },
        .arm64ec => if (allow_arm64ec) .{
            .status = .ok,
            .emulation = false,
            .apply_acg = req_acg,
            .detail = "ARM64EC PE verified",
        } else .{
            .status = .pe_disallowed_arch,
            .emulation = false,
            .apply_acg = false,
            .detail = "ARM64EC (0xA641) blocked unless allow_arm64ec is set",
        },
        .amd64 => if (allow_prism_x64) .{
            .status = .ok,
            .emulation = true,
            .apply_acg = false,
            .detail = "AMD64 PE allowed under Prism emulation with ACG suppressed",
        } else .{
            .status = .prism_blocked,
            .emulation = true,
            .apply_acg = false,
            .detail = "x64 Prism emulation blocked by default on win-arm64",
        },
        else => .{
            .status = .pe_disallowed_arch,
            .emulation = false,
            .apply_acg = false,
            .detail = "unsupported PE architecture for win-arm64",
        },
    };
}

export fn wl_engine_abi_version() callconv(.c) u32 {
    return common.abi_version;
}

export fn wl_engine_arch() callconv(.c) u32 {
    return @intFromEnum(common.WlArch.arm64);
}

export fn wl_classify_pe(bytes_ptr: ?[*]const u8, bytes_len: usize) callconv(.c) u32 {
    const ptr = bytes_ptr orelse return @intFromEnum(common.WlPeClass.unknown);
    return @intFromEnum(common.classifyPeBytes(ptr[0..bytes_len]));
}

export fn wl_probe_capabilities(out_caps: ?*common.WlHostCapabilities) callconv(.c) u32 {
    const caps = common.validateCapsPtr(out_caps) orelse return @intFromEnum(common.WlStatusCode.invalid_arg);

    var sys_info = std.mem.zeroes(w.SYSTEM_INFO);
    w.GetNativeSystemInfo(&sys_info);

    var os_ver = std.mem.zeroes(w.OSVERSIONINFOW);
    os_ver.dwOSVersionInfoSize = @sizeOf(w.OSVERSIONINFOW);
    _ = w.RtlGetVersion(&os_ver);

    var proc_machine: w.WORD = 0;
    var native_machine: w.WORD = 0;
    _ = w.IsWow64Process2(w.GetCurrentProcess(), &proc_machine, &native_machine);

    const has_pac = checkArm64PacSupported();
    const has_bti = checkArm64BtiSupported();
    const pac_bti: u8 = if (has_pac or has_bti) 1 else 0;
    var ext_flags: u8 = 0;
    if (has_pac) ext_flags |= common.WL_ARM64_FEAT_PAC;
    if (has_bti) ext_flags |= common.WL_ARM64_FEAT_BTI;
    if (sys_info.dwPageSize > 4096) {
        ext_flags |= common.WL_ARM64_FEAT_LARGE_PAGES;
    }

    const hcs_ok = checkHcsAvailable();
    const ac_ok: u8 = if (os_ver.dwBuildNumber >= 9200 or os_ver.dwMajorVersion >= 10) 1 else 0;
    var tier_mask: u32 = common.WL_TIER_BIT_L0;
    var feat: u64 = 0;
    if (ac_ok != 0) {
        tier_mask |= common.WL_TIER_BIT_L1 | common.WL_TIER_BIT_L1_5;
        feat |= common.WL_FEAT_WIN_APPCONTAINER | common.WL_FEAT_WIN_LOWBOX;
    }
    if (hcs_ok != 0) {
        tier_mask |= common.WL_TIER_BIT_L2;
        feat |= common.WL_FEAT_WIN_HCS;
    }

    caps.* = .{
        .struct_size = @sizeOf(common.WlHostCapabilities),
        .abi_version = common.abi_version,
        .arch = @intFromEnum(common.WlArch.arm64),
        .os_build_number = os_ver.dwBuildNumber,
        .page_size = sys_info.dwPageSize,
        .tier_support_mask = tier_mask,
        .feature_flags = feat,
        .is_wow64_emulated = if (proc_machine != 0) 1 else 0,
        .cet_shadow_stack_supported = 0,
        .pac_bti_available = pac_bti,
        .hyperv_hcs_available = hcs_ok,
        .appcontainer_supported = ac_ok,
        .job_object_iocp_supported = 1,
        .os_kind = @intFromEnum(common.WlOsKind.windows),
        .arm64_ext_flags = ext_flags,
        .landlock_abi = 0,
        .cgroup_v2_available = 0,
        .reserved = @splat(0),
    };
    return @intFromEnum(common.WlStatusCode.ok);
}

const MitigationPolicy = struct {
    words: [2]u64,
    qwords: usize,
};

fn buildArm64Mitigations(req: *const common.WlSpawnRequest, apply_acg: bool, emulation: bool) MitigationPolicy {
    var word0: u64 =
        w.MITIGATION_DEP_ENABLE |
        w.MITIGATION_FORCE_RELOCATE_IMAGES_ALWAYS_ON |
        w.MITIGATION_HEAP_TERMINATE_ALWAYS_ON |
        w.MITIGATION_BOTTOM_UP_ASLR_ALWAYS_ON |
        w.MITIGATION_HIGH_ENTROPY_ASLR_ALWAYS_ON |
        w.MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON |
        w.MITIGATION_FONT_DISABLE_ALWAYS_ON;

    if (apply_acg) {
        word0 |= w.MITIGATION_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON;
    }
    if (req.isolation_level == @intFromEnum(common.WlIsolationLevel.l1_5_hardened)) {
        if (req.disable_win32k != 0) {
            word0 |= w.MITIGATION_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON;
        }
        if (req.block_non_ms_binaries != 0 and !emulation) {
            word0 |= w.MITIGATION_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON;
        }
    }

    var word1: u64 = 0;
    var qwords: usize = 1;
    if (!emulation and checkArm64PacSupported()) {
        word1 |= w.MITIGATION2_USER_POINTER_AUTH_ALWAYS_ON;
        qwords = 2;
    }

    return .{
        .words = .{ word0, word1 },
        .qwords = qwords,
    };
}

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

    const exe_slice = if (req.executable_utf8) |p| p[0..req.executable_len] else "";
    const pe_class = sandbox.inspectExecutablePeOnDisk(exe_slice);
    const eval = evaluateArm64SpawnPolicy(
        pe_class,
        req.allow_arm64ec != 0,
        req.allow_prism_x64 != 0,
        req.enable_acg != 0,
    );
    if (eval.status != .ok) {
        res.* = std.mem.zeroes(common.WlSpawnResult);
        res.struct_size = @sizeOf(common.WlSpawnResult);
        res.emulation_detected = if (eval.emulation) 1 else 0;
        common.writeDetail(io, res, eval.detail);
        res.status_code = @intFromEnum(eval.status);
        return res.status_code;
    }

    const mit = buildArm64Mitigations(req, eval.apply_acg, eval.emulation);

    return sandbox.executeIsolatedChild(
        req,
        io,
        res,
        mit.words,
        mit.qwords,
        eval.emulation,
        eval.apply_acg,
    );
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

    const exe_slice = if (req.executable_utf8) |p| p[0..req.executable_len] else "";
    const pe_class = sandbox.inspectExecutablePeOnDisk(exe_slice);
    const eval = evaluateArm64SpawnPolicy(
        pe_class,
        req.allow_arm64ec != 0,
        req.allow_prism_x64 != 0,
        req.enable_acg != 0,
    );
    if (eval.status != .ok) {
        out_handle.* = std.mem.zeroes(common.WlStreamHandle);
        out_handle.struct_size = @sizeOf(common.WlStreamHandle);
        out_handle.status_code = @intFromEnum(eval.status);
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, eval.detail);
        return out_handle.status_code;
    }

    const mit = buildArm64Mitigations(req, eval.apply_acg, eval.emulation);

    return sandbox.spawnStreamingChild(
        req,
        out_handle,
        detail_ptr,
        detail_cap,
        out_detail_len,
        mit.words,
        mit.qwords,
        eval.emulation,
        eval.apply_acg,
    );
}

export fn wl_stream_poll_or_wait(
    handle_opt: ?*const common.WlStreamHandle,
    wait_ms: u32,
    out_exit_opt: ?*common.WlStreamExit,
) callconv(.c) u32 {
    const handle = handle_opt orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    const out_exit = out_exit_opt orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    return sandbox.pollOrWaitStreamingChild(handle, wait_ms, out_exit);
}

export fn wl_stream_terminate(handle_opt: ?*common.WlStreamHandle) callconv(.c) u32 {
    const handle = handle_opt orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    return sandbox.terminateStreamingChild(handle);
}

export fn wl_create_hardened_pipe(
    name_utf8: ?[*]const u8,
    name_len: usize,
    out_handle: ?*usize,
    out_win32_err: ?*u32,
) callconv(.c) u32 {
    const ptr = name_utf8 orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    const h = out_handle orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    const e = out_win32_err orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    return sandbox.createHardenedPipeImpl(ptr[0..name_len], h, e);
}

export fn wl_set_owner_only_dacl_utf8(
    path_utf8: ?[*]const u8,
    path_len: usize,
    is_dir: u8,
    out_win32_err: ?*u32,
) callconv(.c) u32 {
    _ = is_dir;
    const ptr = path_utf8 orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    const e = out_win32_err orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    return sandbox.setOwnerOnlyDaclImpl(ptr[0..path_len], e);
}

export fn wl_harden_current_process_dacl(out_win32_err: ?*u32) callconv(.c) u32 {
    const e = out_win32_err orelse return @intFromEnum(common.WlStatusCode.invalid_arg);
    return sandbox.hardenCurrentProcessDaclImpl(e);
}

test "win-arm64 enforces Prism default-deny and conditional ACG suppression" {
    const denied = evaluateArm64SpawnPolicy(.amd64, false, false, true);
    try std.testing.expectEqual(common.WlStatusCode.prism_blocked, denied.status);
    try std.testing.expect(denied.emulation);

    const allowed_prism = evaluateArm64SpawnPolicy(.amd64, false, true, true);
    try std.testing.expectEqual(common.WlStatusCode.ok, allowed_prism.status);
    try std.testing.expect(allowed_prism.emulation);
    try std.testing.expect(!allowed_prism.apply_acg);

    const native_arm = evaluateArm64SpawnPolicy(.arm64, false, false, true);
    try std.testing.expectEqual(common.WlStatusCode.ok, native_arm.status);
    try std.testing.expect(!native_arm.emulation);
    try std.testing.expect(native_arm.apply_acg);

    var caps = std.mem.zeroes(common.WlHostCapabilities);
    caps.struct_size = @sizeOf(common.WlHostCapabilities);
    try std.testing.expectEqual(@intFromEnum(common.WlStatusCode.ok), wl_probe_capabilities(&caps));
    try std.testing.expectEqual(common.abi_version, caps.abi_version);
    try std.testing.expectEqual(@intFromEnum(common.WlArch.arm64), caps.arch);
    try std.testing.expect((caps.tier_support_mask & common.WL_TIER_BIT_L0) != 0);
    try std.testing.expect((caps.arm64_ext_flags & common.WL_ARM64_FEAT_BTI) == 0);
}

test "win-arm64 PAC bitmask, BTI probing, and L1.5 mitigation parity" {
    try std.testing.expectEqual(@as(u64, 1) << 44, w.MITIGATION2_USER_POINTER_AUTH_ALWAYS_ON);
    try std.testing.expect(!checkArm64BtiSupported());

    var req = std.mem.zeroes(common.WlSpawnRequest);
    req.isolation_level = @intFromEnum(common.WlIsolationLevel.l1_5_hardened);
    req.disable_win32k = 1;
    req.block_non_ms_binaries = 1;
    const mit_native = buildArm64Mitigations(&req, true, false);
    try std.testing.expect((mit_native.words[0] & w.MITIGATION_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON) != 0);
    try std.testing.expect((mit_native.words[0] & w.MITIGATION_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON) != 0);
    try std.testing.expect((mit_native.words[0] & w.MITIGATION_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON) != 0);

    const mit_emu = buildArm64Mitigations(&req, false, true);
    try std.testing.expect((mit_emu.words[0] & w.MITIGATION_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON) == 0);
    try std.testing.expect((mit_emu.words[0] & w.MITIGATION_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON) == 0);
    try std.testing.expectEqual(@as(usize, 1), mit_emu.qwords);
}
