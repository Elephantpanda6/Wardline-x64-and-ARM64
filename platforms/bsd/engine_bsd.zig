const std = @import("std");
const builtin = @import("builtin");
const common = @import("common");
const px = common.posix;
const c = std.c;

const CAP_RIGHTS_VERSION_00: u64 = 0;

const CapRights = extern struct {
    rights: [2]u64,
};

fn capRight(comptime idx: u6, comptime bit: u64) u64 {
    return (@as(u64, 1) << (57 + idx)) | bit;
}

// Verified FreeBSD 14 <sys/capsicum.h> index-0 and index-1 capability right constants.
const CAP_READ: u64 = capRight(0, 0x0000_0000_0000_0001);
const CAP_WRITE: u64 = capRight(0, 0x0000_0000_0000_0002);
const CAP_SEEK_TELL: u64 = capRight(0, 0x0000_0000_0000_0004);
const CAP_SEEK: u64 = CAP_SEEK_TELL | 0x0000_0000_0000_0008;
const CAP_CREATE: u64 = capRight(0, 0x0000_0000_0000_0040);
const CAP_FEXECVE: u64 = capRight(0, 0x0000_0000_0000_0080);
const CAP_FSYNC: u64 = capRight(0, 0x0000_0000_0000_0100);
const CAP_FTRUNCATE: u64 = capRight(0, 0x0000_0000_0000_0200);
const CAP_LOOKUP: u64 = capRight(0, 0x0000_0000_0000_0400);
const CAP_FSTAT: u64 = capRight(0, 0x0000_0000_0008_0000);
const CAP_FSTATAT: u64 = CAP_FSTAT | CAP_LOOKUP;
const CAP_FUTIMES: u64 = capRight(0, 0x0000_0000_0020_0000);
const CAP_FUTIMESAT: u64 = CAP_FUTIMES | CAP_LOOKUP;
const CAP_LINKAT_TARGET: u64 = CAP_LOOKUP | 0x0000_0000_0040_0000;
const CAP_MKDIRAT: u64 = CAP_LOOKUP | 0x0000_0000_0080_0000;
const CAP_RENAMEAT_SOURCE: u64 = CAP_LOOKUP | 0x0000_0000_0400_0000;
const CAP_SYMLINKAT: u64 = CAP_LOOKUP | 0x0000_0000_0800_0000;
const CAP_UNLINKAT: u64 = CAP_LOOKUP | 0x0000_0000_1000_0000;
const CAP_LINKAT_SOURCE: u64 = CAP_LOOKUP | 0x0000_0200_0000_0000;
const CAP_RENAMEAT_TARGET: u64 = CAP_LOOKUP | 0x0000_0400_0000_0000;
const CAP_EVENT: u64 = capRight(1, 0x0000_0000_0000_0020);

fn capRightsInit(comptime list: []const u64) CapRights {
    var out = CapRights{
        .rights = .{
            (CAP_RIGHTS_VERSION_00 << 62) | capRight(0, 0),
            capRight(1, 0),
        },
    };
    inline for (list) |r| {
        const idx_bits = (r >> 57) & 0x1F;
        if (idx_bits == 1) {
            out.rights[0] |= r;
        } else if (idx_bits == 2) {
            out.rights[1] |= r;
        } else {
            @compileError("invalid FreeBSD Capsicum capability right index");
        }
    }
    return out;
}

const CAP_RO_DIR_RIGHTS = capRightsInit(&.{
    CAP_LOOKUP,
    CAP_READ,
    CAP_FSTAT,
    CAP_FSTATAT,
    CAP_EVENT,
});

const CAP_RW_DIR_RIGHTS = capRightsInit(&.{
    CAP_LOOKUP,
    CAP_READ,
    CAP_WRITE,
    CAP_SEEK,
    CAP_CREATE,
    CAP_FSYNC,
    CAP_FTRUNCATE,
    CAP_FSTAT,
    CAP_FSTATAT,
    CAP_FUTIMES,
    CAP_FUTIMESAT,
    CAP_LINKAT_SOURCE,
    CAP_LINKAT_TARGET,
    CAP_MKDIRAT,
    CAP_RENAMEAT_SOURCE,
    CAP_RENAMEAT_TARGET,
    CAP_SYMLINKAT,
    CAP_UNLINKAT,
    CAP_EVENT,
});

const CAP_EXE_FD_RIGHTS = capRightsInit(&.{
    CAP_FEXECVE,
    CAP_FSTAT,
    CAP_READ,
});

extern "c" fn cap_enter() c_int;
extern "c" fn cap_rights_limit(fd: c_int, rights: *const CapRights) c_int;
extern "c" fn fexecve(
    fd: c_int,
    argv: [*:null]const ?[*:0]const u8,
    envp: [*:null]const ?[*:0]const u8,
) c_int;

const Elf64PhdrCheck = union(enum) {
    static_no_phdrs,
    fail_closed_interp,
    inspect: struct {
        endian: std.builtin.Endian,
        phoff: c.off_t,
        phentsize: u16,
        phnum: u16,
        total: usize,
    },
};

fn validateElf64PhdrHeader(hdr: *const [64]u8, max_buf_len: usize) Elf64PhdrCheck {
    if (!std.mem.eql(u8, hdr[0..4], "\x7fELF") or hdr[4] != 2) return .static_no_phdrs;
    const endian: std.builtin.Endian = if (hdr[5] == 2) .big else .little;
    const phoff = std.mem.readInt(u64, hdr[32..40], endian);
    const phentsize = std.mem.readInt(u16, hdr[54..56], endian);
    const phnum = std.mem.readInt(u16, hdr[56..58], endian);
    if (phnum == 0) return .static_no_phdrs;
    if (phentsize < 4 or phnum > 64) return .fail_closed_interp;
    if (phoff > std.math.maxInt(i64)) return .fail_closed_interp;
    const total: usize = @as(usize, phentsize) * @as(usize, phnum);
    if (total > max_buf_len) return .fail_closed_interp;
    return .{
        .inspect = .{
            .endian = endian,
            .phoff = @intCast(phoff),
            .phentsize = phentsize,
            .phnum = phnum,
            .total = total,
        },
    };
}

fn elfHasPtInterp(exe_path_z: [*:0]const u8) bool {
    var flags: c.O = .{};
    flags.ACCMODE = .RDONLY;
    flags.CLOEXEC = true;
    const fd = c.open(exe_path_z, flags);
    if (fd < 0) return false;
    defer _ = c.close(fd);

    var hdr: [64]u8 = undefined;
    if (c.read(fd, &hdr, hdr.len) < 64) return false;

    var buf: [4096]u8 = undefined;
    const info = switch (validateElf64PhdrHeader(&hdr, buf.len)) {
        .static_no_phdrs => return false,
        .fail_closed_interp => return true,
        .inspect => |v| v,
    };

    if (c.lseek(fd, info.phoff, c.SEEK.SET) < 0) return true;
    const n = c.read(fd, &buf, info.total);
    if (n < @as(isize, @intCast(info.total))) return true;
    const avail: usize = @intCast(n);
    var idx: usize = 0;
    while (idx < info.phnum) : (idx += 1) {
        const off = idx * @as(usize, info.phentsize);
        if (off + 4 > avail) return true;
        const p_type = std.mem.readInt(u32, buf[off..][0..4], info.endian);
        if (p_type == 3) return true; // PT_INTERP
    }
    return false;
}

fn closeOpenedFds(exe_fd: c.fd_t, dir_fds: []const c.fd_t) void {
    for (dir_fds) |fd| {
        if (fd >= 0) _ = c.close(fd);
    }
    if (exe_fd >= 0) _ = c.close(exe_fd);
}

fn bsdPreExec(
    ctx: *const px.PreExecContext,
    argv_ptrs: [*:null]const ?[*:0]const u8,
    envp_ptrs: [*:null]const ?[*:0]const u8,
) px.PreExecResult {
    if (ctx.isolation_level == @intFromEnum(common.WlIsolationLevel.l0_restricted_job)) {
        return .{};
    }
    if (ctx.isolation_level == @intFromEnum(common.WlIsolationLevel.l1_5_hardened)) {
        return .{
            .status = .isolation_unavailable,
            .errno_val = 0,
            .detail = "FreeBSD/BSD native engine does not support L1.5 hardened isolation",
        };
    }

    if (builtin.os.tag == .freebsd) {
        if (elfHasPtInterp(ctx.exe_path_z)) {
            return .{
                .status = .appcontainer,
                .errno_val = 0,
                .detail = "FreeBSD Capsicum cap_enter()+fexecve() requires a static ELF binary (dynamic PT_INTERP cannot load rtld in capability mode)",
            };
        }
        var flags: c.O = .{};
        flags.EXEC = true;
        flags.CLOEXEC = true;
        const exe_fd = c.open(ctx.exe_path_z, flags);
        if (exe_fd < 0) {
            return .{
                .status = .spawn,
                .errno_val = px.lastErrno(),
                .detail = "open(O_EXEC) before cap_enter failed",
            };
        }

        // Pre-open authorized ro/rw workspace directories as directory descriptors and bind
        // least-privilege Capsicum capability rights on every descriptor BEFORE cap_enter().
        var opened_fds: [256]c.fd_t = undefined;
        var opened_count: usize = 0;

        for (ctx.ro_paths) |p| {
            var df: c.O = .{};
            df.ACCMODE = .RDONLY;
            df.DIRECTORY = true;
            const dir_fd = c.open(p, df);
            if (dir_fd < 0) {
                const err = px.lastErrno();
                if (err == @intFromEnum(c.E.NOENT)) continue;
                closeOpenedFds(exe_fd, opened_fds[0..opened_count]);
                return .{
                    .status = .appcontainer,
                    .errno_val = err,
                    .detail = "open(O_RDONLY|O_DIRECTORY) failed for FreeBSD Capsicum ro_path",
                };
            }
            if (cap_rights_limit(dir_fd, &CAP_RO_DIR_RIGHTS) != 0) {
                const err = px.lastErrno();
                _ = c.close(dir_fd);
                closeOpenedFds(exe_fd, opened_fds[0..opened_count]);
                return .{
                    .status = .appcontainer,
                    .errno_val = err,
                    .detail = "cap_rights_limit() failed for FreeBSD Capsicum ro_path",
                };
            }
            if (opened_count >= opened_fds.len) {
                _ = c.close(dir_fd);
                closeOpenedFds(exe_fd, opened_fds[0..opened_count]);
                return .{
                    .status = .appcontainer,
                    .errno_val = @intFromEnum(c.E.MFILE),
                    .detail = "too many pre-opened Capsicum directory descriptors",
                };
            }
            opened_fds[opened_count] = dir_fd;
            opened_count += 1;
        }

        for (ctx.rw_paths) |p| {
            var df: c.O = .{};
            df.ACCMODE = .RDONLY;
            df.DIRECTORY = true;
            const dir_fd = c.open(p, df);
            if (dir_fd < 0) {
                const err = px.lastErrno();
                if (err == @intFromEnum(c.E.NOENT)) continue;
                closeOpenedFds(exe_fd, opened_fds[0..opened_count]);
                return .{
                    .status = .appcontainer,
                    .errno_val = err,
                    .detail = "open(O_RDONLY|O_DIRECTORY) failed for FreeBSD Capsicum rw_path",
                };
            }
            if (cap_rights_limit(dir_fd, &CAP_RW_DIR_RIGHTS) != 0) {
                const err = px.lastErrno();
                _ = c.close(dir_fd);
                closeOpenedFds(exe_fd, opened_fds[0..opened_count]);
                return .{
                    .status = .appcontainer,
                    .errno_val = err,
                    .detail = "cap_rights_limit() failed for FreeBSD Capsicum rw_path",
                };
            }
            if (opened_count >= opened_fds.len) {
                _ = c.close(dir_fd);
                closeOpenedFds(exe_fd, opened_fds[0..opened_count]);
                return .{
                    .status = .appcontainer,
                    .errno_val = @intFromEnum(c.E.MFILE),
                    .detail = "too many pre-opened Capsicum directory descriptors",
                };
            }
            opened_fds[opened_count] = dir_fd;
            opened_count += 1;
        }

        if (cap_rights_limit(exe_fd, &CAP_EXE_FD_RIGHTS) != 0) {
            const err = px.lastErrno();
            closeOpenedFds(exe_fd, opened_fds[0..opened_count]);
            return .{
                .status = .appcontainer,
                .errno_val = err,
                .detail = "cap_rights_limit() failed for FreeBSD Capsicum exe_fd",
            };
        }

        if (cap_enter() != 0) {
            const err = px.lastErrno();
            closeOpenedFds(exe_fd, opened_fds[0..opened_count]);
            return .{
                .status = .appcontainer,
                .errno_val = err,
                .detail = "FreeBSD cap_enter() failed",
            };
        }
        _ = fexecve(exe_fd, argv_ptrs, envp_ptrs);
        const err = px.lastErrno();
        closeOpenedFds(exe_fd, opened_fds[0..opened_count]);
        return .{
            .status = .spawn,
            .errno_val = err,
            .detail = "FreeBSD fexecve() after cap_enter failed",
        };
    }

    return .{
        .status = .isolation_unavailable,
        .errno_val = 0,
        .detail = "L1 capability sandbox unavailable on generic POSIX target",
    };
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
    const bhyve_ok: u8 = if (c.access("/dev/vmmctl", 0) == 0 or c.access("/dev/vmm", 0) == 0) 1 else 0;
    const os_kind: common.WlOsKind = if (builtin.os.tag == .freebsd) .freebsd else .other_unix;

    var tier_mask: u32 = common.WL_TIER_BIT_L0;
    var feat: u64 = 0;
    if (builtin.os.tag == .freebsd) {
        tier_mask |= common.WL_TIER_BIT_L1;
        feat |= common.WL_FEAT_FREEBSD_CAPSICUM;
    }
    if (bhyve_ok != 0) {
        tier_mask |= common.WL_TIER_BIT_L2;
        feat |= common.WL_FEAT_FREEBSD_BHYVE;
    }

    caps.* = .{
        .struct_size = @sizeOf(common.WlHostCapabilities),
        .abi_version = common.abi_version,
        .arch = wl_engine_arch(),
        .os_build_number = 0,
        .page_size = psize,
        .tier_support_mask = tier_mask,
        .feature_flags = feat,
        .is_wow64_emulated = 0,
        .cet_shadow_stack_supported = 0,
        .pac_bti_available = 0,
        .hyperv_hcs_available = bhyve_ok,
        .appcontainer_supported = if (builtin.os.tag == .freebsd) 1 else 0,
        .job_object_iocp_supported = 1,
        .os_kind = @intFromEnum(os_kind),
        .arm64_ext_flags = if (builtin.cpu.arch == .aarch64 and psize > 4096) common.WL_ARM64_FEAT_LARGE_PAGES else 0,
        .landlock_abi = 0,
        .cgroup_v2_available = 0,
        .reserved = @splat(0),
    };
    return @intFromEnum(common.WlStatusCode.ok);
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
    if (req.isolation_level == @intFromEnum(common.WlIsolationLevel.l1_5_hardened)) {
        res.* = std.mem.zeroes(common.WlSpawnResult);
        res.struct_size = @sizeOf(common.WlSpawnResult);
        common.writeDetail(io, res, "FreeBSD/BSD native engine does not support L1.5 hardened isolation");
        res.status_code = @intFromEnum(common.WlStatusCode.isolation_unavailable);
        return res.status_code;
    }

    const exe_slice = if (req.executable_utf8) |p| p[0..req.executable_len] else "";
    const bin_info = px.inspectExecutableOnDisk(exe_slice);
    if (bin_info.format != .elf) {
        res.* = std.mem.zeroes(common.WlSpawnResult);
        res.struct_size = @sizeOf(common.WlSpawnResult);
        common.writeDetail(io, res, "non-ELF image rejected on BSD/POSIX");
        res.status_code = @intFromEnum(common.WlStatusCode.pe_disallowed_arch);
        return res.status_code;
    }

    const host_is_arm64 = builtin.cpu.arch == .aarch64;
    if (host_is_arm64 and !bin_info.has_arm64) {
        res.* = std.mem.zeroes(common.WlSpawnResult);
        res.struct_size = @sizeOf(common.WlSpawnResult);
        common.writeDetail(io, res, "non-ARM64 ELF rejected on bsd-arm64");
        res.status_code = @intFromEnum(common.WlStatusCode.pe_disallowed_arch);
        return res.status_code;
    }
    if (!host_is_arm64 and !bin_info.has_amd64) {
        res.* = std.mem.zeroes(common.WlSpawnResult);
        res.struct_size = @sizeOf(common.WlSpawnResult);
        common.writeDetail(io, res, "non-x64 ELF rejected on bsd-x64");
        res.status_code = @intFromEnum(common.WlStatusCode.pe_disallowed_arch);
        return res.status_code;
    }

    return px.executePosixIsolated(req, io, res, bsdPreExec, false, null);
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
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, "FreeBSD/BSD native engine does not support L1.5 hardened isolation");
        return out_handle.status_code;
    }

    const exe_slice = if (req.executable_utf8) |p| p[0..req.executable_len] else "";
    const bin_info = px.inspectExecutableOnDisk(exe_slice);
    if (bin_info.format != .elf) {
        out_handle.* = std.mem.zeroes(common.WlStreamHandle);
        out_handle.struct_size = @sizeOf(common.WlStreamHandle);
        out_handle.status_code = @intFromEnum(common.WlStatusCode.pe_disallowed_arch);
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, "non-ELF image rejected on BSD/POSIX");
        return out_handle.status_code;
    }

    const host_is_arm64 = builtin.cpu.arch == .aarch64;
    if ((host_is_arm64 and !bin_info.has_arm64) or (!host_is_arm64 and !bin_info.has_amd64)) {
        out_handle.* = std.mem.zeroes(common.WlStreamHandle);
        out_handle.struct_size = @sizeOf(common.WlStreamHandle);
        out_handle.status_code = @intFromEnum(common.WlStatusCode.pe_disallowed_arch);
        common.writeDetailBuf(detail_ptr, detail_cap, out_detail_len, "mismatched ELF arch rejected on BSD/POSIX");
        return out_handle.status_code;
    }

    return px.executePosixStreaming(
        req,
        out_handle,
        detail_ptr,
        detail_cap,
        out_detail_len,
        bsdPreExec,
        false,
        null,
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

test "FreeBSD Capsicum rights layout and ELF64 phdr fail-closed bounds (S1A-H3, S1A-L1)" {
    // Verify FreeBSD 14 CAP_RIGHTS_VERSION_00 index markers (bit 57 for word 0, bit 58 for word 1).
    try std.testing.expectEqual(@as(u64, 0), CAP_RO_DIR_RIGHTS.rights[0] >> 62);
    try std.testing.expectEqual(@as(u64, 1), (CAP_RO_DIR_RIGHTS.rights[0] >> 57) & 0x1F);
    try std.testing.expectEqual(@as(u64, 2), (CAP_RO_DIR_RIGHTS.rights[1] >> 57) & 0x1F);
    try std.testing.expect((CAP_RO_DIR_RIGHTS.rights[0] & CAP_READ) == CAP_READ);
    try std.testing.expect((CAP_RO_DIR_RIGHTS.rights[0] & CAP_LOOKUP) == CAP_LOOKUP);
    try std.testing.expect((CAP_RO_DIR_RIGHTS.rights[0] & CAP_FSTAT) == CAP_FSTAT);
    try std.testing.expect((CAP_RO_DIR_RIGHTS.rights[1] & CAP_EVENT) == CAP_EVENT);
    try std.testing.expect((CAP_RO_DIR_RIGHTS.rights[0] & (CAP_WRITE & 0x00FF_FFFF_FFFF_FFFF)) == 0);
    try std.testing.expect((CAP_RO_DIR_RIGHTS.rights[0] & (CAP_FEXECVE & 0x00FF_FFFF_FFFF_FFFF)) == 0);

    try std.testing.expect((CAP_RW_DIR_RIGHTS.rights[0] & CAP_WRITE) == CAP_WRITE);
    try std.testing.expect((CAP_RW_DIR_RIGHTS.rights[0] & CAP_CREATE) == CAP_CREATE);
    try std.testing.expect((CAP_RW_DIR_RIGHTS.rights[0] & (CAP_FEXECVE & 0x00FF_FFFF_FFFF_FFFF)) == 0);

    try std.testing.expect((CAP_EXE_FD_RIGHTS.rights[0] & CAP_FEXECVE) == CAP_FEXECVE);
    try std.testing.expect((CAP_EXE_FD_RIGHTS.rights[0] & CAP_FSTAT) == CAP_FSTAT);
    try std.testing.expect((CAP_EXE_FD_RIGHTS.rights[0] & CAP_READ) == CAP_READ);

    // S1A-L1: high-bit phoff (> i64 max), phnum > 64, and total > buf.len must all fail closed.
    var hdr: [64]u8 = @splat(0);
    @memcpy(hdr[0..4], "\x7fELF");
    hdr[4] = 2; // ELF64
    hdr[5] = 1; // little-endian
    std.mem.writeInt(u64, hdr[32..40], @as(u64, std.math.maxInt(i64)) + 1, .little);
    std.mem.writeInt(u16, hdr[54..56], 56, .little);
    std.mem.writeInt(u16, hdr[56..58], 2, .little);
    try std.testing.expectEqual(Elf64PhdrCheck.fail_closed_interp, validateElf64PhdrHeader(&hdr, 4096));

    // phnum > 64 fails closed.
    std.mem.writeInt(u64, hdr[32..40], 64, .little);
    std.mem.writeInt(u16, hdr[54..56], 56, .little);
    std.mem.writeInt(u16, hdr[56..58], 65, .little);
    try std.testing.expectEqual(Elf64PhdrCheck.fail_closed_interp, validateElf64PhdrHeader(&hdr, 4096));

    // total > max_buf_len fails closed even when phnum <= 64.
    std.mem.writeInt(u16, hdr[54..56], 128, .little);
    std.mem.writeInt(u16, hdr[56..58], 40, .little);
    try std.testing.expectEqual(Elf64PhdrCheck.fail_closed_interp, validateElf64PhdrHeader(&hdr, 4096));

    // Valid small phdr table proceeds to inspection.
    std.mem.writeInt(u16, hdr[54..56], 56, .little);
    std.mem.writeInt(u16, hdr[56..58], 4, .little);
    switch (validateElf64PhdrHeader(&hdr, 4096)) {
        .inspect => |info| {
            try std.testing.expectEqual(@as(c.off_t, 64), info.phoff);
            try std.testing.expectEqual(@as(usize, 224), info.total);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "FreeBSD/BSD engine fails closed on direct L1.5 hardened requests (R1-M1)" {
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
