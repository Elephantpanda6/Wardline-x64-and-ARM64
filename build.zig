const std = @import("std");
const builtin = @import("builtin");

const EngineSpec = struct {
    step_name: []const u8,
    subdir: []const u8,
    lib_name: []const u8,
    source: []const u8,
    query: std.Target.Query,
};

fn makeEngineLib(
    b: *std.Build,
    optimize: std.builtin.OptimizeMode,
    spec: EngineSpec,
) struct { lib: *std.Build.Step.Compile, mod: *std.Build.Module } {
    const target = b.resolveTargetQuery(spec.query);

    const common_mod = b.createModule(.{
        .root_source_file = b.path("platforms/common/common.zig"),
        .target = target,
        .optimize = optimize,
    });
    common_mod.link_libc = true;
    common_mod.addIncludePath(b.path("platforms/common"));

    const engine_mod = b.createModule(.{
        .root_source_file = b.path(spec.source),
        .target = target,
        .optimize = optimize,
    });
    engine_mod.link_libc = true;
    engine_mod.addImport("common", common_mod);
    engine_mod.addIncludePath(b.path("platforms/common"));

    const lib = b.addLibrary(.{
        .linkage = .static,
        .name = spec.lib_name,
        .root_module = engine_mod,
    });
    return .{ .lib = lib, .mod = engine_mod };
}

pub fn build(b: *std.Build) void {
    const optimize = b.standardOptimizeOption(.{});

    const specs = [_]EngineSpec{
        .{
            .step_name = "win-x64",
            .subdir = "win-x64",
            .lib_name = "wardline_engine_x64",
            .source = "platforms/win-x64/engine_x64.zig",
            .query = .{ .cpu_arch = .x86_64, .os_tag = .windows, .abi = .gnu },
        },
        .{
            .step_name = "win-arm64",
            .subdir = "win-arm64",
            .lib_name = "wardline_engine_arm64",
            .source = "platforms/win-arm64/engine_arm64.zig",
            .query = .{ .cpu_arch = .aarch64, .os_tag = .windows, .abi = .gnu },
        },
        .{
            .step_name = "linux-x64",
            .subdir = "linux-x64",
            .lib_name = "wardline_engine_x64",
            .source = "platforms/linux/engine_linux.zig",
            .query = .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .gnu },
        },
        .{
            .step_name = "linux-arm64",
            .subdir = "linux-arm64",
            .lib_name = "wardline_engine_arm64",
            .source = "platforms/linux/engine_linux.zig",
            .query = .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .gnu },
        },
        .{
            .step_name = "macos-x64",
            .subdir = "macos-x64",
            .lib_name = "wardline_engine_x64",
            .source = "platforms/macos/engine_macos.zig",
            .query = .{ .cpu_arch = .x86_64, .os_tag = .macos },
        },
        .{
            .step_name = "macos-arm64",
            .subdir = "macos-arm64",
            .lib_name = "wardline_engine_arm64",
            .source = "platforms/macos/engine_macos.zig",
            .query = .{ .cpu_arch = .aarch64, .os_tag = .macos },
        },
        .{
            .step_name = "freebsd-x64",
            .subdir = "freebsd-x64",
            .lib_name = "wardline_engine_x64",
            .source = "platforms/bsd/engine_bsd.zig",
            .query = .{ .cpu_arch = .x86_64, .os_tag = .freebsd },
        },
        .{
            .step_name = "freebsd-arm64",
            .subdir = "freebsd-arm64",
            .lib_name = "wardline_engine_arm64",
            .source = "platforms/bsd/engine_bsd.zig",
            .query = .{ .cpu_arch = .aarch64, .os_tag = .freebsd },
        },
    };

    const all_step = b.step("all-engines", "Build all 8 static (OS x Arch) engines for Windows, Linux, macOS, and FreeBSD");

    var default_installed = false;
    var win_x64_mod: *std.Build.Module = undefined;
    var win_arm64_mod: *std.Build.Module = undefined;
    var linux_x64_mod: *std.Build.Module = undefined;
    var linux_arm64_mod: *std.Build.Module = undefined;
    var macos_x64_mod: *std.Build.Module = undefined;
    var macos_arm64_mod: *std.Build.Module = undefined;

    for (specs) |spec| {
        const built = makeEngineLib(b, optimize, spec);
        const step = b.step(spec.step_name, b.fmt("Build static engine for {s}", .{spec.step_name}));
        const inst_default = b.addInstallArtifact(built.lib, .{});
        step.dependOn(&inst_default.step);

        const inst_sub = b.addInstallArtifact(built.lib, .{
            .dest_dir = .{ .override = .{ .custom = spec.subdir } },
        });
        all_step.dependOn(&inst_sub.step);

        if (spec.query.os_tag == builtin.os.tag and spec.query.cpu_arch == builtin.cpu.arch) {
            b.installArtifact(built.lib);
            default_installed = true;
        }

        if (std.mem.eql(u8, spec.step_name, "win-x64")) win_x64_mod = built.mod;
        if (std.mem.eql(u8, spec.step_name, "win-arm64")) win_arm64_mod = built.mod;
        if (std.mem.eql(u8, spec.step_name, "linux-x64")) linux_x64_mod = built.mod;
        if (std.mem.eql(u8, spec.step_name, "linux-arm64")) linux_arm64_mod = built.mod;
        if (std.mem.eql(u8, spec.step_name, "macos-x64")) macos_x64_mod = built.mod;
        if (std.mem.eql(u8, spec.step_name, "macos-arm64")) macos_arm64_mod = built.mod;
    }

    if (!default_installed) {
        const win_built = makeEngineLib(b, optimize, specs[0]);
        b.installArtifact(win_built.lib);
    }

    const common_host = b.createModule(.{
        .root_source_file = b.path("platforms/common/common.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    common_host.link_libc = true;
    common_host.addIncludePath(b.path("platforms/common"));

    const test_common_host = b.addTest(.{
        .name = "common-host-tests",
        .root_module = common_host,
    });

    const common_tests_step = b.step("common-tests", "Run shared cross-OS binary classifier and ABI tests");
    common_tests_step.dependOn(&b.addRunArtifact(test_common_host).step);

    const hcs_target = b.resolveTargetQuery(.{
        .cpu_arch = if (builtin.os.tag == .windows) builtin.cpu.arch else .x86_64,
        .os_tag = .windows,
        .abi = .gnu,
    });
    const hcs_runner_mod = b.createModule(.{
        .root_source_file = b.path("platforms/win-hcs/wardline_hcs_runner.zig"),
        .target = hcs_target,
        .optimize = optimize,
    });
    const hcs_runner_exe = b.addExecutable(.{
        .name = "wardline-hcs-runner",
        .root_module = hcs_runner_mod,
    });
    const hcs_runner_install = b.addInstallArtifact(hcs_runner_exe, .{});
    const hcs_runner_step = b.step(
        "hcs-runner",
        "Build native Windows Hyper-V HCS L2 MicroVM runner (wardline-hcs-runner.exe)",
    );
    hcs_runner_step.dependOn(&hcs_runner_install.step);

    const test_hcs_runner = b.addTest(.{
        .name = "hcs-runner-tests",
        .root_module = hcs_runner_mod,
    });

    const guest_init_x64_mod = b.createModule(.{
        .root_source_file = b.path("platforms/guest-init/wardline_guest_init.zig"),
        .target = b.resolveTargetQuery(.{
            .cpu_arch = .x86_64,
            .os_tag = .linux,
            .abi = .musl,
        }),
        .optimize = optimize,
        .single_threaded = true,
    });
    const guest_init_x64_exe = b.addExecutable(.{
        .name = "wardline-guest-init",
        .root_module = guest_init_x64_mod,
    });
    const guest_init_x64_install = b.addInstallArtifact(guest_init_x64_exe, .{
        .dest_dir = .{ .override = .{ .custom = "linux-x64" } },
    });

    const guest_init_arm64_mod = b.createModule(.{
        .root_source_file = b.path("platforms/guest-init/wardline_guest_init.zig"),
        .target = b.resolveTargetQuery(.{
            .cpu_arch = .aarch64,
            .os_tag = .linux,
            .abi = .musl,
        }),
        .optimize = optimize,
        .single_threaded = true,
    });
    const guest_init_arm64_exe = b.addExecutable(.{
        .name = "wardline-guest-init",
        .root_module = guest_init_arm64_mod,
    });
    const guest_init_arm64_install = b.addInstallArtifact(guest_init_arm64_exe, .{
        .dest_dir = .{ .override = .{ .custom = "linux-arm64" } },
    });

    const guest_init_step = b.step(
        "guest-init",
        "Build static Linux PID 1 guest init + AF_VSOCK/virtio-console bridge (x86_64 & aarch64 musl)",
    );
    guest_init_step.dependOn(&guest_init_x64_install.step);
    guest_init_step.dependOn(&guest_init_arm64_install.step);
    if (builtin.os.tag == .linux and builtin.cpu.arch == .x86_64) {
        guest_init_step.dependOn(&b.addInstallArtifact(guest_init_x64_exe, .{}).step);
    } else if (builtin.os.tag == .linux and builtin.cpu.arch == .aarch64) {
        guest_init_step.dependOn(&b.addInstallArtifact(guest_init_arm64_exe, .{}).step);
    }

    const guest_init_host_mod = b.createModule(.{
        .root_source_file = b.path("platforms/guest-init/wardline_guest_init.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    const test_guest_init_host = b.addTest(.{
        .name = "guest-init-host-tests",
        .root_module = guest_init_host_mod,
    });

    const bhyve_x64_mod = b.createModule(.{
        .root_source_file = b.path("platforms/bsd/wardline_bhyve_runner.zig"),
        .target = b.resolveTargetQuery(.{
            .cpu_arch = .x86_64,
            .os_tag = .freebsd,
        }),
        .optimize = optimize,
        .link_libc = true,
    });
    const bhyve_x64_exe = b.addExecutable(.{
        .name = "wardline-bhyve-runner",
        .root_module = bhyve_x64_mod,
    });
    const bhyve_x64_install = b.addInstallArtifact(bhyve_x64_exe, .{
        .dest_dir = .{ .override = .{ .custom = "freebsd-x64" } },
    });

    const bhyve_arm64_mod = b.createModule(.{
        .root_source_file = b.path("platforms/bsd/wardline_bhyve_runner.zig"),
        .target = b.resolveTargetQuery(.{
            .cpu_arch = .aarch64,
            .os_tag = .freebsd,
        }),
        .optimize = optimize,
        .link_libc = true,
    });
    const bhyve_arm64_exe = b.addExecutable(.{
        .name = "wardline-bhyve-runner",
        .root_module = bhyve_arm64_mod,
    });
    const bhyve_arm64_install = b.addInstallArtifact(bhyve_arm64_exe, .{
        .dest_dir = .{ .override = .{ .custom = "freebsd-arm64" } },
    });

    const bhyve_runner_step = b.step(
        "bhyve-runner",
        "Build native FreeBSD bhyve L2 MicroVM runner (x86_64 & aarch64 FreeBSD)",
    );
    bhyve_runner_step.dependOn(&bhyve_x64_install.step);
    bhyve_runner_step.dependOn(&bhyve_arm64_install.step);
    if (builtin.os.tag == .freebsd and builtin.cpu.arch == .x86_64) {
        bhyve_runner_step.dependOn(&b.addInstallArtifact(bhyve_x64_exe, .{}).step);
    } else if (builtin.os.tag == .freebsd and builtin.cpu.arch == .aarch64) {
        bhyve_runner_step.dependOn(&b.addInstallArtifact(bhyve_arm64_exe, .{}).step);
    }

    const bhyve_runner_host_mod = b.createModule(.{
        .root_source_file = b.path("platforms/bsd/wardline_bhyve_runner.zig"),
        .target = b.graph.host,
        .optimize = optimize,
        .link_libc = (builtin.os.tag == .freebsd),
    });
    const test_bhyve_runner_host = b.addTest(.{
        .name = "bhyve-runner-host-tests",
        .root_module = bhyve_runner_host_mod,
    });

    const test_win_x64 = b.addTest(.{ .name = "win-x64-tests", .root_module = win_x64_mod });
    const test_win_arm64 = b.addTest(.{ .name = "win-arm64-tests", .root_module = win_arm64_mod });
    const test_linux_x64 = b.addTest(.{ .name = "linux-x64-tests", .root_module = linux_x64_mod });
    const test_linux_arm64 = b.addTest(.{ .name = "linux-arm64-tests", .root_module = linux_arm64_mod });
    const test_macos_x64 = b.addTest(.{ .name = "macos-x64-tests", .root_module = macos_x64_mod });
    const test_macos_arm64 = b.addTest(.{ .name = "macos-arm64-tests", .root_module = macos_arm64_mod });

    const test_step = b.step(
        "test",
        "Run shared & host Zig tests natively and verify cross-target test builds",
    );
    test_step.dependOn(&b.addRunArtifact(test_common_host).step);
    test_step.dependOn(&b.addRunArtifact(test_guest_init_host).step);
    test_step.dependOn(&b.addRunArtifact(test_bhyve_runner_host).step);

    if (builtin.os.tag == .windows and builtin.cpu.arch == .x86_64) {
        test_step.dependOn(&b.addRunArtifact(test_win_x64).step);
        test_step.dependOn(&b.addRunArtifact(test_hcs_runner).step);
        test_step.dependOn(&b.addInstallArtifact(test_win_arm64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_linux_x64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_linux_arm64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_macos_x64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_macos_arm64, .{}).step);
    } else if (builtin.os.tag == .windows and builtin.cpu.arch == .aarch64) {
        test_step.dependOn(&b.addRunArtifact(test_win_arm64).step);
        test_step.dependOn(&b.addRunArtifact(test_hcs_runner).step);
        test_step.dependOn(&b.addInstallArtifact(test_win_x64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_linux_x64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_linux_arm64, .{}).step);
    } else if (builtin.os.tag == .linux and builtin.cpu.arch == .x86_64) {
        test_step.dependOn(&b.addRunArtifact(test_linux_x64).step);
        test_step.dependOn(&b.addInstallArtifact(test_linux_arm64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_win_x64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_win_arm64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_hcs_runner, .{}).step);
    } else if (builtin.os.tag == .linux and builtin.cpu.arch == .aarch64) {
        test_step.dependOn(&b.addRunArtifact(test_linux_arm64).step);
        test_step.dependOn(&b.addInstallArtifact(test_linux_x64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_win_x64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_win_arm64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_hcs_runner, .{}).step);
    } else if (builtin.os.tag == .macos and builtin.cpu.arch == .x86_64) {
        test_step.dependOn(&b.addRunArtifact(test_macos_x64).step);
        test_step.dependOn(&b.addInstallArtifact(test_macos_arm64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_linux_x64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_hcs_runner, .{}).step);
    } else if (builtin.os.tag == .macos and builtin.cpu.arch == .aarch64) {
        test_step.dependOn(&b.addRunArtifact(test_macos_arm64).step);
        test_step.dependOn(&b.addInstallArtifact(test_macos_x64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_linux_arm64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_hcs_runner, .{}).step);
    } else {
        test_step.dependOn(&b.addInstallArtifact(test_win_x64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_linux_x64, .{}).step);
        test_step.dependOn(&b.addInstallArtifact(test_hcs_runner, .{}).step);
    }
}
