const std = @import("std");

fn addLegacyCModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    mod_name: []const u8,
    source_path: std.Build.LazyPath,
) *std.Build.Step.InstallFile {
    const c_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    c_mod.addIncludePath(b.path("compat/include"));
    c_mod.addCSourceFile(.{
        .file = source_path,
        .flags = &.{ "-std=gnu17", "-fPIC", "-Wall", "-Wno-unused-parameter", "-Wno-strict-prototypes" },
    });
    const lib = b.addLibrary(.{
        .name = mod_name,
        .linkage = .dynamic,
        .root_module = c_mod,
    });
    return b.addInstallFile(lib.getEmittedBin(), b.fmt("modules/{s}.so", .{mod_name}));
}

fn stemOfPath(path: []const u8) []const u8 {
    const base = std.fs.path.basename(path);
    if (std.mem.endsWith(u8, base, ".c") and base.len > 2) {
        return base[0 .. base.len - 2];
    }
    return base;
}

fn detectPython314(b: *std.Build, target: std.Build.ResolvedTarget) bool {
    if (!target.query.isNative() or target.result.os.tag != .linux) return false;
    std.Io.Dir.accessAbsolute(b.graph.io, "/usr/include/python3.14/Python.h", .{}) catch return false;
    return true;
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const os_tag = target.result.os.tag;
    const needs_libc = os_tag != .linux and os_tag != .windows;

    const enable_python_opt = b.option(bool, "enable-python", "Link CPython 3.14 for embedded Python scripting (default: auto-detect)") orelse detectPython314(b, target);
    const extra_modules = b.option([]const []const u8, "module", "Import and compile external legacy Eggdrop C module(s) (.c -> zig-out/modules/<name>.so)") orelse &.{};

    const no_py_opts = b.addOptions();
    no_py_opts.addOption(bool, "enable_python", false);
    no_py_opts.addOption([]const u8, "compat_demo_so", "");
    no_py_opts.addOption([]const u8, "woobie_legacy_so", "");
    no_py_opts.addOption([]const u8, "custom_compat_so", "");

    const user_py_opts = b.addOptions();
    user_py_opts.addOption(bool, "enable_python", enable_python_opt);
    user_py_opts.addOption([]const u8, "compat_demo_so", "");
    user_py_opts.addOption([]const u8, "woobie_legacy_so", "");
    user_py_opts.addOption([]const u8, "custom_compat_so", "");

    const with_py_opts = b.addOptions();
    with_py_opts.addOption(bool, "enable_python", true);
    with_py_opts.addOption([]const u8, "compat_demo_so", "");
    with_py_opts.addOption([]const u8, "woobie_legacy_so", "");
    with_py_opts.addOption([]const u8, "custom_compat_so", "");

    const compat_demo_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    compat_demo_mod.addCSourceFile(.{
        .file = b.path("test/compat_demo.c"),
        .flags = &.{ "-Wall", "-Wextra" },
    });
    const compat_demo_lib = b.addLibrary(.{
        .name = "compat_demo",
        .linkage = .dynamic,
        .root_module = compat_demo_mod,
    });
    const install_compat_demo = b.addInstallArtifact(compat_demo_lib, .{});

    const modules_step = b.step("modules", "Compile all drop-in and imported C-ABI Eggdrop modules -> zig-out/modules/*.so");
    b.getInstallStep().dependOn(modules_step);

    var seen_mods: std.StringHashMapUnmanaged(void) = .{};
    const io = b.graph.io;
    if (b.root.openDir(io, "modules", .{ .iterate = true })) |dir_const| {
        var dir = dir_const;
        defer dir.close(io);
        var it = dir.iterate();
        while (it.next(io) catch null) |entry| {
            if (entry.kind == .file and std.mem.endsWith(u8, entry.name, ".c")) {
                const mod_name = b.dupe(stemOfPath(entry.name));
                if (!seen_mods.contains(mod_name)) {
                    seen_mods.put(b.allocator, mod_name, {}) catch {};
                    const src_rel = b.fmt("modules/{s}", .{entry.name});
                    const inst = addLegacyCModule(b, target, optimize, mod_name, b.path(src_rel));
                    modules_step.dependOn(&inst.step);
                }
            } else if (entry.kind == .directory) {
                const sub_rel = b.fmt("modules/{s}", .{entry.name});
                if (b.root.openDir(io, sub_rel, .{ .iterate = true })) |sub_const| {
                    var sub = sub_const;
                    defer sub.close(io);
                    var sub_it = sub.iterate();
                    while (sub_it.next(io) catch null) |sub_entry| {
                        if (sub_entry.kind == .file and std.mem.endsWith(u8, sub_entry.name, ".c")) {
                            const mod_name = b.dupe(stemOfPath(sub_entry.name));
                            if (!seen_mods.contains(mod_name)) {
                                seen_mods.put(b.allocator, mod_name, {}) catch {};
                                const src_rel = b.fmt("modules/{s}/{s}", .{ entry.name, sub_entry.name });
                                const inst = addLegacyCModule(b, target, optimize, mod_name, b.path(src_rel));
                                modules_step.dependOn(&inst.step);
                            }
                        }
                    }
                } else |_| {}
            }
        }
    } else |_| {}

    for (extra_modules) |ext_path| {
        const mod_name = b.dupe(stemOfPath(ext_path));
        if (!seen_mods.contains(mod_name)) {
            seen_mods.put(b.allocator, mod_name, {}) catch {};
            const lp: std.Build.LazyPath = if (std.fs.path.isAbsolute(ext_path))
                .{ .cwd_relative = ext_path }
            else
                b.path(ext_path);
            const inst = addLegacyCModule(b, target, optimize, mod_name, lp);
            modules_step.dependOn(&inst.step);
        }
    }

    const mod_opts = b.addOptions();
    mod_opts.addOption(bool, "enable_python", false);
    mod_opts.addOption([]const u8, "compat_demo_so", "zig-out/lib/libcompat_demo.so");
    mod_opts.addOption([]const u8, "woobie_legacy_so", "zig-out/modules/woobie.so");
    mod_opts.addOption([]const u8, "custom_compat_so", "zig-out/modules/custom_compat_example.so");

    const py_tc = b.addTranslateC(.{
        .root_source_file = b.path("src/script/py_bridge.h"),
        .target = target,
        .optimize = optimize,
    });
    py_tc.addSystemIncludePath(.{ .cwd_relative = "/usr/include/python3.14" });
    const py_c_mod = py_tc.createModule();

    // Core + primitives + net + store + config + script module — grows through all Zigdrop milestones.
    const primitives_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = needs_libc or enable_python_opt,
    });
    primitives_mod.addOptions("build_options", user_py_opts);
    if (enable_python_opt) {
        primitives_mod.addImport("python_c", py_c_mod);
        primitives_mod.linkSystemLibrary("python3.14", .{});
    }

    const exported_primitives = b.addModule("primitives", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = needs_libc or enable_python_opt,
    });
    exported_primitives.addOptions("build_options", user_py_opts);
    if (enable_python_opt) {
        exported_primitives.addImport("python_c", py_c_mod);
        exported_primitives.linkSystemLibrary("python3.14", .{});
    }

    // ArmorTLS + proto + platform module rooted at zig/src/ so relative
    // imports across crypto/, proto/, and substrate/ stay inside the module root.
    const crypto_mod = b.createModule(.{
        .root_source_file = b.path("src/crypto_root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = needs_libc,
    });
    _ = b.addModule("crypto", .{
        .root_source_file = b.path("src/crypto_root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = needs_libc,
    });

    const core_tests = b.addTest(.{
        .root_module = primitives_mod,
    });
    const run_core_tests = b.addRunArtifact(core_tests);

    const test_core_step = b.step("test-core", "Run Zigdrop core, net, store, config, and pure-Zig script tests");
    test_core_step.dependOn(&run_core_tests.step);

    // Fast pure-Zig scripting test step (Phase 5 inner loop without Wycheproof/TLS)
    const script_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = needs_libc,
    });
    script_mod.addOptions("build_options", no_py_opts);
    const script_tests = b.addTest(.{
        .root_module = script_mod,
        .filters = &.{"script."},
    });
    const run_script_tests = b.addRunArtifact(script_tests);
    const test_script_step = b.step("test-script", "Run fast Phase 5 pure-Zig script engine tests (binds + egg_api + Tcl 9.1 & Tcl 8.x compat)");
    test_script_step.dependOn(&run_script_tests.step);

    // Embedded CPython 3.14 + all 275 commands + tclpython cross-bridge tests
    const python_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    python_mod.addOptions("build_options", with_py_opts);
    python_mod.addImport("python_c", py_c_mod);
    python_mod.linkSystemLibrary("python3.14", .{});
    const python_tests = b.addTest(.{
        .root_module = python_mod,
        .filters = &.{"script.python."},
    });
    const run_python_tests = b.addRunArtifact(python_tests);
    const test_python_step = b.step("test-python", "Run Phase 5 embedded CPython 3.14 + eggdrop.tcl cross-bridge tests");
    test_python_step.dependOn(&run_python_tests.step);

    const irc_tests = b.addTest(.{
        .root_module = script_mod,
        .filters = &.{"irc."},
    });
    const run_irc_tests = b.addRunArtifact(irc_tests);
    const test_irc_step = b.step("test-irc", "Run Phase 6 IRC / IRCv3 / SASL / queue / loopback mock-IRCd tests");
    test_irc_step.dependOn(&run_irc_tests.step);

    const dcc_tests = b.addTest(.{
        .root_module = script_mod,
        .filters = &.{"dcc."},
    });
    const run_dcc_tests = b.addRunArtifact(dcc_tests);
    const test_dcc_step = b.step("test-dcc", "Run Phase 7 DCC / Partyline / Telnet tests");
    test_dcc_step.dependOn(&run_dcc_tests.step);

    const botnet_tests = b.addTest(.{
        .root_module = script_mod,
        .filters = &.{"botnet."},
    });
    const run_botnet_tests = b.addRunArtifact(botnet_tests);
    const test_botnet_step = b.step("test-botnet", "Run Phase 7 Botnet & Userfile Sharing tests");
    test_botnet_step.dependOn(&run_botnet_tests.step);

    const webui_tests = b.addTest(.{
        .root_module = script_mod,
        .filters = &.{"webui."},
    });
    const run_webui_tests = b.addRunArtifact(webui_tests);
    const test_webui_step = b.step("test-webui", "Run Phase 7 WebUI HTTP/WS & Web Setup tests");
    test_webui_step.dependOn(&run_webui_tests.step);

    const mod_exec_module = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mod_exec_module.addOptions("build_options", mod_opts);
    const mod_tests = b.addTest(.{
        .root_module = mod_exec_module,
        .filters = &.{"mod."},
    });
    const run_mod_tests = b.addRunArtifact(mod_tests);
    run_mod_tests.step.dependOn(&install_compat_demo.step);
    run_mod_tests.step.dependOn(modules_step);
    const test_mod_step = b.step("test-mod", "Run Phase 8 23 built-in Zig modules + live C-ABI .so compat tests");
    test_mod_step.dependOn(&run_mod_tests.step);

    const e2e_tests = b.addTest(.{
        .root_module = mod_exec_module,
        .filters = &.{"runtime."},
    });
    const run_e2e_tests = b.addRunArtifact(e2e_tests);
    run_e2e_tests.step.dependOn(&install_compat_demo.step);
    run_e2e_tests.step.dependOn(modules_step);
    const test_e2e_step = b.step("test-e2e", "Run Phase 9 full ZigdropRuntime end-to-end parity test");
    test_e2e_step.dependOn(&run_e2e_tests.step);

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    exe_mod.addOptions("build_options", user_py_opts);
    if (enable_python_opt) {
        exe_mod.addImport("python_c", py_c_mod);
        exe_mod.linkSystemLibrary("python3.14", .{});
    }
    const exe = b.addExecutable(.{
        .name = "zigdrop",
        .root_module = exe_mod,
    });
    b.installArtifact(exe);

    // Dedicated crypto test artifact/step running the full ArmorTLS, PQ-KX,
    // X.509/OCSP/SCT/CRL, TLS 1.3/1.2, Wycheproof, and proto/platform suites.
    const crypto_tests = b.addTest(.{
        .root_module = crypto_mod,
    });
    const run_crypto_tests = b.addRunArtifact(crypto_tests);

    const test_crypto_step = b.step("test-crypto", "Run crypto-only unit tests");
    test_crypto_step.dependOn(&run_crypto_tests.step);

    const test_step = b.step("test", "Run all Zigdrop unit tests (core + crypto + python)");
    test_step.dependOn(&run_core_tests.step);
    test_step.dependOn(&run_crypto_tests.step);
    test_step.dependOn(&run_python_tests.step);
}
