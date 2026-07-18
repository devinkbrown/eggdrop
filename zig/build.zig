const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Primitives module — grows as more of libop's role gets a Zig-native
    // equivalent (see MIGRATION.md step 1).
    const primitives_mod = b.createModule(.{
        .root_source_file = b.path("src/strbuf.zig"),
        .target = target,
        .optimize = optimize,
    });
    _ = b.addModule("primitives", .{
        .root_source_file = b.path("src/strbuf.zig"),
        .target = target,
        .optimize = optimize,
    });

    const strbuf_tests = b.addTest(.{
        .root_module = primitives_mod,
    });
    const run_strbuf_tests = b.addRunArtifact(strbuf_tests);

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_strbuf_tests.step);
}
