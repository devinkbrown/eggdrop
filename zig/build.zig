const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Primitives module — grows as more of libop's role gets a Zig-native
    // equivalent (see MIGRATION.md step 1).
    const primitives_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    _ = b.addModule("primitives", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const crypto_mod = b.createModule(.{
        .root_source_file = b.path("src/crypto/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    _ = b.addModule("crypto", .{
        .root_source_file = b.path("src/crypto/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const primitives_tests = b.addTest(.{
        .root_module = primitives_mod,
    });
    const run_primitives_tests = b.addRunArtifact(primitives_tests);

    // Dedicated crypto test artifact/step so a future edit that breaks the
    // primitives_mod -> root.zig -> crypto/root.zig import chain (including
    // KX/X-Wing, X.509 verification, OCSP/SCT/CRL, TLS record/resumption,
    // and their assurance suites)
    // fails loudly
    // instead of silently dropping the crypto suite from `zig build test`.
    const crypto_tests = b.addTest(.{
        .root_module = crypto_mod,
    });
    const run_crypto_tests = b.addRunArtifact(crypto_tests);

    const test_crypto_step = b.step("test-crypto", "Run crypto-only unit tests");
    test_crypto_step.dependOn(&run_crypto_tests.step);

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_primitives_tests.step);
    test_step.dependOn(&run_crypto_tests.step);
}
