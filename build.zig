const std = @import("std");
const Build = std.Build;
const aarch64 = std.Target.aarch64;
const x86 = std.Target.x86;

const arch = @import("arch");

// std's x86 SHA-256 kernel uses SHA-NI plus AVX2. Neither the v3 level nor
// AES enumerates SHA-NI, so the runtime requirement names it explicitly.
const x86_sha_features = [_]x86.Feature{.sha};
const x86_sha_need = arch.x86_64.v3.need ++ x86_sha_features;
const x86_levels = [_]arch.x86_64.Level{
    .{
        .id = "v3-sha",
        .model = &x86.cpu.x86_64_v3,
        .add = &x86_sha_features,
        .need = x86_sha_need,
    },
    arch.x86_64.baseline,
};

// The ARM crypto level also requires AES, PMULL, and SHA1. SHA-256 needs only
// the baseline NEON support and SHA2, so give it a level of its own.
const aarch64_levels = [_]arch.aarch64.Level{
    .{
        .id = "sha2",
        .model = &aarch64.cpu.generic,
        .add = &.{.sha2},
        .need = &.{ .neon, .sha2 },
        .min_sve_bytes = 0,
    },
    arch.aarch64.baseline,
};

fn addSha256Dispatch(
    b: *Build,
    dep: *Build.Dependency,
    target: Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    name: []const u8,
    comptime levels: anytype,
) *Build.Module {
    return arch.addResolved(b, dep, .{
        .name = name,
        .target = target,
        .optimize = optimize,
        .source = b.path("src/pbkdf2_batch.zig"),
        .api = b.path("src/pbkdf2_batch_api.zig"),
        .names = &.{ "pbkdf2Batch", "hmacSha256" },
        .levels = levels,
        .pic = true,
    });
}

pub fn build(b: *Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const stdx_dep = b.dependency("stdx", .{ .target = target, .optimize = optimize });
    const arch_dep = b.dependency("arch", .{ .target = target, .optimize = optimize });
    const sha256_dispatch = if (target.result.cpu.arch == .aarch64)
        addSha256Dispatch(b, arch_dep, target, optimize, "scram_sha256", &aarch64_levels)
    else
        addSha256Dispatch(b, arch_dep, target, optimize, "scram_sha256", &x86_levels);

    // The one exported module. Everything below is a developer step, so a
    // consumer's fetch graph stops here.
    const mod = b.addModule("scram", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "stdx", .module = stdx_dep.module("stdx") }},
    });
    mod.addImport("sha256_dispatch", sha256_dispatch);

    if (b.pkg_hash.len != 0) return;

    // testingx provides the test runner. It is lazy because only the root build
    // uses it; a consumer never fetches it. On the first configure pass it is
    // not fetched yet, `dependencyLazy` returns an error, and the build runner
    // fetches it and reruns this script.
    const testingx_dep = b.dependencyLazy("testingx", .{ .target = target }) catch null;
    const test_runner: ?Build.Step.Compile.TestRunner = if (testingx_dep) |dep|
        .{ .path = dep.path("src/runner.zig"), .mode = .simple }
    else
        null;

    const mod_tests = b.addTest(.{ .root_module = mod, .test_runner = test_runner });
    const run_mod_tests = b.addRunArtifact(mod_tests);
    run_mod_tests.addPassthruArgs();

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_mod_tests.step);

    // Cross targets compile and link the same tests without running them.
    const check_step = b.step("check", "Compile tests without running them");
    check_step.dependOn(&mod_tests.step);

    // The guide's examples: the code docs/content shows, compiled against the
    // public module so the guide cannot show code that does not build.
    const guide_mod = b.createModule(.{
        .root_source_file = b.path("docs/examples/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "scram", .module = mod }},
    });
    const guide_tests = b.addTest(.{
        .root_module = guide_mod,
        .test_runner = test_runner,
    });
    const run_guide_tests = b.addRunArtifact(guide_tests);
    test_step.dependOn(&run_guide_tests.step);
    check_step.dependOn(&guide_tests.step);

    // Fuzzing needs the built-in runner and the LLVM backend: testingx refuses
    // fuzz mode because the fuzzer speaks a private protocol, and the counters
    // the fuzzer reads are only emitted by LLVM. `just fuzz` drives this.
    const fuzz_tests = b.addTest(.{ .root_module = mod, .use_llvm = true });
    const run_fuzz = b.addRunArtifact(fuzz_tests);
    const fuzz_step = b.step("fuzz", "Fuzz the parsers (built-in test runner)");
    fuzz_step.dependOn(&run_fuzz.step);

    // The benchmark suite. testingx's engine builds it fast by default; the
    // library and its stdx dependency run at the same level.
    if (b.lazyImport(@This(), "testingx")) |testingx| {
        const testingx_module = testingx_dep orelse unreachable;
        const stdx_bench_dep = b.dependency("stdx", .{ .target = target, .optimize = .fast });
        const arch_bench_dep = b.dependency("arch", .{ .target = target, .optimize = .fast });
        const bench_dispatch = if (target.result.cpu.arch == .aarch64)
            addSha256Dispatch(
                b,
                arch_bench_dep,
                target,
                .fast,
                "scram_sha256_bench",
                &aarch64_levels,
            )
        else
            addSha256Dispatch(
                b,
                arch_bench_dep,
                target,
                .fast,
                "scram_sha256_bench",
                &x86_levels,
            );
        const bench_lib = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = target,
            .optimize = .fast,
            .imports = &.{.{ .name = "stdx", .module = stdx_bench_dep.module("stdx") }},
        });
        bench_lib.addImport("sha256_dispatch", bench_dispatch);
        const run_bench = testingx.addBench(b, .{
            .module = testingx_module.module("testingx"),
            .root_source_file = b.path("bench/bench.zig"),
            .target = target,
            .imports = &.{.{ .name = "scram", .module = bench_lib }},
        });
        run_bench.addPassthruArgs();
        const bench_step = b.step("bench", "Run benchmarks");
        bench_step.dependOn(&run_bench.step);
    }
}
