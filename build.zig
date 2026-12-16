const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const stdx_dep = b.dependency("stdx", .{ .target = target, .optimize = optimize });

    // The one exported module. Everything below is a developer step, so a
    // consumer's fetch graph stops here.
    const mod = b.addModule("scram", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "stdx", .module = stdx_dep.module("stdx") }},
    });

    if (b.pkg_hash.len != 0) return;

    // testingx provides the test runner. It is lazy because only the root build
    // uses it; a consumer never fetches it. On the first configure pass it is
    // not fetched yet, `dependencyLazy` returns an error, and the build runner
    // fetches it and reruns this script.
    const testingx_dep = b.dependencyLazy("testingx", .{ .target = target }) catch null;
    const test_runner: ?std.Build.Step.Compile.TestRunner = if (testingx_dep) |dep|
        .{ .path = dep.path("src/runner.zig"), .mode = .simple }
    else
        null;

    const mod_tests = b.addTest(.{ .root_module = mod, .test_runner = test_runner });
    const run_mod_tests = b.addRunArtifact(mod_tests);
    run_mod_tests.addPassthruArgs();

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_mod_tests.step);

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
        const bench_lib = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = target,
            .optimize = .fast,
            .imports = &.{.{ .name = "stdx", .module = stdx_bench_dep.module("stdx") }},
        });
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
