# scram: SCRAM-SHA-256 in Zig: the client and server sides of RFC 5802 and RFC 7677, with no IO and no allocator. `just --list` shows the recipes.
# AGENTS.md holds the working conventions.

[private]
default:
    @just --list

[doc("Unit tests")]
[group("test")]
test:
    zig build test --summary all

[doc("Run the fuzzer with an iteration budget, for example `just fuzz 50M`. Built-in test runner, safe mode for throughput")]
[group("test")]
fuzz LIMIT="10M":
    zig build fuzz -Doptimize=safe --fuzz={{ LIMIT }}

[doc("Lint Zig, Nix, Markdown, the workflows, and this justfile: ziglint (rules and fmt), nix fmt, oxfmt, actionlint, zizmor, and just --fmt")]
[group("lint")]
lint:
    ziglint
    ziglint fmt --check src bench build.zig
    nix fmt -- --ci
    oxfmt --check README.md AGENTS.md CHANGELOG.md .github
    actionlint
    zizmor .
    just --fmt --check

[doc("Format everything lint checks")]
[group("lint")]
fmt:
    ziglint fmt src bench build.zig
    nix fmt
    oxfmt README.md AGENTS.md CHANGELOG.md .github
    just --fmt

[doc("Run benchmarks (fast by default); args pass to the binary: just bench -- --benchtime=250ms --filter=Pbkdf2")]
[group("bench")]
bench *ARGS:
    zig build bench -- {{ ARGS }}

[doc("Run every benchmark once: proves the suite builds and runs, without measuring")]
[group("bench")]
bench-smoke:
    zig build bench -- --benchtime=8x --count=1 --no-env

[doc("Everything CI runs")]
[group("ci")]
ci: test lint bench-smoke
