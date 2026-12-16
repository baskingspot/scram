# scram: SCRAM-SHA-256 in Zig: the client and server sides of RFC 5802 and RFC 7677, with no IO and no allocator. `just --list` shows the recipes.
# AGENTS.md holds the working conventions.

[private]
default:
    @just --list

[doc("Unit tests, including the guide's examples")]
[group("test")]
test:
    zig build test --summary all

[doc("Run the fuzzer with an iteration budget, for example `just fuzz 50M`. Built-in test runner, safe mode for throughput")]
[group("test")]
fuzz LIMIT="10M":
    zig build fuzz -Doptimize=safe --fuzz={{ LIMIT }}

[doc("Lint Zig, Nix, Markdown, the workflows, and this justfile: ziglint, baskingspot-lint, ziglint fmt, nix fmt, oxfmt, actionlint, zizmor, and just --fmt")]
[group("lint")]
lint:
    ziglint
    baskingspot-lint src docs/examples
    ziglint fmt --check src docs/examples bench build.zig
    nix fmt -- --ci
    oxfmt --check README.md AGENTS.md CHANGELOG.md docs/content docs/config.toml wrangler.jsonc .github
    actionlint
    zizmor .
    just --fmt --check

[doc("Format everything lint checks")]
[group("lint")]
fmt:
    ziglint fmt src docs/examples bench build.zig
    nix fmt
    oxfmt README.md AGENTS.md CHANGELOG.md docs/content docs/config.toml wrangler.jsonc .github
    just --fmt

[doc("Run benchmarks (fast by default); args pass to the binary: just bench -- --benchtime=250ms --filter=Pbkdf2")]
[group("bench")]
bench *ARGS:
    zig build bench -- {{ ARGS }}

[doc("Run every benchmark once: proves the suite builds and runs, without measuring")]
[group("bench")]
bench-smoke:
    zig build bench -- --benchtime=8x --count=1 --no-env

# The API reference data. docgen comes from the baskingspot flake's docs shell,
# so this is not a Zig build dependency.
[private]
api:
    docgen --root src/root.zig --title scram --repo-url https://github.com/baskingspot/scram --rev main --format json --out docs/data

[doc("Build the site into zig-out/site/scram/: the guide (Zola, from docs/) and the docgen JSON rendered by the theme api.html")]
[group("docs")]
doc: api
    baskingspot-docs build scram

[doc("Edit the guide with live reload (http://127.0.0.1:1111), API reference included")]
[group("docs")]
guide: api
    baskingspot-docs serve scram

[doc("Deploy the rendered site to Cloudflare as an assets-only Worker (config in wrangler.jsonc). Needs CLOUDFLARE_API_TOKEN in the environment, plus CLOUDFLARE_ACCOUNT_ID if the token sees more than one account")]
[group("docs")]
doc-deploy: doc
    wrangler deploy

[doc("Everything CI runs: the tests, the lint, a benchmark smoke run, and the docs build")]
[group("ci")]
ci: test lint bench-smoke doc
