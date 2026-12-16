# scram

SCRAM-SHA-256 in Zig: the client and server sides of RFC 5802 and RFC 7677, with no IO and no allocator.

SCRAM is the SASL challenge-response exchange from RFC 5802, with SHA-256 selected by RFC 7677. It is not tied to one protocol. `baskingspot/pg` keeps the PostgreSQL message framing and this package runs the exchange; PostgreSQL's `SCRAM-SHA-256$...` verifier string is one text form of the RFC authentication information, supported by `StoredSecret.parse` and `StoredSecret.format`.

The library owns no socket, clock, RNG, or allocator. Callers supply both nonces, move the message bytes, choose the channel-binding data, and authorize the authzid. `Client` and `Server` run one exchange over fixed-capacity state; `message`, `kdf`, and `Pbkdf2` expose the pieces underneath.

```zig
var client: scram.Client = try .init(.{
    .username = "user",
    .nonce = client_nonce,
});
const client_first = client.initialResponse();
// Send client_first and read server_first.
const client_final = try client.finalResponse(server_first, password);
// Send client_final and read server_final.
try client.verifyServerFinal(server_final);
```

`finalResponse` runs every PBKDF2 iteration inline. For an event loop, call `Client.beginFinalResponse`, then `Client.step(n)` with the iteration budget for each tick, and `Client.finishFinalResponse` when it returns true. `Client.step(n)` performs at most `n` iterations and performs no work for `n == 0`.

A server calls `Server.acceptClientFirst`, reads `username()` and `authzid()` to look up and authorize the identity, and passes the `StoredSecret` to `Server.serverFirst`. `verifyClientFinal` checks the proof, builds the server-final message, returns the recovered ClientKey for a proxy, and ends the exchange on any failure. `Server.Options.mechanism` selects `SCRAM-SHA-256` (`.plain`) or `SCRAM-SHA-256-PLUS` (`.plus`) and rejects a GS2 flag that does not match.

This project is incubating. It is unstable, its API will change, and it is not ready to depend on.

## What is in it

- `Client`: builds client-first, parses server-first, derives the proof by blocking or incremental PBKDF2, verifies the server signature, and returns `error.ServerError` for a server-final `e=` value.
- `Server`: parses client-first before lookup, enforces the selected mechanism and channel binding, verifies the proof, returns the recovered ClientKey, and maps failures with `Server.errorValue`.
- `message`: parses and builds the four messages, validates the RFC 5802 ABNF including UTF-8 names, escapes SASL names, encodes GS2 channel binding, and rejects the reserved `m` extension with `error.ExtensionsNotSupported`. `parse*With` accepts `.{ .validation = .trusted }` to skip syntax checks for bytes the caller already trusts.
- `kdf` and `Pbkdf2`: Hi(), the SCRAM key and signature formulas, and a resumable PBKDF2-HMAC-SHA256 state machine over prekeyed HMAC padding.
- `StoredSecret`: holds a server's salt, iteration count, StoredKey, and ServerKey, built from raw keys or a password; `parse` and `format` handle the PostgreSQL verifier string.

Not implemented:

- SASLprep (RFC 4013): usernames and passwords are used as given. The message layer rejects invalid UTF-8 in names; callers that need Unicode normalization must apply SASLprep before calling.
- SCRAM-SHA-1: the library implements SHA-256 only.
- Channel-binding data computation: the caller supplies the type and data, such as a certificate hash.
- Random nonce generation: callers supply both nonces from their own entropy source.

## Install

```sh
zig fetch --save git+https://github.com/baskingspot/scram
```

Add the module to your build:

```zig
const scram = b.dependency("scram", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("scram", scram.module("scram"));
```

`scram` builds with Zig 0.17.

## Work on it

```sh
just ci
```

Direnv loads the dev shell. `just` lists the recipes, `just ci` runs the tests, the lint, and a benchmark smoke run, and `just fuzz 10M` fuzzes the parsers with Zig's built-in runner. `just bench` measures `Hi()`, the incremental step path, both exchange sides, and the parsers.

On a Neoverse-V3 host with the native Zig 0.17.1 build, 4096 iterations take about 310 us through `kdf.hi` and through 64-iteration `Pbkdf2.step` ticks. A server verification of the RFC 7677 exchange is about 750 ns. Native builds pick up std's hardware SHA-256 instructions; a baseline cross build uses the software path.

## License

MIT. See [LICENSE](LICENSE).

## How it's made

Built with LLM assistance. [How, in detail](https://github.com/baskingspot/.github/blob/main/docs/AI.md).

<a href="https://github.com/baskingspot"><img src="https://raw.githubusercontent.com/baskingspot/.github/main/brand/assets/badge.svg" alt="baskingspot" height="24"></a>
