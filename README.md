# scram

SCRAM-SHA-256 in Zig: the client and server sides of RFC 5802 and RFC 7677, with no IO and no allocator.

SCRAM is the SASL challenge-response exchange defined by RFC 5802, with SHA-256 selected by RFC 7677. PostgreSQL uses it for SCRAM-SHA-256 and SCRAM-SHA-256-PLUS authentication, and other protocols use the same exchange. This package carries the algorithm on its own: `baskingspot/pg` keeps the PostgreSQL message framing and this package runs the exchange.

The library owns no socket, clock, RNG, or allocator. Callers supply the client and server nonces, move the message bytes, and choose the channel-binding data. `Client` and `Server` run one exchange over fixed-capacity state; `message`, `kdf`, and `Pbkdf2` expose the pieces underneath.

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

The blocking call runs all PBKDF2 iterations inline. An event loop can call `Client.beginFinalResponse`, `Client.step`, and `Client.finishFinalResponse` instead.

This project is incubating. It is unstable, its API will change, and it is not ready to depend on.

## What is in it

- `Client`: builds client-first, parses server-first, derives the proof by blocking or incremental PBKDF2, and verifies the server signature.
- `Server`: verifies a client against a `StoredSecret`, returns the server-final message, and hands back the recovered ClientKey for a proxy.
- `message`: parses and builds the four messages, escapes SASL names, encodes GS2 channel binding, and rejects the reserved `m` extension.
- `kdf` and `Pbkdf2`: Hi(), the SCRAM key and signature formulas, and a resumable PBKDF2-HMAC-SHA256 state machine.
- `StoredSecret`: parses, formats, and derives the PostgreSQL `SCRAM-SHA-256$...` verifier string.

Not implemented:

- SASLprep (RFC 4013): usernames and passwords are used as given. Callers that need normalization must apply it before calling.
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

Direnv loads the dev shell. `just` lists the recipes, `just ci` runs the tests and the lint, and `just fuzz 10M` fuzzes the parsers with Zig's built-in runner.

## License

MIT. See `LICENSE`.

## How it's made

Built with LLM assistance. [How, in detail](https://github.com/baskingspot/.github/blob/main/docs/AI.md).

<a href="https://github.com/baskingspot"><img src="https://raw.githubusercontent.com/baskingspot/.github/main/brand/assets/badge.svg" alt="baskingspot" height="24"></a>
