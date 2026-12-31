<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/static/logo-dark.svg">
    <img src="docs/static/logo.svg" alt="scram" height="48">
  </picture>
</h1>

SCRAM-SHA-256 in Zig: the client and server sides of RFC 5802 and RFC 7677, with no IO and no allocator.

SCRAM is the SASL challenge-response exchange from RFC 5802, with SHA-256 selected by RFC 7677. It is not tied to one protocol: `baskingspot/pg` keeps the PostgreSQL message framing and this package runs the exchange, and PostgreSQL's `SCRAM-SHA-256$...` verifier string is one text form of the RFC authentication information. The library owns no socket, clock, RNG, or allocator. Callers supply both nonces, move the message bytes, choose the channel-binding data, and authorize the authzid.

```zig
var client: scram.Client = try .init(.{
    .username = "user",
    .nonce = client_nonce,
});
const client_first = try client.initialResponse();
// Send client_first and read server_first.
const client_final = try client.finalResponse(server_first, password);
// Send client_final and read server_final.
try client.verifyServerFinal(server_final);
```

`finalResponse` runs every PBKDF2 iteration inline. If the caller already holds a `SaltedPassword` or `ClientKey`/`ServerKey`, `finalResponseWithSaltedPassword` and `finalResponseWithKeys` complete the exchange without PBKDF2. For an event loop, call `Client.beginFinalResponse`, then `Client.step(n)` with the iteration budget for each tick, and `Client.finishFinalResponse` when it returns true. `Client.Borrowed` runs the same state machine over caller-owned buffers. `phase()` reports the exchange phase, and out-of-order calls return `error.InvalidState`. A server calls `Server.acceptClientFirst`, reads `username()` and `authzid()`, and passes the `StoredSecret` to `Server.serverFirst`.

## What is in it

- [Client](https://baskingspot.dev/scram/#client): `Client` and `Client.Borrowed` build client-first, parse server-first, derive the proof with blocking or incremental PBKDF2 or from cached `SaltedPassword` or `ClientKey`/`ServerKey`, and verify the server signature.
- [Server](https://baskingspot.dev/scram/#server): `Server` accepts client-first before lookup, builds server-first from a `StoredSecret`, verifies the proof, and returns the recovered ClientKey.
- [Messages](https://baskingspot.dev/scram/#messages): `message` parses and builds the four text messages, validates the RFC 5802 syntax, and handles SASL names and GS2 channel binding.
- [Keys and PBKDF2](https://baskingspot.dev/scram/#keys-and-pbkdf2): `kdf` computes Hi(), HMAC-SHA256, and the SCRAM signatures, and `Pbkdf2` runs the derivation in caller-sized ticks.
- [Stored secrets](https://baskingspot.dev/scram/#stored-secrets): `StoredSecret` holds salt, iteration count, StoredKey, and ServerKey, with PostgreSQL verifier text helpers.
- [Performance](https://baskingspot.dev/scram/#performance): the cost of key derivation, the exchange, and message parsing on the reference host.
- [Limits](https://baskingspot.dev/scram/#limits): what the library leaves to the caller or does not implement.

Not implemented:

- SASLprep (RFC 4013): usernames and passwords are used as given. The message layer rejects invalid UTF-8 in names; callers that need Unicode normalization must apply SASLprep before calling.
- SCRAM-SHA-1: the library implements SHA-256 only.
- Channel-binding data computation: the caller supplies the type and data, such as a certificate hash.
- Random nonce generation: callers supply both nonces from their own entropy source.

## Install

```sh
zig fetch --save https://baskingspot.dev/scram/v0.2.0.tar.gz
```

Add the module to your build:

```zig
const scram = b.dependency("scram", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("scram", scram.module("scram"));
```

`scram` builds with Zig 0.17.

## Documentation

- The [guide](https://baskingspot.dev/scram/) covers the client, server, messages, key derivation, stored secrets, performance, and limits, with examples that compile.
- The [API reference](https://baskingspot.dev/scram/api/) documents every symbol.

## Work on it

```sh
just ci
```

Direnv loads the dev shell. `just` lists the recipes, `just ci` runs the tests, the lint, a benchmark smoke run, and the docs build, and `just doc` builds the guide and API reference. `just fuzz 10M` fuzzes the parsers with Zig's built-in runner, and `just bench` measures key derivation, the exchange, and the parsers.

## License

MIT. See [LICENSE](LICENSE). The logo files in `docs/static/` are baskingspot marks and are not covered by the MIT license. See [`docs/static/LICENSE`](docs/static/LICENSE).

## How it's made

Built with LLM assistance. [How, in detail](https://github.com/baskingspot/.github/blob/main/docs/AI.md).

<a href="https://github.com/baskingspot"><img src="https://raw.githubusercontent.com/baskingspot/.github/main/brand/assets/badge.svg" alt="baskingspot" height="24"></a>
