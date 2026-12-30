+++
title = "scram"
+++

SCRAM-SHA-256 in Zig: the client and server sides of RFC 5802 and RFC 7677, with no IO and no allocator.

SCRAM is the SASL challenge-response exchange from RFC 5802, with SHA-256 selected by RFC 7677. It is not tied to one protocol. `baskingspot/pg` keeps the PostgreSQL message framing and uses this package for the exchange; the same messages work in any SASL protocol that carries text attributes. The library owns no socket, clock, RNG, or allocator. Callers supply the nonces, move the message bytes, choose the channel-binding data, and authorize the authzid.

- [Client](#client): `Client` and `Client.Borrowed` build client-first, parse server-first, derive the proof with blocking or incremental PBKDF2 or from cached `SaltedPassword` or `ClientKey`/`ServerKey`, and verify the server signature.
- [Server](#server): `Server` accepts client-first before lookup, builds server-first from a `StoredSecret`, verifies the proof, and returns the recovered ClientKey.
- [Messages](#messages): `message` parses and builds the four text messages, validates the RFC 5802 syntax, and handles SASL names and GS2 channel binding.
- [Keys and PBKDF2](#keys-and-pbkdf2): `kdf` computes Hi(), HMAC-SHA256, and the SCRAM signatures, and `Pbkdf2` runs the derivation in caller-sized ticks.
- [Stored secrets](#stored-secrets): `StoredSecret` holds salt, iteration count, StoredKey, and ServerKey, with PostgreSQL verifier text helpers.
- [Performance](#performance): the cost of key derivation, the exchange, and message parsing on the reference host.
- [Limits](#limits): what the library leaves to the caller or does not implement.

The [API reference](api/) documents every public symbol.

# Getting started

## Install

```sh
zig fetch --save https://baskingspot.dev/scram/v0.2.0.tar.gz
```

Add the module in `build.zig`:

```zig
const scram = b.dependency("scram", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("scram", scram.module("scram"));
```

`scram` builds with Zig 0.17.

## Import it

```zig
const scram = @import("scram");
```

## Read the examples

[`docs/examples/root.zig`](https://github.com/baskingspot/scram/blob/main/docs/examples/root.zig) is the code this guide shows, compiled against the public module and run by `just test`.

# Client

`scram.Client` runs the client half of one exchange over fixed-capacity state. The client supplies its nonce and optional authzid. The username is required unless `allow_empty_username` is set for a protocol that carries the identity outside SCRAM, such as PostgreSQL.

```zig
var client: scram.Client = try .init(.{
    .username = "user",
    .nonce = client_nonce,
});
const client_first = try client.initialResponse();
// Send client_first to the server and read server_first.
const client_final = try client.finalResponse(server_first, password);
// Send client_final to the server and read server_final.
try client.verifyServerFinal(server_final);
```

`initialResponse` returns the client-first-message bytes. `finalResponse` parses server-first, checks that the server nonce starts with the client nonce, derives the keys, builds client-final, and returns those bytes. `verifyServerFinal` checks the server signature in constant time and moves the client to `.verified` on success. A server-final `e=` error returns `error.ServerError`; a malformed message or a bad signature returns `error.InvalidFormat` and leaves `.final_ready` for a retry. A repeated call after success returns `error.InvalidState`. Call `Client.clear` to wipe the derived keys and buffered messages.

## Channel binding

Set `channel_binding` to select the GS2 flag:

- `.none` sends `n` and says the client does not support channel binding.
- `.not_offered` sends `y` and says the client supports channel binding but the server did not advertise it.
- `.used` takes a `Binding` with `name` and `data` and sends `p=<name>`. The `c=` value in client-final is base64 of the GS2 header followed by `data`. The caller computes the data, such as a certificate hash, and selects the mechanism name separately.

## Tick the derivation

The blocking `finalResponse` runs every PBKDF2 iteration inline. An event loop can spread the work across ticks:

```zig
try client.beginFinalResponse(server_first, password);
while (!(try client.step(512))) {
    // Return to the event loop, then call step again.
}
const client_final = try client.finishFinalResponse();
```

`Client.step(n)` performs at most `n` iterations and performs no work for `n == 0`. `beginFinalResponse` expands the password into keyed HMAC state, so the caller can release or wipe the password slice before stepping. The client accepts an iteration count up to `Client.max_iterations`, which is 2^20. `Client.phase()` returns `.cleared`, `.initial`, `.deriving`, `.derived`, or `.final_ready`, and `Client.initialResponse` and `Client.step` return `error.InvalidState` when called in the wrong phase.

## Borrowed storage

`Client.Borrowed` runs the same exchange over caller-owned buffers. It writes client-first into a caller buffer and borrows the server-first input passed to `beginFinalResponse` until `finishFinalResponse` returns. Messages are capped at `message.max_message` bytes (512), the same as `Client`. `finalResponseLen()` reports the exact client-final length, and `finishFinalResponse` returns `error.NoSpaceLeft` without clearing the derived key when the output buffer is short.

The `client_first` buffer and channel-binding data must stay alive and at a stable address until the client-final-message is built by `finishFinalResponse` or a `finalResponse` method. The `server_first` slice passed to `beginFinalResponse` must stay alive until `finishFinalResponse` returns. Moving the `Borrowed` value is safe; moving the storage it points into is not. If the client and its buffers live in one struct, initialize that struct in place and do not move it afterward, or keep the buffers at a fixed address.

`Borrowed.phase()` reports the exchange phase, and out-of-order calls return `error.InvalidState`.

```zig
var cf_buf: [128]u8 = undefined;
var client: scram.Client.Borrowed = try .init(&cf_buf, .{
    .username = "user",
    .nonce = client_nonce,
});
try client.beginFinalResponse(server_first, password);
while (!(try client.step(512))) {}
var final_buf: [256]u8 = undefined;
const client_final = try client.finishFinalResponse(&final_buf);
```

## Precomputed credentials

`finalResponse` runs PBKDF2 on every exchange. If the caller already holds the `SaltedPassword` from `kdf.hi(password, salt, iterations)`, or the `ClientKey` and `ServerKey` from a stored verifier, `finalResponseWithSaltedPassword` and `finalResponseWithKeys` complete the exchange without PBKDF2:

```zig
const salted = try scram.kdf.hi("pencil", &salt, 4096);
var client: scram.Client = try .init(.{
    .username = "user",
    .nonce = client_nonce,
});
const client_first = try client.initialResponse();
// Send client_first and read server_first.
const client_final = try client.finalResponseWithSaltedPassword(server_first, &salted);
try client.verifyServerFinal(server_final);
```

Both methods parse `server_first` and apply the same checks as `finalResponse`: the message syntax, the nonce prefix, the `Client.max_iterations` bound, and the `message.max_message` length cap. A nonce mismatch or an iteration count above the bound returns `error.InvalidFormat`; a message that does not fit returns `error.NoSpaceLeft`. They require the `.initial` phase and return `error.InvalidState` in any other phase. `finalResponseWithKeys` computes `StoredKey = kdf.storedKey(ClientKey)` and uses the supplied keys as given. `kdf.keysFromClientAndServer(client_key, server_key)` builds a `kdf.Keys` value from cached `ClientKey` and `ServerKey` for callers that want the derived fields.

The cached value must be derived from the same password, salt, and iteration count as the server's `StoredSecret`. The client does not rerun PBKDF2 to compare them. A wrong `SaltedPassword` or `ClientKey` produces a proof that `Server.verifyClientFinal` rejects with `error.InvalidProof`. A wrong `ServerKey` produces a server signature that `verifyServerFinal` rejects with `error.InvalidFormat`.

`Client.Borrowed` has `finalResponseWithSaltedPassword(out, server_first, &salted)` and `finalResponseWithKeys(out, server_first, &client_key, &server_key)`. They write the client-final-message into `out` and remember the expected ServerSignature for `verifyServerFinal`. If `out` is too short, they return `error.NoSpaceLeft` and stay in the `.initial` phase, so the caller can retry with a larger buffer.

To capture the `SaltedPassword` from an incremental exchange, call `saltedPassword()` after `step` returns true and before `finishFinalResponse`:

```zig
try client.beginFinalResponse(server_first, password);
while (!(try client.step(512))) {}
const salted = (try client.saltedPassword()).*;
const client_final = try client.finishFinalResponse();
```

`Client.saltedPassword()` returns `*const Hash` only when `phase()` reports `.derived`. In every other phase it returns `error.InvalidState`. `finishFinalResponse` wipes the derived key, so copy the value before that call. `Client.Borrowed.saltedPassword()` has the same phase rule.

# Server

`scram.Server` runs the server half of one exchange. The server advertises a `StoredSecret` after it learns which identity is authenticating, so `acceptClientFirst` is separate from `serverFirst`.

```zig
var server: scram.Server = try .init(.{
    .nonce = server_nonce,
});
try server.acceptClientFirst(client_first);
// server.username() and server.authzid() are escaped slices into client_first.
const server_first = try server.serverFirst(secret);
const verified = try server.verifyClientFinal(client_final);
// Send verified.server_final to the client. verified.client_key is the recovered
// ClientKey for a proxy.
```

`acceptClientFirst` validates the GS2 header, the channel-binding flag, the nonce, and the message syntax. `username()` returns the escaped `n=` value and `authzid()` returns the optional escaped `a=` value. Decode either with `message.unescapeName`; the caller performs the lookup and authorization checks before calling `serverFirst`.

`Server.Options` takes the server nonce suffix, an optional `channel_binding` with the binding name and data, the selected `mechanism`, and `allow_empty_username`. `mechanism` is `.plain` for `SCRAM-SHA-256` or `.plus` for `SCRAM-SHA-256-PLUS`. A `.plus` server requires a configured binding and a `p=` flag that names it. A `.plain` server rejects `p=`, accepts `n`, and accepts `y` only when it has no binding. A `y` flag to a server with a binding returns `error.ServerDoesSupportChannelBinding`.

`verifyClientFinal` checks the channel-binding value, the nonce, and the proof. It returns the server-final message and the recovered ClientKey. Any failure ends the exchange, and a later call returns `error.InvalidState`. `Server.errorValue(err)` maps the exchange errors to RFC 5802 `server-error-value` strings for an `e=` response. Call `Server.clear` to wipe the stored secret and buffered messages.

# Messages

`scram.message` parses and builds the four RFC 5802 messages without crypto or an allocator. Parsers return slices into the input; builders write into caller-owned storage.

- `parseClientFirst` and `parseClientFirstWith` parse client-first, including the GS2 header, authzid, username, and nonce.
- `parseServerFirst` and `parseServerFirstWith` parse server-first and its positive iteration count.
- `parseClientFinal` and `parseClientFinalWith` parse client-final and enforce the `c`, `r`, optional extensions, and `p` order.
- `parseServerFinal` and `parseServerFinalWith` parse a `v=` verifier or an `e=` server error.
- `buildClientFirst`, `buildServerFirst`, `buildClientFinal`, `buildServerFinal`, and `buildServerError` write the corresponding messages.
- `buildAuthMessage`, `buildClientFinalWithoutProof`, and `appendClientProof` compose the bytes used by incremental exchange code.
- `escapeName` and `unescapeName` handle the `=2C` and `=3D` escaping in SASL names.
- `channelBindingValue` encodes the GS2 header and channel-binding data for `c=`.

The parsers enforce the RFC 5802 ABNF: UTF-8 names and values, printable nonces, canonical base64, extension grammar, and rejection of the reserved `m` attribute with `error.ExtensionsNotSupported`. An invalid username encoding returns `error.InvalidUsernameEncoding`. A message that does not fit the fixed capacity returns `error.NoSpaceLeft`. `message.max_message` is 512 bytes, `message.max_salt` is 128 bytes, and `message.max_channel_binding_data` is 128 bytes.

## Trusted input

Each parser has a `With` form that takes validation options. `.strict` is the default. `.trusted` skips syntax checks that are not needed to locate fields, for bytes the caller has already validated or got from a trusted peer:

```zig
const parsed = try scram.message.parseClientFirstWith(input, .{
    .validation = .trusted,
});
```

Trusted parsing still locates the fields and enforces their order. It skips UTF-8, character-range, canonical base64, and extension checks.

# Keys and PBKDF2

`kdf.hi(password, salt, iterations)` is the blocking Hi() function from RFC 5802. It returns the 32-byte `SaltedPassword`. `kdf.hmacSha256(key, msg)` computes one-shot HMAC-SHA256 through the same SHA-256 dispatcher as PBKDF2. `kdf.keysFromSaltedPassword` derives `ClientKey`, `StoredKey`, and `ServerKey`. `kdf.keysFromClientAndServer` builds the same `Keys` from cached `ClientKey` and `ServerKey` and computes `StoredKey = H(ClientKey)`. `kdf.deriveKeys` runs `hi` and derives the three keys from a raw password. `clientSignature`, `serverSignature`, `clientProof`, `recoverClientKey`, and `storedKey` are the RFC 5802 signature formulas. `kdf.AuthMessage` with `clientSignatureParts` and `serverSignatureParts` signs the three AuthMessage slices without joining them into a temporary buffer.

`scram.Pbkdf2` runs Hi() in bounded steps. Its `init` computes U1 and expands the password into keyed HMAC state, so the caller does not need to keep the password slice alive during stepping.

```zig
var kdf: scram.Pbkdf2 = try .init(password, salt, iterations);
while (!kdf.step(64)) {
    // Return to the event loop.
}
const salted = kdf.result();
kdf.clear();
```

`step(n)` performs at most `n` additional iterations and reports whether the derivation is complete. `done()` and `remaining()` report the state. A zero count performs no work and reports whether it is already complete. The state machine processes iterations in small internal batches to keep the SHA-256 loop optimized; the caller's budget is unchanged.

`Client` uses the same state machine. The password is expanded once, and a password longer than one SHA-256 block is hashed once instead of per iteration.

# Stored secrets

`scram.StoredSecret` is the server's RFC 5802 authentication information: `iterations`, `salt`, `stored_key`, and `server_key`.

- `StoredSecret.fromKeys(salt, iterations, stored_key, server_key)` builds one from raw values.
- `StoredSecret.fromPassword(password, salt, iterations)` derives the keys with Hi() and builds one.
- `StoredSecret.parse(text)` reads the PostgreSQL verifier string `SCRAM-SHA-256$<iterations>:<salt>$<storedkey>:<serverkey>`.
- `StoredSecret.format(out)` writes that PostgreSQL string into a caller buffer.
- `StoredSecret.clear` wipes the salt and keys.

The PostgreSQL string is one text form. The fields themselves are the RFC 5802 values used by any SCRAM server.

# Performance

These are medians on a Neoverse-V3 host with Zig 0.17.1 built for the native CPU, from `just bench -- --benchtime=250ms --count=3 --no-env`:

- `kdf.hi` at 4096 iterations: about 310 us, or 75 ns per iteration. A 200-byte password takes the same time because the HMAC key pads are expanded once.
- 4096 iterations in 64-iteration `Pbkdf2.step` ticks: about 310 us.
- `Client.finalResponse` over the RFC 7677 exchange: about 305 us.
- `Server.verifyClientFinal` over that exchange: about 750 ns.
- `kdf.keysFromSaltedPassword`: about 280 ns.
- Parsers on the RFC vectors: client-first 33 ns, server-first 32 ns, client-final 47 ns, server-final 21 ns, and `StoredSecret.parse` 136 ns. A 200-byte ASCII client-first message parses in 54 ns strict and about 40 ns with `.trusted`.

The PBKDF2 batch uses `baskingspot/arch` to select SHA-NI or ARM SHA2 on supported baseline builds. Other CPUs retain std's software SHA-256. The repository's `just bench` suite carries the rows.

# Limits

- SASLprep (RFC 4013): usernames and passwords are used as given. The message layer rejects invalid UTF-8 in names, but the caller must apply SASLprep before calling when Unicode normalization is required. Empty usernames require `allow_empty_username`.
- SCRAM-SHA-1: the library implements SHA-256 only.
- Channel-binding data computation: the caller supplies the binding type and data, such as a certificate hash.
- Random nonce generation: callers supply both nonces from their own entropy source.
- Fixed capacity: each message is limited to `message.max_message` bytes, a salt to `message.max_salt` bytes, channel-binding data to `message.max_channel_binding_data` bytes, and a client to `Client.max_iterations` PBKDF2 iterations.
- Memory: the library allocates nothing. State lives in the caller's `Client`, `Server`, or `Pbkdf2` value.
