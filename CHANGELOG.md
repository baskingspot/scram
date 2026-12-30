# Changelog

All notable changes to scram are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `kdf.hmacSha256` computes one-shot HMAC-SHA256 through the same runtime SHA-256 dispatcher as PBKDF2.
- `Client.Phase.verified` records successful `verifyServerFinal`. Failed checks leave `.final_ready` for a retry, and repeated verification returns `error.InvalidState`.

### Changed

- `Pbkdf2` uses SHA-NI or ARM SHA2 when the running CPU supports them and retains std's portable SHA-256 fallback. `step(n)` and the state layout are unchanged.
- `kdf.hmacSha256` expands keys in the selected SHA-256 backend, and the PBKDF2 batch hoists state and inlines finalization.
- `Pbkdf2.step` keeps its full budget in the dispatched kernel so LLVM inlines SHA-256 rounds across 64-iteration batches.

## [0.2.0] - 2026-12-25

### Added

- `Client.finalResponseWithSaltedPassword`, `Client.finalResponseWithKeys`,
  `Client.saltedPassword`, their `Client.Borrowed` counterparts, and
  `kdf.keysFromClientAndServer` to complete SCRAM exchanges from cached
  `SaltedPassword` or `ClientKey`/`ServerKey` material without rerunning PBKDF2.

### Changed

- `codec.appendIterations` writes decimal counts directly into the target
  buffer, and iteration parsing and formatting take a fast path for common
  SCRAM counts such as 4096 and 15000.

## [0.1.0] - 2026-12-16

### Added

- `Client`: the client half of a SCRAM-SHA-256 exchange, with blocking and
  incremental PBKDF2 derivation, channel binding, and server verification.
  `verifyServerFinal` reports a server `e=` error as `error.ServerError`.
  `Client.Borrowed` runs the same state machine over caller-owned message
  buffers (200 bytes, align 8), caps messages at `message.max_message`, exposes
  `phase()`, and returns `error.InvalidState` for out-of-order `initialResponse`,
  `step`, and `finalResponseLen` calls. `finalResponseLen()` sizes the output
  exactly and `finishFinalResponse` retries a short buffer without clearing the
  derived key. Borrowed storage must stay at a stable address after `init`.
- `Server`: the server half. `acceptClientFirst` exposes `username()` and
  `authzid()` before lookup, `serverFirst` takes the `StoredSecret`, and
  `verifyClientFinal` returns the server-final message and recovered ClientKey.
  `Mechanism` selects plain or plus and requires a matching GS2 flag. A failed
  verification ends the exchange with `error.InvalidState` on retry.
- `message`: parse and build client-first, server-first, client-final, and
  server-final messages, escape SASL names, validate the RFC 5802 ABNF
  including UTF-8, encode GS2 channel binding, and reject `m=` with
  `error.ExtensionsNotSupported`. `parseClientFirstWith`, `parseServerFirstWith`,
  `parseClientFinalWith`, and `parseServerFinalWith` accept
  `.{ .validation = .trusted }` to skip syntax checks for trusted input.
  `max_channel_binding_name` caps GS2 channel-binding type names at 128 bytes.
- `kdf` and `Pbkdf2`: Hi(), the SCRAM signature formulas, and a resumable
  PBKDF2-HMAC-SHA256 state machine (136 bytes, align 4). `Pbkdf2.step(n)`
  performs at most `n` iterations and exposes `done()` and `remaining()`.
  `Pbkdf2` and `kdf.hi` precompute HMAC-SHA256 key-pad midstates once, so 4096
  iterations take about 254 us on Neoverse-V3. Empty usernames require
  `allow_empty_username`, and `Client.Options.username` is required.
- `StoredSecret`: holds salt, iteration count, StoredKey, and ServerKey, built
  from raw keys with `fromKeys` or a password with `fromPassword`. `parse` and
  `format` handle the PostgreSQL `SCRAM-SHA-256$...` verifier string.
- `Client.clear`, `Client.Borrowed.clear`, `Server.clear`, and
  `StoredSecret.clear` wipe buffered secrets and key material; `Client.Error`
  and `Server.Error` expose explicit error sets.
- `message.buildAuthMessage`, `message.buildClientFinalWithoutProof`,
  `message.appendClientProof`, `message.server_final_length`, `kdf.AuthMessage`,
  `kdf.clientSignatureParts`, and `kdf.serverSignatureParts` for zero-copy
  `AuthMessage` signing and two-step client-final construction.
