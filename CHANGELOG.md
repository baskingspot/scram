# Changelog

All notable changes to scram are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `Client`: the client half of a SCRAM-SHA-256 exchange, with blocking and
  incremental PBKDF2 derivation, channel binding, and server verification.
  `verifyServerFinal` reports a server `e=` error as `error.ServerError`.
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
- `kdf` and `Pbkdf2`: Hi(), the SCRAM signature formulas, and a resumable
  PBKDF2-HMAC-SHA256 state machine. `Pbkdf2.step(n)` performs at most `n`
  iterations and exposes `done()` and `remaining()`.
- `StoredSecret`: holds salt, iteration count, StoredKey, and ServerKey, built
  from raw keys with `fromKeys` or a password with `fromPassword`. `parse` and
  `format` handle the PostgreSQL `SCRAM-SHA-256$...` verifier string.
- `Client.clear`, `Server.clear`, and `StoredSecret.clear` wipe buffered
  secrets and key material; `Client.Error` and `Server.Error` expose explicit
  error sets.
- `message.buildAuthMessage`, `message.buildClientFinalWithoutProof`,
  `message.appendClientProof`, `message.server_final_length`, `kdf.AuthMessage`,
  `kdf.clientSignatureParts`, and `kdf.serverSignatureParts` for zero-copy
  `AuthMessage` signing and two-step client-final construction.

### Changed

- `Pbkdf2` and `kdf.hi` precompute HMAC-SHA256 key pads once, halving the
  SHA-256 compressions per iteration. On Neoverse-V3, 4096 iterations drop
  from roughly 580 us to 310 us.
- Empty usernames require `allow_empty_username`; the default parser and
  client reject them. `Client.Options.username` is required.
