# Changelog

All notable changes to scram are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `Client`: the client half of a SCRAM-SHA-256 exchange, with blocking and
  incremental PBKDF2 derivation, channel binding, and server verification.
- `Server`: the server half, verifying a client proof against a `StoredSecret`
  and returning the recovered ClientKey.
- `message`: parse and build client-first, server-first, client-final, and
  server-final messages, escape SASL names, and encode GS2 channel binding.
- `kdf` and `Pbkdf2`: Hi(), the SCRAM signature formulas, and a resumable
  PBKDF2-HMAC-SHA256 state machine.
- `StoredSecret`: parse, format, and derive the PostgreSQL
  `SCRAM-SHA-256$...` verifier string.
