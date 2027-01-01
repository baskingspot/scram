//! Hi() and the incremental PBKDF2 state machine. The iteration count is the
//! RFC 7677 vector's 4096, which is also PostgreSQL's default.
//!
//! These are regression detectors, not claims about a second implementation:
//! the work is two SHA-256 compressions per iteration through std.crypto.

const std = @import("std");
const mem = std.mem;

const scram = @import("scram");
const testingx = @import("testingx");

const vectors = @import("vectors.zig");

const long_password = "passwordPASSWORDpasswordPASSWORDpasswordPASSWORDpassword" ++
    "PASSWORDpasswordPASSWORDpasswordPASSWORDpasswordPASSWORDpasswordPASSWORD" ++
    "passwordPASSWORDpasswordPASSWORDpassword";

pub fn benchmarkHi(b: *testingx.B) !void {
    var sink: u64 = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        const salted = try scram.kdf.hi(
            b.blackBox(vectors.password),
            b.blackBox(&vectors.salt),
            vectors.rounds,
        );
        sink ^= mem.readInt(u64, salted[0..8], .little);
    }
}

pub fn benchmarkHiLongPassword(b: *testingx.B) !void {
    var sink: u64 = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        const salted = try scram.kdf.hi(
            b.blackBox(long_password),
            b.blackBox(&vectors.salt),
            vectors.rounds,
        );
        sink ^= mem.readInt(u64, salted[0..8], .little);
    }
}

pub fn benchmarkPbkdf2Chunk64(b: *testingx.B) !void {
    var sink: u64 = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        var kdf: scram.Pbkdf2 = try .init(
            b.blackBox(vectors.password),
            b.blackBox(&vectors.salt),
            vectors.rounds,
        );
        while (!kdf.step(64)) {}
        const salted = kdf.result();
        sink ^= mem.readInt(u64, salted[0..8], .little);
        kdf.clear();
    }
}

pub fn benchmarkHmacSha256(b: *testingx.B) !void {
    var sink: u64 = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        const mac = scram.kdf.hmacSha256(
            b.blackBox(vectors.password),
            b.blackBox(vectors.client_first),
        );
        sink ^= mem.readInt(u64, mac[0..8], .little);
    }
}

pub fn benchmarkKeysFromSaltedPassword(b: *testingx.B) !void {
    var sink: u64 = 0;
    defer b.keepAlive(sink);
    const salted_password: [32]u8 = @splat(0x5a);
    while (try b.loop()) {
        const keys = scram.kdf.keysFromSaltedPassword(b.blackBox(&salted_password));
        sink ^= mem.readInt(u64, keys.server_key[0..8], .little);
    }
}
