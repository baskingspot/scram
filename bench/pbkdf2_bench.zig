//! Hi() and the incremental PBKDF2 state machine. The iteration count is the
//! RFC 7677 vector's 4096, which is also PostgreSQL's default.
//!
//! These are regression detectors, not claims about a second implementation:
//! the work is two SHA-256 compressions per iteration through std.crypto.

const std = @import("std");

const scram = @import("scram");
const testingx = @import("testingx");

const rounds: u32 = 4096;

const salt = [_]u8{
    0x5b, 0x6d, 0x99, 0x68, 0x9d, 0x12, 0x35, 0x8e,
    0xec, 0xa0, 0x4b, 0x14, 0x12, 0x36, 0xfa, 0x81,
};

const long_password = "passwordPASSWORDpasswordPASSWORDpasswordPASSWORDpassword" ++
    "PASSWORDpasswordPASSWORDpasswordPASSWORDpasswordPASSWORDpasswordPASSWORD" ++
    "passwordPASSWORDpasswordPASSWORDpassword";

pub fn benchmarkHi(b: *testingx.B) !void {
    var sink: u64 = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        const salted = try scram.kdf.hi(b.blackBox("pencil"), b.blackBox(&salt), rounds);
        sink ^= std.mem.readInt(u64, salted[0..8], .little);
    }
}

pub fn benchmarkHiLongPassword(b: *testingx.B) !void {
    var sink: u64 = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        const salted = try scram.kdf.hi(
            b.blackBox(long_password),
            b.blackBox(&salt),
            rounds,
        );
        sink ^= std.mem.readInt(u64, salted[0..8], .little);
    }
}

pub fn benchmarkPbkdf2Chunk64(b: *testingx.B) !void {
    var sink: u64 = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        var kdf: scram.Pbkdf2 = try .init(
            b.blackBox("pencil"),
            b.blackBox(&salt),
            rounds,
        );
        while (!kdf.step(64)) {}
        const salted = kdf.result();
        sink ^= std.mem.readInt(u64, salted[0..8], .little);
        kdf.clear();
    }
}

pub fn benchmarkKeysFromSaltedPassword(b: *testingx.B) !void {
    var sink: u64 = 0;
    defer b.keepAlive(sink);
    const salted_password: [32]u8 = @splat(0x5a);
    while (try b.loop()) {
        const keys = scram.kdf.keysFromSaltedPassword(b.blackBox(&salted_password));
        sink ^= std.mem.readInt(u64, keys.server_key[0..8], .little);
    }
}
