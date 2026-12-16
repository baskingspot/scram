//! Incremental PBKDF2-HMAC-SHA256 for SCRAM's Hi() function.
//!
//! One 32-byte output block, computed in caller-sized chunks so a slow
//! derivation can yield to an event loop between steps. The password is
//! expanded into keyed HMAC state during `init`; the caller does not need to
//! keep the password slice alive after `init` returns.

const std = @import("std");
const crypto = std.crypto;
const StdHmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const Sha256 = crypto.hash.sha2.Sha256;
const assert = std.debug.assert;
const mem = std.mem;
const testing = std.testing;

const HmacSha256 = @import("HmacSha256.zig");
const Hash = HmacSha256.Mac;
const simd = @import("simd.zig");
const Vec = simd.Vec;

const Pbkdf2 = @This();

// A bounded inner loop lets LLVM schedule the two compressions per iteration
// without spilling the HMAC states; one runtime-bounded loop is about 15%
// slower for the same work.
const batch_max: u32 = 64;

/// XOR accumulator: U_1 ^ U_2 ^ ... ^ U_c.
dk: Hash,
/// Previous PRF output: U_{c-1}.
prev: Hash,
/// Keyed HMAC state for the password.
hmac: HmacSha256,
/// Current iteration count. U_1 was computed by `init`, so this starts at 1.
iteration: u32,
/// Total iterations required.
rounds: u32,

/// Compute U_1 = HMAC(password, salt || INT(1)) and initialize the accumulator.
///
/// Returns `error.InvalidIterations` when `rounds` is zero.
pub fn init(password: []const u8, salt: []const u8, rounds: u32) error{InvalidIterations}!Pbkdf2 {
    if (rounds == 0) return error.InvalidIterations;

    var hmac: HmacSha256 = .init(password);
    defer hmac.clear();
    var first: Hash = undefined;
    const one = mem.toBytes(mem.nativeToBig(u32, 1));
    hmac.mac2(salt, &one, &first);

    return .{
        .dk = first,
        .prev = first,
        .hmac = hmac,
        .iteration = 1,
        .rounds = rounds,
    };
}

/// Perform up to `chunk_size` additional iterations beyond U_1. Returns true
/// when the derivation is complete.
///
/// A `chunk_size` of zero performs no work and reports whether the derivation
/// is already complete.
pub fn step(self: *Pbkdf2, chunk_size: u32) bool {
    var budget = chunk_size;
    while (budget != 0 and self.iteration < self.rounds) {
        const batch = @min(budget, batch_max);
        self.advance(batch);
        budget -= batch;
    }
    return self.iteration >= self.rounds;
}

inline fn advance(self: *Pbkdf2, count: u32) void {
    const target = @min(self.rounds, self.iteration +| count);
    var h: Sha256 = undefined;
    var digest: Hash = undefined;
    defer {
        crypto.secureZero(u8, mem.asBytes(&h));
        crypto.secureZero(u8, &digest);
    }
    var dk: Vec = self.dk;
    while (self.iteration < target) : (self.iteration += 1) {
        h = HmacSha256.sha256FromMidstate(self.hmac.inner);
        h.update(&self.prev);
        h.final(&digest);
        h = HmacSha256.sha256FromMidstate(self.hmac.outer);
        h.update(&digest);
        h.final(&self.prev);
        dk ^= @as(Vec, self.prev);
    }
    self.dk = dk;
}

/// Return true when all iterations are complete.
pub fn done(self: *const Pbkdf2) bool {
    return self.iteration >= self.rounds;
}

/// Return the number of iterations still to perform.
pub fn remaining(self: *const Pbkdf2) u32 {
    return self.rounds -| self.iteration;
}

/// Return the derived salted password. Valid after `step` returns true.
pub fn result(self: *const Pbkdf2) Hash {
    assert(self.done());
    return self.dk;
}

/// Wipe the accumulator, previous output, and keyed HMAC state.
pub fn clear(self: *Pbkdf2) void {
    crypto.secureZero(u8, mem.asBytes(self));
}

test "incremental steps match a single run" {
    const password = "pencil";
    const salt = "salt";

    var one: Pbkdf2 = try .init(password, salt, 4096);
    try testing.expect(one.step(4096));

    var chunks: Pbkdf2 = try .init(password, salt, 4096);
    var steps: u32 = 0;
    while (!chunks.step(17)) steps += 1;
    steps += 1;

    try testing.expectEqualSlices(u8, &one.result(), &chunks.result());
    try testing.expect(steps > 1);
}

test "zero iterations is rejected" {
    try testing.expectError(error.InvalidIterations, Pbkdf2.init("pencil", "salt", 0));
}

test "matches std pbkdf2 across lengths and chunk budgets" {
    const password = "password";
    const salt = "salt";
    const cases = [_]u32{ 1, 2, 17, 4096 };
    for (cases) |rounds| {
        var expected: Hash = undefined;
        try crypto.pwhash.pbkdf2(&expected, password, salt, rounds, StdHmacSha256);

        var single: Pbkdf2 = try .init(password, salt, rounds);
        try testing.expect(single.step(rounds));
        try testing.expectEqualSlices(u8, &expected, &single.result());

        var chunks: Pbkdf2 = try .init(password, salt, rounds);
        while (!chunks.step(7)) {}
        try testing.expectEqualSlices(u8, &expected, &chunks.result());
    }
}

test "matches std pbkdf2 with a long password and salt" {
    const password = "passwordPASSWORDpasswordPASSWORDpasswordPASSWORDpasswordPASSWORDpassword" ++
        "PASSWORDpassword";
    const salt = "saltSALTsaltSALTsaltSALTsaltSALTsaltSALTsaltSALTsaltSALTsaltSALTsalt";
    var expected: Hash = undefined;
    try crypto.pwhash.pbkdf2(&expected, password, salt, 4096, StdHmacSha256);

    var incremental: Pbkdf2 = try .init(password, salt, 4096);
    while (!incremental.step(100)) {}
    try testing.expectEqualSlices(u8, &expected, &incremental.result());
}

test "step budget bounds work and zero is a poll" {
    var kdf: Pbkdf2 = try .init("pencil", "salt", 10);
    try testing.expectEqual(@as(u32, 9), kdf.remaining());
    try testing.expect(!kdf.step(0));
    try testing.expectEqual(@as(u32, 1), kdf.iteration);
    try testing.expectEqual(@as(u32, 9), kdf.remaining());

    try testing.expect(!kdf.step(4));
    try testing.expectEqual(@as(u32, 5), kdf.iteration);
    try testing.expectEqual(@as(u32, 5), kdf.remaining());

    try testing.expect(!kdf.step(4));
    try testing.expectEqual(@as(u32, 1), kdf.remaining());
    try testing.expect(kdf.step(1));
    try testing.expect(kdf.done());
    try testing.expectEqual(@as(u32, 0), kdf.remaining());
    try testing.expect(kdf.step(100));
}
