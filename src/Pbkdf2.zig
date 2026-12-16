//! Incremental PBKDF2-HMAC-SHA256 for SCRAM's Hi() function.
//!
//! One 32-byte output block, computed in caller-sized chunks so a slow
//! derivation can yield to an event loop between steps.

const std = @import("std");
const crypto = std.crypto;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const Sha256 = crypto.hash.sha2.Sha256;
const mem = std.mem;
const testing = std.testing;

const Pbkdf2 = @This();
const Hash = [Sha256.digest_length]u8;
const VectorHash = @Vector(32, u8);

/// XOR accumulator: U_1 ^ U_2 ^ ... ^ U_c.
dk: Hash,
/// Previous PRF output: U_{c-1}.
prev: Hash,
/// HMAC key. Borrowed, so the caller must keep the password alive until
/// `step` returns true.
password: []const u8,
/// Current iteration count.
iteration: u32,
/// Total iterations required.
rounds: u32,

/// Compute U_1 = HMAC(password, salt || INT(1)) and initialize the accumulator.
///
/// Returns `error.InvalidIterations` when `rounds` is zero.
pub fn init(password: []const u8, salt: []const u8, rounds: u32) error{InvalidIterations}!Pbkdf2 {
    if (rounds == 0) return error.InvalidIterations;

    var ctx = HmacSha256.init(password);
    ctx.update(salt);
    const one = mem.toBytes(mem.nativeToBig(u32, 1));
    ctx.update(&one);
    var first: Hash = undefined;
    ctx.final(&first);

    return .{
        .dk = first,
        .prev = first,
        .password = password,
        .iteration = 1,
        .rounds = rounds,
    };
}

/// Perform up to `chunk_size` iterations. Returns true when the derivation is
/// complete.
pub fn step(self: *Pbkdf2, chunk_size: u32) bool {
    const target = @min(self.rounds, self.iteration +| chunk_size);
    while (self.iteration < target) : (self.iteration += 1) {
        var next: Hash = undefined;
        HmacSha256.create(&next, &self.prev, self.password);
        self.prev = next;

        const dk_vec: VectorHash = self.dk;
        const next_vec: VectorHash = next;
        self.dk = dk_vec ^ next_vec;
    }
    return self.iteration >= self.rounds;
}

/// Return the derived salted password. Valid after `step` returns true.
pub fn result(self: *const Pbkdf2) Hash {
    return self.dk;
}

/// Wipe the accumulator, the previous output, and the borrowed password
/// reference.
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
