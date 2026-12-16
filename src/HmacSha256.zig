//! Prekeyed HMAC-SHA256.
//!
//! SCRAM uses one key for many MACs: PBKDF2 runs HMAC once per iteration, and
//! the key never changes. `std.crypto.auth.hmac.sha2.HmacSha256` rebuilds and
//! rehashes the inner and outer key pads on every call, which is half the
//! SHA-256 work in that loop. This type hashes ipad and opad once in `init`;
//! each `mac` then costs two compressions: the inner message and the outer
//! digest.

const std = @import("std");
const crypto = std.crypto;
const StdHmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const Sha256 = crypto.hash.sha2.Sha256;
const assert = std.debug.assert;
const mem = std.mem;
const testing = std.testing;

const simd = @import("simd.zig");
const Vec = simd.Vec;

/// SHA-256 block length in bytes.
pub const block_length = Sha256.block_length;
/// HMAC-SHA256 output length in bytes.
pub const mac_length = Sha256.digest_length;

const HmacSha256 = @This();
/// A MAC result.
pub const Mac = [mac_length]u8;
/// SHA-256 chaining state after absorbing one full 64-byte key-pad block.
/// Plain `[8]u32` (32 bytes, align 4) avoids carrying `Sha256`'s empty 64-byte
/// streaming buffer and 16-byte alignment into caller structs.
pub const Midstate = [8]u32;

/// SHA-256 midstate after the inner key-pad block.
inner: Midstate,
/// SHA-256 midstate after the outer key-pad block.
outer: Midstate,

/// Expand `key` into the inner and outer pad midstates.
pub fn init(key: []const u8) HmacSha256 {
    comptime assert(mac_length <= block_length);
    comptime assert(block_length % 32 == 0);

    var pad: [block_length]u8 = @splat(0);
    defer crypto.secureZero(u8, &pad);
    if (key.len > block_length) {
        Sha256.hash(key, pad[0..mac_length], .{});
    } else {
        @memcpy(pad[0..key.len], key);
    }

    xorPad(&pad, 0x36);
    var h: Sha256 = .init(.{});
    defer crypto.secureZero(u8, mem.asBytes(&h));
    h.update(&pad);
    assert(h.buf_len == 0);
    assert(h.total_len == block_length);
    const inner = h.s;

    xorPad(&pad, 0x36 ^ 0x5c);
    h = .init(.{});
    h.update(&pad);
    assert(h.buf_len == 0);
    assert(h.total_len == block_length);
    const outer = h.s;

    return .{ .inner = inner, .outer = outer };
}

inline fn xorPad(pad: *[block_length]u8, mask: u8) void {
    const vmask: Vec = @splat(mask);
    inline for (0..block_length / 32) |i| {
        const chunk = pad[i * 32 ..][0..32];
        chunk.* = @as(Vec, chunk.*) ^ vmask;
    }
}

/// Reconstruct a `Sha256` streaming context positioned right after one 64-byte
/// key-pad block.
pub inline fn sha256FromMidstate(state: Midstate) Sha256 {
    return .{
        .s = state,
        .buf = undefined,
        .buf_len = 0,
        .total_len = block_length,
    };
}

/// Compute HMAC-SHA256 over `msg` into `out`.
pub fn mac(self: *const HmacSha256, msg: []const u8, out: *Mac) void {
    var inner = sha256FromMidstate(self.inner);
    inner.update(msg);
    self.finish(&inner, out);
}

/// Compute HMAC-SHA256 over the concatenation of two slices.
///
/// PBKDF2's first iteration is HMAC(password, salt || INT(1)); this avoids a
/// temporary salt-plus-counter buffer.
pub fn mac2(self: *const HmacSha256, a: []const u8, b: []const u8, out: *Mac) void {
    var inner = sha256FromMidstate(self.inner);
    inner.update(a);
    inner.update(b);
    self.finish(&inner, out);
}

/// Compute HMAC-SHA256 over the concatenation of `parts`.
pub fn macSlices(self: *const HmacSha256, parts: []const []const u8, out: *Mac) void {
    var inner = sha256FromMidstate(self.inner);
    for (parts) |part| inner.update(part);
    self.finish(&inner, out);
}

/// One-shot HMAC-SHA256.
pub fn create(out: *Mac, msg: []const u8, key: []const u8) void {
    var hmac: HmacSha256 = .init(key);
    hmac.mac(msg, out);
    hmac.clear();
}

/// One-shot HMAC-SHA256 over the concatenation of `parts`.
pub fn createSlices(out: *Mac, parts: []const []const u8, key: []const u8) void {
    var hmac: HmacSha256 = .init(key);
    hmac.macSlices(parts, out);
    hmac.clear();
}

/// Wipe the inner and outer pad states.
pub fn clear(self: *HmacSha256) void {
    crypto.secureZero(u8, mem.asBytes(self));
}

fn finish(self: *const HmacSha256, inner: *Sha256, out: *Mac) void {
    defer crypto.secureZero(u8, mem.asBytes(inner));
    var digest: Mac = undefined;
    defer crypto.secureZero(u8, &digest);
    inner.final(&digest);
    var outer = sha256FromMidstate(self.outer);
    defer crypto.secureZero(u8, mem.asBytes(&outer));
    outer.update(&digest);
    outer.final(out);
}

test "matches std HMAC-SHA256 across key lengths and message sizes" {
    const key64: [64]u8 = @splat('x');
    const key65: [65]u8 = @splat('y');
    const key200: [200]u8 = @splat('z');
    const msg200: [200]u8 = @splat('m');
    const key_cases = [_][]const u8{ "", "key", &key64, &key65, &key200 };
    const msg_cases = [_][]const u8{
        "",
        "abc",
        "The quick brown fox jumps over the lazy dog",
        &msg200,
    };
    for (key_cases) |key| {
        for (msg_cases) |msg| {
            var expected: Mac = undefined;
            StdHmacSha256.create(&expected, msg, key);
            var got: Mac = undefined;
            HmacSha256.create(&got, msg, key);
            try testing.expectEqualSlices(u8, &expected, &got);
        }
    }
}

test "mac2 splits its message without changing the result" {
    const key = "pencil";
    const a = "salt";
    const b = "tail";
    var expected: Mac = undefined;
    StdHmacSha256.create(&expected, a ++ b, key);
    var hmac: HmacSha256 = .init(key);
    defer hmac.clear();
    var got: Mac = undefined;
    hmac.mac2(a, b, &got);
    try testing.expectEqualSlices(u8, &expected, &got);
}

test "createSlices matches one-shot HMAC over the joined message" {
    const key = "pencil";
    const parts = [_][]const u8{ "n=user,r=c", ",", "r=cs,s=c2FsdA==,i=4096", ",", "c=biws,r=cs" };
    var expected: Mac = undefined;
    StdHmacSha256.create(&expected, "n=user,r=c,r=cs,s=c2FsdA==,i=4096,c=biws,r=cs", key);
    var got: Mac = undefined;
    HmacSha256.createSlices(&got, &parts, key);
    try testing.expectEqualSlices(u8, &expected, &got);
}
