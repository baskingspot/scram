//! Internal SHA-256 kernels compiled once per CPU level by baskingspot/arch.
//!
//! The C ABI keeps the released arch package's dispatch boundary explicit.
//! Callers own every state buffer that crosses that boundary. This file does
//! not import HmacSha256.zig because direct and variant modules cannot share a
//! file with the public root module.

const std = @import("std");
const crypto = std.crypto;
const Sha256 = crypto.hash.sha2.Sha256;
const block_length = Sha256.block_length;
const mac_length = Sha256.digest_length;
const assert = std.debug.assert;
const mem = std.mem;

const Hash = [mac_length]u8;
const Midstate = [8]u32;
const Vec = @Vector(32, u8);

// A bounded inner loop lets LLVM schedule the two compressions per iteration
// without spilling the HMAC states.
const batch_max: u32 = 64;

const Keyed = struct {
    inner: Midstate,
    outer: Midstate,
};

inline fn fromMidstate(state: Midstate) Sha256 {
    return .{
        .s = state,
        .buf = undefined,
        .buf_len = 0,
        .total_len = block_length,
    };
}

fn initMidstates(key: []const u8) Keyed {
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
    return .{ .inner = inner, .outer = h.s };
}

inline fn xorPad(pad: *[block_length]u8, mask: u8) void {
    const vmask: Vec = @splat(mask);
    inline for (0..block_length / 32) |i| {
        const chunk = pad[i * 32 ..][0..32];
        chunk.* = @as(Vec, chunk.*) ^ vmask;
    }
}

/// Run `count` PBKDF2 iterations after U_1, updating `previous` and `dk`.
/// The caller supplies non-aliasing state buffers.
pub fn pbkdf2Batch(
    inner: *const Midstate,
    outer: *const Midstate,
    previous: *Hash,
    dk: *Hash,
    count: u32,
) callconv(.c) void {
    const inner_state = inner.*;
    const outer_state = outer.*;
    var prev = previous.*;
    var h: Sha256 = undefined;
    var digest: Hash = undefined;
    defer {
        crypto.secureZero(u8, &prev);
        crypto.secureZero(u8, mem.asBytes(&h));
        crypto.secureZero(u8, &digest);
    }

    var accumulator: Vec = dk.*;
    var remaining = count;
    while (remaining != 0) {
        const batch = @min(remaining, batch_max);
        var i: u32 = 0;
        // Inline finalization so padding does not become two calls per iteration.
        while (i < batch) : (i += 1) {
            h = fromMidstate(inner_state);
            @call(.always_inline, Sha256.update, .{ &h, &prev });
            @call(.always_inline, Sha256.final, .{ &h, &digest });
            h = fromMidstate(outer_state);
            @call(.always_inline, Sha256.update, .{ &h, &digest });
            @call(.always_inline, Sha256.final, .{ &h, &prev });
            accumulator ^= @as(Vec, prev);
        }
        remaining -= batch;
    }
    previous.* = prev;
    dk.* = accumulator;
}

/// Compute one-shot HMAC-SHA256 over `msg` with `key`.
pub fn hmacSha256(
    key: [*]const u8,
    key_len: usize,
    msg: [*]const u8,
    msg_len: usize,
    out: *Hash,
) callconv(.c) void {
    var keyed = initMidstates(key[0..key_len]);
    var h: Sha256 = fromMidstate(keyed.inner);
    var digest: Hash = undefined;
    defer {
        crypto.secureZero(u8, mem.asBytes(&keyed));
        crypto.secureZero(u8, mem.asBytes(&h));
        crypto.secureZero(u8, &digest);
    }
    h.update(msg[0..msg_len]);
    h.final(&digest);
    h = fromMidstate(keyed.outer);
    h.update(&digest);
    h.final(out);
}
