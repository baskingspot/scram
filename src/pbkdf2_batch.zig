//! Internal SHA-256 kernels compiled once per CPU level by baskingspot/arch.
//!
//! The C ABI keeps the released arch package's dispatch boundary explicit.
//! Callers own every state buffer that crosses that boundary. This file does
//! not import HmacSha256.zig because direct and variant modules cannot share a
//! file with the public root module.

const std = @import("std");
const crypto = std.crypto;
const Sha256 = crypto.hash.sha2.Sha256;
const mem = std.mem;

const Hash = [Sha256.digest_length]u8;
const Midstate = [8]u32;
const Vec = @Vector(32, u8);

inline fn fromMidstate(state: Midstate) Sha256 {
    return .{
        .s = state,
        .buf = undefined,
        .buf_len = 0,
        .total_len = Sha256.block_length,
    };
}

/// Run `count` PBKDF2 iterations after U_1, updating `previous` and `dk`.
pub fn pbkdf2Batch(
    inner: *const Midstate,
    outer: *const Midstate,
    previous: *Hash,
    dk: *Hash,
    count: u32,
) callconv(.c) void {
    var h: Sha256 = undefined;
    var digest: Hash = undefined;
    defer {
        crypto.secureZero(u8, mem.asBytes(&h));
        crypto.secureZero(u8, &digest);
    }

    var accumulator: Vec = dk.*;
    var i: u32 = 0;
    while (i < count) : (i += 1) {
        h = fromMidstate(inner.*);
        h.update(previous);
        h.final(&digest);
        h = fromMidstate(outer.*);
        h.update(&digest);
        h.final(previous);
        accumulator ^= @as(Vec, previous.*);
    }
    dk.* = accumulator;
}

/// Compute HMAC-SHA256 from prekeyed inner and outer SHA-256 midstates.
pub fn hmacSha256(
    inner: *const Midstate,
    outer: *const Midstate,
    msg: [*]const u8,
    msg_len: usize,
    out: *Hash,
) callconv(.c) void {
    var h: Sha256 = fromMidstate(inner.*);
    var digest: Hash = undefined;
    defer {
        crypto.secureZero(u8, mem.asBytes(&h));
        crypto.secureZero(u8, &digest);
    }
    h.update(msg[0..msg_len]);
    h.final(&digest);
    h = fromMidstate(outer.*);
    h.update(&digest);
    h.final(out);
}
