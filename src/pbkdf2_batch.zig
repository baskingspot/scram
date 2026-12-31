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
const builtin = @import("builtin");

const Hash = [mac_length]u8;
const Midstate = [8]u32;
const Vec = @Vector(32, u8);
const V4u32 = @Vector(4, u32);

// A bounded inner loop lets LLVM schedule the two compressions per iteration
// without spilling the HMAC states.
const batch_max: u32 = 64;

const Keyed = struct {
    inner: Midstate,
    outer: Midstate,
};

const sha256_k = [64]u32{
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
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

/// One SHA-256 compression of a 32-byte digest with fixed 96-byte HMAC padding
/// (`msg || 0x80 || 0x00*23 || 0x0000000000000300`), operating on host-endian
/// words directly in SIMD registers. Keeps the variant object free of stack
/// spills on AArch64 baseline+sha2 builds.
inline fn compressHmac32Aarch64(
    init_lo: V4u32,
    init_hi: V4u32,
    m0: V4u32,
    m1: V4u32,
) struct { V4u32, V4u32 } {
    var x = init_lo;
    var y = init_hi;
    var s: [16]V4u32 = undefined;
    s[0] = m0;
    s[1] = m1;
    s[2] = .{ 0x80000000, 0, 0, 0 };
    s[3] = .{ 0, 0, 0, 0x00000300 };

    inline for (0..16) |k| {
        if (k > 3) {
            s[k] = asm (
                \\sha256su0.4s %[w0_3], %[w4_7]
                \\sha256su1.4s %[w0_3], %[w8_11], %[w12_15]
                : [w0_3] "=&w" (-> V4u32),
                : [_] "0" (s[k - 4]),
                  [w4_7] "w" (s[k - 3]),
                  [w8_11] "w" (s[k - 2]),
                  [w12_15] "w" (s[k - 1]),
            );
        }
        const w: V4u32 = s[k] +% @as(V4u32, sha256_k[4 * k ..][0..4].*);
        asm volatile (
            \\mov.4s v0, %[x]
            \\sha256h.4s %[x], %[y], %[w]
            \\sha256h2.4s %[y], v0, %[w]
            : [x] "=w" (x),
              [y] "=w" (y),
            : [_] "0" (x),
              [_] "1" (y),
              [w] "w" (w),
            : .{ .v0 = true });
    }
    return .{ x +% init_lo, y +% init_hi };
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
    if (comptime builtin.cpu.arch == .aarch64 and builtin.zig_backend != .stage2_c and
        builtin.cpu.has(.aarch64, .sha2))
    {
        const in_lo: V4u32 = inner[0..4].*;
        const in_hi: V4u32 = inner[4..8].*;
        const out_lo: V4u32 = outer[0..4].*;
        const out_hi: V4u32 = outer[4..8].*;

        var p0: V4u32 = .{
            mem.readInt(u32, previous[0..4], .big),
            mem.readInt(u32, previous[4..8], .big),
            mem.readInt(u32, previous[8..12], .big),
            mem.readInt(u32, previous[12..16], .big),
        };
        var p1: V4u32 = .{
            mem.readInt(u32, previous[16..20], .big),
            mem.readInt(u32, previous[20..24], .big),
            mem.readInt(u32, previous[24..28], .big),
            mem.readInt(u32, previous[28..32], .big),
        };
        var acc0: V4u32 = .{
            mem.readInt(u32, dk[0..4], .big),
            mem.readInt(u32, dk[4..8], .big),
            mem.readInt(u32, dk[8..12], .big),
            mem.readInt(u32, dk[12..16], .big),
        };
        var acc1: V4u32 = .{
            mem.readInt(u32, dk[16..20], .big),
            mem.readInt(u32, dk[20..24], .big),
            mem.readInt(u32, dk[24..28], .big),
            mem.readInt(u32, dk[28..32], .big),
        };

        var i: u32 = 0;
        while (i < count) : (i += 1) {
            const d = compressHmac32Aarch64(in_lo, in_hi, p0, p1);
            const u = compressHmac32Aarch64(out_lo, out_hi, d[0], d[1]);
            p0 = u[0];
            p1 = u[1];
            acc0 ^= p0;
            acc1 ^= p1;
        }
        inline for (0..4) |j| {
            mem.writeInt(u32, previous[j * 4 ..][0..4], p0[j], .big);
            mem.writeInt(u32, previous[16 + j * 4 ..][0..4], p1[j], .big);
            mem.writeInt(u32, dk[j * 4 ..][0..4], acc0[j], .big);
            mem.writeInt(u32, dk[16 + j * 4 ..][0..4], acc1[j], .big);
        }
        return;
    }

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
    defer crypto.secureZero(u8, mem.asBytes(&keyed));

    var h = fromMidstate(keyed.inner);
    defer crypto.secureZero(u8, mem.asBytes(&h));
    h.update(msg[0..msg_len]);
    var inner_digest: Hash = undefined;
    defer crypto.secureZero(u8, &inner_digest);
    h.final(&inner_digest);

    h = fromMidstate(keyed.outer);
    h.update(&inner_digest);
    h.final(out);
}
