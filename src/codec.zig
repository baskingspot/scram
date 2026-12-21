//! Shared SCRAM wire-encoding helpers: base64 and positive iteration counts.

const std = @import("std");
const mem = std.mem;
const testing = std.testing;

const stdx = @import("stdx");
const base64 = stdx.base64.standard;
const buffer = stdx.buffer;
const fmt = stdx.fmt;

const kdf = @import("kdf.zig");
const Hash = kdf.Hash;

/// Append standard base64 of `bytes` to `w`.
pub fn appendBase64(w: *buffer.Slice(u8), bytes: []const u8) error{NoSpaceLeft}!void {
    const encoded_len = base64.encodedLen(bytes.len);
    if (encoded_len > w.remainingCapacity()) return error.NoSpaceLeft;
    const encoded = base64.encode(w.unusedCapacitySlice(), bytes);
    w.resizeUnchecked(w.len + encoded.len);
}

/// Decode a canonical base64 string into an exact 32-byte SHA-256 `Hash`.
pub fn decodeHash(encoded: []const u8) error{InvalidFormat}!Hash {
    if (encoded.len != base64.encodedLen(kdf.hash_length)) return error.InvalidFormat;
    var out: Hash = undefined;
    const decoded = base64.decode(&out, encoded) catch return error.InvalidFormat;
    if (decoded.len != kdf.hash_length) return error.InvalidFormat;
    return out;
}

/// Decode a non-empty canonical base64 salt into `out`, returning the slice
/// written.
pub fn decodeSalt(out: []u8, encoded: []const u8) error{ InvalidFormat, NoSpaceLeft }![]u8 {
    if (encoded.len == 0) return error.InvalidFormat;
    const decoded = base64.decode(out, encoded) catch |err| return switch (err) {
        error.NoSpaceLeft => error.NoSpaceLeft,
        error.InvalidCharacter, error.InvalidPadding => error.InvalidFormat,
    };
    if (decoded.len == 0) return error.InvalidFormat;
    return decoded;
}

fn literalInt(comptime text: []const u8) @Int(.unsigned, text.len * 8) {
    const bytes: [text.len]u8 = text[0..text.len].*;
    return @bitCast(bytes);
}

/// Parse a positive base-10 iteration count with no leading zeros or signs.
///
/// Common SCRAM iteration counts avoid the general SWAR parser.
pub fn parseIterations(value: []const u8) error{InvalidFormat}!u32 {
    switch (value.len) {
        4 => if (@as(u32, @bitCast(value[0..4].*)) == literalInt("4096")) {
            return 4096;
        },
        5 => {
            const bits: u40 = @bitCast(value[0..5].*);
            if (bits == literalInt("10000")) return 10000;
            if (bits == literalInt("15000")) return 15000;
        },
        6 => {
            const bits: u48 = @bitCast(value[0..6].*);
            if (bits == literalInt("32768")) return 32768;
            if (bits == literalInt("65536")) return 65536;
        },
        7 => if (@as(u56, @bitCast(value[0..7].*)) == literalInt("100000")) {
            return 100000;
        },
        8 => if (@as(u64, @bitCast(value[0..8].*)) == literalInt("1000000")) {
            return 1000000;
        },
        else => {},
    }
    const iterations = fmt.atoiWith(u32, value, .{ .leading_zeros = .reject }) catch
        return error.InvalidFormat;
    if (iterations == 0) return error.InvalidFormat;
    return iterations;
}

/// Append a decimal `u32` iteration count to `w`.
///
/// Common SCRAM iteration counts use a literal, and other values format
/// straight into the unused capacity.
pub fn appendIterations(w: *buffer.Slice(u8), iterations: u32) error{NoSpaceLeft}!void {
    switch (iterations) {
        4096 => return w.appendSlice("4096"),
        10000 => return w.appendSlice("10000"),
        15000 => return w.appendSlice("15000"),
        32768 => return w.appendSlice("32768"),
        65536 => return w.appendSlice("65536"),
        100000 => return w.appendSlice("100000"),
        1000000 => return w.appendSlice("1000000"),
        else => {},
    }
    const written = mem.print(w.unusedCapacitySlice(), "{d}", .{iterations}) catch
        return error.NoSpaceLeft;
    w.resizeUnchecked(w.len + written.len);
}

test "base64 and iteration helpers round-trip and reject bad inputs" {
    var buf: [64]u8 = undefined;
    var w: buffer.Slice(u8) = .init(&buf);
    const raw: Hash = @splat(0x5a);
    try appendBase64(&w, &raw);
    const decoded = try decodeHash(w.constSlice());
    try testing.expectEqualSlices(u8, &raw, &decoded);
    try testing.expectError(error.InvalidFormat, decodeHash(""));
    try testing.expectError(error.InvalidFormat, decodeHash("AAAA"));

    var salt_buf: [16]u8 = undefined;
    try testing.expectEqualStrings("salt", try decodeSalt(&salt_buf, "c2FsdA=="));
    try testing.expectError(error.InvalidFormat, decodeSalt(&salt_buf, ""));
    var tiny: [2]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, decodeSalt(&tiny, "c2FsdA=="));

    const common = [_]struct { value: u32, text: []const u8 }{
        .{ .value = 4096, .text = "4096" },
        .{ .value = 10000, .text = "10000" },
        .{ .value = 15000, .text = "15000" },
        .{ .value = 32768, .text = "32768" },
        .{ .value = 65536, .text = "65536" },
        .{ .value = 100000, .text = "100000" },
        .{ .value = 1000000, .text = "1000000" },
    };
    for (common) |entry| {
        w.clear();
        try appendIterations(&w, entry.value);
        try testing.expectEqualStrings(entry.text, w.constSlice());
        try testing.expectEqual(entry.value, try parseIterations(entry.text));
    }
    w.clear();
    try w.appendSlice("i=");
    try appendIterations(&w, 12345);
    try testing.expectEqualStrings("i=12345", w.constSlice());
    w.clear();
    try appendIterations(&w, 4294967295);
    try testing.expectEqualStrings("4294967295", w.constSlice());
    try testing.expectEqual(@as(u32, 4294967295), try parseIterations(w.constSlice()));
    var tiny_iter: [3]u8 = undefined;
    var tw: buffer.Slice(u8) = .init(&tiny_iter);
    try testing.expectError(error.NoSpaceLeft, appendIterations(&tw, 4096));
    try testing.expectError(error.NoSpaceLeft, appendIterations(&tw, 4294967295));
    try testing.expectEqual(@as(usize, 0), tw.len);
    try testing.expectError(error.InvalidFormat, parseIterations("0"));
    try testing.expectError(error.InvalidFormat, parseIterations("04096"));
    try testing.expectEqual(@as(u32, 40960), try parseIterations("40960"));
    try testing.expectEqual(@as(u32, 10000000), try parseIterations("10000000"));
    try testing.expectError(error.InvalidFormat, parseIterations("4294967296"));
}
