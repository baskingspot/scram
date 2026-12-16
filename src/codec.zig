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

/// Parse a positive base-10 iteration count with no leading zeros or signs.
pub fn parseIterations(value: []const u8) error{InvalidFormat}!u32 {
    const iterations = fmt.atoiWith(u32, value, .{ .leading_zeros = .reject }) catch
        return error.InvalidFormat;
    if (iterations == 0) return error.InvalidFormat;
    return iterations;
}

/// Append a decimal `u32` iteration count to `w`.
pub fn appendIterations(w: *buffer.Slice(u8), iterations: u32) error{NoSpaceLeft}!void {
    var iter_buf: [10]u8 = undefined;
    const iter_str = mem.print(&iter_buf, "{d}", .{iterations}) catch unreachable;
    try w.appendSlice(iter_str);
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

    w.clear();
    try appendIterations(&w, 4096);
    try testing.expectEqualStrings("4096", w.constSlice());
    try testing.expectEqual(@as(u32, 4096), try parseIterations(w.constSlice()));
    try testing.expectError(error.InvalidFormat, parseIterations("0"));
    try testing.expectError(error.InvalidFormat, parseIterations("04096"));
}
