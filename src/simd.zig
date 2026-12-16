//! SIMD vector type and branchless text validation primitives for SCRAM.
//!
//! One `@Vector(32, u8)` definition is shared across the crate (`kdf`,
//! `Pbkdf2`, and the message validators). All scanners share `firstMatch`,
//! which steps 32 bytes at a time, then one 16-byte tail for short fields
//! (20-byte nonces and channel-binding names), and finishes with a scalar tail.

const std = @import("std");
const mem = std.mem;
const testing = std.testing;

const stdx = @import("stdx");
const utf8 = stdx.utf8;

/// The 32-byte SIMD vector width reused across hashing, XOR, and text scans.
pub const Vec = @Vector(32, u8);
const HalfVec = @Vector(16, u8);

/// Validate UTF-8, skipping pure-ASCII prefixes before entering the UTF-8 DFA
/// at the first non-ASCII chunk.
pub fn validUtf8(bytes: []const u8) bool {
    const pos = firstMatch(bytes, hasHighBit, isNonAsciiByte);
    return pos == bytes.len or utf8.validate(bytes[pos..]);
}

/// True when `bytes` is non-empty printable ASCII (`0x21..0x7e`) with no comma.
pub fn isPrintableNonEmpty(bytes: []const u8) bool {
    return bytes.len != 0 and firstMatch(bytes, hasNonPrintable, isNonPrintableByte) == bytes.len;
}

/// True when `bytes` is a non-empty GS2 channel-binding type name
/// (`ALPHA / DIGIT / '.' / '-'`).
pub fn isCbName(bytes: []const u8) bool {
    return bytes.len != 0 and firstMatch(bytes, hasNonCbName, isNonCbNameByte) == bytes.len;
}

/// True when `bytes` is a non-empty RFC 5802 `value` (valid UTF-8 with no NUL
/// and no comma).
pub fn isValue(bytes: []const u8) bool {
    if (bytes.len == 0) return false;
    const pos = firstMatch(bytes, hasValueSlowTrigger, isValueSlowByte);
    return pos == bytes.len or isValueSlow(bytes[pos..]);
}

/// Length of the leading prefix of `bytes` proven to be pure ASCII without
/// NUL, comma, or `=`. Always `<= bytes.len`; may stop at the start of the
/// vector chunk containing the first special or non-ASCII byte.
pub fn scanPlainAscii(bytes: []const u8) usize {
    return firstMatch(bytes, hasSaslSpecialOrNonAscii, isSaslSpecialOrNonAsciiByte);
}

/// Validate a SASL name (`n=` or `a=`) in one pass for the common ASCII case.
/// Preserves UTF-8 error precedence (`InvalidUsernameEncoding` before
/// `InvalidFormat`).
pub fn validateSaslName(
    bytes: []const u8,
    allow_empty: bool,
) error{ InvalidFormat, InvalidUsernameEncoding }!void {
    if (bytes.len == 0) {
        return if (allow_empty) {} else error.InvalidFormat;
    }
    const prefix = scanPlainAscii(bytes);
    if (prefix == bytes.len) return;
    return validateSaslNameTail(bytes[prefix..]);
}

/// Slow-path validation for the tail of a SASL name starting at or before the
/// first special or non-ASCII byte.
pub fn validateSaslNameTail(
    tail: []const u8,
) error{ InvalidFormat, InvalidUsernameEncoding }!void {
    if (!utf8.validate(tail)) return error.InvalidUsernameEncoding;
    var i: usize = 0;
    while (i < tail.len) {
        const c = tail[i];
        if (c == 0 or c == ',') return error.InvalidFormat;
        if (c == '=') {
            if (i + 2 >= tail.len) return error.InvalidFormat;
            const pair = tail[i + 1 ..][0..2];
            if (!mem.eql(u8, pair, "2C") and !mem.eql(u8, pair, "3D")) {
                return error.InvalidFormat;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
}

fn isValueSlow(tail: []const u8) bool {
    return utf8.validate(tail) and firstMatch(tail, hasNulOrComma, isNulOrCommaByte) == tail.len;
}

/// Return `bytes.len` when every byte passes, or the start offset of the first
/// vector chunk (or scalar byte) that tripped the predicate.
inline fn firstMatch(
    bytes: []const u8,
    comptime chunkBad: anytype,
    comptime byteBad: anytype,
) usize {
    var i: usize = 0;
    while (i + 32 <= bytes.len) : (i += 32) {
        if (chunkBad(Vec, bytes[i..][0..32].*)) return i;
    }
    if (i + 16 <= bytes.len) {
        if (chunkBad(HalfVec, bytes[i..][0..16].*)) return i;
        i += 16;
    }
    while (i < bytes.len) : (i += 1) {
        if (byteBad(bytes[i])) return i;
    }
    return bytes.len;
}

inline fn hasHighBit(comptime V: type, chunk: V) bool {
    return (@reduce(.Or, chunk) & 0x80) != 0;
}

inline fn isNonAsciiByte(c: u8) bool {
    return (c & 0x80) != 0;
}

inline fn hasNonPrintable(comptime V: type, chunk: V) bool {
    const lo: V = @splat(0x21);
    const span: V = @splat(0x7e - 0x21);
    const comma: V = @splat(',');
    const bad = ((chunk -% lo) > span) | (chunk == comma);
    return @reduce(.Or, bad);
}

inline fn isNonPrintableByte(c: u8) bool {
    return (c -% 0x21) > (0x7e - 0x21) or c == ',';
}

inline fn hasNonCbName(comptime V: type, chunk: V) bool {
    const lower = chunk | @as(V, @splat(0x20));
    const is_alpha = (lower -% @as(V, @splat('a'))) <= @as(V, @splat('z' - 'a'));
    const is_digit = (chunk -% @as(V, @splat('0'))) <= @as(V, @splat('9' - '0'));
    const is_punct = (chunk == @as(V, @splat('.'))) | (chunk == @as(V, @splat('-')));
    return !@reduce(.And, is_alpha | is_digit | is_punct);
}

inline fn isNonCbNameByte(c: u8) bool {
    const lower = c | 0x20;
    return !((lower -% 'a') <= ('z' - 'a') or (c -% '0') <= 9 or c == '.' or c == '-');
}

inline fn hasValueSlowTrigger(comptime V: type, chunk: V) bool {
    const zero: V = @splat(0);
    const comma: V = @splat(',');
    const high: V = @splat(0x80);
    const bad = (chunk == zero) | (chunk == comma) | ((chunk & high) != zero);
    return @reduce(.Or, bad);
}

inline fn isValueSlowByte(c: u8) bool {
    return c == 0 or c == ',' or c >= 0x80;
}

inline fn hasSaslSpecialOrNonAscii(comptime V: type, chunk: V) bool {
    const zero: V = @splat(0);
    const comma: V = @splat(',');
    const eq: V = @splat('=');
    const high: V = @splat(0x80);
    const bad = (chunk == zero) | (chunk == comma) | (chunk == eq) | ((chunk & high) != zero);
    return @reduce(.Or, bad);
}

inline fn isSaslSpecialOrNonAsciiByte(c: u8) bool {
    return c == 0 or c == ',' or c == '=' or c >= 0x80;
}

inline fn hasNulOrComma(comptime V: type, chunk: V) bool {
    const zero: V = @splat(0);
    const comma: V = @splat(',');
    return @reduce(.Or, (chunk == zero) | (chunk == comma));
}

inline fn isNulOrCommaByte(c: u8) bool {
    return c == 0 or c == ',';
}

test "isPrintableNonEmpty matches scalar definition across every byte and length" {
    for (0..256) |byte_usize| {
        const b: u8 = @intCast(byte_usize);
        const expected = (b >= 0x21 and b <= 0x2b) or (b >= 0x2d and b <= 0x7e);
        // Scalar tail, 16-byte chunk, and 32-byte chunk.
        try testing.expectEqual(expected, isPrintableNonEmpty(&.{b}));
        var buf16: [16]u8 = @splat('a');
        buf16[15] = b;
        try testing.expectEqual(expected, isPrintableNonEmpty(&buf16));
        var buf33: [33]u8 = @splat('a');
        buf33[31] = b;
        try testing.expectEqual(expected, isPrintableNonEmpty(&buf33));
    }
    try testing.expect(!isPrintableNonEmpty(""));
}

test "isCbName matches scalar definition across every byte and length" {
    for (0..256) |byte_usize| {
        const b: u8 = @intCast(byte_usize);
        const expected = (b >= 'A' and b <= 'Z') or (b >= 'a' and b <= 'z') or
            (b >= '0' and b <= '9') or b == '.' or b == '-';
        try testing.expectEqual(expected, isCbName(&.{b}));
        var buf16: [16]u8 = @splat('a');
        buf16[15] = b;
        try testing.expectEqual(expected, isCbName(&buf16));
        var buf33: [33]u8 = @splat('a');
        buf33[31] = b;
        try testing.expectEqual(expected, isCbName(&buf33));
    }
    try testing.expect(!isCbName(""));
    try testing.expect(isCbName("tls-server-end-point"));
}

test "isValue handles ASCII, UTF-8, NUL, and comma across vector boundaries" {
    var long_ok: [40]u8 = @splat('x');
    try testing.expect(isValue(&long_ok));

    long_ok[35] = 0xc3;
    long_ok[36] = 0xa9;
    try testing.expect(isValue(&long_ok));

    long_ok[38] = ',';
    try testing.expect(!isValue(&long_ok));
    long_ok[38] = 0;
    try testing.expect(!isValue(&long_ok));
    long_ok[38] = 'z';
    long_ok[36] = 0xff;
    try testing.expect(!isValue(&long_ok));
}

test "validateSaslName preserves UTF-8 precedence over escape syntax" {
    try validateSaslName("user", false);
    try validateSaslName("a=2Cb=3Dc", false);
    try testing.expectError(error.InvalidFormat, validateSaslName("", false));
    try validateSaslName("", true);
    try testing.expectError(error.InvalidUsernameEncoding, validateSaslName("a=X\xff", false));
    try testing.expectError(error.InvalidFormat, validateSaslName("a=X", false));

    var long_name: [64]u8 = @splat('u');
    try validateSaslName(&long_name, false);
    long_name[40] = '=';
    long_name[41] = '2';
    long_name[42] = 'C';
    try validateSaslName(&long_name, false);
    long_name[42] = 'X';
    try testing.expectError(error.InvalidFormat, validateSaslName(&long_name, false));
}
