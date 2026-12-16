//! A SCRAM-SHA-256 verifier: salt, iteration count, StoredKey, and ServerKey.
//!
//! The string form is the PostgreSQL verifier format
//! `SCRAM-SHA-256$<iterations>:<salt>$<storedkey>:<serverkey>`. The salt and
//! keys decode to raw bytes in the struct.

const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const testing = std.testing;

const stdx = @import("stdx");
const base64 = stdx.base64.standard;
const buffer = stdx.buffer;
const fmt = stdx.fmt;

const kdf = @import("kdf.zig");
const Hash = kdf.Hash;

/// The largest decoded salt this library stores.
pub const max_salt = @import("message.zig").max_salt;

const StoredSecret = @This();

/// Salt storage inside a `StoredSecret`.
pub const Salt = buffer.Array(u8, max_salt);

/// The parse, format, and derivation error set.
pub const Error = error{ InvalidFormat, NoSpaceLeft, InvalidIterations };

iterations: u32,
salt: Salt,
stored_key: Hash,
server_key: Hash,

/// Parse a PostgreSQL SCRAM verifier string.
///
/// `SCRAM-SHA-256$<iterations>:<base64 salt>$<base64 StoredKey>:<base64 ServerKey>`.
/// This text form is PostgreSQL's; the RFC 5802 authentication information
/// itself is the four fields in this struct.
pub fn parse(text: []const u8) Error!StoredSecret {
    const scheme, const rest = mem.cutScalar(u8, text, '$') orelse return error.InvalidFormat;
    if (!mem.eql(u8, scheme, "SCRAM-SHA-256")) return error.InvalidFormat;
    const iter_salt, const keys_part = mem.cutScalar(u8, rest, '$') orelse
        return error.InvalidFormat;
    if (mem.findScalar(u8, keys_part, '$') != null) return error.InvalidFormat;

    const iterations_str, const salt_b64 = mem.cutScalar(u8, iter_salt, ':') orelse
        return error.InvalidFormat;
    if (mem.findScalar(u8, salt_b64, ':') != null) return error.InvalidFormat;
    const iterations = fmt.atoiWith(u32, iterations_str, .{ .leading_zeros = .reject }) catch
        return error.InvalidFormat;
    if (iterations == 0) return error.InvalidFormat;

    const salt_len = base64.decodedLen(salt_b64) catch return error.InvalidFormat;
    if (salt_len == 0) return error.InvalidFormat;
    if (salt_len > max_salt) return error.NoSpaceLeft;
    var salt: Salt = .empty;
    salt.resize(salt_len);
    const decoded_salt = base64.decode(salt.slice(), salt_b64) catch
        return error.InvalidFormat;
    if (decoded_salt.len != salt_len) return error.InvalidFormat;

    const stored_b64, const server_b64 = mem.cutScalar(u8, keys_part, ':') orelse
        return error.InvalidFormat;
    if (mem.findScalar(u8, server_b64, ':') != null) return error.InvalidFormat;

    const stored_key = try decodeKey(stored_b64);
    const server_key = try decodeKey(server_b64);

    return .{
        .iterations = iterations,
        .salt = salt,
        .stored_key = stored_key,
        .server_key = server_key,
    };
}

/// Format this verifier in the PostgreSQL string form and return the slice
/// written into `out`.
pub fn format(self: *const StoredSecret, out: []u8) Error![]const u8 {
    var w: buffer.Slice(u8) = .init(out);
    try w.appendSlice("SCRAM-SHA-256$");
    var iter_buf: [12]u8 = undefined;
    const iter_str = mem.print(&iter_buf, "{d}", .{self.iterations}) catch
        unreachable;
    try w.appendSlice(iter_str);
    try w.append(':');
    try appendBase64(&w, self.salt.constSlice());
    try w.append('$');
    try appendBase64(&w, &self.stored_key);
    try w.append(':');
    try appendBase64(&w, &self.server_key);
    return w.constSlice();
}

/// Build a verifier from raw authentication information. This is the generic
/// RFC 5802 server input; `parse` and `format` speak PostgreSQL's text form.
///
/// `salt` must be 1 to `max_salt` bytes. `iterations` must be positive.
pub fn fromKeys(
    salt: []const u8,
    iterations: u32,
    stored_key: Hash,
    server_key: Hash,
) Error!StoredSecret {
    if (salt.len == 0) return error.InvalidFormat;
    if (salt.len > max_salt) return error.NoSpaceLeft;
    if (iterations == 0) return error.InvalidIterations;
    var secret: StoredSecret = .{
        .iterations = iterations,
        .salt = .empty,
        .stored_key = stored_key,
        .server_key = server_key,
    };
    try secret.salt.appendSlice(salt);
    return secret;
}

/// Derive a verifier from a password, salt, and iteration count.
///
/// `salt` must be 1 to `max_salt` bytes. `iterations` must be positive.
pub fn fromPassword(
    password: []const u8,
    salt: []const u8,
    iterations: u32,
) Error!StoredSecret {
    var keys = try kdf.deriveKeys(password, salt, iterations);
    defer crypto.secureZero(u8, mem.asBytes(&keys));
    return fromKeys(salt, iterations, keys.stored_key, keys.server_key);
}

fn decodeKey(encoded: []const u8) Error!Hash {
    const len = base64.decodedLen(encoded) catch return error.InvalidFormat;
    if (len != kdf.hash_length) return error.InvalidFormat;
    var key: Hash = undefined;
    const decoded = base64.decode(&key, encoded) catch return error.InvalidFormat;
    if (decoded.len != kdf.hash_length) return error.InvalidFormat;
    return key;
}

fn appendBase64(w: *buffer.Slice(u8), bytes: []const u8) Error!void {
    const encoded_len = base64.encodedLen(bytes.len);
    if (encoded_len > w.remainingCapacity()) return error.NoSpaceLeft;
    const encoded = base64.encode(w.unusedCapacitySlice(), bytes);
    w.resizeUnchecked(w.len + encoded.len);
}

test "parse and format the RFC 7677 verifier" {
    const text = "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$" ++
        "WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:" ++
        "wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=";
    const secret = try parse(text);
    try testing.expectEqual(@as(u32, 4096), secret.iterations);
    try testing.expectEqual(@as(usize, 16), secret.salt.len);
    try testing.expectEqual(@as(u8, 0x5b), secret.salt.get(0));

    var out: [256]u8 = undefined;
    try testing.expectEqualStrings(text, try secret.format(&out));
}

test "fromPassword matches the RFC 7677 verifier" {
    const salt = [_]u8{
        0x5b, 0x6d, 0x99, 0x68, 0x9d, 0x12, 0x35, 0x8e,
        0xec, 0xa0, 0x4b, 0x14, 0x12, 0x36, 0xfa, 0x81,
    };
    const secret = try StoredSecret.fromPassword("pencil", &salt, 4096);
    var out: [256]u8 = undefined;
    try testing.expectEqualStrings(
        "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$" ++
            "WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:" ++
            "wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=",
        try secret.format(&out),
    );
}

test "parse rejects malformed verifier strings" {
    const salt = "W22ZaJ0SNY7soEsUEjb6gQ==";
    const keys = "WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:" ++
        "wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=";
    const good = "SCRAM-SHA-256$4096:" ++ salt ++ "$" ++ keys;
    try testing.expectError(
        error.InvalidFormat,
        parse("SCRAM-SHA-1$4096:" ++ salt ++ "$" ++ keys),
    );
    try testing.expectError(error.InvalidFormat, parse("SCRAM-SHA-256$4096"));
    try testing.expectError(
        error.InvalidFormat,
        parse("SCRAM-SHA-256$0:" ++ salt ++ "$" ++ keys),
    );
    try testing.expectError(
        error.InvalidFormat,
        parse("SCRAM-SHA-256$4096:" ++ salt ++ "$AAAA:" ++
            "wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU="),
    );
    try testing.expectError(error.InvalidFormat, parse(good ++ "$"));
    try testing.expectError(
        error.NoSpaceLeft,
        parse("SCRAM-SHA-256$4096:" ++
            "W22ZaJ0SNY7soEsUEjb6gQ==W22ZaJ0SNY7soEsUEjb6gQ==" ++
            "W22ZaJ0SNY7soEsUEjb6gQ==W22ZaJ0SNY7soEsUEjb6gQ==" ++
            "W22ZaJ0SNY7soEsUEjb6gQ==W22ZaJ0SNY7soEsUEjb6gQ==" ++
            "W22ZaJ0SNY7soEsUEjb6gQ==W22ZaJ0SNY7soEsUEjb6gQ==" ++
            "$" ++ keys),
    );
}

test "format reports a short buffer" {
    const secret = try StoredSecret.fromPassword("pencil", "salt", 4096);
    var small: [16]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, secret.format(&small));
}

test "fromPassword rejects empty salt and zero iterations" {
    try testing.expectError(error.InvalidFormat, StoredSecret.fromPassword("pencil", "", 4096));
    try testing.expectError(
        error.InvalidIterations,
        StoredSecret.fromPassword("pencil", "salt", 0),
    );
}

test "fromKeys builds the same verifier as the PostgreSQL string" {
    const text = "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$" ++
        "WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:" ++
        "wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=";
    const parsed = try parse(text);
    const built = try fromKeys(
        parsed.salt.constSlice(),
        parsed.iterations,
        parsed.stored_key,
        parsed.server_key,
    );
    try testing.expectEqual(parsed.iterations, built.iterations);
    try testing.expectEqualSlices(u8, parsed.salt.constSlice(), built.salt.constSlice());
    try testing.expectEqualSlices(u8, &parsed.stored_key, &built.stored_key);
    try testing.expectEqualSlices(u8, &parsed.server_key, &built.server_key);
    try testing.expectError(
        error.InvalidIterations,
        fromKeys("salt", 0, parsed.stored_key, parsed.server_key),
    );
}
