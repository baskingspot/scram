//! SCRAM message syntax from RFC 5802 section 7.
//!
//! Pure parsing and building: no crypto and no allocator. Parsers return
//! slices into the input. Builders write into caller-owned storage.

const std = @import("std");
const mem = std.mem;
const testing = std.testing;

const stdx = @import("stdx");
const base64 = stdx.base64.standard;
const buffer = stdx.buffer;
const fmt = stdx.fmt;
const utf8 = stdx.utf8;

const kdf = @import("kdf.zig");

/// The largest client-first, server-first, client-final, or server-final
/// message this library stores in its state machines.
pub const max_message: usize = 512;

/// The largest AuthMessage, including the two separator commas.
pub const max_auth_message: usize = max_message * 3 + 2;

/// The largest decoded salt accepted from the wire.
pub const max_salt: usize = 128;

/// The largest decoded channel-binding data accepted.
pub const max_channel_binding_data: usize = 128;

/// The syntax or capacity error shared by the message codecs.
pub const Error = error{
    InvalidFormat,
    NoSpaceLeft,
    ExtensionsNotSupported,
    InvalidUsernameEncoding,
};

/// A channel binding type and its external data.
pub const Binding = struct {
    /// The channel binding type name, such as `tls-server-end-point`.
    name: []const u8,
    /// The channel binding data supplied by the security layer.
    data: []const u8,
};

/// How the client uses GS2 channel binding.
pub const ChannelBindingMode = union(enum) {
    /// GS2 flag `n`: the client does not support channel binding.
    none,
    /// GS2 flag `y`: the client supports channel binding, but the server did
    /// not offer it.
    not_offered,
    /// GS2 flag `p=<name>`: the client uses channel binding.
    used: Binding,
};

/// The parsed GS2 channel-binding flag from a client-first message.
pub const Gs2Flag = union(enum) {
    /// `n`: the client does not support channel binding.
    none,
    /// `y`: the client supports channel binding, but thinks the server does not.
    not_offered,
    /// `p=<name>`: the client uses channel binding of this type.
    used: []const u8,
};

/// Fields parsed from a client-first message. Every slice borrows the input.
pub const ClientFirst = struct {
    /// The exact GS2 header, ending in a comma.
    gs2_header: []const u8,
    /// The channel-binding flag and, for `p`, the type name.
    flag: Gs2Flag,
    /// The escaped authorization identity after `a=`, if present.
    authzid: ?[]const u8,
    /// The escaped authentication identity after `n=`. Empty is accepted for
    /// PostgreSQL, which sends `n=` and uses the startup user.
    username: []const u8,
    /// The client nonce after `r=`.
    nonce: []const u8,
    /// The raw client-first-message-bare slice after the GS2 header.
    bare: []const u8,
};

/// Validation level for the message parsers.
pub const Validation = enum {
    /// Enforce the RFC 5802 ABNF: UTF-8 names and values, character ranges,
    /// canonical base64, extension grammar, and the reserved `m` attribute.
    strict,
    /// Trust the input. Skip syntax checks that are not needed to locate the
    /// fields. Use only for bytes already validated or produced by a trusted
    /// peer.
    trusted,
};

/// Options shared by the message parsers.
pub const ParseOptions = struct {
    /// Syntax check level. The default rejects malformed input.
    validation: Validation = .strict,
};

/// Options for `parseClientFirst`.
pub const ParseClientFirstOptions = struct {
    /// Accept an empty username (`n=`). RFC 5802 requires at least one
    /// character, but PostgreSQL carries the identity in its startup message
    /// and sends an empty username.
    allow_empty_username: bool = false,
    /// Syntax check level. The default rejects malformed input.
    validation: Validation = .strict,
};

/// Options for `buildClientFirst`.
pub const ClientFirstOptions = struct {
    /// The unescaped authentication identity. Empty is rejected unless
    /// `allow_empty_username` is set.
    username: []const u8 = "",
    /// Accept an empty username for a protocol that carries the identity out
    /// of band, such as PostgreSQL.
    allow_empty_username: bool = false,
    /// The client nonce. Printable ASCII excluding comma, non-empty.
    nonce: []const u8,
    /// The unescaped authorization identity, if any.
    authzid: ?[]const u8 = null,
    /// The channel-binding mode.
    channel_binding: ChannelBindingMode = .none,
};

/// Result of `buildClientFirst`. Both slices point into the output buffer.
pub const BuiltClientFirst = struct {
    /// The complete client-first-message.
    message: []const u8,
    /// Its prefix through the GS2 header's trailing comma.
    gs2_header: []const u8,
};

/// Fields parsed from a server-first message. Every slice borrows the input.
pub const ServerFirst = struct {
    /// The combined nonce after `r=`.
    nonce: []const u8,
    /// The base64 salt after `s=`.
    salt_b64: []const u8,
    /// The iteration count after `i=`.
    iterations: u32,
};

/// Fields parsed from a client-final message. Every slice borrows the input.
pub const ClientFinal = struct {
    /// The base64 channel-binding value after `c=`.
    channel_binding_b64: []const u8,
    /// The combined nonce after `r=`.
    nonce: []const u8,
    /// The base64 proof after `p=`.
    proof_b64: []const u8,
    /// The client-final-message-without-proof slice used in AuthMessage.
    without_proof: []const u8,
};

/// Result of `buildClientFinal`. Both slices point into the output buffer.
pub const BuiltClientFinal = struct {
    /// The complete client-final-message.
    message: []const u8,
    /// Its prefix before `,p=`.
    without_proof: []const u8,
};

/// A parsed server-final message. Every slice borrows the input.
pub const ServerFinal = union(enum) {
    /// A verifier after `v=`, base64-encoded.
    verifier: []const u8,
    /// A server-error-value after `e=`, unescaped.
    server_error: []const u8,
};

/// Parse a client-first-message.
///
/// Validates the GS2 header, the SASL name escaping, the nonce character set,
/// and the absence of the mandatory extension attribute `m`. Rejects an empty
/// username; use `parseClientFirstWith` to accept one.
pub fn parseClientFirst(input: []const u8) Error!ClientFirst {
    return parseClientFirstWith(input, .{});
}

/// Parse a client-first-message with options.
pub fn parseClientFirstWith(
    input: []const u8,
    options: ParseClientFirstOptions,
) Error!ClientFirst {
    const first_comma = mem.findScalar(u8, input, ',') orelse return error.InvalidFormat;
    const flag_part = input[0..first_comma];
    const check = options.validation == .strict;
    const flag: Gs2Flag = blk: {
        if (mem.eql(u8, flag_part, "n")) break :blk .none;
        if (mem.eql(u8, flag_part, "y")) break :blk .not_offered;
        if (mem.cutPrefix(u8, flag_part, "p=")) |name| {
            if (check and !isCbName(name)) return error.InvalidFormat;
            break :blk .{ .used = name };
        }
        return error.InvalidFormat;
    };

    const after_flag = input[first_comma + 1 ..];
    const second_comma = mem.findScalar(u8, after_flag, ',') orelse return error.InvalidFormat;
    const authzid_part = after_flag[0..second_comma];
    const authzid: ?[]const u8 = if (authzid_part.len == 0)
        null
    else blk: {
        const value = mem.cutPrefix(u8, authzid_part, "a=") orelse return error.InvalidFormat;
        if (check and !isSaslName(value, false)) return error.InvalidFormat;
        break :blk value;
    };

    const gs2_header_end = first_comma + 1 + second_comma + 1;
    const bare = input[gs2_header_end..];
    if (bare.len == 0) return error.InvalidFormat;
    if (check and mem.startsWith(u8, bare, "m=")) return error.ExtensionsNotSupported;

    const n_end = mem.findScalarPos(u8, bare, 0, ',') orelse return error.InvalidFormat;
    const username = mem.cutPrefix(u8, bare[0..n_end], "n=") orelse return error.InvalidFormat;
    if (check) {
        if (!validUtf8(username)) return error.InvalidUsernameEncoding;
        if (!isSaslNameSyntax(username, options.allow_empty_username)) {
            return error.InvalidFormat;
        }
    }

    const r_start = n_end + 1;
    if (r_start >= bare.len) return error.InvalidFormat;
    const r_end_opt = mem.findScalarPos(u8, bare, r_start, ',');
    const r_end = r_end_opt orelse bare.len;
    const nonce = mem.cutPrefix(u8, bare[r_start..r_end], "r=") orelse return error.InvalidFormat;
    if (check and !isPrintableNonEmpty(nonce)) return error.InvalidFormat;

    if (r_end_opt) |end| {
        if (check) {
            if (end + 1 >= bare.len) return error.InvalidFormat;
            try validateExtensions(bare, end + 1, "mnr");
        }
    }

    return .{
        .gs2_header = input[0..gs2_header_end],
        .flag = flag,
        .authzid = authzid,
        .username = username,
        .nonce = nonce,
        .bare = bare,
    };
}

/// Build a client-first-message into `out`.
pub fn buildClientFirst(out: []u8, options: ClientFirstOptions) Error!BuiltClientFirst {
    if (options.username.len == 0 and !options.allow_empty_username) {
        return error.InvalidFormat;
    }
    var w: buffer.Slice(u8) = .init(out);

    switch (options.channel_binding) {
        .none => try w.append('n'),
        .not_offered => try w.append('y'),
        .used => |binding| {
            if (!isCbName(binding.name)) return error.InvalidFormat;
            if (binding.data.len == 0) return error.InvalidFormat;
            if (binding.data.len > max_channel_binding_data) return error.NoSpaceLeft;
            try w.appendSlice("p=");
            try w.appendSlice(binding.name);
        },
    }
    try w.append(',');
    if (options.authzid) |authzid| {
        if (authzid.len == 0) return error.InvalidFormat;
        try w.appendSlice("a=");
        try appendEscaped(&w, authzid);
    }
    try w.append(',');
    const gs2_header_len = w.len;

    try w.appendSlice("n=");
    try appendEscaped(&w, options.username);
    try w.appendSlice(",r=");
    if (!isPrintableNonEmpty(options.nonce)) return error.InvalidFormat;
    try w.appendSlice(options.nonce);

    return .{
        .message = w.constSlice(),
        .gs2_header = out[0..gs2_header_len],
    };
}

/// Parse a server-first-message.
///
/// Enforces the `r`, `s`, `i` order, canonical base64 salt, a positive
/// iteration count with no leading zeros, and no mandatory extension `m`.
/// The iteration cap for a client is applied by `Client`, not here.
pub fn parseServerFirst(input: []const u8) Error!ServerFirst {
    return parseServerFirstWith(input, .{});
}

/// Parse a server-first-message with options.
pub fn parseServerFirstWith(input: []const u8, options: ParseOptions) Error!ServerFirst {
    const check = options.validation == .strict;
    if (check and mem.startsWith(u8, input, "m=")) return error.ExtensionsNotSupported;
    const r_end = mem.findScalarPos(u8, input, 0, ',') orelse return error.InvalidFormat;
    const nonce = mem.cutPrefix(u8, input[0..r_end], "r=") orelse return error.InvalidFormat;
    if (check and !isPrintableNonEmpty(nonce)) return error.InvalidFormat;

    const s_start = r_end + 1;
    if (s_start >= input.len) return error.InvalidFormat;
    const s_end = mem.findScalarPos(u8, input, s_start, ',') orelse
        return error.InvalidFormat;
    const salt_b64 = mem.cutPrefix(u8, input[s_start..s_end], "s=") orelse
        return error.InvalidFormat;
    if (check) {
        const salt_len = try validateBase64(max_salt, salt_b64);
        if (salt_len == 0) return error.InvalidFormat;
    }

    const i_start = s_end + 1;
    if (i_start >= input.len) return error.InvalidFormat;
    const i_end_opt = mem.findScalarPos(u8, input, i_start, ',');
    const i_end = i_end_opt orelse input.len;
    const iterations_str = mem.cutPrefix(u8, input[i_start..i_end], "i=") orelse
        return error.InvalidFormat;
    const iterations = try parseIterations(iterations_str);

    if (i_end_opt) |end| {
        if (check) {
            if (end + 1 >= input.len) return error.InvalidFormat;
            try validateExtensions(input, end + 1, "mrsi");
        }
    }

    return .{
        .nonce = nonce,
        .salt_b64 = salt_b64,
        .iterations = iterations,
    };
}

/// Options for `buildServerFirst`.
pub const ServerFirstOptions = struct {
    /// The combined client and server nonce.
    nonce: []const u8,
    /// The base64 salt.
    salt_b64: []const u8,
    /// The iteration count. Must be positive.
    iterations: u32,
};

/// Build a server-first-message into `out`.
pub fn buildServerFirst(out: []u8, options: ServerFirstOptions) Error![]const u8 {
    if (!isPrintableNonEmpty(options.nonce)) return error.InvalidFormat;
    const salt_len = try validateBase64(max_salt, options.salt_b64);
    if (salt_len == 0) return error.InvalidFormat;
    if (options.iterations == 0) return error.InvalidFormat;

    var w: buffer.Slice(u8) = .init(out);
    try w.appendSlice("r=");
    try w.appendSlice(options.nonce);
    try w.appendSlice(",s=");
    try w.appendSlice(options.salt_b64);
    try w.appendSlice(",i=");
    var iter_buf: [12]u8 = undefined;
    const iter_str = mem.print(&iter_buf, "{d}", .{options.iterations}) catch
        unreachable;
    try w.appendSlice(iter_str);
    return w.constSlice();
}

/// Parse a client-final-message.
///
/// Enforces the `c`, `r`, `[, extensions]`, `p` order, canonical base64 for
/// `c` and `p`, an exact 32-byte proof, and no mandatory extension `m`.
pub fn parseClientFinal(input: []const u8) Error!ClientFinal {
    return parseClientFinalWith(input, .{});
}

/// Parse a client-final-message with options.
pub fn parseClientFinalWith(input: []const u8, options: ParseOptions) Error!ClientFinal {
    const check = options.validation == .strict;
    const p_comma = mem.findScalarLast(u8, input, ',') orelse return error.InvalidFormat;
    const p_start = p_comma + 1;
    if (p_start >= input.len) return error.InvalidFormat;
    const proof_b64 = mem.cutPrefix(u8, input[p_start..], "p=") orelse
        return error.InvalidFormat;
    if (check) try validateBase64Exact(kdf.hash_length, proof_b64);
    const without_proof = input[0..p_comma];

    const c_end = mem.findScalarPos(u8, without_proof, 0, ',') orelse
        return error.InvalidFormat;
    const channel_binding_b64 = mem.cutPrefix(u8, without_proof[0..c_end], "c=") orelse
        return error.InvalidFormat;
    if (check) {
        const cbind_len = try validateBase64(max_message, channel_binding_b64);
        if (cbind_len < 3) return error.InvalidFormat;
    }

    const r_start = c_end + 1;
    if (r_start >= without_proof.len) return error.InvalidFormat;
    const r_end_opt = mem.findScalarPos(u8, without_proof, r_start, ',');
    const r_end = r_end_opt orelse without_proof.len;
    const nonce = mem.cutPrefix(u8, without_proof[r_start..r_end], "r=") orelse
        return error.InvalidFormat;
    if (check and !isPrintableNonEmpty(nonce)) return error.InvalidFormat;

    if (r_end_opt) |end| {
        if (check) {
            if (end + 1 >= without_proof.len) return error.InvalidFormat;
            try validateExtensions(without_proof, end + 1, "mcrp");
        }
    }

    return .{
        .channel_binding_b64 = channel_binding_b64,
        .nonce = nonce,
        .proof_b64 = proof_b64,
        .without_proof = without_proof,
    };
}

/// Build a client-final-message into `out`.
///
/// `proof` is the raw 32-byte ClientProof.
pub fn buildClientFinal(
    out: []u8,
    channel_binding_b64: []const u8,
    nonce: []const u8,
    proof: []const u8,
) Error!BuiltClientFinal {
    if (proof.len != kdf.hash_length) return error.InvalidFormat;
    if (!isPrintableNonEmpty(nonce)) return error.InvalidFormat;
    const cbind_len = try validateBase64(max_message, channel_binding_b64);
    if (cbind_len < 3) return error.InvalidFormat;

    var w: buffer.Slice(u8) = .init(out);
    try w.appendSlice("c=");
    try w.appendSlice(channel_binding_b64);
    try w.appendSlice(",r=");
    try w.appendSlice(nonce);
    const without_proof_len = w.len;
    try w.appendSlice(",p=");
    const encoded_len = base64.encodedLen(proof.len);
    if (encoded_len > w.remainingCapacity()) return error.NoSpaceLeft;
    const encoded = base64.encode(w.unusedCapacitySlice(), proof);
    w.resizeUnchecked(w.len + encoded.len);

    return .{
        .message = w.constSlice(),
        .without_proof = out[0..without_proof_len],
    };
}

/// Parse a server-final-message.
///
/// Accepts a verifier `v=` or a server error `e=`, followed by optional
/// extensions. Rejects the mandatory extension `m`.
pub fn parseServerFinal(input: []const u8) Error!ServerFinal {
    return parseServerFinalWith(input, .{});
}

/// Parse a server-final-message with options.
pub fn parseServerFinalWith(input: []const u8, options: ParseOptions) Error!ServerFinal {
    const check = options.validation == .strict;
    if (input.len == 0) return error.InvalidFormat;
    const first_end = mem.findScalar(u8, input, ',');
    const first = if (first_end) |end| input[0..end] else input;
    var result: ServerFinal = undefined;
    if (mem.cutPrefix(u8, first, "v=")) |verifier_b64| {
        if (check) try validateBase64Exact(kdf.hash_length, verifier_b64);
        result = .{ .verifier = verifier_b64 };
    } else if (mem.cutPrefix(u8, first, "e=")) |value| {
        if (check and !isValue(value)) return error.InvalidFormat;
        result = .{ .server_error = value };
    } else {
        return error.InvalidFormat;
    }

    if (first_end) |end| {
        if (check) {
            if (end + 1 >= input.len) return error.InvalidFormat;
            try validateExtensions(input, end + 1, "mve");
        }
    }
    return result;
}

/// Build a server-final-message with `v=<base64(verifier)>`.
pub fn buildServerFinal(out: []u8, verifier: []const u8) Error![]const u8 {
    if (verifier.len != kdf.hash_length) return error.InvalidFormat;
    var w: buffer.Slice(u8) = .init(out);
    try w.appendSlice("v=");
    const encoded_len = base64.encodedLen(verifier.len);
    if (encoded_len > w.remainingCapacity()) return error.NoSpaceLeft;
    const encoded = base64.encode(w.unusedCapacitySlice(), verifier);
    w.resizeUnchecked(w.len + encoded.len);
    return w.constSlice();
}

/// Build a server-final-message with `e=<server_error>`.
pub fn buildServerError(out: []u8, server_error: []const u8) Error![]const u8 {
    if (!isValue(server_error)) return error.InvalidFormat;
    var w: buffer.Slice(u8) = .init(out);
    try w.appendSlice("e=");
    try w.appendSlice(server_error);
    return w.constSlice();
}

/// Escape an unquoted SASL name for `n=` or `a=`: `=` becomes `=3D` and `,`
/// becomes `=2C`. An embedded NUL is rejected.
pub fn escapeName(out: []u8, name: []const u8) Error![]const u8 {
    var w: buffer.Slice(u8) = .init(out);
    try appendEscaped(&w, name);
    return w.constSlice();
}

/// Decode a SASL name from `n=` or `a=`. Any `=` not followed by `2C` or `3D`
/// is rejected.
pub fn unescapeName(out: []u8, encoded: []const u8) Error![]const u8 {
    if (!isSaslName(encoded, true)) return error.InvalidFormat;
    var w: buffer.Slice(u8) = .init(out);
    var i: usize = 0;
    while (i < encoded.len) {
        if (encoded[i] == '=') {
            const value: u8 = if (encoded[i + 2] == 'C') ',' else '=';
            try w.append(value);
            i += 3;
        } else {
            try w.append(encoded[i]);
            i += 1;
        }
    }
    return w.constSlice();
}

/// Encode `gs2_header ++ cbind_data` for the client-final `c=` attribute.
/// `cbind_data` is empty for `n` and `y`, and non-empty for `p`.
pub fn channelBindingValue(
    out: []u8,
    gs2_header: []const u8,
    cbind_data: []const u8,
) Error![]const u8 {
    if (gs2_header.len > max_message) return error.NoSpaceLeft;
    if (cbind_data.len > max_channel_binding_data) return error.NoSpaceLeft;
    const flag_end = mem.findScalar(u8, gs2_header, ',') orelse return error.InvalidFormat;
    const flag = gs2_header[0..flag_end];
    const uses_binding = blk: {
        if (mem.eql(u8, flag, "n") or mem.eql(u8, flag, "y")) break :blk false;
        if (mem.cutPrefix(u8, flag, "p=")) |name| {
            if (!isCbName(name)) return error.InvalidFormat;
            break :blk true;
        }
        return error.InvalidFormat;
    };
    if (uses_binding != (cbind_data.len != 0)) return error.InvalidFormat;
    if (mem.findScalarPos(u8, gs2_header, flag_end + 1, ',') == null) {
        return error.InvalidFormat;
    }
    var input: [max_message + max_channel_binding_data]u8 = undefined;
    const total = gs2_header.len + cbind_data.len;
    @memcpy(input[0..gs2_header.len], gs2_header);
    @memcpy(input[gs2_header.len..][0..cbind_data.len], cbind_data);
    const encoded_len = base64.encodedLen(total);
    if (encoded_len > out.len) return error.NoSpaceLeft;
    return base64.encode(out, input[0..total]);
}

/// True when `name` is a valid GS2 channel-binding type name.
pub fn isValidChannelBindingName(name: []const u8) bool {
    return isCbName(name);
}

/// True when `value` is a non-empty printable ASCII nonce without a comma.
pub fn isValidNonce(value: []const u8) bool {
    return isPrintableNonEmpty(value);
}

fn parseIterations(value: []const u8) Error!u32 {
    const iterations = fmt.atoiWith(u32, value, .{ .leading_zeros = .reject }) catch
        return error.InvalidFormat;
    if (iterations == 0) return error.InvalidFormat;
    return iterations;
}

fn appendEscaped(w: *buffer.Slice(u8), name: []const u8) Error!void {
    if (!validUtf8(name)) return error.InvalidFormat;
    for (name) |c| {
        if (c == 0) return error.InvalidFormat;
        if (c == '=') {
            try w.appendSlice("=3D");
        } else if (c == ',') {
            try w.appendSlice("=2C");
        } else {
            try w.append(c);
        }
    }
}

fn isAlpha(c: u8) bool {
    return (c >= 'A' and c <= 'Z') or (c >= 'a' and c <= 'z');
}

fn isPrintableNonEmpty(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |c| {
        if (!((c >= 0x21 and c <= 0x2b) or (c >= 0x2d and c <= 0x7e))) return false;
    }
    return true;
}

fn isCbName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |c| {
        if (!(isAlpha(c) or (c >= '0' and c <= '9') or c == '.' or c == '-')) {
            return false;
        }
    }
    return true;
}

fn validUtf8(value: []const u8) bool {
    // Most SASL names and extension values are ASCII. Skip 32 bytes at a time
    // on the vector unit and enter the UTF-8 DFA only when a high bit appears.
    const Vec = @Vector(32, u8);
    var i: usize = 0;
    while (i + 32 <= value.len) : (i += 32) {
        const chunk: Vec = value[i..][0..32].*;
        if ((@reduce(.Or, chunk) & 0x80) != 0) return utf8.validate(value);
    }
    while (i < value.len) : (i += 1) {
        if (value[i] & 0x80 != 0) return utf8.validate(value);
    }
    return true;
}

fn isSaslName(value: []const u8, allow_empty: bool) bool {
    if (!validUtf8(value)) return false;
    return isSaslNameSyntax(value, allow_empty);
}

fn isSaslNameSyntax(value: []const u8, allow_empty: bool) bool {
    if (value.len == 0) return allow_empty;
    var i: usize = 0;
    while (i < value.len) {
        const c = value[i];
        if (c == 0 or c == ',') return false;
        if (c == '=') {
            if (i + 2 >= value.len) return false;
            const pair = value[i + 1 ..][0..2];
            if (!mem.eql(u8, pair, "2C") and !mem.eql(u8, pair, "3D")) return false;
            i += 3;
            continue;
        }
        i += 1;
    }
    return true;
}

fn isValue(value: []const u8) bool {
    if (value.len == 0) return false;
    const V = @Vector(32, u8);
    const zeros: V = @splat(0);
    const commas: V = @splat(',');
    const high: V = @splat(0x80);
    var i: usize = 0;
    while (i + 32 <= value.len) : (i += 32) {
        const chunk: V = value[i..][0..32].*;
        const bad = (chunk == zeros) | (chunk == commas) | ((chunk & high) != zeros);
        if (@reduce(.Or, bad)) return isValueSlow(value);
    }
    while (i < value.len) : (i += 1) {
        const c = value[i];
        if (c == 0 or c == ',') return false;
        if (c >= 0x80) return isValueSlow(value);
    }
    return true;
}

fn isValueSlow(value: []const u8) bool {
    if (!validUtf8(value)) return false;
    for (value) |c| {
        if (c == 0 or c == ',') return false;
    }
    return true;
}

fn validateExtension(attr: []const u8, forbidden: []const u8) Error!void {
    if (attr.len >= 1 and attr[0] == 'm') return error.ExtensionsNotSupported;
    if (attr.len < 3) return error.InvalidFormat;
    if (!isAlpha(attr[0]) or attr[1] != '=') return error.InvalidFormat;
    if (mem.findScalar(u8, forbidden, attr[0]) != null) return error.InvalidFormat;
    if (!isValue(attr[2..])) return error.InvalidFormat;
}

fn validateExtensions(input: []const u8, start: usize, forbidden: []const u8) Error!void {
    if (start >= input.len) return error.InvalidFormat;
    var pos = start;
    while (true) {
        const end = mem.findScalarPos(u8, input, pos, ',') orelse input.len;
        try validateExtension(input[pos..end], forbidden);
        if (end == input.len) return;
        pos = end + 1;
        if (pos == input.len) return error.InvalidFormat;
    }
}

fn validateBase64(comptime max_decoded: usize, encoded: []const u8) Error!usize {
    if (encoded.len == 0) return 0;
    const decoded_len = base64.decodedLen(encoded) catch return error.InvalidFormat;
    if (decoded_len > max_decoded) return error.NoSpaceLeft;
    var scratch: [max_decoded]u8 = undefined;
    const decoded = base64.decode(&scratch, encoded) catch return error.InvalidFormat;
    if (decoded.len != decoded_len) return error.InvalidFormat;
    return decoded_len;
}

fn validateBase64Exact(comptime exact: usize, encoded: []const u8) Error!void {
    if (encoded.len == 0) return error.InvalidFormat;
    const decoded_len = base64.decodedLen(encoded) catch return error.InvalidFormat;
    if (decoded_len != exact) return error.InvalidFormat;
    var scratch: [exact]u8 = undefined;
    const decoded = base64.decode(&scratch, encoded) catch return error.InvalidFormat;
    if (decoded.len != exact) return error.InvalidFormat;
}

test "client-first round-trip with escaping, authzid, and channel binding" {
    const data: [32]u8 = @splat(0xaa);
    var buf: [256]u8 = undefined;
    const built = try buildClientFirst(&buf, .{
        .username = "a,b=c",
        .authzid = "admin",
        .nonce = "rOprNGfwEbeRWgbNEkqO",
        .channel_binding = .{ .used = .{ .name = "tls-server-end-point", .data = &data } },
    });
    try testing.expectEqualStrings(
        "p=tls-server-end-point,a=admin,n=a=2Cb=3Dc,r=rOprNGfwEbeRWgbNEkqO",
        built.message,
    );

    const parsed = try parseClientFirst(built.message);
    try testing.expectEqualStrings("p=tls-server-end-point,a=admin,", parsed.gs2_header);
    try testing.expectEqualStrings("tls-server-end-point", parsed.flag.used);
    try testing.expectEqualStrings("admin", parsed.authzid.?);
    try testing.expectEqualStrings("a=2Cb=3Dc", parsed.username);
    try testing.expectEqualStrings("rOprNGfwEbeRWgbNEkqO", parsed.nonce);
    try testing.expectEqualStrings("n=a=2Cb=3Dc,r=rOprNGfwEbeRWgbNEkqO", parsed.bare);

    var name_buf: [64]u8 = undefined;
    try testing.expectEqualStrings(
        "a,b=c",
        try unescapeName(&name_buf, parsed.username),
    );
}

test "empty username requires the explicit PostgreSQL opt-in" {
    var buf: [64]u8 = undefined;
    try testing.expectError(error.InvalidFormat, buildClientFirst(&buf, .{
        .username = "",
        .nonce = "nonce",
    }));
    const built = try buildClientFirst(&buf, .{
        .username = "",
        .nonce = "nonce",
        .allow_empty_username = true,
    });
    try testing.expectEqualStrings("n,,n=,r=nonce", built.message);
    try testing.expectError(error.InvalidFormat, parseClientFirst(built.message));
    const parsed = try parseClientFirstWith(built.message, .{ .allow_empty_username = true });
    try testing.expectEqualStrings("", parsed.username);
    try testing.expect(parsed.flag == .none);
}

test "client-first rejects malformed messages" {
    try testing.expectError(error.InvalidFormat, parseClientFirst(""));
    try testing.expectError(error.InvalidFormat, parseClientFirst("x,,n=user,r=nonce"));
    try testing.expectError(
        error.ExtensionsNotSupported,
        parseClientFirst("n,,m=1,n=user,r=nonce"),
    );
    try testing.expectError(error.InvalidFormat, parseClientFirst("n,,n=us=er,r=nonce"));
    try testing.expectError(error.InvalidFormat, parseClientFirst("n,,n=user,r=no,nce"));
    try testing.expectError(error.InvalidFormat, parseClientFirst("n,,n=user,r="));
    try testing.expectError(error.InvalidFormat, parseClientFirst("n,,n=user"));
    try testing.expectError(error.InvalidFormat, parseClientFirst("n,a=,n=user,r=nonce"));
    try testing.expectError(error.InvalidFormat, parseClientFirst("p=bad/name,,n=user,r=nonce"));
}

test "client-first ignores optional extensions and rejects the mandatory one" {
    const parsed = try parseClientFirst("n,,n=user,r=nonce,x=1,y=two");
    try testing.expectEqualStrings("nonce", parsed.nonce);
    try testing.expectError(
        error.ExtensionsNotSupported,
        parseClientFirst("n,,n=user,r=nonce,m=1"),
    );
    try testing.expectError(
        error.ExtensionsNotSupported,
        parseClientFirst("n,,m=1,n=user,r=nonce"),
    );
    try testing.expectError(error.InvalidFormat, parseClientFirst("n,,n=user,r=nonce,x=1,"));
}

test "server-first parses the RFC 7677 example" {
    const parsed = try parseServerFirst(
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
            "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
    );
    try testing.expectEqualStrings(
        "rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
        parsed.nonce,
    );
    try testing.expectEqualStrings("W22ZaJ0SNY7soEsUEjb6gQ==", parsed.salt_b64);
    try testing.expectEqual(@as(u32, 4096), parsed.iterations);
}

test "server-first rejects bad iteration counts and extensions" {
    const prefix = "r=nonce,s=c2FsdA==,i=";
    try testing.expectError(error.InvalidFormat, parseServerFirst(prefix ++ "0"));
    try testing.expectError(error.InvalidFormat, parseServerFirst(prefix ++ "04096"));
    try testing.expectError(error.InvalidFormat, parseServerFirst(prefix ++ "+4096"));
    try testing.expectError(error.InvalidFormat, parseServerFirst(prefix ++ "-1"));
    try testing.expectError(error.InvalidFormat, parseServerFirst(prefix ++ "4_096"));
    try testing.expectError(error.InvalidFormat, parseServerFirst(prefix ++ "4096 "));
    try testing.expectError(error.InvalidFormat, parseServerFirst(prefix ++ ""));
    try testing.expectError(error.InvalidFormat, parseServerFirst(prefix ++ "4294967296"));
    try testing.expectEqual(
        @as(u32, 4294967295),
        (try parseServerFirst(prefix ++ "4294967295")).iterations,
    );
    try testing.expectError(error.InvalidFormat, parseServerFirst(prefix ++ "99999999999"));
    try testing.expectError(error.ExtensionsNotSupported, parseServerFirst(prefix ++ "4096,m=1"));
    try testing.expectError(
        error.ExtensionsNotSupported,
        parseServerFirst("m=1,r=nonce,s=c2FsdA==,i=4096"),
    );
    try testing.expectError(error.InvalidFormat, parseServerFirst("r=nonce,s=!!,i=4096"));
    try testing.expectError(error.InvalidFormat, parseServerFirst("r=nonce,s=,i=4096"));
    try testing.expectError(error.InvalidFormat, parseServerFirst("s=c2FsdA==,r=nonce,i=4096"));
}

test "non-canonical base64 is rejected everywhere" {
    const proof = "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    try testing.expectError(
        error.InvalidFormat,
        parseServerFirst("r=nonce,s=c2FsdB==,i=4096"),
    );
    try testing.expectError(
        error.InvalidFormat,
        parseServerFirst("r=nonce,s=c2FsdA,i=4096"),
    );
    try testing.expectError(
        error.InvalidFormat,
        parseServerFirst("r=nonce,s=c2Fs dA==,i=4096"),
    );
    try testing.expectError(
        error.InvalidFormat,
        parseClientFinal("c=biwsAB==,r=nonce,p=" ++ proof),
    );
    try testing.expectError(
        error.InvalidFormat,
        parseClientFinal("c=biws,r=nonce,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ"),
    );
    try testing.expectError(
        error.InvalidFormat,
        parseServerFinal("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G5="),
    );
    try testing.expectError(
        error.InvalidFormat,
        parseServerFinal("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4"),
    );
}

test "server-first build matches the RFC 7677 example" {
    var buf: [256]u8 = undefined;
    const built = try buildServerFirst(&buf, .{
        .nonce = "rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
        .salt_b64 = "W22ZaJ0SNY7soEsUEjb6gQ==",
        .iterations = 4096,
    });
    try testing.expectEqualStrings(
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
            "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
        built,
    );
}

test "client-final parses and builds the RFC 7677 example" {
    const final = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
        "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    const parsed = try parseClientFinal(final);
    try testing.expectEqualStrings("biws", parsed.channel_binding_b64);
    try testing.expectEqualStrings(
        "rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
        parsed.nonce,
    );
    try testing.expectEqualStrings(
        "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
        parsed.proof_b64,
    );
    try testing.expectEqualStrings(
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
        parsed.without_proof,
    );

    var proof: [32]u8 = undefined;
    _ = try base64.decode(&proof, parsed.proof_b64);
    var buf: [256]u8 = undefined;
    const built = try buildClientFinal(&buf, "biws", parsed.nonce, &proof);
    try testing.expectEqualStrings(final, built.message);
    try testing.expectEqualStrings(parsed.without_proof, built.without_proof);
}

test "client-final rejects missing proof, bad order, and mandatory extensions" {
    const proof = "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    try testing.expectError(error.InvalidFormat, parseClientFinal("c=biws,r=nonce"));
    try testing.expectError(
        error.InvalidFormat,
        parseClientFinal("r=nonce,c=biws,p=" ++ proof),
    );
    try testing.expectError(
        error.ExtensionsNotSupported,
        parseClientFinal("c=biws,r=nonce,m=1,p=" ++ proof),
    );
    try testing.expectError(error.InvalidFormat, parseClientFinal("c=biws,r=nonce,p=AAAA"));
    try testing.expectError(error.InvalidFormat, parseClientFinal("c=,r=nonce,p=" ++ proof));
}

test "client-final accepts optional extensions before the proof" {
    const proof = "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    const parsed = try parseClientFinal("c=biws,r=nonce,x=1,p=" ++ proof);
    try testing.expectEqualStrings("c=biws,r=nonce,x=1", parsed.without_proof);
    try testing.expectError(
        error.InvalidFormat,
        parseClientFinal("c=biws,r=nonce,x=1,,p=" ++ proof),
    );
}

test "server-final parses verifier and error and rejects m" {
    const verifier = try parseServerFinal("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=");
    try testing.expectEqualStrings(
        "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
        verifier.verifier,
    );
    const err = try parseServerFinal("e=invalid-proof");
    try testing.expectEqualStrings("invalid-proof", err.server_error);
    try testing.expectError(error.InvalidFormat, parseServerFinal("x=1"));
    try testing.expectError(error.InvalidFormat, parseServerFinal("v=AAAA"));
    try testing.expectError(
        error.ExtensionsNotSupported,
        parseServerFinal("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=,m=1"),
    );
    try testing.expectError(error.InvalidFormat, parseServerFinal(""));
}

test "server-final builders" {
    const verifier: [32]u8 = @splat(0xaa);
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings(
        "v=qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=",
        try buildServerFinal(&buf, &verifier),
    );
    try testing.expectEqualStrings("e=invalid-proof", try buildServerError(&buf, "invalid-proof"));
    try testing.expectError(error.InvalidFormat, buildServerError(&buf, ""));
}

test "channel binding values" {
    var header_buf: [128]u8 = undefined;
    var out: [256]u8 = undefined;

    const n_header = try buildClientFirst(&header_buf, .{
        .username = "user",
        .nonce = "nonce",
    });
    try testing.expectEqualStrings("n,,", n_header.gs2_header);
    try testing.expectEqualStrings(
        "biws",
        try channelBindingValue(&out, n_header.gs2_header, ""),
    );

    var header_buf2: [128]u8 = undefined;
    const y_header = try buildClientFirst(&header_buf2, .{
        .username = "user",
        .nonce = "nonce",
        .channel_binding = .not_offered,
    });
    try testing.expectEqualStrings(
        "eSws",
        try channelBindingValue(&out, y_header.gs2_header, ""),
    );

    const data: [32]u8 = @splat(0xaa);
    var header_buf3: [128]u8 = undefined;
    const p_header = try buildClientFirst(&header_buf3, .{
        .username = "user",
        .nonce = "nonce",
        .channel_binding = .{ .used = .{ .name = "tls-server-end-point", .data = &data } },
    });
    try testing.expectEqualStrings("p=tls-server-end-point,,", p_header.gs2_header);

    var raw: [256]u8 = undefined;
    @memcpy(raw[0..p_header.gs2_header.len], p_header.gs2_header);
    @memcpy(raw[p_header.gs2_header.len..][0..data.len], &data);
    var expected_buf: [256]u8 = undefined;
    const expected = base64.encode(
        &expected_buf,
        raw[0 .. p_header.gs2_header.len + data.len],
    );
    try testing.expectEqualStrings(
        expected,
        try channelBindingValue(&out, p_header.gs2_header, &data),
    );
}

test "SASL name escaping round-trips" {
    var encoded_buf: [32]u8 = undefined;
    var decoded_buf: [32]u8 = undefined;
    const encoded = try escapeName(&encoded_buf, "a,b=c");
    try testing.expectEqualStrings("a=2Cb=3Dc", encoded);
    try testing.expectEqualStrings("a,b=c", try unescapeName(&decoded_buf, encoded));
    try testing.expectError(error.InvalidFormat, unescapeName(&decoded_buf, "a=2"));
    try testing.expectError(error.InvalidFormat, unescapeName(&decoded_buf, "a=X"));
    try testing.expectError(error.InvalidFormat, escapeName(&encoded_buf, "a\x00b"));
    try testing.expectError(error.InvalidFormat, escapeName(&encoded_buf, "a\xffb"));
}

test "channel binding data must match the GS2 flag" {
    var out: [128]u8 = undefined;
    try testing.expectError(error.InvalidFormat, channelBindingValue(&out, "n,,", "x"));
    try testing.expectError(error.InvalidFormat, channelBindingValue(&out, "y,,", "x"));
    try testing.expectError(error.InvalidFormat, channelBindingValue(&out, "p=tls-unique,,", ""));
}

test "trusted parsing skips syntax checks" {
    const bad_utf8 = parseClientFirstWith("n,,n=\xff,r=nonce", .{ .validation = .trusted });
    try testing.expectEqualStrings("\xff", (try bad_utf8).username);
    try testing.expectError(error.InvalidUsernameEncoding, parseClientFirst("n,,n=\xff,r=nonce"));

    const bad_ext = try parseClientFirstWith(
        "n,,n=user,r=nonce,m=1",
        .{ .validation = .trusted },
    );
    try testing.expectEqualStrings("nonce", bad_ext.nonce);
    try testing.expectError(
        error.ExtensionsNotSupported,
        parseClientFirst("n,,n=user,r=nonce,m=1"),
    );

    const bad_salt = try parseServerFirstWith(
        "r=nonce,s=!!,i=1",
        .{ .validation = .trusted },
    );
    try testing.expectEqualStrings("!!", bad_salt.salt_b64);
    try testing.expectEqual(@as(u32, 1), bad_salt.iterations);
    try testing.expectError(error.InvalidFormat, parseServerFirst("r=nonce,s=!!,i=1"));

    const bad_final = try parseClientFinalWith(
        "c=!!,r=nonce,p=!!",
        .{ .validation = .trusted },
    );
    try testing.expectEqualStrings("!!", bad_final.proof_b64);
    try testing.expectEqualStrings("!!", bad_final.channel_binding_b64);
    try testing.expectError(error.InvalidFormat, parseClientFinal("c=!!,r=nonce,p=!!"));

    const bad_verifier = try parseServerFinalWith("v=!!", .{ .validation = .trusted });
    try testing.expectEqualStrings("!!", bad_verifier.verifier);
    try testing.expectError(error.InvalidFormat, parseServerFinal("v=!!"));
}

test "optional extensions are ignored" {
    const sf = try parseServerFirst("r=nonce,s=c2FsdA==,i=4096,x=ok");
    try testing.expectEqual(@as(u32, 4096), sf.iterations);
    try testing.expectError(
        error.ExtensionsNotSupported,
        parseServerFirst("r=nonce,s=c2FsdA==,i=4096,m=bad"),
    );
}

test "ABNF value and saslname accept UTF-8 and reject bad encodings" {
    // value-safe-char includes UTF8-2/3/4 and allows '=' in extensions.
    const parsed = try parseClientFirst("n,,n=us\xc3\xa9r,r=nonce,x=a=b,y=caf\xc3\xa9");
    try testing.expectEqualStrings("us\xc3\xa9r", parsed.username);
    try testing.expectError(
        error.InvalidUsernameEncoding,
        parseClientFirst("n,,n=us\xc3,r=nonce"),
    );
    try testing.expectError(
        error.InvalidUsernameEncoding,
        parseClientFirst("n,,n=\xed\xa0\x80,r=nonce"),
    );
    try testing.expectError(error.InvalidFormat, parseClientFirst("n,,n=user,r=nonce,x=\xff"));
    try testing.expectError(
        error.InvalidFormat,
        parseServerFirst("r=nonce,s=c2FsdA==,i=4096,x=\xff"),
    );
    try testing.expectError(error.InvalidFormat, parseClientFinal(
        "c=biws,r=nonce,x=\xc0\xaf,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
    ));
    try testing.expectError(
        error.InvalidFormat,
        parseServerFinal("e=bad\xff"),
    );
}
