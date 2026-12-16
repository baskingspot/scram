//! SCRAM-SHA-256 server exchange state machine.
//!
//! `acceptClientFirst` parses the client-first message and exposes the
//! authentication and authorization identities, so a general server can look
//! up the user's `StoredSecret`. Then `serverFirst` builds the server-first
//! message, `verifyClientFinal` checks the proof, and `Verified` carries the
//! server-final message and the recovered ClientKey.

const std = @import("std");
const crypto = std.crypto;
const assert = std.debug.assert;
const mem = std.mem;
const testing = std.testing;

const stdx = @import("stdx");
const base64 = stdx.base64.standard;
const buffer = stdx.buffer;

const codec = @import("codec.zig");
const kdf = @import("kdf.zig");
const Hash = kdf.Hash;
const message = @import("message.zig");
const Span = @import("Span.zig");
const StoredSecret = @import("StoredSecret.zig");
const test_vectors = @import("test_vectors.zig");

/// The message capacity inherited from `message.max_message`.
pub const max_message = message.max_message;

const Server = @This();

/// Errors returned by the server exchange state machine.
pub const Error = message.Error || error{
    InvalidConfiguration,
    InvalidState,
    ChannelBindingRequired,
    ChannelBindingNotSupported,
    ChannelBindingUnexpected,
    ServerDoesSupportChannelBinding,
    UnsupportedChannelBindingType,
    ChannelBindingsDontMatch,
    InvalidProof,
};

/// The SASL mechanism selected for this exchange.
pub const Mechanism = enum(u1) {
    /// SCRAM-SHA-256: no channel binding. A `p` flag is rejected; `y` is a
    /// downgrade when the server has a binding.
    plain,
    /// SCRAM-SHA-256-PLUS: channel binding required. The client must send `p`
    /// naming the configured binding.
    plus,
};

/// Server construction options.
// ast-grep-ignore: public-struct-field-default -- options bag: callers set only the knobs they use
pub const Options = struct {
    /// The server nonce suffix appended to the client nonce. Printable ASCII
    /// excluding comma, non-empty. Callers generate it from random bytes.
    nonce: []const u8,
    /// The channel binding this server supports, if any. When null, `p=`
    /// fails and `n` and `y` are accepted on the plain mechanism. When
    /// non-null, `y` fails as a downgrade, and `p=` is accepted only with the
    /// plus mechanism and this binding's name.
    channel_binding: ?message.Binding = null,
    /// The mechanism the client selected.
    mechanism: Mechanism = .plain,
    /// Accept an empty username (`n=`) for a protocol that carries the
    /// identity out of band, such as PostgreSQL.
    allow_empty_username: bool = false,
};

/// The result of a verified client-final message.
pub const Verified = struct {
    /// The recovered ClientKey, usable by a proxy to authenticate upstream
    /// without re-deriving PBKDF2.
    client_key: Hash,
    /// The server-final-message bytes. Valid while the `Server` lives.
    server_final: []const u8,
};

const Phase = enum(u8) { cleared, initial, accepted, first_sent, verified, failed };

const ConfigFlags = packed struct(u8) {
    mechanism: Mechanism,
    allow_empty_username: bool,
    _pad: u6 = 0,
};

const BindingConfig = struct {
    name: buffer.Array(u8, message.max_channel_binding_name),
    data: buffer.Array(u8, message.max_channel_binding_data),
    flags: ConfigFlags,
};

/// `config` is live only in `.initial`; `client_binding` is live in `.accepted`
/// and `.first_sent`.
const BindingSlot = union {
    config: BindingConfig,
    client_binding: buffer.Array(u8, max_message),
};

const FirstSent = struct {
    server_first: buffer.Array(u8, max_message),
    stored_key: Hash,
    server_key: Hash,
    combined_nonce_len: u16,
};

/// `server_nonce` is live in `.initial`/`.accepted`; `first_sent` is live in
/// `.first_sent`; `server_final` is live in `.verified`.
const ExchangeSlot = union {
    server_nonce: buffer.Array(u8, max_message),
    first_sent: FirstSent,
    server_final: buffer.Array(u8, message.server_final_length),
};

client_first: buffer.Array(u8, max_message),
binding: BindingSlot,
exchange: ExchangeSlot,
gs2_header_len: u16,
client_nonce: Span,
username_span: Span,
authzid_span: Span,
phase: Phase,

/// Prepare a server exchange with a server nonce suffix and configuration.
pub fn init(options: Options) Error!Server {
    var server_nonce: buffer.Array(u8, max_message) = .empty;
    if (!message.isValidNonce(options.nonce)) return error.InvalidFormat;
    try server_nonce.appendSlice(options.nonce);

    var config: BindingConfig = .{
        .name = .empty,
        .data = .empty,
        .flags = .{
            .mechanism = options.mechanism,
            .allow_empty_username = options.allow_empty_username,
        },
    };
    if (options.channel_binding) |binding| {
        if (!message.isValidChannelBindingName(binding.name)) return error.InvalidFormat;
        if (binding.data.len == 0) return error.InvalidFormat;
        try config.name.appendSlice(binding.name);
        try config.data.appendSlice(binding.data);
    }
    if (options.mechanism == .plus and config.name.len == 0) {
        return error.InvalidConfiguration;
    }

    return .{
        .client_first = .empty,
        .binding = .{ .config = config },
        .exchange = .{ .server_nonce = server_nonce },
        .gs2_header_len = 0,
        .client_nonce = .empty,
        .username_span = .empty,
        .authzid_span = .empty,
        .phase = .initial,
    };
}

/// Parse `client_first`, validate the GS2 channel binding against the selected
/// mechanism, and expose the identities for lookup.
pub fn acceptClientFirst(self: *Server, client_first: []const u8) Error!void {
    if (self.phase != .initial) return error.InvalidState;
    self.client_first.clear();
    try self.client_first.appendSlice(client_first);

    const config = &self.binding.config;
    const has_binding = config.name.len != 0;
    const first = self.client_first.constSlice();
    const parsed = try message.parseClientFirstWith(first, .{
        .allow_empty_username = config.flags.allow_empty_username,
    });
    const cbind_data: []const u8 = switch (parsed.flag) {
        .none => blk: {
            if (config.flags.mechanism == .plus) return error.ChannelBindingRequired;
            break :blk &.{};
        },
        .not_offered => blk: {
            if (config.flags.mechanism == .plus) return error.ChannelBindingRequired;
            if (has_binding) return error.ServerDoesSupportChannelBinding;
            break :blk &.{};
        },
        .used => |name| blk: {
            if (!has_binding) return error.ChannelBindingNotSupported;
            if (config.flags.mechanism != .plus) return error.ChannelBindingUnexpected;
            if (!mem.eql(u8, config.name.constSlice(), name)) {
                return error.UnsupportedChannelBindingType;
            }
            break :blk config.data.constSlice();
        },
    };

    var client_binding: buffer.Array(u8, max_message) = .empty;
    const cbind = try message.channelBindingValue(
        client_binding.unusedCapacitySlice(),
        parsed.gs2_header,
        cbind_data,
    );
    client_binding.resize(cbind.len);

    crypto.secureZero(u8, config.data.slice());
    self.binding = .{ .client_binding = client_binding };
    self.gs2_header_len = @intCast(parsed.gs2_header.len);
    self.client_nonce = .from(first, parsed.nonce);
    self.username_span = .from(first, parsed.username);
    self.authzid_span = if (parsed.authzid) |authzid_value|
        .from(first, authzid_value)
    else
        .empty;
    self.phase = .accepted;
}

/// The escaped authentication identity from the client-first message, valid
/// after `acceptClientFirst`. Decode it with `message.unescapeName`.
pub fn username(self: *const Server) []const u8 {
    assert(self.phase != .cleared);
    assert(self.phase != .initial);
    return self.username_span.slice(self.client_first.constSlice());
}

/// The escaped authorization identity from the client-first message, or null
/// when omitted. Valid after `acceptClientFirst`. Decode it with
/// `message.unescapeName`; the caller must authorize it.
pub fn authzid(self: *const Server) ?[]const u8 {
    assert(self.phase != .cleared);
    assert(self.phase != .initial);
    if (self.authzid_span.isEmpty()) return null;
    return self.authzid_span.slice(self.client_first.constSlice());
}

/// Build the server-first-message from the accepted client-first message and
/// `secret`. Valid after `acceptClientFirst`.
pub fn serverFirst(self: *Server, secret: StoredSecret) Error![]const u8 {
    if (self.phase != .accepted) return error.InvalidState;
    if (secret.iterations == 0 or secret.salt.len == 0) return error.InvalidFormat;
    if (secret.salt.len > message.max_salt) return error.InvalidFormat;

    const client_nonce = self.client_nonce.slice(self.client_first.constSlice());
    const server_nonce = self.exchange.server_nonce.constSlice();
    const combined_len = client_nonce.len + server_nonce.len;
    if (combined_len > max_message) return error.NoSpaceLeft;

    var combined_nonce: [max_message]u8 = undefined;
    @memcpy(combined_nonce[0..client_nonce.len], client_nonce);
    @memcpy(combined_nonce[client_nonce.len..][0..server_nonce.len], server_nonce);

    var salt_b64_buf: [base64.encodedLen(message.max_salt)]u8 = undefined;
    const salt_b64 = base64.encode(&salt_b64_buf, secret.salt.constSlice());

    var server_first: buffer.Array(u8, max_message) = .empty;
    const built = try message.buildServerFirst(server_first.unusedCapacitySlice(), .{
        .nonce = combined_nonce[0..combined_len],
        .salt_b64 = salt_b64,
        .iterations = secret.iterations,
    });
    server_first.resize(built.len);

    self.exchange = .{ .first_sent = .{
        .server_first = server_first,
        .stored_key = secret.stored_key,
        .server_key = secret.server_key,
        .combined_nonce_len = @intCast(combined_len),
    } };
    self.phase = .first_sent;
    return self.exchange.first_sent.server_first.constSlice();
}

/// Verify a client-final-message and return the server-final-message and the
/// recovered ClientKey.
///
/// A wrong channel-binding value, nonce, or proof returns a specific error.
/// Any failure ends the exchange; a later call returns `error.InvalidState`.
pub fn verifyClientFinal(self: *Server, client_final: []const u8) Error!Verified {
    if (self.phase != .first_sent) return error.InvalidState;
    const fs = &self.exchange.first_sent;
    errdefer {
        crypto.secureZero(u8, &fs.stored_key);
        crypto.secureZero(u8, &fs.server_key);
        self.phase = .failed;
    }
    if (client_final.len > max_message) return error.NoSpaceLeft;
    const parsed = try message.parseClientFinal(client_final);
    if (!mem.eql(u8, parsed.channel_binding_b64, self.binding.client_binding.constSlice())) {
        return error.ChannelBindingsDontMatch;
    }
    const server_first = fs.server_first.constSlice();
    const expected_nonce = server_first["r=".len..][0..fs.combined_nonce_len];
    if (!mem.eql(u8, parsed.nonce, expected_nonce)) return error.InvalidFormat;

    const proof = codec.decodeHash(parsed.proof_b64) catch unreachable;

    const auth: kdf.AuthMessage = .{
        .client_first_bare = self.client_first.constSlice()[self.gs2_header_len..],
        .server_first = server_first,
        .client_final_without_proof = parsed.without_proof,
    };

    var client_signature = kdf.clientSignatureParts(&fs.stored_key, auth);
    defer crypto.secureZero(u8, &client_signature);
    var recovered_key = kdf.recoverClientKey(&proof, &client_signature);
    defer crypto.secureZero(u8, &recovered_key);
    var stored_key = kdf.storedKey(&recovered_key);
    defer crypto.secureZero(u8, &stored_key);
    if (!crypto.timing_safe.eql(Hash, stored_key, fs.stored_key)) {
        return error.InvalidProof;
    }

    var server_signature = kdf.serverSignatureParts(&fs.server_key, auth);
    defer crypto.secureZero(u8, &server_signature);
    var server_final: buffer.Array(u8, message.server_final_length) = .empty;
    const built = try message.buildServerFinal(
        server_final.unusedCapacitySlice(),
        &server_signature,
    );
    server_final.resize(built.len);

    crypto.secureZero(u8, &fs.stored_key);
    crypto.secureZero(u8, &fs.server_key);
    self.exchange = .{ .server_final = server_final };
    self.phase = .verified;

    return .{
        .client_key = recovered_key,
        .server_final = self.exchange.server_final.constSlice(),
    };
}

/// Wipe the stored secret, binding data, and buffered messages.
pub fn clear(self: *Server) void {
    crypto.secureZero(u8, mem.asBytes(self));
}

/// The RFC 5802 `server-error-value` for an error this exchange can return.
pub fn errorValue(err: anyerror) []const u8 {
    return switch (err) {
        error.ExtensionsNotSupported => "extensions-not-supported",
        error.InvalidProof => "invalid-proof",
        error.ChannelBindingsDontMatch => "channel-bindings-dont-match",
        error.ServerDoesSupportChannelBinding => "server-does-support-channel-binding",
        error.ChannelBindingNotSupported => "channel-binding-not-supported",
        error.UnsupportedChannelBindingType => "unsupported-channel-binding-type",
        error.InvalidUsernameEncoding => "invalid-username-encoding",
        else => "other-error",
    };
}

test "RFC 7677 server exchange" {
    var server: Server = try .init(.{
        .nonce = test_vectors.server_nonce,
    });
    defer server.clear();
    try server.acceptClientFirst(test_vectors.client_first);
    try testing.expectEqualStrings(
        test_vectors.server_first,
        try server.serverFirst(try test_vectors.storedSecret()),
    );
    const verified = try server.verifyClientFinal(test_vectors.client_final);
    try testing.expectEqualStrings(test_vectors.server_final, verified.server_final);
    try testing.expectEqualSlices(u8, &test_vectors.client_key, &verified.client_key);
}

test "server rejects a channel-binding downgrade and bad binding data" {
    const binding_data: [32]u8 = @splat(0x42);
    const binding: message.Binding = .{
        .name = "tls-server-end-point",
        .data = &binding_data,
    };
    var downgrade: Server = try .init(.{
        .nonce = "server",
        .channel_binding = binding,
    });
    try testing.expectError(
        error.ServerDoesSupportChannelBinding,
        downgrade.acceptClientFirst("y,,n=user,r=client"),
    );

    var no_binding: Server = try .init(.{
        .nonce = "server",
    });
    try testing.expectError(
        error.ChannelBindingNotSupported,
        no_binding.acceptClientFirst("p=tls-server-end-point,,n=user,r=client"),
    );

    var wrong_name: Server = try .init(.{
        .nonce = "server",
        .channel_binding = binding,
        .mechanism = .plus,
    });
    try testing.expectError(
        error.UnsupportedChannelBindingType,
        wrong_name.acceptClientFirst("p=tls-unique,,n=user,r=client"),
    );

    var plain_with_p: Server = try .init(.{
        .nonce = "server",
        .channel_binding = binding,
    });
    try testing.expectError(
        error.ChannelBindingUnexpected,
        plain_with_p.acceptClientFirst("p=tls-server-end-point,,n=user,r=client"),
    );

    var plus_with_n: Server = try .init(.{
        .nonce = "server",
        .channel_binding = binding,
        .mechanism = .plus,
    });
    try testing.expectError(
        error.ChannelBindingRequired,
        plus_with_n.acceptClientFirst("n,,n=user,r=client"),
    );
}

test "server rejects a forged proof and ends the exchange" {
    const secret = try test_vectors.storedSecret();
    var server: Server = try .init(.{
        .nonce = test_vectors.server_nonce,
    });
    try server.acceptClientFirst(test_vectors.client_first);
    _ = try server.serverFirst(secret);
    const forged = test_vectors.client_final_without_proof ++
        ",p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    try testing.expectError(error.InvalidProof, server.verifyClientFinal(forged));
    try testing.expectError(
        error.InvalidState,
        server.verifyClientFinal(test_vectors.client_final),
    );
}

test "server rejects a wrong nonce and reports the RFC error values" {
    const secret = try test_vectors.storedSecret();
    var server: Server = try .init(.{
        .nonce = test_vectors.server_nonce,
    });
    try server.acceptClientFirst(test_vectors.client_first);
    _ = try server.serverFirst(secret);
    const wrong_nonce = "c=biws,r=" ++ test_vectors.client_nonce ++
        "wrong,p=" ++ test_vectors.proof_b64;
    const err = server.verifyClientFinal(wrong_nonce);
    try testing.expectError(error.InvalidFormat, err);
    try testing.expectEqualStrings("other-error", Server.errorValue(error.InvalidFormat));
    try testing.expectEqualStrings(
        "invalid-proof",
        Server.errorValue(error.InvalidProof),
    );
    try testing.expectEqualStrings(
        "server-does-support-channel-binding",
        Server.errorValue(error.ServerDoesSupportChannelBinding),
    );
}

test "server exposes the parsed identity after acceptClientFirst" {
    var server: Server = try .init(.{ .nonce = "server" });
    const first = "n,a=admin,n=a=2Cb=3Dc,r=rOprNGfwEbeRWgbNEkqO";
    try server.acceptClientFirst(first);
    try testing.expectEqualStrings("a=2Cb=3Dc", server.username());
    try testing.expectEqualStrings("admin", server.authzid().?);
}

test "server init rejects invalid configuration" {
    const binding_data: [32]u8 = @splat(0x42);
    try testing.expectError(error.InvalidFormat, Server.init(.{ .nonce = "" }));
    try testing.expectError(error.InvalidFormat, Server.init(.{ .nonce = "a,b" }));
    try testing.expectError(
        error.InvalidFormat,
        Server.init(.{
            .nonce = "server",
            .channel_binding = .{ .name = "tls-server-end-point", .data = "" },
        }),
    );
    try testing.expectError(
        error.InvalidConfiguration,
        Server.init(.{ .nonce = "server", .mechanism = .plus }),
    );
    _ = try Server.init(.{
        .nonce = "server",
        .channel_binding = .{ .name = "tls-server-end-point", .data = &binding_data },
        .mechanism = .plus,
    });
}

test "server size and alignment budget" {
    try testing.expect(@sizeOf(Server) <= 1664);
    try testing.expect(@alignOf(Server) <= 4);
}
