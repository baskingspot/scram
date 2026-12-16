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
const Message = @import("message.zig");
const Span = @import("Span.zig");
const StoredSecret = @import("StoredSecret.zig");
const test_vectors = @import("test_vectors.zig");

/// The message capacity inherited from `message.max_message`.
pub const max_message = Message.max_message;

const Server = @This();

/// Errors returned by the server exchange state machine.
pub const Error = Message.Error || error{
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
pub const Mechanism = enum {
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
    channel_binding: ?Message.Binding = null,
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

const Phase = enum { initial, accepted, first_sent, verified, failed };

secret: StoredSecret,
mechanism: Mechanism,
allow_empty_username: bool,
binding_name: buffer.Array(u8, max_message),
binding_data: buffer.Array(u8, Message.max_channel_binding_data),
server_nonce: buffer.Array(u8, max_message),
nonce: buffer.Array(u8, max_message),
client_first: buffer.Array(u8, max_message),
server_first: buffer.Array(u8, max_message),
client_binding: buffer.Array(u8, max_message),
server_final: buffer.Array(u8, Message.server_final_length),
gs2_header_len: u16,
client_nonce: Span,
username_span: Span,
authzid_span: Span,
phase: Phase,

/// Prepare a server exchange with a server nonce suffix and configuration.
pub fn init(options: Options) Error!Server {
    var self: Server = .{
        .secret = undefined,
        .mechanism = options.mechanism,
        .allow_empty_username = options.allow_empty_username,
        .binding_name = .empty,
        .binding_data = .empty,
        .server_nonce = .empty,
        .nonce = .empty,
        .client_first = .empty,
        .server_first = .empty,
        .client_binding = .empty,
        .server_final = .empty,
        .gs2_header_len = 0,
        .client_nonce = .empty,
        .username_span = .empty,
        .authzid_span = .empty,
        .phase = .initial,
    };
    if (!Message.isValidNonce(options.nonce)) return error.InvalidFormat;
    try self.server_nonce.appendSlice(options.nonce);

    if (options.channel_binding) |binding| {
        if (!Message.isValidChannelBindingName(binding.name)) return error.InvalidFormat;
        if (binding.data.len == 0) return error.InvalidFormat;
        try self.binding_name.appendSlice(binding.name);
        try self.binding_data.appendSlice(binding.data);
    }
    if (self.mechanism == .plus and !self.hasBinding()) {
        return error.InvalidConfiguration;
    }
    return self;
}

fn hasBinding(self: *const Server) bool {
    return self.binding_name.len != 0;
}

/// Parse `client_first`, validate the GS2 channel binding against the selected
/// mechanism, and expose the identities for lookup.
pub fn acceptClientFirst(self: *Server, client_first: []const u8) Error!void {
    if (self.phase != .initial) return error.InvalidState;
    self.client_first.clear();
    try self.client_first.appendSlice(client_first);

    const first = self.client_first.constSlice();
    const parsed = try Message.parseClientFirstWith(first, .{
        .allow_empty_username = self.allow_empty_username,
    });
    const cbind_data: []const u8 = switch (parsed.flag) {
        .none => blk: {
            if (self.mechanism == .plus) return error.ChannelBindingRequired;
            break :blk &.{};
        },
        .not_offered => blk: {
            if (self.mechanism == .plus) return error.ChannelBindingRequired;
            if (self.hasBinding()) return error.ServerDoesSupportChannelBinding;
            break :blk &.{};
        },
        .used => |name| blk: {
            if (!self.hasBinding()) return error.ChannelBindingNotSupported;
            if (self.mechanism != .plus) return error.ChannelBindingUnexpected;
            if (!mem.eql(u8, self.binding_name.constSlice(), name)) {
                return error.UnsupportedChannelBindingType;
            }
            break :blk self.binding_data.constSlice();
        },
    };

    self.client_binding.clear();
    const cbind = try Message.channelBindingValue(
        self.client_binding.unusedCapacitySlice(),
        parsed.gs2_header,
        cbind_data,
    );
    self.client_binding.resize(cbind.len);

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
    assert(self.phase != .initial);
    return self.username_span.slice(self.client_first.constSlice());
}

/// The escaped authorization identity from the client-first message, or null
/// when omitted. Valid after `acceptClientFirst`. Decode it with
/// `message.unescapeName`; the caller must authorize it.
pub fn authzid(self: *const Server) ?[]const u8 {
    assert(self.phase != .initial);
    if (self.authzid_span.isEmpty()) return null;
    return self.authzid_span.slice(self.client_first.constSlice());
}

/// Build the server-first-message from the accepted client-first message and
/// `secret`. Valid after `acceptClientFirst`.
pub fn serverFirst(self: *Server, secret: StoredSecret) Error![]const u8 {
    if (self.phase != .accepted) return error.InvalidState;
    if (secret.iterations == 0 or secret.salt.len == 0) return error.InvalidFormat;
    if (secret.salt.len > Message.max_salt) return error.InvalidFormat;

    const client_nonce = self.client_nonce.slice(self.client_first.constSlice());
    if (client_nonce.len + self.server_nonce.len > max_message) return error.NoSpaceLeft;
    self.nonce.clear();
    try self.nonce.appendSlice(client_nonce);
    try self.nonce.appendSlice(self.server_nonce.constSlice());

    var salt_b64_buf: [base64.encodedLen(Message.max_salt)]u8 = undefined;
    const salt_b64 = base64.encode(&salt_b64_buf, secret.salt.constSlice());

    self.server_first.clear();
    const built = try Message.buildServerFirst(self.server_first.unusedCapacitySlice(), .{
        .nonce = self.nonce.constSlice(),
        .salt_b64 = salt_b64,
        .iterations = secret.iterations,
    });
    self.server_first.resize(built.len);
    self.secret = secret;
    self.phase = .first_sent;
    return self.server_first.constSlice();
}

/// Verify a client-final-message and return the server-final-message and the
/// recovered ClientKey.
///
/// A wrong channel-binding value, nonce, or proof returns a specific error.
/// Any failure ends the exchange; a later call returns `error.InvalidState`.
pub fn verifyClientFinal(self: *Server, client_final: []const u8) Error!Verified {
    if (self.phase != .first_sent) return error.InvalidState;
    errdefer self.phase = .failed;
    if (client_final.len > max_message) return error.NoSpaceLeft;
    const parsed = try Message.parseClientFinal(client_final);
    if (!mem.eql(u8, parsed.channel_binding_b64, self.client_binding.constSlice())) {
        return error.ChannelBindingsDontMatch;
    }
    if (!mem.eql(u8, parsed.nonce, self.nonce.constSlice())) return error.InvalidFormat;

    const proof = codec.decodeHash(parsed.proof_b64) catch unreachable;

    const auth: kdf.AuthMessage = .{
        .client_first_bare = self.client_first.constSlice()[self.gs2_header_len..],
        .server_first = self.server_first.constSlice(),
        .client_final_without_proof = parsed.without_proof,
    };

    var client_signature = kdf.clientSignatureParts(&self.secret.stored_key, auth);
    defer crypto.secureZero(u8, &client_signature);
    var recovered_key = kdf.recoverClientKey(&proof, &client_signature);
    defer crypto.secureZero(u8, &recovered_key);
    var stored_key = kdf.storedKey(&recovered_key);
    defer crypto.secureZero(u8, &stored_key);
    if (!crypto.timing_safe.eql(Hash, stored_key, self.secret.stored_key)) {
        return error.InvalidProof;
    }

    var server_signature = kdf.serverSignatureParts(&self.secret.server_key, auth);
    defer crypto.secureZero(u8, &server_signature);
    self.server_final.clear();
    const built = try Message.buildServerFinal(
        self.server_final.unusedCapacitySlice(),
        &server_signature,
    );
    self.server_final.resize(built.len);
    self.phase = .verified;

    return .{
        .client_key = recovered_key,
        .server_final = self.server_final.constSlice(),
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
    const binding: Message.Binding = .{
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
