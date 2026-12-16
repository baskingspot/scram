//! SCRAM-SHA-256 server exchange state machine.
//!
//! `acceptClientFirst` parses the client-first message and exposes the
//! authentication and authorization identities, so a general server can look
//! up the user's `StoredSecret`. Then `serverFirst` builds the server-first
//! message, `verifyClientFinal` checks the proof, and `Verified` carries the
//! server-final message and the recovered ClientKey.

const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const testing = std.testing;

const stdx = @import("stdx");
const base64 = stdx.base64.standard;
const buffer = stdx.buffer;

const kdf = @import("kdf.zig");
const Hash = kdf.Hash;
const Message = @import("message.zig");
const StoredSecret = @import("StoredSecret.zig");

/// The message capacity inherited from `message.max_message`.
pub const max_message = Message.max_message;

const Server = @This();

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

secret: StoredSecret = undefined,
mechanism: Mechanism = .plain,
allow_empty_username: bool = false,
has_binding: bool = false,
binding_name: buffer.Array(u8, max_message) = .empty,
binding_data: buffer.Array(u8, Message.max_channel_binding_data) = .empty,
server_nonce: buffer.Array(u8, max_message) = .empty,
nonce: buffer.Array(u8, max_message) = .empty,
client_first: buffer.Array(u8, max_message) = .empty,
server_first: buffer.Array(u8, max_message) = .empty,
client_binding: buffer.Array(u8, max_message) = .empty,
server_final: buffer.Array(u8, max_message) = .empty,
client_first_bare_offset: u16 = 0,
client_first_bare_len: u16 = 0,
client_nonce_offset: u16 = 0,
client_nonce_len: u16 = 0,
username_offset: u16 = 0,
username_len: u16 = 0,
authzid_offset: u16 = 0,
authzid_len: u16 = 0,
phase: Phase = .initial,

/// Prepare a server exchange with a server nonce suffix and configuration.
pub fn init(options: Options) !Server {
    var self: Server = .{
        .mechanism = options.mechanism,
        .allow_empty_username = options.allow_empty_username,
    };
    if (!Message.isValidNonce(options.nonce)) return error.InvalidFormat;
    if (options.nonce.len > max_message) return error.NoSpaceLeft;
    try self.server_nonce.appendSlice(options.nonce);

    if (options.channel_binding) |binding| {
        if (!Message.isValidChannelBindingName(binding.name)) return error.InvalidFormat;
        if (binding.data.len == 0) return error.InvalidFormat;
        if (binding.name.len > max_message) return error.NoSpaceLeft;
        if (binding.data.len > Message.max_channel_binding_data) {
            return error.NoSpaceLeft;
        }
        try self.binding_name.appendSlice(binding.name);
        try self.binding_data.appendSlice(binding.data);
        self.has_binding = true;
    }
    if (self.mechanism == .plus and !self.has_binding) {
        return error.InvalidConfiguration;
    }
    return self;
}

/// Parse `client_first`, validate the GS2 channel binding against the selected
/// mechanism, and expose the identities for lookup.
pub fn acceptClientFirst(self: *Server, client_first: []const u8) !void {
    if (self.phase != .initial) return error.InvalidState;
    if (client_first.len > max_message) return error.NoSpaceLeft;
    self.client_first.clear();
    try self.client_first.appendSlice(client_first);

    const parsed = try Message.parseClientFirstWith(self.client_first.constSlice(), .{
        .allow_empty_username = self.allow_empty_username,
    });
    const cbind_data: []const u8 = switch (parsed.flag) {
        .none => blk: {
            if (self.mechanism == .plus) return error.ChannelBindingRequired;
            break :blk &.{};
        },
        .not_offered => blk: {
            if (self.mechanism == .plus) return error.ChannelBindingRequired;
            if (self.has_binding) return error.ServerDoesSupportChannelBinding;
            break :blk &.{};
        },
        .used => |name| blk: {
            if (!self.has_binding) return error.ChannelBindingNotSupported;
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

    const first_base = self.client_first.constSlice().ptr;
    self.client_first_bare_offset = @intCast(
        @intFromPtr(parsed.bare.ptr) - @intFromPtr(first_base),
    );
    self.client_first_bare_len = @intCast(parsed.bare.len);
    self.client_nonce_offset = @intCast(@intFromPtr(parsed.nonce.ptr) - @intFromPtr(first_base));
    self.client_nonce_len = @intCast(parsed.nonce.len);
    self.username_offset = @intCast(@intFromPtr(parsed.username.ptr) - @intFromPtr(first_base));
    self.username_len = @intCast(parsed.username.len);
    if (parsed.authzid) |authzid_value| {
        self.authzid_offset = @intCast(
            @intFromPtr(authzid_value.ptr) - @intFromPtr(first_base),
        );
        self.authzid_len = @intCast(authzid_value.len);
    } else {
        self.authzid_len = 0;
    }
    self.phase = .accepted;
}

/// The escaped authentication identity from the client-first message, valid
/// after `acceptClientFirst`. Decode it with `message.unescapeName`.
pub fn username(self: *const Server) []const u8 {
    const first = self.client_first.constSlice();
    return first[self.username_offset..][0..self.username_len];
}

/// The escaped authorization identity from the client-first message, or null
/// when omitted. Valid after `acceptClientFirst`. Decode it with
/// `message.unescapeName`; the caller must authorize it.
pub fn authzid(self: *const Server) ?[]const u8 {
    if (self.authzid_len == 0) return null;
    const first = self.client_first.constSlice();
    return first[self.authzid_offset..][0..self.authzid_len];
}

/// Build the server-first-message from the accepted client-first message and
/// `secret`. Valid after `acceptClientFirst`.
pub fn serverFirst(self: *Server, secret: StoredSecret) ![]const u8 {
    if (self.phase != .accepted) return error.InvalidState;
    if (secret.iterations == 0 or secret.salt.len == 0) return error.InvalidFormat;
    if (secret.salt.len > Message.max_salt) return error.InvalidFormat;

    const first = self.client_first.constSlice();
    const client_nonce = first[self.client_nonce_offset..][0..self.client_nonce_len];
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
pub fn verifyClientFinal(self: *Server, client_final: []const u8) !Verified {
    if (self.phase != .first_sent) return error.InvalidState;
    errdefer self.phase = .failed;
    if (client_final.len > max_message) return error.NoSpaceLeft;
    const parsed = try Message.parseClientFinal(client_final);
    if (!mem.eql(u8, parsed.channel_binding_b64, self.client_binding.constSlice())) {
        return error.ChannelBindingsDontMatch;
    }
    if (!mem.eql(u8, parsed.nonce, self.nonce.constSlice())) return error.InvalidFormat;

    const proof_len = base64.decodedLen(parsed.proof_b64) catch return error.InvalidProof;
    if (proof_len != kdf.hash_length) return error.InvalidProof;
    var proof: Hash = undefined;
    const decoded = base64.decode(&proof, parsed.proof_b64) catch return error.InvalidProof;
    if (decoded.len != kdf.hash_length) return error.InvalidProof;

    const first = self.client_first.constSlice();
    const client_first_bare =
        first[self.client_first_bare_offset..][0..self.client_first_bare_len];
    const server_first = self.server_first.constSlice();
    var auth_storage: [Message.max_auth_message]u8 = undefined;
    var auth: buffer.Slice(u8) = .init(&auth_storage);
    try auth.appendSlice(client_first_bare);
    try auth.append(',');
    try auth.appendSlice(server_first);
    try auth.append(',');
    try auth.appendSlice(parsed.without_proof);

    var client_signature = kdf.clientSignature(&self.secret.stored_key, auth.constSlice());
    defer crypto.secureZero(u8, &client_signature);
    var recovered_key = kdf.recoverClientKey(&proof, &client_signature);
    var stored_key = kdf.storedKey(&recovered_key);
    defer crypto.secureZero(u8, &stored_key);
    if (!crypto.timing_safe.eql(Hash, stored_key, self.secret.stored_key)) {
        return error.InvalidProof;
    }

    var server_signature = kdf.serverSignature(&self.secret.server_key, auth.constSlice());
    defer crypto.secureZero(u8, &server_signature);
    self.server_final.clear();
    const built = try Message.buildServerFinal(
        self.server_final.unusedCapacitySlice(),
        &server_signature,
    );
    self.server_final.resize(built.len);
    self.phase = .verified;

    const result: Verified = .{
        .client_key = recovered_key,
        .server_final = self.server_final.constSlice(),
    };
    crypto.secureZero(u8, &recovered_key);
    return result;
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

const rfc_client_first = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
const rfc_server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
    "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
const rfc_client_final = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
    "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
const rfc_server_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

fn rfcSecret() !StoredSecret {
    const salt = [_]u8{
        0x5b, 0x6d, 0x99, 0x68, 0x9d, 0x12, 0x35, 0x8e,
        0xec, 0xa0, 0x4b, 0x14, 0x12, 0x36, 0xfa, 0x81,
    };
    return StoredSecret.fromPassword("pencil", &salt, 4096);
}

test "RFC 7677 server exchange" {
    var server: Server = try .init(.{
        .nonce = "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
    });
    try server.acceptClientFirst(rfc_client_first);
    try testing.expectEqualStrings(rfc_server_first, try server.serverFirst(try rfcSecret()));
    const verified = try server.verifyClientFinal(rfc_client_final);
    try testing.expectEqualStrings(rfc_server_final, verified.server_final);

    const expected_client_key = [_]u8{
        0xa6, 0x0f, 0xc9, 0x23, 0xd6, 0x7e, 0x86, 0x44,
        0xa9, 0x2d, 0x16, 0xb9, 0x6e, 0xda, 0x5e, 0xf4,
        0x65, 0x6b, 0x0c, 0x72, 0x5c, 0x48, 0x43, 0x74,
        0xbe, 0x25, 0x53, 0x55, 0x76, 0x99, 0x6e, 0x8b,
    };
    try testing.expectEqualSlices(u8, &expected_client_key, &verified.client_key);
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
    const secret = try rfcSecret();
    var server: Server = try .init(.{
        .nonce = "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
    });
    try server.acceptClientFirst(rfc_client_first);
    _ = try server.serverFirst(secret);
    const forged = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
        "p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    try testing.expectError(error.InvalidProof, server.verifyClientFinal(forged));
    try testing.expectError(
        error.InvalidState,
        server.verifyClientFinal(rfc_client_final),
    );
}

test "server rejects a wrong nonce and reports the RFC error values" {
    const secret = try rfcSecret();
    var server: Server = try .init(.{
        .nonce = "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
    });
    try server.acceptClientFirst(rfc_client_first);
    _ = try server.serverFirst(secret);
    const wrong_nonce = "c=biws,r=rOprNGfwEbeRWgbNEkqOwrong," ++
        "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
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
