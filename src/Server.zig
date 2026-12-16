//! SCRAM-SHA-256 server exchange state machine.
//!
//! Parses the client-first message, builds the server-first message from a
//! `StoredSecret`, verifies the client proof, and builds the server-final
//! message. The recovered ClientKey is returned so a proxy can reuse it.

const std = @import("std");
const crypto = std.crypto;
const assert = std.debug.assert;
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

/// Server construction options.
pub const Options = struct {
    /// The verifier for the authentication identity.
    secret: StoredSecret,
    /// The server nonce suffix appended to the client nonce. Printable ASCII
    /// excluding comma, non-empty. Callers generate it from random bytes.
    nonce: []const u8,
    /// The channel binding this server supports, if any. When null, `p=`
    /// fails and `n` and `y` are accepted. When non-null, `p=` must name this
    /// binding, `y` fails as a downgrade, and `n` is accepted.
    channel_binding: ?Message.Binding = null,
};

/// The result of a verified client-final message.
pub const Verified = struct {
    /// The recovered ClientKey, usable by a proxy to authenticate upstream
    /// without re-deriving PBKDF2.
    client_key: Hash,
    /// The server-final-message bytes. Valid while the `Server` lives.
    server_final: []const u8,
};

const Phase = enum { initial, first_sent, verified };

secret: StoredSecret,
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
phase: Phase = .initial,

/// Prepare a server exchange with a stored secret and server nonce suffix.
pub fn init(options: Options) !Server {
    var self: Server = .{
        .secret = options.secret,
    };
    if (self.secret.iterations == 0 or self.secret.salt.len == 0) {
        return error.InvalidFormat;
    }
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
    return self;
}

/// Parse `client_first` and return the server-first-message bytes.
pub fn serverFirst(self: *Server, client_first: []const u8) ![]const u8 {
    assert(self.phase == .initial);
    if (client_first.len > max_message) return error.NoSpaceLeft;
    self.client_first.clear();
    try self.client_first.appendSlice(client_first);

    const parsed = try Message.parseClientFirst(self.client_first.constSlice());
    const cbind_data: []const u8 = switch (parsed.flag) {
        .none => &.{},
        .not_offered => if (self.has_binding) return error.InvalidFormat else &.{},
        .used => |name| blk: {
            if (!self.has_binding) return error.InvalidFormat;
            if (!mem.eql(u8, self.binding_name.constSlice(), name)) {
                return error.InvalidFormat;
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

    if (parsed.nonce.len + self.server_nonce.len > max_message) return error.NoSpaceLeft;
    self.nonce.clear();
    try self.nonce.appendSlice(parsed.nonce);
    try self.nonce.appendSlice(self.server_nonce.constSlice());

    var salt_b64_buf: [base64.encodedLen(Message.max_salt)]u8 = undefined;
    const salt_b64 = base64.encode(&salt_b64_buf, self.secret.salt.constSlice());

    self.server_first.clear();
    const built = try Message.buildServerFirst(self.server_first.unusedCapacitySlice(), .{
        .nonce = self.nonce.constSlice(),
        .salt_b64 = salt_b64,
        .iterations = self.secret.iterations,
    });
    self.server_first.resize(built.len);

    self.client_first_bare_offset = @intCast(parsed.gs2_header.len);
    self.client_first_bare_len = @intCast(parsed.bare.len);
    self.phase = .first_sent;
    return self.server_first.constSlice();
}

/// Verify a client-final-message and return the server-final-message and the
/// recovered ClientKey.
///
/// A wrong channel-binding value, nonce, or proof returns
/// `error.InvalidFormat`.
pub fn verifyClientFinal(self: *Server, client_final: []const u8) !Verified {
    assert(self.phase == .first_sent);
    if (client_final.len > max_message) return error.NoSpaceLeft;
    const parsed = try Message.parseClientFinal(client_final);
    if (!mem.eql(u8, parsed.channel_binding_b64, self.client_binding.constSlice())) {
        return error.InvalidFormat;
    }
    if (!mem.eql(u8, parsed.nonce, self.nonce.constSlice())) return error.InvalidFormat;

    const proof_len = base64.decodedLen(parsed.proof_b64) catch return error.InvalidFormat;
    if (proof_len != kdf.hash_length) return error.InvalidFormat;
    var proof: Hash = undefined;
    const decoded = base64.decode(&proof, parsed.proof_b64) catch return error.InvalidFormat;
    if (decoded.len != kdf.hash_length) return error.InvalidFormat;

    const client_first = self.client_first.constSlice();
    const client_first_bare =
        client_first[self.client_first_bare_offset..][0..self.client_first_bare_len];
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
        return error.InvalidFormat;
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
        .secret = try rfcSecret(),
        .nonce = "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
    });
    try testing.expectEqualStrings(rfc_server_first, try server.serverFirst(rfc_client_first));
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
    const secret = try StoredSecret.fromPassword("pencil", "salt", 4096);

    var downgrade: Server = try .init(.{
        .secret = secret,
        .nonce = "server",
        .channel_binding = binding,
    });
    try testing.expectError(
        error.InvalidFormat,
        downgrade.serverFirst("y,,n=user,r=client"),
    );

    var no_binding: Server = try .init(.{
        .secret = secret,
        .nonce = "server",
    });
    try testing.expectError(
        error.InvalidFormat,
        no_binding.serverFirst("p=tls-server-end-point,,n=user,r=client"),
    );

    var wrong_name: Server = try .init(.{
        .secret = secret,
        .nonce = "server",
        .channel_binding = binding,
    });
    try testing.expectError(
        error.InvalidFormat,
        wrong_name.serverFirst("p=tls-unique,,n=user,r=client"),
    );
}

test "server rejects a forged proof" {
    const secret = try rfcSecret();
    var server: Server = try .init(.{
        .secret = secret,
        .nonce = "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
    });
    _ = try server.serverFirst(rfc_client_first);
    const forged = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
        "p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    try testing.expectError(error.InvalidFormat, server.verifyClientFinal(forged));
}

test "server init rejects invalid configuration" {
    const secret = try rfcSecret();
    try testing.expectError(error.InvalidFormat, Server.init(.{ .secret = secret, .nonce = "" }));
    try testing.expectError(
        error.InvalidFormat,
        Server.init(.{ .secret = secret, .nonce = "a,b" }),
    );
    try testing.expectError(
        error.InvalidFormat,
        Server.init(.{
            .secret = secret,
            .nonce = "server",
            .channel_binding = .{ .name = "tls-server-end-point", .data = "" },
        }),
    );
}
