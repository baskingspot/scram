//! SCRAM-SHA-256 client exchange state machine.
//!
//! Builds the client-first message, parses the server-first message, derives
//! the proof (blocking or in bounded PBKDF2 steps), builds the client-final
//! message, and verifies the server-final signature.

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
const Pbkdf2 = @import("Pbkdf2.zig");
const Span = @import("Span.zig");
const test_vectors = @import("test_vectors.zig");

/// The message capacity inherited from `message.max_message`.
pub const max_message = Message.max_message;

const Client = @This();

/// Errors returned by the client exchange state machine.
pub const Error = Message.Error || error{
    InvalidState,
    ServerError,
};

/// The largest server iteration count a client accepts. RFC 5802 sets no
/// maximum, and a hostile server can send a large count to pin a core in
/// PBKDF2. 2^20 is 256 times PostgreSQL's default of 4096.
pub const max_iterations: u32 = 1 << 20;

/// Client construction options.
// ast-grep-ignore: public-struct-field-default -- options bag: callers set only the knobs they use
pub const Options = struct {
    /// The unescaped authentication identity. Empty sends `n=` and requires
    /// `allow_empty_username`; PostgreSQL clients use that because the startup
    /// message names the user.
    username: []const u8,
    /// Accept an empty username for a protocol that carries the identity out
    /// of band, such as PostgreSQL.
    allow_empty_username: bool = false,
    /// The unescaped authorization identity, if any.
    authzid: ?[]const u8 = null,
    /// The client nonce. Printable ASCII excluding comma, non-empty. Callers
    /// generate it from random bytes; this library performs no IO.
    nonce: []const u8,
    /// How the client uses GS2 channel binding.
    channel_binding: Message.ChannelBindingMode = .none,
};

const Phase = enum { initial, deriving, derived, final_ready };

client_first: buffer.Array(u8, max_message),
channel_binding: buffer.Array(u8, max_message),
server_first: buffer.Array(u8, max_message),
client_final: buffer.Array(u8, max_message),
expected_server_signature: Hash,
pbkdf2: Pbkdf2,
phase: Phase,
gs2_header_len: u16,
client_nonce: Span,
server_nonce: Span,

/// Start an exchange and build the client-first message.
pub fn init(options: Options) Error!Client {
    var self: Client = .{
        .client_first = .empty,
        .channel_binding = .empty,
        .server_first = .empty,
        .client_final = .empty,
        .expected_server_signature = undefined,
        .pbkdf2 = undefined,
        .phase = .initial,
        .gs2_header_len = 0,
        .client_nonce = .empty,
        .server_nonce = .empty,
    };

    const built = try Message.buildClientFirst(self.client_first.unusedCapacitySlice(), .{
        .username = options.username,
        .allow_empty_username = options.allow_empty_username,
        .nonce = options.nonce,
        .authzid = options.authzid,
        .channel_binding = options.channel_binding,
    });
    self.client_first.resize(built.message.len);
    self.gs2_header_len = @intCast(built.gs2_header.len);
    self.client_nonce = .{
        .offset = @intCast(built.message.len - options.nonce.len),
        .len = @intCast(options.nonce.len),
    };

    const binding_data: []const u8 = switch (options.channel_binding) {
        .used => |binding| binding.data,
        else => &.{},
    };
    const gs2_header = self.client_first.constSlice()[0..self.gs2_header_len];
    const value = try Message.channelBindingValue(
        self.channel_binding.unusedCapacitySlice(),
        gs2_header,
        binding_data,
    );
    self.channel_binding.resize(value.len);

    return self;
}

/// The client-first-message bytes to send to the server.
pub fn initialResponse(self: *const Client) []const u8 {
    return self.client_first.constSlice();
}

/// Complete the exchange in one call: parse `server_first`, derive the keys,
/// and return the client-final-message.
///
/// Use `beginFinalResponse`, `step`, and `finishFinalResponse` instead when
/// the caller's event loop must stay responsive during PBKDF2.
pub fn finalResponse(
    self: *Client,
    server_first: []const u8,
    password: []const u8,
) Error![]const u8 {
    try self.beginFinalResponse(server_first, password);
    assert(self.step(self.pbkdf2.rounds));
    return self.finishFinalResponse();
}

/// Parse `server_first`, validate its nonce and iteration count, and start
/// incremental PBKDF2 derivation.
///
/// The password is expanded into keyed HMAC state here, so the caller can
/// release or wipe it as soon as this returns.
pub fn beginFinalResponse(
    self: *Client,
    server_first: []const u8,
    password: []const u8,
) Error!void {
    if (self.phase != .initial) return error.InvalidState;
    self.server_first.clear();
    try self.server_first.appendSlice(server_first);

    const parsed = try Message.parseServerFirst(self.server_first.constSlice());
    if (parsed.iterations > max_iterations) return error.InvalidFormat;

    const client_nonce = self.client_nonce.slice(self.client_first.constSlice());
    if (!mem.startsWith(u8, parsed.nonce, client_nonce)) return error.InvalidFormat;

    const channel_binding = self.channel_binding.constSlice();
    const final_needed = "c=".len + channel_binding.len + ",r=".len + parsed.nonce.len +
        ",p=".len + base64.encodedLen(kdf.hash_length);
    if (final_needed > max_message) return error.NoSpaceLeft;

    self.server_nonce = .from(self.server_first.constSlice(), parsed.nonce);

    var salt_buf: [Message.max_salt]u8 = undefined;
    const salt = codec.decodeSalt(&salt_buf, parsed.salt_b64) catch unreachable;

    self.pbkdf2 = Pbkdf2.init(password, salt, parsed.iterations) catch unreachable;
    self.phase = .deriving;
}

/// Run up to `iterations` PBKDF2 steps. Returns true when derivation is done;
/// call `finishFinalResponse` after that. A count of zero performs no work
/// and reports whether the derivation is already complete.
pub fn step(self: *Client, iterations: u32) bool {
    assert(self.phase == .deriving);
    const done = self.pbkdf2.step(iterations);
    if (done) self.phase = .derived;
    return done;
}

/// Build the client-final-message from the completed derivation and remember
/// the expected ServerSignature for `verifyServerFinal`.
pub fn finishFinalResponse(self: *Client) Error![]const u8 {
    if (self.phase != .derived) return error.InvalidState;
    var salted_password = self.pbkdf2.result();
    defer crypto.secureZero(u8, &salted_password);
    self.pbkdf2.clear();

    var keys = kdf.keysFromSaltedPassword(&salted_password);
    defer crypto.secureZero(u8, mem.asBytes(&keys));

    const client_first = self.client_first.constSlice();
    const client_first_bare = client_first[self.gs2_header_len..];
    const server_first = self.server_first.constSlice();
    const server_nonce = self.server_nonce.slice(server_first);

    self.client_final.clear();
    const out = self.client_final.unusedCapacitySlice();
    const without_proof = try Message.buildClientFinalWithoutProof(
        out,
        self.channel_binding.constSlice(),
        server_nonce,
    );

    const auth: kdf.AuthMessage = .{
        .client_first_bare = client_first_bare,
        .server_first = server_first,
        .client_final_without_proof = without_proof,
    };

    var client_signature = kdf.clientSignatureParts(&keys.stored_key, auth);
    defer crypto.secureZero(u8, &client_signature);
    var proof = kdf.clientProof(&keys.client_key, &client_signature);
    defer crypto.secureZero(u8, &proof);
    self.expected_server_signature = kdf.serverSignatureParts(&keys.server_key, auth);

    const built = try Message.appendClientProof(out, without_proof.len, &proof);
    self.client_final.resize(built.message.len);
    self.phase = .final_ready;
    return self.client_final.constSlice();
}

/// Verify a server-final-message against the remembered ServerSignature.
///
/// A server error (`e=`) returns `error.ServerError`; a malformed message or a
/// signature that does not match returns `error.InvalidFormat`.
pub fn verifyServerFinal(self: *const Client, server_final: []const u8) Error!void {
    if (self.phase != .final_ready) return error.InvalidState;
    const parsed = try Message.parseServerFinal(server_final);
    const verifier_b64 = switch (parsed) {
        .verifier => |value| value,
        .server_error => return error.ServerError,
    };
    const received = codec.decodeHash(verifier_b64) catch unreachable;
    if (!crypto.timing_safe.eql(Hash, received, self.expected_server_signature)) {
        return error.InvalidFormat;
    }
}

/// Wipe any in-flight PBKDF2 key state, expected signature, and buffered
/// messages. Call this before dropping a client abandoned mid-derivation.
pub fn clear(self: *Client) void {
    crypto.secureZero(u8, mem.asBytes(self));
}

test "RFC 7677 client exchange" {
    var client: Client = try .init(.{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer client.clear();
    try testing.expectEqualStrings(test_vectors.client_first, client.initialResponse());
    const final = try client.finalResponse(test_vectors.server_first, test_vectors.password);
    try testing.expectEqualStrings(test_vectors.client_final, final);
    try client.verifyServerFinal(test_vectors.server_final);
    try testing.expectError(
        error.InvalidFormat,
        client.verifyServerFinal("v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
    );
    try testing.expectError(error.ServerError, client.verifyServerFinal("e=invalid-proof"));
}

test "incremental client exchange matches the RFC 7677 vector" {
    var client: Client = try .init(.{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer client.clear();
    try client.beginFinalResponse(test_vectors.server_first, test_vectors.password);
    var done = false;
    while (!done) done = client.step(64);
    try testing.expectEqualStrings(test_vectors.client_final, try client.finishFinalResponse());
    try client.verifyServerFinal(test_vectors.server_final);
}

test "client rejects a server nonce without the client nonce prefix" {
    var client: Client = try .init(.{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    try testing.expectError(
        error.InvalidFormat,
        client.finalResponse(
            "r=wrong,s=" ++ test_vectors.salt_b64 ++ ",i=4096",
            test_vectors.password,
        ),
    );
}

test "client bounds server iteration counts" {
    var client: Client = try .init(.{ .username = "user", .nonce = "nonce" });
    try testing.expectError(
        error.InvalidFormat,
        client.beginFinalResponse("r=nonceserver,s=c2FsdA==,i=1048577", "pencil"),
    );
    var client2: Client = try .init(.{ .username = "user", .nonce = "nonce" });
    try client2.beginFinalResponse("r=nonceserver,s=c2FsdA==,i=1048576", "pencil");
    try testing.expect(!client2.step(0));
}

test "client rejects a server nonce that cannot fit the client-final message" {
    var client: Client = try .init(.{ .username = "user", .nonce = "nonce" });
    var server_first_buf: [max_message]u8 = undefined;
    const suffix = ",s=c2FsdA==,i=4096";
    const nonce_len = max_message - "r=".len - suffix.len;
    @memcpy(server_first_buf[0..2], "r=");
    @memcpy(server_first_buf[2..7], "nonce");
    @memset(server_first_buf[7..][0 .. nonce_len - "nonce".len], 'A');
    @memcpy(server_first_buf[2 + nonce_len ..][0..suffix.len], suffix);
    try testing.expectError(
        error.NoSpaceLeft,
        client.beginFinalResponse(&server_first_buf, "pencil"),
    );
}
