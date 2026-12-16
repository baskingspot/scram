//! SCRAM-SHA-256 client exchange state machine.
//!
//! Builds the client-first message, parses the server-first message, derives
//! the proof (blocking or in bounded PBKDF2 steps), builds the client-final
//! message, and verifies the server-final signature.

const std = @import("std");
const crypto = std.crypto;
const assert = std.debug.assert;
const math = std.math;
const mem = std.mem;
const testing = std.testing;

const stdx = @import("stdx");
const base64 = stdx.base64.standard;
const buffer = stdx.buffer;

const kdf = @import("kdf.zig");
const Hash = kdf.Hash;
const Message = @import("message.zig");
const Pbkdf2 = @import("Pbkdf2.zig");

/// The message capacity inherited from `message.max_message`.
pub const max_message = Message.max_message;

const Client = @This();

/// The largest server iteration count a client accepts. RFC 5802 sets no
/// maximum, and a hostile server can send a large count to pin a core in
/// PBKDF2. 2^20 is 256 times PostgreSQL's default of 4096.
pub const max_iterations: u32 = 1 << 20;

/// Client construction options.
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
pbkdf2: Pbkdf2 = undefined,
phase: Phase = .initial,
gs2_header_len: u16 = 0,
client_nonce_offset: u16 = 0,
client_nonce_len: u16 = 0,
server_nonce_offset: u16 = 0,
server_nonce_len: u16 = 0,

/// Start an exchange and build the client-first message.
pub fn init(options: Options) !Client {
    var self: Client = .{
        .client_first = .empty,
        .channel_binding = .empty,
        .server_first = .empty,
        .client_final = .empty,
        .expected_server_signature = undefined,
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
    self.client_nonce_len = @intCast(options.nonce.len);
    self.client_nonce_offset = @intCast(built.message.len - options.nonce.len);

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
) ![]const u8 {
    try self.beginFinalResponse(server_first, password);
    if (!self.step(self.pbkdf2.rounds)) return error.InvalidIterations;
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
) !void {
    if (self.phase != .initial) return error.InvalidState;
    if (server_first.len > max_message) return error.NoSpaceLeft;
    self.server_first.clear();
    try self.server_first.appendSlice(server_first);

    const parsed = try Message.parseServerFirst(self.server_first.constSlice());
    if (parsed.iterations == 0 or parsed.iterations > max_iterations) {
        return error.InvalidFormat;
    }

    const client_first = self.client_first.constSlice();
    const client_nonce = client_first[self.client_nonce_offset..][0..self.client_nonce_len];
    if (!mem.startsWith(u8, parsed.nonce, client_nonce)) return error.InvalidFormat;

    const channel_binding = self.channel_binding.constSlice();
    const final_needed = "c=".len + channel_binding.len + ",r=".len + parsed.nonce.len +
        ",p=".len + base64.encodedLen(kdf.hash_length);
    if (final_needed > max_message) return error.NoSpaceLeft;

    const server_first_ptr = self.server_first.constSlice().ptr;
    const nonce_offset = @intFromPtr(parsed.nonce.ptr) - @intFromPtr(server_first_ptr);
    self.server_nonce_offset = @intCast(nonce_offset);
    self.server_nonce_len = @intCast(parsed.nonce.len);

    const salt_len = base64.decodedLen(parsed.salt_b64) catch return error.InvalidFormat;
    if (salt_len == 0) return error.InvalidFormat;
    if (salt_len > Message.max_salt) return error.NoSpaceLeft;
    var salt: [Message.max_salt]u8 = undefined;
    const decoded = base64.decode(salt[0..salt_len], parsed.salt_b64) catch
        return error.InvalidFormat;
    if (decoded.len != salt_len) return error.InvalidFormat;

    self.pbkdf2 = Pbkdf2.init(password, salt[0..salt_len], parsed.iterations) catch
        return error.InvalidFormat;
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
pub fn finishFinalResponse(self: *Client) ![]const u8 {
    if (self.phase != .derived) return error.InvalidState;
    var salted_password = self.pbkdf2.result();
    defer crypto.secureZero(u8, &salted_password);
    self.pbkdf2.clear();

    var keys = kdf.keysFromSaltedPassword(&salted_password);
    defer crypto.secureZero(u8, mem.asBytes(&keys));

    const client_first = self.client_first.constSlice();
    const client_first_bare = client_first[self.gs2_header_len..];
    const server_first = self.server_first.constSlice();
    const server_nonce = server_first[self.server_nonce_offset..][0..self.server_nonce_len];

    self.client_final.clear();
    var w: buffer.Slice(u8) = .init(self.client_final.unusedCapacitySlice());
    try w.appendSlice("c=");
    try w.appendSlice(self.channel_binding.constSlice());
    try w.appendSlice(",r=");
    try w.appendSlice(server_nonce);
    const without_proof = w.constSlice();

    var auth_storage: [Message.max_auth_message]u8 = undefined;
    var auth: buffer.Slice(u8) = .init(&auth_storage);
    try auth.appendSlice(client_first_bare);
    try auth.append(',');
    try auth.appendSlice(server_first);
    try auth.append(',');
    try auth.appendSlice(without_proof);

    var client_signature = kdf.clientSignature(&keys.stored_key, auth.constSlice());
    defer crypto.secureZero(u8, &client_signature);
    var proof = kdf.clientProof(&keys.client_key, &client_signature);
    defer crypto.secureZero(u8, &proof);
    self.expected_server_signature = kdf.serverSignature(&keys.server_key, auth.constSlice());

    try w.appendSlice(",p=");
    const encoded_len = base64.encodedLen(proof.len);
    if (encoded_len > w.remainingCapacity()) return error.NoSpaceLeft;
    const encoded = base64.encode(w.unusedCapacitySlice(), &proof);
    w.resizeUnchecked(w.len + encoded.len);

    const final_len = w.len;
    self.client_final.resize(final_len);
    self.phase = .final_ready;
    return self.client_final.constSlice();
}

/// Verify a server-final-message against the remembered ServerSignature.
///
/// A server error (`e=`) returns `error.ServerError`; a malformed message or a
/// signature that does not match returns `error.InvalidFormat`.
pub fn verifyServerFinal(self: *const Client, server_final: []const u8) !void {
    if (self.phase != .final_ready) return error.InvalidState;
    const parsed = try Message.parseServerFinal(server_final);
    const verifier_b64 = switch (parsed) {
        .verifier => |value| value,
        .server_error => return error.ServerError,
    };
    const len = base64.decodedLen(verifier_b64) catch return error.InvalidFormat;
    if (len != kdf.hash_length) return error.InvalidFormat;
    var received: Hash = undefined;
    const decoded = base64.decode(&received, verifier_b64) catch
        return error.InvalidFormat;
    if (decoded.len != kdf.hash_length) return error.InvalidFormat;
    if (!crypto.timing_safe.eql(Hash, received, self.expected_server_signature)) {
        return error.InvalidFormat;
    }
}

const rfc_client_first = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
const rfc_server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
    "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
const rfc_client_final = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
    "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
const rfc_server_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

test "RFC 7677 client exchange" {
    var client: Client = try .init(.{
        .username = "user",
        .nonce = "rOprNGfwEbeRWgbNEkqO",
    });
    try testing.expectEqualStrings(rfc_client_first, client.initialResponse());
    const final = try client.finalResponse(rfc_server_first, "pencil");
    try testing.expectEqualStrings(rfc_client_final, final);
    try client.verifyServerFinal(rfc_server_final);
    try testing.expectError(
        error.InvalidFormat,
        client.verifyServerFinal("v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
    );
    try testing.expectError(error.ServerError, client.verifyServerFinal("e=invalid-proof"));
}

test "incremental client exchange matches the RFC 7677 vector" {
    var client: Client = try .init(.{
        .username = "user",
        .nonce = "rOprNGfwEbeRWgbNEkqO",
    });
    try client.beginFinalResponse(rfc_server_first, "pencil");
    var done = false;
    while (!done) done = client.step(64);
    try testing.expectEqualStrings(rfc_client_final, try client.finishFinalResponse());
    try client.verifyServerFinal(rfc_server_final);
}

test "client rejects a server nonce without the client nonce prefix" {
    var client: Client = try .init(.{
        .username = "user",
        .nonce = "rOprNGfwEbeRWgbNEkqO",
    });
    try testing.expectError(
        error.InvalidFormat,
        client.finalResponse("r=wrong,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", "pencil"),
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
