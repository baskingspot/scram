//! The SCRAM-SHA-256 key derivation and signature primitives from RFC 5802
//! section 3.
//!
//! `hi` is the blocking Hi() function. `Pbkdf2` runs the same derivation in
//! bounded steps. The signature helpers cover ClientSignature, ClientProof,
//! ServerSignature, and the proof recovery the server performs.

const std = @import("std");
const crypto = std.crypto;
const StdHmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const Sha256 = crypto.hash.sha2.Sha256;
const testing = std.testing;

const dispatch = @import("sha256_dispatch");

const HmacSha256 = @import("HmacSha256.zig");
const Pbkdf2 = @import("Pbkdf2.zig");
const simd = @import("simd.zig");
const test_vectors = @import("test_vectors.zig");

/// The length of a SHA-256 digest in bytes.
pub const hash_length = Sha256.digest_length;

/// A SHA-256 digest (32 bytes).
pub const Hash = [hash_length]u8;

/// The three slices whose comma-joined concatenation forms RFC 5802's
/// AuthMessage.
pub const AuthMessage = struct {
    client_first_bare: []const u8,
    server_first: []const u8,
    client_final_without_proof: []const u8,
};

/// Keys derived from a raw password and salt.
pub const Keys = struct {
    /// ClientKey = HMAC(SaltedPassword, "Client Key").
    client_key: Hash,
    /// StoredKey = H(ClientKey).
    stored_key: Hash,
    /// ServerKey = HMAC(SaltedPassword, "Server Key").
    server_key: Hash,
};

/// Hi(password, salt, iterations): PBKDF2-HMAC-SHA256 with one output block.
///
/// Returns `error.InvalidIterations` when `iterations` is zero.
pub fn hi(password: []const u8, salt: []const u8, iterations: u32) error{InvalidIterations}!Hash {
    var pbkdf2: Pbkdf2 = try .init(password, salt, iterations);
    defer pbkdf2.clear();
    _ = pbkdf2.step(iterations);
    return pbkdf2.result();
}

/// Compute HMAC-SHA256 over `msg` with `key` through the SHA-256 dispatcher.
pub fn hmacSha256(key: []const u8, msg: []const u8) Hash {
    var hmac: HmacSha256 = .init(key);
    defer hmac.clear();
    var out: Hash = undefined;
    dispatch.hmacSha256(&hmac.inner, &hmac.outer, msg.ptr, msg.len, &out);
    return out;
}

/// Derive ClientKey, StoredKey, and ServerKey from a salted password.
pub fn keysFromSaltedPassword(salted_password: *const Hash) Keys {
    var hmac: HmacSha256 = .init(salted_password);
    defer hmac.clear();

    var client_key: Hash = undefined;
    hmac.mac("Client Key", &client_key);

    var server_key: Hash = undefined;
    hmac.mac("Server Key", &server_key);

    return .{
        .client_key = client_key,
        .stored_key = storedKey(&client_key),
        .server_key = server_key,
    };
}

/// Build `Keys` from precomputed ClientKey and ServerKey by deriving
/// `StoredKey = H(ClientKey)`.
pub fn keysFromClientAndServer(client_key: *const Hash, server_key: *const Hash) Keys {
    return .{
        .client_key = client_key.*,
        .stored_key = storedKey(client_key),
        .server_key = server_key.*,
    };
}

/// Derive ClientKey, StoredKey, and ServerKey from a raw password, salt, and
/// iteration count.
pub fn deriveKeys(
    password: []const u8,
    salt: []const u8,
    iterations: u32,
) error{InvalidIterations}!Keys {
    var salted_password = try hi(password, salt, iterations);
    defer crypto.secureZero(u8, &salted_password);
    return keysFromSaltedPassword(&salted_password);
}

/// ClientSignature = HMAC(StoredKey, AuthMessage).
pub fn clientSignature(stored_key: *const Hash, auth_message: []const u8) Hash {
    var out: Hash = undefined;
    HmacSha256.create(&out, auth_message, stored_key);
    return out;
}

/// ClientSignature = HMAC(StoredKey, AuthMessage) streamed over the three
/// AuthMessage parts without allocating a combined buffer.
pub fn clientSignatureParts(stored_key: *const Hash, auth: AuthMessage) Hash {
    var out: Hash = undefined;
    HmacSha256.createSlices(&out, &.{
        auth.client_first_bare,
        ",",
        auth.server_first,
        ",",
        auth.client_final_without_proof,
    }, stored_key);
    return out;
}

/// ClientProof = ClientKey XOR ClientSignature.
pub fn clientProof(client_key: *const Hash, client_signature: *const Hash) Hash {
    return @as(simd.Vec, client_key.*) ^ @as(simd.Vec, client_signature.*);
}

/// Recover ClientKey = ClientProof XOR ClientSignature.
pub fn recoverClientKey(client_proof: *const Hash, client_signature: *const Hash) Hash {
    return clientProof(client_proof, client_signature);
}

/// StoredKey = H(ClientKey).
pub fn storedKey(client_key: *const Hash) Hash {
    var out: Hash = undefined;
    Sha256.hash(client_key, &out, .{});
    return out;
}

/// ServerSignature = HMAC(ServerKey, AuthMessage).
pub fn serverSignature(server_key: *const Hash, auth_message: []const u8) Hash {
    var out: Hash = undefined;
    HmacSha256.create(&out, auth_message, server_key);
    return out;
}

/// ServerSignature = HMAC(ServerKey, AuthMessage) streamed over the three
/// AuthMessage parts without allocating a combined buffer.
pub fn serverSignatureParts(server_key: *const Hash, auth: AuthMessage) Hash {
    var out: Hash = undefined;
    HmacSha256.createSlices(&out, &.{
        auth.client_first_bare,
        ",",
        auth.server_first,
        ",",
        auth.client_final_without_proof,
    }, server_key);
    return out;
}

test "hmacSha256 matches std across key and message lengths" {
    const key64: [64]u8 = @splat('x');
    const key65: [65]u8 = @splat('y');
    const msg200: [200]u8 = @splat('m');
    const keys = [_][]const u8{ "", "key", &key64, &key65 };
    const messages = [_][]const u8{ "", "abc", &msg200 };
    for (keys) |key| {
        for (messages) |msg| {
            var expected: Hash = undefined;
            StdHmacSha256.create(&expected, msg, key);
            try testing.expectEqualSlices(u8, &expected, &hmacSha256(key, msg));
        }
    }
}

test "RFC 7677 keys" {
    const keys = try deriveKeys(
        test_vectors.password,
        &test_vectors.salt,
        test_vectors.iterations,
    );
    try testing.expectEqualSlices(u8, &test_vectors.client_key, &keys.client_key);
    try testing.expectEqualSlices(u8, &test_vectors.stored_key, &keys.stored_key);
    try testing.expectEqualSlices(u8, &test_vectors.server_key, &keys.server_key);

    const from_pair = keysFromClientAndServer(&test_vectors.client_key, &test_vectors.server_key);
    try testing.expectEqualSlices(u8, &test_vectors.client_key, &from_pair.client_key);
    try testing.expectEqualSlices(u8, &test_vectors.stored_key, &from_pair.stored_key);
    try testing.expectEqualSlices(u8, &test_vectors.server_key, &from_pair.server_key);
}

test "streaming signatures match flat AuthMessage signatures" {
    const auth: AuthMessage = .{
        .client_first_bare = test_vectors.client_first["n,,".len..],
        .server_first = test_vectors.server_first,
        .client_final_without_proof = test_vectors.client_final_without_proof,
    };
    const flat = test_vectors.client_first["n,,".len..] ++ "," ++
        test_vectors.server_first ++ "," ++ test_vectors.client_final_without_proof;
    try testing.expectEqualSlices(
        u8,
        &clientSignature(&test_vectors.stored_key, flat),
        &clientSignatureParts(&test_vectors.stored_key, auth),
    );
    try testing.expectEqualSlices(
        u8,
        &serverSignature(&test_vectors.server_key, flat),
        &serverSignatureParts(&test_vectors.server_key, auth),
    );
}

test "zero iterations is rejected" {
    try testing.expectError(error.InvalidIterations, hi("pencil", "salt", 0));
    try testing.expectError(error.InvalidIterations, deriveKeys("pencil", "salt", 0));
}
