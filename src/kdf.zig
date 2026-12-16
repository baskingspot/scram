//! The SCRAM-SHA-256 key derivation and signature primitives from RFC 5802
//! section 3.
//!
//! `hi` is the blocking Hi() function. `Pbkdf2` runs the same derivation in
//! bounded steps. The signature helpers cover ClientSignature, ClientProof,
//! ServerSignature, and the proof recovery the server performs.

const std = @import("std");
const crypto = std.crypto;
const Sha256 = crypto.hash.sha2.Sha256;
const testing = std.testing;

const HmacSha256 = @import("HmacSha256.zig");
const Pbkdf2 = @import("Pbkdf2.zig");

/// The length of a SHA-256 digest in bytes.
pub const hash_length = Sha256.digest_length;

/// A SHA-256 digest (32 bytes).
pub const Hash = [hash_length]u8;
const VectorHash = @Vector(32, u8);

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
    var pbkdf2 = try Pbkdf2.init(password, salt, iterations);
    _ = pbkdf2.step(iterations);
    const salted_password = pbkdf2.result();
    pbkdf2.clear();
    return salted_password;
}

/// Derive ClientKey, StoredKey, and ServerKey from a salted password.
pub fn keysFromSaltedPassword(salted_password: *const Hash) Keys {
    var client_key: Hash = undefined;
    HmacSha256.create(&client_key, "Client Key", salted_password);

    var stored_key: Hash = undefined;
    Sha256.hash(&client_key, &stored_key, .{});

    var server_key: Hash = undefined;
    HmacSha256.create(&server_key, "Server Key", salted_password);

    return .{
        .client_key = client_key,
        .stored_key = stored_key,
        .server_key = server_key,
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

/// ClientProof = ClientKey XOR ClientSignature.
pub fn clientProof(client_key: *const Hash, client_signature: *const Hash) Hash {
    const key: VectorHash = client_key.*;
    const signature: VectorHash = client_signature.*;
    return key ^ signature;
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

test "RFC 7677 keys" {
    const salt = [_]u8{
        0x5b, 0x6d, 0x99, 0x68, 0x9d, 0x12, 0x35, 0x8e,
        0xec, 0xa0, 0x4b, 0x14, 0x12, 0x36, 0xfa, 0x81,
    };
    const keys = try deriveKeys("pencil", &salt, 4096);
    try testing.expectEqualSlices(u8, &[_]u8{
        0xa6, 0x0f, 0xc9, 0x23, 0xd6, 0x7e, 0x86, 0x44,
        0xa9, 0x2d, 0x16, 0xb9, 0x6e, 0xda, 0x5e, 0xf4,
        0x65, 0x6b, 0x0c, 0x72, 0x5c, 0x48, 0x43, 0x74,
        0xbe, 0x25, 0x53, 0x55, 0x76, 0x99, 0x6e, 0x8b,
    }, &keys.client_key);
    try testing.expectEqualSlices(u8, &[_]u8{
        0x58, 0x6e, 0x5d, 0xf2, 0x83, 0xe6, 0xdc, 0xeb,
        0x5c, 0x3e, 0x79, 0x1d, 0x8b, 0x85, 0x28, 0xec,
        0x19, 0x1e, 0x66, 0x40, 0x45, 0xce, 0x97, 0x17,
        0x92, 0xe2, 0xe6, 0xb5, 0xbb, 0x13, 0xe2, 0xa6,
    }, &keys.stored_key);
    try testing.expectEqualSlices(u8, &[_]u8{
        0xc1, 0xf3, 0xcb, 0xc1, 0xc1, 0x3a, 0x9d, 0x35,
        0xa1, 0x4c, 0x09, 0x90, 0xee, 0xd9, 0x76, 0x29,
        0xea, 0x22, 0x58, 0x63, 0xe5, 0x66, 0xa4, 0x31,
        0x4a, 0xb9, 0x9f, 0x3f, 0x00, 0xe5, 0xd9, 0xd5,
    }, &keys.server_key);
}

test "zero iterations is rejected" {
    try testing.expectError(error.InvalidIterations, hi("pencil", "salt", 0));
    try testing.expectError(error.InvalidIterations, deriveKeys("pencil", "salt", 0));
}
