//! SCRAM-SHA-256 in Zig: the client and server sides of RFC 5802 and RFC 7677,
//! with no IO and no allocator.
//!
//! Messages parse and build as borrowed slices or into caller-owned storage.
//! `Client` and `Server` run one exchange over fixed-capacity state. Randomness
//! arrives as caller-supplied nonce bytes, and PBKDF2 can run in bounded steps
//! through `Pbkdf2` or through `Client` when the event loop must stay live.

const std = @import("std");
const testing = std.testing;

pub const Client = @import("Client.zig");
pub const kdf = @import("kdf.zig");
pub const message = @import("message.zig");
pub const Pbkdf2 = @import("Pbkdf2.zig");
pub const Server = @import("Server.zig");
pub const StoredSecret = @import("StoredSecret.zig");

/// The SASL mechanism name for SCRAM with SHA-256 and no channel binding.
pub const mechanism = "SCRAM-SHA-256";

/// The SASL mechanism name for SCRAM with SHA-256 and channel binding.
pub const mechanism_plus = "SCRAM-SHA-256-PLUS";

// Keep tests reachable from the root so `zig build test` analyzes every file.
test {
    _ = Client;
    _ = message;
    _ = kdf;
    _ = Pbkdf2;
    _ = Server;
    _ = StoredSecret;
    _ = @import("HmacSha256.zig");
    _ = @import("Span.zig");
    _ = @import("codec.zig");
    _ = @import("simd.zig");
    _ = @import("tests.zig");
    _ = @import("fuzz.zig");
    testing.refAllDecls(@This());
}
