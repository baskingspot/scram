//! SCRAM-SHA-256 client exchange state machine.
//!
//! `Client` is the self-contained form with inline fixed-capacity buffers;
//! `Client.Borrowed` runs the exact same state machine over caller-owned
//! storage so embedders with their own IO buffers pay only for the crypto
//! state (~200 bytes) instead of inline message copies.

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
const Pbkdf2 = @import("Pbkdf2.zig");
const Span = @import("Span.zig");
const test_vectors = @import("test_vectors.zig");

/// The message capacity inherited from `message.max_message`.
pub const max_message = message.max_message;

const Client = @This();

/// Errors returned by the client exchange state machine.
pub const Error = message.Error || error{
    InvalidState,
    ServerError,
};

/// The largest server iteration count a client accepts. RFC 5802 sets no
/// maximum, and a hostile server can send a large count to pin a core in
/// PBKDF2. 2^20 is 256 times PostgreSQL's default of 4096.
pub const max_iterations: u32 = 1 << 20;

/// The current exchange phase reported by `Client.phase` and
/// `Client.Borrowed.phase`.
pub const Phase = enum {
    cleared,
    initial,
    deriving,
    derived,
    final_ready,
    /// The server signature was verified successfully.
    verified,
};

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
    channel_binding: message.ChannelBindingMode = .none,
};

const CryptoStep = union(enum) {
    deriving: Pbkdf2,
    derived: Hash,
};

const Active = struct {
    server_first: buffer.Array(u8, max_message),
    crypto: CryptoStep,
    server_nonce: Span,
};

const FinalReady = struct {
    client_final: buffer.Array(u8, max_message),
    expected_server_signature: Hash,
};

const State = union(enum) {
    cleared,
    initial,
    active: Active,
    final_ready: FinalReady,
    verified,
};

client_first: buffer.Array(u8, max_message),
binding_data: buffer.Array(u8, message.max_channel_binding_data),
state: State,
gs2_header_len: u16,
client_nonce: Span,

/// Start an exchange and build the client-first message.
pub fn init(options: Options) Error!Client {
    var client_first: buffer.Array(u8, max_message) = .empty;
    const built = try message.buildClientFirst(client_first.unusedCapacitySlice(), .{
        .username = options.username,
        .allow_empty_username = options.allow_empty_username,
        .nonce = options.nonce,
        .authzid = options.authzid,
        .channel_binding = options.channel_binding,
    });
    client_first.resize(built.message.len);

    var binding_data: buffer.Array(u8, message.max_channel_binding_data) = .empty;
    switch (options.channel_binding) {
        .used => |binding| try binding_data.appendSlice(binding.data),
        else => {},
    }
    if (base64.encodedLen(built.gs2_header.len + binding_data.len) > max_message) {
        return error.NoSpaceLeft;
    }

    return .{
        .client_first = client_first,
        .binding_data = binding_data,
        .state = .initial,
        .gs2_header_len = @intCast(built.gs2_header.len),
        .client_nonce = .from(
            built.message,
            built.message[built.message.len - options.nonce.len ..],
        ),
    };
}

/// The current exchange phase.
pub fn phase(self: *const Client) Phase {
    return switch (self.state) {
        .cleared => .cleared,
        .initial => .initial,
        .active => |active| switch (active.crypto) {
            .deriving => .deriving,
            .derived => .derived,
        },
        .final_ready => .final_ready,
        .verified => .verified,
    };
}

/// The client-first-message bytes to send to the server. Returns
/// `error.InvalidState` after `clear` or successful verification.
pub fn initialResponse(self: *const Client) Error![]const u8 {
    if (self.state == .cleared or self.state == .verified) return error.InvalidState;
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
    const rounds = self.state.active.crypto.deriving.rounds;
    if (!try self.step(rounds)) return error.InvalidState;
    return self.finishFinalResponse();
}

/// Complete the exchange in one call using a precomputed `SaltedPassword`
/// (`kdf.hi(password, salt, iterations)`), skipping PBKDF2 while still parsing
/// `server_first`, validating its nonce prefix and iteration bound, building
/// the client proof, and remembering the expected ServerSignature for
/// `verifyServerFinal`.
pub fn finalResponseWithSaltedPassword(
    self: *Client,
    server_first: []const u8,
    salted_password: *const Hash,
) Error![]const u8 {
    var keys = kdf.keysFromSaltedPassword(salted_password);
    defer crypto.secureZero(u8, mem.asBytes(&keys));
    return self.finalResponseWithDerivedKeys(server_first, &keys);
}

/// Complete the exchange in one call using precomputed `ClientKey` and
/// `ServerKey`, deriving `StoredKey = H(ClientKey)` and skipping PBKDF2 while
/// still parsing `server_first`, validating its nonce prefix and iteration
/// bound, building the client proof, and remembering the expected
/// ServerSignature for `verifyServerFinal`.
pub fn finalResponseWithKeys(
    self: *Client,
    server_first: []const u8,
    client_key: *const Hash,
    server_key: *const Hash,
) Error![]const u8 {
    var keys = kdf.keysFromClientAndServer(client_key, server_key);
    defer crypto.secureZero(u8, mem.asBytes(&keys));
    return self.finalResponseWithDerivedKeys(server_first, &keys);
}

fn finalResponseWithDerivedKeys(
    self: *Client,
    server_first: []const u8,
    keys: *const kdf.Keys,
) Error![]const u8 {
    if (self.state != .initial) return error.InvalidState;
    if (server_first.len > max_message) return error.NoSpaceLeft;

    const client_nonce = self.client_nonce.slice(self.client_first.constSlice());
    const parsed = try parseServerFirstForClient(client_nonce, server_first);
    const server_nonce: Span = .from(server_first, parsed.nonce);
    const final_needed = finalResponseLenFor(
        self.gs2_header_len,
        self.binding_data.len,
        server_nonce.len,
    );
    if (final_needed > max_message) return error.NoSpaceLeft;

    var client_final: buffer.Array(u8, max_message) = .empty;
    const result = try completeFinalResponseWithKeys(
        client_final.unusedCapacitySlice(),
        keys,
        self.client_first.constSlice(),
        self.gs2_header_len,
        self.binding_data.constSlice(),
        server_first,
        server_nonce,
    );
    client_final.resize(result.message.len);
    self.binding_data.secureClear();
    self.state = .{ .final_ready = .{
        .client_final = client_final,
        .expected_server_signature = result.expected_server_signature,
    } };
    return self.state.final_ready.client_final.constSlice();
}

/// Borrow the derived `SaltedPassword` once `step` reports completion and
/// before `finishFinalResponse` consumes and wipes it. Returns
/// `error.InvalidState` unless `phase()` is `.derived`.
pub fn saltedPassword(self: *const Client) Error!*const Hash {
    if (self.state != .active or self.state.active.crypto != .derived) {
        return error.InvalidState;
    }
    return &self.state.active.crypto.derived;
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
    if (self.state != .initial) return error.InvalidState;
    if (server_first.len > max_message) return error.NoSpaceLeft;

    const client_nonce = self.client_nonce.slice(self.client_first.constSlice());
    const started = try startDerivation(client_nonce, server_first, password);

    const final_needed = finalResponseLenFor(
        self.gs2_header_len,
        self.binding_data.len,
        started.server_nonce.len,
    );
    if (final_needed > max_message) {
        var pbkdf2 = started.pbkdf2;
        pbkdf2.clear();
        return error.NoSpaceLeft;
    }

    var stored_server_first: buffer.Array(u8, max_message) = .empty;
    stored_server_first.appendSliceAssumeCapacity(server_first);
    self.state = .{ .active = .{
        .server_first = stored_server_first,
        .crypto = .{ .deriving = started.pbkdf2 },
        .server_nonce = started.server_nonce,
    } };
}

/// Run up to `iterations` PBKDF2 steps. Returns true when derivation is done;
/// call `finishFinalResponse` after that. A count of zero performs no work
/// and reports whether the derivation is already complete. Returns
/// `error.InvalidState` unless the client is in the deriving phase.
pub fn step(self: *Client, iterations: u32) Error!bool {
    if (self.state != .active or self.state.active.crypto != .deriving) {
        return error.InvalidState;
    }
    const active = &self.state.active;
    const done = active.crypto.deriving.step(iterations);
    if (done) {
        const salted_password = active.crypto.deriving.result();
        active.crypto.deriving.clear();
        active.crypto = .{ .derived = salted_password };
    }
    return done;
}

/// Build the client-final-message from the completed derivation and remember
/// the expected ServerSignature for `verifyServerFinal`.
pub fn finishFinalResponse(self: *Client) Error![]const u8 {
    if (self.state != .active or self.state.active.crypto != .derived) {
        return error.InvalidState;
    }
    const active = &self.state.active;
    var salted_password = active.crypto.derived;
    defer crypto.secureZero(u8, &salted_password);
    crypto.secureZero(u8, &active.crypto.derived);

    var client_final: buffer.Array(u8, max_message) = .empty;
    const result = try completeFinalResponse(
        client_final.unusedCapacitySlice(),
        &salted_password,
        self.client_first.constSlice(),
        self.gs2_header_len,
        self.binding_data.constSlice(),
        active.server_first.constSlice(),
        active.server_nonce,
    );
    client_final.resize(result.message.len);
    self.binding_data.secureClear();
    self.state = .{ .final_ready = .{
        .client_final = client_final,
        .expected_server_signature = result.expected_server_signature,
    } };
    return self.state.final_ready.client_final.constSlice();
}

/// Verify a server-final-message against the remembered ServerSignature.
///
/// A server error (`e=`) returns `error.ServerError`; a malformed message or a
/// signature that does not match returns `error.InvalidFormat`. Success moves
/// the client to `.verified`; failure leaves `.final_ready` for a retry. A
/// repeated call after success returns `error.InvalidState`.
pub fn verifyServerFinal(self: *Client, server_final: []const u8) Error!void {
    if (self.state != .final_ready) return error.InvalidState;
    try verifySignature(&self.state.final_ready.expected_server_signature, server_final);
    self.state = .verified;
}

/// Wipe any in-flight PBKDF2 key state, expected signature, and buffered
/// messages. Call this before dropping a client abandoned mid-derivation.
pub fn clear(self: *Client) void {
    crypto.secureZero(u8, mem.asBytes(self));
}

/// Client exchange state machine over caller-owned message storage.
///
/// Runs the same RFC 5802 / RFC 7677 validation and incremental PBKDF2
/// derivation as `Client`, but stores borrowed slices instead of inline
/// 512-byte message buffers. The caller must keep:
/// - the `client_first` buffer passed to `init` (and any channel-binding data
///   slice in `Options.channel_binding`) alive until the client-final message
///   is built by `finishFinalResponse` or a `finalResponse` method;
/// - the `server_first` slice passed to `beginFinalResponse` alive until
///   `finishFinalResponse` returns.
///
/// Buffers must also stay at a stable address. Moving the `Borrowed` value
/// itself is safe, but moving the storage it points into is not. If the client
/// and its buffers live in one struct, initialize that struct in place and do
/// not move it afterward, or keep the buffers at a fixed address.
///
/// Messages are capped at `message.max_message` bytes, the same as `Client`.
/// `phase()` reports the current state; `initialResponse`, `finalResponse`,
/// `finalResponseWithSaltedPassword`, `finalResponseWithKeys`, `step`,
/// `saltedPassword`, `finalResponseLen`, `finishFinalResponse`, and
/// `verifyServerFinal` return `error.InvalidState` when called out of order.
///
/// Once `finishFinalResponse` returns, only the 32-byte expected server
/// signature remains live for `verifyServerFinal`. Successful verification
/// enters `.verified` and rejects further verification calls.
pub const Borrowed = struct {
    const BorrowedState = union(enum) {
        cleared,
        initial: struct {
            client_first: []const u8,
            binding_data: []const u8,
            gs2_header_len: u16,
            client_nonce: Span,
        },
        deriving: struct {
            pbkdf2: Pbkdf2,
            client_first: []const u8,
            binding_data: []const u8,
            server_first: []const u8,
            gs2_header_len: u16,
            server_nonce: Span,
        },
        derived: struct {
            salted_password: Hash,
            client_first: []const u8,
            binding_data: []const u8,
            server_first: []const u8,
            gs2_header_len: u16,
            server_nonce: Span,
        },
        final_ready: Hash,
        verified,
    };

    state: BorrowedState,

    /// Start an exchange and write the client-first message into
    /// `client_first_buf`. The caller must keep the written prefix alive (and
    /// any channel-binding data slice) until the client-final message is built
    /// by `finishFinalResponse` or a `finalResponse` method. The built message
    /// is limited to `message.max_message` bytes.
    pub fn init(client_first_buf: []u8, options: Options) Error!Borrowed {
        const built = try message.buildClientFirst(client_first_buf, .{
            .username = options.username,
            .allow_empty_username = options.allow_empty_username,
            .nonce = options.nonce,
            .authzid = options.authzid,
            .channel_binding = options.channel_binding,
        });
        if (built.message.len > max_message) return error.NoSpaceLeft;

        const binding_data: []const u8 = switch (options.channel_binding) {
            .used => |binding| binding.data,
            else => &.{},
        };

        return .{
            .state = .{ .initial = .{
                .client_first = built.message,
                .binding_data = binding_data,
                .gs2_header_len = @intCast(built.gs2_header.len),
                .client_nonce = .from(
                    built.message,
                    built.message[built.message.len - options.nonce.len ..],
                ),
            } },
        };
    }

    /// The current exchange phase.
    pub fn phase(self: *const Borrowed) Phase {
        return switch (self.state) {
            .cleared => .cleared,
            .initial => .initial,
            .deriving => .deriving,
            .derived => .derived,
            .final_ready => .final_ready,
            .verified => .verified,
        };
    }

    /// The client-first-message slice written into `client_first_buf`. Valid
    /// until `finishFinalResponse`; returns `error.InvalidState` after
    /// `finishFinalResponse` or `clear`.
    pub fn initialResponse(self: *const Borrowed) Error![]const u8 {
        return switch (self.state) {
            .initial => |s| s.client_first,
            .deriving => |s| s.client_first,
            .derived => |s| s.client_first,
            .cleared, .final_ready, .verified => return error.InvalidState,
        };
    }

    /// Complete the exchange in one call: parse `server_first`, derive the
    /// keys, and write the client-final-message into `out`.
    pub fn finalResponse(
        self: *Borrowed,
        out: []u8,
        server_first: []const u8,
        password: []const u8,
    ) Error![]const u8 {
        try self.beginFinalResponse(server_first, password);
        const rounds = self.state.deriving.pbkdf2.rounds;
        if (!try self.step(rounds)) return error.InvalidState;
        return self.finishFinalResponse(out);
    }

    /// Complete the exchange in one call using a precomputed `SaltedPassword`
    /// (`kdf.hi(password, salt, iterations)`), skipping PBKDF2 while still
    /// parsing `server_first`, validating its nonce prefix and iteration bound,
    /// writing the client-final-message into `out`, and remembering the
    /// expected ServerSignature for `verifyServerFinal`.
    ///
    /// If `out` is too short for the client-final-message, returns
    /// `error.NoSpaceLeft` without leaving the `.initial` phase so the caller
    /// may retry with a larger buffer.
    pub fn finalResponseWithSaltedPassword(
        self: *Borrowed,
        out: []u8,
        server_first: []const u8,
        salted_password: *const Hash,
    ) Error![]const u8 {
        var keys = kdf.keysFromSaltedPassword(salted_password);
        defer crypto.secureZero(u8, mem.asBytes(&keys));
        return self.finalResponseWithDerivedKeys(out, server_first, &keys);
    }

    /// Complete the exchange in one call using precomputed `ClientKey` and
    /// `ServerKey`, deriving `StoredKey = H(ClientKey)` and skipping PBKDF2
    /// while still parsing `server_first`, validating its nonce prefix and
    /// iteration bound, writing the client-final-message into `out`, and
    /// remembering the expected ServerSignature for `verifyServerFinal`.
    ///
    /// If `out` is too short for the client-final-message, returns
    /// `error.NoSpaceLeft` without leaving the `.initial` phase so the caller
    /// may retry with a larger buffer.
    pub fn finalResponseWithKeys(
        self: *Borrowed,
        out: []u8,
        server_first: []const u8,
        client_key: *const Hash,
        server_key: *const Hash,
    ) Error![]const u8 {
        var keys = kdf.keysFromClientAndServer(client_key, server_key);
        defer crypto.secureZero(u8, mem.asBytes(&keys));
        return self.finalResponseWithDerivedKeys(out, server_first, &keys);
    }

    fn finalResponseWithDerivedKeys(
        self: *Borrowed,
        out: []u8,
        server_first: []const u8,
        keys: *const kdf.Keys,
    ) Error![]const u8 {
        if (self.state != .initial) return error.InvalidState;
        if (server_first.len > max_message) return error.NoSpaceLeft;

        const init_state = self.state.initial;
        const client_nonce = init_state.client_nonce.slice(init_state.client_first);
        const parsed = try parseServerFirstForClient(client_nonce, server_first);
        const server_nonce: Span = .from(server_first, parsed.nonce);
        const final_needed = finalResponseLenFor(
            init_state.gs2_header_len,
            init_state.binding_data.len,
            server_nonce.len,
        );
        if (final_needed > max_message or out.len < final_needed) {
            return error.NoSpaceLeft;
        }

        const result = try completeFinalResponseWithKeys(
            out,
            keys,
            init_state.client_first,
            init_state.gs2_header_len,
            init_state.binding_data,
            server_first,
            server_nonce,
        );
        self.state = .{ .final_ready = result.expected_server_signature };
        return result.message;
    }

    /// Borrow the derived `SaltedPassword` once `step` reports completion and
    /// before `finishFinalResponse` consumes and wipes it. Returns
    /// `error.InvalidState` unless `phase()` is `.derived`.
    pub fn saltedPassword(self: *const Borrowed) Error!*const Hash {
        if (self.state != .derived) return error.InvalidState;
        return &self.state.derived.salted_password;
    }

    /// Parse `server_first`, validate its nonce and iteration count, and start
    /// incremental PBKDF2 derivation.
    ///
    /// The caller must keep `server_first` alive until `finishFinalResponse`
    /// returns. `password` is expanded into keyed HMAC state here and may be
    /// wiped immediately after this returns. `server_first` is limited to
    /// `message.max_message` bytes, and returns `error.NoSpaceLeft` if the
    /// resulting client-final message would exceed that limit.
    pub fn beginFinalResponse(
        self: *Borrowed,
        server_first: []const u8,
        password: []const u8,
    ) Error!void {
        if (self.state != .initial) return error.InvalidState;
        if (server_first.len > max_message) return error.NoSpaceLeft;

        const init_state = self.state.initial;
        const client_nonce = init_state.client_nonce.slice(init_state.client_first);
        const started = try startDerivation(client_nonce, server_first, password);
        if (finalResponseLenFor(
            init_state.gs2_header_len,
            init_state.binding_data.len,
            started.server_nonce.len,
        ) > max_message) {
            var pbkdf2 = started.pbkdf2;
            pbkdf2.clear();
            return error.NoSpaceLeft;
        }

        self.state = .{ .deriving = .{
            .pbkdf2 = started.pbkdf2,
            .client_first = init_state.client_first,
            .binding_data = init_state.binding_data,
            .server_first = server_first,
            .gs2_header_len = init_state.gs2_header_len,
            .server_nonce = started.server_nonce,
        } };
    }

    /// Run up to `iterations` PBKDF2 steps. Returns true when derivation is
    /// done; call `finishFinalResponse` after that. A count of zero performs
    /// no work and reports whether the derivation is already complete. Returns
    /// `error.InvalidState` unless the client is in the deriving phase.
    pub fn step(self: *Borrowed, iterations: u32) Error!bool {
        if (self.state != .deriving) return error.InvalidState;
        const d = &self.state.deriving;
        const done = d.pbkdf2.step(iterations);
        if (done) {
            const salted_password = d.pbkdf2.result();
            const client_first = d.client_first;
            const binding_data = d.binding_data;
            const server_first = d.server_first;
            const gs2_header_len = d.gs2_header_len;
            const server_nonce = d.server_nonce;
            d.pbkdf2.clear();
            self.state = .{ .derived = .{
                .salted_password = salted_password,
                .client_first = client_first,
                .binding_data = binding_data,
                .server_first = server_first,
                .gs2_header_len = gs2_header_len,
                .server_nonce = server_nonce,
            } };
        }
        return done;
    }

    /// Exact byte length of the client-final-message that `finishFinalResponse`
    /// will write. Valid after `beginFinalResponse` and before
    /// `finishFinalResponse`; returns `error.InvalidState` in other phases.
    pub fn finalResponseLen(self: *const Borrowed) Error!usize {
        return switch (self.state) {
            .deriving => |s| finalResponseLenFor(
                s.gs2_header_len,
                s.binding_data.len,
                s.server_nonce.len,
            ),
            .derived => |s| finalResponseLenFor(
                s.gs2_header_len,
                s.binding_data.len,
                s.server_nonce.len,
            ),
            .cleared, .initial, .final_ready, .verified => return error.InvalidState,
        };
    }

    /// Write the client-final-message into `out` and remember the expected
    /// ServerSignature for `verifyServerFinal`.
    ///
    /// If `out` is shorter than `finalResponseLen()`, returns
    /// `error.NoSpaceLeft` without discarding the derived key, so the caller
    /// may retry with a larger buffer.
    pub fn finishFinalResponse(self: *Borrowed, out: []u8) Error![]const u8 {
        if (self.state != .derived) return error.InvalidState;
        if (out.len < try self.finalResponseLen()) return error.NoSpaceLeft;

        const d = &self.state.derived;
        var salted_password = d.salted_password;
        defer crypto.secureZero(u8, &salted_password);
        crypto.secureZero(u8, &d.salted_password);

        const result = try completeFinalResponse(
            out,
            &salted_password,
            d.client_first,
            d.gs2_header_len,
            d.binding_data,
            d.server_first,
            d.server_nonce,
        );
        self.state = .{ .final_ready = result.expected_server_signature };
        return result.message;
    }

    /// Verify a server-final-message against the remembered ServerSignature.
    ///
    /// A server error (`e=`) returns `error.ServerError`; a malformed message
    /// or a signature that does not match returns `error.InvalidFormat`. Success
    /// moves the client to `.verified`; failure leaves `.final_ready` for a retry.
    /// A repeated call after success returns `error.InvalidState`.
    pub fn verifyServerFinal(self: *Borrowed, server_final: []const u8) Error!void {
        if (self.state != .final_ready) return error.InvalidState;
        try verifySignature(&self.state.final_ready, server_final);
        self.state = .verified;
    }

    /// Wipe any in-flight PBKDF2 state, derived key, or expected signature.
    pub fn clear(self: *Borrowed) void {
        crypto.secureZero(u8, mem.asBytes(self));
    }
};

const StartedDerivation = struct {
    pbkdf2: Pbkdf2,
    server_nonce: Span,
};

fn parseServerFirstForClient(
    client_nonce: []const u8,
    server_first: []const u8,
) Error!message.ServerFirst {
    const parsed = try message.parseServerFirst(server_first);
    if (parsed.iterations > max_iterations) return error.InvalidFormat;
    if (!mem.startsWith(u8, parsed.nonce, client_nonce)) return error.InvalidFormat;
    return parsed;
}

fn startDerivation(
    client_nonce: []const u8,
    server_first: []const u8,
    password: []const u8,
) Error!StartedDerivation {
    const parsed = try parseServerFirstForClient(client_nonce, server_first);

    var salt_buf: [message.max_salt]u8 = undefined;
    const salt = codec.decodeSalt(&salt_buf, parsed.salt_b64) catch unreachable;

    return .{
        .pbkdf2 = Pbkdf2.init(password, salt, parsed.iterations) catch unreachable,
        .server_nonce = .from(server_first, parsed.nonce),
    };
}

fn finalResponseLenFor(
    gs2_header_len: u16,
    binding_data_len: usize,
    server_nonce_len: u16,
) usize {
    const cbind_b64_len = base64.encodedLen(@as(usize, gs2_header_len) + binding_data_len);
    return "c=".len + cbind_b64_len + ",r=".len + @as(usize, server_nonce_len) +
        ",p=".len + base64.encodedLen(kdf.hash_length);
}

const CompletedFinal = struct {
    message: []const u8,
    expected_server_signature: Hash,
};

fn completeFinalResponse(
    out: []u8,
    salted_password: *const Hash,
    client_first: []const u8,
    gs2_header_len: u16,
    binding_data: []const u8,
    server_first: []const u8,
    server_nonce: Span,
) Error!CompletedFinal {
    var keys = kdf.keysFromSaltedPassword(salted_password);
    defer crypto.secureZero(u8, mem.asBytes(&keys));
    return completeFinalResponseWithKeys(
        out,
        &keys,
        client_first,
        gs2_header_len,
        binding_data,
        server_first,
        server_nonce,
    );
}

fn completeFinalResponseWithKeys(
    out: []u8,
    keys: *const kdf.Keys,
    client_first: []const u8,
    gs2_header_len: u16,
    binding_data: []const u8,
    server_first: []const u8,
    server_nonce: Span,
) Error!CompletedFinal {
    var cbind_buf: [base64.encodedLen(max_message + message.max_channel_binding_data)]u8 =
        undefined;
    const channel_binding_b64 = try message.channelBindingValue(
        &cbind_buf,
        client_first[0..gs2_header_len],
        binding_data,
    );

    const without_proof = try message.buildClientFinalWithoutProof(
        out,
        channel_binding_b64,
        server_nonce.slice(server_first),
    );

    const auth: kdf.AuthMessage = .{
        .client_first_bare = client_first[gs2_header_len..],
        .server_first = server_first,
        .client_final_without_proof = without_proof,
    };

    var client_signature = kdf.clientSignatureParts(&keys.stored_key, auth);
    defer crypto.secureZero(u8, &client_signature);
    var proof = kdf.clientProof(&keys.client_key, &client_signature);
    defer crypto.secureZero(u8, &proof);
    const expected_server_signature = kdf.serverSignatureParts(&keys.server_key, auth);

    const built = try message.appendClientProof(out, without_proof.len, &proof);
    return .{
        .message = built.message,
        .expected_server_signature = expected_server_signature,
    };
}

fn verifySignature(expected_server_signature: *const Hash, server_final: []const u8) Error!void {
    const parsed = try message.parseServerFinal(server_final);
    const verifier_b64 = switch (parsed) {
        .verifier => |value| value,
        .server_error => return error.ServerError,
    };
    const received = codec.decodeHash(verifier_b64) catch unreachable;
    if (!crypto.timing_safe.eql(Hash, received, expected_server_signature.*)) {
        return error.InvalidFormat;
    }
}

test "RFC 7677 client exchange" {
    var client: Client = try .init(.{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer client.clear();
    try testing.expectEqualStrings(test_vectors.client_first, try client.initialResponse());
    const final = try client.finalResponse(test_vectors.server_first, test_vectors.password);
    try testing.expectEqualStrings(test_vectors.client_final, final);
    try testing.expectEqual(Phase.final_ready, client.phase());

    const bad_signature = "v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    try testing.expectError(error.InvalidFormat, client.verifyServerFinal(bad_signature));
    try testing.expectEqual(Phase.final_ready, client.phase());
    try testing.expectError(error.InvalidFormat, client.verifyServerFinal("v=AAAA"));
    try testing.expectEqual(Phase.final_ready, client.phase());
    try testing.expectError(error.ServerError, client.verifyServerFinal("e=invalid-proof"));
    try testing.expectEqual(Phase.final_ready, client.phase());

    try client.verifyServerFinal(test_vectors.server_final);
    try testing.expectEqual(Phase.verified, client.phase());
    try testing.expectError(
        error.InvalidState,
        client.verifyServerFinal(test_vectors.server_final),
    );
    try testing.expectError(error.InvalidState, client.initialResponse());
}

test "incremental client exchange matches the RFC 7677 vector" {
    var client: Client = try .init(.{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer client.clear();
    try client.beginFinalResponse(test_vectors.server_first, test_vectors.password);
    var done = false;
    while (!done) done = try client.step(64);
    try testing.expectEqualStrings(test_vectors.client_final, try client.finishFinalResponse());
    try client.verifyServerFinal(test_vectors.server_final);
    try testing.expectEqual(Phase.verified, client.phase());
}

test "borrowed client exchange matches RFC 7677 blocking and incremental" {
    var cf_buf: [64]u8 = undefined;
    var client: Borrowed = try .init(&cf_buf, .{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer client.clear();
    try testing.expectEqualStrings(test_vectors.client_first, try client.initialResponse());

    var final_buf: [128]u8 = undefined;
    const final = try client.finalResponse(
        &final_buf,
        test_vectors.server_first,
        test_vectors.password,
    );
    try testing.expectEqualStrings(test_vectors.client_final, final);
    try testing.expectEqual(Phase.final_ready, client.phase());

    const bad_signature = "v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    try testing.expectError(error.InvalidFormat, client.verifyServerFinal(bad_signature));
    try testing.expectEqual(Phase.final_ready, client.phase());
    try testing.expectError(error.InvalidFormat, client.verifyServerFinal("v=AAAA"));
    try testing.expectEqual(Phase.final_ready, client.phase());
    try testing.expectError(error.ServerError, client.verifyServerFinal("e=invalid-proof"));
    try testing.expectEqual(Phase.final_ready, client.phase());

    try client.verifyServerFinal(test_vectors.server_final);
    try testing.expectEqual(Phase.verified, client.phase());
    try testing.expectError(
        error.InvalidState,
        client.verifyServerFinal(test_vectors.server_final),
    );
    try testing.expectError(error.InvalidState, client.initialResponse());
    try testing.expectError(error.InvalidState, client.finalResponseLen());

    // Incremental path with a short-buffer retry on finishFinalResponse.
    var inc: Borrowed = try .init(&cf_buf, .{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer inc.clear();
    try inc.beginFinalResponse(test_vectors.server_first, test_vectors.password);
    try testing.expectEqual(test_vectors.client_final.len, try inc.finalResponseLen());
    while (!(try inc.step(64))) {}

    var small: [16]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, inc.finishFinalResponse(&small));
    const inc_final = try inc.finishFinalResponse(&final_buf);
    try testing.expectEqualStrings(test_vectors.client_final, inc_final);
    try inc.verifyServerFinal(test_vectors.server_final);
    try testing.expectEqual(Phase.verified, inc.phase());
}

test "borrowed client clear wipes all bytes and rejects further calls" {
    var cf_buf: [64]u8 = undefined;
    var client: Borrowed = try .init(&cf_buf, .{
        .username = "user",
        .nonce = "nonce",
    });
    try client.beginFinalResponse("r=nonceserver,s=c2FsdA==,i=16", "pencil");
    client.clear();
    for (mem.asBytes(&client)) |b| try testing.expectEqual(@as(u8, 0), b);
    try testing.expectError(
        error.InvalidState,
        client.verifyServerFinal(test_vectors.server_final),
    );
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
    try testing.expect(!(try client2.step(0)));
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

test "client exposes phase and rejects out-of-order calls" {
    var client: Client = try .init(.{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer client.clear();
    try testing.expectEqual(Phase.initial, client.phase());
    try testing.expectEqualStrings(test_vectors.client_first, try client.initialResponse());
    try testing.expectError(error.InvalidState, client.step(0));
    try testing.expectError(error.InvalidState, client.finishFinalResponse());
    try testing.expectError(
        error.InvalidState,
        client.verifyServerFinal(test_vectors.server_final),
    );

    try client.beginFinalResponse(test_vectors.server_first, test_vectors.password);
    try testing.expectEqual(Phase.deriving, client.phase());
    while (!(try client.step(64))) {}
    try testing.expectEqual(Phase.derived, client.phase());
    try testing.expectError(error.InvalidState, client.step(0));
    const final = try client.finishFinalResponse();
    try testing.expectEqualStrings(test_vectors.client_final, final);
    try testing.expectEqual(Phase.final_ready, client.phase());
    try testing.expectError(error.InvalidState, client.step(0));
    try client.verifyServerFinal(test_vectors.server_final);
    try testing.expectEqual(Phase.verified, client.phase());
    try testing.expectError(
        error.InvalidState,
        client.verifyServerFinal(test_vectors.server_final),
    );
    try testing.expectError(error.InvalidState, client.initialResponse());

    client.clear();
    try testing.expectEqual(Phase.cleared, client.phase());
    try testing.expectError(error.InvalidState, client.initialResponse());
    try testing.expectError(error.InvalidState, client.step(0));
}

test "borrowed client bounds messages to max_message" {
    var cf_buf: [1024]u8 = undefined;
    const long_name: [510]u8 = @splat('a');
    try testing.expectError(
        error.NoSpaceLeft,
        Borrowed.init(&cf_buf, .{ .username = &long_name, .nonce = "n" }),
    );

    var small_cf: [64]u8 = undefined;
    var client: Borrowed = try .init(&small_cf, .{ .username = "user", .nonce = "nonce" });
    defer client.clear();

    var big_server_first: [max_message + 1]u8 = undefined;
    @memset(&big_server_first, 'a');
    try testing.expectError(
        error.NoSpaceLeft,
        client.beginFinalResponse(&big_server_first, "pencil"),
    );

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
    try testing.expectEqual(Phase.initial, client.phase());
}

test "borrowed client exposes phase and rejects out-of-order calls" {
    var cf_buf: [64]u8 = undefined;
    var client: Borrowed = try .init(&cf_buf, .{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer client.clear();
    try testing.expectEqual(Phase.initial, client.phase());
    try testing.expectError(error.InvalidState, client.step(0));
    try testing.expectError(error.InvalidState, client.finalResponseLen());
    var small: [16]u8 = undefined;
    try testing.expectError(error.InvalidState, client.finishFinalResponse(&small));
    try testing.expectError(
        error.InvalidState,
        client.verifyServerFinal(test_vectors.server_final),
    );

    try client.beginFinalResponse(test_vectors.server_first, test_vectors.password);
    try testing.expectEqual(Phase.deriving, client.phase());
    try testing.expectEqual(test_vectors.client_final.len, try client.finalResponseLen());
    while (!(try client.step(64))) {}
    try testing.expectEqual(Phase.derived, client.phase());
    try testing.expectError(error.InvalidState, client.step(0));

    var final_buf: [128]u8 = undefined;
    const final = try client.finishFinalResponse(&final_buf);
    try testing.expectEqualStrings(test_vectors.client_final, final);
    try testing.expectEqual(Phase.final_ready, client.phase());
    try testing.expectError(error.InvalidState, client.initialResponse());
    try testing.expectError(error.InvalidState, client.finalResponseLen());
    try testing.expectError(error.InvalidState, client.step(0));
    try client.verifyServerFinal(test_vectors.server_final);
    try testing.expectEqual(Phase.verified, client.phase());
    try testing.expectError(
        error.InvalidState,
        client.verifyServerFinal(test_vectors.server_final),
    );
    try testing.expectError(error.InvalidState, client.initialResponse());
    try testing.expectError(error.InvalidState, client.finalResponseLen());
}

test "RFC 7677 client exchange with precomputed salted password and keys" {
    const salted = try kdf.hi(
        test_vectors.password,
        &test_vectors.salt,
        test_vectors.iterations,
    );

    // Client with SaltedPassword.
    var by_salted: Client = try .init(.{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer by_salted.clear();
    const final_salted = try by_salted.finalResponseWithSaltedPassword(
        test_vectors.server_first,
        &salted,
    );
    try testing.expectEqualStrings(test_vectors.client_final, final_salted);
    try testing.expectEqual(Phase.final_ready, by_salted.phase());
    try by_salted.verifyServerFinal(test_vectors.server_final);
    try testing.expectEqual(Phase.verified, by_salted.phase());

    // Client with ClientKey + ServerKey.
    var by_keys: Client = try .init(.{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer by_keys.clear();
    const final_keys = try by_keys.finalResponseWithKeys(
        test_vectors.server_first,
        &test_vectors.client_key,
        &test_vectors.server_key,
    );
    try testing.expectEqualStrings(test_vectors.client_final, final_keys);
    try testing.expectEqual(Phase.final_ready, by_keys.phase());
    try by_keys.verifyServerFinal(test_vectors.server_final);
    try testing.expectEqual(Phase.verified, by_keys.phase());

    // Borrowed with SaltedPassword, including short-buffer retry without state loss.
    var cf_buf: [64]u8 = undefined;
    var final_buf: [128]u8 = undefined;
    var small: [16]u8 = undefined;
    var b_salted: Borrowed = try .init(&cf_buf, .{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer b_salted.clear();
    try testing.expectError(
        error.NoSpaceLeft,
        b_salted.finalResponseWithSaltedPassword(&small, test_vectors.server_first, &salted),
    );
    try testing.expectEqual(Phase.initial, b_salted.phase());
    const b_final_salted = try b_salted.finalResponseWithSaltedPassword(
        &final_buf,
        test_vectors.server_first,
        &salted,
    );
    try testing.expectEqualStrings(test_vectors.client_final, b_final_salted);
    try testing.expectEqual(Phase.final_ready, b_salted.phase());
    try b_salted.verifyServerFinal(test_vectors.server_final);
    try testing.expectEqual(Phase.verified, b_salted.phase());

    // Borrowed with ClientKey + ServerKey, including short-buffer retry.
    var b_keys: Borrowed = try .init(&cf_buf, .{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer b_keys.clear();
    try testing.expectError(
        error.NoSpaceLeft,
        b_keys.finalResponseWithKeys(
            &small,
            test_vectors.server_first,
            &test_vectors.client_key,
            &test_vectors.server_key,
        ),
    );
    try testing.expectEqual(Phase.initial, b_keys.phase());
    const b_final_keys = try b_keys.finalResponseWithKeys(
        &final_buf,
        test_vectors.server_first,
        &test_vectors.client_key,
        &test_vectors.server_key,
    );
    try testing.expectEqualStrings(test_vectors.client_final, b_final_keys);
    try testing.expectEqual(Phase.final_ready, b_keys.phase());
    try b_keys.verifyServerFinal(test_vectors.server_final);
    try testing.expectEqual(Phase.verified, b_keys.phase());
}

test "precomputed auth rejects wrong keys, nonce mismatch, bad iterations, and bad phases" {
    const salted = try kdf.hi(
        test_vectors.password,
        &test_vectors.salt,
        test_vectors.iterations,
    );
    var wrong_salted = salted;
    wrong_salted[0] ^= 0xff;
    var wrong_client_key = test_vectors.client_key;
    wrong_client_key[0] ^= 0xff;
    var wrong_server_key = test_vectors.server_key;
    wrong_server_key[0] ^= 0xff;

    // Wrong SaltedPassword produces a mismatched proof and fails server verification.
    var bad_salted: Client = try .init(.{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer bad_salted.clear();
    const bad_salted_final = try bad_salted.finalResponseWithSaltedPassword(
        test_vectors.server_first,
        &wrong_salted,
    );
    try testing.expect(!mem.eql(u8, test_vectors.client_final, bad_salted_final));
    try testing.expectError(
        error.InvalidFormat,
        bad_salted.verifyServerFinal(test_vectors.server_final),
    );
    try testing.expectEqual(Phase.final_ready, bad_salted.phase());

    // Wrong ClientKey changes the client proof; ServerKey still verifies server-final.
    var bad_ck: Client = try .init(.{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer bad_ck.clear();
    const bad_ck_final = try bad_ck.finalResponseWithKeys(
        test_vectors.server_first,
        &wrong_client_key,
        &test_vectors.server_key,
    );
    try testing.expect(!mem.eql(u8, test_vectors.client_final, bad_ck_final));

    // Wrong ServerKey fails verifyServerFinal on both Client and Borrowed.
    var bad_sk: Client = try .init(.{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer bad_sk.clear();
    _ = try bad_sk.finalResponseWithKeys(
        test_vectors.server_first,
        &test_vectors.client_key,
        &wrong_server_key,
    );
    try testing.expectError(
        error.InvalidFormat,
        bad_sk.verifyServerFinal(test_vectors.server_final),
    );
    try testing.expectEqual(Phase.final_ready, bad_sk.phase());

    var cf_buf: [64]u8 = undefined;
    var final_buf: [128]u8 = undefined;
    var b_bad_sk: Borrowed = try .init(&cf_buf, .{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer b_bad_sk.clear();
    _ = try b_bad_sk.finalResponseWithKeys(
        &final_buf,
        test_vectors.server_first,
        &test_vectors.client_key,
        &wrong_server_key,
    );
    try testing.expectError(
        error.InvalidFormat,
        b_bad_sk.verifyServerFinal(test_vectors.server_final),
    );
    try testing.expectEqual(Phase.final_ready, b_bad_sk.phase());

    // Nonce mismatch and excessive iterations are rejected before state transition.
    var checked: Client = try .init(.{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer checked.clear();
    try testing.expectError(
        error.InvalidFormat,
        checked.finalResponseWithSaltedPassword(
            "r=wrong,s=" ++ test_vectors.salt_b64 ++ ",i=4096",
            &salted,
        ),
    );
    try testing.expectError(
        error.InvalidFormat,
        checked.finalResponseWithKeys(
            "r=wrong,s=" ++ test_vectors.salt_b64 ++ ",i=4096",
            &test_vectors.client_key,
            &test_vectors.server_key,
        ),
    );
    try testing.expectError(
        error.InvalidFormat,
        checked.finalResponseWithSaltedPassword(
            "r=" ++ test_vectors.combined_nonce ++ ",s=" ++ test_vectors.salt_b64 ++ ",i=1048577",
            &salted,
        ),
    );
    try testing.expectError(
        error.InvalidFormat,
        checked.finalResponseWithKeys(
            "r=" ++ test_vectors.combined_nonce ++ ",s=" ++ test_vectors.salt_b64 ++ ",i=0",
            &test_vectors.client_key,
            &test_vectors.server_key,
        ),
    );
    try testing.expectEqual(Phase.initial, checked.phase());

    // Calling again after reaching final_ready returns InvalidState.
    _ = try checked.finalResponseWithSaltedPassword(test_vectors.server_first, &salted);
    try testing.expectError(
        error.InvalidState,
        checked.finalResponseWithSaltedPassword(test_vectors.server_first, &salted),
    );
    try testing.expectError(
        error.InvalidState,
        checked.finalResponseWithKeys(
            test_vectors.server_first,
            &test_vectors.client_key,
            &test_vectors.server_key,
        ),
    );
}

test "saltedPassword exposes derived secret only in derived phase for caching" {
    const expected = try kdf.hi(
        test_vectors.password,
        &test_vectors.salt,
        test_vectors.iterations,
    );

    var client: Client = try .init(.{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer client.clear();
    try testing.expectError(error.InvalidState, client.saltedPassword());
    try client.beginFinalResponse(test_vectors.server_first, test_vectors.password);
    try testing.expectError(error.InvalidState, client.saltedPassword());
    while (!(try client.step(64))) {}
    const captured = (try client.saltedPassword()).*;
    try testing.expectEqualSlices(u8, &expected, &captured);
    _ = try client.finishFinalResponse();
    try testing.expectError(error.InvalidState, client.saltedPassword());

    var cf_buf: [64]u8 = undefined;
    var final_buf: [128]u8 = undefined;
    var b: Borrowed = try .init(&cf_buf, .{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer b.clear();
    try testing.expectError(error.InvalidState, b.saltedPassword());
    try b.beginFinalResponse(test_vectors.server_first, test_vectors.password);
    try testing.expectError(error.InvalidState, b.saltedPassword());
    while (!(try b.step(64))) {}
    const b_captured = (try b.saltedPassword()).*;
    try testing.expectEqualSlices(u8, &expected, &b_captured);
    _ = try b.finishFinalResponse(&final_buf);
    try testing.expectError(error.InvalidState, b.saltedPassword());

    // Reuse captured SaltedPassword in a fresh exchange.
    var cached: Client = try .init(.{
        .username = test_vectors.username,
        .nonce = test_vectors.client_nonce,
    });
    defer cached.clear();
    try testing.expectEqualStrings(
        test_vectors.client_final,
        try cached.finalResponseWithSaltedPassword(test_vectors.server_first, &b_captured),
    );
    try cached.verifyServerFinal(test_vectors.server_final);
}

test "struct size and alignment budgets" {
    try testing.expect(@sizeOf(Pbkdf2) <= 144);
    try testing.expect(@alignOf(Pbkdf2) <= 4);
    try testing.expect(@sizeOf(Borrowed) <= 208);
    try testing.expect(@alignOf(Borrowed) <= 8);
    try testing.expect(@sizeOf(Client) <= 1344);
    try testing.expect(@alignOf(Client) <= 4);
}
