//! The four message parsers and the PostgreSQL verifier parser. Each message
//! is one fixed RFC 7677 string; `blackBox` keeps the optimizer from
//! constant-folding the parse away.

const scram = @import("scram");
const testingx = @import("testingx");

const vectors = @import("vectors.zig");

const long_client_first = blk: {
    var bytes: [5 + 200 + 8]u8 = undefined;
    @memcpy(bytes[0..5], "n,,n=");
    @memset(bytes[5..205], 'a');
    @memcpy(bytes[205..213], ",r=nonce");
    break :blk bytes;
};

pub fn benchmarkParseClientFirst(b: *testingx.B) !void {
    var sink: usize = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        const parsed = try scram.message.parseClientFirst(b.blackBox(vectors.client_first));
        sink +%= parsed.username.len + parsed.nonce.len;
    }
}

pub fn benchmarkParseClientFirstLong(b: *testingx.B) !void {
    var sink: usize = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        const parsed = try scram.message.parseClientFirst(b.blackBox(&long_client_first));
        sink +%= parsed.username.len + parsed.nonce.len;
    }
}

pub fn benchmarkParseClientFirstLongTrusted(b: *testingx.B) !void {
    var sink: usize = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        const parsed = try scram.message.parseClientFirstWith(
            b.blackBox(&long_client_first),
            .{ .validation = .trusted },
        );
        sink +%= parsed.username.len + parsed.nonce.len;
    }
}

pub fn benchmarkParseServerFirst(b: *testingx.B) !void {
    var sink: usize = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        const parsed = try scram.message.parseServerFirst(b.blackBox(vectors.server_first));
        sink +%= parsed.nonce.len + parsed.iterations;
    }
}

pub fn benchmarkParseClientFinal(b: *testingx.B) !void {
    var sink: usize = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        const parsed = try scram.message.parseClientFinal(b.blackBox(vectors.client_final));
        sink +%= parsed.nonce.len + parsed.proof_b64.len;
    }
}

pub fn benchmarkParseServerFinal(b: *testingx.B) !void {
    var sink: usize = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        const parsed = try scram.message.parseServerFinal(b.blackBox(vectors.server_final));
        sink +%= parsed.verifier.len;
    }
}

pub fn benchmarkParseStoredSecret(b: *testingx.B) !void {
    var sink: usize = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        const parsed: scram.StoredSecret = try .parse(b.blackBox(vectors.stored_secret));
        sink +%= parsed.salt.len + parsed.iterations;
    }
}
