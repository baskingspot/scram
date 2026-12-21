//! The two state machines over the RFC 7677 exchange. The client pays PBKDF2;
//! the server verifies against StoredKey and ServerKey with no password hash.

const std = @import("std");

const scram = @import("scram");
const testingx = @import("testingx");

const vectors = @import("vectors.zig");

pub fn benchmarkClientFinal(b: *testingx.B) !void {
    var sink: usize = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        var client: scram.Client = try .init(.{
            .username = vectors.username,
            .nonce = vectors.client_nonce,
        });
        const final = try client.finalResponse(b.blackBox(vectors.server_first), vectors.password);
        try client.verifyServerFinal(b.blackBox(vectors.server_final));
        sink +%= final.len;
    }
}

pub fn benchmarkServerVerify(b: *testingx.B) !void {
    const secret: scram.StoredSecret = try .parse(vectors.stored_secret);
    var sink: usize = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        var server: scram.Server = try .init(.{
            .nonce = vectors.server_nonce,
        });
        try server.acceptClientFirst(b.blackBox(vectors.client_first));
        const first = try server.serverFirst(secret);
        const verified = try server.verifyClientFinal(b.blackBox(vectors.client_final));
        if (!std.mem.eql(u8, verified.server_final, vectors.server_final)) {
            return error.BadServerFinal;
        }
        sink +%= first.len + verified.server_final.len;
    }
}
