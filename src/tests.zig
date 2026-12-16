//! Cross-module exchange tests.

const std = @import("std");
const testing = std.testing;

const Client = @import("Client.zig");
const kdf = @import("kdf.zig");
const message = @import("message.zig");
const Server = @import("Server.zig");
const StoredSecret = @import("StoredSecret.zig");

test "client and server round-trip with channel binding and authzid" {
    const binding_data: [32]u8 = @splat(0x42);
    const binding: message.Binding = .{
        .name = "tls-server-end-point",
        .data = &binding_data,
    };
    const secret = try StoredSecret.fromPassword("pencil", "salt", 4096);

    var client: Client = try .init(.{
        .username = "user",
        .authzid = "admin",
        .nonce = "client-nonce",
        .channel_binding = .{ .used = binding },
    });
    var server: Server = try .init(.{
        .secret = secret,
        .nonce = "server-nonce",
        .channel_binding = binding,
    });

    const client_first = client.initialResponse();
    try testing.expectEqualStrings(
        "p=tls-server-end-point,a=admin,n=user,r=client-nonce",
        client_first,
    );
    const server_first = try server.serverFirst(client_first);
    const client_final = try client.finalResponse(server_first, "pencil");
    const verified = try server.verifyClientFinal(client_final);
    try client.verifyServerFinal(verified.server_final);

    const keys = try kdf.deriveKeys("pencil", "salt", 4096);
    try testing.expectEqualSlices(u8, &keys.client_key, &verified.client_key);
}

test "server accepts n when it supports channel binding" {
    const binding_data: [32]u8 = @splat(0x42);
    const secret = try StoredSecret.fromPassword("pencil", "salt", 4096);
    var client: Client = try .init(.{
        .username = "user",
        .nonce = "client",
    });
    var server: Server = try .init(.{
        .secret = secret,
        .nonce = "server",
        .channel_binding = .{ .name = "tls-server-end-point", .data = &binding_data },
    });
    const server_first = try server.serverFirst(client.initialResponse());
    const client_final = try client.finalResponse(server_first, "pencil");
    const verified = try server.verifyClientFinal(client_final);
    try client.verifyServerFinal(verified.server_final);
}

test "server accepts y when it does not support channel binding" {
    const secret = try StoredSecret.fromPassword("pencil", "salt", 4096);
    var client: Client = try .init(.{
        .username = "user",
        .nonce = "client",
        .channel_binding = .not_offered,
    });
    var server: Server = try .init(.{
        .secret = secret,
        .nonce = "server",
    });
    const server_first = try server.serverFirst(client.initialResponse());
    const client_final = try client.finalResponse(server_first, "pencil");
    const verified = try server.verifyClientFinal(client_final);
    try client.verifyServerFinal(verified.server_final);
}

test "server rejects a client-final with a different channel binding" {
    const binding_data: [32]u8 = @splat(0x42);
    const binding: message.Binding = .{
        .name = "tls-server-end-point",
        .data = &binding_data,
    };
    const secret = try StoredSecret.fromPassword("pencil", "salt", 4096);
    var client: Client = try .init(.{
        .username = "user",
        .nonce = "client",
        .channel_binding = .{ .used = binding },
    });
    var server: Server = try .init(.{
        .secret = secret,
        .nonce = "server",
        .channel_binding = binding,
    });
    const server_first = try server.serverFirst(client.initialResponse());
    const client_final = try client.finalResponse(server_first, "pencil");
    var tampered: [256]u8 = undefined;
    @memcpy(tampered[0..client_final.len], client_final);
    tampered[2] = if (tampered[2] == 'A') 'B' else 'A';
    try testing.expectError(
        error.InvalidFormat,
        server.verifyClientFinal(tampered[0..client_final.len]),
    );
}
