//! Cross-module exchange tests.

const std = @import("std");
const mem = std.mem;
const testing = std.testing;

const stdx = @import("stdx");
const base64 = stdx.base64.standard;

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
    const secret: StoredSecret = try .fromPassword("pencil", "salt", 4096);

    var client: Client = try .init(.{
        .username = "user",
        .authzid = "admin",
        .nonce = "client-nonce",
        .channel_binding = .{ .used = binding },
    });
    var server: Server = try .init(.{
        .nonce = "server-nonce",
        .channel_binding = binding,
        .mechanism = .plus,
    });

    const client_first = try client.initialResponse();
    try testing.expectEqualStrings(
        "p=tls-server-end-point,a=admin,n=user,r=client-nonce",
        client_first,
    );
    try server.acceptClientFirst(client_first);
    const server_first = try server.serverFirst(secret);
    const client_final = try client.finalResponse(server_first, "pencil");
    const verified = try server.verifyClientFinal(client_final);
    try client.verifyServerFinal(verified.server_final);

    const keys = try kdf.deriveKeys("pencil", "salt", 4096);
    try testing.expectEqualSlices(u8, &keys.client_key, &verified.client_key);
}

test "server accepts n when it supports channel binding" {
    const binding_data: [32]u8 = @splat(0x42);
    const secret: StoredSecret = try .fromPassword("pencil", "salt", 4096);
    var client: Client = try .init(.{
        .username = "user",
        .nonce = "client",
    });
    var server: Server = try .init(.{
        .nonce = "server",
        .channel_binding = .{ .name = "tls-server-end-point", .data = &binding_data },
    });
    try server.acceptClientFirst(try client.initialResponse());
    const server_first = try server.serverFirst(secret);
    const client_final = try client.finalResponse(server_first, "pencil");
    const verified = try server.verifyClientFinal(client_final);
    try client.verifyServerFinal(verified.server_final);
}

test "server accepts y when it does not support channel binding" {
    const secret: StoredSecret = try .fromPassword("pencil", "salt", 4096);
    var client: Client = try .init(.{
        .username = "user",
        .nonce = "client",
        .channel_binding = .not_offered,
    });
    var server: Server = try .init(.{
        .nonce = "server",
    });
    try server.acceptClientFirst(try client.initialResponse());
    const server_first = try server.serverFirst(secret);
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
    const secret: StoredSecret = try .fromPassword("pencil", "salt", 4096);
    var client: Client = try .init(.{
        .username = "user",
        .nonce = "client",
        .channel_binding = .{ .used = binding },
    });
    var server: Server = try .init(.{
        .nonce = "server",
        .channel_binding = binding,
        .mechanism = .plus,
    });
    try server.acceptClientFirst(try client.initialResponse());
    const server_first = try server.serverFirst(secret);
    const client_final = try client.finalResponse(server_first, "pencil");
    var tampered: [256]u8 = undefined;
    @memcpy(tampered[0..client_final.len], client_final);
    tampered[2] = if (tampered[2] == 'A') 'B' else 'A';
    try testing.expectError(
        error.ChannelBindingsDontMatch,
        server.verifyClientFinal(tampered[0..client_final.len]),
    );
}

test "server accepts a client-final extension in the auth message" {
    const salt = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const keys = try kdf.deriveKeys("pencil", &salt, 4096);
    const secret: StoredSecret = try .fromKeys(
        &salt,
        4096,
        keys.stored_key,
        keys.server_key,
    );
    var client: Client = try .init(.{
        .username = "user",
        .nonce = "client",
    });
    var server: Server = try .init(.{ .nonce = "server" });
    const client_first = try client.initialResponse();
    try server.acceptClientFirst(client_first);
    const server_first = try server.serverFirst(secret);

    const without_proof = "c=biws,r=clientserver,x=1";
    var auth_storage: [512]u8 = undefined;
    const auth = try message.buildAuthMessage(
        &auth_storage,
        client_first["n,,".len..],
        server_first,
        without_proof,
    );

    const signature = kdf.clientSignature(&keys.stored_key, auth);
    const proof = kdf.clientProof(&keys.client_key, &signature);
    var final_buf: [256]u8 = undefined;
    @memcpy(final_buf[0..without_proof.len], without_proof);
    const built = try message.appendClientProof(&final_buf, without_proof.len, &proof);

    const verified = try server.verifyClientFinal(built.message);
    const expected_server = kdf.serverSignature(&keys.server_key, auth);
    var expected_final: [64]u8 = undefined;
    try testing.expectEqualStrings(
        try message.buildServerFinal(&expected_final, &expected_server),
        verified.server_final,
    );
}

test "client accepts a server-first extension in the auth message" {
    const salt = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    var salt_b64_buf: [16]u8 = undefined;
    const salt_b64 = base64.encode(&salt_b64_buf, &salt);
    var server_first_buf: [128]u8 = undefined;
    var sw: stdx.buffer.Slice(u8) = .init(&server_first_buf);
    try sw.appendSlice("r=clientserver,s=");
    try sw.appendSlice(salt_b64);
    try sw.appendSlice(",i=1,x=1");
    const server_first = sw.constSlice();

    var client: Client = try .init(.{
        .username = "user",
        .nonce = "client",
    });
    const client_first = try client.initialResponse();
    const final = try client.finalResponse(server_first, "pencil");

    const without_proof = "c=biws,r=clientserver";
    var auth_storage: [512]u8 = undefined;
    const auth = try message.buildAuthMessage(
        &auth_storage,
        client_first["n,,".len..],
        server_first,
        without_proof,
    );

    const keys = try kdf.deriveKeys("pencil", &salt, 1);
    const signature = kdf.clientSignature(&keys.stored_key, auth);
    const proof = kdf.clientProof(&keys.client_key, &signature);
    var expected_final_buf: [256]u8 = undefined;
    const expected_final = try message.buildClientFinal(
        &expected_final_buf,
        "biws",
        "clientserver",
        &proof,
    );
    try testing.expectEqualStrings(expected_final.message, final);

    const server_signature = kdf.serverSignature(&keys.server_key, auth);
    var server_final_buf: [64]u8 = undefined;
    const server_final = try message.buildServerFinal(&server_final_buf, &server_signature);
    try client.verifyServerFinal(server_final);
}

test "borrowed client and server round-trip with channel binding and authzid" {
    const binding_data: [32]u8 = @splat(0x42);
    const binding: message.Binding = .{
        .name = "tls-server-end-point",
        .data = &binding_data,
    };
    const secret: StoredSecret = try .fromPassword("pencil", "salt", 16);

    var cf_buf: [128]u8 = undefined;
    var client: Client.Borrowed = try .init(&cf_buf, .{
        .username = "user",
        .authzid = "admin",
        .nonce = "client-nonce",
        .channel_binding = .{ .used = binding },
    });
    defer client.clear();
    var server: Server = try .init(.{
        .nonce = "server-nonce",
        .channel_binding = binding,
        .mechanism = .plus,
    });
    defer server.clear();

    try server.acceptClientFirst(try client.initialResponse());
    const server_first = try server.serverFirst(secret);
    var final_buf: [256]u8 = undefined;
    const client_final = try client.finalResponse(&final_buf, server_first, "pencil");
    const verified = try server.verifyClientFinal(client_final);
    try client.verifyServerFinal(verified.server_final);
}

test "clear wipes Client, Server, and StoredSecret memory" {
    var secret: StoredSecret = try .fromPassword("pencil", "salt", 16);
    var client: Client = try .init(.{ .username = "user", .nonce = "client" });
    var server: Server = try .init(.{ .nonce = "server" });
    try server.acceptClientFirst(try client.initialResponse());
    const sf = try server.serverFirst(secret);
    try client.beginFinalResponse(sf, "pencil");

    client.clear();
    server.clear();
    secret.clear();

    for (mem.asBytes(&client)) |b| try testing.expectEqual(@as(u8, 0), b);
    for (mem.asBytes(&server)) |b| try testing.expectEqual(@as(u8, 0), b);
    for (mem.asBytes(&secret)) |b| try testing.expectEqual(@as(u8, 0), b);
}

test "escaped username round-trips through the exchange" {
    const secret: StoredSecret = try .fromPassword("pencil", "salt", 4096);
    var client: Client = try .init(.{
        .username = "a,b=c",
        .nonce = "client",
    });
    var server: Server = try .init(.{ .nonce = "server" });
    try server.acceptClientFirst(try client.initialResponse());
    try testing.expectEqualStrings("a=2Cb=3Dc", server.username());
    var name_buf: [32]u8 = undefined;
    try testing.expectEqualStrings(
        "a,b=c",
        try message.unescapeName(&name_buf, server.username()),
    );
    const server_first = try server.serverFirst(secret);
    const client_final = try client.finalResponse(server_first, "pencil");
    const verified = try server.verifyClientFinal(client_final);
    try client.verifyServerFinal(verified.server_final);
}

test "precomputed salted password and keys round-trip with server and channel binding" {
    const binding_data: [32]u8 = @splat(0x5a);
    const binding: message.Binding = .{
        .name = "tls-server-end-point",
        .data = &binding_data,
    };
    const secret: StoredSecret = try .fromPassword("pencil", "salt", 64);
    const salted = try kdf.hi("pencil", "salt", 64);
    const keys = kdf.keysFromSaltedPassword(&salted);

    // Client with SaltedPassword + channel binding.
    {
        var client: Client = try .init(.{
            .username = "user",
            .nonce = "client-salted",
            .channel_binding = .{ .used = binding },
        });
        defer client.clear();
        var server: Server = try .init(.{
            .nonce = "server-salted",
            .channel_binding = binding,
            .mechanism = .plus,
        });
        defer server.clear();

        try server.acceptClientFirst(try client.initialResponse());
        const server_first = try server.serverFirst(secret);
        const client_final = try client.finalResponseWithSaltedPassword(server_first, &salted);
        const verified = try server.verifyClientFinal(client_final);
        try testing.expectEqualSlices(u8, &keys.client_key, &verified.client_key);
        try client.verifyServerFinal(verified.server_final);
    }

    // Borrowed client with ClientKey + ServerKey + channel binding.
    {
        var cf_buf: [128]u8 = undefined;
        var final_buf: [256]u8 = undefined;
        var client: Client.Borrowed = try .init(&cf_buf, .{
            .username = "user",
            .nonce = "client-keys",
            .channel_binding = .{ .used = binding },
        });
        defer client.clear();
        var server: Server = try .init(.{
            .nonce = "server-keys",
            .channel_binding = binding,
            .mechanism = .plus,
        });
        defer server.clear();

        try server.acceptClientFirst(try client.initialResponse());
        const server_first = try server.serverFirst(secret);
        const client_final = try client.finalResponseWithKeys(
            &final_buf,
            server_first,
            &keys.client_key,
            &keys.server_key,
        );
        const verified = try server.verifyClientFinal(client_final);
        try testing.expectEqualSlices(u8, &keys.client_key, &verified.client_key);
        try client.verifyServerFinal(verified.server_final);
    }

    // Server rejects proof built with wrong ClientKey.
    {
        var wrong_client_key = keys.client_key;
        wrong_client_key[0] ^= 0x01;
        var client: Client = try .init(.{
            .username = "user",
            .nonce = "client-wrong",
        });
        defer client.clear();
        var server: Server = try .init(.{ .nonce = "server-wrong" });
        defer server.clear();

        try server.acceptClientFirst(try client.initialResponse());
        const server_first = try server.serverFirst(secret);
        const client_final = try client.finalResponseWithKeys(
            server_first,
            &wrong_client_key,
            &keys.server_key,
        );
        try testing.expectError(error.InvalidProof, server.verifyClientFinal(client_final));
    }
}
