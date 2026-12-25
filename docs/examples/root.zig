//! The guide's examples, compiled and run with the module's own test suite.
//! A guide page cannot show code that does not build.

const std = @import("std");
const testing = std.testing;

const scram = @import("scram");

const client_first = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
const server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
    "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
const client_final = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
    "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
const server_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
const salt = [_]u8{
    0x5b, 0x6d, 0x99, 0x68, 0x9d, 0x12, 0x35, 0x8e,
    0xec, 0xa0, 0x4b, 0x14, 0x12, 0x36, 0xfa, 0x81,
};

test "the client exchange" {
    var client: scram.Client = try .init(.{
        .username = "user",
        .nonce = "rOprNGfwEbeRWgbNEkqO",
    });
    try testing.expectEqualStrings(client_first, try client.initialResponse());
    const final = try client.finalResponse(server_first, "pencil");
    try testing.expectEqualStrings(client_final, final);
    try client.verifyServerFinal(server_final);
    client.clear();
}

test "the client exchange in event-loop ticks" {
    var client: scram.Client = try .init(.{
        .username = "user",
        .nonce = "rOprNGfwEbeRWgbNEkqO",
    });
    try client.beginFinalResponse(server_first, "pencil");
    while (!(try client.step(64))) {}
    try testing.expectEqualStrings(client_final, try client.finishFinalResponse());
    try client.verifyServerFinal(server_final);
    client.clear();
}

test "the server exchange" {
    const secret: scram.StoredSecret = try .fromPassword("pencil", &salt, 4096);

    var server: scram.Server = try .init(.{
        .nonce = "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
    });
    try server.acceptClientFirst(client_first);
    try testing.expectEqualStrings("user", server.username());
    try testing.expect(server.authzid() == null);

    const first = try server.serverFirst(secret);
    try testing.expectEqualStrings(server_first, first);
    const verified = try server.verifyClientFinal(client_final);
    try testing.expectEqualStrings(server_final, verified.server_final);
    server.clear();
}

test "a stored secret in PostgreSQL form" {
    const text = "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$" ++
        "WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:" ++
        "wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=";
    const secret: scram.StoredSecret = try .parse(text);
    var out: [256]u8 = undefined;
    try testing.expectEqualStrings(text, try secret.format(&out));
}

test "the borrowed client and its phase" {
    var cf_buf: [64]u8 = undefined;
    var client: scram.Client.Borrowed = try .init(&cf_buf, .{
        .username = "user",
        .nonce = "rOprNGfwEbeRWgbNEkqO",
    });
    defer client.clear();
    try testing.expectEqual(scram.Client.Phase.initial, client.phase());
    try testing.expectEqualStrings(client_first, try client.initialResponse());

    try client.beginFinalResponse(server_first, "pencil");
    try testing.expectEqual(scram.Client.Phase.deriving, client.phase());
    try testing.expectEqual(client_final.len, try client.finalResponseLen());
    while (!(try client.step(64))) {}

    try testing.expectEqual(scram.Client.Phase.derived, client.phase());
    var final_buf: [128]u8 = undefined;
    const final = try client.finishFinalResponse(&final_buf);
    try testing.expectEqualStrings(client_final, final);
    try testing.expectEqual(scram.Client.Phase.final_ready, client.phase());
    try client.verifyServerFinal(server_final);
}

test "the client exchange with a precomputed salted password" {
    const salted = try scram.kdf.hi("pencil", &salt, 4096);
    var client: scram.Client = try .init(.{
        .username = "user",
        .nonce = "rOprNGfwEbeRWgbNEkqO",
    });
    defer client.clear();
    try testing.expectEqualStrings(client_first, try client.initialResponse());
    const final = try client.finalResponseWithSaltedPassword(server_first, &salted);
    try testing.expectEqualStrings(client_final, final);
    try client.verifyServerFinal(server_final);
}

test "the borrowed client with precomputed keys" {
    const salted = try scram.kdf.hi("pencil", &salt, 4096);
    const derived = scram.kdf.keysFromSaltedPassword(&salted);
    const keys = scram.kdf.keysFromClientAndServer(&derived.client_key, &derived.server_key);
    var cf_buf: [64]u8 = undefined;
    var client: scram.Client.Borrowed = try .init(&cf_buf, .{
        .username = "user",
        .nonce = "rOprNGfwEbeRWgbNEkqO",
    });
    defer client.clear();
    try testing.expectEqualStrings(client_first, try client.initialResponse());
    var final_buf: [128]u8 = undefined;
    const final = try client.finalResponseWithKeys(
        &final_buf,
        server_first,
        &keys.client_key,
        &keys.server_key,
    );
    try testing.expectEqualStrings(client_final, final);
    try client.verifyServerFinal(server_final);
}

test "the derived salted password is available in the derived phase" {
    var client: scram.Client = try .init(.{
        .username = "user",
        .nonce = "rOprNGfwEbeRWgbNEkqO",
    });
    defer client.clear();
    try client.beginFinalResponse(server_first, "pencil");
    while (!(try client.step(512))) {}
    try testing.expectEqual(scram.Client.Phase.derived, client.phase());
    const salted = (try client.saltedPassword()).*;
    try testing.expectEqualStrings(client_final, try client.finishFinalResponse());
    try client.verifyServerFinal(server_final);

    var cached: scram.Client = try .init(.{
        .username = "user",
        .nonce = "rOprNGfwEbeRWgbNEkqO",
    });
    defer cached.clear();
    try testing.expectEqualStrings(
        client_final,
        try cached.finalResponseWithSaltedPassword(server_first, &salted),
    );
    try cached.verifyServerFinal(server_final);
}
