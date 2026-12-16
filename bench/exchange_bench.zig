//! The two state machines over the RFC 7677 exchange. The client pays PBKDF2;
//! the server verifies against StoredKey and ServerKey with no password hash.

const std = @import("std");

const scram = @import("scram");
const testingx = @import("testingx");

const client_first = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
const server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
    "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
const client_final = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
    "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
const server_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

const rfc_secret_text = "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$" ++
    "WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:" ++
    "wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=";

pub fn benchmarkClientFinal(b: *testingx.B) !void {
    var sink: usize = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        var client: scram.Client = try .init(.{
            .username = "user",
            .nonce = "rOprNGfwEbeRWgbNEkqO",
        });
        const final = try client.finalResponse(b.blackBox(server_first), "pencil");
        try client.verifyServerFinal(b.blackBox(server_final));
        sink +%= final.len;
    }
}

pub fn benchmarkServerVerify(b: *testingx.B) !void {
    const secret = try scram.StoredSecret.parse(rfc_secret_text);
    var sink: usize = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        var server: scram.Server = try .init(.{
            .nonce = "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
        });
        try server.acceptClientFirst(b.blackBox(client_first));
        const first = try server.serverFirst(secret);
        const verified = try server.verifyClientFinal(b.blackBox(client_final));
        if (!std.mem.eql(u8, verified.server_final, server_final)) return error.BadServerFinal;
        sink +%= first.len + verified.server_final.len;
    }
}
