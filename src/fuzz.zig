//! Fuzz the SCRAM message parsers and the verifier parser.
//!
//! `just test` replays each corpus entry. `just fuzz 10M` adds mutation with
//! Zig's own fuzzer. The property is that every parser terminates and every
//! slice it returns points inside the input it was given.

const std = @import("std");
const testing = std.testing;

const message = @import("message.zig");
const StoredSecret = @import("StoredSecret.zig");

fn within(slice: []const u8, input: []const u8) bool {
    if (slice.len == 0) return true;
    const start = @intFromPtr(slice.ptr);
    const base = @intFromPtr(input.ptr);
    if (start < base) return false;
    const offset = start - base;
    return offset <= input.len and slice.len <= input.len - offset;
}

test "fuzz client-first parser" {
    try testing.fuzz({}, struct {
        fn run(_: void, smith: *testing.Smith) anyerror!void {
            var buffer: [65536]u8 = undefined;
            const len = smith.slice(&buffer);
            const input = buffer[0..len];

            const parsed = message.parseClientFirst(input) catch return;
            try testing.expect(within(parsed.gs2_header, input));
            try testing.expect(within(parsed.bare, input));
            try testing.expect(within(parsed.username, input));
            try testing.expect(within(parsed.nonce, input));
            if (parsed.authzid) |authzid| {
                try testing.expect(within(authzid, input));
            }
            switch (parsed.flag) {
                .used => |name| try testing.expect(within(name, input)),
                else => {},
            }
        }
    }.run, .{ .corpus = &.{
        "n,,n=user,r=rOprNGfwEbeRWgbNEkqO",
        "n,,n=,r=nonce",
        "p=tls-server-end-point,a=admin,n=a=2Cb=3Dc,r=nonce,x=1",
        "y,,n=user,r=nonce",
        "n,,m=1,n=user,r=nonce",
        "",
        ",",
    } });
}

test "fuzz server-first parser" {
    try testing.fuzz({}, struct {
        fn run(_: void, smith: *testing.Smith) anyerror!void {
            var buffer: [65536]u8 = undefined;
            const len = smith.slice(&buffer);
            const input = buffer[0..len];

            const parsed = message.parseServerFirst(input) catch return;
            try testing.expect(within(parsed.nonce, input));
            try testing.expect(within(parsed.salt_b64, input));
            try testing.expect(parsed.iterations > 0);
        }
    }.run, .{ .corpus = &.{
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
            "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
        "r=nonce,s=c2FsdA==,i=1,x=1",
        "r=nonce,s=c2FsdA==,i=0",
        "r=nonce,s=c2FsdA==,i=04096",
        "r=nonce,s=!!,i=4096",
        "m=1,r=nonce,s=c2FsdA==,i=4096",
        "",
    } });
}

test "fuzz client-final parser" {
    try testing.fuzz({}, struct {
        fn run(_: void, smith: *testing.Smith) anyerror!void {
            var buffer: [65536]u8 = undefined;
            const len = smith.slice(&buffer);
            const input = buffer[0..len];

            const parsed = message.parseClientFinal(input) catch return;
            try testing.expect(within(parsed.channel_binding_b64, input));
            try testing.expect(within(parsed.nonce, input));
            try testing.expect(within(parsed.proof_b64, input));
            try testing.expect(within(parsed.without_proof, input));
        }
    }.run, .{ .corpus = &.{
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0," ++
            "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
        "c=biws,r=nonce,x=1,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
        "c=biws,r=nonce,p=AAAA",
        "c=biws,r=nonce,m=1,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
        "r=nonce,c=biws,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
        "",
    } });
}

test "fuzz server-final parser" {
    try testing.fuzz({}, struct {
        fn run(_: void, smith: *testing.Smith) anyerror!void {
            var buffer: [65536]u8 = undefined;
            const len = smith.slice(&buffer);
            const input = buffer[0..len];

            const parsed = message.parseServerFinal(input) catch return;
            switch (parsed) {
                .verifier => |v| try testing.expect(within(v, input)),
                .server_error => |e| try testing.expect(within(e, input)),
            }
        }
    }.run, .{ .corpus = &.{
        "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
        "e=invalid-proof",
        "v=AAAA",
        "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=,m=1",
        "",
    } });
}

test "fuzz stored secret parser" {
    try testing.fuzz({}, struct {
        fn run(_: void, smith: *testing.Smith) anyerror!void {
            var buffer: [65536]u8 = undefined;
            const len = smith.slice(&buffer);
            const input = buffer[0..len];

            const parsed = StoredSecret.parse(input) catch return;
            var out: [512]u8 = undefined;
            const formatted = try parsed.format(&out);
            const reparsed: StoredSecret = try .parse(formatted);
            try testing.expectEqual(parsed.iterations, reparsed.iterations);
            try testing.expectEqualStrings(
                parsed.salt.constSlice(),
                reparsed.salt.constSlice(),
            );
            try testing.expectEqualSlices(u8, &parsed.stored_key, &reparsed.stored_key);
            try testing.expectEqualSlices(u8, &parsed.server_key, &reparsed.server_key);
        }
    }.run, .{ .corpus = &.{
        "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$" ++
            "WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:" ++
            "wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=",
        "SCRAM-SHA-256$0:c2FsdA==$" ++
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:" ++
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "SCRAM-SHA-256$4096:c2FsdA==",
        "",
    } });
}
