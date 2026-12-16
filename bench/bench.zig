//! The benchmark suite root. `addMod` finds every top-level
//! `pub fn benchmark*` in each module and registers it by name.

const testingx = @import("testingx");

const exchange = @import("exchange_bench.zig");
const message = @import("message_bench.zig");
const pbkdf2 = @import("pbkdf2_bench.zig");

pub fn benchmarkMain(b: *testingx.B) !void {
    try b.addMod(pbkdf2);
    try b.addMod(exchange);
    try b.addMod(message);
}
