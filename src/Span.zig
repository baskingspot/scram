//! Compact `(offset, len)` slice reference inside a fixed-capacity buffer.
//!
//! `Client` and `Server` store message bytes inline in `buffer.Array` fields
//! and keep `Span`s instead of raw pointers so instances stay freely movable.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const Span = @This();

offset: u16,
len: u16,

/// An empty span at offset zero.
pub const empty: Span = .{ .offset = 0, .len = 0 };

/// Record `sub` as an offset and length relative to `base`.
pub fn from(base: []const u8, sub: []const u8) Span {
    if (sub.len == 0) return .empty;
    const base_addr = @intFromPtr(base.ptr);
    const sub_addr = @intFromPtr(sub.ptr);
    assert(sub_addr >= base_addr);
    const offset = sub_addr - base_addr;
    assert(offset <= base.len);
    assert(sub.len <= base.len - offset);
    return .{
        .offset = @intCast(offset),
        .len = @intCast(sub.len),
    };
}

/// Resolve this span inside `buf`.
pub fn slice(self: Span, buf: []const u8) []const u8 {
    return buf[self.offset..][0..self.len];
}

/// True when this span covers zero bytes.
pub fn isEmpty(self: Span) bool {
    return self.len == 0;
}

test "round-trips a subslice inside its parent buffer" {
    const parent = "n,a=admin,n=user,r=nonce";
    const span: Span = .from(parent, parent[4..9]);
    try testing.expect(!span.isEmpty());
    try testing.expectEqualStrings("admin", span.slice(parent));

    const empty_span: Span = .from(parent, parent[0..0]);
    try testing.expect(empty_span.isEmpty());
    try testing.expectEqualStrings("", empty_span.slice(parent));
}
