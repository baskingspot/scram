pub const pbkdf2Batch = *const fn (
    *const [8]u32,
    *const [8]u32,
    *[32]u8,
    *[32]u8,
    u32,
) callconv(.c) void;

pub const hmacSha256 = *const fn (
    *const [8]u32,
    *const [8]u32,
    [*]const u8,
    usize,
    *[32]u8,
) callconv(.c) void;
