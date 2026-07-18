//! Zig-native replacement for libop's op_strbuf_t (see libop/include/op_strbuf.h).
//! Not a transliteration: Zig's ArrayList already avoids the realloc-storm
//! op_strbuf's inline small-string buffer existed to dodge, so this is just
//! a thin, allocator-explicit wrapper with the same call-shape as the C API
//! (init/appendf/str/deinit) to keep later call-site ports mechanical.

const std = @import("std");

pub const StrBuf = struct {
    buf: std.ArrayList(u8),
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) StrBuf {
        return .{ .buf = .empty, .allocator = allocator };
    }

    pub fn deinit(self: *StrBuf) void {
        self.buf.deinit(self.allocator);
    }

    pub fn append(self: *StrBuf, s: []const u8) !void {
        try self.buf.appendSlice(self.allocator, s);
    }

    pub fn appendf(self: *StrBuf, comptime fmt: []const u8, args: anytype) !void {
        try self.buf.print(self.allocator, fmt, args);
    }

    pub fn str(self: *const StrBuf) []const u8 {
        return self.buf.items;
    }

    pub fn reset(self: *StrBuf) void {
        self.buf.clearRetainingCapacity();
    }
};

test "append and appendf build the expected string" {
    var sb = StrBuf.init(std.testing.allocator);
    defer sb.deinit();

    try sb.append("prefix ");
    try sb.appendf("middle {s}", .{"arg"});
    try sb.append(" suffix");

    try std.testing.expectEqualStrings("prefix middle arg suffix", sb.str());
}

test "reset clears content but keeps capacity" {
    var sb = StrBuf.init(std.testing.allocator);
    defer sb.deinit();

    try sb.append("hello world");
    const cap_before = sb.buf.capacity;
    sb.reset();

    try std.testing.expectEqualStrings("", sb.str());
    try std.testing.expect(sb.buf.capacity >= cap_before);
}
