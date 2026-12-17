// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop global ignore list + `#4v:` flat-file serialization (`src/userrec.c:write_ignores`).

const std = @import("std");
const rfc1459 = @import("../core/rfc1459.zig");
const match = @import("../core/match.zig");
const misc = @import("../core/misc.zig");

pub const IGNORE_NAME = "*ignore";

pub const IgnoreRecord = struct {
    mask: []u8,
    user: []u8,
    msg: []u8,
    expire: i64 = 0,
    added: i64 = 0,
    perm: bool = false,

    pub fn deinit(self: *IgnoreRecord, allocator: std.mem.Allocator) void {
        allocator.free(self.mask);
        allocator.free(self.user);
        allocator.free(self.msg);
        self.* = undefined;
    }

    pub fn clone(self: *const IgnoreRecord, allocator: std.mem.Allocator) !IgnoreRecord {
        const mask = try allocator.dupe(u8, self.mask);
        errdefer allocator.free(mask);
        const user = try allocator.dupe(u8, self.user);
        errdefer allocator.free(user);
        const msg = try allocator.dupe(u8, self.msg);
        return .{
            .mask = mask,
            .user = user,
            .msg = msg,
            .expire = self.expire,
            .added = self.added,
            .perm = self.perm,
        };
    }
};

/// Escape `:` as `\:` and `\` as `\\` for v4 userfile storage (`src/misc.c:str_escape` parity).
pub fn escapeColon(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (input) |c| {
        if (c == ':' or c == '\\') {
            try out.append(allocator, '\\');
        }
        try out.append(allocator, c);
    }
    return out.toOwnedSlice(allocator);
}

/// Read next `:`-delimited field respecting `\:` and `\\` escapes; advances `rest`.
pub fn nextColonField(allocator: std.mem.Allocator, rest: *[]const u8) !?[]u8 {
    const s = rest.*;
    if (s.len == 0) return null;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var i: usize = 0;
    while (i < s.len) {
        if (s[i] == '\\' and i + 1 < s.len) {
            try out.append(allocator, s[i + 1]);
            i += 2;
        } else if (s[i] == ':') {
            rest.* = s[i + 1 ..];
            return try out.toOwnedSlice(allocator);
        } else {
            try out.append(allocator, s[i]);
            i += 1;
        }
    }
    rest.* = s[s.len..];
    return try out.toOwnedSlice(allocator);
}

pub const IgnoreList = struct {
    allocator: std.mem.Allocator,
    items: std.ArrayList(IgnoreRecord) = .empty,

    pub fn init(allocator: std.mem.Allocator) IgnoreList {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *IgnoreList) void {
        self.clear();
        self.items.deinit(self.allocator);
    }

    pub fn clear(self: *IgnoreList) void {
        for (self.items.items) |*item| item.deinit(self.allocator);
        self.items.clearRetainingCapacity();
    }

    pub fn count(self: *const IgnoreList) usize {
        return self.items.items.len;
    }

    pub fn find(self: *const IgnoreList, mask: []const u8) ?*const IgnoreRecord {
        for (self.items.items) |*rec| {
            if (rfc1459.eql(rec.mask, mask)) return rec;
        }
        return null;
    }

    /// Add or update an ignore mask. Empty `user` defaults to `"*"`.
    pub fn add(
        self: *IgnoreList,
        mask: []const u8,
        user: []const u8,
        msg: []const u8,
        expire: i64,
        added: i64,
        perm: bool,
    ) !void {
        if (mask.len == 0) return error.InvalidMask;
        const effective_user = if (user.len > 0) user else "*";

        for (self.items.items) |*rec| {
            if (rfc1459.eql(rec.mask, mask)) {
                const new_user = try self.allocator.dupe(u8, effective_user);
                errdefer self.allocator.free(new_user);
                const new_msg = try self.allocator.dupe(u8, msg);
                self.allocator.free(rec.user);
                self.allocator.free(rec.msg);
                rec.user = new_user;
                rec.msg = new_msg;
                rec.expire = expire;
                rec.added = added;
                rec.perm = perm;
                return;
            }
        }

        const owned_mask = try self.allocator.dupe(u8, mask);
        errdefer self.allocator.free(owned_mask);
        const owned_user = try self.allocator.dupe(u8, effective_user);
        errdefer self.allocator.free(owned_user);
        const owned_msg = try self.allocator.dupe(u8, msg);
        errdefer self.allocator.free(owned_msg);

        try self.items.append(self.allocator, .{
            .mask = owned_mask,
            .user = owned_user,
            .msg = owned_msg,
            .expire = expire,
            .added = added,
            .perm = perm,
        });
    }

    pub fn remove(self: *IgnoreList, mask: []const u8) bool {
        for (self.items.items, 0..) |*rec, idx| {
            if (rfc1459.eql(rec.mask, mask)) {
                var removed = self.items.orderedRemove(idx);
                removed.deinit(self.allocator);
                return true;
            }
        }
        return false;
    }

    pub fn isIgnored(self: *const IgnoreList, host: []const u8) bool {
        for (self.items.items) |rec| {
            if (match.addrMatch(rec.mask, host, false)) return true;
        }
        return false;
    }

    pub fn isIgnoredAt(self: *const IgnoreList, host: []const u8, now_unix: i64) bool {
        for (self.items.items) |rec| {
            if (!rec.perm and rec.expire != 0 and rec.expire <= now_unix) continue;
            if (match.addrMatch(rec.mask, host, false)) return true;
        }
        return false;
    }

    /// Expire non-permanent ignores whose expire timestamp `<= now_unix` (`> 0`).
    pub fn expireNow(self: *IgnoreList, now_unix: i64) usize {
        var removed: usize = 0;
        var i: usize = 0;
        while (i < self.items.items.len) {
            const rec = self.items.items[i];
            if (!rec.perm and rec.expire != 0 and rec.expire <= now_unix) {
                var old = self.items.orderedRemove(i);
                old.deinit(self.allocator);
                removed += 1;
            } else {
                i += 1;
            }
        }
        return removed;
    }

    /// Serialize to Eggdrop `#4v:` format (`src/userrec.c:write_ignores`).
    pub fn writeV4(self: *const IgnoreList, allocator: std.mem.Allocator, out: *std.ArrayList(u8), fallback_botnick: []const u8) !void {
        if (self.items.items.len == 0) return;
        try out.appendSlice(allocator, IGNORE_NAME ++ " - -\n");
        for (self.items.items) |rec| {
            const esc = try escapeColon(allocator, rec.mask);
            defer allocator.free(esc);
            const who = if (rec.user.len > 0) rec.user else fallback_botnick;
            const perm_str: []const u8 = if (rec.perm) "+" else "";
            const exp_u: u64 = if (rec.expire >= 0) @intCast(rec.expire) else 0;
            const add_u: u64 = if (rec.added >= 0) @intCast(rec.added) else 0;
            try out.print(allocator, "- {s}:{s}{d}:{s}:{d}:{s}\n", .{
                esc, perm_str, exp_u, who, add_u, rec.msg,
            });
        }
    }

    /// Parse body of a `- ...` line under `*ignore - -`.
    /// Format: `<escaped_mask>:[+]<expire>:<user>:<added>:<msg>`
    pub fn parseV4Entry(self: *IgnoreList, raw_body: []const u8) !void {
        var rest = misc.rmSpace(raw_body);
        if (rest.len == 0) return;

        const mask = (try nextColonField(self.allocator, &rest)) orelse return error.InvalidFormat;
        defer self.allocator.free(mask);

        const exp_str = (try nextColonField(self.allocator, &rest)) orelse return error.InvalidFormat;
        defer self.allocator.free(exp_str);

        const user = (try nextColonField(self.allocator, &rest)) orelse return error.InvalidFormat;
        defer self.allocator.free(user);

        const add_str = (try nextColonField(self.allocator, &rest)) orelse "";
        defer if (add_str.len > 0) self.allocator.free(add_str);

        // Remainder is comment/msg (may contain colons verbatim).
        const msg = rest;

        var perm = false;
        var exp_slice: []const u8 = exp_str;
        if (exp_slice.len > 0 and exp_slice[0] == '+') {
            perm = true;
            exp_slice = exp_slice[1..];
        }
        const expire: i64 = if (exp_slice.len > 0) std.fmt.parseInt(i64, exp_slice, 10) catch 0 else 0;
        if (expire == 0 and exp_str.len > 0 and exp_str[0] != '+') {
            // Non-perm 0 expire is still non-perm 0.
        }
        const added: i64 = if (add_str.len > 0) std.fmt.parseInt(i64, add_str, 10) catch 0 else 0;

        try self.add(mask, user, msg, expire, added, perm);
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "IgnoreList add, match (wildcard + CIDR), expire, and v4 roundtrip" {
    const a = std.testing.allocator;
    var il = IgnoreList.init(a);
    defer il.deinit();

    try il.add("*!*@192.168.10.0/24", "admin", "flooding", 1000, 500, false);
    try il.add("*!bad@2001:db8::/32", "owner", "v6:colon msg", 0, 500, true);
    try il.add("*!spam@*.example.net", "admin", "spam", 2000, 600, false);

    try std.testing.expectEqual(@as(usize, 3), il.count());
    try std.testing.expect(il.isIgnored("nick!user@192.168.10.42"));
    try std.testing.expect(!il.isIgnored("nick!user@192.168.11.42"));
    try std.testing.expect(il.isIgnored("foo!bad@2001:0db8:0001::5"));
    try std.testing.expect(il.isIgnored("x!spam@chat.example.net"));

    // Serialize to v4
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    try il.writeV4(a, &buf, "ZigBot");
    try std.testing.expect(std.mem.startsWith(u8, buf.items, "*ignore - -\n"));
    try std.testing.expect(std.mem.indexOf(u8, buf.items, "2001\\:db8\\:\\:/32") != null);

    // Parse back into a fresh IgnoreList
    var il2 = IgnoreList.init(a);
    defer il2.deinit();
    var it = std.mem.splitScalar(u8, buf.items, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "- ")) {
            try il2.parseV4Entry(line[2..]);
        }
    }
    try std.testing.expectEqual(@as(usize, 3), il2.count());
    const rec = il2.find("*!bad@2001:db8::/32").?;
    try std.testing.expect(rec.perm);
    try std.testing.expectEqualStrings("v6:colon msg", rec.msg);
    try std.testing.expect(il2.isIgnored("foo!bad@2001:0db8::99"));

    // Expiration keeps permanent ignore and future ignores
    try std.testing.expectEqual(@as(usize, 1), il2.expireNow(1500));
    try std.testing.expectEqual(@as(usize, 2), il2.count());
    try std.testing.expect(!il2.isIgnored("nick!user@192.168.10.42"));
    try std.testing.expect(il2.isIgnored("foo!bad@2001:0db8::99"));

    try std.testing.expect(il2.remove("*!spam@*.example.net"));
    try std.testing.expect(!il2.remove("*!nonexistent@*"));
    try std.testing.expectEqual(@as(usize, 1), il2.count());
}
