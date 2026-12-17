// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Pure-Zig IPv4/IPv6 parser, CIDR matcher, and O(k) radix trie
//! replacing `libop`'s `op_cidr_tbl` for ban/exempt/invite/ignore lookups.

const std = @import("std");

pub const IpAddr = union(enum) {
    v4: [4]u8,
    v6: [16]u8,

    pub fn parse(text: []const u8) ?IpAddr {
        if (std.mem.indexOfScalar(u8, text, ':') != null) {
            return .{ .v6 = parseV6(text) orelse return null };
        }
        return .{ .v4 = parseV4(text) orelse return null };
    }

    pub fn parseV4(text: []const u8) ?[4]u8 {
        var out: [4]u8 = undefined;
        var idx: usize = 0;
        var it = std.mem.splitScalar(u8, text, '.');
        while (it.next()) |part| {
            if (idx >= 4 or part.len == 0 or part.len > 3) return null;
            if (part.len > 1 and part[0] == '0') return null; // reject octal/leading zeros
            const val = std.fmt.parseUnsigned(u8, part, 10) catch return null;
            out[idx] = val;
            idx += 1;
        }
        if (idx != 4) return null;
        return out;
    }

    pub fn parseV6(text: []const u8) ?[16]u8 {
        if (text.len < 2 or text.len > 45) return null;
        var out: [16]u8 = @splat(0);

        // Strip optional zone id? Not valid in bare wire/CIDR IPv6 here.
        const dbl = std.mem.indexOf(u8, text, "::");
        if (dbl) |pos| {
            // Only one "::" allowed.
            if (std.mem.indexOf(u8, text[pos + 2 ..], "::") != null) return null;
            var left_groups: [8]u16 = undefined;
            var left_len: usize = 0;
            if (pos > 0) {
                left_len = parseV6Groups(text[0..pos], &left_groups, false) orelse return null;
            }
            var right_groups: [8]u16 = undefined;
            var right_len: usize = 0;
            const tail = text[pos + 2 ..];
            if (tail.len > 0) {
                right_len = parseV6Groups(tail, &right_groups, true) orelse return null;
            }
            if (left_len + right_len >= 8) return null; // "::" must compress >= 1 zero group
            for (0..left_len) |i| {
                std.mem.writeInt(u16, out[i * 2 ..][0..2], left_groups[i], .big);
            }
            const right_start = 8 - right_len;
            for (0..right_len) |i| {
                std.mem.writeInt(u16, out[(right_start + i) * 2 ..][0..2], right_groups[i], .big);
            }
            return out;
        }

        var groups: [8]u16 = undefined;
        const count = parseV6Groups(text, &groups, true) orelse return null;
        if (count != 8) return null;
        for (0..8) |i| {
            std.mem.writeInt(u16, out[i * 2 ..][0..2], groups[i], .big);
        }
        return out;
    }

    fn parseV6Groups(s: []const u8, groups: *[8]u16, allow_v4_tail: bool) ?usize {
        var count: usize = 0;
        var start: usize = 0;
        while (start <= s.len) {
            const next_colon = std.mem.indexOfScalarPos(u8, s, start, ':');
            const token = if (next_colon) |c| s[start..c] else s[start..];
            if (token.len == 0) return null;
            if (next_colon == null and allow_v4_tail and std.mem.indexOfScalar(u8, token, '.') != null) {
                if (count + 2 > 8) return null;
                const v4 = parseV4(token) orelse return null;
                groups[count] = (@as(u16, v4[0]) << 8) | v4[1];
                groups[count + 1] = (@as(u16, v4[2]) << 8) | v4[3];
                count += 2;
                return count;
            }
            if (token.len > 4 or count >= 8) return null;
            groups[count] = std.fmt.parseUnsigned(u16, token, 16) catch return null;
            count += 1;
            if (next_colon) |c| {
                start = c + 1;
                if (start == s.len) return null; // trailing ':'
            } else {
                break;
            }
        }
        return count;
    }

    pub fn maxPrefix(self: IpAddr) u8 {
        return switch (self) {
            .v4 => 32,
            .v6 => 128,
        };
    }

    pub fn eql(a: IpAddr, b: IpAddr) bool {
        return switch (a) {
            .v4 => |va| switch (b) {
                .v4 => |vb| std.mem.eql(u8, &va, &vb),
                .v6 => false,
            },
            .v6 => |va| switch (b) {
                .v4 => false,
                .v6 => |vb| std.mem.eql(u8, &va, &vb),
            },
        };
    }

    pub fn isLoopback(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v| v[0] == 127,
            .v6 => |v| std.mem.eql(u8, &v, &(@as([15]u8, @splat(0)) ++ [1]u8{1})),
        };
    }

    pub fn matchesPrefix(self: IpAddr, other: IpAddr, prefix_len: u8) bool {
        return switch (self) {
            .v4 => |a| switch (other) {
                .v4 => |b| prefix_len <= 32 and bitsMatch(&a, &b, prefix_len),
                .v6 => false,
            },
            .v6 => |a| switch (other) {
                .v4 => false,
                .v6 => |b| prefix_len <= 128 and bitsMatch(&a, &b, prefix_len),
            },
        };
    }

    pub fn format(self: IpAddr, buf: []u8) ![]const u8 {
        return switch (self) {
            .v4 => |v| std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ v[0], v[1], v[2], v[3] }),
            .v6 => |v| blk: {
                var groups: [8]u16 = undefined;
                for (0..8) |i| {
                    groups[i] = std.mem.readInt(u16, v[i * 2 ..][0..2], .big);
                }
                // Find longest run of >= 2 zero groups for RFC 5952 "::" compression.
                var best_start: ?usize = null;
                var best_len: usize = 0;
                var i: usize = 0;
                while (i < 8) {
                    if (groups[i] == 0) {
                        var j = i;
                        while (j < 8 and groups[j] == 0) : (j += 1) {}
                        const run_len = j - i;
                        if (run_len >= 2 and run_len > best_len) {
                            best_start = i;
                            best_len = run_len;
                        }
                        i = j;
                    } else {
                        i += 1;
                    }
                }
                var pos: usize = 0;
                var idx: usize = 0;
                while (idx < 8) {
                    if (best_start != null and idx == best_start.?) {
                        if (pos + 2 > buf.len) return error.NoSpaceLeft;
                        buf[pos] = ':';
                        buf[pos + 1] = ':';
                        pos += 2;
                        idx += best_len;
                        continue;
                    }
                    if (idx > 0 and !(best_start != null and idx == best_start.? + best_len)) {
                        if (pos + 1 > buf.len) return error.NoSpaceLeft;
                        buf[pos] = ':';
                        pos += 1;
                    }
                    const written = try std.fmt.bufPrint(buf[pos..], "{x}", .{groups[idx]});
                    pos += written.len;
                    idx += 1;
                }
                break :blk buf[0..pos];
            },
        };
    }
};

pub const Cidr = struct {
    addr: IpAddr,
    prefix_len: u8,

    pub fn parse(text: []const u8) ?Cidr {
        if (std.mem.lastIndexOfScalar(u8, text, '/')) |slash| {
            const addr = IpAddr.parse(text[0..slash]) orelse return null;
            const pfx_str = text[slash + 1 ..];
            if (pfx_str.len == 0) return null;
            const pfx = std.fmt.parseUnsigned(u8, pfx_str, 10) catch return null;
            if (pfx > addr.maxPrefix()) return null;
            return .{ .addr = addr, .prefix_len = pfx };
        }
        const addr = IpAddr.parse(text) orelse return null;
        return .{ .addr = addr, .prefix_len = addr.maxPrefix() };
    }

    pub fn contains(self: Cidr, target: IpAddr) bool {
        return self.addr.matchesPrefix(target, self.prefix_len);
    }
};

fn bitsMatch(a: []const u8, b: []const u8, prefix_len: u8) bool {
    const full_bytes: usize = prefix_len / 8;
    if (!std.mem.eql(u8, a[0..full_bytes], b[0..full_bytes])) return false;
    const rem_bits: u3 = @intCast(prefix_len % 8);
    if (rem_bits == 0) return true;
    const mask: u8 = @as(u8, 0xFF) << (@as(u3, 7) - rem_bits + 1);
    return (a[full_bytes] & mask) == (b[full_bytes] & mask);
}

inline fn getBit(bytes: []const u8, bit_idx: usize) u1 {
    const byte = bytes[bit_idx / 8];
    const shift: u3 = @intCast(7 - (bit_idx % 8));
    return @intCast((byte >> shift) & 1);
}

/// O(k) bitwise radix trie supporting IPv4 (32-bit) and IPv6 (128-bit) prefixes.
pub fn CidrTrie(comptime V: type) type {
    return struct {
        const Self = @This();

        const Node = struct {
            children: [2]?u32 = .{ null, null },
            value: ?V = null,
        };

        allocator: std.mem.Allocator,
        v4_nodes: std.ArrayList(Node) = .empty,
        v6_nodes: std.ArrayList(Node) = .empty,

        pub fn init(allocator: std.mem.Allocator) Self {
            return .{ .allocator = allocator };
        }

        pub fn deinit(self: *Self) void {
            self.v4_nodes.deinit(self.allocator);
            self.v6_nodes.deinit(self.allocator);
        }

        pub fn clear(self: *Self) void {
            self.v4_nodes.clearRetainingCapacity();
            self.v6_nodes.clearRetainingCapacity();
        }

        pub fn insert(self: *Self, cidr: Cidr, value: V) !void {
            switch (cidr.addr) {
                .v4 => |bytes| try insertInto(self.allocator, &self.v4_nodes, &bytes, cidr.prefix_len, value),
                .v6 => |bytes| try insertInto(self.allocator, &self.v6_nodes, &bytes, cidr.prefix_len, value),
            }
        }

        pub fn remove(self: *Self, cidr: Cidr) bool {
            return switch (cidr.addr) {
                .v4 => |bytes| removeFrom(&self.v4_nodes, &bytes, cidr.prefix_len),
                .v6 => |bytes| removeFrom(&self.v6_nodes, &bytes, cidr.prefix_len),
            };
        }

        pub fn longestPrefixMatch(self: *const Self, addr: IpAddr) ?V {
            return switch (addr) {
                .v4 => |bytes| longestIn(&self.v4_nodes, &bytes, 32),
                .v6 => |bytes| longestIn(&self.v6_nodes, &bytes, 128),
            };
        }

        pub fn collectMatches(self: *const Self, addr: IpAddr, out: *std.ArrayList(V)) !void {
            switch (addr) {
                .v4 => |bytes| try collectIn(self.allocator, &self.v4_nodes, &bytes, 32, out),
                .v6 => |bytes| try collectIn(self.allocator, &self.v6_nodes, &bytes, 128, out),
            }
        }

        fn insertInto(
            allocator: std.mem.Allocator,
            nodes: *std.ArrayList(Node),
            bytes: []const u8,
            prefix_len: u8,
            value: V,
        ) !void {
            if (nodes.items.len == 0) {
                try nodes.append(allocator, .{});
            }
            var cur: u32 = 0;
            for (0..prefix_len) |i| {
                const bit = getBit(bytes, i);
                if (nodes.items[cur].children[bit]) |next| {
                    cur = next;
                } else {
                    const new_idx: u32 = @intCast(nodes.items.len);
                    try nodes.append(allocator, .{});
                    nodes.items[cur].children[bit] = new_idx;
                    cur = new_idx;
                }
            }
            nodes.items[cur].value = value;
        }

        fn removeFrom(nodes: *std.ArrayList(Node), bytes: []const u8, prefix_len: u8) bool {
            if (nodes.items.len == 0) return false;
            var cur: u32 = 0;
            for (0..prefix_len) |i| {
                const bit = getBit(bytes, i);
                cur = nodes.items[cur].children[bit] orelse return false;
            }
            if (nodes.items[cur].value == null) return false;
            nodes.items[cur].value = null;
            return true;
        }

        fn longestIn(nodes: *const std.ArrayList(Node), bytes: []const u8, max_bits: usize) ?V {
            if (nodes.items.len == 0) return null;
            var cur: u32 = 0;
            var best: ?V = nodes.items[0].value;
            for (0..max_bits) |i| {
                const bit = getBit(bytes, i);
                cur = nodes.items[cur].children[bit] orelse break;
                if (nodes.items[cur].value) |v| best = v;
            }
            return best;
        }

        fn collectIn(
            allocator: std.mem.Allocator,
            nodes: *const std.ArrayList(Node),
            bytes: []const u8,
            max_bits: usize,
            out: *std.ArrayList(V),
        ) !void {
            if (nodes.items.len == 0) return;
            var cur: u32 = 0;
            if (nodes.items[0].value) |v| try out.append(allocator, v);
            for (0..max_bits) |i| {
                const bit = getBit(bytes, i);
                cur = nodes.items[cur].children[bit] orelse break;
                if (nodes.items[cur].value) |v| try out.append(allocator, v);
            }
        }
    };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "IpAddr v4 and v6 parse, format, and loopback" {
    const v4 = IpAddr.parse("192.168.1.42").?;
    try std.testing.expectEqual([4]u8{ 192, 168, 1, 42 }, v4.v4);
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("192.168.1.42", try v4.format(&buf));
    try std.testing.expect(!v4.isLoopback());
    try std.testing.expect(IpAddr.parse("127.0.0.1").?.isLoopback());

    const v6 = IpAddr.parse("2001:db8::1").?;
    try std.testing.expectEqualStrings("2001:db8::1", try v6.format(&buf));
    try std.testing.expect(IpAddr.parse("::1").?.isLoopback());
    try std.testing.expect(IpAddr.parse("::ffff:192.0.2.128") != null);

    try std.testing.expect(IpAddr.parse("256.0.0.1") == null);
    try std.testing.expect(IpAddr.parse("01.2.3.4") == null);
    try std.testing.expect(IpAddr.parse("2001::db8::1") == null);
}

test "CidrTrie v4 and v6 longest-prefix, collect, and remove" {
    var trie = CidrTrie(u32).init(std.testing.allocator);
    defer trie.deinit();

    try trie.insert(Cidr.parse("10.0.0.0/8").?, 1);
    try trie.insert(Cidr.parse("10.20.0.0/16").?, 2);
    try trie.insert(Cidr.parse("10.20.30.40/32").?, 3);
    try trie.insert(Cidr.parse("2001:db8::/32").?, 10);
    try trie.insert(Cidr.parse("2001:db8:1::/48").?, 11);

    try std.testing.expectEqual(@as(?u32, 3), trie.longestPrefixMatch(IpAddr.parse("10.20.30.40").?));
    try std.testing.expectEqual(@as(?u32, 2), trie.longestPrefixMatch(IpAddr.parse("10.20.99.1").?));
    try std.testing.expectEqual(@as(?u32, 1), trie.longestPrefixMatch(IpAddr.parse("10.99.0.1").?));
    try std.testing.expectEqual(@as(?u32, null), trie.longestPrefixMatch(IpAddr.parse("192.168.1.1").?));

    try std.testing.expectEqual(@as(?u32, 11), trie.longestPrefixMatch(IpAddr.parse("2001:db8:1::42").?));
    try std.testing.expectEqual(@as(?u32, 10), trie.longestPrefixMatch(IpAddr.parse("2001:db8:2::42").?));

    var matches: std.ArrayList(u32) = .empty;
    defer matches.deinit(std.testing.allocator);
    try trie.collectMatches(IpAddr.parse("10.20.30.40").?, &matches);
    try std.testing.expectEqualSlices(u32, &.{ 1, 2, 3 }, matches.items);

    try std.testing.expect(trie.remove(Cidr.parse("10.20.30.40/32").?));
    try std.testing.expect(!trie.remove(Cidr.parse("10.20.30.40/32").?));
    try std.testing.expectEqual(@as(?u32, 2), trie.longestPrefixMatch(IpAddr.parse("10.20.30.40").?));
}
