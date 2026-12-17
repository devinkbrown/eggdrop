// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! RFC 1459 / IRC case-mapping and case-insensitive string utilities.
//! Mirrors `src/rfc1459.c` 1:1 (including `~` <-> `^` equivalence in standard
//! RFC 1459 mode) plus parameterized `strict-rfc1459` and `ascii` ISUPPORT modes.

const std = @import("std");

pub const CaseMapping = enum {
    rfc1459,
    strict_rfc1459,
    ascii,

    pub fn fromName(name: []const u8) ?CaseMapping {
        if (std.ascii.eqlIgnoreCase(name, "rfc1459")) return .rfc1459;
        if (std.ascii.eqlIgnoreCase(name, "strict-rfc1459")) return .strict_rfc1459;
        if (std.ascii.eqlIgnoreCase(name, "ascii")) return .ascii;
        return null;
    }

    pub fn toName(self: CaseMapping) []const u8 {
        return switch (self) {
            .rfc1459 => "rfc1459",
            .strict_rfc1459 => "strict-rfc1459",
            .ascii => "ascii",
        };
    }
};

/// Branchless RFC 1459 toupper: maps [a-z{|}~] (0x61..0x7E) to [A-Z[\]^] (0x41..0x5E).
pub inline fn toUpper(c: u8) u8 {
    const v: u8 = c -% 0x61;
    const mask: u8 = @intFromBool(v <= 0x1D);
    return c -% (mask << 5);
}

/// Branchless RFC 1459 tolower: maps [A-Z[\]^] (0x41..0x5E) to [a-z{|}~] (0x61..0x7E).
pub inline fn toLower(c: u8) u8 {
    const v: u8 = c -% 0x41;
    const mask: u8 = @intFromBool(v <= 0x1D);
    return c +% (mask << 5);
}

pub inline fn toUpperMapped(c: u8, mapping: CaseMapping) u8 {
    return switch (mapping) {
        .rfc1459 => toUpper(c),
        .strict_rfc1459 => if (c >= 'a' and c <= '}') c - 0x20 else c,
        .ascii => std.ascii.toUpper(c),
    };
}

pub inline fn toLowerMapped(c: u8, mapping: CaseMapping) u8 {
    return switch (mapping) {
        .rfc1459 => toLower(c),
        .strict_rfc1459 => if (c >= 'A' and c <= ']') c + 0x20 else c,
        .ascii => std.ascii.toLower(c),
    };
}

pub fn caseCmp(a: []const u8, b: []const u8) i32 {
    return caseCmpMapped(a, b, .rfc1459);
}

pub fn caseCmpMapped(a: []const u8, b: []const u8, mapping: CaseMapping) i32 {
    const min_len = @min(a.len, b.len);
    for (0..min_len) |i| {
        const ua = toUpperMapped(a[i], mapping);
        const ub = toUpperMapped(b[i], mapping);
        if (ua != ub) return @as(i32, ua) - @as(i32, ub);
    }
    if (a.len == b.len) return 0;
    return if (a.len < b.len)
        -@as(i32, toUpperMapped(b[min_len], mapping))
    else
        @as(i32, toUpperMapped(a[min_len], mapping));
}

pub fn nCaseCmp(a: []const u8, b: []const u8, n: usize) i32 {
    return nCaseCmpMapped(a, b, n, .rfc1459);
}

pub fn nCaseCmpMapped(a: []const u8, b: []const u8, n: usize, mapping: CaseMapping) i32 {
    const limit = @min(n, @min(a.len, b.len));
    for (0..limit) |i| {
        const ua = toUpperMapped(a[i], mapping);
        const ub = toUpperMapped(b[i], mapping);
        if (ua != ub) return @as(i32, ua) - @as(i32, ub);
    }
    if (limit == n or a.len == b.len) return 0;
    return if (a.len < b.len)
        -@as(i32, toUpperMapped(b[limit], mapping))
    else
        @as(i32, toUpperMapped(a[limit], mapping));
}

pub fn eql(a: []const u8, b: []const u8) bool {
    return eqlMapped(a, b, .rfc1459);
}

pub fn eqlMapped(a: []const u8, b: []const u8, mapping: CaseMapping) bool {
    if (a.len != b.len) return false;
    for (a, b) |ca, cb| {
        if (toUpperMapped(ca, mapping) != toUpperMapped(cb, mapping)) return false;
    }
    return true;
}

/// FNV-1a 64-bit hash over RFC 1459 uppercased bytes for O(1) IRC hash tables.
pub fn hash(s: []const u8) u64 {
    return hashMapped(s, .rfc1459);
}

pub fn hashMapped(s: []const u8, mapping: CaseMapping) u64 {
    var h: u64 = 14695981039346656037;
    for (s) |c| {
        h ^= toUpperMapped(c, mapping);
        h *%= 1099511628211;
    }
    return h;
}

/// Context for `std.HashMap` using RFC 1459 case-insensitive keys.
pub const HashContext = struct {
    mapping: CaseMapping = .rfc1459,

    pub fn hash(self: HashContext, key: []const u8) u64 {
        return hashMapped(key, self.mapping);
    }

    pub fn eql(self: HashContext, a: []const u8, b: []const u8) bool {
        return eqlMapped(a, b, self.mapping);
    }
};

// ---------------------------------------------------------------------------
// Tests (mirrors tests/test_rfc1459.c + CaseMapping variants)
// ---------------------------------------------------------------------------

test "rfc_toupper special chars" {
    try std.testing.expectEqual(@as(u8, '['), toUpper('{'));
    try std.testing.expectEqual(@as(u8, '\\'), toUpper('|'));
    try std.testing.expectEqual(@as(u8, ']'), toUpper('}'));
    try std.testing.expectEqual(@as(u8, '^'), toUpper('~'));
}

test "rfc_tolower special chars" {
    try std.testing.expectEqual(@as(u8, '{'), toLower('['));
    try std.testing.expectEqual(@as(u8, '|'), toLower('\\'));
    try std.testing.expectEqual(@as(u8, '}'), toLower(']'));
    try std.testing.expectEqual(@as(u8, '~'), toLower('^'));
}

test "rfc_toupper and rfc_tolower normal chars" {
    try std.testing.expectEqual(@as(u8, 'A'), toUpper('a'));
    try std.testing.expectEqual(@as(u8, 'Z'), toUpper('z'));
    try std.testing.expectEqual(@as(u8, 'A'), toUpper('A'));
    try std.testing.expectEqual(@as(u8, '1'), toUpper('1'));

    try std.testing.expectEqual(@as(u8, 'a'), toLower('A'));
    try std.testing.expectEqual(@as(u8, 'z'), toLower('Z'));
    try std.testing.expectEqual(@as(u8, 'a'), toLower('a'));
    try std.testing.expectEqual(@as(u8, '1'), toLower('1'));
}

test "rfc_casecmp equal, different, and IRC special chars" {
    try std.testing.expectEqual(@as(i32, 0), caseCmp("hello", "HELLO"));
    try std.testing.expectEqual(@as(i32, 0), caseCmp("test", "test"));
    try std.testing.expectEqual(@as(i32, 0), caseCmp("", ""));

    try std.testing.expect(caseCmp("hello", "world") != 0);
    try std.testing.expect(caseCmp("abc", "def") != 0);
    try std.testing.expect(caseCmp("short", "longer") != 0);

    try std.testing.expectEqual(@as(i32, 0), caseCmp("nick{", "NICK["));
    try std.testing.expectEqual(@as(i32, 0), caseCmp("user|name", "USER\\NAME"));
    try std.testing.expectEqual(@as(i32, 0), caseCmp("host}", "HOST]"));
    try std.testing.expectEqual(@as(i32, 0), caseCmp("test~", "TEST^"));
}

test "rfc_ncasecmp length, zero, and IRC special" {
    try std.testing.expectEqual(@as(i32, 0), nCaseCmp("hello", "HELLO", 5));
    try std.testing.expectEqual(@as(i32, 0), nCaseCmp("hello", "HELLO", 3));
    try std.testing.expectEqual(@as(i32, 0), nCaseCmp("hello", "HELLX", 4));
    try std.testing.expect(nCaseCmp("hello", "HELLX", 5) != 0);
    try std.testing.expectEqual(@as(i32, 0), nCaseCmp("abc", "xyz", 0));
    try std.testing.expectEqual(@as(i32, 0), nCaseCmp("nick{test", "NICK[TEST", 5));
    try std.testing.expectEqual(@as(i32, 0), nCaseCmp("user|", "USER\\", 5));
}

test "rfc case roundtrip and mapping modes" {
    try std.testing.expectEqual(toUpper('{'), toUpper(toLower(toUpper('{'))));
    try std.testing.expectEqual(toLower('['), toLower(toUpper(toLower('['))));

    try std.testing.expect(eqlMapped("a~", "A^", .rfc1459));
    try std.testing.expect(!eqlMapped("a~", "A^", .strict_rfc1459));
    try std.testing.expect(eqlMapped("a{", "A[", .strict_rfc1459));
    try std.testing.expect(!eqlMapped("a{", "A[", .ascii));
    try std.testing.expect(eqlMapped("abc", "ABC", .ascii));
    try std.testing.expectEqual(hash("#Chan{Test}"), hash("#chan[test]"));
}
