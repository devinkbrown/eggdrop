// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop wildcard, hostmask, CIDR, and cron matchers (`src/match.c` parity).

const std = @import("std");
const rfc1459 = @import("rfc1459.zig");
const cidr = @import("cidr.zig");

const CaseMode = enum { ascii, rfc1459 };

inline fn foldChar(c: u8, mode: CaseMode) u8 {
    return switch (mode) {
        .ascii => std.ascii.toUpper(c),
        .rfc1459 => rfc1459.toUpper(c),
    };
}

/// Core non-allocating wildcard engine matching `src/match.c` semantics.
/// Empty `str` or empty `mask` never matches.
fn wildMatchImpl(mask: []const u8, str: []const u8, per_mode: bool, mode: CaseMode) bool {
    if (mask.len == 0 or str.len == 0) return false;

    const Token = union(enum) {
        star,
        question,
        percent, // 0+ non-space chars
        tilde, // 1+ space chars
        literal: u8,
    };

    // Bounded token stack (patterns are <= UHOSTLEN / 1024).
    var tokens: [1024]Token = undefined;
    var tlen: usize = 0;

    var mi: usize = 0;
    while (mi < mask.len) {
        if (tlen >= tokens.len) return false;
        const c = mask[mi];
        if (per_mode and c == '\\') {
            mi += 1;
            if (mi >= mask.len) break;
            tokens[tlen] = .{ .literal = mask[mi] };
            tlen += 1;
            mi += 1;
        } else if (c == '*') {
            while (mi < mask.len and mask[mi] == '*') : (mi += 1) {}
            tokens[tlen] = .star;
            tlen += 1;
        } else if (c == '?') {
            tokens[tlen] = .question;
            tlen += 1;
            mi += 1;
        } else if (per_mode and c == '%') {
            while (mi < mask.len and mask[mi] == '%') : (mi += 1) {}
            tokens[tlen] = .percent;
            tlen += 1;
        } else if (per_mode and c == '~') {
            while (mi < mask.len and (mask[mi] == '~' or mask[mi] == ' ')) : (mi += 1) {}
            tokens[tlen] = .tilde;
            tlen += 1;
        } else {
            tokens[tlen] = .{ .literal = c };
            tlen += 1;
            mi += 1;
        }
    }

    // Iterative Thompson/backtracking matcher over `tokens[0..tlen]`.
    // `%` and `~` need backtracking only when `*` or `%` appear; use a small
    // explicit state stack for exact NFA matching without recursion overflow.
    const State = struct { ti: usize, si: usize };
    var stack: [512]State = undefined;
    var sp: usize = 0;
    var ti: usize = 0;
    var si: usize = 0;

    while (true) {
        if (ti == tlen and si == str.len) return true;
        if (ti < tlen) {
            switch (tokens[ti]) {
                .star => {
                    if (si < str.len and sp < stack.len) {
                        stack[sp] = .{ .ti = ti, .si = si + 1 };
                        sp += 1;
                    }
                    ti += 1;
                    continue;
                },
                .percent => {
                    if (si < str.len and str[si] != ' ' and sp < stack.len) {
                        stack[sp] = .{ .ti = ti, .si = si + 1 };
                        sp += 1;
                    }
                    ti += 1;
                    continue;
                },
                .tilde => {
                    if (si < str.len and str[si] == ' ') {
                        si += 1;
                        while (si < str.len and str[si] == ' ') : (si += 1) {}
                        ti += 1;
                        continue;
                    }
                },
                .question => {
                    if (si < str.len) {
                        ti += 1;
                        si += 1;
                        continue;
                    }
                },
                .literal => |lit| {
                    if (si < str.len and foldChar(lit, mode) == foldChar(str[si], mode)) {
                        ti += 1;
                        si += 1;
                        continue;
                    }
                },
            }
        }
        if (sp == 0) return false;
        sp -= 1;
        ti = stack[sp].ti;
        si = stack[sp].si;
    }
}

/// Standard Eggdrop wildcard match (`*`, `?`, case-insensitive ASCII).
pub fn wildMatch(mask: []const u8, str: []const u8) bool {
    return wildMatchImpl(mask, str, false, .ascii);
}

/// Extended Eggdrop wildcard match (`*`, `?`, `%` non-space, `~` spaces, `\` escape).
pub fn wildMatchPer(mask: []const u8, str: []const u8) bool {
    return wildMatchImpl(mask, str, true, .ascii);
}

/// Wildcard match using RFC 1459 case-folding (`{`=`[`, `|`=`\`, `}`=`]`, `~`=`^`).
pub fn rfc1459Match(mask: []const u8, str: []const u8) bool {
    return wildMatchImpl(mask, str, false, .rfc1459);
}

/// Bitwise CIDR match on string IP addresses (`src/match.c:cidr_match` parity).
pub fn cidrMatch(mask_ip: []const u8, target_ip: []const u8, count: u16) bool {
    const is_v6 = std.mem.indexOfScalar(u8, mask_ip, ':') != null or
        std.mem.indexOfScalar(u8, target_ip, ':') != null;
    const max_bits: u16 = if (is_v6) 128 else 32;
    if (count > max_bits) return false;

    const m = cidr.IpAddr.parse(mask_ip) orelse return false;
    const t = cidr.IpAddr.parse(target_ip) orelse return false;
    return m.matchesPrefix(t, @intCast(count));
}

fn parseTrailingCidr(host: []const u8) ?struct { ip: []const u8, prefix: u16 } {
    const slash = std.mem.lastIndexOfScalar(u8, host, '/') orelse return null;
    const pfx_str = host[slash + 1 ..];
    if (pfx_str.len == 0) return null;
    for (pfx_str) |c| {
        if (!std.ascii.isDigit(c)) return null;
    }
    const prefix = std.fmt.parseUnsigned(u16, pfx_str, 10) catch return null;
    return .{ .ip = host[0..slash], .prefix = prefix };
}

/// CIDR + RFC 1459 hostmask matching (`src/match.c:addr_match` parity).
/// Note: in `addrMatch`, `wildMatch` runs on RFC1459-folded copies, matching C `addr_match`.
pub fn addrMatch(mask: []const u8, target: []const u8, cmp_masks: bool) bool {
    const m_at = std.mem.lastIndexOfScalar(u8, mask, '@');
    const t_at = std.mem.lastIndexOfScalar(u8, target, '@');
    if (m_at == null or t_at == null) {
        return rfc1459Match(mask, target);
    }

    const m_user = mask[0..m_at.?];
    const t_user = target[0..t_at.?];
    if (!rfc1459Match(m_user, t_user)) return false;

    const m_host = mask[m_at.? + 1 ..];
    var t_host = target[t_at.? + 1 ..];
    if (m_host.len == 0 and t_host.len == 0) return true;

    const m_cidr = parseTrailingCidr(m_host) orelse {
        return rfc1459Match(m_host, t_host);
    };

    if (cmp_masks) {
        if (parseTrailingCidr(t_host)) |t_cidr| {
            if (m_cidr.prefix > t_cidr.prefix) return false;
            t_host = t_cidr.ip;
        }
    }
    return cidrMatch(m_cidr.ip, t_host, m_cidr.prefix);
}

/// Checks whether two hostmasks/CIDR masks overlap (`src/match.c:mask_match` parity).
pub fn maskMatch(m: []const u8, n: []const u8) bool {
    const m_at = std.mem.lastIndexOfScalar(u8, m, '@');
    const n_at = std.mem.lastIndexOfScalar(u8, n, '@');
    if (m_at == null or n_at == null) {
        return rfc1459Match(m, n) or rfc1459Match(n, m);
    }

    const m_user = m[0..m_at.?];
    const n_user = n[0..n_at.?];
    if (!rfc1459Match(m_user, n_user) and !rfc1459Match(n_user, m_user)) return false;

    const m_host = m[m_at.? + 1 ..];
    const n_host = n[n_at.? + 1 ..];
    if (m_host.len == 0 and n_host.len == 0) return true;

    const m_cidr = parseTrailingCidr(m_host);
    const n_cidr = parseTrailingCidr(n_host);
    if (m_cidr == null and n_cidr == null) {
        return rfc1459Match(m_host, n_host) or rfc1459Match(n_host, m_host);
    }

    const m_ip = if (m_cidr) |c| c.ip else m_host;
    const n_ip = if (n_cidr) |c| c.ip else n_host;
    var prefix: u16 = if (m_cidr) |c|
        c.prefix
    else if (std.mem.indexOfScalar(u8, m_ip, ':') != null)
        128
    else
        32;
    if (n_cidr) |c| {
        if (c.prefix < prefix) prefix = c.prefix;
    }
    return cidrMatch(m_ip, n_ip, prefix);
}

fn cronMatchField(field: []const u8, value: i32) bool {
    var list_it = std.mem.splitScalar(u8, field, ',');
    while (list_it.next()) |raw_item| {
        if (raw_item.len == 0) continue;
        var item = raw_item;
        var step: i32 = 0;
        if (std.mem.indexOfScalar(u8, item, '/')) |slash| {
            if (slash == 0) continue;
            step = std.fmt.parseInt(i32, item[slash + 1 ..], 10) catch continue;
            item = item[0..slash];
        }
        if (std.mem.eql(u8, item, "*")) {
            if (step == 0 or @mod(value, step) == 0) return true;
            continue;
        }
        if (std.mem.indexOfScalar(u8, item, '-')) |dash| {
            const f = std.fmt.parseInt(i32, item[0..dash], 10) catch continue;
            var t = std.fmt.parseInt(i32, item[dash + 1 ..], 10) catch continue;
            var v = value;
            if (t < f) {
                if (v <= t) v += 60;
                t += 60;
            }
            if (v >= f and v <= t and (step == 0 or @mod(v - f, step) == 0)) return true;
            continue;
        }
        const f = std.fmt.parseInt(i32, item, 10) catch continue;
        if (step != 0) {
            if (@mod(value - f, step) == 0) return true;
        } else if (value == f) {
            return true;
        }
    }
    return false;
}

/// 5-field crontab matcher (`src/match.c:cron_match` parity).
/// `time_str` format: `"MM HH DD MM WW"` (minute, hour, day, month, weekday).
pub fn cronMatch(mask: []const u8, time_str: []const u8) bool {
    if (mask.len == 0) return false;

    var t: [5]i32 = undefined;
    var t_idx: usize = 0;
    var tit = std.mem.tokenizeScalar(u8, time_str, ' ');
    while (tit.next()) |tok| {
        if (t_idx >= 5) break;
        t[t_idx] = std.fmt.parseInt(i32, tok, 10) catch return false;
        t_idx += 1;
    }
    if (t_idx < 5) return false;

    var d: bool = false;
    var m: bool = true;
    var mit = std.mem.tokenizeScalar(u8, mask, ' ');
    var i: usize = 0;
    while (mit.next()) |q| : (i += 1) {
        if (i >= 5) break;
        if (std.mem.eql(u8, q, "*")) continue;
        m = cronMatchField(q, t[i]) or (i == 4 and t[i] == 0 and cronMatchField(q, 7));
        if (i == 2) {
            d = m;
        } else if (!m or (i == 3 and d)) {
            break;
        }
    }
    return m;
}

// ---------------------------------------------------------------------------
// Tests (mirrors tests/test_match.c + IPv6/steps/lists)
// ---------------------------------------------------------------------------

test "wildMatch exact, wildcards, case, and empty cases" {
    try std.testing.expect(wildMatch("hello", "hello"));
    try std.testing.expect(!wildMatch("hello", "world"));
    try std.testing.expect(!wildMatch("", ""));

    try std.testing.expect(wildMatch("*", "anything"));
    try std.testing.expect(!wildMatch("*", ""));
    try std.testing.expect(wildMatch("test*", "test"));
    try std.testing.expect(wildMatch("test*", "testing"));
    try std.testing.expect(wildMatch("*test", "test"));
    try std.testing.expect(wildMatch("*test", "mytest"));

    try std.testing.expect(wildMatch("?", "a"));
    try std.testing.expect(!wildMatch("?", ""));
    try std.testing.expect(!wildMatch("?", "ab"));
    try std.testing.expect(wildMatch("te?t", "test"));
    try std.testing.expect(wildMatch("te?t", "text"));
    try std.testing.expect(!wildMatch("te?t", "tet"));

    try std.testing.expect(wildMatch("*!*@*", "nick!user@host.com"));
    try std.testing.expect(wildMatch("nick!*@*", "nick!user@host.com"));
    try std.testing.expect(wildMatch("*!*@*.com", "nick!user@host.com"));
    try std.testing.expect(!wildMatch("*!*@*.net", "nick!user@host.com"));
    try std.testing.expect(wildMatch("*!user@*", "nick!user@host.com"));
    try std.testing.expect(!wildMatch("*!admin@*", "nick!user@host.com"));

    try std.testing.expect(wildMatch("a*b*c", "aXXbYYc"));
    try std.testing.expect(wildMatch("a*b*c", "abc"));
    try std.testing.expect(!wildMatch("a*b*c", "aXXcYYb"));
    try std.testing.expect(wildMatch("te?t*ing", "testing"));
    try std.testing.expect(wildMatch("te?t*ing", "texting"));
    try std.testing.expect(wildMatch("te?t*ing", "teating"));

    try std.testing.expect(wildMatch("Hello", "HELLO"));
    try std.testing.expect(wildMatch("test*", "TEST123"));
    try std.testing.expect(wildMatch("*WoRlD", "helloworld"));
    try std.testing.expect(!wildMatch("test", ""));
    try std.testing.expect(!wildMatch("", "test"));
    try std.testing.expect(wildMatch("**", "anything"));
    try std.testing.expect(wildMatch("*?*", "a"));

    try std.testing.expect(wildMatch("foo*", "foobar"));
    try std.testing.expect(!wildMatch("foo*", "barfoo"));
    try std.testing.expect(wildMatch("foo*", "foo"));
    try std.testing.expect(!wildMatch("foo*", "fo"));

    try std.testing.expect(wildMatch("?ick", "nick"));
    try std.testing.expect(wildMatch("?ick", "kick"));
    try std.testing.expect(!wildMatch("?ick", "ni"));
    try std.testing.expect(!wildMatch("?ick", "niick"));
}

test "wildMatchPer percent, tilde, and backslash escapes" {
    try std.testing.expect(wildMatchPer("%", "word"));
    try std.testing.expect(wildMatchPer("foo%", "foobar"));
    try std.testing.expect(wildMatchPer("%bar", "foobar"));
    try std.testing.expect(!wildMatchPer("%", "hello world"));
    try std.testing.expect(wildMatchPer("hello %", "hello world"));
    try std.testing.expect(wildMatchPer("hello~world", "hello   world"));
    try std.testing.expect(!wildMatchPer("hello~world", "helloworld"));
    try std.testing.expect(wildMatchPer("a\\*b", "a*b"));
    try std.testing.expect(!wildMatchPer("a\\*b", "aXXb"));
    try std.testing.expect(!wildMatchPer("%", ""));
    try std.testing.expect(!wildMatchPer("", "nonempty"));
}

test "rfc1459Match special IRC folding" {
    try std.testing.expect(rfc1459Match("nick{*", "NICK[bot"));
    try std.testing.expect(!wildMatch("nick{*", "NICK[bot"));
}

test "cidrMatch v4 and v6" {
    try std.testing.expect(cidrMatch("192.168.1.0", "192.168.1.100", 24));
    try std.testing.expect(cidrMatch("10.0.0.0", "10.0.0.255", 24));
    try std.testing.expect(!cidrMatch("192.168.1.0", "192.168.2.100", 24));
    try std.testing.expect(!cidrMatch("10.0.0.0", "10.0.1.0", 24));
    try std.testing.expect(cidrMatch("10.0.0.1", "10.0.0.1", 32));
    try std.testing.expect(!cidrMatch("10.0.0.1", "10.0.0.2", 32));
    try std.testing.expect(cidrMatch("1.2.3.4", "5.6.7.8", 0));
    try std.testing.expect(!cidrMatch("192.168.1.0", "192.168.1.100", 33));
    try std.testing.expect(!cidrMatch("not.an.ip", "192.168.1.1", 24));
    try std.testing.expect(!cidrMatch("", "", 24));

    try std.testing.expect(cidrMatch("2001:db8::", "2001:db8::dead:beef", 32));
    try std.testing.expect(!cidrMatch("2001:db8::", "2001:db9::1", 32));
    try std.testing.expect(!cidrMatch("2001:db8::", "2001:db8::1", 129));
}

test "addrMatch and maskMatch hostmask + CIDR" {
    try std.testing.expect(addrMatch("*!*@*.example.com", "nick!user@host.example.com", false));
    try std.testing.expect(!addrMatch("*!*@*.example.com", "nick!user@host.other.org", false));
    try std.testing.expect(addrMatch("*!*@192.168.1.0/24", "nick!user@192.168.1.55", false));
    try std.testing.expect(!addrMatch("*!*@192.168.1.0/24", "nick!user@192.168.2.55", false));
    try std.testing.expect(addrMatch("*!*@10.0.0.0/8", "*!*@10.1.0.0/16", true));
    try std.testing.expect(!addrMatch("*!*@10.1.0.0/16", "*!*@10.0.0.0/8", true));

    try std.testing.expect(maskMatch("*!*@192.168.1.0/24", "nick!*@192.168.1.42"));
    try std.testing.expect(maskMatch("*!*@*.org", "nick!user@sub.example.org"));
    try std.testing.expect(maskMatch("*!user@*.org", "nick!user@sub.example.org"));
}

test "cronMatch fields, ranges, lists, and steps" {
    try std.testing.expect(cronMatch("* * * * *", "30 12 15 06 3"));
    try std.testing.expect(cronMatch("30 * * * *", "30 12 15 06 3"));
    try std.testing.expect(!cronMatch("45 * * * *", "30 12 15 06 3"));
    try std.testing.expect(cronMatch("25-35 * * * *", "30 12 15 06 3"));
    try std.testing.expect(!cronMatch("0-10 * * * *", "30 12 15 06 3"));
    try std.testing.expect(cronMatch("*/15 12 * * *", "30 12 15 06 3"));
    try std.testing.expect(cronMatch("10,20,30 * * * 7", "30 12 15 06 0"));
    try std.testing.expect(!cronMatch("", "30 12 15 06 3"));
}
