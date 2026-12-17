// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop string splitting, hostmask masking (types 0..29), duration/time
//! formatting, MD5/SHA-256/Base64 helpers, and MOTD/banner `%` expansion.

const std = @import("std");
const flags_mod = @import("flags.zig");
const platform = @import("../substrate/platform.zig");

/// Split first space-delimited token (`src/misc.c:newsplit` parity).
/// Skips leading `' '`, stops at `' '`, and advances `rest` past a single `' '`.
pub fn newSplit(rest: *[]const u8) []const u8 {
    var s = rest.*;
    while (s.len > 0 and s[0] == ' ') : (s = s[1..]) {}
    var end: usize = 0;
    while (end < s.len and s[end] != ' ') : (end += 1) {}
    const word = s[0..end];
    rest.* = if (end < s.len) s[end + 1 ..] else s[end..];
    return word;
}

/// Trim leading and trailing ASCII whitespace (`src/chanprog.c:rmspace` parity).
pub fn rmSpace(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n\x0b\x0c");
}

/// Split nick before `'!'`; returns `""` and leaves `rest` intact if no `'!'`.
pub fn splitNick(rest: *[]const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, rest.*, '!')) |idx| {
        const nick = rest.*[0..idx];
        rest.* = rest.*[idx + 1 ..];
        return nick;
    }
    return "";
}

/// Split before first occurrence of `delim`; returns `""` if not found.
pub fn splitC(rest: *[]const u8, delim: u8) []const u8 {
    if (std.mem.indexOfScalar(u8, rest.*, delim)) |idx| {
        const first = rest.*[0..idx];
        rest.* = rest.*[idx + 1 ..];
        return first;
    }
    return "";
}

/// Eggdrop `maskaddr()` / `maskhost` across all 30 mask types (0..29).
/// Matches `src/misc.c:maskaddr` 1:1.
pub fn maskAddr(allocator: std.mem.Allocator, s: []const u8, mask_type: u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    const d = mask_type % 5;
    var u_pos: ?usize = std.mem.indexOfScalar(u8, s, '!');
    var h_pos: ?usize = null;
    if (u_pos) |up| {
        h_pos = std.mem.indexOfScalarPos(u8, s, up, '@');
    }
    if (h_pos == null) {
        h_pos = std.mem.indexOfScalar(u8, s, '@');
        u_pos = null;
    }

    // Nick part
    if (u_pos == null or (mask_type % 10) < 5) {
        try out.append(allocator, '*');
    } else {
        try out.appendSlice(allocator, s[0..u_pos.?]);
    }
    try out.append(allocator, '!');

    // User part
    var u_start: usize = if (u_pos) |up| up + 1 else 0;
    if (h_pos == null or d == 2 or d == 4) {
        try out.append(allocator, '*');
    } else {
        if (d != 0) {
            try out.append(allocator, '*');
            if (u_start < h_pos.? and std.mem.indexOfScalar(u8, "~+-^=", s[u_start]) != null) {
                u_start += 1;
            }
        }
        try out.appendSlice(allocator, s[u_start..h_pos.?]);
    }
    try out.append(allocator, '@');

    if (mask_type >= 30) {
        try out.append(allocator, '*');
        return out.toOwnedSlice(allocator);
    }

    // Host part
    const h = if (h_pos) |hp| s[hp + 1 ..] else s;
    var is_num = true;
    for (h) |c| {
        if ((c < '0' or c > '9') and c != '.') {
            is_num = false;
            break;
        }
    }

    const last_colon = std.mem.lastIndexOfScalar(u8, h, ':');
    if (last_colon != null and d > 2) {
        var cut = last_colon.?;
        if (std.mem.lastIndexOfScalar(u8, h[cut..], '.')) |rel| {
            cut += rel;
        }
        try out.appendSlice(allocator, h[0 .. cut + 1]);
        try out.append(allocator, '*');
    } else if (last_colon == null and !is_num and mask_type >= 10) {
        var in_digits = false;
        for (h) |c| {
            if (c < '0' or c > '9') {
                try out.append(allocator, c);
                in_digits = false;
            } else {
                if (mask_type < 20) {
                    try out.append(allocator, '?');
                } else if (!in_digits) {
                    try out.append(allocator, '*');
                    in_digits = true;
                }
            }
        }
    } else if (d > 2) {
        if (std.mem.lastIndexOfScalar(u8, h, '.')) |last_dot| {
            if (is_num) {
                try out.appendSlice(allocator, h[0..last_dot]);
                try out.appendSlice(allocator, ".*");
                return out.toOwnedSlice(allocator);
            }
            var dot_count: usize = 0;
            for (h[1..]) |c| {
                if (c == '.') dot_count += 1;
            }
            if (dot_count < 2) {
                try out.appendSlice(allocator, h);
                return out.toOwnedSlice(allocator);
            }
            var first_dot = std.mem.indexOfScalar(u8, h, '.') orelse 0;
            const tld_len = h.len - last_dot; // includes '.'
            if (dot_count > 3 or (dot_count == 3 and tld_len > 3)) {
                first_dot = std.mem.indexOfScalarPos(u8, h, first_dot + 1, '.') orelse first_dot;
            }
            try out.append(allocator, '*');
            try out.appendSlice(allocator, h[first_dot..]);
            return out.toOwnedSlice(allocator);
        }
        if (h.len == 0) {
            try out.append(allocator, '*');
        } else {
            try out.appendSlice(allocator, h);
        }
    } else if (h.len == 0) {
        try out.append(allocator, '*');
    } else {
        try out.appendSlice(allocator, h);
    }

    return out.toOwnedSlice(allocator);
}

/// Format elapsed seconds (`src/misc.c:egg_format_duration` parity).
pub fn formatDuration(buf: []u8, sec_in: u64) []const u8 {
    if (sec_in == 0) {
        return std.fmt.bufPrint(buf, "0 seconds", .{}) catch buf[0..0];
    }
    var sec = sec_in;
    var pos: usize = 0;
    const units = [_]struct { secs: u64, singular: []const u8 }{
        .{ .secs = 31536000, .singular = "year" },
        .{ .secs = 604800, .singular = "week" },
        .{ .secs = 86400, .singular = "day" },
        .{ .secs = 3600, .singular = "hour" },
        .{ .secs = 60, .singular = "minute" },
    };
    for (units) |u| {
        if (sec >= u.secs) {
            const tmp = sec / u.secs;
            sec -= tmp * u.secs;
            const plural: []const u8 = if (tmp == 1) "" else "s";
            const s = std.fmt.bufPrint(buf[pos..], "{d} {s}{s} ", .{ tmp, u.singular, plural }) catch break;
            pos += s.len;
        }
    }
    if (sec > 0) {
        const plural: []const u8 = if (sec == 1) "" else "s";
        const s = std.fmt.bufPrint(buf[pos..], "{d} second{s}", .{ sec, plural }) catch "";
        pos += s.len;
    }
    while (pos > 0 and buf[pos - 1] == ' ') : (pos -= 1) {}
    return buf[0..pos];
}

/// Format compact uptime (`src/misc.c:egg_format_uptime` parity).
pub fn formatUptime(buf: []u8, seconds_in: u64) []const u8 {
    var sec = seconds_in;
    var pos: usize = 0;
    if (sec > 86400) {
        const days_val = sec / 86400;
        sec -= days_val * 86400;
        const plural: []const u8 = if (days_val >= 2) "s" else "";
        const s = std.fmt.bufPrint(buf[pos..], "{d} day{s}, ", .{ days_val, plural }) catch "";
        pos += s.len;
    }
    const hr = sec / 3600;
    sec -= hr * 3600;
    const min = sec / 60;
    const s = std.fmt.bufPrint(buf[pos..], "{d:0>2}:{d:0>2}", .{ hr, min }) catch "";
    pos += s.len;
    return buf[0..pos];
}

pub fn daysAgo(buf: []u8, now_s: i64, then_s: i64) []const u8 {
    if (now_s - then_s > 86400) {
        const d = @divTrunc(now_s - then_s, 86400);
        const plural: []const u8 = if (d == 1) "" else "s";
        return std.fmt.bufPrint(buf, "{d} day{s} ago", .{ d, plural }) catch buf[0..0];
    }
    const dt = splitUtcEpoch(then_s);
    return std.fmt.bufPrint(buf, "{d:0>2}:{d:0>2}", .{ dt.hour, dt.min }) catch buf[0..0];
}

pub fn daysDur(buf: []u8, now_s: i64, then_s: i64) []const u8 {
    if (now_s - then_s > 86400) {
        const d = @divTrunc(now_s - then_s, 86400);
        const plural: []const u8 = if (d == 1) "" else "s";
        return std.fmt.bufPrint(buf, "for {d} day{s}", .{ d, plural }) catch buf[0..0];
    }
    const diff = @max(@as(i64, 0), now_s - then_s);
    const hrs = @divTrunc(diff, 3600);
    const mins = @divTrunc(@rem(diff, 3600), 60);
    return std.fmt.bufPrint(buf, "for {d:0>2}:{d:0>2}", .{ hrs, mins }) catch buf[0..0];
}

pub const UtcDateTime = struct {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    min: u8,
    sec: u8,
    weekday: u8, // 0 = Sunday .. 6 = Saturday
};

/// Howard Hinnant civil-from-days UTC breakdown of Unix epoch seconds.
pub fn splitUtcEpoch(epoch_secs: i64) UtcDateTime {
    const secs_per_day: i64 = 86400;
    const days = @divFloor(epoch_secs, secs_per_day);
    const sod: u64 = @intCast(@mod(epoch_secs, secs_per_day));

    const z = days + 719468;
    const era = @divFloor(if (z >= 0) z else z - 146096, 146097);
    const doe: u64 = @intCast(z - era * 146097);
    const yoe: u64 = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    var y: i64 = @as(i64, @intCast(yoe)) + era * 400;
    const doy: u64 = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp: u64 = (5 * doy + 2) / 153;
    const d: u8 = @intCast(doy - (153 * mp + 2) / 5 + 1);
    const m: u8 = @intCast(if (mp < 10) mp + 3 else mp - 9);
    if (m <= 2) y += 1;

    // 1970-01-01 was Thursday (4)
    const wd: u8 = @intCast(@mod(days + 4, 7));

    return .{
        .year = @intCast(@max(0, y)),
        .month = m,
        .day = d,
        .hour = @intCast(sod / 3600),
        .min = @intCast((sod % 3600) / 60),
        .sec = @intCast(sod % 60),
        .weekday = wd,
    };
}

/// Format Unix timestamp in Eggdrop `ctime()` style (`"Thu Jan  1 00:00:00 1970"`).
pub fn formatCtimeUtc(buf: []u8, epoch_secs: i64) []const u8 {
    const dt = splitUtcEpoch(epoch_secs);
    const wdays = [_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    const months = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    return std.fmt.bufPrint(
        buf,
        "{s} {s} {d: >2} {d:0>2}:{d:0>2}:{d:0>2} {d:0>4}",
        .{ wdays[dt.weekday], months[dt.month - 1], dt.day, dt.hour, dt.min, dt.sec, dt.year },
    ) catch buf[0..0];
}

pub fn parseTimezoneOffsetSecs(tz: []const u8) i32 {
    const t = rmSpace(tz);
    if (t.len == 0 or std.ascii.eqlIgnoreCase(t, "UTC") or std.ascii.eqlIgnoreCase(t, "GMT")) return 0;
    if (std.ascii.eqlIgnoreCase(t, "EST")) return -5 * 3600;
    if (std.ascii.eqlIgnoreCase(t, "EDT") or std.ascii.eqlIgnoreCase(t, "AST")) return -4 * 3600;
    if (std.ascii.eqlIgnoreCase(t, "CST")) return -6 * 3600;
    if (std.ascii.eqlIgnoreCase(t, "CDT")) return -5 * 3600;
    if (std.ascii.eqlIgnoreCase(t, "MST")) return -7 * 3600;
    if (std.ascii.eqlIgnoreCase(t, "MDT")) return -6 * 3600;
    if (std.ascii.eqlIgnoreCase(t, "PST")) return -8 * 3600;
    if (std.ascii.eqlIgnoreCase(t, "PDT")) return -7 * 3600;
    if (std.ascii.eqlIgnoreCase(t, "CET")) return 3600;
    if (std.ascii.eqlIgnoreCase(t, "CEST")) return 2 * 3600;
    var s = t;
    if (std.ascii.startsWithIgnoreCase(s, "UTC") or std.ascii.startsWithIgnoreCase(s, "GMT")) s = s[3..];
    if (s.len >= 2 and (s[0] == '+' or s[0] == '-')) {
        const sign: i32 = if (s[0] == '-') -1 else 1;
        const hrs = std.fmt.parseInt(i32, s[1..@min(s.len, 3)], 10) catch return 0;
        const mins: i32 = if (s.len >= 5 and s[3] == ':')
            (std.fmt.parseInt(i32, s[4..@min(s.len, 6)], 10) catch 0)
        else if (s.len >= 5)
            (std.fmt.parseInt(i32, s[3..5], 10) catch 0)
        else
            0;
        return sign * (hrs * 3600 + mins * 60);
    }
    return 0;
}

/// Format Unix timestamp according to strftime format tokens (`%Y`, `%y`, `%m`, `%d`, `%H`, `%M`, `%S`, `%b`, `%B`, `%a`, `%A`, `%s`, `%%`).
pub fn formatStrftimeUtc(buf: []u8, fmt: []const u8, epoch_secs: i64, tz_offset_secs: i32) []const u8 {
    const dt = splitUtcEpoch(epoch_secs + tz_offset_secs);
    const wdays_short = [_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    const wdays_full = [_][]const u8{ "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday" };
    const months_short = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    const months_full = [_][]const u8{ "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December" };

    var pos: usize = 0;
    var i: usize = 0;
    while (i < fmt.len and pos < buf.len) : (i += 1) {
        if (fmt[i] != '%' or i + 1 >= fmt.len) {
            buf[pos] = fmt[i];
            pos += 1;
            continue;
        }
        i += 1;
        const spec = fmt[i];
        const piece: []const u8 = switch (spec) {
            '%' => "%",
            'Y' => std.fmt.bufPrint(buf[pos..], "{d:0>4}", .{dt.year}) catch break,
            'y' => std.fmt.bufPrint(buf[pos..], "{d:0>2}", .{@mod(dt.year, 100)}) catch break,
            'm' => std.fmt.bufPrint(buf[pos..], "{d:0>2}", .{dt.month}) catch break,
            'd' => std.fmt.bufPrint(buf[pos..], "{d:0>2}", .{dt.day}) catch break,
            'e' => std.fmt.bufPrint(buf[pos..], "{d: >2}", .{dt.day}) catch break,
            'H' => std.fmt.bufPrint(buf[pos..], "{d:0>2}", .{dt.hour}) catch break,
            'M' => std.fmt.bufPrint(buf[pos..], "{d:0>2}", .{dt.min}) catch break,
            'S' => std.fmt.bufPrint(buf[pos..], "{d:0>2}", .{dt.sec}) catch break,
            'a' => wdays_short[dt.weekday],
            'A' => wdays_full[dt.weekday],
            'b', 'h' => months_short[dt.month - 1],
            'B' => months_full[dt.month - 1],
            'w' => std.fmt.bufPrint(buf[pos..], "{d}", .{dt.weekday}) catch break,
            's' => std.fmt.bufPrint(buf[pos..], "{d}", .{epoch_secs}) catch break,
            'T' => std.fmt.bufPrint(buf[pos..], "{d:0>2}:{d:0>2}:{d:0>2}", .{ dt.hour, dt.min, dt.sec }) catch break,
            'F' => std.fmt.bufPrint(buf[pos..], "{d:0>4}-{d:0>2}-{d:0>2}", .{ dt.year, dt.month, dt.day }) catch break,
            else => {
                if (pos + 2 <= buf.len) {
                    buf[pos] = '%';
                    buf[pos + 1] = spec;
                    pos += 2;
                }
                continue;
            },
        };
        if (@intFromPtr(piece.ptr) >= @intFromPtr(buf.ptr) and @intFromPtr(piece.ptr) < @intFromPtr(buf.ptr) + buf.len) {
            pos += piece.len;
        } else {
            const n = @min(piece.len, buf.len - pos);
            @memcpy(buf[pos..][0..n], piece[0..n]);
            pos += n;
        }
    }
    return buf[0..pos];
}

pub fn md5Hex(data: []const u8) [32]u8 {
    var digest: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(data, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

pub fn sha256Hex(data: []const u8) [64]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

pub fn base64Encode(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    const enc = std.base64.standard.Encoder;
    const out = try allocator.alloc(u8, enc.calcSize(data.len));
    _ = enc.encode(out, data);
    return out;
}

pub fn base64Decode(allocator: std.mem.Allocator, encoded: []const u8) ![]u8 {
    const dec = std.base64.standard.Decoder;
    const max_len = try dec.calcSizeForSlice(encoded);
    const out = try allocator.alloc(u8, max_len);
    errdefer allocator.free(out);
    try dec.decode(out, encoded);
    return out;
}

pub const BannerContext = struct {
    botnick: []const u8 = "Eggdrop",
    version: []const u8 = "1.10.1",
    egg_version: []const u8 = "Eggdrop v1.10.1 (Zigdrop)",
    channels: []const u8 = "",
    admin: []const u8 = "",
    network: []const u8 = "",
    handle: []const u8 = "",
    uname: []const u8 = "Zigdrop",
    time_hm: []const u8 = "",
    flags: flags_mod.FlagRecord = .{},
    is_irc: bool = false,
};

/// Expand Eggdrop MOTD/banner `%` escapes and `%{+flags}`/`%{-}`/`%{center}`/`%{end}` blocks.
pub fn expandBanner(allocator: std.mem.Allocator, template: []const u8, ctx: BannerContext) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var blind = false;
    var lines = std.mem.splitScalar(u8, template, '\n');
    var first_line = true;
    while (lines.next()) |raw_line| {
        if (!first_line) try out.append(allocator, '\n');
        first_line = false;

        var line_buf: std.ArrayList(u8) = .empty;
        defer line_buf.deinit(allocator);
        var center = false;

        var i: usize = 0;
        while (i < raw_line.len) {
            if (raw_line[i] != '%' or i + 1 >= raw_line.len) {
                if (!blind) try line_buf.append(allocator, raw_line[i]);
                i += 1;
                continue;
            }
            const code = raw_line[i + 1];
            if (code == '{') {
                if (std.mem.indexOfScalarPos(u8, raw_line, i + 2, '}')) |close_idx| {
                    const tag = raw_line[i + 2 .. close_idx];
                    if (tag.len > 0 and tag[0] == '+') {
                        var req = flags_mod.FlagRecord{ .match = flags_mod.FR_GLOBAL | flags_mod.FR_CHAN };
                        flags_mod.breakDownFlags(tag[1..], &req, null);
                        blind = !flags_mod.flagrecEq(&req, &ctx.flags);
                    } else if (std.mem.eql(u8, tag, "-") or std.ascii.eqlIgnoreCase(tag, "end")) {
                        blind = false;
                    } else if (std.ascii.eqlIgnoreCase(tag, "center")) {
                        center = true;
                    }
                    i = close_idx + 1;
                    continue;
                }
            }

            if (!blind) {
                switch (code) {
                    'B' => try line_buf.appendSlice(allocator, ctx.botnick),
                    'V' => try line_buf.appendSlice(allocator, ctx.version),
                    'E' => try line_buf.appendSlice(allocator, ctx.egg_version),
                    'C' => try line_buf.appendSlice(allocator, ctx.channels),
                    'A' => try line_buf.appendSlice(allocator, ctx.admin),
                    'n' => try line_buf.appendSlice(allocator, ctx.network),
                    'N' => {
                        const n = if (std.mem.indexOfScalar(u8, ctx.handle, ':')) |c|
                            ctx.handle[c + 1 ..]
                        else
                            ctx.handle;
                        try line_buf.appendSlice(allocator, n);
                    },
                    'U' => try line_buf.appendSlice(allocator, ctx.uname),
                    'T' => {
                        if (ctx.time_hm.len > 0) {
                            try line_buf.appendSlice(allocator, ctx.time_hm);
                        } else {
                            const dt = splitUtcEpoch(@divTrunc(platform.realtimeMillis(), 1000));
                            var tbuf: [8]u8 = undefined;
                            const ts = std.fmt.bufPrint(&tbuf, "{d:0>2}:{d:0>2}", .{ dt.hour, dt.min }) catch "";
                            try line_buf.appendSlice(allocator, ts);
                        }
                    },
                    '%' => try line_buf.append(allocator, '%'),
                    'b' => if (ctx.flags.globHilite()) {
                        try line_buf.appendSlice(allocator, if (ctx.is_irc) "\x02" else "\x1b[1m");
                    },
                    'v' => if (ctx.flags.globHilite()) {
                        try line_buf.appendSlice(allocator, if (ctx.is_irc) "\x16" else "\x1b[7m");
                    },
                    '_' => if (ctx.flags.globHilite()) {
                        try line_buf.appendSlice(allocator, if (ctx.is_irc) "\x1f" else "\x1b[4m");
                    },
                    else => try line_buf.append(allocator, code),
                }
            }
            i += 2;
        }

        if (center and line_buf.items.len < 70) {
            const pad = 35 - (line_buf.items.len / 2);
            for (0..pad) |_| try out.append(allocator, ' ');
        }
        try out.appendSlice(allocator, line_buf.items);
    }

    return out.toOwnedSlice(allocator);
}

// ---------------------------------------------------------------------------
// Tests (mirrors tests/test_misc.c + maskAddr/duration/crypto/banner)
// ---------------------------------------------------------------------------

test "newSplit, rmSpace, splitNick, splitC" {
    var rest: []const u8 = "hello world test";
    try std.testing.expectEqualStrings("hello", newSplit(&rest));
    try std.testing.expectEqualStrings("world test", rest);

    rest = "onlyword";
    try std.testing.expectEqualStrings("onlyword", newSplit(&rest));
    try std.testing.expectEqualStrings("", rest);

    rest = "word1    word2   word3";
    try std.testing.expectEqualStrings("word1", newSplit(&rest));
    try std.testing.expectEqualStrings("   word2   word3", rest);

    rest = "   leading spaces here";
    try std.testing.expectEqualStrings("leading", newSplit(&rest));
    try std.testing.expectEqualStrings("spaces here", rest);

    try std.testing.expectEqualStrings("hello world", rmSpace("  \t hello world \t  "));
    try std.testing.expectEqualStrings("", rmSpace("   \t  \n  "));

    var h1: []const u8 = "nick!user@host.example.com";
    try std.testing.expectEqualStrings("nick", splitNick(&h1));
    try std.testing.expectEqualStrings("user@host.example.com", h1);

    var h2: []const u8 = "justnick";
    try std.testing.expectEqualStrings("", splitNick(&h2));
    try std.testing.expectEqualStrings("justnick", h2);
}

test "maskAddr parity across classic, IPv4, IPv6, and digit types" {
    const a = std.testing.allocator;
    const cases = [_]struct { in: []const u8, typ: u8, exp: []const u8 }{
        .{ .in = "nick!~user@is.the.lamest.bg", .typ = 3, .exp = "*!*user@*.the.lamest.bg" },
        .{ .in = "nick!user@is.the.lamest.com", .typ = 3, .exp = "*!*user@*.lamest.com" },
        .{ .in = "lamest.example", .typ = 3, .exp = "*!*@lamest.example" },
        .{ .in = "whatever@lamest.example", .typ = 3, .exp = "*!*whatever@lamest.example" },
        .{ .in = "!", .typ = 3, .exp = "*!*@!" },
        .{ .in = "@", .typ = 3, .exp = "*!*@*" },
        .{ .in = "", .typ = 3, .exp = "*!*@*" },
        .{ .in = "abc!user@2001:db8:618:5c0:263:15:dead:babe", .typ = 3, .exp = "*!*user@2001:db8:618:5c0:263:15:dead:*" },
        .{ .in = "abc!user@0:0:0:0:0:ffff:1.2.3.4", .typ = 3, .exp = "*!*user@0:0:0:0:0:ffff:1.2.3.*" },
        .{ .in = "nick!~user@192.168.1.42", .typ = 3, .exp = "*!*user@192.168.1.*" },
        .{ .in = "nick!~user@host123.example.com", .typ = 15, .exp = "nick!~user@host???.example.com" },
        .{ .in = "nick!~user@host123.example.com", .typ = 25, .exp = "nick!~user@host*.example.com" },
    };
    for (cases) |c| {
        const got = try maskAddr(a, c.in, c.typ);
        defer a.free(got);
        try std.testing.expectEqualStrings(c.exp, got);
    }
}

test "formatDuration, formatUptime, hashes, and expandBanner" {
    var buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("0 seconds", formatDuration(&buf, 0));
    try std.testing.expectEqualStrings("1 year 1 day 1 hour 1 minute 1 second", formatDuration(&buf, 31536000 + 86400 + 3600 + 60 + 1));
    try std.testing.expectEqualStrings("2 days, 03:04", formatUptime(&buf, 2 * 86400 + 3 * 3600 + 4 * 60));
    try std.testing.expectEqualStrings("Thu Jan  1 00:00:00 1970", formatCtimeUtc(&buf, 0));

    try std.testing.expectEqualStrings("900150983cd24fb0d6963f7d28e17f72", &md5Hex("abc"));
    try std.testing.expectEqualStrings("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", &sha256Hex("abc"));

    const expanded = try expandBanner(
        std.testing.allocator,
        "Bot=%B Ver=%V %{+m}MASTER%{-} User=%N",
        .{
            .botnick = "Ziggy",
            .version = "1.10.1",
            .handle = "Alice",
            .flags = .{ .match = flags_mod.FR_GLOBAL | flags_mod.FR_OR, .global = flags_mod.USER_MASTER },
        },
    );
    defer std.testing.allocator.free(expanded);
    try std.testing.expectEqualStrings("Bot=Ziggy Ver=1.10.1 MASTER User=Alice", expanded);
}
