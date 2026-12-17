// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! IRCv3 wire-protocol parser/formatter and `005` ISUPPORT state
//! (`@tags :prefix COMMAND params... :trailing\r\n`).
//! Implements IRCv3 message-tags escaping (`\:`, `\s`, `\\`, `\r`, `\n`),
//! zero-copy line parsing (`Message.parse`), and ISUPPORT parsing (`005`).

const std = @import("std");
const rfc1459 = @import("../core/rfc1459.zig");

pub const Tag = struct {
    key: []const u8,
    raw_value: ?[]const u8 = null,

    pub fn unescapeAlloc(self: *const Tag, allocator: std.mem.Allocator) ![]u8 {
        const raw = self.raw_value orelse return allocator.dupe(u8, "");
        return unescapeTagValue(allocator, raw);
    }
};

pub fn unescapeTagValue(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < raw.len) : (i += 1) {
        if (raw[i] == '\\' and i + 1 < raw.len) {
            i += 1;
            switch (raw[i]) {
                ':' => try out.append(allocator, ';'),
                's' => try out.append(allocator, ' '),
                '\\' => try out.append(allocator, '\\'),
                'r' => try out.append(allocator, '\r'),
                'n' => try out.append(allocator, '\n'),
                else => try out.append(allocator, raw[i]),
            }
        } else {
            try out.append(allocator, raw[i]);
        }
    }
    return out.toOwnedSlice(allocator);
}

pub fn escapeTagValue(allocator: std.mem.Allocator, value: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (value) |c| {
        switch (c) {
            ';' => try out.appendSlice(allocator, "\\:"),
            ' ' => try out.appendSlice(allocator, "\\s"),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            else => try out.append(allocator, c),
        }
    }
    return out.toOwnedSlice(allocator);
}

pub const Prefix = struct {
    raw: []const u8,
    nick: []const u8,
    user: ?[]const u8 = null,
    host: ?[]const u8 = null,

    pub fn parse(raw: []const u8) Prefix {
        const bang = std.mem.indexOfScalar(u8, raw, '!');
        const at = std.mem.indexOfScalar(u8, raw, '@');

        if (bang) |b| {
            if (at) |a| {
                if (b < a) {
                    return .{
                        .raw = raw,
                        .nick = raw[0..b],
                        .user = raw[b + 1 .. a],
                        .host = raw[a + 1 ..],
                    };
                }
            }
            return .{ .raw = raw, .nick = raw[0..b], .user = raw[b + 1 ..] };
        }
        if (at) |a| {
            return .{ .raw = raw, .nick = raw[0..a], .host = raw[a + 1 ..] };
        }
        return .{ .raw = raw, .nick = raw };
    }

    /// Return `user@host` (or `raw` if server prefix) matching Eggdrop's `uhost` bind arg.
    pub fn uhost(self: *const Prefix) []const u8 {
        if (std.mem.indexOfScalar(u8, self.raw, '!')) |bang| {
            return self.raw[bang + 1 ..];
        }
        return self.raw;
    }
};

pub const max_tags: usize = 64;
pub const max_params: usize = 16;

pub const Message = struct {
    tags_raw: []const u8 = "",
    tags_buf: [max_tags]Tag = undefined,
    tags_len: usize = 0,

    prefix: ?Prefix = null,
    command: []const u8 = "",

    params_buf: [max_params][]const u8 = undefined,
    params_len: usize = 0,
    has_trailing_colon: bool = false,

    pub fn tags(self: *const Message) []const Tag {
        return self.tags_buf[0..self.tags_len];
    }

    pub fn params(self: *const Message) []const []const u8 {
        return self.params_buf[0..self.params_len];
    }

    pub fn getTag(self: *const Message, key: []const u8) ?Tag {
        for (self.tags()) |t| {
            if (std.mem.eql(u8, t.key, key)) return t;
        }
        return null;
    }

    pub fn trailing(self: *const Message) []const u8 {
        if (self.params_len == 0) return "";
        return self.params_buf[self.params_len - 1];
    }

    pub fn param(self: *const Message, idx: usize) ?[]const u8 {
        if (idx >= self.params_len) return null;
        return self.params_buf[idx];
    }

    pub fn parse(raw_line: []const u8) !Message {
        var line = std.mem.trimEnd(u8, raw_line, "\r\n");
        var msg = Message{};

        // 1. Optional IRCv3 tags (`@k=v;k2=v2 `)
        if (line.len > 0 and line[0] == '@') {
            const sp = std.mem.indexOfScalar(u8, line, ' ') orelse return error.InvalidIrcLine;
            msg.tags_raw = line[1..sp];
            var tit = std.mem.splitScalar(u8, msg.tags_raw, ';');
            while (tit.next()) |item| {
                if (item.len == 0) continue;
                if (msg.tags_len >= max_tags) break;
                if (std.mem.indexOfScalar(u8, item, '=')) |eq| {
                    msg.tags_buf[msg.tags_len] = .{
                        .key = item[0..eq],
                        .raw_value = item[eq + 1 ..],
                    };
                } else {
                    msg.tags_buf[msg.tags_len] = .{ .key = item, .raw_value = null };
                }
                msg.tags_len += 1;
            }
            line = skipSpaces(line[sp + 1 ..]);
        }

        // 2. Optional `:prefix `
        if (line.len > 0 and line[0] == ':') {
            const sp = std.mem.indexOfScalar(u8, line, ' ') orelse return error.InvalidIrcLine;
            msg.prefix = Prefix.parse(line[1..sp]);
            line = skipSpaces(line[sp + 1 ..]);
        }

        if (line.len == 0) return error.EmptyIrcLine;

        // 3. Command
        const cmd_end = std.mem.indexOfScalar(u8, line, ' ') orelse line.len;
        msg.command = line[0..cmd_end];
        line = if (cmd_end < line.len) skipSpaces(line[cmd_end + 1 ..]) else "";

        // 4. Parameters & optional `:trailing`
        while (line.len > 0) {
            if (line[0] == ':') {
                if (msg.params_len < max_params) {
                    msg.params_buf[msg.params_len] = line[1..];
                    msg.params_len += 1;
                    msg.has_trailing_colon = true;
                }
                break;
            }
            const next_sp = std.mem.indexOfScalar(u8, line, ' ') orelse line.len;
            if (msg.params_len < max_params) {
                msg.params_buf[msg.params_len] = line[0..next_sp];
                msg.params_len += 1;
            }
            line = if (next_sp < line.len) skipSpaces(line[next_sp + 1 ..]) else "";
        }

        return msg;
    }

    pub fn formatAlloc(self: *const Message, allocator: std.mem.Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        if (self.tags_len > 0) {
            try out.append(allocator, '@');
            for (self.tags(), 0..) |t, i| {
                if (i > 0) try out.append(allocator, ';');
                try out.appendSlice(allocator, t.key);
                if (t.raw_value) |rv| {
                    try out.append(allocator, '=');
                    try out.appendSlice(allocator, rv);
                }
            }
            try out.append(allocator, ' ');
        }
        if (self.prefix) |p| {
            try out.append(allocator, ':');
            try out.appendSlice(allocator, p.raw);
            try out.append(allocator, ' ');
        }
        try out.appendSlice(allocator, self.command);
        const ps = self.params();
        for (ps, 0..) |p, idx| {
            try out.append(allocator, ' ');
            const is_last = idx + 1 == ps.len;
            if (is_last and (self.has_trailing_colon or p.len == 0 or std.mem.indexOfScalar(u8, p, ' ') != null or p[0] == ':')) {
                try out.append(allocator, ':');
            }
            try out.appendSlice(allocator, p);
        }
        return out.toOwnedSlice(allocator);
    }
};

fn skipSpaces(s: []const u8) []const u8 {
    var i: usize = 0;
    while (i < s.len and s[i] == ' ') : (i += 1) {}
    return s[i..];
}

// ---------------------------------------------------------------------------
// 005 ISUPPORT State (`src/mod/server.mod/isupport.c`)
// ---------------------------------------------------------------------------

pub const ISupport = struct {
    allocator: std.mem.Allocator,
    casemapping: rfc1459.CaseMapping = .rfc1459,
    nicklen: u16 = 32,
    channellen: u16 = 50,
    topiclen: u16 = 390,
    modes_per_line: u16 = 4,
    chantypes: []u8,
    prefix_modes: []u8,
    prefix_chars: []u8,
    chanmodes_a: []u8, // list modes (b, e, I)
    chanmodes_b: []u8, // always-param (k)
    chanmodes_c: []u8, // param-on-set (l)
    chanmodes_d: []u8, // no-param (i, m, n, p, s, t)
    network_name: []u8,
    whox: bool = false,
    monitor_limit: u32 = 0,
    bot_mode_char: ?u8 = null,
    ircx: bool = false,
    utf8only: bool = false,
    tokens: std.StringHashMapUnmanaged([]u8) = .{},

    pub fn init(allocator: std.mem.Allocator) !ISupport {
        return .{
            .allocator = allocator,
            .chantypes = try allocator.dupe(u8, "#&"),
            .prefix_modes = try allocator.dupe(u8, "qaohv"),
            .prefix_chars = try allocator.dupe(u8, "~&@%+"),
            .chanmodes_a = try allocator.dupe(u8, "beI"),
            .chanmodes_b = try allocator.dupe(u8, "k"),
            .chanmodes_c = try allocator.dupe(u8, "l"),
            .chanmodes_d = try allocator.dupe(u8, "imnpst"),
            .network_name = try allocator.dupe(u8, ""),
        };
    }

    pub fn deinit(self: *ISupport) void {
        self.allocator.free(self.chantypes);
        self.allocator.free(self.prefix_modes);
        self.allocator.free(self.prefix_chars);
        self.allocator.free(self.chanmodes_a);
        self.allocator.free(self.chanmodes_b);
        self.allocator.free(self.chanmodes_c);
        self.allocator.free(self.chanmodes_d);
        self.allocator.free(self.network_name);
        var it = self.tokens.iterator();
        while (it.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            self.allocator.free(e.value_ptr.*);
        }
        self.tokens.deinit(self.allocator);
    }

    fn replaceStr(self: *ISupport, slot: *[]u8, val: []const u8) !void {
        const dup = try self.allocator.dupe(u8, val);
        self.allocator.free(slot.*);
        slot.* = dup;
    }

    pub fn isChanPrefix(self: *const ISupport, ch: u8) bool {
        return std.mem.indexOfScalar(u8, self.chantypes, ch) != null;
    }

    pub fn isPrefixMode(self: *const ISupport, m: u8) bool {
        return std.mem.indexOfScalar(u8, self.prefix_modes, m) != null;
    }

    pub fn modeForPrefixChar(self: *const ISupport, pc: u8) ?u8 {
        if (std.mem.indexOfScalar(u8, self.prefix_chars, pc)) |idx| {
            if (idx < self.prefix_modes.len) return self.prefix_modes[idx];
        }
        return null;
    }

    /// Does channel mode `m` take a parameter when changing direction `adding` (`+` vs `-`)?
    pub fn modeTakesParam(self: *const ISupport, m: u8, adding: bool) bool {
        if (self.isPrefixMode(m)) return true;
        if (std.mem.indexOfScalar(u8, self.chanmodes_a, m) != null) return true;
        if (std.mem.indexOfScalar(u8, self.chanmodes_b, m) != null) return true;
        if (std.mem.indexOfScalar(u8, self.chanmodes_c, m) != null) return adding;
        return false;
    }

    pub fn apply005Params(self: *ISupport, params: []const []const u8) !void {
        if (params.len <= 1) return;
        for (params[1..]) |tok| {
            if (std.mem.indexOfScalar(u8, tok, ' ') != null) break; // trailing human text
            if (tok.len == 0) continue;
            if (tok[0] == '-') {
                const k = tok[1..];
                if (self.tokens.fetchRemove(k)) |kv| {
                    self.allocator.free(kv.key);
                    self.allocator.free(kv.value);
                }
                continue;
            }
            const eq = std.mem.indexOfScalar(u8, tok, '=');
            const key = if (eq) |p| tok[0..p] else tok;
            const val = if (eq) |p| tok[p + 1 ..] else "";

            if (self.tokens.fetchRemove(key)) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value);
            }
            const kd = try self.allocator.dupe(u8, key);
            errdefer self.allocator.free(kd);
            const vd = try self.allocator.dupe(u8, val);
            errdefer self.allocator.free(vd);
            try self.tokens.put(self.allocator, kd, vd);

            if (std.ascii.eqlIgnoreCase(key, "CASEMAPPING")) {
                if (std.ascii.eqlIgnoreCase(val, "ascii")) {
                    self.casemapping = .ascii;
                } else if (std.ascii.eqlIgnoreCase(val, "strict-rfc1459")) {
                    self.casemapping = .strict_rfc1459;
                } else {
                    self.casemapping = .rfc1459;
                }
            } else if (std.ascii.eqlIgnoreCase(key, "CHANTYPES")) {
                try self.replaceStr(&self.chantypes, val);
            } else if (std.ascii.eqlIgnoreCase(key, "NETWORK")) {
                try self.replaceStr(&self.network_name, val);
            } else if (std.ascii.eqlIgnoreCase(key, "NICKLEN")) {
                self.nicklen = std.fmt.parseUnsigned(u16, val, 10) catch self.nicklen;
            } else if (std.ascii.eqlIgnoreCase(key, "CHANNELLEN")) {
                self.channellen = std.fmt.parseUnsigned(u16, val, 10) catch self.channellen;
            } else if (std.ascii.eqlIgnoreCase(key, "TOPICLEN")) {
                self.topiclen = std.fmt.parseUnsigned(u16, val, 10) catch self.topiclen;
            } else if (std.ascii.eqlIgnoreCase(key, "MODES")) {
                self.modes_per_line = std.fmt.parseUnsigned(u16, val, 10) catch self.modes_per_line;
            } else if (std.ascii.eqlIgnoreCase(key, "WHOX")) {
                self.whox = true;
            } else if (std.ascii.eqlIgnoreCase(key, "IRCX")) {
                self.ircx = true;
            } else if (std.ascii.eqlIgnoreCase(key, "UTF8ONLY")) {
                self.utf8only = true;
            } else if (std.ascii.eqlIgnoreCase(key, "MONITOR")) {
                self.monitor_limit = std.fmt.parseUnsigned(u32, val, 10) catch 100;
            } else if (std.ascii.eqlIgnoreCase(key, "BOT") and val.len > 0) {
                self.bot_mode_char = val[0];
            } else if (std.ascii.eqlIgnoreCase(key, "PREFIX")) {
                if (std.mem.indexOfScalar(u8, val, ')')) |rp| {
                    if (val.len > 1 and val[0] == '(') {
                        try self.replaceStr(&self.prefix_modes, val[1..rp]);
                        try self.replaceStr(&self.prefix_chars, val[rp + 1 ..]);
                    }
                }
            } else if (std.ascii.eqlIgnoreCase(key, "CHANMODES")) {
                var it = std.mem.splitScalar(u8, val, ',');
                if (it.next()) |a| try self.replaceStr(&self.chanmodes_a, a);
                if (it.next()) |b| try self.replaceStr(&self.chanmodes_b, b);
                if (it.next()) |c| try self.replaceStr(&self.chanmodes_c, c);
                if (it.next()) |d| try self.replaceStr(&self.chanmodes_d, d);
            }
        }
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "IRCv3 message parsing, tag unescape/escape, prefix splitting, and roundtrip format" {
    const a = std.testing.allocator;
    const raw = "@account=alice;msgid=abc\\:1;+draft/reply=hi\\sthere\\n\\\\ :Alice!~a@example.org PRIVMSG #zigdrop :hello :world!\r\n";
    const msg = try Message.parse(raw);

    try std.testing.expectEqualStrings("PRIVMSG", msg.command);
    try std.testing.expectEqualStrings("Alice", msg.prefix.?.nick);
    try std.testing.expectEqualStrings("~a", msg.prefix.?.user.?);
    try std.testing.expectEqualStrings("example.org", msg.prefix.?.host.?);
    try std.testing.expectEqualStrings("~a@example.org", msg.prefix.?.uhost());
    try std.testing.expectEqual(@as(usize, 2), msg.params().len);
    try std.testing.expectEqualStrings("#zigdrop", msg.param(0).?);
    try std.testing.expectEqualStrings("hello :world!", msg.trailing());

    const reply_tag = msg.getTag("+draft/reply").?;
    const unesc = try reply_tag.unescapeAlloc(a);
    defer a.free(unesc);
    try std.testing.expectEqualStrings("hi there\n\\", unesc);

    const re_esc = try escapeTagValue(a, unesc);
    defer a.free(re_esc);
    try std.testing.expectEqualStrings("hi\\sthere\\n\\\\", re_esc);

    const formatted = try msg.formatAlloc(a);
    defer a.free(formatted);
    try std.testing.expectEqualStrings(std.mem.trimEnd(u8, raw, "\r\n"), formatted);
}

test "005 ISUPPORT parsing covers Libera/Ophion/IRCX tokens and mode parameters" {
    const a = std.testing.allocator;
    var isup = try ISupport.init(a);
    defer isup.deinit();

    const msg = try Message.parse(":irc.example 005 ZigBot CASEMAPPING=ascii CHANTYPES=#& IRCX PREFIX=(qohv)~@%+ CHANMODES=eIbq,k,flj,CIMNPQSTcgnpstz MODES=5 WHOX MONITOR=100 BOT=B NETWORK=TestNet :are supported");
    try isup.apply005Params(msg.params());

    try std.testing.expectEqual(rfc1459.CaseMapping.ascii, isup.casemapping);
    try std.testing.expect(isup.ircx);
    try std.testing.expect(isup.whox);
    try std.testing.expectEqual(@as(u32, 100), isup.monitor_limit);
    try std.testing.expectEqual(@as(?u8, 'B'), isup.bot_mode_char);
    try std.testing.expectEqualStrings("TestNet", isup.network_name);
    try std.testing.expectEqual(@as(u16, 5), isup.modes_per_line);
    try std.testing.expectEqual(@as(?u8, 'q'), isup.modeForPrefixChar('~'));
    try std.testing.expect(isup.modeTakesParam('o', true));
    try std.testing.expect(isup.modeTakesParam('l', true));
    try std.testing.expect(!isup.modeTakesParam('l', false));
    try std.testing.expect(!isup.modeTakesParam('n', true));
}
