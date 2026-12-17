// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop NEAT_BOTNET (1029900+) protocol engine, ircu base64-int codec,
//! tandem/partyline routing, loop detection, STARTTLS, and Share forwarding
//! (`src/botnet.c`, `src/botmsg.c`, `src/botcmd.c`, `src/tandem.h` parity).

const std = @import("std");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const store = @import("../store/root.zig");
const script = @import("../script/root.zig");
const share_mod = @import("share.zig");

pub const NEAT_BOTNET_MIN: u32 = 1029900;
pub const ZIGDROP_NUMVER: u32 = 1100100;
pub const GLOBAL_CHANS: i32 = 100000;

/// Exact Eggdrop ircu base64-int alphabet (`src/botmsg.c:45`, `[]` for 62, 63).
const TO_BASE64: [64]u8 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789[]".*;

pub fn intToBase64(val_in: u32, buf: []u8) []const u8 {
    if (val_in == 0) {
        buf[0] = 'A';
        return buf[0..1];
    }
    var tmp: [12]u8 = undefined;
    var pos: usize = tmp.len;
    var v = val_in;
    while (v > 0 and pos > 0) {
        pos -= 1;
        tmp[pos] = TO_BASE64[v & 0x3F];
        v >>= 6;
    }
    const len = tmp.len - pos;
    @memcpy(buf[0..len], tmp[pos..]);
    return buf[0..len];
}

pub fn base64ToInt(s: []const u8) i32 {
    if (s.len == 0) return 0;
    var acc: u32 = 0;
    for (s) |c| {
        const digit: u32 = switch (c) {
            'A'...'Z' => c - 'A',
            'a'...'z' => (c - 'a') + 26,
            '0'...'9' => (c - '0') + 52,
            '[' => 62,
            ']' => 63,
            else => 0,
        };
        if (acc > (@as(u32, std.math.maxInt(i32)) >> 6)) return -1;
        acc = (acc << 6) | digit;
    }
    return @intCast(acc);
}

pub const TandBot = struct {
    bot: []u8,
    via: []u8,
    uplink: []u8,
    ver: u32 = ZIGDROP_NUMVER,
    share_flag: u8 = '-',
    ssl: bool = false,

    pub fn deinit(self: *TandBot, allocator: std.mem.Allocator) void {
        allocator.free(self.bot);
        allocator.free(self.via);
        allocator.free(self.uplink);
        self.* = undefined;
    }
};

pub const PartyMember = struct {
    nick: []u8,
    bot: []u8,
    sock: i32 = 0,
    chan: i32 = 0,
    from: []u8,
    flag: u8 = '-',
    away: ?[]u8 = null,
    idle_since: i64 = 0,

    pub fn deinit(self: *PartyMember, allocator: std.mem.Allocator) void {
        allocator.free(self.nick);
        allocator.free(self.bot);
        allocator.free(self.from);
        if (self.away) |a| allocator.free(a);
        self.* = undefined;
    }
};

pub const LinkState = enum {
    connecting,
    handshake,
    linked,
    closing,
};

pub const BotLink = struct {
    allocator: std.mem.Allocator,
    fd: std.posix.fd_t = -1,
    tls: ?net.tls_stream.TlsStream = null,
    use_tls: bool = false,
    is_outgoing: bool = false,
    state: LinkState = .handshake,

    bot_nick: []u8,
    expected_nick: []u8,
    ver: u32 = 0,
    bot_flags: u32 = 0,
    verified_auth: bool = false,
    share_peer: ?share_mod.SharePeer = null,

    line_buf: net.socket.LineBuffer,
    write_q: net.socket.WriteQueue,
    last_recv_ms: i64 = 0,
    last_ping_ms: i64 = 0,

    pub fn init(allocator: std.mem.Allocator, fd: std.posix.fd_t, expected_nick: []const u8, outgoing: bool, use_tls: bool) !BotLink {
        return .{
            .allocator = allocator,
            .fd = fd,
            .use_tls = use_tls,
            .is_outgoing = outgoing,
            .bot_nick = try allocator.dupe(u8, expected_nick),
            .expected_nick = try allocator.dupe(u8, expected_nick),
            .line_buf = net.socket.LineBuffer.init(allocator, share_mod.MAX_SHARE_FRAME + 256),
            .write_q = net.socket.WriteQueue.init(allocator, 256 * 1024),
        };
    }

    pub fn deinit(self: *BotLink) void {
        if (self.tls) |*t| {
            if (self.fd >= 0) t.closeNotify(self.fd) catch {};
            t.deinit();
        }
        if (self.fd >= 0) net.socket.closeFd(self.fd);
        self.allocator.free(self.bot_nick);
        self.allocator.free(self.expected_nick);
        if (self.share_peer) |*sp| sp.deinit();
        self.line_buf.deinit();
        self.write_q.deinit();
        self.* = undefined;
    }

    pub fn sendLine(self: *BotLink, line: []const u8) !void {
        const clean = std.mem.trimEnd(u8, line, "\r\n");
        try self.write_q.enqueue(clean);
        try self.write_q.enqueue("\n");
        _ = self.flushWrite() catch {};
    }

    pub fn flushWrite(self: *BotLink) !usize {
        if (self.fd < 0) return 0;
        if (self.tls) |*t| {
            if (!t.handshakeDone()) {
                _ = try t.stepHandshake(self.fd);
                return 0;
            }
            if (!self.write_q.isEmpty()) {
                const n = try t.writePlaintext(self.fd, self.write_q.buf.items);
                if (n > 0) {
                    const rem = self.write_q.buf.items.len - n;
                    if (rem > 0) std.mem.copyForwards(u8, self.write_q.buf.items[0..rem], self.write_q.buf.items[n..]);
                    self.write_q.buf.shrinkRetainingCapacity(rem);
                }
                return n;
            }
            return try t.flush(self.fd);
        }
        return try self.write_q.flush(self.fd);
    }
};

fn linkSendAdapter(ctx: ?*anyopaque, line: []const u8) anyerror!void {
    const link: *BotLink = @ptrCast(@alignCast(ctx.?));
    try link.sendLine(line);
}

pub const BotnetEngine = struct {
    allocator: std.mem.Allocator,
    bot: *script.egg_api.BotState,
    tls_ctx: ?*net.tls_stream.TlsContext = null,
    share: share_mod.ShareEngine,

    listener: ?net.socket.ListenerSocket = null,
    links: std.ArrayList(*BotLink) = .empty,
    tand_bots: std.ArrayList(TandBot) = .empty,
    party: std.ArrayList(PartyMember) = .empty,

    /// Optional callback for forwarding botnet chat/notices to local DCC partyline users.
    partyline_out_fn: ?*const fn (?*anyopaque, i32, []const u8) void = null,
    partyline_ctx: ?*anyopaque = null,

    pub fn init(allocator: std.mem.Allocator, bot: *script.egg_api.BotState, tls_ctx: ?*net.tls_stream.TlsContext) BotnetEngine {
        return .{
            .allocator = allocator,
            .bot = bot,
            .tls_ctx = tls_ctx,
            .share = share_mod.ShareEngine.init(allocator, bot),
        };
    }

    pub fn deinit(self: *BotnetEngine) void {
        if (self.listener) |*l| l.deinit();
        for (self.links.items) |l| {
            l.deinit();
            self.allocator.destroy(l);
        }
        self.links.deinit(self.allocator);
        for (self.tand_bots.items) |*tb| tb.deinit(self.allocator);
        self.tand_bots.deinit(self.allocator);
        for (self.party.items) |*pm| pm.deinit(self.allocator);
        self.party.deinit(self.allocator);
        self.share.deinit();
    }

    pub fn listenBots(self: *BotnetEngine, ip: core.cidr.IpAddr, port: u16) !u16 {
        if (self.listener) |*l| l.deinit();
        self.listener = try net.socket.ListenerSocket.bindAndListen(ip, port, 16);
        return self.listener.?.port;
    }

    pub fn connectBot(self: *BotnetEngine, peer_nick: []const u8, ip: core.cidr.IpAddr, port: u16, use_tls: bool) !*BotLink {
        const u = self.bot.users.getByHandle(peer_nick) orelse return error.UnknownBot;
        if (!u.isBot()) return error.NotABot;

        const conn = try net.socket.connectNonBlocking(ip, port, null);
        errdefer net.socket.closeFd(conn.fd);

        const link = try self.allocator.create(BotLink);
        errdefer self.allocator.destroy(link);
        link.* = try BotLink.init(self.allocator, conn.fd, u.handle, true, use_tls);
        errdefer link.deinit();
        link.bot_flags = u.bot_flags;
        link.state = if (conn.connected) .handshake else .connecting;

        if (use_tls) {
            const ctx = self.tls_ctx orelse return error.MissingTlsContext;
            link.tls = try net.tls_stream.TlsStream.initClient(self.allocator, ctx, .{ .server_name = u.handle });
        }
        try self.links.append(self.allocator, link);
        if (conn.connected) try self.beginOutgoingHandshake(link, u);
        return link;
    }

    fn beginOutgoingHandshake(self: *BotnetEngine, link: *BotLink, u: *const store.userdb.UserRec) !void {
        const mynick = self.bot.effectiveBotnetNick();
        const pw = u.pass orelse "";
        const hmsg = try std.fmt.allocPrint(self.allocator, "h {s} {d} {s}", .{ mynick, ZIGDROP_NUMVER, pw });
        defer self.allocator.free(hmsg);
        try link.sendLine(hmsg);
    }

    pub fn findLinkByNick(self: *const BotnetEngine, nick: []const u8) ?*BotLink {
        for (self.links.items) |l| {
            if (std.ascii.eqlIgnoreCase(l.bot_nick, nick)) return l;
        }
        return null;
    }

    pub fn inChain(self: *const BotnetEngine, nick: []const u8) bool {
        if (std.ascii.eqlIgnoreCase(nick, self.bot.effectiveBotnetNick())) return true;
        for (self.tand_bots.items) |*tb| {
            if (std.ascii.eqlIgnoreCase(tb.bot, nick)) return true;
        }
        return false;
    }

    fn addTandBot(self: *BotnetEngine, bot_name: []const u8, via: []const u8, uplink: []const u8, share_flag: u8, ver: u32, ssl: bool) !void {
        for (self.tand_bots.items) |*tb| {
            if (std.ascii.eqlIgnoreCase(tb.bot, bot_name)) {
                tb.share_flag = share_flag;
                tb.ver = ver;
                return;
            }
        }
        try self.tand_bots.append(self.allocator, .{
            .bot = try self.allocator.dupe(u8, bot_name),
            .via = try self.allocator.dupe(u8, via),
            .uplink = try self.allocator.dupe(u8, uplink),
            .ver = ver,
            .share_flag = share_flag,
            .ssl = ssl,
        });
    }

    fn removeSubtree(self: *BotnetEngine, via_bot: []const u8) void {
        var i: usize = 0;
        while (i < self.tand_bots.items.len) {
            if (std.ascii.eqlIgnoreCase(self.tand_bots.items[i].bot, via_bot) or
                std.ascii.eqlIgnoreCase(self.tand_bots.items[i].via, via_bot))
            {
                var rem = self.tand_bots.orderedRemove(i);
                rem.deinit(self.allocator);
            } else i += 1;
        }
        var pi: usize = 0;
        while (pi < self.party.items.len) {
            if (std.ascii.eqlIgnoreCase(self.party.items[pi].bot, via_bot)) {
                var rem = self.party.orderedRemove(pi);
                rem.deinit(self.allocator);
            } else pi += 1;
        }
    }

    pub fn sendTandBut(self: *BotnetEngine, exclude_link: ?*const BotLink, line: []const u8) !void {
        for (self.links.items) |l| {
            if (exclude_link != null and l == exclude_link.?) continue;
            if (l.state != .linked) continue;
            if ((l.bot_flags & core.flags.BOT_ISOLATE) != 0) continue;
            l.sendLine(line) catch {};
        }
    }

    pub fn sendZapf(self: *BotnetEngine, tobot: []const u8, cmd: []const u8, args: []const u8) !void {
        const mynick = self.bot.effectiveBotnetNick();
        const line = try std.fmt.allocPrint(self.allocator, "z {s} {s} {s} {s}", .{ mynick, tobot, cmd, args });
        defer self.allocator.free(line);
        for (self.links.items) |l| {
            if (l.state == .linked and std.ascii.eqlIgnoreCase(l.bot_nick, tobot)) {
                try l.sendLine(line);
                return;
            }
        }
        // Route via tand_bots `via` link.
        for (self.tand_bots.items) |*tb| {
            if (std.ascii.eqlIgnoreCase(tb.bot, tobot)) {
                if (self.findLinkByNick(tb.via)) |l| {
                    try l.sendLine(line);
                    return;
                }
            }
        }
    }

    pub fn sendZapfBroad(self: *BotnetEngine, exclude: ?*const BotLink, cmd: []const u8, args: []const u8) !void {
        const mynick = self.bot.effectiveBotnetNick();
        const line = try std.fmt.allocPrint(self.allocator, "zb {s} {s} {s}", .{ mynick, cmd, args });
        defer self.allocator.free(line);
        try self.sendTandBut(exclude, line);
    }

    pub fn sendBotnetChat(self: *BotnetEngine, chan: i32, from_nick: []const u8, text: []const u8) !void {
        var b64_buf: [16]u8 = undefined;
        const ch_s = intToBase64(@bitCast(chan), &b64_buf);
        const line = try std.fmt.allocPrint(self.allocator, "c {s}@{s} {s} {s}", .{
            from_nick, self.bot.effectiveBotnetNick(), ch_s, text,
        });
        defer self.allocator.free(line);
        try self.sendTandBut(null, line);
    }

    pub fn formatBotTreeAlloc(self: *const BotnetEngine, allocator: std.mem.Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.print(allocator, "{s} (v{d})\n", .{ self.bot.effectiveBotnetNick(), ZIGDROP_NUMVER });
        for (self.tand_bots.items) |*tb| {
            try out.print(allocator, "  |- {c}{s} (via {s}, v{d})\n", .{ tb.share_flag, tb.bot, tb.via, tb.ver });
        }
        return out.toOwnedSlice(allocator);
    }

    fn shareChar(bot_flags: u32) u8 {
        if ((bot_flags & core.flags.BOT_SHARE) == 0) return '-';
        return if ((bot_flags & core.flags.BOT_AGGRESSIVE) != 0) '+' else '?';
    }

    fn acceptIncoming(self: *BotnetEngine) !void {
        const l = &(self.listener orelse return);
        while (true) {
            const acc = (try l.accept()) orelse break;
            errdefer net.socket.closeFd(acc.fd);

            const link = try self.allocator.create(BotLink);
            errdefer self.allocator.destroy(link);
            link.* = try BotLink.init(self.allocator, acc.fd, "", false, false);
            errdefer link.deinit();
            try self.links.append(self.allocator, link);
        }
    }

    fn handleLinkLine(self: *BotnetEngine, link: *BotLink, raw_line: []const u8, now_ms: i64) !void {
        var rest = core.misc.rmSpace(raw_line);
        if (rest.len == 0) return;
        link.last_recv_ms = now_ms;

        const cmd = core.misc.newSplit(&rest);
        const par = core.misc.rmSpace(rest);
        const mynick = self.bot.effectiveBotnetNick();

        if (std.mem.eql(u8, cmd, "h")) {
            // `h <peer_bot> <ver> [password]`
            var p2 = par;
            const peer = core.misc.newSplit(&p2);
            const ver_s = core.misc.newSplit(&p2);
            const pw = core.misc.rmSpace(p2);

            const u = self.bot.users.getByHandle(peer) orelse {
                try link.sendLine("e Unknown bot");
                link.state = .closing;
                return;
            };
            if (!u.isBot() or (u.bot_flags & core.flags.BOT_REJECT) != 0) {
                try link.sendLine("r Rejecting link");
                link.state = .closing;
                return;
            }
            if ((u.pass != null or u.pass2 != null) and !self.bot.users.verifyPassword(u, pw, .{})) {
                try link.sendLine("e Bad password");
                link.state = .closing;
                return;
            }
            if (self.inChain(u.handle)) {
                try link.sendLine("e Loop detected");
                link.state = .closing;
                return;
            }

            const new_nick = try self.allocator.dupe(u8, u.handle);
            self.allocator.free(link.bot_nick);
            link.bot_nick = new_nick;
            link.ver = std.fmt.parseUnsigned(u32, ver_s, 10) catch NEAT_BOTNET_MIN;
            link.bot_flags = u.bot_flags;
            link.verified_auth = true;
            link.share_peer = try share_mod.SharePeer.init(self.allocator, u.handle, u.bot_flags);

            // Accept link: reply `tb <mynick>`, introduce existing topology, send `el`, promote to `.linked`.
            const tb_line = try std.fmt.allocPrint(self.allocator, "tb {s}", .{mynick});
            defer self.allocator.free(tb_line);
            try link.sendLine(tb_line);

            var vbuf: [16]u8 = undefined;
            const my_v64 = intToBase64(ZIGDROP_NUMVER, &vbuf);
            const n_me = try std.fmt.allocPrint(self.allocator, "n {s} {s} {c}{s}", .{
                mynick, mynick, shareChar(u.bot_flags), my_v64,
            });
            defer self.allocator.free(n_me);
            try link.sendLine(n_me);
            try link.sendLine("el");

            link.state = .linked;
            try self.addTandBot(u.handle, u.handle, mynick, shareChar(u.bot_flags), link.ver, link.use_tls);

            const fr = core.flags.FlagRecord{};
            _ = self.bot.binds.trigger("link", u.handle, &fr, .{}, &.{ u.handle, mynick });

            // Begin userfile sharing if enabled.
            if (link.share_peer) |*sp| {
                try self.share.startShare(sp, linkSendAdapter, link);
            }
        } else if (std.mem.eql(u8, cmd, "tb")) {
            if (!std.ascii.eqlIgnoreCase(par, link.expected_nick) and link.expected_nick.len > 0) {
                try link.sendLine("bye Imposter");
                link.state = .closing;
                return;
            }
            link.verified_auth = true;
            if (link.share_peer == null) {
                link.share_peer = try share_mod.SharePeer.init(self.allocator, link.bot_nick, link.bot_flags);
            }
        } else if (std.mem.eql(u8, cmd, "el")) {
            if (!link.verified_auth) return;
            link.state = .linked;
            try self.addTandBot(link.bot_nick, link.bot_nick, mynick, shareChar(link.bot_flags), link.ver, link.use_tls);
            const fr = core.flags.FlagRecord{};
            _ = self.bot.binds.trigger("link", link.bot_nick, &fr, .{}, &.{ link.bot_nick, mynick });
            if (link.share_peer) |*sp| {
                try self.share.startShare(sp, linkSendAdapter, link);
            }
        } else if (std.mem.eql(u8, cmd, "n")) {
            var p2 = par;
            const newbot = core.misc.newSplit(&p2);
            const next = core.misc.newSplit(&p2);
            const flags_ver = core.misc.newSplit(&p2);
            if (newbot.len == 0 or next.len == 0) return;
            if (self.inChain(newbot)) {
                if (!std.ascii.eqlIgnoreCase(newbot, link.bot_nick)) {
                    const eline = try std.fmt.allocPrint(self.allocator, "e Loop ({s})", .{newbot});
                    defer self.allocator.free(eline);
                    try link.sendLine(eline);
                    link.state = .closing;
                }
                return;
            }
            const sf: u8 = if (flags_ver.len > 0) flags_ver[0] else '-';
            const v: u32 = if (flags_ver.len > 1) @intCast(@max(base64ToInt(flags_ver[1..]), 0)) else NEAT_BOTNET_MIN;
            try self.addTandBot(newbot, link.bot_nick, next, sf, v, false);
            try self.sendTandBut(link, raw_line);
            const fr = core.flags.FlagRecord{};
            _ = self.bot.binds.trigger("link", newbot, &fr, .{}, &.{ newbot, next });
        } else if (std.mem.eql(u8, cmd, "un")) {
            var p2 = par;
            const gone = core.misc.newSplit(&p2);
            self.removeSubtree(gone);
            try self.sendTandBut(link, raw_line);
            const fr = core.flags.FlagRecord{};
            _ = self.bot.binds.trigger("disc", gone, &fr, .{}, &.{gone});
        } else if (std.mem.eql(u8, cmd, "pi")) {
            try link.sendLine("po");
        } else if (std.mem.eql(u8, cmd, "po")) {
            link.last_recv_ms = now_ms;
        } else if (std.mem.eql(u8, cmd, "c")) {
            var p2 = par;
            const from = core.misc.newSplit(&p2);
            const ch64 = core.misc.newSplit(&p2);
            const msg = core.misc.rmSpace(p2);
            const ch = base64ToInt(ch64);
            try self.sendTandBut(link, raw_line);
            if (self.partyline_out_fn) |pf| {
                const formatted = try std.fmt.allocPrint(self.allocator, "<{s}> {s}", .{ from, msg });
                defer self.allocator.free(formatted);
                pf(self.partyline_ctx, ch, formatted);
            }
            const fr = core.flags.FlagRecord{};
            _ = self.bot.binds.trigger("chat", msg, &fr, .{}, &.{ from, ch64, msg });
        } else if (std.mem.eql(u8, cmd, "z") or std.mem.eql(u8, cmd, "zb")) {
            var p2 = par;
            const frombot = core.misc.newSplit(&p2);
            const tobot_or_cmd = core.misc.newSplit(&p2);
            if (std.mem.eql(u8, cmd, "z")) {
                const zcmd = core.misc.newSplit(&p2);
                const zargs = core.misc.rmSpace(p2);
                if (std.ascii.eqlIgnoreCase(tobot_or_cmd, mynick)) {
                    const fr = core.flags.FlagRecord{};
                    _ = self.bot.binds.trigger("bot", zcmd, &fr, .{}, &.{ frombot, zcmd, zargs });
                } else {
                    try self.sendZapf(tobot_or_cmd, zcmd, zargs);
                }
            } else {
                const zargs = core.misc.rmSpace(p2);
                const fr = core.flags.FlagRecord{};
                _ = self.bot.binds.trigger("bot", tobot_or_cmd, &fr, .{}, &.{ frombot, tobot_or_cmd, zargs });
                try self.sendTandBut(link, raw_line);
            }
        } else if (std.mem.eql(u8, cmd, "j")) {
            var p2 = par;
            const pbot = core.misc.newSplit(&p2);
            const pnick = core.misc.newSplit(&p2);
            const ch64 = core.misc.newSplit(&p2);
            const flag_s = core.misc.newSplit(&p2);
            const sock64 = core.misc.newSplit(&p2);
            const from_s = core.misc.rmSpace(p2);
            try self.party.append(self.allocator, .{
                .nick = try self.allocator.dupe(u8, pnick),
                .bot = try self.allocator.dupe(u8, pbot),
                .chan = base64ToInt(ch64),
                .sock = base64ToInt(sock64),
                .from = try self.allocator.dupe(u8, from_s),
                .flag = if (flag_s.len > 0) flag_s[0] else '-',
            });
            try self.sendTandBut(link, raw_line);
            const fr = core.flags.FlagRecord{};
            _ = self.bot.binds.trigger("chjn", pnick, &fr, .{}, &.{ pbot, pnick, ch64, flag_s, sock64, from_s });
        } else if (std.mem.eql(u8, cmd, "pt")) {
            var p2 = par;
            const pbot = core.misc.newSplit(&p2);
            const pnick = core.misc.newSplit(&p2);
            const sock64 = core.misc.newSplit(&p2);
            const ch64 = core.misc.newSplit(&p2);
            const target_sock = base64ToInt(sock64);
            var pi: usize = 0;
            while (pi < self.party.items.len) {
                if (std.ascii.eqlIgnoreCase(self.party.items[pi].bot, pbot) and self.party.items[pi].sock == target_sock) {
                    var rem = self.party.orderedRemove(pi);
                    rem.deinit(self.allocator);
                } else pi += 1;
            }
            try self.sendTandBut(link, raw_line);
            const fr = core.flags.FlagRecord{};
            _ = self.bot.binds.trigger("chpt", pnick, &fr, .{}, &.{ pbot, pnick, sock64, ch64 });
        } else if (std.mem.eql(u8, cmd, "s")) {
            if (link.share_peer) |*sp| {
                try self.share.handleShareCommand(sp, par, linkSendAdapter, link);
            }
        } else if (std.mem.eql(u8, cmd, "bye") or std.mem.eql(u8, cmd, "e")) {
            link.state = .closing;
        }
    }

    pub fn step(self: *BotnetEngine, now_ms: i64) !void {
        try self.acceptIncoming();

        var rbuf: [4096]u8 = undefined;
        var i: usize = 0;
        while (i < self.links.items.len) {
            const link = self.links.items[i];

            if (link.state == .connecting) {
                net.socket.checkConnectComplete(link.fd) catch {
                    link.state = .closing;
                };
                if (link.state == .connecting) {
                    link.state = .handshake;
                    if (self.bot.users.getByHandle(link.expected_nick)) |u| {
                        try self.beginOutgoingHandshake(link, u);
                    }
                }
            }

            if (link.state == .closing) {
                self.removeSubtree(link.bot_nick);
                const fr = core.flags.FlagRecord{};
                _ = self.bot.binds.trigger("disc", link.bot_nick, &fr, .{}, &.{link.bot_nick});
                _ = self.links.orderedRemove(i);
                link.deinit();
                self.allocator.destroy(link);
                continue;
            }

            if (link.tls) |*t| {
                if (!t.handshakeDone()) {
                    const st = t.stepHandshake(link.fd) catch {
                        link.state = .closing;
                        continue;
                    };
                    if (st != .established) {
                        i += 1;
                        continue;
                    }
                }
            }

            _ = link.flushWrite() catch {
                link.state = .closing;
                continue;
            };

            while (true) {
                var got_n: usize = 0;
                var hit_eof = false;
                if (link.tls) |*t| {
                    switch (t.readPlaintext(link.fd, &rbuf) catch {
                        hit_eof = true;
                        break;
                    }) {
                        .data => |n| got_n = n,
                        .would_block => break,
                        .eof => hit_eof = true,
                    }
                } else {
                    if (net.socket.readNonBlocking(link.fd, &rbuf) catch {
                        hit_eof = true;
                        break;
                    }) |n| {
                        if (n == 0) hit_eof = true else got_n = n;
                    } else break;
                }
                if (hit_eof) {
                    link.state = .closing;
                    break;
                }
                if (got_n > 0) {
                    self.bot.traffic.recordIn(.botnet, got_n);
                    try link.line_buf.push(rbuf[0..got_n]);
                }
                if (got_n < rbuf.len and link.tls == null) break;
            }

            while (link.line_buf.nextLine() catch null) |line| {
                defer self.allocator.free(line);
                try self.handleLinkLine(link, line, now_ms);
                if (link.state == .closing) break;
            }
            _ = link.flushWrite() catch {};
            i += 1;
        }
    }
};
