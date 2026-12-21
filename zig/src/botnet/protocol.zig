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
    tls_pending: bool = false,
    tls_bind_fired: bool = false,
    is_outgoing: bool = false,
    proxy_pending: bool = false,
    proxy_kind: net.socket.ProxyKind = .socks5,
    proxy_dest_ip: ?core.cidr.IpAddr = null,
    proxy_dest_port: u16 = 0,
    state: LinkState = .handshake,

    bot_nick: []u8,
    expected_nick: []u8,
    ver: u32 = 0,
    bot_flags: u32 = 0,
    verified_auth: bool = false,
    share_peer: ?share_mod.SharePeer = null,

    line_buf: net.socket.LineBuffer,
    write_q: net.socket.WriteQueue,
    connect_started_ms: i64 = 0,
    handshake_started_ms: i64 = 0,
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
        if (!self.tls_pending) {
            _ = self.flushWrite() catch {};
        }
    }

    pub fn flushWrite(self: *BotLink) !usize {
        if (self.fd < 0) return 0;
        if (self.tls_pending) return 0;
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
    worker_pool: ?*net.worker_pool.WorkerPool = null,
    shutting_down: bool = false,
    dns_req_seq: u64 = 0,
    pending_links: std.ArrayList(*PendingBotLink) = .empty,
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
        if (self.bot.hooks.botnet_ctx == @as(?*anyopaque, self) and self.bot.hooks.botnet_call_fn == botnetScriptCallBridge) {
            self.bot.hooks.botnet_call_fn = null;
            self.bot.hooks.botnet_chat_fn = null;
            self.bot.hooks.share_delta_fn = null;
            self.bot.hooks.botnet_ctx = null;
        }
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
        for (self.pending_links.items) |pl| {
            self.allocator.free(pl.bot_nick);
            self.allocator.destroy(pl);
        }
        self.pending_links.deinit(self.allocator);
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

        const proxy_spec = net.socket.parseFirewallSpec(self.bot.config.network.firewall);
        const tcp_ip = if (proxy_spec) |ps|
            ((if (self.worker_pool) |wp| wp.lookupCachedOrLiteral(ps.host) else null) orelse
                try net.dns.resolveHostSync(self.allocator, ps.host, self.bot.config.network.prefer_ipv6))
        else
            ip;
        const tcp_port = if (proxy_spec) |ps| ps.port else port;

        const local_ip = net.socket.selectLocalBind(tcp_ip, self.bot.config.network.vhost4, self.bot.config.network.vhost6);
        const conn = try net.socket.connectNonBlocking(tcp_ip, tcp_port, local_ip);
        errdefer net.socket.closeFd(conn.fd);

        const link = try self.allocator.create(BotLink);
        errdefer self.allocator.destroy(link);
        link.* = try BotLink.init(self.allocator, conn.fd, u.handle, true, use_tls);
        errdefer link.deinit();
        link.bot_flags = u.bot_flags;
        link.state = if (conn.connected) .handshake else .connecting;
        const ts_now = @import("../substrate/platform.zig").realtimeMillis();
        if (link.state == .connecting) link.connect_started_ms = ts_now else link.handshake_started_ms = ts_now;
        if (proxy_spec) |ps| {
            link.proxy_kind = ps.kind;
            link.proxy_dest_ip = ip;
            link.proxy_dest_port = port;
            link.proxy_pending = !conn.connected;
            if (conn.connected) {
                var dbuf: [64]u8 = undefined;
                const dstr = ip.format(&dbuf) catch "0.0.0.0";
                try net.socket.negotiateProxySync(link.fd, ps.kind, dstr, ip, port, 5000);
            }
        }

        if (use_tls) {
            const ctx = self.tls_ctx orelse return error.MissingTlsContext;
            link.tls = try net.tls_stream.TlsStream.initClient(self.allocator, ctx, .{
                .server_name = u.handle,
                .verify_mode = if ((self.bot.config.ssl.verify_bots & 1) != 0) .verify_peer else .none,
                .verify_flags = @truncate(self.bot.config.ssl.verify_bots),
            });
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

    const PendingBotLink = struct {
        eng: *BotnetEngine,
        req_id: u64,
        bot_nick: []u8,
        port: u16,
        use_tls: bool,
    };

    fn onBotDnsResolved(raw: ?*anyopaque, req_id: u64, _: []const u8, addr_opt: ?core.cidr.IpAddr) void {
        const pl: *PendingBotLink = @ptrCast(@alignCast(raw.?));
        const self = pl.eng;
        // Remove from pending_links
        for (self.pending_links.items, 0..) |item, idx| {
            if (item == pl) {
                _ = self.pending_links.orderedRemove(idx);
                break;
            }
        }
        defer {
            self.allocator.free(pl.bot_nick);
            self.allocator.destroy(pl);
        }
        if (self.shutting_down or pl.req_id != req_id) return;
        const ip = addr_opt orelse return;
        _ = self.connectBot(pl.bot_nick, ip, pl.port, pl.use_tls) catch {};
    }

    pub fn linkBotByHandle(self: *BotnetEngine, bot_nick: []const u8) !void {
        const u = self.bot.users.getByHandle(bot_nick) orelse return error.UnknownBot;
        if (!u.isBot()) return error.NotABot;
        const ba = u.botaddr orelse return error.NoBotAddress;
        const port: u16 = if (ba.relay_port > 0) ba.relay_port else ba.telnet_port;
        if (port == 0) return error.NoBotAddress;
        if (self.worker_pool) |wp| {
            if (wp.lookupCachedOrLiteral(ba.address)) |ip| {
                _ = try self.connectBot(u.handle, ip, port, ba.ssl_bot);
                return;
            }
            self.dns_req_seq +%= 1;
            const pl = try self.allocator.create(PendingBotLink);
            errdefer self.allocator.destroy(pl);
            pl.* = .{
                .eng = self,
                .req_id = self.dns_req_seq,
                .bot_nick = try self.allocator.dupe(u8, u.handle),
                .port = port,
                .use_tls = ba.ssl_bot,
            };
            errdefer self.allocator.free(pl.bot_nick);
            try self.pending_links.append(self.allocator, pl);
            _ = wp.resolveHostAsync(ba.address, self.bot.config.network.prefer_ipv6, pl.req_id, onBotDnsResolved, pl) catch |err| {
                if (self.pending_links.items.len > 0 and self.pending_links.items[self.pending_links.items.len - 1] == pl) {
                    _ = self.pending_links.pop();
                }
                self.allocator.free(pl.bot_nick);
                self.allocator.destroy(pl);
                return err;
            };
            return;
        }
        const ip = try net.dns.resolveHostSync(self.allocator, ba.address, self.bot.config.network.prefer_ipv6);
        _ = try self.connectBot(u.handle, ip, port, ba.ssl_bot);
    }

    pub fn unlinkBot(self: *BotnetEngine, bot_nick: []const u8, reason: []const u8) bool {
        if (self.findLinkByNick(bot_nick)) |link| {
            const msg = std.fmt.allocPrint(self.allocator, "bye {s}", .{reason}) catch "bye unlinked";
            defer if (!std.mem.eql(u8, msg, "bye unlinked")) self.allocator.free(msg);
            link.sendLine(msg) catch {};
            link.state = .closing;
            return true;
        }
        return false;
    }

    pub fn installBotnetHook(self: *BotnetEngine) void {
        self.bot.hooks.botnet_ctx = self;
        self.bot.hooks.botnet_call_fn = botnetScriptCallBridge;
        self.bot.hooks.botnet_chat_fn = botnetChatBridge;
        self.bot.hooks.share_delta_fn = shareDeltaBridge;
    }

    fn shareDeltaBridge(ctx: ?*anyopaque, delta_line: []const u8) void {
        const self: *BotnetEngine = @ptrCast(@alignCast(ctx.?));
        const trimmed = core.misc.rmSpace(delta_line);
        if (trimmed.len == 0) return;
        const msg = if (std.mem.startsWith(u8, trimmed, "s "))
            self.allocator.dupe(u8, trimmed) catch return
        else
            std.fmt.allocPrint(self.allocator, "s {s}", .{trimmed}) catch return;
        defer self.allocator.free(msg);

        for (self.links.items) |l| {
            if (l.state != .linked) continue;
            if (l.share_peer) |sp| {
                if (share_mod.ShareEngine.canShareWith(sp.bot_flags) and sp.state == .synced) {
                    l.sendLine(msg) catch {};
                }
            }
        }
        self.share.queueDeltaToActiveResyncs(msg);
    }

    pub fn startTls(self: *BotnetEngine, link: *BotLink) !void {
        _ = self;
        if (link.tls != null or link.tls_pending) return;
        _ = link.flushWrite() catch {};
        try link.sendLine("tls");
        link.tls_pending = true;
    }

    fn botnetChatBridge(ctx: ?*anyopaque, chan: i32, from_nick: []const u8, text: []const u8) void {
        const self: *BotnetEngine = @ptrCast(@alignCast(ctx.?));
        self.sendBotnetChat(chan, from_nick, text) catch {};
    }

    fn botnetScriptCallBridge(
        ctx: ?*anyopaque,
        allocator: std.mem.Allocator,
        name: []const u8,
        args: []const script.egg_api.EggValue,
    ) anyerror!script.egg_api.EggValue {
        const self: *BotnetEngine = @ptrCast(@alignCast(ctx.?));
        const EV = script.egg_api.EggValue;

        if (std.mem.eql(u8, name, "bots")) {
            var items = try allocator.alloc(EV, self.tand_bots.items.len);
            for (self.tand_bots.items, 0..) |tb, i| {
                items[i] = try EV.cloneStr(allocator, tb.bot);
            }
            return .{ .list = items };
        } else if (std.mem.eql(u8, name, "botlist")) {
            var items = try allocator.alloc(EV, self.tand_bots.items.len);
            for (self.tand_bots.items, 0..) |tb, i| {
                var sub = try allocator.alloc(EV, 4);
                sub[0] = try EV.cloneStr(allocator, tb.bot);
                sub[1] = try EV.cloneStr(allocator, tb.uplink);
                var vbuf: [16]u8 = undefined;
                const vs = std.fmt.bufPrint(&vbuf, "{d}", .{tb.ver}) catch "0";
                sub[2] = try EV.cloneStr(allocator, vs);
                const sf = [_]u8{tb.share_flag};
                sub[3] = try EV.cloneStr(allocator, &sf);
                items[i] = .{ .list = sub };
            }
            return .{ .list = items };
        } else if (std.mem.eql(u8, name, "islinked")) {
            if (args.len == 0) return .{ .boolean = false };
            const target = try args[0].toStringAlloc(allocator);
            defer allocator.free(target);
            return .{ .boolean = self.inChain(target) and !std.ascii.eqlIgnoreCase(target, self.bot.effectiveBotnetNick()) };
        } else if (std.mem.eql(u8, name, "putbot")) {
            if (args.len < 2) return .none;
            const tobot = try args[0].toStringAlloc(allocator);
            defer allocator.free(tobot);
            const msg = try args[1].toStringAlloc(allocator);
            defer allocator.free(msg);
            var rest: []const u8 = msg;
            const subcmd = core.misc.newSplit(&rest);
            try self.sendZapf(tobot, subcmd, core.misc.rmSpace(rest));
            return .none;
        } else if (std.mem.eql(u8, name, "putallbots")) {
            if (args.len == 0) return .none;
            const msg = try args[0].toStringAlloc(allocator);
            defer allocator.free(msg);
            var rest: []const u8 = msg;
            const subcmd = core.misc.newSplit(&rest);
            try self.sendZapfBroad(null, subcmd, core.misc.rmSpace(rest));
            return .none;
        } else if (std.mem.eql(u8, name, "link")) {
            if (args.len == 0) return .{ .boolean = false };
            const target = try args[0].toStringAlloc(allocator);
            defer allocator.free(target);
            self.linkBotByHandle(target) catch return .{ .boolean = false };
            return .{ .boolean = true };
        } else if (std.mem.eql(u8, name, "unlink")) {
            if (args.len == 0) return .{ .boolean = false };
            const target = try args[0].toStringAlloc(allocator);
            defer allocator.free(target);
            const reason: []u8 = if (args.len > 1 and args[1] != .none) try args[1].toStringAlloc(allocator) else try allocator.dupe(u8, "unlinked");
            defer allocator.free(reason);
            return .{ .boolean = self.unlinkBot(target, reason) };
        } else if (std.mem.eql(u8, name, "bottree")) {
            const tree = try self.formatBotTreeAlloc(allocator);
            return .{ .string = tree };
        } else if (std.mem.eql(u8, name, "remote_party")) {
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            for (self.party.items, 0..) |pm, idx| {
                if (idx > 0) try out.append(allocator, ' ');
                try out.print(allocator, "{s}@{s}({d})", .{ pm.nick, pm.bot, pm.chan });
            }
            return .{ .string = try out.toOwnedSlice(allocator) };
        } else if (std.mem.eql(u8, name, "trace")) {
            if (args.len == 0) return try EV.cloneStr(allocator, "");
            const target = try args[0].toStringAlloc(allocator);
            defer allocator.free(target);
            const mynick = self.bot.effectiveBotnetNick();
            if (std.ascii.eqlIgnoreCase(target, mynick)) {
                return try EV.cloneStr(allocator, mynick);
            }
            // Build reverse hop chain from target -> uplink -> ... -> mynick
            var hops: std.ArrayList([]const u8) = .empty;
            defer hops.deinit(allocator);
            var cur: []const u8 = target;
            const found_direct = self.findLinkByNick(target) != null;
            if (!self.inChain(target) and !found_direct) {
                return try EV.cloneStr(allocator, "");
            }
            try hops.append(allocator, cur);
            var depth: usize = 0;
            while (depth < 32) : (depth += 1) {
                if (std.ascii.eqlIgnoreCase(cur, mynick)) break;
                var next_hop: ?[]const u8 = null;
                for (self.tand_bots.items) |*tb| {
                    if (std.ascii.eqlIgnoreCase(tb.bot, cur)) {
                        next_hop = if (tb.uplink.len > 0) tb.uplink else tb.via;
                        break;
                    }
                }
                if (next_hop) |nh| {
                    if (std.ascii.eqlIgnoreCase(nh, mynick) or std.ascii.eqlIgnoreCase(nh, cur)) {
                        try hops.append(allocator, mynick);
                        break;
                    }
                    try hops.append(allocator, nh);
                    cur = nh;
                } else {
                    if (found_direct) try hops.append(allocator, mynick);
                    break;
                }
            }
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            var idx_rev: usize = hops.items.len;
            while (idx_rev > 0) {
                idx_rev -= 1;
                if (out.items.len > 0) try out.appendSlice(allocator, " -> ");
                try out.appendSlice(allocator, hops.items[idx_rev]);
            }
            return .{ .string = try out.toOwnedSlice(allocator) };
        } else if (std.mem.eql(u8, name, "sendnote")) {
            if (args.len < 4) return .{ .boolean = false };
            const from_nick = try args[0].toStringAlloc(allocator);
            defer allocator.free(from_nick);
            const to_nick = try args[1].toStringAlloc(allocator);
            defer allocator.free(to_nick);
            const to_bot = try args[2].toStringAlloc(allocator);
            defer allocator.free(to_bot);
            const msg = try args[3].toStringAlloc(allocator);
            defer allocator.free(msg);
            const line = try std.fmt.allocPrint(allocator, "nt {s}@{s} {s}@{s} {s}", .{
                from_nick, self.bot.effectiveBotnetNick(), to_nick, to_bot, msg,
            });
            defer allocator.free(line);
            if (self.findLinkByNick(to_bot)) |l| {
                l.sendLine(line) catch return .{ .boolean = false };
                return .{ .boolean = true };
            }
            for (self.tand_bots.items) |*tb| {
                if (std.ascii.eqlIgnoreCase(tb.bot, to_bot)) {
                    if (self.findLinkByNick(tb.via)) |l| {
                        l.sendLine(line) catch return .{ .boolean = false };
                        return .{ .boolean = true };
                    }
                }
            }
            return .{ .boolean = false };
        } else if (std.mem.eql(u8, name, "shareout")) {
            if (args.len == 0) return .none;
            const raw_line = try args[0].toStringAlloc(allocator);
            defer allocator.free(raw_line);
            shareDeltaBridge(self, raw_line);
            return .none;
        }
        return .none;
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
        } else if (std.mem.eql(u8, cmd, "tls")) {
            if (self.tls_ctx) |tctx| {
                if (link.tls == null) {
                    try link.sendLine("tls_ok");
                    while (!link.write_q.isEmpty()) {
                        const nw = link.write_q.flush(link.fd) catch break;
                        if (nw == 0) break;
                    }
                    link.tls = try net.tls_stream.TlsStream.initServer(self.allocator, tctx, .{
                        .request_client_cert = ((self.bot.config.ssl.verify_bots & 1) != 0),
                        .verify_flags = @truncate(self.bot.config.ssl.verify_bots),
                    });
                    link.use_tls = true;
                    return;
                }
            }
            try link.sendLine("tls_no");
        } else if (std.mem.eql(u8, cmd, "tls_ok")) {
            link.tls_pending = false;
            if (self.tls_ctx) |tctx| {
                if (link.tls == null) {
                    const sni = if (link.expected_nick.len > 0) link.expected_nick else link.bot_nick;
                    link.tls = try net.tls_stream.TlsStream.initClient(self.allocator, tctx, .{
                        .server_name = sni,
                        .verify_mode = if ((self.bot.config.ssl.verify_bots & 1) != 0) .verify_peer else .none,
                        .verify_flags = @truncate(self.bot.config.ssl.verify_bots),
                    });
                    link.use_tls = true;
                }
            }
        } else if (std.mem.eql(u8, cmd, "tls_no")) {
            link.tls_pending = false;
            _ = link.flushWrite() catch {};
        } else if (std.mem.eql(u8, cmd, "a")) {
            var p2 = par;
            const from = core.misc.newSplit(&p2);
            const ch64 = core.misc.newSplit(&p2);
            const text = core.misc.rmSpace(p2);
            const ch = base64ToInt(ch64);
            try self.sendTandBut(link, raw_line);
            if (self.partyline_out_fn) |pf| {
                const formatted = try std.fmt.allocPrint(self.allocator, "* {s} {s}", .{ from, text });
                defer self.allocator.free(formatted);
                pf(self.partyline_ctx, ch, formatted);
            }
            const fr = core.flags.FlagRecord{};
            _ = self.bot.binds.trigger("act", text, &fr, .{}, &.{ from, ch64, text });
        } else if (std.mem.eql(u8, cmd, "aw")) {
            var p2 = par;
            const pbot = core.misc.newSplit(&p2);
            const sock64 = core.misc.newSplit(&p2);
            const reason = core.misc.rmSpace(p2);
            const target_sock = base64ToInt(sock64);
            for (self.party.items) |*pm| {
                if (std.ascii.eqlIgnoreCase(pm.bot, pbot) and pm.sock == target_sock) {
                    if (pm.away) |old| self.allocator.free(old);
                    pm.away = if (reason.len > 0) try self.allocator.dupe(u8, reason) else null;
                    break;
                }
            }
            try self.sendTandBut(link, raw_line);
            const fr = core.flags.FlagRecord{};
            _ = self.bot.binds.trigger("away", pbot, &fr, .{}, &.{ pbot, sock64, reason });
        } else if (std.mem.eql(u8, cmd, "bcst")) {
            var p2 = par;
            const from_bot = core.misc.newSplit(&p2);
            const text = core.misc.rmSpace(p2);
            try self.sendTandBut(link, raw_line);
            if (self.partyline_out_fn) |pf| {
                const formatted = try std.fmt.allocPrint(self.allocator, "*** ({s}) {s}", .{ from_bot, text });
                defer self.allocator.free(formatted);
                pf(self.partyline_ctx, 0, formatted);
            }
            const fr = core.flags.FlagRecord{};
            _ = self.bot.binds.trigger("bcst", from_bot, &fr, .{}, &.{ from_bot, text });
        } else if (std.mem.eql(u8, cmd, "b")) {
            const rb = self.bot.config.behaviour.remote_boots;
            if (rb == 0) return;
            if (rb == 1 and (link.bot_flags & core.flags.BOT_SHARE) == 0) return;
            var p2 = par;
            const from_who = core.misc.newSplit(&p2);
            const target_who = core.misc.newSplit(&p2);
            const reason = core.misc.rmSpace(p2);
            var t_nick = target_who;
            var t_bot = mynick;
            if (std.mem.indexOfScalar(u8, target_who, '@')) |at_idx| {
                t_nick = target_who[0..at_idx];
                t_bot = target_who[at_idx + 1 ..];
            }
            if (std.ascii.eqlIgnoreCase(t_bot, mynick)) {
                var pi: usize = 0;
                while (pi < self.party.items.len) {
                    if (std.ascii.eqlIgnoreCase(self.party.items[pi].bot, mynick) and
                        std.ascii.eqlIgnoreCase(self.party.items[pi].nick, t_nick))
                    {
                        var sock_buf: [16]u8 = undefined;
                        var ch_buf: [16]u8 = undefined;
                        const s64 = intToBase64(@bitCast(self.party.items[pi].sock), &sock_buf);
                        const c64 = intToBase64(@bitCast(self.party.items[pi].chan), &ch_buf);
                        const pt_line = try std.fmt.allocPrint(self.allocator, "pt {s} {s} {s} {s}", .{ mynick, t_nick, s64, c64 });
                        defer self.allocator.free(pt_line);
                        var rem = self.party.orderedRemove(pi);
                        rem.deinit(self.allocator);
                        try self.sendTandBut(null, pt_line);
                        break;
                    } else pi += 1;
                }
                if (self.partyline_out_fn) |pf| {
                    const formatted = try std.fmt.allocPrint(self.allocator, "*** {s} booted by {s}: {s}", .{ t_nick, from_who, if (reason.len > 0) reason else "requested" });
                    defer self.allocator.free(formatted);
                    pf(self.partyline_ctx, 0, formatted);
                }
            } else {
                try self.sendTandBut(link, raw_line);
            }
        } else if (std.mem.eql(u8, cmd, "ch")) {
            var p2 = par;
            const pbot = core.misc.newSplit(&p2);
            const sock64 = core.misc.newSplit(&p2);
            const new_ch64 = core.misc.newSplit(&p2);
            const target_sock = base64ToInt(sock64);
            const new_chan = base64ToInt(new_ch64);
            for (self.party.items) |*pm| {
                if (std.ascii.eqlIgnoreCase(pm.bot, pbot) and pm.sock == target_sock) {
                    pm.chan = new_chan;
                    break;
                }
            }
            try self.sendTandBut(link, raw_line);
        } else if (std.mem.eql(u8, cmd, "nc")) {
            var p2 = par;
            const pbot = core.misc.newSplit(&p2);
            const sock64 = core.misc.newSplit(&p2);
            const new_nick = core.misc.newSplit(&p2);
            const target_sock = base64ToInt(sock64);
            if (new_nick.len > 0) {
                for (self.party.items) |*pm| {
                    if (std.ascii.eqlIgnoreCase(pm.bot, pbot) and pm.sock == target_sock) {
                        const old_nick = pm.nick;
                        defer self.allocator.free(old_nick);
                        pm.nick = try self.allocator.dupe(u8, new_nick);
                        const fr = core.flags.FlagRecord{};
                        _ = self.bot.binds.trigger("nkch", old_nick, &fr, .{}, &.{ old_nick, new_nick });
                        break;
                    }
                }
            }
            try self.sendTandBut(link, raw_line);
        } else if (std.mem.eql(u8, cmd, "w")) {
            var p2 = par;
            const from_who = core.misc.newSplit(&p2);
            const target_bot = core.misc.newSplit(&p2);
            const ch64 = core.misc.newSplit(&p2);
            const req_chan = if (ch64.len > 0) base64ToInt(ch64) else 0;
            if (target_bot.len == 0 or std.ascii.eqlIgnoreCase(target_bot, mynick)) {
                var list_buf: std.ArrayList(u8) = .empty;
                defer list_buf.deinit(self.allocator);
                for (self.party.items) |pm| {
                    if (ch64.len == 0 or pm.chan == req_chan) {
                        if (list_buf.items.len > 0) try list_buf.appendSlice(self.allocator, ", ");
                        try list_buf.print(self.allocator, "{s}@{s}", .{ pm.nick, pm.bot });
                    }
                }
                const resp = try std.fmt.allocPrint(self.allocator, "c {s} {s} Who ({s}): {s}", .{
                    mynick, if (ch64.len > 0) ch64 else "A", from_who, if (list_buf.items.len > 0) list_buf.items else "none",
                });
                defer self.allocator.free(resp);
                try link.sendLine(resp);
            } else {
                try self.sendTandBut(link, raw_line);
            }
        } else if (std.mem.eql(u8, cmd, "nt")) {
            var p2 = par;
            const from_s = core.misc.newSplit(&p2);
            const to_who = core.misc.newSplit(&p2);
            const note_msg = core.misc.rmSpace(p2);
            var to_nick = to_who;
            var to_bot = mynick;
            if (std.mem.indexOfScalar(u8, to_who, '@')) |at_idx| {
                to_nick = to_who[0..at_idx];
                to_bot = to_who[at_idx + 1 ..];
            }
            if (std.ascii.eqlIgnoreCase(to_bot, mynick)) {
                if (to_nick.len > 0 and note_msg.len > 0) {
                    try self.bot.notes_box.append(self.allocator, .{
                        .from = try self.allocator.dupe(u8, from_s),
                        .to = try self.allocator.dupe(u8, to_nick),
                        .msg = try self.allocator.dupe(u8, note_msg),
                        .timestamp = self.bot.nowSeconds(),
                    });
                    const fr = core.flags.FlagRecord{};
                    _ = self.bot.binds.trigger("note", note_msg, &fr, .{}, &.{ from_s, to_nick, note_msg });
                }
            } else {
                try self.sendTandBut(link, raw_line);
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
                if (link.connect_started_ms == 0) link.connect_started_ms = now_ms;
                const cto = self.bot.config.network.connect_timeout;
                var pfd = [_]std.posix.pollfd{.{ .fd = link.fd, .events = std.posix.POLL.OUT, .revents = 0 }};
                const ready = (std.posix.poll(&pfd, 0) catch 0) > 0 and
                    (pfd[0].revents & (std.posix.POLL.OUT | std.posix.POLL.ERR | std.posix.POLL.HUP)) != 0;
                if (ready) {
                    if (net.socket.checkConnectComplete(link.fd)) |_| {
                        if (link.proxy_pending) {
                            link.proxy_pending = false;
                            if (link.proxy_dest_ip) |dip| {
                                var dbuf: [64]u8 = undefined;
                                const dstr = dip.format(&dbuf) catch "0.0.0.0";
                                net.socket.negotiateProxySync(link.fd, link.proxy_kind, dstr, dip, link.proxy_dest_port, 5000) catch {
                                    link.state = .closing;
                                    continue;
                                };
                            }
                        }
                        link.state = .handshake;
                        link.handshake_started_ms = now_ms;
                        if (self.bot.users.getByHandle(link.expected_nick)) |u| {
                            try self.beginOutgoingHandshake(link, u);
                        }
                    } else |_| {
                        link.state = .closing;
                    }
                } else if (cto > 0 and (now_ms - link.connect_started_ms) >= @as(i64, cto) * 1000) {
                    link.state = .closing;
                }
            }
            if (link.state == .handshake) {
                if (link.handshake_started_ms == 0) link.handshake_started_ms = now_ms;
                const dwt = self.bot.config.behaviour.dupwait_timeout;
                if (dwt > 0 and (now_ms - link.handshake_started_ms) >= @as(i64, dwt) * 1000) {
                    link.state = .closing;
                }
            }

            if (link.state == .closing) {
                if (link.share_peer) |sp| {
                    if (share_mod.ShareEngine.canShareWith(sp.bot_flags) and self.share.allow_resync) {
                        self.share.beginResyncFor(link.bot_nick) catch {};
                    }
                }
                if (self.bot.config.behaviour.share_unlinks and link.verified_auth and link.bot_nick.len > 0) {
                    if (std.fmt.allocPrint(self.allocator, "un {s}", .{link.bot_nick})) |un_line| {
                        defer self.allocator.free(un_line);
                        self.sendTandBut(link, un_line) catch {};
                    } else |_| {}
                }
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
                    if (st == .established and !link.tls_bind_fired) {
                        link.tls_bind_fired = true;
                        var sbuf: [24]u8 = undefined;
                        const sock_s = std.fmt.bufPrint(&sbuf, "{d}", .{link.fd}) catch "0";
                        const tfr = core.flags.FlagRecord{};
                        _ = self.bot.binds.trigger("tls", sock_s, &tfr, .{}, &.{sock_s});
                    }
                    if (st != .established) {
                        i += 1;
                        continue;
                    }
                } else if (!link.tls_bind_fired) {
                    link.tls_bind_fired = true;
                    var sbuf: [24]u8 = undefined;
                    const sock_s = std.fmt.bufPrint(&sbuf, "{d}", .{link.fd}) catch "0";
                    const tfr = core.flags.FlagRecord{};
                    _ = self.bot.binds.trigger("tls", sock_s, &tfr, .{}, &.{sock_s});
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
                const had_tls = (link.tls != null);
                try self.handleLinkLine(link, line, now_ms);
                if (link.state == .closing) break;
                if (!had_tls and link.tls != null) break;
            }
            if (link.state == .linked) {
                if (link.last_ping_ms == 0) link.last_ping_ms = now_ms;
                if ((now_ms - link.last_ping_ms) >= 60_000) {
                    link.last_ping_ms = now_ms;
                    link.sendLine("pi") catch {};
                }
            }
            _ = link.flushWrite() catch {};
            i += 1;
        }
    }
};

test "BotnetEngine installBotnetHook bridges bots, botlist, islinked, and bottree" {
    const a = std.testing.allocator;
    const config_mod = @import("../config/root.zig");
    var cfg = try config_mod.config.EggConfig.initDefault(a);
    defer cfg.deinit();
    var users = store.userdb.UserDb.init(a);
    defer users.deinit();
    var chans = store.channels.ChannelDb.init(a);
    defer chans.deinit();
    var timers = core.timers.TimerManager.init(a);
    defer timers.deinit();
    var logger = core.logging.Logger.init(a);
    defer logger.deinit();
    var binds = try script.binds.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try script.egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();

    var bn = BotnetEngine.init(a, &bot, null);
    defer bn.deinit();
    bn.installBotnetHook();

    try bn.addTandBot("LeafBot", "LeafBot", bot.effectiveBotnetNick(), '+', ZIGDROP_NUMVER, false);

    var r_bots = try bot.call("bots", &.{});
    defer r_bots.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), r_bots.list.len);
    try std.testing.expectEqualStrings("LeafBot", r_bots.list[0].string);

    var r_linked = try bot.call("islinked", &.{.{ .string = @constCast("LeafBot") }});
    defer r_linked.deinit(a);
    try std.testing.expect(r_linked.boolean);

    var r_bl = try bot.call("botlist", &.{});
    defer r_bl.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), r_bl.list.len);
}

test "BotnetEngine live share delta, wire commands, remote_boots, and STARTTLS loopback" {
    const a = std.testing.allocator;
    const config_mod = @import("../config/root.zig");
    const x509_ss = @import("../proto/x509_selfsign.zig");
    const pem_mod = @import("../proto/pem.zig");
    const ed_p8 = @import("../proto/ed25519_pkcs8.zig");
    const Ed25519 = std.crypto.sign.Ed25519;

    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x33));
    var cert_buf: [1024]u8 = undefined;
    const cert_der = try x509_ss.buildSelfSigned(&cert_buf, .{
        .common_name = "HubBot",
        .dns_names = &.{"HubBot"},
        .not_before = 1_704_067_200,
        .not_after = 1_924_991_999,
        .serial = &.{0x22},
        .key_pair = kp,
        .is_ca = true,
    });
    var cert_pem_buf: [2048]u8 = undefined;
    const cert_pem = try pem_mod.encode(&cert_pem_buf, "CERTIFICATE", cert_der);
    var sk_der_buf: [64]u8 = undefined;
    const sk_der = try ed_p8.encode(&sk_der_buf, kp.secret_key.seed());
    var key_pem_buf: [256]u8 = undefined;
    const key_pem = try pem_mod.encode(&key_pem_buf, "PRIVATE KEY", sk_der);

    var tls_hub = net.tls_stream.TlsContext.init(a);
    defer tls_hub.deinit();
    try tls_hub.loadCertAndKeyFromMemory(cert_pem, key_pem);
    try tls_hub.loadCaBundleFromMemory(cert_pem);

    var tls_leaf = net.tls_stream.TlsContext.init(a);
    defer tls_leaf.deinit();
    try tls_leaf.loadCaBundleFromMemory(cert_pem);

    var cfg_h = try config_mod.config.EggConfig.initDefault(a);
    defer cfg_h.deinit();
    a.free(cfg_h.bot.botnet_nick);
    cfg_h.bot.botnet_nick = try a.dupe(u8, "HubBot");
    var users_h = store.userdb.UserDb.init(a);
    defer users_h.deinit();
    const leaf_u = try users_h.addUser("LeafBot", null, core.flags.USER_BOT);
    leaf_u.bot_flags = core.flags.BOT_SHARE | core.flags.BOT_SHUSER;
    try users_h.setPassword(leaf_u, "secret", .sha256, 10);
    var chans_h = store.channels.ChannelDb.init(a);
    defer chans_h.deinit();
    var timers_h = core.timers.TimerManager.init(a);
    defer timers_h.deinit();
    var logger_h = core.logging.Logger.init(a);
    defer logger_h.deinit();
    var binds_h = try script.binds.BindRegistry.initDefaults(a);
    defer binds_h.deinit();
    var tr_h = net.socket.TrafficStats{};
    var bot_h = try script.egg_api.BotState.init(a, &cfg_h, &users_h, &chans_h, &timers_h, &logger_h, &binds_h, &tr_h);
    defer bot_h.deinit();
    var bn_h = BotnetEngine.init(a, &bot_h, &tls_hub);
    defer bn_h.deinit();
    bn_h.installBotnetHook();

    var cfg_l = try config_mod.config.EggConfig.initDefault(a);
    defer cfg_l.deinit();
    a.free(cfg_l.bot.botnet_nick);
    cfg_l.bot.botnet_nick = try a.dupe(u8, "LeafBot");
    var users_l = store.userdb.UserDb.init(a);
    defer users_l.deinit();
    const hub_u = try users_l.addUser("HubBot", null, core.flags.USER_BOT);
    hub_u.bot_flags = core.flags.BOT_SHARE | core.flags.BOT_SHUSER;
    try users_l.setPassword(hub_u, "secret", .sha256, 10);
    var chans_l = store.channels.ChannelDb.init(a);
    defer chans_l.deinit();
    var timers_l = core.timers.TimerManager.init(a);
    defer timers_l.deinit();
    var logger_l = core.logging.Logger.init(a);
    defer logger_l.deinit();
    var binds_l = try script.binds.BindRegistry.initDefaults(a);
    defer binds_l.deinit();
    var tr_l = net.socket.TrafficStats{};
    var bot_l = try script.egg_api.BotState.init(a, &cfg_l, &users_l, &chans_l, &timers_l, &logger_l, &binds_l, &tr_l);
    defer bot_l.deinit();
    var bn_l = BotnetEngine.init(a, &bot_l, &tls_leaf);
    defer bn_l.deinit();
    bn_l.installBotnetHook();

    const listen_port = try bn_h.listenBots(core.cidr.IpAddr.parse("127.0.0.1").?, 0);
    const link_l = try bn_l.connectBot("HubBot", core.cidr.IpAddr.parse("127.0.0.1").?, listen_port, false);

    // Step handshake to .linked state
    for (0..60) |_| {
        try bn_h.step(1000);
        try bn_l.step(1000);
        if (bn_h.links.items.len == 1 and bn_h.links.items[0].state == .linked and link_l.state == .linked) break;
        net.socket.sleepMs(5);
    }
    try std.testing.expectEqual(LinkState.linked, link_l.state);
    try std.testing.expectEqual(@as(usize, 1), bn_h.links.items.len);

    // STARTTLS upgrade over the live plaintext botnet link
    try bn_l.startTls(link_l);
    for (0..80) |_| {
        try bn_h.step(1100);
        try bn_l.step(1100);
        if (link_l.use_tls and link_l.tls != null and link_l.tls.?.handshakeDone() and
            bn_h.links.items[0].use_tls and bn_h.links.items[0].tls != null and bn_h.links.items[0].tls.?.handshakeDone()) break;
        net.socket.sleepMs(5);
    }
    try std.testing.expect(link_l.tls != null and link_l.tls.?.handshakeDone());
    try std.testing.expect(bn_h.links.items[0].tls != null and bn_h.links.items[0].tls.?.handshakeDone());

    // Mark share peers synced and verify live delta emission over encrypted botnet link
    bn_h.links.items[0].share_peer.?.state = .synced;
    link_l.share_peer.?.state = .synced;
    bot_h.broadcastShareDelta("n Carol - -", .{});
    for (0..40) |_| {
        try bn_h.step(1200);
        try bn_l.step(1200);
        if (users_l.getByHandle("Carol") != null) break;
        net.socket.sleepMs(5);
    }
    try std.testing.expect(users_l.getByHandle("Carol") != null);

    // Verify wire commands over encrypted link: j -> aw -> ch -> nc -> nt -> b (remote_boots)
    try link_l.sendLine("j LeafBot alice A o B user@host");
    try link_l.sendLine("aw LeafBot B Gone fishing");
    try link_l.sendLine("ch LeafBot B C");
    try link_l.sendLine("nc LeafBot B alice2");
    try link_l.sendLine("a alice2@LeafBot C waves");
    try link_l.sendLine("bcst LeafBot Global notice");
    try link_l.sendLine("nt alice@LeafBot Admin@HubBot Hello note!");
    for (0..40) |_| {
        try bn_h.step(1300);
        try bn_l.step(1300);
        if (bot_h.notes_box.items.len > 0 and bn_h.party.items.len > 0 and std.mem.eql(u8, bn_h.party.items[0].nick, "alice2")) break;
        net.socket.sleepMs(5);
    }
    try std.testing.expectEqual(@as(usize, 1), bn_h.party.items.len);
    try std.testing.expectEqualStrings("alice2", bn_h.party.items[0].nick);
    try std.testing.expectEqual(@as(i32, 2), bn_h.party.items[0].chan);
    try std.testing.expectEqualStrings("Gone fishing", bn_h.party.items[0].away.?);
    try std.testing.expectEqual(@as(usize, 1), bot_h.notes_box.items.len);
    try std.testing.expectEqualStrings("Hello note!", bot_h.notes_box.items[0].msg);

    // Test remote_boots = 0 blocks boot, remote_boots = 2 allows boot
    try bn_h.party.append(a, .{
        .nick = try a.dupe(u8, "LocalUser"),
        .bot = try a.dupe(u8, "HubBot"),
        .sock = 9,
        .chan = 0,
        .from = try a.dupe(u8, "127.0.0.1"),
    });
    cfg_h.behaviour.remote_boots = 0;
    try link_l.sendLine("b op@LeafBot LocalUser@HubBot blocked");
    for (0..15) |_| {
        try bn_l.step(1400);
        try bn_h.step(1400);
        net.socket.sleepMs(3);
    }
    try std.testing.expectEqual(@as(usize, 2), bn_h.party.items.len);

    cfg_h.behaviour.remote_boots = 2;
    try link_l.sendLine("b op@LeafBot LocalUser@HubBot kicked");
    for (0..40) |_| {
        try bn_l.step(1500);
        try bn_h.step(1500);
        if (bn_h.party.items.len == 1) break;
        net.socket.sleepMs(5);
    }
    try std.testing.expectEqual(@as(usize, 1), bn_h.party.items.len);
}

test "BotnetEngine trace, shareout, sendnote bridges and HOOK_SHAREOUT/HOOK_SHAREIN" {
    const a = std.testing.allocator;
    var cfg = try @import("../config/root.zig").config.EggConfig.initDefault(a);
    defer cfg.deinit();
    a.free(cfg.bot.botnet_nick);
    cfg.bot.botnet_nick = try a.dupe(u8, "HubBot");
    var users = store.userdb.UserDb.init(a);
    defer users.deinit();
    var chans = store.channels.ChannelDb.init(a);
    defer chans.deinit();
    var timers = core.timers.TimerManager.init(a);
    defer timers.deinit();
    var logger = core.logging.Logger.init(a);
    defer logger.deinit();
    var binds = try script.binds.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try script.egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();
    const ShareHookProbe = struct {
        var out_hits: usize = 0;
        var in_hits: usize = 0;
        fn onModHook(_: ?*anyopaque, hook_id: u8) void {
            if (hook_id == 105) out_hits += 1;
            if (hook_id == 106) in_hits += 1;
        }
    };
    ShareHookProbe.out_hits = 0;
    ShareHookProbe.in_hits = 0;
    bot.hooks.mod_hook_fn = ShareHookProbe.onModHook;

    var eng = BotnetEngine.init(a, &bot, null);
    defer eng.deinit();
    eng.installBotnetHook();

    // Verify trace builds multi-hop path over tand_bots
    try eng.addTandBot("Relay1", "Relay1", "HubBot", '+', 1100100, false);
    try eng.addTandBot("Leaf2", "Relay1", "Relay1", '-', 1100100, false);
    var tr_res = try bot.hooks.botnet_call_fn.?(bot.hooks.botnet_ctx, a, "trace", &.{.{ .string = @constCast("Leaf2") }});
    defer tr_res.deinit(a);
    try std.testing.expectEqualStrings("HubBot -> Relay1 -> Leaf2", tr_res.string);

    // Verify shareout writes to synced share peer and HOOK_SHAREOUT/HOOK_SHAREIN fire
    var srv_l = try net.socket.ListenerSocket.bindAndListen(core.cidr.IpAddr.parse("127.0.0.1").?, 0, 2);
    defer srv_l.deinit();
    const c_conn = try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, srv_l.port, null);
    var peer_fd: std.posix.fd_t = -1;
    for (0..20) |_| {
        if (try srv_l.accept()) |acc| {
            peer_fd = acc.fd;
            break;
        }
        net.socket.sleepMs(2);
    }
    try std.testing.expect(peer_fd >= 0);
    defer net.socket.closeFd(peer_fd);

    const bl = try a.create(BotLink);
    bl.* = try BotLink.init(a, c_conn.fd, "Relay1", true, false);
    bl.state = .linked;
    a.free(bl.bot_nick);
    bl.bot_nick = try a.dupe(u8, "Relay1");
    bl.share_peer = try share_mod.SharePeer.init(a, "Relay1", core.flags.USER_BOT | core.flags.BOT_SHARE);
    bl.share_peer.?.state = .synced;
    try eng.links.append(a, bl);

    var so = try bot.hooks.botnet_call_fn.?(bot.hooks.botnet_ctx, a, "shareout", &.{.{ .string = @constCast("n DeltaU - o") }});
    defer so.deinit(a);
    var sn = try bot.hooks.botnet_call_fn.?(bot.hooks.botnet_ctx, a, "sendnote", &.{
        .{ .string = @constCast("Admin") },
        .{ .string = @constCast("Bob") },
        .{ .string = @constCast("Leaf2") },
        .{ .string = @constCast("ping note") },
    });
    defer sn.deinit(a);
    try std.testing.expect(sn.boolean);
    try eng.step(1000);

    var rbuf: [512]u8 = undefined;
    var rx: std.ArrayList(u8) = .empty;
    defer rx.deinit(a);
    for (0..20) |_| {
        if (try net.socket.readNonBlocking(peer_fd, &rbuf)) |n| {
            if (n > 0) try rx.appendSlice(a, rbuf[0..n]);
        }
        if (std.mem.indexOf(u8, rx.items, "nt Admin@HubBot Bob@Leaf2 ping note") != null) break;
        net.socket.sleepMs(2);
    }
    try std.testing.expect(std.mem.indexOf(u8, rx.items, "s n DeltaU - o") != null);
    try std.testing.expect(std.mem.indexOf(u8, rx.items, "nt Admin@HubBot Bob@Leaf2 ping note") != null);

    // HOOK_SHAREOUT (105) + HOOK_SHAREIN (106)
    const Collect = struct {
        fn send(_: ?*anyopaque, _: []const u8) !void {}
    };
    try eng.share.sendFullUserfile(&bl.share_peer.?, Collect.send, null);
    try eng.share.handleShareCommand(&bl.share_peer.?, "feats", Collect.send, null);
    try std.testing.expect(ShareHookProbe.out_hits >= 1);
    try std.testing.expect(ShareHookProbe.in_hits >= 1);
}
