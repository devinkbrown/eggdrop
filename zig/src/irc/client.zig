// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop IRC / IRCv3 / IRCX / SASL / Twitch protocol client engine
//! (`src/mod/server.mod/`, `src/mod/irc.mod/`, `src/mod/twitch.mod/`).
//!
//! Features:
//! - Non-blocking reactor-driven TCP + optional ArmorTLS 1.2/1.3 transport
//! - Automatic server list rotation, jump hook (`jump`), PING keepalive & stoned-server detection
//! - Full IRCv3 CAP 302 negotiation (`multi-prefix`, `away-notify`, `account-notify`,
//!   `extended-join`, `chghost`, `cap-notify`, `account-tag`, `msgid`, `server-time`,
//!   `batch`, `standard-replies`, `message-tags`, `sasl`) + Twitch capabilities
//! - SASL authentication (PLAIN, EXTERNAL, SCRAM-SHA-256/512, ECDSA-NIST256P, ECDH-X25519)
//! - ISUPPORT (`005`), WHOX (`222`/`354`), WHO (`352`), NAMES (`353` multi-prefix),
//!   live channel/member tracking synced into `BotState`
//! - 1:1 Eggdrop bind dispatch (`raw`, `rawt`, `pub`, `pubm`, `msg`, `msgm`, `notc`, `wall`,
//!   `ctcp`, `ctcr`, `join`, `part`, `kick`, `mode`, `nick`, `sign`, `topc`, `invt`,
//!   `account`, `chghost`, `awaynotify`, `ircaway`, `monitor`, `stdreply`, `batch`,
//!   `flud`, `need`, `splt`, `rejn`, `isupport`, `evnt`)
//! - IRCX (`800`, `+q`, `CREATE`, `PROP`, `ACCESS`, `LISTX`, `EVENT`, `ircxautoowner`)
//! - Twitch IRC (`CLEARCHAT`, `CLEARMSG`, `HOSTTARGET`, `WHISPER`, `ROOMSTATE`, `USERSTATE`, `USERNOTICE`)

const std = @import("std");
const platform = @import("../substrate/platform.zig");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const store = @import("../store/root.zig");
const script = @import("../script/root.zig");
const parser = @import("parser.zig");
const sasl_mod = @import("sasl.zig");
const queue_mod = @import("queue.zig");

pub const ConnState = enum {
    disconnected,
    connecting,
    tls_handshake,
    cap_negotiating,
    sasl_authenticating,
    registering,
    online,
    closing,
};

pub const ServerTarget = struct {
    host: []u8,
    port: u16 = 6667,
    password: []u8,
    use_tls: bool = false,

    pub fn deinit(self: *ServerTarget, allocator: std.mem.Allocator) void {
        allocator.free(self.host);
        allocator.free(self.password);
        self.* = undefined;
    }
};

pub const ClientOptions = struct {
    tls_ctx: ?*net.tls_stream.TlsContext = null,
    sasl: ?sasl_mod.SaslCredentials = null,
    twitch_mode: bool = false,
    msg_rate_override_s: ?u32 = null,
    reactor_token: u64 = 1,
    expected_certfp_sha256: ?[]const u8 = null,
};

pub const LiveMember = struct {
    allocator: std.mem.Allocator,
    nick: []u8,
    userhost: []u8,
    handle: []u8,
    account: []u8,
    op: bool = false,
    halfop: bool = false,
    voice: bool = false,
    owner: bool = false,
    away: bool = false,
    is_bot: bool = false,
    wasop: bool = false,
    washalfop: bool = false,
    split: bool = false,
    joined_at: i64 = 0,
    lastmsg_at: i64 = 0,

    pub fn init(allocator: std.mem.Allocator, nick: []const u8, now_s: i64) !LiveMember {
        return .{
            .allocator = allocator,
            .nick = try allocator.dupe(u8, nick),
            .userhost = try allocator.dupe(u8, ""),
            .handle = try allocator.dupe(u8, "*"),
            .account = try allocator.dupe(u8, ""),
            .joined_at = now_s,
        };
    }

    pub fn deinit(self: *LiveMember) void {
        self.allocator.free(self.nick);
        self.allocator.free(self.userhost);
        self.allocator.free(self.handle);
        self.allocator.free(self.account);
        self.* = undefined;
    }

    fn setStr(self: *LiveMember, slot: *[]u8, val: []const u8) !void {
        const dup = try self.allocator.dupe(u8, val);
        self.allocator.free(slot.*);
        slot.* = dup;
    }

    pub fn toView(self: *const LiveMember) script.egg_api.ChanMemberView {
        return .{
            .nick = self.nick,
            .userhost = self.userhost,
            .handle = self.handle,
            .account = self.account,
            .op = self.op,
            .halfop = self.halfop,
            .voice = self.voice,
            .owner = self.owner,
            .away = self.away,
            .is_bot = self.is_bot,
            .wasop = self.wasop,
            .washalfop = self.washalfop,
            .split = self.split,
            .joined_at = self.joined_at,
            .lastmsg_at = self.lastmsg_at,
        };
    }
};

const FloodWindow = struct {
    timestamps: std.ArrayList(i64) = .empty,

    fn deinit(self: *FloodWindow, allocator: std.mem.Allocator) void {
        self.timestamps.deinit(allocator);
    }

    fn record(self: *FloodWindow, allocator: std.mem.Allocator, now_s: i64, thr: store.channels.FloodThreshold) bool {
        if (thr.count == 0 or thr.seconds == 0) return false;
        self.timestamps.append(allocator, now_s) catch return false;
        const cutoff = now_s - @as(i64, thr.seconds);
        while (self.timestamps.items.len > 0 and self.timestamps.items[0] < cutoff) {
            _ = self.timestamps.orderedRemove(0);
        }
        return self.timestamps.items.len >= thr.count;
    }
};

const FloodTracker = struct {
    chan: FloodWindow = .{},
    ctcp: FloodWindow = .{},
    join: FloodWindow = .{},
    kick: FloodWindow = .{},
    deop: FloodWindow = .{},
    nick: FloodWindow = .{},

    fn deinit(self: *FloodTracker, allocator: std.mem.Allocator) void {
        self.chan.deinit(allocator);
        self.ctcp.deinit(allocator);
        self.join.deinit(allocator);
        self.kick.deinit(allocator);
        self.deop.deinit(allocator);
        self.nick.deinit(allocator);
    }
};

pub const ChannelRuntime = struct {
    allocator: std.mem.Allocator,
    dname: []u8,
    topic: []u8,
    mode_str: []u8,
    joined: bool = false,
    synced_who: bool = false,
    pending_who: bool = false,
    members: std.ArrayList(LiveMember) = .empty,
    batcher: queue_mod.ModeBatcher,
    flood: FloodTracker = .{},

    pub fn init(allocator: std.mem.Allocator, dname: []const u8, modes_per_line: u16, mode_buf_length: u32) !ChannelRuntime {
        return .{
            .allocator = allocator,
            .dname = try allocator.dupe(u8, dname),
            .topic = try allocator.dupe(u8, ""),
            .mode_str = try allocator.dupe(u8, "+"),
            .batcher = queue_mod.ModeBatcher.init(allocator, modes_per_line, mode_buf_length),
        };
    }

    pub fn deinit(self: *ChannelRuntime) void {
        for (self.members.items) |*m| m.deinit();
        self.members.deinit(self.allocator);
        self.batcher.deinit();
        self.flood.deinit(self.allocator);
        self.allocator.free(self.dname);
        self.allocator.free(self.topic);
        self.allocator.free(self.mode_str);
        self.* = undefined;
    }

    pub fn findMember(self: *ChannelRuntime, nick: []const u8) ?*LiveMember {
        for (self.members.items) |*m| {
            if (core.rfc1459.eql(m.nick, nick)) return m;
        }
        return null;
    }

    pub fn ensureMember(self: *ChannelRuntime, nick: []const u8, now_s: i64) !*LiveMember {
        if (self.findMember(nick)) |m| return m;
        try self.members.append(self.allocator, try LiveMember.init(self.allocator, nick, now_s));
        return &self.members.items[self.members.items.len - 1];
    }

    pub fn setTopic(self: *ChannelRuntime, t: []const u8) !void {
        const dup = try self.allocator.dupe(u8, t);
        self.allocator.free(self.topic);
        self.topic = dup;
    }

    pub fn setModeStr(self: *ChannelRuntime, m: []const u8) !void {
        const dup = try self.allocator.dupe(u8, m);
        self.allocator.free(self.mode_str);
        self.mode_str = dup;
    }
};

const BatchAccum = struct {
    batch_type: []u8,
    lines: std.ArrayList([]u8) = .empty,

    fn deinit(self: *BatchAccum, allocator: std.mem.Allocator) void {
        allocator.free(self.batch_type);
        for (self.lines.items) |l| allocator.free(l);
        self.lines.deinit(allocator);
    }
};

pub const IrcClient = struct {
    allocator: std.mem.Allocator,
    bot: *script.egg_api.BotState,
    opts: ClientOptions,
    queue: queue_mod.IrcQueue,
    isupport: parser.ISupport,
    sasl: ?sasl_mod.SaslClient = null,

    servers: std.ArrayList(ServerTarget) = .empty,
    server_idx: usize = 0,
    active_host: []u8,
    active_port: u16 = 0,
    active_pass: []u8,
    is_tls: bool = false,
    twitch_mode: bool = false,

    conn_state: ConnState = .disconnected,
    fd: std.posix.fd_t = -1,
    reactor: ?*net.reactor.Reactor = null,
    tls: ?net.tls_stream.TlsStream = null,
    line_buf: net.socket.LineBuffer,
    write_q: net.socket.WriteQueue,

    try_alt_nick: bool = false,
    nick_attempt: u16 = 0,
    registered: bool = false,

    cap_ls_done: bool = false,
    cap_waiting_ack: bool = false,
    advertised_caps: std.ArrayList([]u8) = .empty,
    enabled_caps: std.ArrayList([]u8) = .empty,

    last_recv_ms: i64 = 0,
    last_ping_sent_ms: i64 = 0,
    awaiting_pong: bool = false,
    reconnect_after_ms: i64 = 0,

    channels: std.ArrayList(ChannelRuntime) = .empty,
    batches: std.StringHashMapUnmanaged(BatchAccum) = .{},

    pub fn init(allocator: std.mem.Allocator, bot: *script.egg_api.BotState, opts: ClientOptions) !IrcClient {
        var qcfg = queue_mod.QueueConfig.fromEggConfig(bot.config);
        if (opts.msg_rate_override_s) |mr| qcfg.msg_rate_s = mr;

        const is_twitch = opts.twitch_mode or std.ascii.eqlIgnoreCase(bot.config.irc.net_type, "twitch");

        var self = IrcClient{
            .allocator = allocator,
            .bot = bot,
            .opts = opts,
            .queue = queue_mod.IrcQueue.init(allocator, qcfg),
            .isupport = try parser.ISupport.init(allocator),
            .sasl = if (opts.sasl) |sc| sasl_mod.SaslClient.init(allocator, sc) else null,
            .active_host = try allocator.dupe(u8, ""),
            .active_pass = try allocator.dupe(u8, ""),
            .twitch_mode = is_twitch,
            .line_buf = net.socket.LineBuffer.init(allocator, 8192),
            .write_q = net.socket.WriteQueue.init(allocator, 65536),
        };
        errdefer self.deinit();

        for (bot.config.servers.items) |srv| {
            try self.servers.append(allocator, .{
                .host = try allocator.dupe(u8, srv.host),
                .port = srv.port,
                .password = try allocator.dupe(u8, srv.password),
                .use_tls = srv.tls,
            });
        }
        return self;
    }

    pub fn installJumpHook(self: *IrcClient) void {
        self.bot.hooks.ctx = self;
        self.bot.hooks.jump_fn = jumpHookCallback;
    }

    fn jumpHookCallback(ctx: ?*anyopaque, host: []const u8, port: u16, pass: []const u8) void {
        const self: *IrcClient = @ptrCast(@alignCast(ctx.?));
        self.jump(host, port, pass) catch {};
    }

    pub fn deinit(self: *IrcClient) void {
        if (self.bot.hooks.ctx == @as(?*anyopaque, self) and self.bot.hooks.jump_fn == jumpHookCallback) {
            self.bot.hooks.jump_fn = null;
        }
        // Clear borrowed ChanMemberView slices in BotState BEFORE freeing LiveMember buffers.
        var mit = self.bot.live_members.iterator();
        while (mit.next()) |e| {
            e.value_ptr.clearRetainingCapacity();
        }

        self.closeSocket();

        for (self.servers.items) |*s| s.deinit(self.allocator);
        self.servers.deinit(self.allocator);
        for (self.advertised_caps.items) |c| self.allocator.free(c);
        self.advertised_caps.deinit(self.allocator);
        for (self.enabled_caps.items) |c| self.allocator.free(c);
        self.enabled_caps.deinit(self.allocator);
        for (self.channels.items) |*ch| ch.deinit();
        self.channels.deinit(self.allocator);

        var bit = self.batches.iterator();
        while (bit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(self.allocator);
        }
        self.batches.deinit(self.allocator);

        self.allocator.free(self.active_host);
        self.allocator.free(self.active_pass);
        if (self.sasl) |*sc| sc.deinit();
        self.isupport.deinit();
        self.queue.deinit();
        self.line_buf.deinit();
        self.write_q.deinit();
    }

    pub fn hasCap(self: *const IrcClient, name: []const u8) bool {
        for (self.enabled_caps.items) |c| {
            if (std.ascii.eqlIgnoreCase(c, name)) return true;
        }
        return false;
    }

    fn hasAdvertisedCap(self: *const IrcClient, name: []const u8) bool {
        for (self.advertised_caps.items) |c| {
            if (std.ascii.eqlIgnoreCase(c, name)) return true;
        }
        return false;
    }

    pub fn findChannel(self: *IrcClient, chan: []const u8) ?*ChannelRuntime {
        for (self.channels.items) |*ch| {
            if (core.rfc1459.eqlMapped(ch.dname, chan, self.isupport.casemapping)) return ch;
        }
        return null;
    }

    fn getOrAddChannel(self: *IrcClient, chan: []const u8) !*ChannelRuntime {
        if (self.findChannel(chan)) |ch| return ch;
        try self.channels.append(self.allocator, try ChannelRuntime.init(
            self.allocator,
            chan,
            self.isupport.modes_per_line,
            self.bot.config.irc.mode_buf_length,
        ));
        return &self.channels.items[self.channels.items.len - 1];
    }

    fn removeChannel(self: *IrcClient, chan: []const u8) void {
        var it = self.bot.live_members.iterator();
        while (it.next()) |e| {
            if (core.rfc1459.eql(e.key_ptr.*, chan)) {
                e.value_ptr.clearRetainingCapacity();
            }
        }
        for (self.channels.items, 0..) |*ch, idx| {
            if (core.rfc1459.eqlMapped(ch.dname, chan, self.isupport.casemapping)) {
                var old = self.channels.orderedRemove(idx);
                old.deinit();
                return;
            }
        }
    }

    fn syncChannelToBotState(self: *IrcClient, ch: *const ChannelRuntime) !void {
        // Update live_members map entry (slices borrow from ch.members which stays owned by IrcClient).
        var found_key = false;
        var mit = self.bot.live_members.iterator();
        while (mit.next()) |e| {
            if (core.rfc1459.eql(e.key_ptr.*, ch.dname)) {
                e.value_ptr.clearRetainingCapacity();
                for (ch.members.items) |*m| {
                    try e.value_ptr.append(self.bot.allocator, m.toView());
                }
                found_key = true;
                break;
            }
        }
        if (!found_key) {
            const k = try self.bot.allocator.dupe(u8, ch.dname);
            errdefer self.bot.allocator.free(k);
            var list: std.ArrayList(script.egg_api.ChanMemberView) = .empty;
            errdefer list.deinit(self.bot.allocator);
            for (ch.members.items) |*m| {
                try list.append(self.bot.allocator, m.toView());
            }
            try self.bot.live_members.put(self.bot.allocator, k, list);
        }

        try updateBotOwnedMap(self.bot.allocator, &self.bot.live_topics, ch.dname, ch.topic);
        try updateBotOwnedMap(self.bot.allocator, &self.bot.live_modes, ch.dname, ch.mode_str);
    }

    fn updateBotOwnedMap(
        allocator: std.mem.Allocator,
        map: *std.StringHashMapUnmanaged([]u8),
        chan: []const u8,
        val: []const u8,
    ) !void {
        var it = map.iterator();
        while (it.next()) |e| {
            if (core.rfc1459.eql(e.key_ptr.*, chan)) {
                const dup = try allocator.dupe(u8, val);
                allocator.free(e.value_ptr.*);
                e.value_ptr.* = dup;
                return;
            }
        }
        const k = try allocator.dupe(u8, chan);
        errdefer allocator.free(k);
        const v = try allocator.dupe(u8, val);
        errdefer allocator.free(v);
        try map.put(allocator, k, v);
    }

    pub fn closeSocket(self: *IrcClient) void {
        if (self.fd >= 0) {
            if (self.reactor) |r| r.unregister(self.fd);
            if (self.tls) |*t| {
                t.closeNotify(self.fd) catch {};
                t.deinit();
                self.tls = null;
            }
            net.socket.closeFd(self.fd);
            self.fd = -1;
        } else if (self.tls) |*t| {
            t.deinit();
            self.tls = null;
        }
        self.reactor = null;
        self.conn_state = .disconnected;
        self.registered = false;
        self.cap_ls_done = false;
        self.cap_waiting_ack = false;
        self.awaiting_pong = false;
    }

    /// Connect directly to an explicit `IpAddr` + `port` and attach to `reactor_opt`.
    pub fn connectDirect(
        self: *IrcClient,
        ip: core.cidr.IpAddr,
        host_label: []const u8,
        port: u16,
        use_tls: bool,
        password: []const u8,
        reactor_opt: ?*net.reactor.Reactor,
    ) !void {
        self.closeSocket();

        const host_dup = try self.allocator.dupe(u8, host_label);
        self.allocator.free(self.active_host);
        self.active_host = host_dup;
        const pass_dup = try self.allocator.dupe(u8, password);
        self.allocator.free(self.active_pass);
        self.active_pass = pass_dup;
        self.active_port = port;
        self.is_tls = use_tls;

        self.try_alt_nick = false;
        self.nick_attempt = 0;
        self.registered = false;
        self.cap_ls_done = false;
        self.cap_waiting_ack = false;
        self.awaiting_pong = false;
        self.last_recv_ms = platform.realtimeMillis();
        self.last_ping_sent_ms = self.last_recv_ms;
        self.line_buf.buf.clearRetainingCapacity();
        self.write_q.buf.clearRetainingCapacity();

        for (self.advertised_caps.items) |c| self.allocator.free(c);
        self.advertised_caps.clearRetainingCapacity();
        for (self.enabled_caps.items) |c| self.allocator.free(c);
        self.enabled_caps.clearRetainingCapacity();

        const local_ip: ?core.cidr.IpAddr = if (self.bot.config.network.vhost4.len > 0)
            core.cidr.IpAddr.parse(self.bot.config.network.vhost4)
        else if (self.bot.config.network.vhost6.len > 0)
            core.cidr.IpAddr.parse(self.bot.config.network.vhost6)
        else
            null;

        const conn = try net.socket.connectNonBlocking(ip, port, local_ip);
        self.fd = conn.fd;
        errdefer {
            net.socket.closeFd(self.fd);
            self.fd = -1;
        }

        self.reactor = reactor_opt;
        if (reactor_opt) |r| {
            try r.register(self.fd, self.opts.reactor_token, .{
                .readable = true,
                .writable = !conn.connected or use_tls,
            });
        }

        if (conn.connected) {
            try self.onTcpConnected();
        } else {
            self.conn_state = .connecting;
        }
    }

    pub fn connectNextServer(self: *IrcClient, reactor_opt: ?*net.reactor.Reactor) !void {
        if (self.servers.items.len == 0) return error.NoServersConfigured;
        if (self.server_idx >= self.servers.items.len) self.server_idx = 0;
        const srv = self.servers.items[self.server_idx];
        self.server_idx = (self.server_idx + 1) % self.servers.items.len;

        const ip = core.cidr.IpAddr.parse(srv.host) orelse return error.HostNotResolved;
        try self.connectDirect(ip, srv.host, srv.port, srv.use_tls, srv.password, reactor_opt);
    }

    pub fn jump(self: *IrcClient, host: []const u8, port: u16, pass: []const u8) !void {
        const prev_reactor = self.reactor;
        self.closeSocket();
        if (host.len > 0) {
            if (core.cidr.IpAddr.parse(host)) |ip| {
                const p = if (port > 0) port else self.bot.config.network.default_port;
                try self.connectDirect(ip, host, p, self.is_tls, pass, prev_reactor);
                return;
            }
        }
        if (self.servers.items.len > 0) {
            try self.connectNextServer(prev_reactor);
        }
    }

    fn onTcpConnected(self: *IrcClient) !void {
        if (self.is_tls) {
            const ctx = self.opts.tls_ctx orelse return error.MissingTlsContext;
            self.tls = try net.tls_stream.TlsStream.initClient(self.allocator, ctx, .{
                .server_name = self.active_host,
                .expected_certfp_sha256 = self.opts.expected_certfp_sha256,
            });
            self.conn_state = .tls_handshake;
            _ = try self.stepTlsHandshake();
        } else {
            try self.beginIrcSession();
        }
    }

    fn stepTlsHandshake(self: *IrcClient) !bool {
        const tls = &(self.tls orelse return true);
        switch (try tls.stepHandshake(self.fd)) {
            .established => {
                try self.beginIrcSession();
                return true;
            },
            .in_progress => |st| {
                if (self.reactor) |r| {
                    r.modify(self.fd, self.opts.reactor_token, .{
                        .readable = st.want_read,
                        .writable = st.want_write,
                    }) catch {};
                }
                return false;
            },
        }
    }

    fn beginIrcSession(self: *IrcClient) !void {
        self.conn_state = .cap_negotiating;
        if (self.active_pass.len > 0) {
            const pline = try std.fmt.allocPrint(self.allocator, "PASS {s}", .{self.active_pass});
            defer self.allocator.free(pline);
            _ = try self.queue.enqueue(.now, pline, self.bot.binds);
        }
        _ = try self.queue.enqueue(.now, "CAP LS 302", self.bot.binds);
        try self.sendNickCommand(self.bot.config.bot.nick);
        const uline = try std.fmt.allocPrint(self.allocator, "USER {s} 0 * :{s}", .{
            self.bot.config.bot.username,
            self.bot.config.bot.realname,
        });
        defer self.allocator.free(uline);
        _ = try self.queue.enqueue(.now, uline, self.bot.binds);
        try self.updateReactorInterest();
    }

    fn sendNickCommand(self: *IrcClient, target_nick: []const u8) !void {
        const dup = try self.allocator.dupe(u8, target_nick);
        self.bot.allocator.free(self.bot.botnick);
        self.bot.botnick = dup;
        const line = try std.fmt.allocPrint(self.allocator, "NICK {s}", .{target_nick});
        defer self.allocator.free(line);
        _ = try self.queue.enqueue(.now, line, self.bot.binds);
    }

    fn sendImmediate(self: *IrcClient, line: []const u8) !void {
        _ = try self.queue.enqueue(.now, line, self.bot.binds);
    }

    pub fn sendFmt(self: *IrcClient, qk: queue_mod.QueueKind, comptime fmt: []const u8, args: anytype) !void {
        const line = try std.fmt.allocPrint(self.allocator, fmt, args);
        defer self.allocator.free(line);
        _ = try self.queue.enqueue(qk, line, self.bot.binds);
    }

    fn updateReactorInterest(self: *IrcClient) !void {
        const r = self.reactor orelse return;
        if (self.fd < 0) return;
        const want_write = !self.write_q.isEmpty() or
            self.queue.now_q.items.len > 0 or
            (self.tls != null and self.tls.?.hasPendingWrite()) or
            self.conn_state == .connecting;
        try r.modify(self.fd, self.opts.reactor_token, .{
            .readable = true,
            .writable = want_write,
        });
    }

    /// Perform one non-blocking I/O + queue + keepalive step at `now_ms`.
    pub fn step(self: *IrcClient, now_ms: i64, writable_ready: bool) !void {
        if (self.fd < 0 or self.conn_state == .disconnected) return;

        if (self.conn_state == .connecting) {
            if (!writable_ready) return;
            net.socket.checkConnectComplete(self.fd) catch |err| {
                self.closeSocket();
                self.reconnect_after_ms = now_ms + @as(i64, self.bot.config.irc.server_cycle_wait) * 1000;
                return err;
            };
            try self.onTcpConnected();
            if (self.conn_state == .tls_handshake) return;
        }

        if (self.conn_state == .tls_handshake) {
            if (!(try self.stepTlsHandshake())) return;
        }

        // Pull script-staged lines (putserv/putquick/puthelp/putnow) into IrcQueue and flush ready lines.
        try self.queue.pullFromBotState(self.bot);
        _ = try self.queue.flushToWriteQueue(now_ms, &self.write_q, self.bot.binds, self.bot.traffic);

        // Flush WriteQueue to socket / ArmorTLS.
        if (!self.write_q.isEmpty()) {
            if (self.tls) |*t| {
                const n = try t.writePlaintext(self.fd, self.write_q.buf.items);
                if (n > 0) {
                    const rem = self.write_q.buf.items.len - n;
                    if (rem > 0) std.mem.copyForwards(u8, self.write_q.buf.items[0..rem], self.write_q.buf.items[n..]);
                    self.write_q.buf.shrinkRetainingCapacity(rem);
                }
            } else {
                _ = try self.write_q.flush(self.fd);
            }
        } else if (self.tls) |*t| {
            _ = try t.flush(self.fd);
        }

        // Read available IRC bytes from socket / ArmorTLS.
        var rbuf: [4096]u8 = undefined;
        while (true) {
            var got_n: usize = 0;
            var hit_eof = false;
            if (self.tls) |*t| {
                switch (try t.readPlaintext(self.fd, &rbuf)) {
                    .data => |n| got_n = n,
                    .would_block => break,
                    .eof => hit_eof = true,
                }
            } else {
                if (try net.socket.readNonBlocking(self.fd, &rbuf)) |n| {
                    if (n == 0) {
                        hit_eof = true;
                    } else {
                        got_n = n;
                    }
                } else break;
            }
            if (hit_eof) {
                self.closeSocket();
                return error.ServerDisconnected;
            }
            if (got_n > 0) {
                self.bot.traffic.recordIn(.irc, got_n);
                self.last_recv_ms = now_ms;
                self.awaiting_pong = false;
                try self.line_buf.push(rbuf[0..got_n]);
            }
            if (got_n < rbuf.len and self.tls == null) break;
        }

        // Parse & dispatch all complete IRC lines.
        while (try self.line_buf.nextLine()) |line| {
            defer self.allocator.free(line);
            try self.handleLine(line, now_ms);
        }

        // Flush any newly enqueued immediate/rated lines triggered synchronously by binds!
        try self.queue.pullFromBotState(self.bot);
        _ = try self.queue.flushToWriteQueue(now_ms, &self.write_q, self.bot.binds, self.bot.traffic);
        if (!self.write_q.isEmpty()) {
            if (self.tls) |*t| {
                const n = try t.writePlaintext(self.fd, self.write_q.buf.items);
                if (n > 0) {
                    const rem = self.write_q.buf.items.len - n;
                    if (rem > 0) std.mem.copyForwards(u8, self.write_q.buf.items[0..rem], self.write_q.buf.items[n..]);
                    self.write_q.buf.shrinkRetainingCapacity(rem);
                }
            } else {
                _ = try self.write_q.flush(self.fd);
            }
        }

        // Stoned-server PING check.
        if (self.conn_state == .online and self.bot.config.behaviour.check_stoned > 0) {
            const timeout_ms = @as(i64, @max(self.bot.config.irc.server_timeout, 15)) * 1000;
            if (!self.awaiting_pong and (now_ms - self.last_recv_ms) >= timeout_ms) {
                self.awaiting_pong = true;
                self.last_ping_sent_ms = now_ms;
                try self.sendFmt(.now, "PING :{d}", .{now_ms});
            } else if (self.awaiting_pong and (now_ms - self.last_ping_sent_ms) >= timeout_ms) {
                self.closeSocket();
                return error.ServerStoned;
            }
        }

        self.updateReactorInterest() catch {};
    }

    // -----------------------------------------------------------------------
    // Core IRC Message Dispatch
    // -----------------------------------------------------------------------

    fn lookupUser(self: *const IrcClient, nick: []const u8, full_uhost: []const u8, chan_opt: ?[]const u8, tag_acct: ?[]const u8) ?*store.userdb.UserRec {
        if (self.bot.account_tracking) {
            if (tag_acct) |a| {
                if (a.len > 0 and !std.mem.eql(u8, a, "*")) {
                    if (self.bot.users.getByAccount(a)) |u| return u;
                }
            }
            if (chan_opt) |ch_name| {
                for (self.channels.items) |*ch| {
                    if (core.rfc1459.eqlMapped(ch.dname, ch_name, self.isupport.casemapping)) {
                        for (ch.members.items) |*m| {
                            if (core.rfc1459.eqlMapped(m.nick, nick, self.isupport.casemapping) and m.account.len > 0) {
                                if (self.bot.users.getByAccount(m.account)) |u| return u;
                            }
                        }
                    }
                }
            }
        }
        return self.bot.users.getByHost(full_uhost);
    }

    fn buildFlagRec(self: *const IrcClient, u_opt: ?*store.userdb.UserRec, chan_opt: ?[]const u8) core.flags.FlagRecord {
        if (u_opt) |u| return u.getFlagRecord(chan_opt);
        _ = self;
        return .{
            .match = core.flags.FR_GLOBAL | if (chan_opt != null) core.flags.FR_CHAN else 0,
        };
    }

    fn flagOpts(self: *const IrcClient) core.flags.FlagCheckOpts {
        return .{
            .require_p = self.bot.config.security.require_p,
            .allow_dk_cmds = self.bot.config.behaviour.allow_dk_cmds,
        };
    }

    fn buildTagsTclDictAlloc(allocator: std.mem.Allocator, msg: *const parser.Message) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        for (msg.tags(), 0..) |t, i| {
            if (i > 0) try out.append(allocator, ' ');
            try script.egg_api.appendTclListElem(&out, allocator, t.key);
            try out.append(allocator, ' ');
            if (t.raw_value) |rv| {
                const unesc = try parser.unescapeTagValue(allocator, rv);
                defer allocator.free(unesc);
                try script.egg_api.appendTclListElem(&out, allocator, unesc);
            } else {
                try out.appendSlice(allocator, "{}");
            }
        }
        return out.toOwnedSlice(allocator);
    }

    fn rebuildParamsStrAlloc(allocator: std.mem.Allocator, msg: *const parser.Message) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        const ps = msg.params();
        for (ps, 0..) |p, idx| {
            if (idx > 0) try out.append(allocator, ' ');
            if (idx + 1 == ps.len and (msg.has_trailing_colon or p.len == 0 or std.mem.indexOfScalar(u8, p, ' ') != null)) {
                try out.append(allocator, ':');
            }
            try out.appendSlice(allocator, p);
        }
        return out.toOwnedSlice(allocator);
    }

    /// Process a single decoded IRC line. Safe to call directly in tests or live reactor loop.
    pub fn handleLine(self: *IrcClient, raw_line: []const u8, now_ms: i64) !void {
        const msg = parser.Message.parse(raw_line) catch return;
        const now_s = @divTrunc(now_ms, 1000);

        const from_raw = if (msg.prefix) |*p| p.raw else "";
        const tag_acct: ?[]const u8 = if (msg.getTag("account")) |t| t.raw_value else null;
        if (tag_acct) |acct| {
            try self.bot.setVar("server_account", acct);
        } else {
            try self.bot.setVar("server_account", "");
        }
        defer self.bot.setVar("server_account", "") catch {};

        // Record batched messages (`@batch=ref`) into active BatchTracker before/alongside dispatch.
        if (msg.getTag("batch")) |bt| {
            if (bt.raw_value) |ref| {
                if (self.batches.getPtr(ref)) |ba| {
                    try ba.lines.append(self.allocator, try self.allocator.dupe(u8, raw_line));
                }
            }
        }

        const params_str = try rebuildParamsStrAlloc(self.allocator, &msg);
        defer self.allocator.free(params_str);
        const empty_fr = core.flags.FlagRecord{};

        if (msg.tags_len > 0) {
            const tdict = try buildTagsTclDictAlloc(self.allocator, &msg);
            defer self.allocator.free(tdict);
            const rargs = [_][]const u8{ from_raw, msg.command, params_str, tdict };
            const rres = self.bot.binds.trigger("rawt", msg.command, &empty_fr, .{}, &rargs);
            if (rres == .executed or rres == .quit) return;
        }
        {
            const rargs = [_][]const u8{ from_raw, msg.command, params_str };
            const rres = self.bot.binds.trigger("raw", msg.command, &empty_fr, .{}, &rargs);
            if (rres == .executed or rres == .quit) return;
        }

        const cmd = msg.command;
        if (std.ascii.eqlIgnoreCase(cmd, "PING")) {
            const tok = msg.trailing();
            if (tok.len > 0) {
                try self.sendFmt(.now, "PONG :{s}", .{tok});
            } else {
                try self.sendImmediate("PONG");
            }
        } else if (std.ascii.eqlIgnoreCase(cmd, "PONG")) {
            self.awaiting_pong = false;
        } else if (std.ascii.eqlIgnoreCase(cmd, "CAP")) {
            try self.handleCap(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "AUTHENTICATE")) {
            try self.handleAuthenticate(&msg);
        } else if (std.mem.eql(u8, cmd, "900") or std.mem.eql(u8, cmd, "903")) {
            if (self.sasl) |*sc| {
                sc.onNumericSuccess() catch {};
            }
            if (!self.registered and self.conn_state == .sasl_authenticating) {
                try self.finishCapNegotiation();
            }
        } else if (std.mem.eql(u8, cmd, "902") or std.mem.eql(u8, cmd, "904") or std.mem.eql(u8, cmd, "905") or std.mem.eql(u8, cmd, "906") or std.mem.eql(u8, cmd, "907")) {
            if (self.sasl) |*sc| sc.onNumericFailure();
            if (!self.registered and self.conn_state == .sasl_authenticating) {
                try self.finishCapNegotiation();
            }
        } else if (std.mem.eql(u8, cmd, "001")) {
            try self.handle001(&msg, now_s);
        } else if (std.mem.eql(u8, cmd, "005")) {
            try self.handle005(&msg);
        } else if (std.mem.eql(u8, cmd, "800")) {
            self.isupport.ircx = true;
        } else if (std.mem.eql(u8, cmd, "433") or std.mem.eql(u8, cmd, "432") or std.mem.eql(u8, cmd, "436")) {
            try self.handleNickInUse();
        } else if (std.ascii.eqlIgnoreCase(cmd, "JOIN")) {
            try self.handleJoin(&msg, now_s);
        } else if (std.ascii.eqlIgnoreCase(cmd, "PART")) {
            try self.handlePart(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "QUIT")) {
            try self.handleQuit(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "NICK")) {
            try self.handleNick(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "KICK")) {
            try self.handleKick(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "MODE")) {
            try self.handleMode(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "TOPIC") or std.mem.eql(u8, cmd, "332")) {
            try self.handleTopic(&msg);
        } else if (std.mem.eql(u8, cmd, "324")) {
            try self.handle324(&msg);
        } else if (std.mem.eql(u8, cmd, "353")) {
            try self.handle353(&msg, now_s);
        } else if (std.mem.eql(u8, cmd, "366")) {
            try self.handle366(&msg);
        } else if (std.mem.eql(u8, cmd, "354")) {
            try self.handle354(&msg, now_s);
        } else if (std.mem.eql(u8, cmd, "352")) {
            try self.handle352(&msg, now_s);
        } else if (std.mem.eql(u8, cmd, "315")) {
            try self.handle315(&msg);
        } else if (std.mem.eql(u8, cmd, "367") or std.mem.eql(u8, cmd, "348") or std.mem.eql(u8, cmd, "346")) {
            try self.handleMaskListNumeric(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "PRIVMSG")) {
            try self.handlePrivmsg(&msg, now_s, tag_acct);
        } else if (std.ascii.eqlIgnoreCase(cmd, "NOTICE")) {
            try self.handleNotice(&msg, tag_acct);
        } else if (std.ascii.eqlIgnoreCase(cmd, "INVITE")) {
            try self.handleInvite(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "WALLOPS")) {
            const text = msg.trailing();
            const wargs = [_][]const u8{ from_raw, text };
            _ = self.bot.binds.trigger("wall", text, &empty_fr, .{}, &wargs);
        } else if (std.ascii.eqlIgnoreCase(cmd, "ACCOUNT")) {
            try self.handleAccount(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "CHGHOST")) {
            try self.handleChghost(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "AWAY")) {
            try self.handleAway(&msg);
        } else if (std.mem.eql(u8, cmd, "730") or std.mem.eql(u8, cmd, "731")) {
            self.handleMonitorNumeric(&msg, std.mem.eql(u8, cmd, "730"));
        } else if (std.ascii.eqlIgnoreCase(cmd, "FAIL") or std.ascii.eqlIgnoreCase(cmd, "WARN") or std.ascii.eqlIgnoreCase(cmd, "NOTE")) {
            try self.handleStdReply(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "BATCH")) {
            try self.handleBatch(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "CLEARCHAT")) {
            try self.handleTwitchClearChat(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "CLEARMSG")) {
            try self.handleTwitchClearMsg(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "HOSTTARGET")) {
            self.handleTwitchHostTarget(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "WHISPER")) {
            try self.handleTwitchWhisper(&msg, tag_acct);
        } else if (std.ascii.eqlIgnoreCase(cmd, "ROOMSTATE")) {
            try self.handleTwitchTagEvent("rmst", &msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "USERSTATE")) {
            try self.handleTwitchTagEvent("usst", &msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "USERNOTICE")) {
            try self.handleTwitchUserNotice(&msg);
        }
    }

    // -----------------------------------------------------------------------
    // CAP 302 + SASL + Registration + 005 ISUPPORT
    // -----------------------------------------------------------------------

    fn handleCap(self: *IrcClient, msg: *const parser.Message) !void {
        const sub = msg.param(1) orelse return;
        if (std.ascii.eqlIgnoreCase(sub, "LS") or std.ascii.eqlIgnoreCase(sub, "NEW")) {
            const p2 = msg.param(2) orelse "";
            const is_more = std.mem.eql(u8, p2, "*");
            const list_str = if (is_more) (msg.param(3) orelse "") else msg.trailing();

            var it = std.mem.tokenizeScalar(u8, list_str, ' ');
            while (it.next()) |cap_tok| {
                const cname = if (std.mem.indexOfScalar(u8, cap_tok, '=')) |eq| cap_tok[0..eq] else cap_tok;
                if (cname.len == 0) continue;
                if (!self.hasAdvertisedCap(cname)) {
                    try self.advertised_caps.append(self.allocator, try self.allocator.dupe(u8, cname));
                }
            }

            if (is_more) return;
            self.cap_ls_done = true;

            const desired = [_][]const u8{
                "multi-prefix",
                "away-notify",
                "account-notify",
                "extended-join",
                "chghost",
                "cap-notify",
                "account-tag",
                "msgid",
                "server-time",
                "batch",
                "standard-replies",
                "message-tags",
                "sasl",
                "twitch.tv/membership",
                "twitch.tv/tags",
                "twitch.tv/commands",
            };
            var req_buf: std.ArrayList(u8) = .empty;
            defer req_buf.deinit(self.allocator);

            for (desired) |dc| {
                if (std.mem.eql(u8, dc, "sasl") and self.sasl == null) continue;
                if (std.mem.startsWith(u8, dc, "twitch.tv/") and !self.twitch_mode) continue;
                if (!self.hasAdvertisedCap(dc)) continue;
                if (self.hasCap(dc)) continue;
                if (req_buf.items.len > 0) try req_buf.append(self.allocator, ' ');
                try req_buf.appendSlice(self.allocator, dc);
            }

            if (req_buf.items.len > 0) {
                self.cap_waiting_ack = true;
                try self.sendFmt(.now, "CAP REQ :{s}", .{req_buf.items});
            } else if (std.ascii.eqlIgnoreCase(sub, "LS")) {
                try self.finishCapNegotiation();
            }
        } else if (std.ascii.eqlIgnoreCase(sub, "ACK")) {
            const list_str = msg.trailing();
            var acked_sasl = false;
            var it = std.mem.tokenizeScalar(u8, list_str, ' ');
            while (it.next()) |cap| {
                if (!self.hasCap(cap)) {
                    try self.enabled_caps.append(self.allocator, try self.allocator.dupe(u8, cap));
                }
                if (std.ascii.eqlIgnoreCase(cap, "sasl")) acked_sasl = true;
            }
            self.cap_waiting_ack = false;

            if (acked_sasl and self.sasl != null and !self.registered) {
                const mech = try self.sasl.?.begin(self.is_tls);
                self.conn_state = .sasl_authenticating;
                try self.sendFmt(.now, "AUTHENTICATE {s}", .{mech});
            } else if (!self.registered) {
                try self.finishCapNegotiation();
            }
        } else if (std.ascii.eqlIgnoreCase(sub, "NAK")) {
            self.cap_waiting_ack = false;
            if (!self.registered) {
                try self.finishCapNegotiation();
            }
        } else if (std.ascii.eqlIgnoreCase(sub, "DEL")) {
            var it = std.mem.tokenizeScalar(u8, msg.trailing(), ' ');
            while (it.next()) |cap| {
                var i: usize = 0;
                while (i < self.enabled_caps.items.len) {
                    if (std.ascii.eqlIgnoreCase(self.enabled_caps.items[i], cap)) {
                        const old = self.enabled_caps.orderedRemove(i);
                        self.allocator.free(old);
                    } else i += 1;
                }
            }
        }
    }

    fn finishCapNegotiation(self: *IrcClient) !void {
        self.conn_state = .registering;
        try self.sendImmediate("CAP END");
    }

    fn handleAuthenticate(self: *IrcClient, msg: *const parser.Message) !void {
        const sc = &(self.sasl orelse return);
        const chunk = msg.param(0) orelse return;
        if (try sc.onAuthenticateChunk(chunk)) |lines_const| {
            var lines = lines_const;
            defer {
                for (lines.items) |l| self.allocator.free(l);
                lines.deinit(self.allocator);
            }
            for (lines.items) |l| {
                try self.sendImmediate(l);
            }
        }
    }

    fn handleNickInUse(self: *IrcClient) !void {
        if (!self.try_alt_nick and self.bot.config.bot.altnick.len > 0) {
            self.try_alt_nick = true;
            var buf: [64]u8 = undefined;
            const src = self.bot.config.bot.altnick;
            const n = @min(src.len, buf.len);
            for (src[0..n], 0..) |c, i| {
                buf[i] = if (c == '?') '0' + @as(u8, @intCast(i % 10)) else c;
            }
            try self.sendNickCommand(buf[0..n]);
        } else {
            self.nick_attempt += 1;
            const new_nick = try std.fmt.allocPrint(self.allocator, "{s}{d}", .{
                self.bot.config.bot.nick,
                self.nick_attempt,
            });
            defer self.allocator.free(new_nick);
            try self.sendNickCommand(new_nick);
        }
    }

    fn handle001(self: *IrcClient, msg: *const parser.Message, now_s: i64) !void {
        self.conn_state = .online;
        self.registered = true;
        if (msg.param(0)) |my_nick| {
            const ndup = try self.allocator.dupe(u8, my_nick);
            self.bot.allocator.free(self.bot.botnick);
            self.bot.botnick = ndup;
            try self.bot.setVar("botnick", my_nick);
        }
        const saddr = try std.fmt.allocPrint(self.allocator, "{s}:{d}", .{
            if (msg.prefix != null) msg.prefix.?.raw else self.active_host,
            self.active_port,
        });
        defer self.allocator.free(saddr);
        const sdup = try self.bot.allocator.dupe(u8, saddr);
        self.bot.allocator.free(self.bot.server_addr);
        self.bot.server_addr = sdup;

        var sbuf: [32]u8 = undefined;
        const on_s = try std.fmt.bufPrint(&sbuf, "{d}", .{now_s});
        try self.bot.setVar("server-online", on_s);

        const empty_fr = core.flags.FlagRecord{};
        const eargs = [_][]const u8{"init-server"};
        _ = self.bot.binds.trigger("evnt", "init-server", &empty_fr, .{}, &eargs);

        // Auto-join configured active channels (IRCX CREATE if requested).
        for (self.bot.channels.channels.items) |ch| {
            if (ch.flags.inactive) continue;
            if (ch.ircx_create and self.isupport.ircx) {
                try self.sendIrcxCreate(ch.dname, ch.ircx_create_modes, ch.ircx_ownerkey);
            } else {
                try self.sendFmt(.server, "JOIN {s}", .{ch.dname});
            }
        }
    }

    fn handle005(self: *IrcClient, msg: *const parser.Message) !void {
        try self.isupport.apply005Params(msg.params());
        const empty_fr = core.flags.FlagRecord{};
        for (msg.params()[1..]) |tok| {
            if (std.mem.indexOfScalar(u8, tok, ' ') != null or tok.len == 0) break;
            const eq = std.mem.indexOfScalar(u8, tok, '=');
            const k = if (eq) |p| tok[0..p] else tok;
            const v = if (eq) |p| tok[p + 1 ..] else "";
            const iargs = [_][]const u8{ k, v };
            _ = self.bot.binds.trigger("isupport", k, &empty_fr, .{}, &iargs);
        }
    }

    // -----------------------------------------------------------------------
    // IRCX helpers & protocol
    // -----------------------------------------------------------------------

    pub fn sendIrcxEnable(self: *IrcClient) !void {
        try self.sendFmt(.server, "IRCX", .{});
    }

    pub fn sendIrcxCreate(self: *IrcClient, chan: []const u8, modes: []const u8, ownerkey: []const u8) !void {
        const m = if (modes.len > 0) modes else "+tn";
        if (ownerkey.len > 0) {
            try self.sendFmt(.server, "CREATE {s} {s} {s}", .{ chan, m, ownerkey });
        } else {
            try self.sendFmt(.server, "CREATE {s} {s}", .{ chan, m });
        }
    }

    pub fn sendIrcxProp(self: *IrcClient, chan: []const u8, prop: []const u8, val: []const u8) !void {
        try self.sendFmt(.server, "PROP {s} {s} :{s}", .{ chan, prop, val });
    }

    pub fn sendIrcxAccess(self: *IrcClient, chan: []const u8, action: []const u8, level: []const u8, mask: []const u8) !void {
        try self.sendFmt(.server, "ACCESS {s} {s} {s} {s}", .{ chan, action, level, mask });
    }

    pub fn sendIrcxListx(self: *IrcClient, filter: []const u8) !void {
        if (filter.len > 0) {
            try self.sendFmt(.server, "LISTX {s}", .{filter});
        } else {
            try self.sendFmt(.server, "LISTX", .{});
        }
    }

    pub fn sendIrcxEvent(self: *IrcClient, args: []const u8) !void {
        try self.sendFmt(.server, "EVENT {s}", .{args});
    }

    // -----------------------------------------------------------------------
    // Channel Membership, WHO / WHOX, Modes & Binds
    // -----------------------------------------------------------------------

    fn handleJoin(self: *IrcClient, msg: *const parser.Message, now_s: i64) !void {
        const pref = msg.prefix orelse return;
        const chan = msg.param(0) orelse return;
        const account = if (msg.params_len >= 2 and !std.mem.eql(u8, msg.params_buf[1], "*")) msg.params_buf[1] else "";
        const uh = pref.uhost();

        const ch = try self.getOrAddChannel(chan);
        ch.joined = true;
        const m = try ch.ensureMember(pref.nick, now_s);
        try m.setStr(&m.userhost, uh);
        if (account.len > 0) try m.setStr(&m.account, account);

        const u = self.lookupUser(pref.nick, pref.raw, ch.dname, if (account.len > 0) account else null);
        try m.setStr(&m.handle, if (u) |ur| ur.handle else "*");
        try self.syncChannelToBotState(ch);

        // IRCX autoowner on own join if configured.
        if (core.rfc1459.eqlMapped(pref.nick, self.bot.botnick, self.isupport.casemapping)) {
            if (self.bot.channels.findByDname(ch.dname)) |crec| {
                if (crec.ircx_ownerkey.len > 0 and self.isupport.ircx) {
                    try self.sendIrcxProp(ch.dname, "OWNERKEY", crec.ircx_ownerkey);
                }
            }
        }

        const fr = self.buildFlagRec(u, ch.dname);
        const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ ch.dname, pref.raw });
        defer self.allocator.free(mstr);
        const jargs = [_][]const u8{ pref.nick, uh, m.handle, ch.dname };
        _ = self.bot.binds.trigger("join", mstr, &fr, self.flagOpts(), &jargs);

        // Flood tracking on channel JOIN.
        if (self.bot.channels.findByDname(ch.dname)) |crec| {
            if (!core.rfc1459.eqlMapped(pref.nick, self.bot.botnick, self.isupport.casemapping)) {
                if (ch.flood.join.record(self.allocator, now_s, crec.floods.join)) {
                    const fargs = [_][]const u8{ pref.nick, uh, m.handle, "join", ch.dname };
                    _ = self.bot.binds.trigger("flud", "join", &fr, .{}, &fargs);
                }
            }
        }
    }

    fn handlePart(self: *IrcClient, msg: *const parser.Message) !void {
        const pref = msg.prefix orelse return;
        const chan = msg.param(0) orelse return;
        const reason = if (msg.params_len >= 2) msg.params_buf[1] else "";
        const uh = pref.uhost();

        const ch = self.findChannel(chan) orelse return;
        const u = self.lookupUser(pref.nick, pref.raw, ch.dname, null);
        const hand = if (u) |ur| ur.handle else "*";
        const fr = self.buildFlagRec(u, ch.dname);

        const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ ch.dname, pref.raw });
        defer self.allocator.free(mstr);
        const pargs = [_][]const u8{ pref.nick, uh, hand, ch.dname, reason };
        _ = self.bot.binds.trigger("part", mstr, &fr, self.flagOpts(), &pargs);

        if (core.rfc1459.eqlMapped(pref.nick, self.bot.botnick, self.isupport.casemapping)) {
            self.removeChannel(ch.dname);
            return;
        }
        for (ch.members.items, 0..) |*m, idx| {
            if (core.rfc1459.eqlMapped(m.nick, pref.nick, self.isupport.casemapping)) {
                // Rebuild BotState views FIRST before freeing `m`'s strings!
                var removed = ch.members.orderedRemove(idx);
                try self.syncChannelToBotState(ch);
                removed.deinit();
                break;
            }
        }
    }

    fn handleQuit(self: *IrcClient, msg: *const parser.Message) !void {
        const pref = msg.prefix orelse return;
        const reason = msg.trailing();
        const uh = pref.uhost();

        for (self.channels.items) |*ch| {
            for (ch.members.items, 0..) |*m, idx| {
                if (core.rfc1459.eqlMapped(m.nick, pref.nick, self.isupport.casemapping)) {
                    const u = self.lookupUser(pref.nick, pref.raw, ch.dname, null);
                    const hand = if (u) |ur| ur.handle else "*";
                    const fr = self.buildFlagRec(u, ch.dname);

                    const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ ch.dname, pref.raw });
                    defer self.allocator.free(mstr);
                    const sargs = [_][]const u8{ pref.nick, uh, hand, ch.dname, reason };
                    _ = self.bot.binds.trigger("sign", mstr, &fr, self.flagOpts(), &sargs);

                    var removed = ch.members.orderedRemove(idx);
                    try self.syncChannelToBotState(ch);
                    removed.deinit();
                    break;
                }
            }
        }
    }

    fn handleNick(self: *IrcClient, msg: *const parser.Message) !void {
        const pref = msg.prefix orelse return;
        const newnick = msg.param(0) orelse return;
        const uh = pref.uhost();

        if (core.rfc1459.eqlMapped(pref.nick, self.bot.botnick, self.isupport.casemapping)) {
            const ndup = try self.bot.allocator.dupe(u8, newnick);
            self.bot.allocator.free(self.bot.botnick);
            self.bot.botnick = ndup;
            try self.bot.setVar("botnick", newnick);
        }

        for (self.channels.items) |*ch| {
            if (ch.findMember(pref.nick)) |m| {
                const u = self.lookupUser(pref.nick, pref.raw, ch.dname, null);
                const hand = if (u) |ur| ur.handle else "*";
                const fr = self.buildFlagRec(u, ch.dname);

                try m.setStr(&m.nick, newnick);
                try self.syncChannelToBotState(ch);

                const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ ch.dname, newnick });
                defer self.allocator.free(mstr);
                const nargs = [_][]const u8{ pref.nick, uh, hand, ch.dname, newnick };
                _ = self.bot.binds.trigger("nick", mstr, &fr, self.flagOpts(), &nargs);
            }
        }
    }

    fn handleKick(self: *IrcClient, msg: *const parser.Message) !void {
        const pref = msg.prefix orelse return;
        const chan = msg.param(0) orelse return;
        const dest = msg.param(1) orelse return;
        const reason = if (msg.params_len >= 3) msg.params_buf[2] else "";
        const uh = pref.uhost();

        const ch = self.findChannel(chan) orelse return;
        const u = self.lookupUser(pref.nick, pref.raw, ch.dname, null);
        const hand = if (u) |ur| ur.handle else "*";
        const fr = self.buildFlagRec(u, ch.dname);

        const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s} {s}", .{ ch.dname, dest, reason });
        defer self.allocator.free(mstr);
        const kargs = [_][]const u8{ pref.nick, uh, hand, ch.dname, dest, reason };
        _ = self.bot.binds.trigger("kick", mstr, &fr, self.flagOpts(), &kargs);

        if (core.rfc1459.eqlMapped(dest, self.bot.botnick, self.isupport.casemapping)) {
            self.removeChannel(ch.dname);
            return;
        }
        for (ch.members.items, 0..) |*m, idx| {
            if (core.rfc1459.eqlMapped(m.nick, dest, self.isupport.casemapping)) {
                var removed = ch.members.orderedRemove(idx);
                try self.syncChannelToBotState(ch);
                removed.deinit();
                break;
            }
        }
    }

    fn handleTopic(self: *IrcClient, msg: *const parser.Message) !void {
        const is_332 = std.mem.eql(u8, msg.command, "332");
        const chan = if (is_332) (msg.param(1) orelse return) else (msg.param(0) orelse return);
        const topic = if (is_332) (msg.param(2) orelse "") else (msg.param(1) orelse "");

        const ch = try self.getOrAddChannel(chan);
        try ch.setTopic(topic);
        try self.syncChannelToBotState(ch);

        if (!is_332) {
            const pref = msg.prefix orelse return;
            const uh = pref.uhost();
            const u = self.lookupUser(pref.nick, pref.raw, ch.dname, null);
            const hand = if (u) |ur| ur.handle else "*";
            const fr = self.buildFlagRec(u, ch.dname);
            const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ ch.dname, topic });
            defer self.allocator.free(mstr);
            const targs = [_][]const u8{ pref.nick, uh, hand, ch.dname, topic };
            _ = self.bot.binds.trigger("topc", mstr, &fr, self.flagOpts(), &targs);
        }
    }

    fn handle324(self: *IrcClient, msg: *const parser.Message) !void {
        const chan = msg.param(1) orelse return;
        const ch = try self.getOrAddChannel(chan);
        var mbuf: std.ArrayList(u8) = .empty;
        defer mbuf.deinit(self.allocator);
        for (msg.params()[2..], 0..) |p, idx| {
            if (idx > 0) try mbuf.append(self.allocator, ' ');
            try mbuf.appendSlice(self.allocator, p);
        }
        try ch.setModeStr(mbuf.items);
        try self.syncChannelToBotState(ch);
    }

    fn handle353(self: *IrcClient, msg: *const parser.Message, now_s: i64) !void {
        // 353 <mynick> <symbol =/*/@> <chan> :<names...>
        const chan = msg.param(2) orelse return;
        const names_raw = msg.param(3) orelse "";
        const ch = try self.getOrAddChannel(chan);
        ch.joined = true;

        var it = std.mem.tokenizeScalar(u8, names_raw, ' ');
        while (it.next()) |tok| {
            var pos: usize = 0;
            var op = false;
            var halfop = false;
            var voice = false;
            var owner = false;
            while (pos < tok.len) {
                if (self.isupport.modeForPrefixChar(tok[pos])) |mc| {
                    switch (mc) {
                        'o' => op = true,
                        'h' => halfop = true,
                        'v' => voice = true,
                        'q', 'a' => owner = true,
                        else => {},
                    }
                    pos += 1;
                } else break;
            }
            const rest = tok[pos..];
            if (rest.len == 0) continue;
            // Support userhost-in-names (`nick!user@host`).
            var nick = rest;
            var uh: []const u8 = "";
            if (std.mem.indexOfScalar(u8, rest, '!')) |bang| {
                nick = rest[0..bang];
                uh = rest[bang + 1 ..];
            }
            const m = try ch.ensureMember(nick, now_s);
            m.op = m.op or op;
            m.halfop = m.halfop or halfop;
            m.voice = m.voice or voice;
            m.owner = m.owner or owner;
            if (uh.len > 0) try m.setStr(&m.userhost, uh);
        }
        try self.syncChannelToBotState(ch);
    }

    fn handle366(self: *IrcClient, msg: *const parser.Message) !void {
        const chan = msg.param(1) orelse return;
        const ch = self.findChannel(chan) orelse return;
        if (!ch.synced_who and !ch.pending_who) {
            ch.pending_who = true;
            if (self.isupport.whox) {
                try self.sendFmt(.mode, "WHO {s} c%tcuhnfra,222", .{ch.dname});
            } else {
                try self.sendFmt(.mode, "WHO {s}", .{ch.dname});
            }
        }
    }

    fn applyWhoMember(
        self: *IrcClient,
        ch: *ChannelRuntime,
        user: []const u8,
        host: []const u8,
        nick: []const u8,
        status: []const u8,
        account_opt: ?[]const u8,
        now_s: i64,
    ) !void {
        const m = try ch.ensureMember(nick, now_s);
        const uh = try std.fmt.allocPrint(self.allocator, "{s}@{s}", .{ user, host });
        defer self.allocator.free(uh);
        try m.setStr(&m.userhost, uh);

        if (account_opt) |acct| {
            const clean_acct = if (std.mem.eql(u8, acct, "0") or std.mem.eql(u8, acct, "*")) "" else acct;
            try m.setStr(&m.account, clean_acct);
        }

        m.away = std.mem.indexOfScalar(u8, status, 'G') != null;
        for (status) |sc| {
            if (self.isupport.modeForPrefixChar(sc)) |mc| {
                switch (mc) {
                    'o' => m.op = true,
                    'h' => m.halfop = true,
                    'v' => m.voice = true,
                    'q', 'a' => m.owner = true,
                    else => {},
                }
            } else if (sc == '@') {
                m.op = true;
            } else if (sc == '%') {
                m.halfop = true;
            } else if (sc == '+') {
                m.voice = true;
            } else if (sc == '~') {
                m.owner = true;
            }
        }

        const full = try std.fmt.allocPrint(self.allocator, "{s}!{s}", .{ nick, uh });
        defer self.allocator.free(full);
        const u = self.lookupUser(nick, full, ch.dname, if (m.account.len > 0) m.account else null);
        try m.setStr(&m.handle, if (u) |ur| ur.handle else "*");
        try self.syncChannelToBotState(ch);
    }

    fn handle354(self: *IrcClient, msg: *const parser.Message, now_s: i64) !void {
        const p1 = msg.param(1) orelse return;
        const offset: usize = if (!self.isupport.isChanPrefix(p1[0])) blk: {
            // Query type tag at index 1 (`222` or custom).
            if (!std.mem.eql(u8, p1, "222") and !std.mem.eql(u8, p1, "152")) return;
            break :blk 2;
        } else 1;

        const chan = msg.param(offset) orelse return;
        const user = msg.param(offset + 1) orelse return;
        const host = msg.param(offset + 2) orelse return;
        const nick = msg.param(offset + 3) orelse return;
        const status = msg.param(offset + 4) orelse "";
        const acct = msg.param(offset + 5);

        const ch = self.findChannel(chan) orelse return;
        try self.applyWhoMember(ch, user, host, nick, status, acct, now_s);
    }

    fn handle352(self: *IrcClient, msg: *const parser.Message, now_s: i64) !void {
        // 352 <mynick> <chan> <user> <host> <server> <nick> <H|G[*][@%+]> :<hops> <realname>
        const chan = msg.param(1) orelse return;
        const user = msg.param(2) orelse return;
        const host = msg.param(3) orelse return;
        const nick = msg.param(5) orelse return;
        const status = msg.param(6) orelse "";
        const ch = self.findChannel(chan) orelse return;
        try self.applyWhoMember(ch, user, host, nick, status, null, now_s);
    }

    fn handle315(self: *IrcClient, msg: *const parser.Message) !void {
        const chan = msg.param(1) orelse return;
        if (self.findChannel(chan)) |ch| {
            ch.pending_who = false;
            ch.synced_who = true;
            try self.syncChannelToBotState(ch);
        }
    }

    fn handleMaskListNumeric(self: *IrcClient, msg: *const parser.Message) !void {
        const chan = msg.param(1) orelse return;
        const mask = msg.param(2) orelse return;
        const who = msg.param(3) orelse "*";
        const ts_s = msg.param(4) orelse "0";
        const ts = std.fmt.parseInt(i64, ts_s, 10) catch 0;
        if (self.bot.channels.findByDname(chan)) |crec| {
            if (std.mem.eql(u8, msg.command, "367")) {
                try crec.bans.add(mask, who, "", 0, ts, ts, true, false);
            } else if (std.mem.eql(u8, msg.command, "348")) {
                try crec.exempts.add(mask, who, "", 0, ts, ts, true, false);
            } else if (std.mem.eql(u8, msg.command, "346")) {
                try crec.invites.add(mask, who, "", 0, ts, ts, true, false);
            }
        }
    }

    fn handleMode(self: *IrcClient, msg: *const parser.Message) !void {
        const target = msg.param(0) orelse return;
        if (target.len == 0 or !self.isupport.isChanPrefix(target[0])) return;
        const modestr = msg.param(1) orelse return;
        const ch = self.findChannel(target) orelse return;

        const from_raw = if (msg.prefix) |*p| p.raw else "";
        const nick = if (msg.prefix) |*p| p.nick else "";
        const uh = if (msg.prefix) |*p| p.uhost() else "";
        const u = self.lookupUser(nick, from_raw, ch.dname, null);
        const hand = if (u) |ur| ur.handle else "*";
        const fr = self.buildFlagRec(u, ch.dname);

        var adding = true;
        var pidx: usize = 2;
        for (modestr) |mc| {
            if (mc == '+') {
                adding = true;
                continue;
            } else if (mc == '-') {
                adding = false;
                continue;
            }
            const takes_param = self.isupport.modeTakesParam(mc, adding);
            const parg: []const u8 = if (takes_param and pidx < msg.params_len) blk: {
                const v = msg.params_buf[pidx];
                pidx += 1;
                break :blk v;
            } else "";

            if (self.isupport.isPrefixMode(mc) and parg.len > 0) {
                if (ch.findMember(parg)) |m| {
                    switch (mc) {
                        'o' => m.op = adding,
                        'h' => m.halfop = adding,
                        'v' => m.voice = adding,
                        'q', 'a' => m.owner = adding,
                        else => {},
                    }
                }
            }

            const one_mode = [_]u8{ if (adding) '+' else '-', mc };
            const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ ch.dname, one_mode });
            defer self.allocator.free(mstr);
            const margs = [_][]const u8{ nick, uh, hand, ch.dname, &one_mode, parg };
            _ = self.bot.binds.trigger("mode", mstr, &fr, self.flagOpts(), &margs);
        }
        try self.syncChannelToBotState(ch);
    }

    fn handlePrivmsg(self: *IrcClient, msg: *const parser.Message, now_s: i64, tag_acct: ?[]const u8) !void {
        const pref = msg.prefix orelse return;
        const target = msg.param(0) orelse return;
        const text = msg.param(1) orelse "";
        const uh = pref.uhost();

        // Check CTCP `\x01...\x01`.
        if (text.len >= 2 and text[0] == 0x01 and text[text.len - 1] == 0x01) {
            const inner = text[1 .. text.len - 1];
            const sp = std.mem.indexOfScalar(u8, inner, ' ');
            const kw = if (sp) |p| inner[0..p] else inner;
            const cargs = if (sp) |p| std.mem.trimStart(u8, inner[p + 1 ..], " ") else "";
            const chan_ctx: ?[]const u8 = if (target.len > 0 and self.isupport.isChanPrefix(target[0])) target else null;
            const u = self.lookupUser(pref.nick, pref.raw, chan_ctx, tag_acct);
            const hand = if (u) |ur| ur.handle else "*";
            const fr = self.buildFlagRec(u, chan_ctx);
            const bargs = [_][]const u8{ pref.nick, uh, hand, target, kw, cargs };
            _ = self.bot.binds.trigger("ctcp", kw, &fr, self.flagOpts(), &bargs);
            return;
        }

        if (target.len > 0 and self.isupport.isChanPrefix(target[0])) {
            const ch = self.findChannel(target);
            if (ch) |c| {
                if (c.findMember(pref.nick)) |m| m.lastmsg_at = now_s;
            }
            const u = self.lookupUser(pref.nick, pref.raw, target, tag_acct);
            const hand = if (u) |ur| ur.handle else "*";
            const fr = self.buildFlagRec(u, target);

            const sp = std.mem.indexOfScalar(u8, text, ' ');
            const cmd_tok = if (sp) |p| text[0..p] else text;
            const rest = if (sp) |p| std.mem.trimStart(u8, text[p + 1 ..], " ") else "";

            const pargs = [_][]const u8{ pref.nick, uh, hand, target, rest };
            _ = self.bot.binds.trigger("pub", cmd_tok, &fr, self.flagOpts(), &pargs);

            const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ target, text });
            defer self.allocator.free(mstr);
            const pmargs = [_][]const u8{ pref.nick, uh, hand, target, text };
            _ = self.bot.binds.trigger("pubm", mstr, &fr, self.flagOpts(), &pmargs);

            if (ch) |c| {
                if (self.bot.channels.findByDname(target)) |crec| {
                    if (!core.rfc1459.eqlMapped(pref.nick, self.bot.botnick, self.isupport.casemapping)) {
                        if (c.flood.chan.record(self.allocator, now_s, crec.floods.chan)) {
                            const fargs = [_][]const u8{ pref.nick, uh, hand, "pub", target };
                            _ = self.bot.binds.trigger("flud", "pub", &fr, .{}, &fargs);
                        }
                    }
                }
            }
        } else {
            const u = self.lookupUser(pref.nick, pref.raw, null, tag_acct);
            const hand = if (u) |ur| ur.handle else "*";
            const fr = self.buildFlagRec(u, null);

            const sp = std.mem.indexOfScalar(u8, text, ' ');
            const cmd_tok = if (sp) |p| text[0..p] else text;
            const rest = if (sp) |p| std.mem.trimStart(u8, text[p + 1 ..], " ") else "";

            const margs = [_][]const u8{ pref.nick, uh, hand, rest };
            _ = self.bot.binds.trigger("msg", cmd_tok, &fr, self.flagOpts(), &margs);

            const mmargs = [_][]const u8{ pref.nick, uh, hand, text };
            _ = self.bot.binds.trigger("msgm", text, &fr, self.flagOpts(), &mmargs);
        }
    }

    fn handleNotice(self: *IrcClient, msg: *const parser.Message, tag_acct: ?[]const u8) !void {
        const pref = msg.prefix orelse return;
        const target = msg.param(0) orelse return;
        const text = msg.param(1) orelse "";
        const uh = pref.uhost();
        const chan_ctx: ?[]const u8 = if (target.len > 0 and self.isupport.isChanPrefix(target[0])) target else null;
        const u = self.lookupUser(pref.nick, pref.raw, chan_ctx, tag_acct);
        const hand = if (u) |ur| ur.handle else "*";
        const fr = self.buildFlagRec(u, chan_ctx);

        if (text.len >= 2 and text[0] == 0x01 and text[text.len - 1] == 0x01) {
            const inner = text[1 .. text.len - 1];
            const sp = std.mem.indexOfScalar(u8, inner, ' ');
            const kw = if (sp) |p| inner[0..p] else inner;
            const cargs = if (sp) |p| std.mem.trimStart(u8, inner[p + 1 ..], " ") else "";
            const rargs = [_][]const u8{ pref.nick, uh, hand, target, kw, cargs };
            _ = self.bot.binds.trigger("ctcr", kw, &fr, self.flagOpts(), &rargs);
            return;
        }

        const nargs = [_][]const u8{ pref.nick, uh, hand, text, target };
        _ = self.bot.binds.trigger("notc", text, &fr, self.flagOpts(), &nargs);
    }

    fn handleInvite(self: *IrcClient, msg: *const parser.Message) !void {
        const pref = msg.prefix orelse return;
        const invitee = msg.param(0) orelse return;
        const chan = msg.param(1) orelse return;
        const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ chan, invitee });
        defer self.allocator.free(mstr);
        const empty_fr = core.flags.FlagRecord{};
        const iargs = [_][]const u8{ pref.nick, pref.uhost(), chan, invitee };
        _ = self.bot.binds.trigger("invt", mstr, &empty_fr, .{}, &iargs);
    }

    fn handleAccount(self: *IrcClient, msg: *const parser.Message) !void {
        const pref = msg.prefix orelse return;
        const acct_raw = msg.param(0) orelse "*";
        const acct = if (std.mem.eql(u8, acct_raw, "*")) "" else acct_raw;
        const uh = pref.uhost();

        for (self.channels.items) |*ch| {
            if (ch.findMember(pref.nick)) |m| {
                try m.setStr(&m.account, acct);
                const u = self.lookupUser(pref.nick, pref.raw, ch.dname, if (acct.len > 0) acct else null);
                try m.setStr(&m.handle, if (u) |ur| ur.handle else "*");
                try self.syncChannelToBotState(ch);

                const fr = self.buildFlagRec(u, ch.dname);
                const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s} {s}", .{ ch.dname, pref.raw, acct_raw });
                defer self.allocator.free(mstr);
                const aargs = [_][]const u8{ pref.nick, uh, m.handle, ch.dname, acct };
                _ = self.bot.binds.trigger("account", mstr, &fr, .{}, &aargs);
            }
        }
    }

    fn handleChghost(self: *IrcClient, msg: *const parser.Message) !void {
        const pref = msg.prefix orelse return;
        const ident = msg.param(0) orelse return;
        const host = msg.param(1) orelse return;
        const uh = pref.uhost();
        const new_uh = try std.fmt.allocPrint(self.allocator, "{s}@{s}", .{ ident, host });
        defer self.allocator.free(new_uh);
        const new_full = try std.fmt.allocPrint(self.allocator, "{s}!{s}", .{ pref.nick, new_uh });
        defer self.allocator.free(new_full);

        for (self.channels.items) |*ch| {
            if (ch.findMember(pref.nick)) |m| {
                try m.setStr(&m.userhost, new_uh);
                const u = self.lookupUser(pref.nick, new_full, ch.dname, if (m.account.len > 0) m.account else null);
                try m.setStr(&m.handle, if (u) |ur| ur.handle else "*");
                try self.syncChannelToBotState(ch);

                const fr = self.buildFlagRec(u, ch.dname);
                const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ ch.dname, pref.raw });
                defer self.allocator.free(mstr);
                const cargs = [_][]const u8{ pref.nick, uh, m.handle, ch.dname, new_full };
                _ = self.bot.binds.trigger("chghost", mstr, &fr, self.flagOpts(), &cargs);
            }
        }
    }

    fn handleAway(self: *IrcClient, msg: *const parser.Message) !void {
        const pref = msg.prefix orelse return;
        const away_msg = if (msg.params_len >= 1) msg.params_buf[0] else "";
        const uh = pref.uhost();

        for (self.channels.items) |*ch| {
            if (ch.findMember(pref.nick)) |m| {
                m.away = away_msg.len > 0;
                const u = self.lookupUser(pref.nick, pref.raw, ch.dname, null);
                const hand = if (u) |ur| ur.handle else "*";
                const fr = self.buildFlagRec(u, ch.dname);
                try self.syncChannelToBotState(ch);

                const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ ch.dname, uh });
                defer self.allocator.free(mstr);
                const aargs = [_][]const u8{ pref.nick, uh, hand, ch.dname, away_msg };
                _ = self.bot.binds.trigger("awaynotify", mstr, &fr, .{}, &aargs);
                _ = self.bot.binds.trigger("ircaway", mstr, &fr, .{}, &aargs);
            }
        }
    }

    fn handleMonitorNumeric(self: *IrcClient, msg: *const parser.Message, online: bool) void {
        const list_str = msg.param(1) orelse msg.trailing();
        const empty_fr = core.flags.FlagRecord{};
        var it = std.mem.tokenizeScalar(u8, list_str, ',');
        while (it.next()) |entry| {
            const nick = if (std.mem.indexOfScalar(u8, entry, '!')) |b| entry[0..b] else entry;
            const margs = [_][]const u8{ nick, if (online) "1" else "0" };
            _ = self.bot.binds.trigger("monitor", nick, &empty_fr, .{}, &margs);
        }
    }

    fn handleStdReply(self: *IrcClient, msg: *const parser.Message) !void {
        // `<FAIL|WARN|NOTE> <command> <code> [context...] :<desc>`
        const stype = msg.command;
        const scmd = msg.param(0) orelse "";
        const scode = msg.param(1) orelse "";
        const ps = msg.params();
        const desc = if (ps.len >= 3) ps[ps.len - 1] else "";
        var ctx_buf: std.ArrayList(u8) = .empty;
        defer ctx_buf.deinit(self.allocator);
        if (ps.len > 3) {
            for (ps[2 .. ps.len - 1], 0..) |c, i| {
                if (i > 0) try ctx_buf.append(self.allocator, ' ');
                try ctx_buf.appendSlice(self.allocator, c);
            }
        }
        const tdict = try buildTagsTclDictAlloc(self.allocator, msg);
        defer self.allocator.free(tdict);

        const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s} {s}", .{ stype, scmd, scode });
        defer self.allocator.free(mstr);
        const empty_fr = core.flags.FlagRecord{};
        const sargs = [_][]const u8{ stype, scmd, scode, ctx_buf.items, desc, tdict };
        _ = self.bot.binds.trigger("stdreply", mstr, &empty_fr, .{}, &sargs);
    }

    fn handleBatch(self: *IrcClient, msg: *const parser.Message) !void {
        const ref_raw = msg.param(0) orelse return;
        if (ref_raw.len < 2) return;
        if (ref_raw[0] == '+') {
            const ref = ref_raw[1..];
            const btype = msg.param(1) orelse "unknown";
            if (self.batches.fetchRemove(ref)) |kv| {
                self.allocator.free(kv.key);
                var val = kv.value;
                val.deinit(self.allocator);
            }
            const kd = try self.allocator.dupe(u8, ref);
            errdefer self.allocator.free(kd);
            const td = try self.allocator.dupe(u8, btype);
            errdefer self.allocator.free(td);
            try self.batches.put(self.allocator, kd, .{ .batch_type = td });
        } else if (ref_raw[0] == '-') {
            const ref = ref_raw[1..];
            if (self.batches.fetchRemove(ref)) |kv| {
                defer self.allocator.free(kv.key);
                var ba = kv.value;
                defer ba.deinit(self.allocator);

                var list_buf: std.ArrayList(u8) = .empty;
                defer list_buf.deinit(self.allocator);
                for (ba.lines.items, 0..) |l, i| {
                    if (i > 0) try list_buf.append(self.allocator, ' ');
                    try script.egg_api.appendTclListElem(&list_buf, self.allocator, l);
                }
                const empty_fr = core.flags.FlagRecord{};
                const bargs = [_][]const u8{ ba.batch_type, ref, list_buf.items };
                _ = self.bot.binds.trigger("batch", ba.batch_type, &empty_fr, .{}, &bargs);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Twitch IRC Support (`src/mod/twitch.mod/twitch.c`)
    // -----------------------------------------------------------------------

    fn handleTwitchClearChat(self: *IrcClient, msg: *const parser.Message) !void {
        const chan = msg.param(0) orelse return;
        const nick = msg.param(1) orelse "";
        const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ chan, nick });
        defer self.allocator.free(mstr);
        const empty_fr = core.flags.FlagRecord{};
        const args = [_][]const u8{ chan, nick };
        _ = self.bot.binds.trigger("ccht", mstr, &empty_fr, .{}, &args);
    }

    fn handleTwitchClearMsg(self: *IrcClient, msg: *const parser.Message) !void {
        const chan = msg.param(0) orelse return;
        const text = msg.param(1) orelse "";
        const nick = if (msg.getTag("login")) |t| (t.raw_value orelse "") else "";
        const msgid = if (msg.getTag("target-msg-id")) |t| (t.raw_value orelse "") else "";
        const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ chan, text });
        defer self.allocator.free(mstr);
        const empty_fr = core.flags.FlagRecord{};
        const args = [_][]const u8{ nick, chan, msgid, text };
        _ = self.bot.binds.trigger("cmsg", mstr, &empty_fr, .{}, &args);
    }

    fn handleTwitchHostTarget(self: *IrcClient, msg: *const parser.Message) void {
        const chan = msg.param(0) orelse return;
        const trailing = msg.param(1) orelse "";
        const sp = std.mem.indexOfScalar(u8, trailing, ' ');
        const nick = if (sp) |p| trailing[0..p] else trailing;
        const viewers = if (sp) |p| std.mem.trimStart(u8, trailing[p + 1 ..], " ") else "0";
        const empty_fr = core.flags.FlagRecord{};
        const args = [_][]const u8{ chan, nick, viewers };
        _ = self.bot.binds.trigger("htgt", chan, &empty_fr, .{}, &args);
    }

    fn handleTwitchWhisper(self: *IrcClient, msg: *const parser.Message, tag_acct: ?[]const u8) !void {
        const pref = msg.prefix orelse return;
        const text = msg.param(1) orelse "";
        const uh = pref.uhost();
        const u = self.lookupUser(pref.nick, pref.raw, null, tag_acct);
        const hand = if (u) |ur| ur.handle else "*";
        const fr = self.buildFlagRec(u, null);

        const sp = std.mem.indexOfScalar(u8, text, ' ');
        const cmd_tok = if (sp) |p| text[0..p] else text;
        const rest = if (sp) |p| std.mem.trimStart(u8, text[p + 1 ..], " ") else "";

        const margs = [_][]const u8{ pref.nick, uh, hand, text };
        _ = self.bot.binds.trigger("wspm", text, &fr, self.flagOpts(), &margs);
        const wargs = [_][]const u8{ pref.nick, uh, hand, rest };
        _ = self.bot.binds.trigger("wspr", cmd_tok, &fr, self.flagOpts(), &wargs);
    }

    fn handleTwitchTagEvent(self: *IrcClient, table: []const u8, msg: *const parser.Message) !void {
        const chan = msg.param(0) orelse "";
        const tdict = try buildTagsTclDictAlloc(self.allocator, msg);
        defer self.allocator.free(tdict);
        const empty_fr = core.flags.FlagRecord{};
        const args = [_][]const u8{ chan, tdict };
        _ = self.bot.binds.trigger(table, chan, &empty_fr, .{}, &args);
    }

    fn handleTwitchUserNotice(self: *IrcClient, msg: *const parser.Message) !void {
        const chan = msg.param(0) orelse "";
        const text = if (msg.params_len >= 2) msg.params_buf[1] else "";
        const tdict = try buildTagsTclDictAlloc(self.allocator, msg);
        defer self.allocator.free(tdict);
        const empty_fr = core.flags.FlagRecord{};
        const args = [_][]const u8{ chan, text, tdict };
        _ = self.bot.binds.trigger("usrntc", chan, &empty_fr, .{}, &args);
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const config_mod = @import("../config/root.zig");

fn testAllocCtx(allocator: std.mem.Allocator) !struct {
    cfg: config_mod.config.EggConfig,
    users: store.userdb.UserDb,
    chans: store.channels.ChannelDb,
    timers: core.timers.TimerManager,
    logger: core.logging.Logger,
    binds: script.binds.BindRegistry,
    traffic: net.socket.TrafficStats,

    fn deinit(self: *@This()) void {
        self.cfg.deinit();
        self.users.deinit();
        self.chans.deinit();
        self.timers.deinit();
        self.logger.deinit();
        self.binds.deinit();
    }
} {
    var cfg = try config_mod.config.EggConfig.initDefault(allocator);
    errdefer cfg.deinit();
    return .{
        .cfg = cfg,
        .users = store.userdb.UserDb.init(allocator),
        .chans = store.channels.ChannelDb.init(allocator),
        .timers = core.timers.TimerManager.init(allocator),
        .logger = core.logging.Logger.init(allocator),
        .binds = try script.binds.BindRegistry.initDefaults(allocator),
        .traffic = .{},
    };
}

test "IrcClient IRCv3 (ACCOUNT/CHGHOST/AWAY/BATCH/FAIL/730), IRCX, Twitch, and Flood binds" {
    const a = std.testing.allocator;
    var ctx = try testAllocCtx(a);
    defer ctx.deinit();

    const urec = try ctx.users.addUser("Alice", "alice!*@old.host", core.flags.USER_OP);
    _ = try urec.addAccount("alice_acct");

    var bot = try script.egg_api.BotState.init(a, &ctx.cfg, &ctx.users, &ctx.chans, &ctx.timers, &ctx.logger, &ctx.binds, &ctx.traffic);
    defer bot.deinit();

    const eng = try script.tcl_egg.TclEngine.init(a, &bot);
    defer eng.deinit();

    const setup_tcl =
        \\set events {}
        \\bind account - * on_acct
        \\proc on_acct {n h ha ch ac} { global events; lappend events "acct:$n:$ch:$ac" }
        \\bind chghost - * on_chg
        \\proc on_chg {n h ha ch nh} { global events; lappend events "chg:$n:$nh" }
        \\bind awaynotify - * on_away
        \\proc on_away {n h ha ch msg} { global events; lappend events "away:$n:$msg" }
        \\bind monitor - * on_mon
        \\proc on_mon {n on} { global events; lappend events "mon:$n:$on" }
        \\bind stdreply - * on_sr
        \\proc on_sr {t c code cx d tg} { global events; lappend events "sr:$t:$c:$code:$d" }
        \\bind batch - * on_batch
        \\proc on_batch {t r lines} { global events; lappend events "batch:$t:$r" }
        \\bind ccht - * on_ccht
        \\proc on_ccht {ch n} { global events; lappend events "ccht:$ch:$n" }
        \\bind wspr - !ping on_wspr
        \\proc on_wspr {n h ha rest} { global events; lappend events "wspr:$n:$rest" }
    ;
    a.free(try eng.eval(setup_tcl));

    var cli = try IrcClient.init(a, &bot, .{ .twitch_mode = true, .msg_rate_override_s = 0 });
    defer cli.deinit();

    try cli.handleLine(":irc.test 005 zigbot WHOX IRCX MODES=6 PREFIX=(qaohv)~&@%+ :are supported", 1000);
    try std.testing.expect(cli.isupport.whox);
    try std.testing.expect(cli.isupport.ircx);

    try cli.handleLine(":Alice!alice@old.host JOIN #zig * :Alice", 2000);
    try cli.handleLine(":Alice!alice@old.host ACCOUNT :alice_acct", 2100);
    try cli.handleLine(":Alice!alice@old.host CHGHOST ~ident new.host", 2200);
    try cli.handleLine(":Alice!~ident@new.host AWAY :lunch", 2300);
    try cli.handleLine(":irc.test 730 zigbot :Alice!~ident@new.host", 2400);
    try cli.handleLine(":irc.test FAIL JOIN NEED_KEY #zig :Channel requires key", 2500);
    try cli.handleLine(":irc.test BATCH +b1 chathistory #zig", 2600);
    try cli.handleLine("@batch=b1 :Alice!~ident@new.host PRIVMSG #zig :hello history", 2610);
    try cli.handleLine(":irc.test BATCH -b1", 2620);
    try cli.handleLine("@room-id=1 :tmi.twitch.tv CLEARCHAT #zig :baduser", 2700);
    try cli.handleLine(":Alice!~ident@new.host WHISPER zigbot :!ping test", 2800);

    const ev = try eng.eval("set events");
    defer a.free(ev);
    try std.testing.expect(std.mem.indexOf(u8, ev, "acct:Alice:#zig:alice_acct") != null);
    try std.testing.expect(std.mem.indexOf(u8, ev, "chg:Alice:Alice!~ident@new.host") != null);
    try std.testing.expect(std.mem.indexOf(u8, ev, "away:Alice:lunch") != null);
    try std.testing.expect(std.mem.indexOf(u8, ev, "mon:Alice:1") != null);
    try std.testing.expect(std.mem.indexOf(u8, ev, "sr:FAIL:JOIN:NEED_KEY:") != null);
    try std.testing.expect(std.mem.indexOf(u8, ev, "batch:chathistory:b1") != null);
    try std.testing.expect(std.mem.indexOf(u8, ev, "ccht:#zig:baduser") != null);
    try std.testing.expect(std.mem.indexOf(u8, ev, "wspr:Alice:test") != null);
}

test "Live loopback mock-IRCd over Reactor with CAP 302 + SASL SCRAM-SHA-256 + WHOX + Tcl pub bind" {
    const a = std.testing.allocator;
    var ctx = try testAllocCtx(a);
    defer ctx.deinit();

    _ = try ctx.chans.addChannel("#zig");

    var bot = try script.egg_api.BotState.init(a, &ctx.cfg, &ctx.users, &ctx.chans, &ctx.timers, &ctx.logger, &ctx.binds, &ctx.traffic);
    defer bot.deinit();

    const eng = try script.tcl_egg.TclEngine.init(a, &bot);
    defer eng.deinit();

    a.free(try eng.eval(
        \\bind pub - !hello pub_hello
        \\proc pub_hello {nick uhost hand chan text} {
        \\  putserv "PRIVMSG $chan :hi $nick ($text)"
        \\  return 1
        \\}
    ));

    var listener = try net.socket.ListenerSocket.bindAndListen(core.cidr.IpAddr.parse("127.0.0.1").?, 0, 8);
    defer listener.deinit();

    var reactor = try net.reactor.Reactor.init(a, 64);
    defer reactor.deinit();

    var cli = try IrcClient.init(a, &bot, .{
        .msg_rate_override_s = 0,
        .sasl = .{
            .mechanism = .scram_sha_256,
            .username = "zigbot",
            .password = "secretpass",
        },
    });
    defer cli.deinit();

    try cli.connectDirect(core.cidr.IpAddr.parse("127.0.0.1").?, "127.0.0.1", listener.port, false, "", &reactor);

    var srv_fd: std.posix.fd_t = -1;
    for (0..50) |_| {
        if (try listener.accept()) |acc| {
            srv_fd = acc.fd;
            break;
        }
        net.socket.sleepMs(1);
    }
    try std.testing.expect(srv_fd >= 0);
    defer net.socket.closeFd(srv_fd);

    var srv_lb = net.socket.LineBuffer.init(a, 4096);
    defer srv_lb.deinit();
    var srv_wq = net.socket.WriteQueue.init(a, 8192);
    defer srv_wq.deinit();

    // Server SCRAM state
    var stage: u8 = 0;
    var client_nonce: []u8 = &.{};
    defer if (client_nonce.len > 0) a.free(client_nonce);
    var client_first_bare: []u8 = &.{};
    defer if (client_first_bare.len > 0) a.free(client_first_bare);
    var server_first: []u8 = &.{};
    defer if (server_first.len > 0) a.free(server_first);
    var got_pub_reply = false;

    var events_buf: [16]net.reactor.Event = undefined;
    var rbuf: [4096]u8 = undefined;

    for (0..200) |iter| {
        const now_ms: i64 = @as(i64, @intCast(iter)) * 10 + 1000;
        const evs = try reactor.poll(&events_buf, 10);
        var w_ready = true;
        for (evs) |ev| {
            if (ev.writable) w_ready = true;
        }
        try cli.step(now_ms, w_ready);

        // Read everything client sent to mock IRCd
        while (try net.socket.readNonBlocking(srv_fd, &rbuf)) |n| {
            if (n == 0) break;
            try srv_lb.push(rbuf[0..n]);
        }

        while (try srv_lb.nextLine()) |line| {
            defer a.free(line);
            if (stage == 0 and std.mem.eql(u8, line, "CAP LS 302")) {
                try srv_wq.enqueue(":mock.irc CAP * LS :multi-prefix extended-join sasl=SCRAM-SHA-256\r\n");
                stage = 1;
            } else if (stage == 1 and std.mem.startsWith(u8, line, "CAP REQ :")) {
                try srv_wq.enqueue(":mock.irc CAP * ACK :multi-prefix extended-join sasl\r\n");
                stage = 2;
            } else if (stage == 2 and std.mem.eql(u8, line, "AUTHENTICATE SCRAM-SHA-256")) {
                try srv_wq.enqueue("AUTHENTICATE +\r\n");
                stage = 3;
            } else if (stage == 3 and std.mem.startsWith(u8, line, "AUTHENTICATE ")) {
                const c1_b64 = line["AUTHENTICATE ".len..];
                const c1_plain = try a.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(c1_b64));
                defer a.free(c1_plain);
                try std.base64.standard.Decoder.decode(c1_plain, c1_b64);
                client_first_bare = try a.dupe(u8, c1_plain[3..]); // strip `n,,`
                const r_idx = std.mem.indexOf(u8, client_first_bare, ",r=").?;
                client_nonce = try a.dupe(u8, client_first_bare[r_idx + 3 ..]);

                var salt_b64: [32]u8 = undefined;
                const sb = std.base64.standard.Encoder.encode(&salt_b64, "saltsaltsaltsalt");
                server_first = try std.fmt.allocPrint(a, "r={s}SRVN,s={s},i=128", .{ client_nonce, sb });
                const sf_b64 = try a.alloc(u8, std.base64.standard.Encoder.calcSize(server_first.len));
                defer a.free(sf_b64);
                _ = std.base64.standard.Encoder.encode(sf_b64, server_first);
                const out_l = try std.fmt.allocPrint(a, "AUTHENTICATE {s}\r\n", .{sf_b64});
                defer a.free(out_l);
                try srv_wq.enqueue(out_l);
                stage = 4;
            } else if (stage == 4 and std.mem.startsWith(u8, line, "AUTHENTICATE ")) {
                const c2_b64 = line["AUTHENTICATE ".len..];
                const c2_plain = try a.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(c2_b64));
                defer a.free(c2_plain);
                try std.base64.standard.Decoder.decode(c2_plain, c2_b64);
                const p_idx = std.mem.indexOf(u8, c2_plain, ",p=").?;
                const cf_wo_proof = c2_plain[0..p_idx];

                const auth_msg = try std.fmt.allocPrint(a, "{s},{s},{s}", .{ client_first_bare, server_first, cf_wo_proof });
                defer a.free(auth_msg);
                var salted: [32]u8 = undefined;
                var skey: [32]u8 = undefined;
                var ssig: [32]u8 = undefined;
                try std.crypto.pwhash.pbkdf2(&salted, "secretpass", "saltsaltsaltsalt", 128, std.crypto.auth.hmac.sha2.HmacSha256);
                std.crypto.auth.hmac.sha2.HmacSha256.create(&skey, "Server Key", &salted);
                std.crypto.auth.hmac.sha2.HmacSha256.create(&ssig, auth_msg, &skey);
                var vb64: [64]u8 = undefined;
                const vs = std.base64.standard.Encoder.encode(&vb64, &ssig);
                const sfinal = try std.fmt.allocPrint(a, "v={s}", .{vs});
                defer a.free(sfinal);
                const sf2_b64 = try a.alloc(u8, std.base64.standard.Encoder.calcSize(sfinal.len));
                defer a.free(sf2_b64);
                _ = std.base64.standard.Encoder.encode(sf2_b64, sfinal);
                const out_l2 = try std.fmt.allocPrint(a, "AUTHENTICATE {s}\r\n:mock.irc 903 zigbot :SASL auth succeeded\r\n", .{sf2_b64});
                defer a.free(out_l2);
                try srv_wq.enqueue(out_l2);
                stage = 5;
            } else if (stage == 5 and std.mem.eql(u8, line, "CAP END")) {
                try srv_wq.enqueue(
                    ":mock.irc 001 zigbot :Welcome to mock.irc\r\n" ++
                        ":mock.irc 005 zigbot WHOX PREFIX=(qaohv)~&@%+ MODES=4 :are supported\r\n",
                );
                stage = 6;
            } else if (stage == 6 and std.mem.eql(u8, line, "JOIN #zig")) {
                try srv_wq.enqueue(
                    ":zigbot!~zig@localhost JOIN #zig * :Zigdrop\r\n" ++
                        ":mock.irc 353 zigbot = #zig :@Alice zigbot\r\n" ++
                        ":mock.irc 366 zigbot #zig :End of /NAMES list.\r\n",
                );
                stage = 7;
            } else if (stage == 7 and std.mem.startsWith(u8, line, "WHO #zig")) {
                try srv_wq.enqueue(
                    ":mock.irc 354 zigbot 222 #zig ~alice example.org Alice H@ alice_acct\r\n" ++
                        ":mock.irc 315 zigbot #zig :End of /WHO list.\r\n" ++
                        ":Alice!~alice@example.org PRIVMSG #zig :!hello world\r\n",
                );
                stage = 8;
            } else if (stage == 8 and std.mem.eql(u8, line, "PRIVMSG #zig :hi Alice (world)")) {
                got_pub_reply = true;
            }
        }
        _ = try srv_wq.flush(srv_fd);
        if (got_pub_reply) break;
    }

    try std.testing.expect(got_pub_reply);
    try std.testing.expect(cli.sasl.?.state == .authenticated);
    const alice_live = cli.findChannel("#zig").?.findMember("Alice").?;
    try std.testing.expect(alice_live.op);
    try std.testing.expectEqualStrings("alice_acct", alice_live.account);
    try std.testing.expectEqualStrings("~alice@example.org", alice_live.userhost);
}
