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
    resolving_dns,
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
    admin: bool = false,
    away: bool = false,
    is_bot: bool = false,
    wasop: bool = false,
    washalfop: bool = false,
    split: bool = false,
    split_at: i64 = 0,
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
            .admin = self.admin,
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

pub const PendingAop = struct {
    nick: []u8,
    mode: u8,
    ready_at: i64,
};

pub const PendingKick = struct {
    nick: []u8,
    reason: []u8,
};

pub const ChannelRuntime = struct {
    allocator: std.mem.Allocator,
    dname: []u8,
    topic: []u8,
    mode_str: []u8,
    joined: bool = false,
    juped: bool = false,
    synced_who: bool = false,
    pending_who: bool = false,
    members: std.ArrayList(LiveMember) = .empty,
    batcher: queue_mod.ModeBatcher,
    flood: FloodTracker = .{},
    pending_aops: std.ArrayList(PendingAop) = .empty,
    pending_kicks: std.ArrayList(PendingKick) = .empty,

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
        for (self.pending_aops.items) |a| self.allocator.free(a.nick);
        self.pending_aops.deinit(self.allocator);
        for (self.pending_kicks.items) |k| {
            self.allocator.free(k.nick);
            self.allocator.free(k.reason);
        }
        self.pending_kicks.deinit(self.allocator);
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
    worker_pool: ?*net.worker_pool.WorkerPool = null,
    dns_req_id: u64 = 0,
    pending_dns_host: []u8,
    pending_dns_port: u16 = 0,
    pending_dns_tls: bool = false,
    pending_dns_pass: []u8,
    proxy_active: bool = false,
    proxy_kind: net.socket.ProxyKind = .socks5,
    proxy_tcp_port: u16 = 0,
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
    last_minute_tick_s: i64 = 0,
    connect_started_ms: i64 = 0,
    awaiting_pong: bool = false,
    reconnect_after_ms: i64 = 0,

    channels: std.ArrayList(ChannelRuntime) = .empty,
    batches: std.StringHashMapUnmanaged(BatchAccum) = .{},
    last_info_at: std.StringHashMapUnmanaged(i64) = .{},
    msg_flood: FloodWindow = .{},
    ctcp_flood: FloodWindow = .{},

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
            .pending_dns_host = try allocator.dupe(u8, ""),
            .pending_dns_pass = try allocator.dupe(u8, ""),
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
        self.bot.hooks.irc_ctx = self;
        self.bot.hooks.jump_fn = jumpHookCallback;
        self.bot.hooks.irc_call_fn = ircCallCallback;
    }

    fn jumpHookCallback(ctx: ?*anyopaque, host: []const u8, port: u16, pass: []const u8) void {
        const self: *IrcClient = @ptrCast(@alignCast(ctx.?));
        self.jump(host, port, pass) catch {};
    }

    fn ircCallCallback(
        ctx: ?*anyopaque,
        allocator: std.mem.Allocator,
        cmd: []const u8,
        args: []const script.egg_api.EggValue,
    ) anyerror!script.egg_api.EggValue {
        const self: *IrcClient = @ptrCast(@alignCast(ctx.?));
        _ = allocator;
        if (std.mem.eql(u8, cmd, "pushmode")) {
            if (args.len < 2) return error.InvalidArgs;
            const cn = try args[0].toStringAlloc(self.allocator);
            defer self.allocator.free(cn);
            const mode_s = try args[1].toStringAlloc(self.allocator);
            defer self.allocator.free(mode_s);
            const arg_s = if (args.len > 2) try args[2].toStringAlloc(self.allocator) else try self.allocator.dupe(u8, "");
            defer self.allocator.free(arg_s);
            const ch = self.findChannel(cn) orelse {
                const line = if (arg_s.len > 0)
                    try std.fmt.allocPrint(self.allocator, "MODE {s} {s} {s}", .{ cn, mode_s, arg_s })
                else
                    try std.fmt.allocPrint(self.allocator, "MODE {s} {s}", .{ cn, mode_s });
                defer self.allocator.free(line);
                try self.bot.enqueueLine(.mode, line);
                return .none;
            };
            var adding = true;
            for (mode_s) |mc| {
                if (mc == '+') {
                    adding = true;
                } else if (mc == '-') {
                    adding = false;
                } else {
                    try ch.batcher.pushMode(adding, mc, if (arg_s.len > 0) arg_s else null);
                }
            }
            return .none;
        } else if (std.mem.eql(u8, cmd, "flushmode")) {
            if (args.len < 1) return error.InvalidArgs;
            const cn = try args[0].toStringAlloc(self.allocator);
            defer self.allocator.free(cn);
            if (self.findChannel(cn)) |ch| {
                try self.flushChannelBatcher(ch);
            }
            return .none;
        }
        return .none;
    }

    pub fn deinit(self: *IrcClient) void {
        if (self.bot.hooks.irc_ctx == @as(?*anyopaque, self)) {
            if (self.bot.hooks.jump_fn == jumpHookCallback) self.bot.hooks.jump_fn = null;
            if (self.bot.hooks.irc_call_fn == ircCallCallback) self.bot.hooks.irc_call_fn = null;
            self.bot.hooks.irc_ctx = null;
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
        self.allocator.free(self.pending_dns_host);
        self.allocator.free(self.pending_dns_pass);
        if (self.sasl) |*sc| sc.deinit();
        self.isupport.deinit();
        self.queue.deinit();
        self.line_buf.deinit();
        self.write_q.deinit();
        self.msg_flood.deinit(self.allocator);
        self.ctcp_flood.deinit(self.allocator);
        var lit = self.last_info_at.iterator();
        while (lit.next()) |e| self.allocator.free(e.key_ptr.*);
        self.last_info_at.deinit(self.allocator);
    }

    fn nicksEqual(self: *const IrcClient, a: []const u8, b: []const u8) bool {
        if (!self.bot.config.irc.rfc_compliant) return std.ascii.eqlIgnoreCase(a, b);
        return core.rfc1459.eqlMapped(a, b, self.isupport.casemapping);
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
            @intCast(@min(@max(self.bot.config.behaviour.stack_limit, 1), 32)),
            self.bot.config.irc.mode_buf_length,
        ));
        var cr_ptr = &self.channels.items[self.channels.items.len - 1];
        cr_ptr.batcher.prevent_mixing = self.bot.config.irc.prevent_mixing;
        return cr_ptr;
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
        self.dns_req_id +%= 1;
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
        return self.connectDirectWithProxy(ip, port, host_label, port, use_tls, password, null, reactor_opt);
    }

    fn connectDirectWithProxy(
        self: *IrcClient,
        tcp_ip: core.cidr.IpAddr,
        tcp_port: u16,
        host_label: []const u8,
        dest_port: u16,
        use_tls: bool,
        password: []const u8,
        proxy_kind_opt: ?net.socket.ProxyKind,
        reactor_opt: ?*net.reactor.Reactor,
    ) !void {
        self.closeSocket();

        const host_dup = try self.allocator.dupe(u8, host_label);
        self.allocator.free(self.active_host);
        self.active_host = host_dup;
        const pass_dup = try self.allocator.dupe(u8, password);
        self.allocator.free(self.active_pass);
        self.active_pass = pass_dup;
        self.active_port = dest_port;
        self.is_tls = use_tls;
        if (proxy_kind_opt) |pk| {
            self.proxy_active = true;
            self.proxy_kind = pk;
            self.proxy_tcp_port = tcp_port;
        } else {
            self.proxy_active = false;
            self.proxy_tcp_port = 0;
        }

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

        const local_ip = net.socket.selectLocalBind(tcp_ip, self.bot.config.network.vhost4, self.bot.config.network.vhost6);

        const conn = try net.socket.connectNonBlocking(tcp_ip, tcp_port, local_ip);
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
            self.connect_started_ms = self.last_recv_ms;
        }
    }

    fn onIrcDnsResolved(raw: ?*anyopaque, req_id: u64, _: []const u8, addr_opt: ?core.cidr.IpAddr) void {
        const self: *IrcClient = @ptrCast(@alignCast(raw.?));
        if (req_id != self.dns_req_id or self.conn_state != .resolving_dns) return;
        const r = self.reactor;
        if (addr_opt) |ip| {
            const h = self.allocator.dupe(u8, self.pending_dns_host) catch return;
            defer self.allocator.free(h);
            const p = self.allocator.dupe(u8, self.pending_dns_pass) catch return;
            defer self.allocator.free(p);
            const port = self.pending_dns_port;
            const use_tls = self.pending_dns_tls;
            const pkind: ?net.socket.ProxyKind = if (self.proxy_active) self.proxy_kind else null;
            const tcp_port = if (self.proxy_active) self.proxy_tcp_port else port;
            self.connectDirectWithProxy(ip, tcp_port, h, port, use_tls, p, pkind, r) catch {
                self.conn_state = .disconnected;
                const now_ms = platform.realtimeMillis();
                self.reconnect_after_ms = now_ms + @as(i64, @max(self.bot.config.irc.server_cycle_wait, 5)) * 1000;
            };
        } else {
            self.conn_state = .disconnected;
            const now_ms = platform.realtimeMillis();
            self.reconnect_after_ms = now_ms + @as(i64, @max(self.bot.config.irc.server_cycle_wait, 5)) * 1000;
        }
    }

    fn startConnectHost(
        self: *IrcClient,
        host: []const u8,
        port: u16,
        use_tls: bool,
        password: []const u8,
        reactor_opt: ?*net.reactor.Reactor,
    ) !void {
        const proxy_spec = net.socket.parseFirewallSpec(self.bot.config.network.firewall);
        const resolve_target = if (proxy_spec) |ps| ps.host else host;

        if (self.worker_pool) |wp| {
            self.closeSocket();
            const hdup = try self.allocator.dupe(u8, host);
            self.allocator.free(self.pending_dns_host);
            self.pending_dns_host = hdup;
            const pdup = try self.allocator.dupe(u8, password);
            self.allocator.free(self.pending_dns_pass);
            self.pending_dns_pass = pdup;
            self.pending_dns_port = port;
            self.pending_dns_tls = use_tls;
            if (proxy_spec) |ps| {
                self.proxy_active = true;
                self.proxy_kind = ps.kind;
                self.proxy_tcp_port = ps.port;
            } else {
                self.proxy_active = false;
                self.proxy_tcp_port = 0;
            }
            self.reactor = reactor_opt;
            self.dns_req_id +%= 1;
            const req_id = self.dns_req_id;
            self.conn_state = .resolving_dns;
            _ = wp.resolveHostAsync(resolve_target, self.bot.config.network.prefer_ipv6, req_id, onIrcDnsResolved, self) catch {
                self.conn_state = .disconnected;
                return error.HostNotResolved;
            };
            return;
        }
        const ip = try net.dns.resolveHostSync(self.allocator, resolve_target, self.bot.config.network.prefer_ipv6);
        if (proxy_spec) |ps| {
            try self.connectDirectWithProxy(ip, ps.port, host, port, use_tls, password, ps.kind, reactor_opt);
        } else {
            try self.connectDirect(ip, host, port, use_tls, password, reactor_opt);
        }
    }

    pub fn connectNextServer(self: *IrcClient, reactor_opt: ?*net.reactor.Reactor) !void {
        if (self.servers.items.len == 0) return error.NoServersConfigured;
        if (self.server_idx >= self.servers.items.len) self.server_idx = 0;
        const srv = self.servers.items[self.server_idx];
        self.server_idx = (self.server_idx + 1) % self.servers.items.len;

        try self.startConnectHost(srv.host, srv.port, srv.use_tls, srv.password, reactor_opt);
    }

    pub fn jump(self: *IrcClient, host: []const u8, port: u16, pass: []const u8) !void {
        const prev_reactor = self.reactor;
        self.closeSocket();
        if (host.len > 0) {
            const p = if (port > 0) port else self.bot.config.network.default_port;
            self.startConnectHost(host, p, self.is_tls, pass, prev_reactor) catch {
                if (self.servers.items.len > 0) {
                    try self.connectNextServer(prev_reactor);
                }
            };
            return;
        }
        if (self.servers.items.len > 0) {
            try self.connectNextServer(prev_reactor);
        }
    }

    fn onTcpConnected(self: *IrcClient) !void {
        if (self.proxy_active) {
            self.proxy_active = false;
            try net.socket.negotiateProxySync(self.fd, self.proxy_kind, self.active_host, null, self.active_port, 5000);
        }
        if (self.is_tls) {
            const ctx = self.opts.tls_ctx orelse return error.MissingTlsContext;
            self.tls = try net.tls_stream.TlsStream.initClient(self.allocator, ctx, .{
                .server_name = self.active_host,
                .verify_flags = @truncate(self.bot.config.ssl.verify_server),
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
                var sbuf: [24]u8 = undefined;
                const sock_s = std.fmt.bufPrint(&sbuf, "{d}", .{self.fd}) catch "0";
                const empty_fr = core.flags.FlagRecord{};
                _ = self.bot.binds.trigger("tls", sock_s, &empty_fr, .{}, &.{sock_s});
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

    fn sendNickCommand(self: *IrcClient, target_nick_raw: []const u8) !void {
        const max_len: usize = if (self.bot.config.irc.nick_len > 0) @intCast(self.bot.config.irc.nick_len) else target_nick_raw.len;
        const target_nick = target_nick_raw[0..@min(target_nick_raw.len, @max(max_len, 1))];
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
            if (self.connect_started_ms == 0) self.connect_started_ms = now_ms;
            if (!writable_ready) {
                const cto = self.bot.config.network.connect_timeout;
                if (cto > 0 and self.connect_started_ms > 0 and (now_ms - self.connect_started_ms) >= @as(i64, cto) * 1000) {
                    self.closeSocket();
                    self.reconnect_after_ms = now_ms + @as(i64, self.bot.config.irc.server_cycle_wait) * 1000;
                    return error.ConnectionTimedOut;
                }
                return;
            }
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

        // Flush delayed auto-ops, batched kicks/modes, and script-staged lines before draining queue.
        const now_s = @divTrunc(now_ms, 1000);
        try self.processAopDelays(now_s);
        try self.flushAllKicks();
        try self.flushAllModeBatchers();
        if (self.last_minute_tick_s == 0 or (now_s - self.last_minute_tick_s) >= 60) {
            self.last_minute_tick_s = now_s;
            try self.tickMinute(now_s);
        }

        // Pull script-staged lines (putserv/putquick/puthelp/putnow) into IrcQueue and flush ready lines.
        try self.queue.pullFromBotState(self.bot);
        const flushed1 = try self.queue.flushToWriteQueue(now_ms, &self.write_q, self.bot.binds, self.bot.traffic);
        if (flushed1 > 0) {
            if (self.bot.hooks.mod_hook_fn) |mf| mf(self.bot.hooks.mod_ctx, 108); // HOOK_QSERV
        }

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
        try self.flushAllKicks();
        try self.flushAllModeBatchers();
        try self.queue.pullFromBotState(self.bot);
        const flushed2 = try self.queue.flushToWriteQueue(now_ms, &self.write_q, self.bot.binds, self.bot.traffic);
        if (flushed2 > 0) {
            if (self.bot.hooks.mod_hook_fn) |mf| mf(self.bot.hooks.mod_ctx, 108); // HOOK_QSERV
        }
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
            self.bot.ircx_enabled = true;
        } else if (std.mem.eql(u8, cmd, "437")) {
            if (msg.param(1)) |target| {
                if (target.len > 0 and self.isupport.isChanPrefix(target[0])) {
                    try self.markChannelJuped(target, true);
                } else {
                    try self.handleNickInUse();
                }
            }
        } else if (std.mem.eql(u8, cmd, "433") or std.mem.eql(u8, cmd, "432") or std.mem.eql(u8, cmd, "436")) {
            try self.handleNickInUse();
        } else if (std.ascii.eqlIgnoreCase(cmd, "ERROR")) {
            if (self.bot.config.behaviour.serverror_quit) {
                self.bot.logger.putLog(core.flags.LOG_SERV, "*", "Server error: {s}", .{msg.trailing()});
                self.closeSocket();
                return error.ServerDisconnected;
            }
        } else if (std.mem.eql(u8, cmd, "471") or std.mem.eql(u8, cmd, "473") or std.mem.eql(u8, cmd, "474") or std.mem.eql(u8, cmd, "475")) {
            try self.handleNeedNumeric(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "JOIN")) {
            try self.handleJoin(&msg, now_s);
        } else if (std.ascii.eqlIgnoreCase(cmd, "PART")) {
            try self.handlePart(&msg);
        } else if (std.ascii.eqlIgnoreCase(cmd, "QUIT")) {
            try self.handleQuit(&msg, now_s);
        } else if (std.ascii.eqlIgnoreCase(cmd, "NICK")) {
            try self.handleNick(&msg, now_s);
        } else if (std.ascii.eqlIgnoreCase(cmd, "KICK")) {
            try self.handleKick(&msg, now_s);
        } else if (std.ascii.eqlIgnoreCase(cmd, "MODE")) {
            try self.handleMode(&msg, now_s);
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
            try self.handleNotice(&msg, now_s, tag_acct);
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

    fn isIgnored(self: *const IrcClient, full_uhost: []const u8, now_s: i64) bool {
        if (self.bot.config.behaviour.trigger_on_ignore) return false;
        return self.bot.users.ignores.isIgnoredAt(full_uhost, now_s);
    }

    fn botIsOpOn(self: *const IrcClient, ch: *ChannelRuntime) bool {
        const bm = ch.findMember(self.bot.botnick) orelse return false;
        return bm.op or bm.owner;
    }

    fn isUserOp(fr: *const core.flags.FlagRecord) bool {
        const m = core.flags.USER_OP | core.flags.USER_MASTER | core.flags.USER_OWNER;
        return ((fr.global | fr.chan) & m) != 0;
    }

    fn isUserHalfop(fr: *const core.flags.FlagRecord) bool {
        return isUserOp(fr) or (((fr.global | fr.chan) & core.flags.USER_HALFOP) != 0);
    }

    fn isUserVoice(fr: *const core.flags.FlagRecord) bool {
        const m = core.flags.USER_VOICE | core.flags.USER_GVOICE | core.flags.USER_FRIEND;
        return ((fr.global | fr.chan) & m) != 0;
    }

    fn isUserExempt(fr: *const core.flags.FlagRecord) bool {
        const m = core.flags.USER_FRIEND | core.flags.USER_EXEMPT | core.flags.USER_OP | core.flags.USER_MASTER | core.flags.USER_OWNER;
        return ((fr.global | fr.chan) & m) != 0;
    }

    fn isUserDeop(fr: *const core.flags.FlagRecord) bool {
        return ((fr.global | fr.chan) & core.flags.USER_DEOP) != 0;
    }

    fn isUserQuiet(fr: *const core.flags.FlagRecord) bool {
        return ((fr.global | fr.chan) & core.flags.USER_QUIET) != 0;
    }

    fn isHostBanned(self: *const IrcClient, crec: *const store.channels.ChannelRecord, full_uhost: []const u8) bool {
        if (crec.exempts.matches(full_uhost) or self.bot.channels.global_exempts.matches(full_uhost)) return false;
        return crec.bans.matches(full_uhost) or self.bot.channels.global_bans.matches(full_uhost);
    }

    fn enqueueChannelMode(self: *IrcClient, chan: []const u8, mode_str: []const u8, arg: []const u8) void {
        if (arg.len > 0) {
            self.sendFmt(.mode, "MODE {s} {s} {s}", .{ chan, mode_str, arg }) catch {};
        } else {
            self.sendFmt(.mode, "MODE {s} {s}", .{ chan, mode_str }) catch {};
        }
    }

    fn enqueueChannelKick(self: *IrcClient, chan: []const u8, nick: []const u8, reason: []const u8) void {
        if (self.bot.config.irc.kick_method > 1) {
            if (self.findChannel(chan)) |ch| {
                const ndup = self.allocator.dupe(u8, nick) catch return;
                const rdup = self.allocator.dupe(u8, reason) catch {
                    self.allocator.free(ndup);
                    return;
                };
                ch.pending_kicks.append(self.allocator, .{ .nick = ndup, .reason = rdup }) catch {
                    self.allocator.free(ndup);
                    self.allocator.free(rdup);
                };
                return;
            }
        }
        self.sendFmt(.mode, "KICK {s} {s} :{s}", .{ chan, nick, reason }) catch {};
    }

    pub fn flushChannelBatcher(self: *IrcClient, ch: *ChannelRuntime) !void {
        ch.batcher.modes_per_line = @intCast(@min(@max(self.bot.config.behaviour.stack_limit, 1), 32));
        ch.batcher.prevent_mixing = self.bot.config.irc.prevent_mixing;
        var lines = try ch.batcher.flushLines(self.allocator, ch.dname);
        defer {
            for (lines.items) |l| self.allocator.free(l);
            lines.deinit(self.allocator);
        }
        for (lines.items) |line| {
            _ = self.queue.enqueue(.mode, line, self.bot.binds) catch {};
        }
    }

    pub fn flushAllModeBatchers(self: *IrcClient) !void {
        for (self.channels.items) |*ch| {
            try self.flushChannelBatcher(ch);
        }
    }

    pub fn flushChannelKicks(self: *IrcClient, ch: *ChannelRuntime) !void {
        const limit: usize = if (self.bot.config.behaviour.optimize_kicks != 0)
            @max(@as(usize, self.bot.config.irc.kick_method), 1)
        else
            1;
        while (ch.pending_kicks.items.len > 0) {
            const first = ch.pending_kicks.items[0];
            var nicks: std.ArrayList(u8) = .empty;
            defer nicks.deinit(self.allocator);
            try nicks.appendSlice(self.allocator, first.nick);
            const reason = try self.allocator.dupe(u8, first.reason);
            defer self.allocator.free(reason);

            self.allocator.free(first.nick);
            self.allocator.free(first.reason);
            _ = ch.pending_kicks.orderedRemove(0);

            var count: usize = 1;
            var idx: usize = 0;
            while (idx < ch.pending_kicks.items.len and count < limit) {
                if (std.mem.eql(u8, ch.pending_kicks.items[idx].reason, reason)) {
                    const k = ch.pending_kicks.orderedRemove(idx);
                    try nicks.append(self.allocator, ',');
                    try nicks.appendSlice(self.allocator, k.nick);
                    self.allocator.free(k.nick);
                    self.allocator.free(k.reason);
                    count += 1;
                } else {
                    idx += 1;
                }
            }
            try self.sendFmt(.mode, "KICK {s} {s} :{s}", .{ ch.dname, nicks.items, reason });
        }
    }

    pub fn flushAllKicks(self: *IrcClient) !void {
        for (self.channels.items) |*ch| {
            try self.flushChannelKicks(ch);
        }
    }

    fn processAopDelays(self: *IrcClient, now_s: i64) !void {
        for (self.channels.items) |*ch| {
            var i: usize = 0;
            while (i < ch.pending_aops.items.len) {
                if (now_s >= ch.pending_aops.items[i].ready_at) {
                    const item = ch.pending_aops.orderedRemove(i);
                    defer self.allocator.free(item.nick);
                    if (self.botIsOpOn(ch)) {
                        try ch.batcher.pushMode(true, item.mode, item.nick);
                    }
                } else {
                    i += 1;
                }
            }
        }
    }

    pub fn isNetsplitQuit(reason: []const u8) bool {
        const trimmed = core.misc.rmSpace(reason);
        const sp = std.mem.indexOfScalar(u8, trimmed, ' ') orelse return false;
        const s1 = trimmed[0..sp];
        const s2 = core.misc.rmSpace(trimmed[sp + 1 ..]);
        if (s2.len == 0 or std.mem.indexOfAny(u8, s2, " \t") != null) return false;
        inline for (.{ s1, s2 }) |tok| {
            const dot = std.mem.indexOfScalar(u8, tok, '.') orelse return false;
            if (dot == 0 or dot == tok.len - 1) return false;
        }
        return true;
    }

    fn markChannelJuped(self: *IrcClient, chan: []const u8, juped: bool) !void {
        if (self.findChannel(chan)) |ch| ch.juped = juped;
        var it = self.bot.live_juped.iterator();
        while (it.next()) |e| {
            if (core.rfc1459.eql(e.key_ptr.*, chan)) {
                e.value_ptr.* = juped;
                return;
            }
        }
        if (juped) {
            try self.bot.live_juped.put(self.bot.allocator, try self.bot.allocator.dupe(u8, chan), true);
        }
    }

    pub fn tickMinute(self: *IrcClient, now_s: i64) !void {
        const wait_split: i64 = @intCast(@max(self.bot.config.behaviour.wait_split, 1));
        for (self.channels.items) |*ch| {
            // Expire netsplit members past wait-split
            var mi: usize = 0;
            var changed = false;
            while (mi < ch.members.items.len) {
                const m = &ch.members.items[mi];
                if (m.split and (now_s - m.split_at) >= wait_split) {
                    var removed = ch.members.orderedRemove(mi);
                    try self.syncChannelToBotState(ch);
                    removed.deinit();
                    changed = true;
                } else {
                    mi += 1;
                }
            }
            if (changed) {
                self.checkCycleOnEmpty(ch);
            }

            if (!ch.joined or !self.botIsOpOn(ch)) continue;
            const crec = self.bot.channels.findByDname(ch.dname) orelse continue;

            if (crec.flags.dynamicbans and crec.ban_time > 0) {
                const max_age = @as(i64, crec.ban_time) * 60;
                var bi: usize = 0;
                while (bi < crec.bans.items.items.len) {
                    const b = crec.bans.items.items[bi];
                    if (!b.perm and !b.sticky and b.added > 0 and (now_s - b.added) >= max_age) {
                        try ch.batcher.pushMode(false, 'b', b.mask);
                        _ = crec.bans.remove(b.mask);
                    } else bi += 1;
                }
            }
            if (crec.flags.dynamicexempts and crec.exempt_time > 0) {
                const max_age = @as(i64, crec.exempt_time) * 60;
                var ei: usize = 0;
                while (ei < crec.exempts.items.items.len) {
                    const b = crec.exempts.items.items[ei];
                    if (!b.perm and !b.sticky and b.added > 0 and (now_s - b.added) >= max_age) {
                        try ch.batcher.pushMode(false, 'e', b.mask);
                        _ = crec.exempts.remove(b.mask);
                    } else ei += 1;
                }
            }
            if (crec.flags.dynamicinvites and crec.invite_time > 0) {
                const max_age = @as(i64, crec.invite_time) * 60;
                var ii: usize = 0;
                while (ii < crec.invites.items.items.len) {
                    const b = crec.invites.items.items[ii];
                    if (!b.perm and !b.sticky and b.added > 0 and (now_s - b.added) >= max_age) {
                        try ch.batcher.pushMode(false, 'I', b.mask);
                        _ = crec.invites.remove(b.mask);
                    } else ii += 1;
                }
            }
            try self.flushChannelBatcher(ch);
        }
    }

    fn applyFloodPenalty(
        self: *IrcClient,
        ch_opt: ?*ChannelRuntime,
        nick: []const u8,
        full_uhost: []const u8,
        fr: *const core.flags.FlagRecord,
        ftype: []const u8,
        now_s: i64,
    ) void {
        if (isUserExempt(fr)) return;
        if (std.mem.eql(u8, ftype, "msg") or std.mem.eql(u8, ftype, "ctcp")) {
            const mask = core.misc.maskAddr(self.allocator, full_uhost, 3) catch return;
            defer self.allocator.free(mask);
            const mins: i64 = @intCast(@max(self.bot.config.behaviour.ignore_time, 1));
            self.bot.users.ignores.add(mask, self.bot.effectiveBotnetNick(), "flood", now_s + mins * 60, now_s, false) catch {};
            return;
        }
        if (ch_opt) |ch| {
            if (!self.botIsOpOn(ch)) return;
            if (std.mem.eql(u8, ftype, "deop") or std.mem.eql(u8, ftype, "kick")) {
                self.enqueueChannelMode(ch.dname, "-o", nick);
                const mask = core.misc.maskAddr(self.allocator, full_uhost, 3) catch return;
                defer self.allocator.free(mask);
                self.enqueueChannelMode(ch.dname, "+b", mask);
            }
            if (!core.rfc1459.eqlMapped(nick, self.bot.botnick, self.isupport.casemapping)) {
                self.enqueueChannelKick(ch.dname, nick, "flood");
            }
        }
    }

    fn applyRevenge(
        self: *IrcClient,
        ch: *ChannelRuntime,
        crec: *store.channels.ChannelRecord,
        actor_nick: []const u8,
        actor_full: []const u8,
        actor_u: ?*store.userdb.UserRec,
        fr: *const core.flags.FlagRecord,
        now_s: i64,
        victim_is_bot: bool,
    ) void {
        const want_revenge = crec.flags.revenge or (victim_is_bot and crec.flags.revengebot);
        if (!want_revenge or isUserExempt(fr)) return;
        if (!self.botIsOpOn(ch)) return;
        if (self.nicksEqual(actor_nick, self.bot.botnick)) return;

        self.enqueueChannelMode(ch.dname, "-o", actor_nick);
        if (crec.revenge_mode >= 1) {
            if (actor_u) |u| {
                const cr = u.getOrAddChanRec(ch.dname) catch null;
                if (cr) |rec| rec.flags |= core.flags.USER_DEOP;
            }
        }
        if (crec.revenge_mode >= 2) {
            self.enqueueChannelKick(ch.dname, actor_nick, "revenge");
        }
        if (crec.revenge_mode >= 3) {
            const mask = core.misc.maskAddr(self.allocator, actor_full, crec.ban_type) catch return;
            defer self.allocator.free(mask);
            crec.bans.add(mask, self.bot.effectiveBotnetNick(), "revenge", now_s + @as(i64, crec.ban_time) * 60, now_s, now_s, crec.ban_time == 0, false) catch {};
            self.enqueueChannelMode(ch.dname, "+b", mask);
        }
    }

    fn enforceMemberJoin(
        self: *IrcClient,
        ch: *ChannelRuntime,
        crec: *const store.channels.ChannelRecord,
        m: *LiveMember,
        u_opt: ?*store.userdb.UserRec,
        full_uhost: []const u8,
    ) void {
        const fr = self.buildFlagRec(u_opt, ch.dname);
        const bot_opped = self.botIsOpOn(ch);

        if (bot_opped and self.isHostBanned(crec, full_uhost)) {
            if (!(crec.flags.dontkickops and isUserOp(&fr))) {
                const mask = core.misc.maskAddr(self.allocator, full_uhost, crec.ban_type) catch null;
                if (mask) |mk| {
                    defer self.allocator.free(mk);
                    self.enqueueChannelMode(ch.dname, "+b", mk);
                }
                self.enqueueChannelKick(ch.dname, m.nick, "banned");
                return;
            }
        }

        if (bot_opped and u_opt != null) {
            const want_op = crec.flags.autoop and !isUserDeop(&fr) and !m.op and
                (isUserOp(&fr) or ((fr.global | fr.chan) & core.flags.USER_AUTOOP) != 0);
            const want_hop = !want_op and crec.flags.autohalfop and !isUserDeop(&fr) and !m.op and !m.halfop and
                (isUserHalfop(&fr) or ((fr.global | fr.chan) & core.flags.USER_AUTOHALFOP) != 0);
            const want_voice = !want_op and !want_hop and crec.flags.autovoice and !isUserQuiet(&fr) and !m.voice and isUserVoice(&fr);

            if (want_op or want_hop or want_voice) {
                const mch: u8 = if (want_op) 'o' else if (want_hop) 'h' else 'v';
                if ((crec.aop_min > 0 or crec.aop_max > 0) and want_op) {
                    const lo: u32 = crec.aop_min;
                    const hi: u32 = @max(lo, crec.aop_max);
                    const span: u32 = hi - lo + 1;
                    const now_s = self.bot.nowSeconds();
                    const delay: i64 = @intCast(lo + (@as(u32, @truncate(@as(u64, @bitCast(now_s)) ^ m.nick.len)) % span));
                    const ndup = self.allocator.dupe(u8, m.nick) catch null;
                    if (ndup) |n| {
                        ch.pending_aops.append(self.allocator, .{
                            .nick = n,
                            .mode = mch,
                            .ready_at = now_s + delay,
                        }) catch self.allocator.free(n);
                    }
                } else {
                    const mstr = [_]u8{ '+', mch };
                    self.enqueueChannelMode(ch.dname, &mstr, m.nick);
                }
            }
        }

        if (crec.flags.greet) {
            if (u_opt) |u| {
                const cinfo: ?[]const u8 = if (self.bot.config.irc.no_chanrec_info)
                    null
                else if (u.getChanRec(ch.dname)) |cr|
                    cr.info
                else
                    null;
                const greeting = cinfo orelse u.info;
                if (greeting) |g| {
                    if (g.len > 0) {
                        const now_s = self.bot.nowSeconds();
                        const wi: i64 = @intCast(self.bot.config.behaviour.wait_info);
                        const ikey = std.fmt.allocPrint(self.allocator, "{s}\x00{s}", .{ ch.dname, u.handle }) catch null;
                        defer if (ikey) |k| self.allocator.free(k);
                        var throttled = false;
                        if (wi > 0 and ikey != null) {
                            if (self.last_info_at.get(ikey.?)) |prev_t| {
                                if ((now_s - prev_t) < wi) throttled = true;
                            }
                        }
                        if (!throttled) {
                            if (ikey) |k| {
                                if (self.last_info_at.getPtr(k)) |slot| {
                                    slot.* = now_s;
                                } else {
                                    const kd = self.allocator.dupe(u8, k) catch null;
                                    if (kd) |kd_ok| {
                                        self.last_info_at.put(self.allocator, kd_ok, now_s) catch self.allocator.free(kd_ok);
                                    }
                                }
                            }
                            self.sendFmt(.help, "PRIVMSG {s} :[{s}] {s}", .{ ch.dname, m.nick, g }) catch {};
                        }
                    }
                }
            }
        }
    }

    fn enforceChannelOnBotOp(self: *IrcClient, ch: *ChannelRuntime) void {
        if (!self.botIsOpOn(ch)) return;
        const crec = self.bot.channels.findByDname(ch.dname) orelse return;

        if (crec.chanmode.len > 1) {
            self.enqueueChannelMode(ch.dname, crec.chanmode, "");
        }

        for (ch.members.items) |*m| {
            if (m.split) continue;
            if (core.rfc1459.eqlMapped(m.nick, self.bot.botnick, self.isupport.casemapping)) continue;
            const full = std.fmt.allocPrint(self.allocator, "{s}!{s}", .{ m.nick, m.userhost }) catch continue;
            defer self.allocator.free(full);
            const u = self.lookupUser(m.nick, full, ch.dname, if (m.account.len > 0) m.account else null);
            const fr = self.buildFlagRec(u, ch.dname);

            if (crec.flags.enforcebans and self.isHostBanned(crec, full)) {
                if (!(crec.flags.dontkickops and isUserOp(&fr))) {
                    self.enqueueChannelKick(ch.dname, m.nick, "banned");
                    continue;
                }
            }

            if (u != null) {
                if (crec.flags.autoop and !isUserDeop(&fr) and !m.op and
                    (isUserOp(&fr) or ((fr.global | fr.chan) & core.flags.USER_AUTOOP) != 0))
                {
                    ch.batcher.pushMode(true, 'o', m.nick) catch {};
                } else if (crec.flags.autohalfop and !isUserDeop(&fr) and !m.op and !m.halfop and
                    (isUserHalfop(&fr) or ((fr.global | fr.chan) & core.flags.USER_AUTOHALFOP) != 0))
                {
                    ch.batcher.pushMode(true, 'h', m.nick) catch {};
                } else if (crec.flags.autovoice and !isUserQuiet(&fr) and !m.voice and isUserVoice(&fr)) {
                    ch.batcher.pushMode(true, 'v', m.nick) catch {};
                }
            }
        }
        self.flushChannelBatcher(ch) catch {};
    }

    pub fn enforceIdleKick(self: *IrcClient, now_s: i64) !void {
        for (self.channels.items) |*ch| {
            if (!ch.joined or !self.botIsOpOn(ch)) continue;
            const crec = self.bot.channels.findByDname(ch.dname) orelse continue;
            if (crec.idle_kick == 0) continue;
            const max_idle_s: i64 = @as(i64, crec.idle_kick) * 60;
            for (ch.members.items) |*m| {
                if (core.rfc1459.eqlMapped(m.nick, self.bot.botnick, self.isupport.casemapping)) continue;
                if (m.op or m.halfop or m.voice or m.owner) continue;
                const ref_t = if (m.lastmsg_at > 0) m.lastmsg_at else m.joined_at;
                if (ref_t <= 0 or (now_s - ref_t) < max_idle_s) continue;
                const full = try std.fmt.allocPrint(self.allocator, "{s}!{s}", .{ m.nick, m.userhost });
                defer self.allocator.free(full);
                const u = self.lookupUser(m.nick, full, ch.dname, if (m.account.len > 0) m.account else null);
                const fr = self.buildFlagRec(u, ch.dname);
                if (isUserExempt(&fr) or isUserVoice(&fr)) continue;
                self.enqueueChannelKick(ch.dname, m.nick, "idle");
            }
        }
    }

    fn handleNeedNumeric(self: *IrcClient, msg: *const parser.Message) !void {
        const chan = msg.param(1) orelse return;
        const need_type: []const u8 = if (std.mem.eql(u8, msg.command, "471"))
            "limit"
        else if (std.mem.eql(u8, msg.command, "473"))
            "invite"
        else if (std.mem.eql(u8, msg.command, "474"))
            "unban"
        else
            "key";
        const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ chan, need_type });
        defer self.allocator.free(mstr);
        const empty_fr = core.flags.FlagRecord{};
        _ = self.bot.binds.trigger("need", mstr, &empty_fr, .{}, &.{ chan, need_type });

        if (self.bot.channels.findByDname(chan)) |crec| {
            const cmd = if (std.mem.eql(u8, need_type, "limit"))
                crec.need_limit
            else if (std.mem.eql(u8, need_type, "invite"))
                crec.need_invite
            else if (std.mem.eql(u8, need_type, "unban"))
                crec.need_unban
            else
                crec.need_key;
            if (cmd.len > 0) {
                if (self.bot.hooks.eval_script_fn) |ef| {
                    if (ef(self.bot.hooks.ctx, self.allocator, cmd) catch null) |out| {
                        self.allocator.free(out);
                    }
                }
            }
        }
    }

    fn checkCycleOnEmpty(self: *IrcClient, ch: *ChannelRuntime) void {
        if (ch.members.items.len != 1) return;
        if (!core.rfc1459.eqlMapped(ch.members.items[0].nick, self.bot.botnick, self.isupport.casemapping)) return;
        if (self.botIsOpOn(ch)) return;
        const crec = self.bot.channels.findByDname(ch.dname) orelse return;
        if (!crec.flags.cycle or crec.flags.inactive) return;
        self.sendFmt(.mode, "PART {s}", .{ch.dname}) catch {};
        self.sendFmt(.server, "JOIN {s}", .{ch.dname}) catch {};
    }

    fn handleJoin(self: *IrcClient, msg: *const parser.Message, now_s: i64) !void {
        const pref = msg.prefix orelse return;
        const chan = msg.param(0) orelse return;
        const account = if (msg.params_len >= 2 and !std.mem.eql(u8, msg.params_buf[1], "*")) msg.params_buf[1] else "";
        const uh = pref.uhost();

        const ch = try self.getOrAddChannel(chan);
        ch.joined = true;
        const was_split = if (ch.findMember(pref.nick)) |em| em.split else false;
        const m = try ch.ensureMember(pref.nick, now_s);
        m.split = false;
        m.split_at = 0;
        try m.setStr(&m.userhost, uh);
        if (account.len > 0) try m.setStr(&m.account, account);

        const u = self.lookupUser(pref.nick, pref.raw, ch.dname, if (account.len > 0) account else null);
        try m.setStr(&m.handle, if (u) |ur| ur.handle else "*");
        try self.syncChannelToBotState(ch);

        // IRCX autoowner, initial mode/list sync, & clear juped state on own join.
        if (core.rfc1459.eqlMapped(pref.nick, self.bot.botnick, self.isupport.casemapping)) {
            ch.juped = false;
            try self.markChannelJuped(ch.dname, false);
            self.sendFmt(.mode, "MODE {s}", .{ch.dname}) catch {};
            self.sendFmt(.mode, "MODE {s} +b", .{ch.dname}) catch {};
            if (self.bot.config.irc.use_exempts and
                (std.mem.indexOfScalar(u8, self.isupport.chanmodes_a, 'e') != null or self.isupport.tokens.contains("EXCEPTS")))
            {
                self.sendFmt(.mode, "MODE {s} +e", .{ch.dname}) catch {};
            }
            if (self.bot.config.irc.use_invites and
                (std.mem.indexOfScalar(u8, self.isupport.chanmodes_a, 'I') != null or self.isupport.tokens.contains("INVEX")))
            {
                self.sendFmt(.mode, "MODE {s} +I", .{ch.dname}) catch {};
            }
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
        _ = self.bot.binds.trigger(if (was_split) "rejn" else "join", mstr, &fr, self.flagOpts(), &jargs);

        if (self.bot.channels.findByDname(ch.dname)) |crec| {
            if (crec.flags.seen) self.bot.recordSeen(pref.nick, ch.dname, "joined");
            if (!core.rfc1459.eqlMapped(pref.nick, self.bot.botnick, self.isupport.casemapping)) {
                if (ch.flood.join.record(self.allocator, now_s, crec.floods.join)) {
                    const fargs = [_][]const u8{ pref.nick, uh, m.handle, "join", ch.dname };
                    const fres = self.bot.binds.trigger("flud", "join", &fr, .{}, &fargs);
                    if (fres == .nomatch or fres == .ok) {
                        self.applyFloodPenalty(ch, pref.nick, pref.raw, &fr, "join", now_s);
                    }
                }
                self.enforceMemberJoin(ch, crec, m, u, pref.raw);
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

        if (self.bot.channels.findByDname(ch.dname)) |crec| {
            if (crec.flags.seen) self.bot.recordSeen(pref.nick, ch.dname, "left");
        }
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
                self.checkCycleOnEmpty(ch);
                break;
            }
        }
    }

    fn handleQuit(self: *IrcClient, msg: *const parser.Message, now_s: i64) !void {
        const pref = msg.prefix orelse return;
        const reason = msg.trailing();
        const uh = pref.uhost();
        const is_split = isNetsplitQuit(reason);

        for (self.channels.items) |*ch| {
            for (ch.members.items, 0..) |*m, idx| {
                if (core.rfc1459.eqlMapped(m.nick, pref.nick, self.isupport.casemapping)) {
                    const u = self.lookupUser(pref.nick, pref.raw, ch.dname, null);
                    const hand = if (u) |ur| ur.handle else "*";
                    const fr = self.buildFlagRec(u, ch.dname);

                    const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ ch.dname, pref.raw });
                    defer self.allocator.free(mstr);
                    if (is_split) {
                        m.split = true;
                        m.split_at = now_s;
                        m.wasop = m.op;
                        m.washalfop = m.halfop;
                        m.op = false;
                        m.halfop = false;
                        m.voice = false;
                        m.owner = false;
                        m.admin = false;
                        try self.syncChannelToBotState(ch);
                        const spargs = [_][]const u8{ pref.nick, uh, hand, ch.dname };
                        _ = self.bot.binds.trigger("splt", mstr, &fr, self.flagOpts(), &spargs);
                        break;
                    }
                    const sargs = [_][]const u8{ pref.nick, uh, hand, ch.dname, reason };
                    _ = self.bot.binds.trigger("sign", mstr, &fr, self.flagOpts(), &sargs);
                    if (self.bot.channels.findByDname(ch.dname)) |crec| {
                        if (crec.flags.seen) self.bot.recordSeen(pref.nick, ch.dname, "quit");
                    }

                    var removed = ch.members.orderedRemove(idx);
                    try self.syncChannelToBotState(ch);
                    removed.deinit();
                    self.checkCycleOnEmpty(ch);
                    break;
                }
            }
        }
    }

    fn handleNick(self: *IrcClient, msg: *const parser.Message, now_s: i64) !void {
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

                if (self.bot.channels.findByDname(ch.dname)) |crec| {
                    if (!core.rfc1459.eqlMapped(newnick, self.bot.botnick, self.isupport.casemapping)) {
                        if (ch.flood.nick.record(self.allocator, now_s, crec.floods.nick)) {
                            const fargs = [_][]const u8{ newnick, uh, hand, "nick", ch.dname };
                            const fres = self.bot.binds.trigger("flud", "nick", &fr, .{}, &fargs);
                            if (fres == .nomatch or fres == .ok) {
                                self.applyFloodPenalty(ch, newnick, pref.raw, &fr, "nick", now_s);
                            }
                        }
                    }
                }
            }
        }
    }

    fn handleKick(self: *IrcClient, msg: *const parser.Message, now_s: i64) !void {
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
            const cname = try self.allocator.dupe(u8, ch.dname);
            defer self.allocator.free(cname);
            const inactive = if (self.bot.channels.findByDname(cname)) |crec| crec.flags.inactive else true;
            self.removeChannel(cname);
            if (!inactive) {
                try self.sendFmt(.server, "JOIN {s}", .{cname});
            }
            return;
        }

        // Check protectops / protectfriends + revenge + kick flood before removing victim
        var victim_protected = false;
        if (self.bot.channels.findByDname(ch.dname)) |crec| {
            if (crec.flags.seen) self.bot.recordSeen(pref.nick, ch.dname, "joined");
            if (!core.rfc1459.eqlMapped(pref.nick, self.bot.botnick, self.isupport.casemapping)) {
                if (ch.flood.kick.record(self.allocator, now_s, crec.floods.kick)) {
                    const fargs = [_][]const u8{ pref.nick, uh, hand, "kick", ch.dname };
                    const fres = self.bot.binds.trigger("flud", "kick", &fr, .{}, &fargs);
                    if (fres == .nomatch or fres == .ok) {
                        self.applyFloodPenalty(ch, pref.nick, pref.raw, &fr, "kick", now_s);
                    }
                }
                if (ch.findMember(dest)) |vm| {
                    const vfull = std.fmt.allocPrint(self.allocator, "{s}!{s}", .{ vm.nick, vm.userhost }) catch "";
                    defer if (vfull.len > 0) self.allocator.free(vfull);
                    if (self.lookupUser(vm.nick, vfull, ch.dname, if (vm.account.len > 0) vm.account else null)) |vu| {
                        const vfr = vu.getFlagRecord(ch.dname);
                        if ((crec.flags.protectops and isUserOp(&vfr)) or
                            (crec.flags.protectfriends and ((vfr.global | vfr.chan) & core.flags.USER_FRIEND) != 0))
                        {
                            victim_protected = true;
                        }
                        if ((vfr.global & core.flags.USER_BOT) != 0 and crec.flags.revengebot) {
                            self.applyRevenge(ch, crec, pref.nick, pref.raw, u, &fr, now_s, true);
                        }
                    }
                }
                if (victim_protected) {
                    if (self.botIsOpOn(ch)) self.sendFmt(.mode, "INVITE {s} {s}", .{ dest, ch.dname }) catch {};
                    self.applyRevenge(ch, crec, pref.nick, pref.raw, u, &fr, now_s, false);
                } else if (self.nicksEqual(dest, self.bot.botnick) and crec.flags.revengebot) {
                    self.applyRevenge(ch, crec, pref.nick, pref.raw, u, &fr, now_s, true);
                }
            }
        }

        for (ch.members.items, 0..) |*m, idx| {
            if (core.rfc1459.eqlMapped(m.nick, dest, self.isupport.casemapping)) {
                var removed = ch.members.orderedRemove(idx);
                try self.syncChannelToBotState(ch);
                removed.deinit();
                self.checkCycleOnEmpty(ch);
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
            var admin = false;
            while (pos < tok.len) {
                if (self.isupport.modeForPrefixChar(tok[pos])) |mc| {
                    switch (mc) {
                        'o' => op = true,
                        'h' => halfop = true,
                        'v' => voice = true,
                        'q' => owner = true,
                        'a' => admin = true,
                        else => {},
                    }
                    pos += 1;
                } else if (std.mem.indexOfScalar(u8, self.bot.config.irc.opchars, tok[pos]) != null) {
                    op = true;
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
            m.admin = m.admin or admin;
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
                    'q' => m.owner = true,
                    'a' => m.admin = true,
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
            } else if (sc == '&') {
                m.admin = true;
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
            self.enforceChannelOnBotOp(ch);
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

    fn handleMode(self: *IrcClient, msg: *const parser.Message, now_s: i64) !void {
        const target = msg.param(0) orelse return;
        if (target.len == 0 or !self.isupport.isChanPrefix(target[0])) return;
        const modestr = msg.param(1) orelse return;
        const ch = self.findChannel(target) orelse return;
        if (self.bot.hooks.mod_hook_fn) |mf| mf(self.bot.hooks.mod_ctx, 109); // HOOK_ADD_MODE

        const from_raw = if (msg.prefix) |*p| p.raw else "";
        const nick = if (msg.prefix) |*p| p.nick else "";
        const uh = if (msg.prefix) |*p| p.uhost() else "";
        const u = self.lookupUser(nick, from_raw, ch.dname, null);
        const hand = if (u) |ur| ur.handle else "*";
        const fr = self.buildFlagRec(u, ch.dname);
        const crec_opt = self.bot.channels.findByDname(ch.dname);

        var bot_gained_op = false;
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
                        'o' => {
                            m.op = adding;
                            if (adding and core.rfc1459.eqlMapped(parg, self.bot.botnick, self.isupport.casemapping)) {
                                bot_gained_op = true;
                            }
                        },
                        'h' => m.halfop = adding,
                        'v' => m.voice = adding,
                        'q' => {
                            m.owner = adding;
                            if (adding and core.rfc1459.eqlMapped(parg, self.bot.botnick, self.isupport.casemapping)) {
                                bot_gained_op = true;
                            }
                        },
                        'a' => {
                            m.admin = adding;
                            if (adding and core.rfc1459.eqlMapped(parg, self.bot.botnick, self.isupport.casemapping)) {
                                bot_gained_op = true;
                            }
                        },
                        else => {},
                    }
                }
            }

            const one_mode = [_]u8{ if (adding) '+' else '-', mc };
            const mstr = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ ch.dname, one_mode });
            defer self.allocator.free(mstr);
            const margs = [_][]const u8{ nick, uh, hand, ch.dname, &one_mode, parg };
            _ = self.bot.binds.trigger("mode", mstr, &fr, self.flagOpts(), &margs);

            // Channel enforcement + stopnethack + deop flood + protectops + revenge + bitch + bounce-*
            if (crec_opt) |crec| {
                const is_actor_bot = core.rfc1459.eqlMapped(nick, self.bot.botnick, self.isupport.casemapping);
                const is_server_mode = from_raw.len > 0 and std.mem.indexOfScalar(u8, from_raw, '!') == null and std.mem.indexOfScalar(u8, from_raw, '.') != null;
                const actor_master = ((fr.global | fr.chan) & (core.flags.USER_MASTER | core.flags.USER_OWNER)) != 0;

                if (!is_actor_bot and (mc == 'o' or mc == 'h') and parg.len > 0) {
                    if (!adding and mc == 'o') {
                        if (ch.flood.deop.record(self.allocator, now_s, crec.floods.deop)) {
                            const fargs = [_][]const u8{ nick, uh, hand, "deop", ch.dname };
                            const fres = self.bot.binds.trigger("flud", "deop", &fr, .{}, &fargs);
                            if (fres == .nomatch or fres == .ok) {
                                self.applyFloodPenalty(ch, nick, from_raw, &fr, "deop", now_s);
                            }
                        }
                    }

                    if (self.botIsOpOn(ch)) {
                        const target_is_bot = core.rfc1459.eqlMapped(parg, self.bot.botnick, self.isupport.casemapping);
                        const tm = ch.findMember(parg);
                        const tfull = if (tm) |mm| std.fmt.allocPrint(self.allocator, "{s}!{s}", .{ mm.nick, mm.userhost }) catch "" else "";
                        defer if (tfull.len > 0) self.allocator.free(tfull);
                        const tu = if (tm) |mm| self.lookupUser(mm.nick, tfull, ch.dname, if (mm.account.len > 0) mm.account else null) else self.bot.users.getByHandle(parg);
                        const tfr = self.buildFlagRec(tu, ch.dname);

                        if (adding and !target_is_bot and is_server_mode and mc == 'o' and crec.stopnethack_mode > 0) {
                            const had_wasop = if (tm) |mm| mm.wasop else false;
                            const allow_srv_op = switch (crec.stopnethack_mode) {
                                1 => had_wasop,
                                2 => isUserOp(&tfr),
                                else => had_wasop and isUserOp(&tfr),
                            };
                            if (!allow_srv_op) {
                                self.enqueueChannelMode(ch.dname, "-o", parg);
                            }
                        } else if (adding and !target_is_bot and crec.flags.bitch) {
                            const allowed = if (mc == 'o') isUserOp(&tfr) else isUserHalfop(&tfr);
                            if (!allowed) {
                                self.enqueueChannelMode(ch.dname, if (mc == 'o') "-o" else "-h", parg);
                            }
                        } else if (!adding and !core.rfc1459.eqlMapped(nick, parg, self.isupport.casemapping)) {
                            const prot_op = (mc == 'o') and ((crec.flags.protectops and isUserOp(&tfr)) or
                                (crec.flags.protectfriends and ((tfr.global | tfr.chan) & core.flags.USER_FRIEND) != 0));
                            const prot_hop = (mc == 'h') and (crec.flags.protecthalfops and isUserHalfop(&tfr));
                            if (prot_op or prot_hop) {
                                self.enqueueChannelMode(ch.dname, if (mc == 'o') "+o" else "+h", parg);
                                const t_is_bot = target_is_bot or ((tfr.global & core.flags.USER_BOT) != 0);
                                self.applyRevenge(ch, crec, nick, from_raw, u, &fr, now_s, t_is_bot);
                            } else if ((mc == 'o' and !adding) and (target_is_bot or ((tfr.global & core.flags.USER_BOT) != 0)) and crec.flags.revengebot) {
                                self.applyRevenge(ch, crec, nick, from_raw, u, &fr, now_s, true);
                            }
                        }
                    }
                } else if (!is_actor_bot and !crec.flags.nodesynch and self.botIsOpOn(ch)) {
                    if (adding and mc == 'b' and parg.len > 0 and ((!is_server_mode and !crec.flags.userbans) or (!actor_master and self.bot.config.irc.bounce_bans))) {
                        self.enqueueChannelMode(ch.dname, "-b", parg);
                    } else if (adding and mc == 'e' and parg.len > 0 and self.bot.config.irc.use_exempts and ((!is_server_mode and !crec.flags.userexempts) or (!actor_master and self.bot.config.irc.bounce_exempts))) {
                        self.enqueueChannelMode(ch.dname, "-e", parg);
                    } else if (adding and mc == 'I' and parg.len > 0 and self.bot.config.irc.use_invites and ((!is_server_mode and !crec.flags.userinvites) or (!actor_master and self.bot.config.irc.bounce_invites))) {
                        self.enqueueChannelMode(ch.dname, "-I", parg);
                    } else if (!actor_master and !self.isupport.isPrefixMode(mc) and mc != 'b' and mc != 'e' and mc != 'I' and self.bot.config.irc.bounce_modes) {
                        const rev = [_]u8{ if (adding) '-' else '+', mc };
                        self.enqueueChannelMode(ch.dname, &rev, if (parg.len > 0) parg else "");
                    }
                }
                if (mc == 'r' and self.bot.config.irc.check_mode_r) {
                    const want_r = std.mem.indexOfScalar(u8, ch.mode_str, 'r') != null;
                    if (adding and !want_r) {
                        if (std.fmt.allocPrint(self.allocator, "{s}r", .{ch.mode_str})) |nm| {
                            ch.setModeStr(nm) catch {};
                            self.allocator.free(nm);
                        } else |_| {}
                    } else if (!adding and want_r) {
                        var nb: [64]u8 = undefined;
                        var ni: usize = 0;
                        for (ch.mode_str) |chc| {
                            if (chc != 'r' and ni < nb.len) {
                                nb[ni] = chc;
                                ni += 1;
                            }
                        }
                        ch.setModeStr(nb[0..ni]) catch {};
                    }
                }
            }
        }
        try self.syncChannelToBotState(ch);
        if (bot_gained_op) {
            self.enforceChannelOnBotOp(ch);
        }
    }

    fn handlePrivmsg(self: *IrcClient, msg: *const parser.Message, now_s: i64, tag_acct: ?[]const u8) !void {
        const pref = msg.prefix orelse return;
        const target = msg.param(0) orelse return;
        const text = msg.param(1) orelse "";
        const uh = pref.uhost();
        if (self.isIgnored(pref.raw, now_s)) return;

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

            if (!core.rfc1459.eqlMapped(pref.nick, self.bot.botnick, self.isupport.casemapping)) {
                var ctcp_flooded = false;
                if (chan_ctx) |cn| {
                    if (self.findChannel(cn)) |c| {
                        if (self.bot.channels.findByDname(cn)) |crec| {
                            if (c.flood.ctcp.record(self.allocator, now_s, crec.floods.ctcp)) ctcp_flooded = true;
                        }
                    }
                } else {
                    const thr = store.channels.FloodThreshold.parse(self.bot.config.irc.flood_ctcp) catch store.channels.FloodThreshold{};
                    if (self.ctcp_flood.record(self.allocator, now_s, thr)) ctcp_flooded = true;
                }
                if (ctcp_flooded) {
                    const fargs = [_][]const u8{ pref.nick, uh, hand, "ctcp", target };
                    const fres = self.bot.binds.trigger("flud", "ctcp", &fr, .{}, &fargs);
                    if (fres == .nomatch or fres == .ok) {
                        self.applyFloodPenalty(if (chan_ctx) |cn| self.findChannel(cn) else null, pref.nick, pref.raw, &fr, "ctcp", now_s);
                        return;
                    }
                }
            }

            const bargs = [_][]const u8{ pref.nick, uh, hand, target, kw, cargs };
            _ = self.bot.binds.trigger("ctcp", kw, &fr, self.flagOpts(), &bargs);

            const is_dcc_chat = std.ascii.eqlIgnoreCase(kw, "CHAT") or
                (std.ascii.eqlIgnoreCase(kw, "DCC") and std.ascii.startsWithIgnoreCase(cargs, "CHAT "));
            if (is_dcc_chat and u != null) {
                const party_ok = ((fr.global | fr.chan) & (core.flags.USER_PARTY | core.flags.USER_MASTER | core.flags.USER_OWNER)) != 0;
                if (party_ok) {
                    if (self.bot.hooks.dcc_call_fn) |df| {
                        const dcc_args = [_]script.egg_api.EggValue{
                            .{ .string = @constCast(pref.nick) },
                            .{ .string = @constCast(pref.raw) },
                            .{ .string = @constCast(hand) },
                            .{ .string = @constCast(kw) },
                            .{ .string = @constCast(cargs) },
                        };
                        if (df(self.bot.hooks.dcc_ctx orelse self.bot.hooks.ctx, self.allocator, "ctcp_chat", &dcc_args)) |val_const| {
                            var val = val_const;
                            defer val.deinit(self.allocator);
                            const reply = try val.toStringAlloc(self.allocator);
                            defer self.allocator.free(reply);
                            if (reply.len > 0) {
                                try self.sendFmt(.help, "NOTICE {s} :\x01{s}\x01", .{ pref.nick, reply });
                            }
                        } else |_| {}
                    }
                }
            } else if (std.ascii.eqlIgnoreCase(kw, "DCC") and
                (std.ascii.startsWithIgnoreCase(cargs, "SEND ") or
                    std.ascii.startsWithIgnoreCase(cargs, "RESUME ") or
                    std.ascii.startsWithIgnoreCase(cargs, "ACCEPT ")))
            {
                if (self.bot.hooks.dcc_call_fn) |df| {
                    const dcc_args = [_]script.egg_api.EggValue{
                        .{ .string = @constCast(pref.nick) },
                        .{ .string = @constCast(pref.raw) },
                        .{ .string = @constCast(hand) },
                        .{ .string = @constCast(kw) },
                        .{ .string = @constCast(cargs) },
                    };
                    if (df(self.bot.hooks.dcc_ctx orelse self.bot.hooks.ctx, self.allocator, "ctcp_dcc", &dcc_args)) |val_const| {
                        var val = val_const;
                        defer val.deinit(self.allocator);
                        const reply = try val.toStringAlloc(self.allocator);
                        defer self.allocator.free(reply);
                        if (reply.len > 0) {
                            try self.sendFmt(.help, "PRIVMSG {s} :\x01{s}\x01", .{ pref.nick, reply });
                        }
                    } else |_| {}
                }
            }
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
                            const fres = self.bot.binds.trigger("flud", "pub", &fr, .{}, &fargs);
                            if (fres == .nomatch or fres == .ok) {
                                self.applyFloodPenalty(c, pref.nick, pref.raw, &fr, "pub", now_s);
                            }
                        }
                    }
                }
            }
        } else {
            const u = self.lookupUser(pref.nick, pref.raw, null, tag_acct);
            const hand = if (u) |ur| ur.handle else "*";
            const fr = self.buildFlagRec(u, null);

            if (!core.rfc1459.eqlMapped(pref.nick, self.bot.botnick, self.isupport.casemapping)) {
                const thr = store.channels.FloodThreshold.parse(self.bot.config.irc.flood_msg) catch store.channels.FloodThreshold{};
                if (self.msg_flood.record(self.allocator, now_s, thr)) {
                    const fargs = [_][]const u8{ pref.nick, uh, hand, "msg", "*" };
                    const fres = self.bot.binds.trigger("flud", "msg", &fr, .{}, &fargs);
                    if (fres == .nomatch or fres == .ok) {
                        self.applyFloodPenalty(null, pref.nick, pref.raw, &fr, "msg", now_s);
                        return;
                    }
                }
            }

            const sp = std.mem.indexOfScalar(u8, text, ' ');
            const cmd_tok = if (sp) |p| text[0..p] else text;
            const rest = if (sp) |p| std.mem.trimStart(u8, text[p + 1 ..], " ") else "";

            const margs = [_][]const u8{ pref.nick, uh, hand, rest };
            const mres = self.bot.binds.trigger("msg", cmd_tok, &fr, self.flagOpts(), &margs);

            const mmargs = [_][]const u8{ pref.nick, uh, hand, text };
            _ = self.bot.binds.trigger("msgm", text, &fr, self.flagOpts(), &mmargs);

            if (mres == .nomatch) {
                try self.dispatchBuiltinMsgCommand(pref.nick, pref.raw, u, &fr, cmd_tok, rest, now_s);
            }
        }
    }

    fn verifyMsgPass(self: *const IrcClient, u: *store.userdb.UserRec, pw: []const u8) bool {
        if (u.pass == null and u.pass2 == null) return false;
        const digest = core.password.Digest.fromName(self.bot.config.crypto.pbkdf2_method) orelse .sha256;
        return self.bot.users.verifyPassword(u, pw, .{
            .digest = digest,
            .rounds = self.bot.config.crypto.pbkdf2_rounds,
            .remove_legacy_pass = self.bot.config.crypto.remove_pass,
        });
    }

    fn dispatchBuiltinMsgCommand(
        self: *IrcClient,
        nick: []const u8,
        full_uhost: []const u8,
        u_opt: ?*store.userdb.UserRec,
        _: *const core.flags.FlagRecord,
        cmd: []const u8,
        raw_rest: []const u8,
        now_s: i64,
    ) !void {
        var rest = core.misc.rmSpace(raw_rest);
        if (std.ascii.eqlIgnoreCase(cmd, "hello")) {
            if (self.bot.creating_userfile and self.bot.users.count() == 0) {
                const owner_flags = core.flags.USER_OWNER | core.flags.USER_MASTER | core.flags.USER_OP | core.flags.USER_BOTMAST | core.flags.USER_PARTY | core.flags.USER_JANITOR;
                const mask = try core.misc.maskAddr(self.allocator, full_uhost, 3);
                defer self.allocator.free(mask);
                const new_u = try self.bot.users.addUser(nick, mask, owner_flags);
                try new_u.setLaston(now_s, "irc");
                self.bot.creating_userfile = false;
                try self.sendFmt(.help, "NOTICE {s} :Welcome {s}! You are now the permanent owner of this bot. Use /MSG {s} pass <password> to set a password.", .{ nick, new_u.handle, self.bot.botnick });
            } else if (self.bot.config.irc.learn_users and u_opt == null) {
                var fdef = core.flags.FlagRecord{ .match = core.flags.FR_GLOBAL };
                core.flags.breakDownFlags(self.bot.config.bot.default_flags, &fdef, null);
                const mask = try core.misc.maskAddr(self.allocator, full_uhost, 3);
                defer self.allocator.free(mask);
                const new_u = self.bot.users.addUser(nick, mask, fdef.global) catch return;
                self.bot.notifyNewUser(new_u.handle);
                try new_u.setLaston(now_s, "irc");
                try self.sendFmt(.help, "NOTICE {s} :Added you as {s} ({s}). Use /MSG {s} pass <password>.", .{ nick, new_u.handle, mask, self.bot.botnick });
            }
            return;
        } else if (std.ascii.eqlIgnoreCase(cmd, "pass")) {
            const u = u_opt orelse return;
            const tok1 = core.misc.newSplit(&rest);
            const tok2 = core.misc.newSplit(&rest);
            if (tok1.len == 0) {
                try self.sendFmt(.help, "NOTICE {s} :Usage: /MSG {s} pass [oldpass] <newpass>", .{ nick, self.bot.botnick });
                return;
            }
            const digest = core.password.Digest.fromName(self.bot.config.crypto.pbkdf2_method) orelse .sha256;
            if (u.pass == null and u.pass2 == null) {
                try self.bot.users.setPassword(u, tok1, digest, self.bot.config.crypto.pbkdf2_rounds);
                try self.sendFmt(.help, "NOTICE {s} :Password set.", .{nick});
            } else if (tok2.len > 0 and self.verifyMsgPass(u, tok1)) {
                try self.bot.users.setPassword(u, tok2, digest, self.bot.config.crypto.pbkdf2_rounds);
                try self.sendFmt(.help, "NOTICE {s} :Password changed.", .{nick});
            } else {
                try self.sendFmt(.help, "NOTICE {s} :Invalid password.", .{nick});
            }
            return;
        } else if (std.ascii.eqlIgnoreCase(cmd, "ident")) {
            const pw = core.misc.newSplit(&rest);
            const handle_in = core.misc.newSplit(&rest);
            const h = if (handle_in.len > 0) handle_in else nick;
            const u = self.bot.users.getByHandle(h) orelse return;
            if (pw.len == 0 or !self.verifyMsgPass(u, pw)) return;
            const mask = try core.misc.maskAddr(self.allocator, full_uhost, 3);
            defer self.allocator.free(mask);
            _ = try u.addHost(mask);
            try u.setLaston(now_s, "irc");
            try self.sendFmt(.help, "NOTICE {s} :Added hostmask {s} to {s}.", .{ nick, mask, u.handle });
            return;
        } else if (std.ascii.eqlIgnoreCase(cmd, "help")) {
            try self.sendFmt(.help, "NOTICE {s} :Commands: hello pass ident op voice halfop invite who info notes status rehash jump die", .{nick});
            return;
        }

        // Remaining MSG commands require an authenticated user + password.
        const pw = core.misc.newSplit(&rest);
        const u = u_opt orelse return;
        if (pw.len == 0 or !self.verifyMsgPass(u, pw)) return;

        if (std.ascii.eqlIgnoreCase(cmd, "op") or std.ascii.eqlIgnoreCase(cmd, "voice") or std.ascii.eqlIgnoreCase(cmd, "halfop")) {
            const ch_arg = core.misc.newSplit(&rest);
            const target_chan: ?[]const u8 = if (ch_arg.len > 0) ch_arg else if (self.channels.items.len > 0) self.channels.items[0].dname else null;
            const cn = target_chan orelse return;
            const ufr = u.getFlagRecord(cn);
            if (std.ascii.eqlIgnoreCase(cmd, "op") and !isUserOp(&ufr)) return;
            if (std.ascii.eqlIgnoreCase(cmd, "halfop") and !isUserHalfop(&ufr)) return;
            if (std.ascii.eqlIgnoreCase(cmd, "voice") and !isUserVoice(&ufr) and !isUserOp(&ufr)) return;
            const mchar: []const u8 = if (std.ascii.eqlIgnoreCase(cmd, "op")) "+o" else if (std.ascii.eqlIgnoreCase(cmd, "halfop")) "+h" else "+v";
            self.enqueueChannelMode(cn, mchar, nick);
        } else if (std.ascii.eqlIgnoreCase(cmd, "invite")) {
            const cn = core.misc.newSplit(&rest);
            if (cn.len == 0) return;
            const ufr = u.getFlagRecord(cn);
            if (!isUserOp(&ufr) and !isUserExempt(&ufr)) return;
            try self.sendFmt(.mode, "INVITE {s} {s}", .{ nick, cn });
        } else if (std.ascii.eqlIgnoreCase(cmd, "who")) {
            const cn = core.misc.newSplit(&rest);
            const ch = self.findChannel(cn) orelse return;
            const ufr = u.getFlagRecord(ch.dname);
            if (!ufr.globParty() and !isUserOp(&ufr)) return;
            var buf: std.ArrayList(u8) = .empty;
            defer buf.deinit(self.allocator);
            for (ch.members.items, 0..) |m, idx| {
                if (idx > 0) try buf.appendSlice(self.allocator, ", ");
                try buf.appendSlice(self.allocator, m.nick);
            }
            try self.sendFmt(.help, "NOTICE {s} :{s} members ({d}): {s}", .{ nick, ch.dname, ch.members.items.len, buf.items });
        } else if (std.ascii.eqlIgnoreCase(cmd, "info")) {
            const a1 = core.misc.newSplit(&rest);
            if (a1.len > 0 and (a1[0] == '#' or a1[0] == '&')) {
                const body = core.misc.rmSpace(rest);
                if (body.len == 0) {
                    const cur = if (u.getChanRec(a1)) |cr| (cr.info orelse "(none)") else "(none)";
                    try self.sendFmt(.help, "NOTICE {s} :Info on {s}: {s}", .{ nick, a1, cur });
                } else {
                    const cr = try u.getOrAddChanRec(a1);
                    if (cr.info) |old| self.allocator.free(old);
                    cr.info = if (std.ascii.eqlIgnoreCase(body, "none")) null else try self.allocator.dupe(u8, body);
                    try self.sendFmt(.help, "NOTICE {s} :Updated info on {s}.", .{ nick, a1 });
                }
            } else {
                const combined = if (a1.len > 0 and rest.len > 0)
                    try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ a1, core.misc.rmSpace(rest) })
                else
                    try self.allocator.dupe(u8, a1);
                defer self.allocator.free(combined);
                if (combined.len == 0) {
                    try self.sendFmt(.help, "NOTICE {s} :Info: {s}", .{ nick, u.info orelse "(none)" });
                } else {
                    try u.setOptStr(&u.info, if (std.ascii.eqlIgnoreCase(combined, "none")) null else combined, false);
                    try self.sendFmt(.help, "NOTICE {s} :Updated global info.", .{nick});
                }
            }
        } else if (std.ascii.eqlIgnoreCase(cmd, "notes")) {
            const sub = core.misc.newSplit(&rest);
            if (std.ascii.eqlIgnoreCase(sub, "erase")) {
                var i: usize = 0;
                var cnt: usize = 0;
                while (i < self.bot.notes_box.items.len) {
                    if (std.ascii.eqlIgnoreCase(self.bot.notes_box.items[i].to, u.handle)) {
                        const rem = self.bot.notes_box.orderedRemove(i);
                        self.bot.allocator.free(rem.from);
                        self.bot.allocator.free(rem.to);
                        self.bot.allocator.free(rem.msg);
                        cnt += 1;
                    } else i += 1;
                }
                try self.sendFmt(.help, "NOTICE {s} :Erased {d} note(s).", .{ nick, cnt });
            } else {
                var cnt: usize = 0;
                for (self.bot.notes_box.items) |n| {
                    if (std.ascii.eqlIgnoreCase(n.to, u.handle)) {
                        cnt += 1;
                        try self.sendFmt(.help, "NOTICE {s} :Note #{d} from {s}: {s}", .{ nick, cnt, n.from, n.msg });
                    }
                }
                if (cnt == 0) try self.sendFmt(.help, "NOTICE {s} :You have no notes.", .{nick});
            }
        } else if (std.ascii.eqlIgnoreCase(cmd, "status")) {
            const ufr = u.getFlagRecord(null);
            if (!ufr.globMaster() and !ufr.globOwner()) return;
            try self.sendFmt(.help, "NOTICE {s} :Zigdrop {s}: users={d} channels={d} uptime={d}s", .{
                nick,
                self.bot.botnick,
                self.bot.users.count(),
                self.channels.items.len,
                now_s - self.bot.start_time_s,
            });
        } else if (std.ascii.eqlIgnoreCase(cmd, "rehash")) {
            const ufr = u.getFlagRecord(null);
            if (!ufr.globMaster() and !ufr.globOwner()) return;
            self.bot.rehash_requested = true;
            if (self.bot.hooks.rehash_fn) |rf| rf(self.bot.hooks.ctx);
            try self.sendFmt(.help, "NOTICE {s} :Rehashing.", .{nick});
        } else if (std.ascii.eqlIgnoreCase(cmd, "jump")) {
            const ufr = u.getFlagRecord(null);
            if (!ufr.globMaster() and !ufr.globOwner()) return;
            const host = core.misc.newSplit(&rest);
            const port_s = core.misc.newSplit(&rest);
            const srv_pw = core.misc.rmSpace(rest);
            const port = std.fmt.parseUnsigned(u16, port_s, 10) catch self.bot.config.network.default_port;
            try self.sendFmt(.help, "NOTICE {s} :Jumping server...", .{nick});
            try self.jump(host, port, srv_pw);
        } else if (std.ascii.eqlIgnoreCase(cmd, "die")) {
            const ufr = u.getFlagRecord(null);
            if (!ufr.globOwner()) return;
            const rsn = if (rest.len > 0) rest else "MSG die";
            if (self.bot.hooks.die_fn) |df| df(self.bot.hooks.ctx, rsn);
        }
    }

    fn handleNotice(self: *IrcClient, msg: *const parser.Message, now_s: i64, tag_acct: ?[]const u8) !void {
        const pref = msg.prefix orelse return;
        const target = msg.param(0) orelse return;
        const text = msg.param(1) orelse "";
        const uh = pref.uhost();
        if (self.isIgnored(pref.raw, now_s)) return;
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

test "IrcClient channel enforcement (+autoop/+bitch/+protectops/+revenge/+greet/bans/idle-kick), floods, need, and MSG commands" {
    const a = std.testing.allocator;
    var ctx = try testAllocCtx(a);
    defer ctx.deinit();

    const crec = try ctx.chans.addChannel("#ops");
    crec.aop_min = 0;
    crec.aop_max = 0;
    crec.flags.autoop = true;
    crec.flags.autovoice = true;
    crec.flags.bitch = true;
    crec.flags.protectops = true;
    crec.flags.revenge = true;
    crec.revenge_mode = 2;
    crec.flags.greet = true;
    crec.flags.enforcebans = true;
    crec.idle_kick = 10;
    try crec.bans.add("*!*@evil.host", "Admin", "banned host", 0, 1000, 1000, true, false);

    var bot = try script.egg_api.BotState.init(a, &ctx.cfg, &ctx.users, &ctx.chans, &ctx.timers, &ctx.logger, &ctx.binds, &ctx.traffic);
    defer bot.deinit();
    bot.creating_userfile = true;
    bot.now_override_s = 10_000;

    var cli = try IrcClient.init(a, &bot, .{ .msg_rate_override_s = 0 });
    defer cli.deinit();

    // 1. -m first-owner MSG hello + pass + ident
    try cli.handleLine(":Founder!~f@founder.net PRIVMSG Zigdrop :hello", 10_000_000);
    const founder = ctx.users.getByHandle("Founder").?;
    try std.testing.expect(founder.getFlagRecord(null).globOwner());
    try std.testing.expect(!bot.creating_userfile);

    try cli.handleLine(":Founder!~f@founder.net PRIVMSG Zigdrop :pass mysecret", 10_001_000);
    try std.testing.expect(cli.verifyMsgPass(founder, "mysecret"));
    try cli.handleLine(":Founder!~f@new.host PRIVMSG Zigdrop :ident mysecret Founder", 10_002_000);
    try std.testing.expect(founder.hosts.items.len >= 2);

    // Add trusted op Alice (+oa) & set greet info, plus voice Bob (+v)
    const alice_u = try ctx.users.addUser("Alice", "alice!*@good.net", core.flags.USER_OP | core.flags.USER_AUTOOP);
    try alice_u.setOptStr(&alice_u.info, "Welcome Alice!", false);
    _ = try ctx.users.addUser("Bob", "bob!*@good.net", core.flags.USER_VOICE);

    // Bot joins and gets opped on #ops
    try cli.handleLine(":Zigdrop!~z@bot JOIN #ops", 10_003_000);
    try cli.handleLine(":ChanServ!s@srv MODE #ops +o Zigdrop", 10_004_000);
    _ = cli.queue.clear(null);

    // 2. +autoop and +greet when Alice joins; +autovoice when Bob joins; banned host kicked on join
    try cli.handleLine(":Alice!alice@good.net JOIN #ops", 10_005_000);
    try cli.handleLine(":Bob!bob@good.net JOIN #ops", 10_006_000);
    try cli.handleLine(":Troll!x@evil.host JOIN #ops", 10_007_000);

    var saw_op_alice = false;
    var saw_voice_bob = false;
    var saw_kick_troll = false;
    var saw_greet_alice = false;
    for (cli.queue.mode_q.items) |l| {
        if (std.mem.eql(u8, l, "MODE #ops +o Alice")) saw_op_alice = true;
        if (std.mem.eql(u8, l, "MODE #ops +v Bob")) saw_voice_bob = true;
        if (std.mem.eql(u8, l, "KICK #ops Troll :banned")) saw_kick_troll = true;
    }
    for (cli.queue.help_q.items) |l| {
        if (std.mem.eql(u8, l, "PRIVMSG #ops :[Alice] Welcome Alice!")) saw_greet_alice = true;
    }
    try std.testing.expect(saw_op_alice and saw_voice_bob and saw_kick_troll and saw_greet_alice);

    // 3. +bitch removes unauthorized op; +protectops/+revenge re-ops Alice and kicks Mallory; auto-rejoin & need 475
    _ = cli.queue.clear(null);
    try cli.handleLine(":Mallory!m@other.net JOIN #ops", 10_008_000);
    try cli.handleLine(":ChanServ!s@srv MODE #ops +o Mallory", 10_009_000);
    try cli.handleLine(":Mallory!m@other.net MODE #ops -o Alice", 10_010_000);
    var saw_deop_mallory = false;
    var saw_reop_alice = false;
    var saw_revenge_kick = false;
    for (cli.queue.mode_q.items) |l| {
        if (std.mem.eql(u8, l, "MODE #ops -o Mallory")) saw_deop_mallory = true;
        if (std.mem.eql(u8, l, "MODE #ops +o Alice")) saw_reop_alice = true;
        if (std.mem.eql(u8, l, "KICK #ops Mallory :revenge")) saw_revenge_kick = true;
    }
    try std.testing.expect(saw_deop_mallory and saw_reop_alice and saw_revenge_kick);

    // 4. idle-kick evicts idle unopped non-exempt RandomGuy
    try cli.handleLine(":RandomGuy!r@rand.net JOIN #ops", 10_011_000);
    _ = cli.queue.clear(null);
    try cli.enforceIdleKick(11_000);
    var saw_idle_kick = false;
    for (cli.queue.mode_q.items) |l| {
        if (std.mem.eql(u8, l, "KICK #ops RandomGuy :idle")) saw_idle_kick = true;
    }
    try std.testing.expect(saw_idle_kick);

    // 5. MSG op & ignore filtering
    _ = cli.queue.clear(null);
    try cli.handleLine(":Founder!~f@new.host PRIVMSG Zigdrop :op mysecret #ops", 11_001_000);
    try std.testing.expectEqual(@as(usize, 1), cli.queue.mode_q.items.len);
    try std.testing.expectEqualStrings("MODE #ops +o Founder", cli.queue.mode_q.items[0]);

    try ctx.users.ignores.add("*!*@ignored.net", "Admin", "mute", 0, 1000, true);
    var saw_pub = false;
    const CB = struct {
        fn onPub(p: ?*anyopaque, _: []const []const u8) script.binds.BindResult {
            const flag: *bool = @ptrCast(@alignCast(p.?));
            flag.* = true;
            return .executed;
        }
    };
    _ = try ctx.binds.bindNative("pub", "-", "!ping", "test:ign", CB.onPub, &saw_pub);
    try cli.handleLine(":Spam!s@ignored.net PRIVMSG #ops :!ping", 11_002_000);
    try std.testing.expect(!saw_pub);
}

test "IrcClient ModeBatcher pushmode/flushmode, netsplit splt/rejn/wait_split/stopnethack, dynamicbans, aop-delay, bounce-*, kick_method, 437 juped, CTCP DCC CHAT" {
    const a = std.testing.allocator;
    var ctx = try testAllocCtx(a);
    defer ctx.deinit();
    ctx.cfg.irc.kick_method = 2;
    ctx.cfg.irc.bounce_bans = true;
    ctx.cfg.irc.bounce_modes = true;
    ctx.cfg.behaviour.wait_split = 30;

    const crec = try ctx.chans.addChannel("#net");
    crec.flags.autoop = true;
    crec.flags.dynamicbans = true;
    crec.ban_time = 10;
    crec.stopnethack_mode = 1;
    crec.aop_min = 5;
    crec.aop_max = 5;
    try crec.bans.add("*!*@old.ban", "Admin", "old", 2000, 1000, 1000, false, false);

    _ = try ctx.users.addUser("OpUser", "*!op@op.net", core.flags.USER_OP | core.flags.USER_AUTOOP | core.flags.USER_PARTY);
    _ = try ctx.users.addUser("NonOp", "*!nop@nop.net", core.flags.USER_PARTY);

    var bot = try script.egg_api.BotState.init(a, &ctx.cfg, &ctx.users, &ctx.chans, &ctx.timers, &ctx.logger, &ctx.binds, &ctx.traffic);
    defer bot.deinit();
    bot.now_override_s = 1000;

    const eng = try script.tcl_egg.TclEngine.init(a, &bot);
    defer eng.deinit();

    const DccRec = struct {
        called: bool = false,
        fn onDcc(p: ?*anyopaque, alloc: std.mem.Allocator, cmd: []const u8, _: []const script.egg_api.EggValue) !script.egg_api.EggValue {
            const self: *@This() = @ptrCast(@alignCast(p.?));
            if (std.mem.eql(u8, cmd, "ctcp_chat")) {
                self.called = true;
                return script.egg_api.EggValue.cloneStr(alloc, "DCC CHAT chat 2130706433 3333");
            }
            return .none;
        }
    };
    var dcc_rec = DccRec{};
    bot.hooks.dcc_ctx = &dcc_rec;
    bot.hooks.dcc_call_fn = DccRec.onDcc;

    var cli = try IrcClient.init(a, &bot, .{ .msg_rate_override_s = 0 });
    defer cli.deinit();
    cli.installJumpHook();

    a.free(try eng.eval(
        \\set evlog {}
        \\bind splt - * on_splt
        \\proc on_splt {n u h ch} { global evlog; lappend evlog "splt:$n:$ch" }
        \\bind rejn - * on_rejn
        \\proc on_rejn {n u h ch} { global evlog; lappend evlog "rejn:$n:$ch" }
    ));

    // Numeric 437 marks channel juped; own JOIN clears it
    try cli.handleLine(":irc.srv 437 Zigdrop #net :Nick/channel is temporarily unavailable", 1_000_000);
    const j1 = try eng.eval("ischanjuped #net");
    defer a.free(j1);
    try std.testing.expectEqualStrings("1", j1);

    try cli.handleLine(":Zigdrop!~z@bot JOIN #net", 1_001_000);
    const j2 = try eng.eval("ischanjuped #net");
    defer a.free(j2);
    try std.testing.expectEqualStrings("0", j2);
    try cli.handleLine(":irc.srv MODE #net +o Zigdrop", 1_002_000);
    _ = cli.queue.clear(null);

    // pushmode + flushmode batching
    a.free(try eng.eval(
        \\pushmode #net +o Alice
        \\pushmode #net +v Bob
        \\pushmode #net +b *!*@bad.com
        \\pushmode #net -b *!*@bad.com
        \\flushmode #net
    ));
    try std.testing.expectEqual(@as(usize, 1), cli.queue.mode_q.items.len);
    try std.testing.expectEqualStrings("MODE #net +ov Alice Bob", cli.queue.mode_q.items[0]);
    _ = cli.queue.clear(null);

    // Netsplit QUIT -> splt bind + wasop/washalfop + split retained, then rejoin -> rejn + stopnethack
    try cli.handleLine(":OpUser!op@op.net JOIN #net", 1_003_000);
    bot.now_override_s = 1009;
    try cli.processAopDelays(1009); // aop-delay=5s fires after 5s!
    try cli.flushAllModeBatchers();
    try std.testing.expect(cli.queue.mode_q.items.len >= 1);
    try std.testing.expectEqualStrings("MODE #net +o OpUser", cli.queue.mode_q.items[0]);
    _ = cli.queue.clear(null);

    try cli.handleLine(":irc.srv MODE #net +o OpUser", 1_010_000);
    try cli.handleLine(":NonOp!nop@nop.net JOIN #net", 1_011_000);
    try cli.handleLine(":OpUser!op@op.net QUIT :hub1.irc.net hub2.irc.net", 1_020_000);
    try cli.handleLine(":NonOp!nop@nop.net QUIT :hub1.irc.net hub2.irc.net", 1_020_000);
    try std.testing.expect(cli.findChannel("#net").?.findMember("OpUser").?.split);
    try std.testing.expect(cli.findChannel("#net").?.findMember("OpUser").?.wasop);

    // Rejoin before wait_split: triggers rejn bind and server +o on NonOp is stopped (stopnethack_mode=1)
    try cli.handleLine(":NonOp!nop@nop.net JOIN #net", 1_025_000);
    try cli.handleLine(":hub2.irc.net MODE #net +o NonOp", 1_026_000);
    var saw_stopnethack = false;
    for (cli.queue.mode_q.items) |l| {
        if (std.mem.eql(u8, l, "MODE #net -o NonOp")) saw_stopnethack = true;
    }
    try std.testing.expect(saw_stopnethack);
    const evlog = try eng.eval("set evlog");
    defer a.free(evlog);
    try std.testing.expect(std.mem.indexOf(u8, evlog, "splt:OpUser:#net") != null);
    try std.testing.expect(std.mem.indexOf(u8, evlog, "rejn:NonOp:#net") != null);

    // wait_split expires OpUser; dynamicbans removes old ban (> 600s) in tickMinute
    _ = cli.queue.clear(null);
    try cli.tickMinute(2000);
    try std.testing.expect(cli.findChannel("#net").?.findMember("OpUser") == null);
    var saw_dyn_unban = false;
    for (cli.queue.mode_q.items) |l| {
        if (std.mem.eql(u8, l, "MODE #net -b *!*@old.ban")) saw_dyn_unban = true;
    }
    try std.testing.expect(saw_dyn_unban);

    // bouncebans & bouncemodes
    _ = cli.queue.clear(null);
    try cli.handleLine(":NonOp!nop@nop.net MODE #net +bm *!*@evil.org", 2_010_000);
    var saw_bounce_b = false;
    var saw_bounce_m = false;
    for (cli.queue.mode_q.items) |l| {
        if (std.mem.eql(u8, l, "MODE #net -b *!*@evil.org")) saw_bounce_b = true;
        if (std.mem.eql(u8, l, "MODE #net -m")) saw_bounce_m = true;
    }
    try std.testing.expect(saw_bounce_b and saw_bounce_m);

    // kick_method=2 batches two kicks sharing reason
    _ = cli.queue.clear(null);
    cli.enqueueChannelKick("#net", "U1", "spam");
    cli.enqueueChannelKick("#net", "U2", "spam");
    try cli.flushAllKicks();
    try std.testing.expectEqual(@as(usize, 1), cli.queue.mode_q.items.len);
    try std.testing.expectEqualStrings("KICK #net U1,U2 :spam", cli.queue.mode_q.items[0]);

    // CTCP CHAT invokes dcc_call_fn("ctcp_chat") and replies
    _ = cli.queue.clear(null);
    try cli.handleLine(":OpUser!op@op.net PRIVMSG Zigdrop :\x01CHAT\x01", 2_020_000);
    try std.testing.expect(dcc_rec.called);
    try std.testing.expectEqual(@as(usize, 1), cli.queue.help_q.items.len);
    try std.testing.expectEqualStrings("NOTICE OpUser :\x01DCC CHAT chat 2130706433 3333\x01", cli.queue.help_q.items[0]);
}

test "IrcClient parity gaps: ChannelFlags (-userbans/-userexempts/-userinvites/+nodesynch/+revengebot/+seen), batcher, info, optimize_kicks, connect_timeout, notify_newusers" {
    const a = std.testing.allocator;
    var cfg = try config_mod.config.EggConfig.initDefault(a);
    defer cfg.deinit();
    a.free(cfg.bot.nick);
    cfg.bot.nick = try a.dupe(u8, "ZBot");
    cfg.behaviour.optimize_kicks = 0;
    cfg.behaviour.stack_limit = 2;
    cfg.irc.prevent_mixing = true;
    cfg.irc.use_exempts = true;
    cfg.irc.use_invites = true;
    cfg.irc.no_chanrec_info = true;
    cfg.irc.learn_users = true;
    cfg.behaviour.wait_info = 60;
    cfg.network.connect_timeout = 5;
    a.free(cfg.bot.notify_newusers);
    cfg.bot.notify_newusers = try a.dupe(u8, "Admin");

    var users = store.userdb.UserDb.init(a);
    defer users.deinit();
    _ = try users.addUser("Admin", "*!*@admin.net", core.flags.USER_OWNER | core.flags.USER_MASTER | core.flags.USER_OP);
    const bot_u = try users.addUser("PeerBot", "*!peer@bot.net", core.flags.USER_BOT | core.flags.USER_OP);
    _ = bot_u;
    const gr_u = try users.addUser("GreetU", "*!gr@user.net", 0);
    gr_u.info = try a.dupe(u8, "global greet");
    const gr_cr = try gr_u.getOrAddChanRec("#gap");
    gr_cr.info = try a.dupe(u8, "chanrec greet");

    var chans = store.channels.ChannelDb.init(a);
    defer chans.deinit();
    const crec = try chans.addChannel("#gap");
    crec.flags.greet = true;
    crec.flags.seen = true;
    crec.flags.userbans = false;
    crec.flags.userexempts = false;
    crec.flags.userinvites = false;
    crec.flags.nodesynch = false;
    crec.flags.protectops = false;
    crec.flags.revenge = false;
    crec.flags.revengebot = false;
    crec.revenge_mode = 1;

    var timers = core.timers.TimerManager.init(a);
    defer timers.deinit();
    var logger = core.logging.Logger.init(a);
    defer logger.deinit();
    var binds = try script.binds.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try script.egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();
    bot.now_override_s = 1000;

    var cli = try IrcClient.init(a, &bot, .{});
    defer cli.deinit();
    cli.installJumpHook();

    try cli.handleLine(":ZBot!~z@bot JOIN #gap", 1_000_000);
    try cli.handleLine(":irc.srv MODE #gap +o ZBot", 1_000_100);
    try cli.handleLine(":ModUser!m@u.net JOIN #gap", 1_000_200);
    try cli.handleLine(":PeerBot!peer@bot.net JOIN #gap", 1_000_300);
    try cli.handleLine(":irc.srv MODE #gap +o PeerBot", 1_000_400);
    _ = cli.queue.clear(null);

    // 1. -userbans / -userexempts / -userinvites reverse user-set +b/+e/+I
    try cli.handleLine(":ModUser!m@u.net MODE #gap +beI *!*@a.net *!*@b.net *!*@c.net", 1_001_000);
    var rev_b = false;
    var rev_e = false;
    var rev_I = false;
    for (cli.queue.mode_q.items) |l| {
        if (std.mem.indexOf(u8, l, "-b") != null) rev_b = true;
        if (std.mem.indexOf(u8, l, "-e") != null) rev_e = true;
        if (std.mem.indexOf(u8, l, "-I") != null) rev_I = true;
    }
    try std.testing.expect(rev_b and rev_e and rev_I);

    // 2. +nodesynch skips -userbans auto-reversal
    _ = cli.queue.clear(null);
    crec.flags.nodesynch = true;
    try cli.handleLine(":ModUser!m@u.net MODE #gap +b *!*@skip.net", 1_002_000);
    try std.testing.expectEqual(@as(usize, 0), cli.queue.mode_q.items.len);
    crec.flags.nodesynch = false;

    // 3. -revengebot skips revenge when bot is deopped; +revengebot deops attacker
    _ = cli.queue.clear(null);
    try cli.handleLine(":ModUser!m@u.net MODE #gap -o PeerBot", 1_003_000);
    try std.testing.expectEqual(@as(usize, 0), cli.queue.mode_q.items.len);
    crec.flags.revengebot = true;
    try cli.handleLine(":irc.srv MODE #gap +o PeerBot", 1_003_100);
    _ = cli.queue.clear(null);
    try cli.handleLine(":ModUser!m@u.net MODE #gap -o PeerBot", 1_003_200);
    var saw_revenge_deop = false;
    for (cli.queue.mode_q.items) |l| {
        if (std.mem.eql(u8, l, "MODE #gap -o ModUser")) saw_revenge_deop = true;
    }
    try std.testing.expect(saw_revenge_deop);

    // 4. +seen live_seen recorded on JOIN, PART, QUIT
    try cli.handleLine(":GreetU!gr@user.net JOIN #gap", 1_004_000);
    try std.testing.expectEqualStrings("joined", bot.live_seen.get("greetu").?.action);
    try cli.handleLine(":GreetU!gr@user.net PART #gap :bye", 1_004_100);
    try std.testing.expectEqualStrings("left", bot.live_seen.get("greetu").?.action);

    // 5. no_chanrec_info prefers global greet + wait_info throttles repeat greeting within 60s
    bot.now_override_s = 1070; // >60s since 1000 join -> greet fires again
    _ = cli.queue.clear(null);
    try cli.handleLine(":GreetU!gr@user.net JOIN #gap", 1_070_000);
    try std.testing.expectEqual(@as(usize, 1), cli.queue.help_q.items.len);
    try std.testing.expect(std.mem.indexOf(u8, cli.queue.help_q.items[0], "global greet") != null);
    try cli.handleLine(":GreetU!gr@user.net QUIT :bye", 1_071_000);
    try std.testing.expectEqualStrings("quit", bot.live_seen.get("greetu").?.action);
    bot.now_override_s = 1075; // <60s since 1070 -> throttled by wait_info
    _ = cli.queue.clear(null);
    try cli.handleLine(":GreetU!gr@user.net JOIN #gap", 1_075_000);
    try std.testing.expectEqual(@as(usize, 0), cli.queue.help_q.items.len);

    // 6. optimize_kicks=0 emits individual KICK lines even with same reason
    _ = cli.queue.clear(null);
    cli.enqueueChannelKick("#gap", "U1", "flood");
    cli.enqueueChannelKick("#gap", "U2", "flood");
    try cli.flushAllKicks();
    try std.testing.expectEqual(@as(usize, 2), cli.queue.mode_q.items.len);
    try std.testing.expectEqualStrings("KICK #gap U1 :flood", cli.queue.mode_q.items[0]);
    try std.testing.expectEqualStrings("KICK #gap U2 :flood", cli.queue.mode_q.items[1]);

    // 7. prevent_mixing=1 + stack_limit=2 separates user prefix ops (+o/+v) from channel modes (+m)
    _ = cli.queue.clear(null);
    const gap_ch = cli.findChannel("#gap").?;
    try gap_ch.batcher.pushMode(true, 'o', "A1");
    try gap_ch.batcher.pushMode(true, 'm', null);
    try gap_ch.batcher.pushMode(true, 'v', "A2");
    try gap_ch.batcher.pushMode(true, 'o', "A3");
    try cli.flushChannelBatcher(gap_ch);
    try std.testing.expectEqual(@as(usize, 3), cli.queue.mode_q.items.len);

    // 8. MSG hello creates new user and delivers note per notify_newusers
    _ = cli.queue.clear(null);
    try cli.handleLine(":Newbie!nb@new.net PRIVMSG ZBot :hello", 1_006_000);
    try std.testing.expect(users.getByHandle("Newbie") != null);
    try std.testing.expect(bot.notes_box.items.len >= 1);
    try std.testing.expectEqualStrings("Admin", bot.notes_box.items[bot.notes_box.items.len - 1].to);

    // 9. connect_timeout aborts stalled non-writable connecting socket
    cli.fd = 9999; // dummy valid sentinel (closeSocket avoids closing real stdin; set fd=-1 after or use pipe)
    var pipes: [2]std.posix.fd_t = undefined;
    _ = std.os.linux.pipe(&pipes);
    net.socket.closeFd(pipes[1]);
    cli.fd = pipes[0];
    cli.conn_state = .connecting;
    cli.connect_started_ms = 10_000;
    try std.testing.expectError(error.ConnectionTimedOut, cli.step(16_000, false));
}

test "IrcClient distinct +a (admin) vs +q (owner), numeric 800 ircx_enabled, and HOOK_QSERV on flush" {
    const a = std.testing.allocator;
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
    const QProbe = struct {
        var qserv_hits: usize = 0;
        fn onModHook(_: ?*anyopaque, hook_id: u8) void {
            if (hook_id == 108) qserv_hits += 1;
        }
    };
    QProbe.qserv_hits = 0;
    bot.hooks.mod_hook_fn = QProbe.onModHook;

    var cli = try IrcClient.init(a, &bot, .{});
    defer cli.deinit();

    // Numeric 800 sets bot.ircx_enabled
    try std.testing.expect(!bot.ircx_enabled);
    try cli.handleLine(":irc.srv 800 Zigdrop :IRCX", 1_000_000);
    try std.testing.expect(bot.ircx_enabled);

    // ISUPPORT PREFIX=(qaohv)~&@%+ separates owner (+q/~) and admin (+a/&)
    try cli.handleLine(":irc.srv 005 Zigdrop PREFIX=(qaohv)~&@%+ :are supported", 1_000_000);
    try cli.handleLine(":irc.srv 353 Zigdrop = #qa :~Founder &Admin1", 1_000_100);
    try std.testing.expect(cli.findChannel("#qa").?.findMember("Founder").?.owner);
    try std.testing.expect(!cli.findChannel("#qa").?.findMember("Founder").?.admin);
    try std.testing.expect(!cli.findChannel("#qa").?.findMember("Admin1").?.owner);
    try std.testing.expect(cli.findChannel("#qa").?.findMember("Admin1").?.admin);
    try cli.handleLine(":Founder!f@x MODE #qa -a Admin1", 1_000_200);
    try std.testing.expect(!cli.findChannel("#qa").?.findMember("Admin1").?.admin);

    // HOOK_QSERV (108) fires when IrcQueue flushes into WriteQueue during step()
    var srv_l = try net.socket.ListenerSocket.bindAndListen(core.cidr.IpAddr.parse("127.0.0.1").?, 0, 2);
    defer srv_l.deinit();
    const conn = try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, srv_l.port, null);
    var acc_fd: std.posix.fd_t = -1;
    for (0..20) |_| {
        if (try srv_l.accept()) |acc| {
            acc_fd = acc.fd;
            break;
        }
        net.socket.sleepMs(2);
    }
    try std.testing.expect(acc_fd >= 0);
    defer net.socket.closeFd(acc_fd);

    cli.fd = conn.fd;
    cli.conn_state = .online;
    var ps = try bot.call("putnow", &.{.{ .string = @constCast("PING :qserv") }});
    defer ps.deinit(a);
    try cli.step(1_001_000, false);
    try std.testing.expect(QProbe.qserv_hits >= 1);
}

test "IrcClient own JOIN triggers MODE +b/+e/+I sync and records seen=joined without stray left" {
    const a = std.testing.allocator;
    var cfg = try config_mod.config.EggConfig.initDefault(a);
    defer cfg.deinit();
    cfg.irc.use_exempts = true;
    cfg.irc.use_invites = true;
    var users = store.userdb.UserDb.init(a);
    defer users.deinit();
    var chans = store.channels.ChannelDb.init(a);
    defer chans.deinit();
    const crec = try chans.addChannel("#sync");
    crec.flags.seen = true;
    var timers = core.timers.TimerManager.init(a);
    defer timers.deinit();
    var logger = core.logging.Logger.init(a);
    defer logger.deinit();
    var binds = try script.binds.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try script.egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();
    bot.now_override_s = 1000;

    var cli = try IrcClient.init(a, &bot, .{});
    defer cli.deinit();

    try cli.handleLine(":irc.srv 005 Zigdrop EXCEPTS=e INVEX=I CHANMODES=beI,k,l,mnt :are supported", 1_000_000);
    _ = cli.queue.clear(null);
    try cli.handleLine(":Zigdrop!~z@bot JOIN #sync", 1_001_000);

    try std.testing.expectEqualStrings("joined", bot.live_seen.get("zigdrop").?.action);
    var saw_m = false;
    var saw_b = false;
    var saw_e = false;
    var saw_i = false;
    for (cli.queue.mode_q.items) |l| {
        if (std.mem.eql(u8, l, "MODE #sync")) saw_m = true;
        if (std.mem.eql(u8, l, "MODE #sync +b")) saw_b = true;
        if (std.mem.eql(u8, l, "MODE #sync +e")) saw_e = true;
        if (std.mem.eql(u8, l, "MODE #sync +I")) saw_i = true;
    }
    try std.testing.expect(saw_m and saw_b and saw_e and saw_i);
}
