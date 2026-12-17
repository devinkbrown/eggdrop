// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop DCC, Partyline, and Telnet session manager
//! (`src/dcc.c`, `src/dccutil.c`, `src/tcldcc.c` parity).
//!
//! Features:
//! - Non-blocking TCP + optional ArmorTLS listeners & client sockets integrated with `net.reactor`
//! - RFC 854 Telnet IAC (`0xFF`) option & subnegotiation filtering + `IAC WILL/WONT ECHO` password masking
//! - Per-IP telnet flood throttling (`telnet-flood`), `stealth-telnets`, `open-telnets`, `password-timeout`, `require-p`
//! - Unified PBKDF2 / legacy Blowfish user authentication (`bot.users.verifyPassword`)
//! - Global (`0..99999`) & local (`100000+`) partyline channels, `.echo`, `.away`, `.console`
//! - Full bind dispatch (`filt`, `dcc`, `chat`, `chon`, `chof`, `chjn`, `chpt`, `away`, `bcst`, `act`, `nkch`)

const std = @import("std");
const platform = @import("../substrate/platform.zig");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const store = @import("../store/root.zig");
const script = @import("../script/root.zig");
const cmds = @import("cmds.zig");

pub const DccType = enum {
    listen,
    telnet_id,
    telnet_pw,
    telnet_new,
    chat,
    bot,
    bot_new,
    fork_bot,
    relay,
    relaying,
    script,
    get,
    send,
    files,
    webui,
};

pub const ListenMode = enum {
    all,
    users,
    bots,
};

const TelnetIacState = enum {
    normal,
    iac,
    iac_opt,
    sb,
    sb_iac,
};

const TelnetFloodTracker = struct {
    timestamps: std.ArrayList(i64) = .empty,

    fn deinit(self: *TelnetFloodTracker, allocator: std.mem.Allocator) void {
        self.timestamps.deinit(allocator);
    }
};

pub const DccEntry = struct {
    allocator: std.mem.Allocator,
    idx: i64,
    fd: std.posix.fd_t = -1,
    listener: ?net.socket.ListenerSocket = null,
    tls: ?net.tls_stream.TlsStream = null,
    use_tls: bool = false,
    dtype: DccType,
    listen_mode: ListenMode = .all,

    nick: []u8,
    host: []u8,
    peer_ip: ?core.cidr.IpAddr = null,
    port: u16 = 0,
    chan: i32 = 0,
    console: u32 = core.flags.LOG_MISC | core.flags.LOG_CMDS | core.flags.LOG_PUBLIC,
    echo: bool = true,
    away: ?[]u8 = null,

    connected_at: i64,
    last_activity: i64,
    telnet_mode: bool = false,
    iac_state: TelnetIacState = .normal,
    auth_attempts: u8 = 0,
    pending_handle: []u8,

    line_buf: net.socket.LineBuffer,
    write_q: net.socket.WriteQueue,
    out_capture: std.ArrayList(u8) = .empty,

    pub fn init(allocator: std.mem.Allocator, idx: i64, dtype: DccType, now_s: i64) !DccEntry {
        return .{
            .allocator = allocator,
            .idx = idx,
            .dtype = dtype,
            .nick = try allocator.dupe(u8, ""),
            .host = try allocator.dupe(u8, ""),
            .connected_at = now_s,
            .last_activity = now_s,
            .pending_handle = try allocator.dupe(u8, ""),
            .line_buf = net.socket.LineBuffer.init(allocator, 4096),
            .write_q = net.socket.WriteQueue.init(allocator, 65536),
        };
    }

    pub fn deinit(self: *DccEntry) void {
        if (self.listener) |*l| l.deinit();
        if (self.tls) |*t| {
            if (self.fd >= 0) t.closeNotify(self.fd) catch {};
            t.deinit();
        }
        if (self.fd >= 0) net.socket.closeFd(self.fd);
        self.allocator.free(self.nick);
        self.allocator.free(self.host);
        if (self.away) |a| self.allocator.free(a);
        self.allocator.free(self.pending_handle);
        self.line_buf.deinit();
        self.write_q.deinit();
        self.out_capture.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn setNick(self: *DccEntry, new_nick: []const u8) !void {
        const dup = try self.allocator.dupe(u8, new_nick);
        self.allocator.free(self.nick);
        self.nick = dup;
    }

    pub fn setHost(self: *DccEntry, new_host: []const u8) !void {
        const dup = try self.allocator.dupe(u8, new_host);
        self.allocator.free(self.host);
        self.host = dup;
    }

    pub fn setPendingHandle(self: *DccEntry, h: []const u8) !void {
        const dup = try self.allocator.dupe(u8, h);
        self.allocator.free(self.pending_handle);
        self.pending_handle = dup;
    }

    pub fn setAway(self: *DccEntry, msg_opt: ?[]const u8) !void {
        if (self.away) |old| self.allocator.free(old);
        self.away = if (msg_opt) |m| if (m.len > 0) try self.allocator.dupe(u8, m) else null else null;
    }

    pub fn filterTelnetBytes(self: *DccEntry, raw: []const u8, out: *std.ArrayList(u8)) !void {
        for (raw) |b| {
            switch (self.iac_state) {
                .normal => {
                    if (b == 0xFF) {
                        self.iac_state = .iac;
                        self.telnet_mode = true;
                    } else if (b != 0x00) {
                        try out.append(self.allocator, b);
                    }
                },
                .iac => {
                    switch (b) {
                        0xFF => {
                            try out.append(self.allocator, 0xFF);
                            self.iac_state = .normal;
                        },
                        251, 252, 253, 254 => self.iac_state = .iac_opt, // WILL, WONT, DO, DONT
                        250 => self.iac_state = .sb, // SB
                        else => self.iac_state = .normal,
                    }
                },
                .iac_opt => self.iac_state = .normal,
                .sb => {
                    if (b == 0xFF) self.iac_state = .sb_iac;
                },
                .sb_iac => {
                    if (b == 240) { // SE
                        self.iac_state = .normal;
                    } else if (b != 0xFF) {
                        self.iac_state = .sb;
                    }
                },
            }
        }
    }
};

pub const DccManager = struct {
    allocator: std.mem.Allocator,
    bot: *script.egg_api.BotState,
    tls_ctx: ?*net.tls_stream.TlsContext = null,
    entries: std.ArrayList(*DccEntry) = .empty,
    next_idx: i64 = 1,
    flood_map: std.StringHashMapUnmanaged(TelnetFloodTracker) = .{},

    /// Optional runtime bridge for commands like `.say`, `.kick`, `.save`.
    irc_send_fn: ?*const fn (?*anyopaque, []const u8) void = null,
    irc_ctx: ?*anyopaque = null,

    pub fn init(allocator: std.mem.Allocator, bot: *script.egg_api.BotState, tls_ctx: ?*net.tls_stream.TlsContext) DccManager {
        return .{
            .allocator = allocator,
            .bot = bot,
            .tls_ctx = tls_ctx,
        };
    }

    pub fn deinit(self: *DccManager) void {
        if (self.bot.hooks.dcc_ctx == @as(?*anyopaque, self) and self.bot.hooks.put_dcc_fn == putDccHookCallback) {
            self.bot.hooks.put_dcc_fn = null;
            self.bot.hooks.dcc_ctx = null;
        }
        for (self.entries.items) |e| {
            e.deinit();
            self.allocator.destroy(e);
        }
        self.entries.deinit(self.allocator);

        var fit = self.flood_map.iterator();
        while (fit.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            kv.value_ptr.deinit(self.allocator);
        }
        self.flood_map.deinit(self.allocator);
    }

    pub fn installDccHook(self: *DccManager) void {
        self.bot.hooks.dcc_ctx = self;
        self.bot.hooks.put_dcc_fn = putDccHookCallback;
    }

    fn putDccHookCallback(ctx: ?*anyopaque, idx: i64, text: []const u8) void {
        const self: *DccManager = @ptrCast(@alignCast(ctx.?));
        self.sendIdx(idx, text) catch {};
    }

    fn allocEntry(self: *DccManager, dtype: DccType, now_s: i64) !*DccEntry {
        const idx = self.next_idx;
        self.next_idx += 1;
        const e = try self.allocator.create(DccEntry);
        errdefer self.allocator.destroy(e);
        e.* = try DccEntry.init(self.allocator, idx, dtype, now_s);
        errdefer e.deinit();
        try self.entries.append(self.allocator, e);
        return e;
    }

    pub fn addListener(
        self: *DccManager,
        ip: core.cidr.IpAddr,
        port: u16,
        use_tls: bool,
        mode: ListenMode,
        reactor_opt: ?*net.reactor.Reactor,
    ) !*DccEntry {
        var listener = try net.socket.ListenerSocket.bindAndListen(ip, port, 16);
        errdefer listener.deinit();

        const now_s = self.bot.nowSeconds();
        const e = try self.allocEntry(.listen, now_s);
        e.listener = listener;
        e.port = listener.port;
        e.use_tls = use_tls;
        e.listen_mode = mode;
        try e.setNick("(telnet)");

        var ipbuf: [64]u8 = undefined;
        try e.setHost(ip.format(&ipbuf) catch "unknown");

        if (reactor_opt) |r| {
            try r.register(listener.fd, @intCast(e.idx), .{ .readable = true, .writable = false });
        }
        return e;
    }

    /// Create an authenticated partyline session without a TCP socket (for headless tests / scripts).
    pub fn addVirtualSession(self: *DccManager, nick: []const u8, host: []const u8, chan: i32) !*DccEntry {
        const now_s = self.bot.nowSeconds();
        const e = try self.allocEntry(.chat, now_s);
        e.chan = chan;
        try e.setNick(nick);
        try e.setHost(host);
        return e;
    }

    pub fn findByIdx(self: *const DccManager, idx: i64) ?*DccEntry {
        for (self.entries.items) |e| {
            if (e.idx == idx) return e;
        }
        return null;
    }

    pub fn findByNick(self: *const DccManager, nick: []const u8) ?*DccEntry {
        for (self.entries.items) |e| {
            if (e.dtype != .listen and std.ascii.eqlIgnoreCase(e.nick, nick)) return e;
        }
        return null;
    }

    pub fn sendRawIdx(self: *DccManager, idx: i64, bytes: []const u8) !void {
        const e = self.findByIdx(idx) orelse return error.InvalidDccIdx;
        if (e.fd < 0) {
            try e.out_capture.appendSlice(self.allocator, bytes);
            return;
        }
        try e.write_q.enqueue(bytes);
        self.bot.traffic.recordOut(.partyline, bytes.len);
        _ = self.flushEntryWrite(e) catch {};
    }

    pub fn sendIdx(self: *DccManager, idx: i64, text: []const u8) !void {
        const trimmed = std.mem.trimEnd(u8, text, "\r\n");
        const e = self.findByIdx(idx) orelse return error.InvalidDccIdx;
        if (e.fd < 0) {
            try e.out_capture.appendSlice(self.allocator, trimmed);
            try e.out_capture.appendSlice(self.allocator, "\r\n");
            return;
        }
        try e.write_q.enqueue(trimmed);
        try e.write_q.enqueue("\r\n");
        self.bot.traffic.recordOut(.partyline, trimmed.len + 2);
        _ = self.flushEntryWrite(e) catch {};
    }

    pub fn sendFmtIdx(self: *DccManager, idx: i64, comptime fmt: []const u8, args: anytype) !void {
        const msg = try std.fmt.allocPrint(self.allocator, fmt, args);
        defer self.allocator.free(msg);
        try self.sendIdx(idx, msg);
    }

    pub fn sendTelnetEcho(self: *DccManager, e: *DccEntry, hide_input: bool) !void {
        if (!e.telnet_mode) return;
        const seq: []const u8 = if (hide_input) "\xFF\xFB\x01" else "\xFF\xFC\x01";
        try self.sendRawIdx(e.idx, seq);
    }

    pub fn broadcastPartyline(self: *DccManager, chan: i32, exclude_idx: ?i64, text: []const u8) !void {
        for (self.entries.items) |e| {
            if (e.dtype != .chat) continue;
            if (e.chan != chan) continue;
            if (exclude_idx) |ex| {
                if (e.idx == ex and !e.echo) continue;
            }
            try self.sendIdx(e.idx, text);
        }
    }

    pub fn closeEntry(self: *DccManager, idx: i64, reactor_opt: ?*net.reactor.Reactor) void {
        for (self.entries.items, 0..) |e, pos| {
            if (e.idx != idx) continue;
            if (e.dtype == .chat and e.nick.len > 0) {
                var idx_buf: [24]u8 = undefined;
                const idx_s = std.fmt.bufPrint(&idx_buf, "{d}", .{e.idx}) catch "0";
                var ch_buf: [24]u8 = undefined;
                const ch_s = std.fmt.bufPrint(&ch_buf, "{d}", .{e.chan}) catch "0";
                const fr = self.userFlagRec(e.nick, null);
                _ = self.bot.binds.trigger("chof", e.nick, &fr, .{}, &.{ e.nick, idx_s });
                _ = self.bot.binds.trigger("chpt", e.nick, &fr, .{}, &.{ self.bot.effectiveBotnetNick(), e.nick, idx_s, ch_s });
            }
            if (reactor_opt) |r| {
                if (e.fd >= 0) r.unregister(e.fd);
                if (e.listener) |*l| r.unregister(l.fd);
            }
            _ = self.entries.orderedRemove(pos);
            e.deinit();
            self.allocator.destroy(e);
            return;
        }
    }

    pub fn bootIdx(self: *DccManager, idx: i64, reason: []const u8, reactor_opt: ?*net.reactor.Reactor) bool {
        if (self.findByIdx(idx) == null) return false;
        self.sendFmtIdx(idx, "*** Booted: {s}", .{reason}) catch {};
        self.closeEntry(idx, reactor_opt);
        return true;
    }

    pub fn userFlagRec(self: *const DccManager, handle: []const u8, chan_opt: ?[]const u8) core.flags.FlagRecord {
        if (self.bot.users.getByHandle(handle)) |u| {
            return u.getFlagRecord(chan_opt);
        }
        return .{ .match = core.flags.FR_GLOBAL };
    }

    fn recordTelnetAttempt(self: *DccManager, ip_str: []const u8, now_s: i64) !bool {
        const spec = self.bot.config.security.telnet_flood;
        if (spec.len == 0) return false;
        const thr = store.channels.FloodThreshold.parse(spec) catch return false;
        if (thr.count == 0 or thr.seconds == 0) return false;

        var gop = try self.flood_map.getOrPut(self.allocator, ip_str);
        if (!gop.found_existing) {
            gop.key_ptr.* = try self.allocator.dupe(u8, ip_str);
            gop.value_ptr.* = .{};
        }
        try gop.value_ptr.timestamps.append(self.allocator, now_s);
        const cutoff = now_s - @as(i64, thr.seconds);
        while (gop.value_ptr.timestamps.items.len > 0 and gop.value_ptr.timestamps.items[0] < cutoff) {
            _ = gop.value_ptr.timestamps.orderedRemove(0);
        }
        return gop.value_ptr.timestamps.items.len > thr.count;
    }

    fn acceptFromListener(self: *DccManager, listener_entry: *DccEntry, reactor_opt: ?*net.reactor.Reactor, now_s: i64) !void {
        const l = &(listener_entry.listener orelse return);
        while (true) {
            const acc = (try l.accept()) orelse break;
            errdefer net.socket.closeFd(acc.fd);

            var ipbuf: [64]u8 = undefined;
            const ip_str = acc.peer.ip.format(&ipbuf) catch "unknown";

            if (try self.recordTelnetAttempt(ip_str, now_s)) {
                net.socket.closeFd(acc.fd);
                continue;
            }

            const ce = try self.allocEntry(.telnet_id, now_s);
            ce.fd = acc.fd;
            ce.use_tls = listener_entry.use_tls;
            ce.listen_mode = listener_entry.listen_mode;
            ce.peer_ip = acc.peer.ip;
            ce.port = acc.peer.port;
            try ce.setHost(ip_str);
            try ce.setNick("(telnet)");

            if (ce.use_tls) {
                if (self.tls_ctx) |tctx| {
                    ce.tls = try net.tls_stream.TlsStream.initServer(self.allocator, tctx, .{});
                }
            }

            if (reactor_opt) |r| {
                r.register(ce.fd, @intCast(ce.idx), .{
                    .readable = true,
                    .writable = ce.use_tls,
                }) catch {};
            }

            if (!self.bot.config.security.stealth_telnets) {
                const prompt: []const u8 = if (self.bot.config.security.open_telnets)
                    "Nickname? (or NEW)"
                else
                    "Please enter your nickname.";
                try self.sendIdx(ce.idx, prompt);
            } else if (self.bot.config.security.stealth_prompt.len > 0) {
                try self.sendIdx(ce.idx, self.bot.config.security.stealth_prompt);
            }
        }
    }

    fn flushEntryWrite(_: *DccManager, e: *DccEntry) !usize {
        if (e.fd < 0) return 0;
        if (e.tls) |*t| {
            if (!t.handshakeDone()) {
                _ = try t.stepHandshake(e.fd);
                return 0;
            }
            if (!e.write_q.isEmpty()) {
                const n = try t.writePlaintext(e.fd, e.write_q.buf.items);
                if (n > 0) {
                    const rem = e.write_q.buf.items.len - n;
                    if (rem > 0) std.mem.copyForwards(u8, e.write_q.buf.items[0..rem], e.write_q.buf.items[n..]);
                    e.write_q.buf.shrinkRetainingCapacity(rem);
                }
                return n;
            }
            return try t.flush(e.fd);
        }
        return try e.write_q.flush(e.fd);
    }

    pub fn handleInputLine(self: *DccManager, e: *DccEntry, raw_line: []const u8, reactor_opt: ?*net.reactor.Reactor) !void {
        const now_s = self.bot.nowSeconds();
        e.last_activity = now_s;
        const line = core.misc.rmSpace(raw_line);

        switch (e.dtype) {
            .telnet_id => {
                if (line.len == 0) return;
                if (self.bot.config.security.open_telnets and std.ascii.eqlIgnoreCase(line, "NEW")) {
                    e.dtype = .telnet_new;
                    try self.sendIdx(e.idx, "Enter new handle:");
                    return;
                }
                const u = self.bot.users.getByHandle(line) orelse {
                    e.auth_attempts += 1;
                    if (e.auth_attempts >= 3) {
                        try self.sendIdx(e.idx, "Too many failed attempts.");
                        self.closeEntry(e.idx, reactor_opt);
                        return;
                    }
                    try self.sendIdx(e.idx, "Unknown handle. Please try again.");
                    return;
                };
                if (self.bot.config.security.require_p) {
                    const fr = u.getFlagRecord(null);
                    if (!fr.globParty() and !fr.globOp() and !fr.globMaster() and !fr.globOwner()) {
                        try self.sendIdx(e.idx, "No partyline access.");
                        self.closeEntry(e.idx, reactor_opt);
                        return;
                    }
                }
                try e.setPendingHandle(u.handle);
                if (u.pass2 == null and u.pass == null) {
                    try self.promoteToPartyline(e, u.handle);
                    return;
                }
                e.dtype = .telnet_pw;
                try self.sendTelnetEcho(e, true);
                try self.sendIdx(e.idx, "Enter your password.");
            },
            .telnet_pw => {
                try self.sendTelnetEcho(e, false);
                const u = self.bot.users.getByHandle(e.pending_handle) orelse {
                    self.closeEntry(e.idx, reactor_opt);
                    return;
                };
                const digest = core.password.Digest.fromName(self.bot.config.crypto.pbkdf2_method) orelse .sha256;
                const ok = self.bot.users.verifyPassword(u, line, .{
                    .digest = digest,
                    .rounds = self.bot.config.crypto.pbkdf2_rounds,
                    .remove_legacy_pass = self.bot.config.crypto.remove_pass,
                });
                if (!ok) {
                    e.auth_attempts += 1;
                    if (e.auth_attempts >= 3) {
                        try self.sendIdx(e.idx, "Negative on that, Houston.");
                        self.closeEntry(e.idx, reactor_opt);
                        return;
                    }
                    try self.sendTelnetEcho(e, true);
                    try self.sendIdx(e.idx, "Wrong password. Try again.");
                    return;
                }
                try u.setLaston(now_s, "telnet");
                try self.promoteToPartyline(e, u.handle);
            },
            .telnet_new => {
                if (line.len == 0 or self.bot.users.getByHandle(line) != null) {
                    try self.sendIdx(e.idx, "Handle already taken or invalid. Try again:");
                    return;
                }
                var flags_def = core.flags.FlagRecord{ .match = core.flags.FR_GLOBAL };
                core.flags.breakDownFlags(self.bot.config.bot.default_flags, &flags_def, null);
                _ = try self.bot.users.addUser(line, null, flags_def.global | core.flags.USER_PARTY);
                try self.promoteToPartyline(e, line);
            },
            .chat => {
                var idx_buf: [24]u8 = undefined;
                const idx_s = std.fmt.bufPrint(&idx_buf, "{d}", .{e.idx}) catch "0";
                const fr = self.userFlagRec(e.nick, null);
                const fres = self.bot.binds.trigger("filt", line, &fr, .{}, &.{ idx_s, line });
                if (fres == .executed or fres == .quit) return;

                if (line.len == 0) return;
                if (line[0] == '.') {
                    try cmds.dispatchDotCommand(self, e, line, reactor_opt);
                } else {
                    const out = try std.fmt.allocPrint(self.allocator, "<{s}> {s}", .{ e.nick, line });
                    defer self.allocator.free(out);
                    try self.broadcastPartyline(e.chan, e.idx, out);
                    var ch_buf: [24]u8 = undefined;
                    const ch_s = std.fmt.bufPrint(&ch_buf, "{d}", .{e.chan}) catch "0";
                    _ = self.bot.binds.trigger("chat", line, &fr, .{}, &.{ e.nick, ch_s, line });
                }
            },
            else => {},
        }
    }

    fn promoteToPartyline(self: *DccManager, e: *DccEntry, handle: []const u8) !void {
        e.dtype = .chat;
        e.chan = 0;
        try e.setNick(handle);

        var idx_buf: [24]u8 = undefined;
        const idx_s = std.fmt.bufPrint(&idx_buf, "{d}", .{e.idx}) catch "0";
        var ch_buf: [24]u8 = undefined;
        const ch_s = std.fmt.bufPrint(&ch_buf, "{d}", .{e.chan}) catch "0";
        const fr = self.userFlagRec(handle, null);

        try self.sendFmtIdx(e.idx, "Connected to {s}, running Zigdrop 1.10.1.", .{self.bot.effectiveBotnetNick()});
        try self.sendFmtIdx(e.idx, "*** {s} joined the party line.", .{handle});

        const jnote = try std.fmt.allocPrint(self.allocator, "*** {s} joined the party line.", .{handle});
        defer self.allocator.free(jnote);
        try self.broadcastPartyline(e.chan, e.idx, jnote);

        _ = self.bot.binds.trigger("chon", handle, &fr, .{}, &.{ handle, idx_s });
        _ = self.bot.binds.trigger("chjn", handle, &fr, .{}, &.{
            self.bot.effectiveBotnetNick(),
            handle,
            ch_s,
            "-",
            idx_s,
            e.host,
        });
    }

    /// Drive one non-blocking I/O + timeout pass across all DCC listeners and connections.
    pub fn step(self: *DccManager, reactor_opt: ?*net.reactor.Reactor, now_ms: i64) !void {
        const now_s = @divTrunc(now_ms, 1000);

        // 1. Accept any pending incoming connections on `.listen` sockets.
        var snap_listeners: std.ArrayList(*DccEntry) = .empty;
        defer snap_listeners.deinit(self.allocator);
        for (self.entries.items) |e| {
            if (e.dtype == .listen) try snap_listeners.append(self.allocator, e);
        }
        for (snap_listeners.items) |le| {
            self.acceptFromListener(le, reactor_opt, now_s) catch {};
        }

        // 2. Drive I/O & timeouts on client entries.
        var to_close: std.ArrayList(i64) = .empty;
        defer to_close.deinit(self.allocator);
        var snap_clients: std.ArrayList(*DccEntry) = .empty;
        defer snap_clients.deinit(self.allocator);
        for (self.entries.items) |e| {
            if (e.dtype != .listen and e.fd >= 0) try snap_clients.append(self.allocator, e);
        }

        var rbuf: [4096]u8 = undefined;
        var filtered: std.ArrayList(u8) = .empty;
        defer filtered.deinit(self.allocator);

        for (snap_clients.items) |e| {
            // Check entry still exists (not closed by prior command).
            if (self.findByIdx(e.idx) == null) continue;

            if ((e.dtype == .telnet_id or e.dtype == .telnet_pw or e.dtype == .telnet_new) and
                self.bot.config.security.password_timeout > 0 and
                (now_s - e.last_activity) >= @as(i64, self.bot.config.security.password_timeout))
            {
                try to_close.append(self.allocator, e.idx);
                continue;
            }

            if (e.tls) |*t| {
                if (!t.handshakeDone()) {
                    const st = t.stepHandshake(e.fd) catch {
                        try to_close.append(self.allocator, e.idx);
                        continue;
                    };
                    if (st != .established) continue;
                }
            }

            _ = self.flushEntryWrite(e) catch {
                try to_close.append(self.allocator, e.idx);
                continue;
            };

            while (true) {
                var got_n: usize = 0;
                var hit_eof = false;
                if (e.tls) |*t| {
                    switch (t.readPlaintext(e.fd, &rbuf) catch {
                        hit_eof = true;
                        break;
                    }) {
                        .data => |n| got_n = n,
                        .would_block => break,
                        .eof => hit_eof = true,
                    }
                } else {
                    if (net.socket.readNonBlocking(e.fd, &rbuf) catch {
                        hit_eof = true;
                        break;
                    }) |n| {
                        if (n == 0) hit_eof = true else got_n = n;
                    } else break;
                }
                if (hit_eof) {
                    try to_close.append(self.allocator, e.idx);
                    break;
                }
                if (got_n > 0) {
                    self.bot.traffic.recordIn(.partyline, got_n);
                    filtered.clearRetainingCapacity();
                    try e.filterTelnetBytes(rbuf[0..got_n], &filtered);
                    try e.line_buf.push(filtered.items);
                }
                if (got_n < rbuf.len and e.tls == null) break;
            }

            if (self.findByIdx(e.idx) == null) continue;
            while (e.line_buf.nextLine() catch null) |line| {
                defer self.allocator.free(line);
                self.handleInputLine(e, line, reactor_opt) catch {};
                if (self.findByIdx(e.idx) == null) break;
            }
            if (self.findByIdx(e.idx) != null) {
                _ = self.flushEntryWrite(e) catch {};
            }
        }

        for (to_close.items) |cid| {
            self.closeEntry(cid, reactor_opt);
        }
    }
};
