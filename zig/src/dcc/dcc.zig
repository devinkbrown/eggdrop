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

pub const STRIP_BOLD: u16 = 1; // b
pub const STRIP_REV: u16 = 2; // r
pub const STRIP_UNDER: u16 = 4; // u
pub const STRIP_ANSI: u16 = 8; // a
pub const STRIP_COLOR: u16 = 16; // c
pub const STRIP_BELL: u16 = 32; // g

pub const PendingRelayDns = struct {
    mgr: *DccManager,
    req_id: u64,
    dcc_idx: i64,
    handle: []u8,
    address: []u8,
    port: u16,
};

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
    page_lines: u16 = 0,
    strip_flags: u16 = 0,
    page_sent: u16 = 0,
    page_buf: std.ArrayList([]u8) = .empty,

    connected_at: i64,
    last_activity: i64,
    telnet_mode: bool = false,
    iac_state: TelnetIacState = .normal,
    auth_attempts: u8 = 0,
    pending_handle: []u8,
    cmd_win_start: i64 = 0,
    cmd_win_count: u32 = 0,

    control_proc: ?[]u8 = null,
    relay_fd: std.posix.fd_t = -1,
    relay_connecting: bool = false,
    relay_line_buf: net.socket.LineBuffer,
    files_cwd: []u8,

    xfer_file: ?[]u8 = null,
    xfer_fd: std.posix.fd_t = -1,
    xfer_size: u64 = 0,
    xfer_offset: u64 = 0,
    xfer_ack: u32 = 0,
    xfer_started_ms: i64 = 0,
    xfer_is_send: bool = false,
    xfer_listening: bool = false,
    xfer_resume_pending: bool = false,
    xfer_resume_path: ?[]u8 = null,
    tls_prompt_pending: bool = false,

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
            .relay_line_buf = net.socket.LineBuffer.init(allocator, 4096),
            .files_cwd = try allocator.dupe(u8, ""),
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
        if (self.relay_fd >= 0) net.socket.closeFd(self.relay_fd);
        if (self.xfer_fd >= 0) net.socket.closeFd(self.xfer_fd);
        self.allocator.free(self.nick);
        self.allocator.free(self.host);
        if (self.away) |a| self.allocator.free(a);
        self.allocator.free(self.pending_handle);
        if (self.control_proc) |cp| self.allocator.free(cp);
        if (self.xfer_file) |xf| self.allocator.free(xf);
        if (self.xfer_resume_path) |xp| self.allocator.free(xp);
        self.allocator.free(self.files_cwd);
        for (self.page_buf.items) |pl| self.allocator.free(pl);
        self.page_buf.deinit(self.allocator);
        self.relay_line_buf.deinit();
        self.line_buf.deinit();
        self.write_q.deinit();
        self.out_capture.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn setControlProc(self: *DccEntry, val: ?[]const u8) !void {
        if (self.control_proc) |old| self.allocator.free(old);
        self.control_proc = if (val) |v| if (v.len > 0) try self.allocator.dupe(u8, v) else null else null;
    }

    pub fn setFilesCwd(self: *DccEntry, val: []const u8) !void {
        const dup = try self.allocator.dupe(u8, val);
        self.allocator.free(self.files_cwd);
        self.files_cwd = dup;
    }

    pub fn setXferFile(self: *DccEntry, val: ?[]const u8) !void {
        if (self.xfer_file) |old| self.allocator.free(old);
        self.xfer_file = if (val) |v| if (v.len > 0) try self.allocator.dupe(u8, v) else null else null;
    }

    pub fn setXferResumePath(self: *DccEntry, val: ?[]const u8) !void {
        if (self.xfer_resume_path) |old| self.allocator.free(old);
        self.xfer_resume_path = if (val) |v| if (v.len > 0) try self.allocator.dupe(u8, v) else null else null;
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
    worker_pool: ?*net.worker_pool.WorkerPool = null,
    shutting_down: bool = false,
    dns_req_seq: u64 = 0,
    pending_relays: std.ArrayList(*PendingRelayDns) = .empty,
    entries: std.ArrayList(*DccEntry) = .empty,
    next_idx: i64 = 1,
    flood_map: std.StringHashMapUnmanaged(TelnetFloodTracker) = .{},

    /// Optional runtime bridge for commands like `.say`, `.kick`, `.save`.
    irc_send_fn: ?*const fn (?*anyopaque, []const u8) void = null,
    irc_ctx: ?*anyopaque = null,
    filesys_cmd_fn: ?*const fn (?*anyopaque, *DccManager, *DccEntry, []const u8, ?*net.reactor.Reactor) anyerror!void = null,
    filesys_ctx: ?*anyopaque = null,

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
        for (self.pending_relays.items) |pr| {
            self.allocator.free(pr.handle);
            self.allocator.free(pr.address);
            self.allocator.destroy(pr);
        }
        self.pending_relays.deinit(self.allocator);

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
        self.bot.hooks.dcc_call_fn = dccScriptCallBridge;
    }

    fn putDccHookCallback(ctx: ?*anyopaque, idx: i64, text: []const u8) void {
        const self: *DccManager = @ptrCast(@alignCast(ctx.?));
        self.sendIdx(idx, text) catch {};
    }

    pub fn sendBannerFile(self: *DccManager, e: *DccEntry, path: []const u8) void {
        if (path.len == 0 or !store.backend.fileExists(path)) return;
        const raw = store.backend.readFileAlloc(self.allocator, path, 256 * 1024) catch return;
        defer self.allocator.free(raw);

        var chans_buf: std.ArrayList(u8) = .empty;
        defer chans_buf.deinit(self.allocator);
        for (self.bot.channels.channels.items, 0..) |ch, ci| {
            if (ci > 0) chans_buf.append(self.allocator, ' ') catch {};
            chans_buf.appendSlice(self.allocator, ch.dname) catch {};
        }

        const fr = if (e.nick.len > 0) self.userFlagRec(e.nick, null) else core.flags.FlagRecord{};
        const expanded = core.misc.expandBanner(self.allocator, raw, .{
            .botnick = self.bot.botnick,
            .channels = chans_buf.items,
            .admin = self.bot.config.bot.admin,
            .network = self.bot.config.bot.network,
            .handle = e.nick,
            .flags = fr,
            .is_irc = false,
        }) catch return;
        defer self.allocator.free(expanded);

        var lines = std.mem.splitScalar(u8, expanded, '\n');
        while (lines.next()) |line| {
            const clean = std.mem.trimEnd(u8, line, "\r");
            self.sendIdx(e.idx, clean) catch {};
        }
    }

    pub fn onLogLine(self: *DccManager, level: u32, _: []const u8, formatted_line: []const u8) void {
        const trimmed = std.mem.trimEnd(u8, formatted_line, "\r\n");
        if (trimmed.len == 0) return;
        for (self.entries.items) |e| {
            if (e.dtype != .chat) continue;
            if ((e.console & level) != 0) {
                self.sendIdx(e.idx, trimmed) catch {};
            }
        }
    }

    fn formatConsoleStr(allocator: std.mem.Allocator, mask: u32) ![]u8 {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);
        const Map = struct { bit: u32, ch: u8 };
        const table = [_]Map{
            .{ .bit = core.flags.LOG_MSGS, .ch = 'm' },
            .{ .bit = core.flags.LOG_PUBLIC, .ch = 'p' },
            .{ .bit = core.flags.LOG_JOIN, .ch = 'j' },
            .{ .bit = core.flags.LOG_MODES, .ch = 'k' },
            .{ .bit = core.flags.LOG_CMDS, .ch = 'c' },
            .{ .bit = core.flags.LOG_MISC, .ch = 'o' },
            .{ .bit = core.flags.LOG_BOTS, .ch = 'b' },
            .{ .bit = core.flags.LOG_FILES, .ch = 'x' },
            .{ .bit = core.flags.LOG_SERV, .ch = 's' },
            .{ .bit = core.flags.LOG_DEBUG, .ch = 'd' },
            .{ .bit = core.flags.LOG_WALL, .ch = 'w' },
            .{ .bit = core.flags.LOG_RAW, .ch = 'r' },
        };
        for (table) |m| {
            if ((mask & m.bit) != 0) try buf.append(allocator, m.ch);
        }
        return buf.toOwnedSlice(allocator);
    }

    fn dccScriptCallBridge(
        ctx: ?*anyopaque,
        allocator: std.mem.Allocator,
        name: []const u8,
        args: []const script.egg_api.EggValue,
    ) anyerror!script.egg_api.EggValue {
        const self: *DccManager = @ptrCast(@alignCast(ctx.?));
        const EV = script.egg_api.EggValue;

        if (std.mem.eql(u8, name, "dccused")) {
            return .{ .integer = @intCast(self.entries.items.len) };
        } else if (std.mem.eql(u8, name, "dcclist")) {
            const filter_opt: ?[]u8 = if (args.len > 0 and args[0] != .none) try args[0].toStringAlloc(allocator) else null;
            defer if (filter_opt) |f| allocator.free(f);
            var matched: std.ArrayList(*DccEntry) = .empty;
            defer matched.deinit(allocator);
            for (self.entries.items) |e| {
                if (filter_opt) |f| {
                    if (!std.ascii.eqlIgnoreCase(@tagName(e.dtype), f)) continue;
                }
                try matched.append(allocator, e);
            }
            var items = try allocator.alloc(EV, matched.items.len);
            for (matched.items, 0..) |e, i| {
                var sub = try allocator.alloc(EV, 5);
                sub[0] = .{ .integer = e.idx };
                sub[1] = try EV.cloneStr(allocator, e.nick);
                sub[2] = try EV.cloneStr(allocator, e.host);
                sub[3] = try EV.cloneStr(allocator, @tagName(e.dtype));
                sub[4] = .{ .integer = e.chan };
                items[i] = .{ .list = sub };
            }
            return .{ .list = items };
        } else if (std.mem.eql(u8, name, "socklist")) {
            var matched: std.ArrayList(*DccEntry) = .empty;
            defer matched.deinit(allocator);
            for (self.entries.items) |e| {
                if (e.fd >= 0 or e.listener != null) try matched.append(allocator, e);
            }
            var items = try allocator.alloc(EV, matched.items.len);
            for (matched.items, 0..) |e, i| {
                var sub = try allocator.alloc(EV, 4);
                const fd_val: i64 = if (e.listener) |l| @intCast(l.fd) else @intCast(e.fd);
                sub[0] = .{ .integer = fd_val };
                sub[1] = .{ .integer = e.idx };
                sub[2] = try EV.cloneStr(allocator, e.host);
                sub[3] = try EV.cloneStr(allocator, @tagName(e.dtype));
                items[i] = .{ .list = sub };
            }
            return .{ .list = items };
        } else if (std.mem.eql(u8, name, "hand2idx")) {
            if (args.len == 0) return .{ .integer = -1 };
            const h = try args[0].toStringAlloc(allocator);
            defer allocator.free(h);
            if (self.findByNick(h)) |e| return .{ .integer = e.idx };
            return .{ .integer = -1 };
        } else if (std.mem.eql(u8, name, "idx2hand")) {
            if (args.len == 0) return try EV.cloneStr(allocator, "");
            const idx = args[0].asInt() orelse return try EV.cloneStr(allocator, "");
            if (self.findByIdx(idx)) |e| return try EV.cloneStr(allocator, e.nick);
            return try EV.cloneStr(allocator, "");
        } else if (std.mem.eql(u8, name, "valididx")) {
            if (args.len == 0) return .{ .boolean = false };
            const idx = args[0].asInt() orelse return .{ .boolean = false };
            return .{ .boolean = self.findByIdx(idx) != null };
        } else if (std.mem.eql(u8, name, "killdcc")) {
            if (args.len == 0) return .{ .boolean = false };
            const idx = args[0].asInt() orelse return .{ .boolean = false };
            if (self.findByIdx(idx) == null) return .{ .boolean = false };
            self.closeEntry(idx, null);
            return .{ .boolean = true };
        } else if (std.mem.eql(u8, name, "boot")) {
            if (args.len == 0) return .{ .boolean = false };
            const target = try args[0].toStringAlloc(allocator);
            defer allocator.free(target);
            const reason: []u8 = if (args.len > 1 and args[1] != .none) try args[1].toStringAlloc(allocator) else try allocator.dupe(u8, "booted");
            defer allocator.free(reason);
            if (std.fmt.parseInt(i64, target, 10) catch null) |idx| {
                return .{ .boolean = self.bootIdx(idx, reason, null) };
            }
            if (self.findByNick(target)) |e| {
                return .{ .boolean = self.bootIdx(e.idx, reason, null) };
            }
            return .{ .boolean = false };
        } else if (std.mem.eql(u8, name, "dccbroadcast")) {
            if (args.len == 0) return .none;
            const msg = try args[0].toStringAlloc(allocator);
            defer allocator.free(msg);
            for (self.entries.items) |e| {
                if (e.dtype == .chat and e.chan >= 0) {
                    self.sendIdx(e.idx, msg) catch {};
                }
            }
            const empty_fr = core.flags.FlagRecord{};
            _ = self.bot.binds.trigger("bcst", msg, &empty_fr, .{}, &.{ self.bot.effectiveBotnetNick(), "0", msg });
            return .none;
        } else if (std.mem.eql(u8, name, "dccputchan")) {
            if (args.len < 2) return .none;
            const ch: i32 = @intCast(args[0].asInt() orelse 0);
            const msg = try args[1].toStringAlloc(allocator);
            defer allocator.free(msg);
            self.broadcastPartyline(ch, null, msg) catch {};
            return .none;
        } else if (std.mem.eql(u8, name, "dccsimul")) {
            if (args.len < 2) return .none;
            const idx = args[0].asInt() orelse return .none;
            const text = try args[1].toStringAlloc(allocator);
            defer allocator.free(text);
            if (self.findByIdx(idx)) |e| {
                try self.handleInputLine(e, text, null);
            }
            return .none;
        } else if (std.mem.eql(u8, name, "getdccidle")) {
            const idx = if (args.len > 0) (args[0].asInt() orelse -1) else -1;
            const e = self.findByIdx(idx) orelse return .{ .integer = 0 };
            return .{ .integer = @max(self.bot.nowSeconds() - e.last_activity, 0) };
        } else if (std.mem.eql(u8, name, "getdccaway")) {
            const idx = if (args.len > 0) (args[0].asInt() orelse -1) else -1;
            const e = self.findByIdx(idx) orelse return try EV.cloneStr(allocator, "");
            return try EV.cloneStr(allocator, e.away orelse "");
        } else if (std.mem.eql(u8, name, "setdccaway")) {
            if (args.len < 2) return .none;
            const idx = args[0].asInt() orelse return .none;
            const msg = try args[1].toStringAlloc(allocator);
            defer allocator.free(msg);
            if (self.findByIdx(idx)) |e| {
                try e.setAway(if (msg.len > 0) msg else null);
            }
            return .none;
        } else if (std.mem.eql(u8, name, "getchan")) {
            const idx = if (args.len > 0) (args[0].asInt() orelse -1) else -1;
            const e = self.findByIdx(idx) orelse return .{ .integer = -1 };
            return .{ .integer = e.chan };
        } else if (std.mem.eql(u8, name, "setchan")) {
            if (args.len < 2) return .none;
            const idx = args[0].asInt() orelse return .none;
            const ch: i32 = @intCast(args[1].asInt() orelse 0);
            if (self.findByIdx(idx)) |e| e.chan = ch;
            return .none;
        } else if (std.mem.eql(u8, name, "console")) {
            const idx = if (args.len > 0) (args[0].asInt() orelse -1) else -1;
            const e = self.findByIdx(idx) orelse return try EV.cloneStr(allocator, "");
            if (args.len >= 2) {
                const a1 = try args[1].toStringAlloc(allocator);
                defer allocator.free(a1);
                if (args.len >= 3) {
                    const a2 = try args[2].toStringAlloc(allocator);
                    defer allocator.free(a2);
                    e.console = core.flags.logModes(a2, self.bot.config.logging.raw_log);
                } else if (a1.len > 0 and a1[0] != '#' and a1[0] != '*') {
                    e.console = core.flags.logModes(a1, self.bot.config.logging.raw_log);
                }
            }
            const cstr = try formatConsoleStr(allocator, e.console);
            return .{ .string = cstr };
        } else if (std.mem.eql(u8, name, "resetconsole")) {
            const idx = if (args.len > 0) (args[0].asInt() orelse -1) else -1;
            if (self.findByIdx(idx)) |e| {
                e.console = core.flags.logModes(self.bot.config.behaviour.console_flags, self.bot.config.logging.raw_log);
            }
            return .none;
        } else if (std.mem.eql(u8, name, "strip")) {
            const idx = if (args.len > 0) (args[0].asInt() orelse -1) else -1;
            const e = self.findByIdx(idx) orelse return try EV.cloneStr(allocator, "");
            if (args.len >= 2) {
                const mod_s = try args[1].toStringAlloc(allocator);
                defer allocator.free(mod_s);
                var adding = true;
                for (mod_s) |c| {
                    if (c == '+') {
                        adding = true;
                    } else if (c == '-') {
                        adding = false;
                    } else {
                        const bit: u16 = switch (c) {
                            'b' => STRIP_BOLD,
                            'c' => STRIP_COLOR,
                            'r' => STRIP_REV,
                            'u' => STRIP_UNDER,
                            'a' => STRIP_ANSI,
                            'g' => STRIP_BELL,
                            else => 0,
                        };
                        if (adding) e.strip_flags |= bit else e.strip_flags &= ~bit;
                    }
                }
            }
            var sbuf: [8]u8 = undefined;
            var slen: usize = 0;
            inline for (.{ .{ STRIP_BOLD, 'b' }, .{ STRIP_COLOR, 'c' }, .{ STRIP_REV, 'r' }, .{ STRIP_UNDER, 'u' }, .{ STRIP_ANSI, 'a' }, .{ STRIP_BELL, 'g' } }) |sp| {
                if ((e.strip_flags & sp[0]) != 0) {
                    sbuf[slen] = sp[1];
                    slen += 1;
                }
            }
            return try EV.cloneStr(allocator, sbuf[0..slen]);
        } else if (std.mem.eql(u8, name, "idx2ip")) {
            const idx = if (args.len > 0) (args[0].asInt() orelse -1) else -1;
            const e = self.findByIdx(idx) orelse return try EV.cloneStr(allocator, "0.0.0.0");
            if (e.peer_ip) |pip| {
                var ipb: [64]u8 = undefined;
                if (pip.format(&ipb)) |s| return try EV.cloneStr(allocator, s) else |_| {}
            }
            return try EV.cloneStr(allocator, if (e.host.len > 0) e.host else "0.0.0.0");
        } else if (std.mem.eql(u8, name, "idx2host")) {
            const idx = if (args.len > 0) (args[0].asInt() orelse -1) else -1;
            const e = self.findByIdx(idx) orelse return try EV.cloneStr(allocator, "");
            return try EV.cloneStr(allocator, e.host);
        } else if (std.mem.eql(u8, name, "echo")) {
            const idx = if (args.len > 0) (args[0].asInt() orelse -1) else -1;
            const e = self.findByIdx(idx) orelse return .{ .boolean = false };
            if (args.len >= 2) {
                e.echo = args[1].asBool();
            }
            return .{ .boolean = e.echo };
        } else if (std.mem.eql(u8, name, "page")) {
            const idx = if (args.len > 0) (args[0].asInt() orelse -1) else -1;
            const e = self.findByIdx(idx) orelse return .{ .integer = 0 };
            if (args.len >= 2) {
                const v = args[1].asInt() orelse 0;
                e.page_lines = @intCast(@max(v, 0));
            }
            return .{ .integer = e.page_lines };
        } else if (std.mem.eql(u8, name, "whom")) {
            const ch_filter: ?i32 = if (args.len > 0 and args[0] != .none) @intCast(args[0].asInt() orelse 0) else null;
            var matched: std.ArrayList(*DccEntry) = .empty;
            defer matched.deinit(allocator);
            for (self.entries.items) |e| {
                if (e.dtype != .chat) continue;
                if (ch_filter) |cf| {
                    if (e.chan != cf) continue;
                }
                try matched.append(allocator, e);
            }
            var items = try allocator.alloc(EV, matched.items.len);
            const mybot = self.bot.effectiveBotnetNick();
            for (matched.items, 0..) |e, i| {
                var sub = try allocator.alloc(EV, 6);
                sub[0] = try EV.cloneStr(allocator, e.nick);
                sub[1] = try EV.cloneStr(allocator, mybot);
                sub[2] = try EV.cloneStr(allocator, e.host);
                sub[3] = try EV.cloneStr(allocator, "-");
                sub[4] = try EV.cloneStr(allocator, e.away orelse "");
                sub[5] = .{ .integer = e.chan };
                items[i] = .{ .list = sub };
            }
            return .{ .list = items };
        } else if (std.mem.eql(u8, name, "connect")) {
            if (args.len < 2) return .{ .integer = 0 };
            const host = try args[0].toStringAlloc(allocator);
            defer allocator.free(host);
            const port: u16 = @intCast(@min(@max(args[1].asInt() orelse 0, 1), 65535));
            const ip = (if (self.worker_pool) |wp| wp.lookupCachedOrLiteral(host) else null) orelse
                (net.dns.resolveHostSync(self.allocator, host, self.bot.config.network.prefer_ipv6) catch return .{ .integer = 0 });
            const local_ip = net.socket.selectLocalBind(ip, self.bot.config.network.vhost4, self.bot.config.network.vhost6);
            const conn = net.socket.connectNonBlocking(ip, port, local_ip) catch return .{ .integer = 0 };
            const ce = self.allocEntry(.script, self.bot.nowSeconds()) catch {
                net.socket.closeFd(conn.fd);
                return .{ .integer = 0 };
            };
            ce.fd = conn.fd;
            ce.port = port;
            try ce.setHost(host);
            try ce.setNick("script");
            return .{ .integer = ce.idx };
        } else if (std.mem.eql(u8, name, "control")) {
            if (args.len < 2) return .{ .integer = -1 };
            const idx = args[0].asInt() orelse return .{ .integer = -1 };
            const proc_name = try args[1].toStringAlloc(allocator);
            defer allocator.free(proc_name);
            const e = self.findByIdx(idx) orelse return .{ .integer = -1 };
            if (proc_name.len == 0) {
                try e.setControlProc(null);
                if (e.dtype == .script) e.dtype = .chat;
            } else {
                e.dtype = .script;
                try e.setControlProc(proc_name);
            }
            return .{ .integer = idx };
        } else if (std.mem.eql(u8, name, "putidx")) {
            if (args.len < 2) return .none;
            const idx = args[0].asInt() orelse return .none;
            const text = try args[1].toStringAlloc(allocator);
            defer allocator.free(text);
            try self.sendRawIdx(idx, text);
            return .none;
        } else if (std.mem.eql(u8, name, "ctcp_chat")) {
            if (args.len < 5) return try EV.cloneStr(allocator, "");
            const nick = try args[0].toStringAlloc(allocator);
            defer allocator.free(nick);
            const full_uh = try args[1].toStringAlloc(allocator);
            defer allocator.free(full_uh);
            const hand = try args[2].toStringAlloc(allocator);
            defer allocator.free(hand);
            const kw = try args[3].toStringAlloc(allocator);
            defer allocator.free(kw);
            const cargs = try args[4].toStringAlloc(allocator);
            defer allocator.free(cargs);

            if (std.ascii.eqlIgnoreCase(kw, "DCC") and std.ascii.startsWithIgnoreCase(cargs, "CHAT ")) {
                var it = std.mem.tokenizeScalar(u8, cargs, ' ');
                _ = it.next(); // CHAT
                _ = it.next(); // chat
                const ip_tok = it.next() orelse return try EV.cloneStr(allocator, "");
                const port_tok = it.next() orelse return try EV.cloneStr(allocator, "");
                const ip_u32 = std.fmt.parseUnsigned(u32, ip_tok, 10) catch return try EV.cloneStr(allocator, "");
                const port = std.fmt.parseUnsigned(u16, port_tok, 10) catch return try EV.cloneStr(allocator, "");
                if (self.bot.config.security.dcc_sanitycheck and (ip_u32 == 0 or ip_u32 == 0xffffffff or port < 1024)) {
                    return try EV.cloneStr(allocator, "");
                }
                const ip = core.cidr.IpAddr{ .v4 = .{
                    @intCast((ip_u32 >> 24) & 0xff),
                    @intCast((ip_u32 >> 16) & 0xff),
                    @intCast((ip_u32 >> 8) & 0xff),
                    @intCast(ip_u32 & 0xff),
                } };
                const local_ip = net.socket.selectLocalBind(ip, self.bot.config.network.vhost4, self.bot.config.network.vhost6);
                const conn = net.socket.connectNonBlocking(ip, port, local_ip) catch return try EV.cloneStr(allocator, "");
                const ce = self.allocEntry(.chat, self.bot.nowSeconds()) catch {
                    net.socket.closeFd(conn.fd);
                    return try EV.cloneStr(allocator, "");
                };
                ce.fd = conn.fd;
                ce.peer_ip = ip;
                ce.port = port;
                try ce.setHost(full_uh);
                try self.promoteToPartyline(ce, if (std.mem.eql(u8, hand, "*")) nick else hand);
                return try EV.cloneStr(allocator, "");
            } else if (std.ascii.eqlIgnoreCase(kw, "CHAT")) {
                const bind_ip = core.cidr.IpAddr.parse("0.0.0.0").?;
                var listener = try net.socket.ListenerSocket.bindInRange(bind_ip, self.bot.config.network.reserved_portrange, 0, 4);
                errdefer listener.deinit();
                const le = try self.allocEntry(.listen, self.bot.nowSeconds());
                le.listener = listener;
                le.port = listener.port;
                le.listen_mode = .users;
                try le.setNick("(dcc-chat)");
                try le.setHost(nick);
                const ip_u32 = self.advertisedIpv4U32();
                const reply = try std.fmt.allocPrint(allocator, "DCC CHAT chat {d} {d}", .{ ip_u32, le.port });
                return .{ .string = reply };
            }
            return try EV.cloneStr(allocator, "");
        } else if (std.mem.eql(u8, name, "ctcp_dcc")) {
            if (args.len < 5) return try EV.cloneStr(allocator, "");
            const nick = try args[0].toStringAlloc(allocator);
            defer allocator.free(nick);
            const full_uh = try args[1].toStringAlloc(allocator);
            defer allocator.free(full_uh);
            const cargs = try args[4].toStringAlloc(allocator);
            defer allocator.free(cargs);
            const reply = try self.handleCtcpDccTransfer(allocator, nick, full_uh, cargs);
            return .{ .string = reply };
        } else if (std.mem.eql(u8, name, "listen")) {
            if (args.len < 2) return .{ .integer = 0 };
            const port: u16 = @intCast(@min(@max(args[0].asInt() orelse 0, 0), 65535));
            const ltype = try args[1].toStringAlloc(allocator);
            defer allocator.free(ltype);
            const lmode: ListenMode = if (std.ascii.eqlIgnoreCase(ltype, "bots"))
                .bots
            else if (std.ascii.eqlIgnoreCase(ltype, "users"))
                .users
            else
                .all;
            const ip = core.cidr.IpAddr.parse("0.0.0.0").?;
            const le = self.addListener(ip, port, false, lmode, null) catch return .{ .integer = 0 };
            return .{ .integer = le.port };
        }
        return .none;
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

    fn writeLineDirect(self: *DccManager, e: *DccEntry, line: []const u8) !void {
        if (e.fd < 0) {
            try e.out_capture.appendSlice(self.allocator, line);
            try e.out_capture.appendSlice(self.allocator, "\r\n");
            return;
        }
        try e.write_q.enqueue(line);
        try e.write_q.enqueue("\r\n");
        self.bot.traffic.recordOut(.partyline, line.len + 2);
        _ = self.flushEntryWrite(e) catch {};
    }

    pub fn sendIdx(self: *DccManager, idx: i64, text: []const u8) !void {
        const trimmed = std.mem.trimEnd(u8, text, "\r\n");
        const e = self.findByIdx(idx) orelse return error.InvalidDccIdx;

        var stripped_alloc: ?[]u8 = null;
        defer if (stripped_alloc) |s| self.allocator.free(s);
        const final_text: []const u8 = if (e.strip_flags != 0) blk: {
            var fb: [8]u8 = undefined;
            var fn_len: usize = 0;
            if ((e.strip_flags & STRIP_BOLD) != 0) {
                fb[fn_len] = 'b';
                fn_len += 1;
            }
            if ((e.strip_flags & STRIP_REV) != 0) {
                fb[fn_len] = 'r';
                fn_len += 1;
            }
            if ((e.strip_flags & STRIP_UNDER) != 0) {
                fb[fn_len] = 'u';
                fn_len += 1;
            }
            if ((e.strip_flags & STRIP_ANSI) != 0) {
                fb[fn_len] = 'a';
                fn_len += 1;
            }
            if ((e.strip_flags & STRIP_COLOR) != 0) {
                fb[fn_len] = 'c';
                fn_len += 1;
            }
            if ((e.strip_flags & STRIP_BELL) != 0) {
                fb[fn_len] = 'g';
                fn_len += 1;
            }
            stripped_alloc = try script.egg_api.stripIrcCodes(self.allocator, fb[0..fn_len], trimmed);
            break :blk stripped_alloc.?;
        } else trimmed;

        if (e.page_lines > 0 and e.dtype == .chat and !std.mem.startsWith(u8, final_text, "[More")) {
            if (e.page_sent >= e.page_lines) {
                if (e.page_buf.items.len == 0) {
                    try self.writeLineDirect(e, "[More - hit return to continue, 'q' to quit]");
                }
                try e.page_buf.append(self.allocator, try self.allocator.dupe(u8, final_text));
                return;
            }
            e.page_sent += 1;
        }
        try self.writeLineDirect(e, final_text);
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
            if (e.dtype == .script and e.control_proc != null) {
                const cproc = self.allocator.dupe(u8, e.control_proc.?) catch null;
                defer if (cproc) |cp| self.allocator.free(cp);
                e.setControlProc(null) catch {};
                if (cproc) |cp| {
                    if (self.bot.hooks.eval_script_fn) |ef| {
                        var cmd_buf: [256]u8 = undefined;
                        if (std.fmt.bufPrint(&cmd_buf, "{s} {d} {{}}", .{ cp, e.idx })) |line| {
                            if (ef(self.bot.hooks.ctx, self.allocator, line) catch null) |out| self.allocator.free(out);
                        } else |_| {}
                    }
                }
            } else if (e.dtype == .chat and e.nick.len > 0) {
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
        if (!self.bot.config.security.paranoid_telnet_flood) {
            const fake_uhost = std.fmt.allocPrint(self.allocator, "*!*@{s}", .{ip_str}) catch null;
            defer if (fake_uhost) |fu| self.allocator.free(fu);
            if (fake_uhost) |fu| {
                for (self.bot.users.users.items) |u| {
                    if ((u.flags & (core.flags.USER_BOT | core.flags.USER_OP | core.flags.USER_MASTER | core.flags.USER_OWNER)) == 0) continue;
                    for (u.hosts.items) |hmask| {
                        if (core.match.addrMatch(hmask, fu, false)) return false;
                    }
                }
            }
        }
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

    pub fn advertisedIpv4U32(self: *const DccManager) u32 {
        const adv_ip_s = if (self.bot.config.network.nat_ip.len > 0)
            self.bot.config.network.nat_ip
        else if (self.bot.config.network.vhost4.len > 0)
            self.bot.config.network.vhost4
        else
            "127.0.0.1";
        const adv_ip = core.cidr.IpAddr.parse(adv_ip_s) orelse core.cidr.IpAddr.parse("127.0.0.1").?;
        return switch (adv_ip) {
            .v4 => |b| (@as(u32, b[0]) << 24) | (@as(u32, b[1]) << 16) | (@as(u32, b[2]) << 8) | b[3],
            .v6 => 0x7f000001,
        };
    }

    fn connectRelayEntry(self: *DccManager, e: *DccEntry, ip: core.cidr.IpAddr, handle: []const u8, addr: []const u8, port: u16) !void {
        const local_ip = net.socket.selectLocalBind(ip, self.bot.config.network.vhost4, self.bot.config.network.vhost6);
        const conn = try net.socket.connectNonBlocking(ip, port, local_ip);
        if (e.relay_fd >= 0) net.socket.closeFd(e.relay_fd);
        e.relay_fd = conn.fd;
        e.relay_connecting = !conn.connected;
        e.dtype = if (conn.connected) .relaying else .relay;
        try self.sendFmtIdx(e.idx, "Connecting relay to {s} ({s}:{d})...", .{ handle, addr, port });
    }

    fn onRelayDnsResolved(raw: ?*anyopaque, req_id: u64, _: []const u8, addr_opt: ?core.cidr.IpAddr) void {
        const pr: *PendingRelayDns = @ptrCast(@alignCast(raw.?));
        const self = pr.mgr;
        for (self.pending_relays.items, 0..) |item, idx| {
            if (item == pr) {
                _ = self.pending_relays.orderedRemove(idx);
                break;
            }
        }
        defer {
            self.allocator.free(pr.handle);
            self.allocator.free(pr.address);
            self.allocator.destroy(pr);
        }
        if (self.shutting_down or pr.req_id != req_id) return;
        const e = self.findByIdx(pr.dcc_idx) orelse return;
        const ip = addr_opt orelse {
            self.sendIdx(e.idx, "Could not resolve bot address.") catch {};
            return;
        };
        self.connectRelayEntry(e, ip, pr.handle, pr.address, pr.port) catch {
            self.sendIdx(e.idx, "Failed to initiate relay connection.") catch {};
        };
    }

    pub fn initiateRelay(self: *DccManager, e: *DccEntry, handle: []const u8, address: []const u8, port: u16) !void {
        if (self.worker_pool) |wp| {
            if (wp.lookupCachedOrLiteral(address)) |ip| {
                self.connectRelayEntry(e, ip, handle, address, port) catch return self.sendIdx(e.idx, "Failed to initiate relay connection.");
                return;
            }
            self.dns_req_seq +%= 1;
            const pr = try self.allocator.create(PendingRelayDns);
            errdefer self.allocator.destroy(pr);
            pr.* = .{
                .mgr = self,
                .req_id = self.dns_req_seq,
                .dcc_idx = e.idx,
                .handle = try self.allocator.dupe(u8, handle),
                .address = try self.allocator.dupe(u8, address),
                .port = port,
            };
            errdefer {
                self.allocator.free(pr.handle);
                self.allocator.free(pr.address);
            }
            try self.pending_relays.append(self.allocator, pr);
            _ = wp.resolveHostAsync(address, self.bot.config.network.prefer_ipv6, pr.req_id, onRelayDnsResolved, pr) catch {
                if (self.pending_relays.items.len > 0 and self.pending_relays.items[self.pending_relays.items.len - 1] == pr) {
                    _ = self.pending_relays.pop();
                }
                self.allocator.free(pr.handle);
                self.allocator.free(pr.address);
                self.allocator.destroy(pr);
                return self.sendIdx(e.idx, "Could not resolve bot address.");
            };
            return;
        }
        const ip = net.dns.resolveHostSync(self.allocator, address, self.bot.config.network.prefer_ipv6) catch return self.sendIdx(e.idx, "Could not resolve bot address.");
        self.connectRelayEntry(e, ip, handle, address, port) catch return self.sendIdx(e.idx, "Failed to initiate relay connection.");
    }

    fn handleCtcpDccTransfer(self: *DccManager, allocator: std.mem.Allocator, nick: []const u8, full_uh: []const u8, cargs: []const u8) ![]u8 {
        var it = std.mem.tokenizeScalar(u8, cargs, ' ');
        const subcmd = it.next() orelse return try allocator.dupe(u8, "");
        const raw_file = it.next() orelse return try allocator.dupe(u8, "");
        const base = std.fs.path.basename(raw_file);
        if (base.len == 0 or std.mem.eql(u8, base, ".") or std.mem.eql(u8, base, "..")) {
            return try allocator.dupe(u8, "");
        }

        if (std.ascii.eqlIgnoreCase(subcmd, "SEND")) {
            const ip_tok = it.next() orelse return try allocator.dupe(u8, "");
            const port_tok = it.next() orelse return try allocator.dupe(u8, "");
            const size_tok = it.next() orelse "0";
            const ip_u32 = std.fmt.parseUnsigned(u32, ip_tok, 10) catch return try allocator.dupe(u8, "");
            const port = std.fmt.parseUnsigned(u16, port_tok, 10) catch return try allocator.dupe(u8, "");
            const size = std.fmt.parseUnsigned(u64, size_tok, 10) catch 0;
            if (self.bot.config.security.dcc_sanitycheck and (ip_u32 == 0 or ip_u32 == 0xffffffff or port < 1024)) {
                return try allocator.dupe(u8, "");
            }
            const ip = core.cidr.IpAddr{ .v4 = .{
                @intCast((ip_u32 >> 24) & 0xff),
                @intCast((ip_u32 >> 16) & 0xff),
                @intCast((ip_u32 >> 8) & 0xff),
                @intCast(ip_u32 & 0xff),
            } };
            const inc_dir = core.misc.rmSpace(self.bot.getVar("incoming-path") orelse ".");
            const dest_path = if (inc_dir.len > 0 and !std.mem.eql(u8, inc_dir, "."))
                try std.fs.path.join(self.allocator, &.{ inc_dir, base })
            else
                try self.allocator.dupe(u8, base);
            defer self.allocator.free(dest_path);

            // If partial file exists and is smaller than offered size, negotiate DCC RESUME first.
            if (size > 0) {
                if (std.posix.openat(std.posix.AT.FDCWD, dest_path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0)) |existing_fd| {
                    defer net.socket.closeFd(existing_fd);
                    const end_off = std.posix.system.lseek(existing_fd, 0, std.posix.SEEK.END);
                    const cur_size: u64 = if (end_off > 0) @intCast(end_off) else 0;
                    if (cur_size > 0 and cur_size < size) {
                        const ge = try self.allocEntry(.get, self.bot.nowSeconds());
                        ge.peer_ip = ip;
                        ge.port = port;
                        ge.xfer_size = size;
                        ge.xfer_offset = cur_size;
                        ge.xfer_started_ms = platform.realtimeMillis();
                        ge.xfer_resume_pending = true;
                        try ge.setNick(nick);
                        try ge.setHost(full_uh);
                        try ge.setXferFile(base);
                        try ge.setXferResumePath(dest_path);
                        return try std.fmt.allocPrint(allocator, "DCC RESUME {s} {d} {d}", .{ base, port, cur_size });
                    }
                } else |_| {}
            }

            const file_fd = std.posix.openat(
                std.posix.AT.FDCWD,
                dest_path,
                .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true },
                0o644,
            ) catch return try allocator.dupe(u8, "");
            errdefer net.socket.closeFd(file_fd);

            const local_ip = net.socket.selectLocalBind(ip, self.bot.config.network.vhost4, self.bot.config.network.vhost6);
            const conn = net.socket.connectNonBlocking(ip, port, local_ip) catch return try allocator.dupe(u8, "");
            const ge = self.allocEntry(.get, self.bot.nowSeconds()) catch {
                net.socket.closeFd(conn.fd);
                return try allocator.dupe(u8, "");
            };
            ge.fd = conn.fd;
            ge.peer_ip = ip;
            ge.port = port;
            ge.xfer_fd = file_fd;
            ge.xfer_size = size;
            ge.xfer_offset = 0;
            ge.xfer_started_ms = platform.realtimeMillis();
            try ge.setNick(nick);
            try ge.setHost(full_uh);
            try ge.setXferFile(base);
            return try allocator.dupe(u8, "");
        } else if (std.ascii.eqlIgnoreCase(subcmd, "RESUME")) {
            const port_tok = it.next() orelse return try allocator.dupe(u8, "");
            const pos_tok = it.next() orelse return try allocator.dupe(u8, "");
            const port = std.fmt.parseUnsigned(u16, port_tok, 10) catch return try allocator.dupe(u8, "");
            const pos = std.fmt.parseUnsigned(u64, pos_tok, 10) catch return try allocator.dupe(u8, "");
            for (self.entries.items) |e| {
                if (e.dtype == .send and e.xfer_listening and e.port == port and e.xfer_fd >= 0) {
                    if (pos < e.xfer_size) {
                        _ = std.posix.system.lseek(e.xfer_fd, @intCast(pos), std.posix.SEEK.SET);
                        e.xfer_offset = pos;
                        return try std.fmt.allocPrint(allocator, "DCC ACCEPT {s} {d} {d}", .{ base, port, pos });
                    }
                    break;
                }
            }
            return try allocator.dupe(u8, "");
        } else if (std.ascii.eqlIgnoreCase(subcmd, "ACCEPT")) {
            const port_tok = it.next() orelse return try allocator.dupe(u8, "");
            const pos_tok = it.next() orelse return try allocator.dupe(u8, "");
            const port = std.fmt.parseUnsigned(u16, port_tok, 10) catch return try allocator.dupe(u8, "");
            const pos = std.fmt.parseUnsigned(u64, pos_tok, 10) catch return try allocator.dupe(u8, "");
            for (self.entries.items) |ge| {
                if (ge.dtype == .get and ge.xfer_resume_pending and ge.port == port) {
                    const dest_path = ge.xfer_resume_path orelse return try allocator.dupe(u8, "");
                    const file_fd = std.posix.openat(
                        std.posix.AT.FDCWD,
                        dest_path,
                        .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true },
                        0o644,
                    ) catch return try allocator.dupe(u8, "");
                    errdefer net.socket.closeFd(file_fd);
                    _ = std.posix.system.lseek(file_fd, @intCast(pos), std.posix.SEEK.SET);
                    const peer_ip = ge.peer_ip orelse return try allocator.dupe(u8, "");
                    const local_ip = net.socket.selectLocalBind(peer_ip, self.bot.config.network.vhost4, self.bot.config.network.vhost6);
                    const conn = net.socket.connectNonBlocking(peer_ip, ge.port, local_ip) catch return try allocator.dupe(u8, "");
                    ge.fd = conn.fd;
                    ge.xfer_fd = file_fd;
                    ge.xfer_offset = pos;
                    ge.xfer_resume_pending = false;
                    return try allocator.dupe(u8, "");
                }
            }
            return try allocator.dupe(u8, "");
        }
        return try allocator.dupe(u8, "");
    }

    fn acceptTransferListener(_: *DccManager, listener_entry: *DccEntry, reactor_opt: ?*net.reactor.Reactor) !void {
        const l = &(listener_entry.listener orelse return);
        const acc = (try l.accept()) orelse return;
        listener_entry.listener.?.deinit();
        listener_entry.listener = null;
        listener_entry.xfer_listening = false;
        listener_entry.fd = acc.fd;
        listener_entry.peer_ip = acc.peer.ip;
        listener_entry.port = acc.peer.port;
        if (reactor_opt) |r| {
            r.register(listener_entry.fd, @intCast(listener_entry.idx), .{
                .readable = true,
                .writable = true,
            }) catch {};
        }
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
                    const req_cert = ((self.bot.config.ssl.verify_dcc & 1) != 0 or (self.bot.config.ssl.verify_clients & 1) != 0 or self.bot.config.ssl.cert_auth != 0);
                    ce.tls = try net.tls_stream.TlsStream.initServer(self.allocator, tctx, .{
                        .request_client_cert = req_cert,
                        .verify_flags = @truncate(self.bot.config.ssl.verify_clients),
                    });
                    if (self.bot.config.ssl.cert_auth >= 1) {
                        ce.tls_prompt_pending = true;
                    }
                }
            }

            if (reactor_opt) |r| {
                r.register(ce.fd, @intCast(ce.idx), .{
                    .readable = true,
                    .writable = ce.use_tls,
                }) catch {};
            }

            if (!ce.tls_prompt_pending) {
                try self.sendTelnetLoginPrompt(ce);
            }
            var idx_b: [24]u8 = undefined;
            var port_b: [16]u8 = undefined;
            const idx_s = std.fmt.bufPrint(&idx_b, "{d}", .{ce.idx}) catch "0";
            const port_s = std.fmt.bufPrint(&port_b, "{d}", .{ce.port}) catch "0";
            const empty_fr = core.flags.FlagRecord{};
            _ = self.bot.binds.trigger("listen", idx_s, &empty_fr, .{}, &.{ idx_s, ip_str, port_s });
            if (self.bot.hooks.mod_hook_fn) |mf| mf(self.bot.hooks.mod_ctx, 118); // HOOK_DCC_TELNET_HOSTRESOLVED
        }
    }

    fn sendTelnetLoginPrompt(self: *DccManager, ce: *DccEntry) !void {
        if (!self.bot.config.security.stealth_telnets and !self.bot.config.security.stealth) {
            self.sendBannerFile(ce, self.bot.config.paths.telnet_banner);
            const prompt: []const u8 = if (self.bot.config.security.open_telnets)
                "Nickname? (or NEW)"
            else
                "Please enter your nickname.";
            try self.sendIdx(ce.idx, prompt);
        } else if (self.bot.config.security.stealth_prompt.len > 0) {
            try self.sendIdx(ce.idx, self.bot.config.security.stealth_prompt);
        }
    }

    fn findUserByTlsCert(self: *const DccManager, t: *const net.tls_stream.TlsStream) ?*store.userdb.UserRec {
        var sha256_buf: [128]u8 = undefined;
        var sha1_buf: [128]u8 = undefined;
        var bare_buf: [128]u8 = undefined;
        for ([_]?[]const u8{ t.peerCertFpSha256(&sha256_buf), t.peerCertFpSha1(&sha1_buf) }) |fp_opt| {
            if (fp_opt) |colon_fp| {
                if (self.bot.users.getByCertfp(colon_fp)) |u| return u;
                var blen: usize = 0;
                for (colon_fp) |ch| {
                    if (ch != ':' and blen < bare_buf.len) {
                        bare_buf[blen] = ch;
                        blen += 1;
                    }
                }
                if (blen > 0) {
                    if (self.bot.users.getByCertfp(bare_buf[0..blen])) |u| return u;
                }
            }
        }
        return null;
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
                if (self.bot.config.security.protect_telnet and u.hosts.items.len > 0 and e.peer_ip != null) {
                    const fake_uhost = std.fmt.allocPrint(self.allocator, "{s}!{s}@{s}", .{ u.handle, u.handle, e.host }) catch null;
                    defer if (fake_uhost) |fu| self.allocator.free(fu);
                    if (fake_uhost) |fu| {
                        var ip_ok = false;
                        for (u.hosts.items) |hmask| {
                            if (core.match.addrMatch(hmask, fu, false)) {
                                ip_ok = true;
                                break;
                            }
                        }
                        if (!ip_ok) {
                            try self.sendIdx(e.idx, "Access denied from your host.");
                            self.closeEntry(e.idx, reactor_opt);
                            return;
                        }
                    }
                }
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
                self.bot.notifyNewUser(line);
                try self.promoteToPartyline(e, line);
            },
            .chat => {
                if (e.page_buf.items.len > 0) {
                    e.page_sent = 0;
                    if (line.len == 0) {
                        const lim: usize = if (e.page_lines > 0) e.page_lines else 24;
                        var n: usize = 0;
                        while (n < lim and e.page_buf.items.len > 0) : (n += 1) {
                            const next_l = e.page_buf.orderedRemove(0);
                            defer self.allocator.free(next_l);
                            try self.writeLineDirect(e, next_l);
                            e.page_sent += 1;
                        }
                        if (e.page_buf.items.len > 0) {
                            try self.writeLineDirect(e, "[More - hit return to continue, 'q' to quit]");
                        }
                        return;
                    } else if (std.ascii.eqlIgnoreCase(line, "q")) {
                        for (e.page_buf.items) |pl| self.allocator.free(pl);
                        e.page_buf.clearRetainingCapacity();
                        try self.writeLineDirect(e, "*** Paging stopped.");
                        return;
                    } else {
                        for (e.page_buf.items) |pl| self.allocator.free(pl);
                        e.page_buf.clearRetainingCapacity();
                    }
                }
                e.page_sent = 0;

                var idx_buf: [24]u8 = undefined;
                const idx_s = std.fmt.bufPrint(&idx_buf, "{d}", .{e.idx}) catch "0";
                const fr = self.userFlagRec(e.nick, null);

                // dcc-flood-thr per-60s command flood guard
                if (self.bot.config.security.dcc_flood_thr > 0 and !fr.globOwner()) {
                    if (now_s - e.cmd_win_start >= 60) {
                        e.cmd_win_start = now_s;
                        e.cmd_win_count = 0;
                    }
                    e.cmd_win_count += 1;
                    if (e.cmd_win_count > self.bot.config.security.dcc_flood_thr) {
                        _ = self.bootIdx(e.idx, "DCC flood", reactor_opt);
                        return;
                    }
                }

                const fres = self.bot.binds.trigger("filt", line, &fr, .{}, &.{ idx_s, line });
                if (fres == .executed or fres == .quit) return;

                if (line.len == 0) return;
                if (line[0] == '.') {
                    try cmds.dispatchDotCommand(self, e, line, reactor_opt);
                } else {
                    const out = try std.fmt.allocPrint(self.allocator, "<{s}> {s}", .{ e.nick, line });
                    defer self.allocator.free(out);
                    try self.broadcastPartyline(e.chan, e.idx, out);
                    if (e.chan >= 0 and e.chan < 100000) {
                        if (self.bot.hooks.botnet_chat_fn) |bcf| {
                            bcf(self.bot.hooks.botnet_ctx, e.chan, e.nick, line);
                        }
                    }
                    var ch_buf: [24]u8 = undefined;
                    const ch_s = std.fmt.bufPrint(&ch_buf, "{d}", .{e.chan}) catch "0";
                    _ = self.bot.binds.trigger("chat", line, &fr, .{}, &.{ e.nick, ch_s, line });
                }
            },
            .script => {
                if (e.control_proc) |cproc| {
                    if (self.bot.hooks.eval_script_fn) |ef| {
                        var cmd_buf: std.ArrayList(u8) = .empty;
                        defer cmd_buf.deinit(self.allocator);
                        try script.egg_api.appendTclListElem(&cmd_buf, self.allocator, cproc);
                        var ibuf: [24]u8 = undefined;
                        const is = std.fmt.bufPrint(&ibuf, "{d}", .{e.idx}) catch "0";
                        try cmd_buf.append(self.allocator, ' ');
                        try script.egg_api.appendTclListElem(&cmd_buf, self.allocator, is);
                        try cmd_buf.append(self.allocator, ' ');
                        try script.egg_api.appendTclListElem(&cmd_buf, self.allocator, raw_line);
                        if (ef(self.bot.hooks.ctx, self.allocator, cmd_buf.items) catch null) |res| {
                            defer self.allocator.free(res);
                            if (std.mem.eql(u8, core.misc.rmSpace(res), "1")) {
                                try e.setControlProc(null);
                                self.closeEntry(e.idx, reactor_opt);
                            }
                        }
                    }
                }
            },
            .relay, .relaying => {
                if (std.ascii.eqlIgnoreCase(line, "*exit*") or std.ascii.eqlIgnoreCase(line, ".quit")) {
                    if (e.relay_fd >= 0) {
                        net.socket.closeFd(e.relay_fd);
                        e.relay_fd = -1;
                    }
                    e.relay_connecting = false;
                    e.dtype = .chat;
                    try self.sendIdx(e.idx, "*** Back on party line.");
                    return;
                }
                if (e.relay_fd >= 0 and !e.relay_connecting) {
                    const msg = try std.fmt.allocPrint(self.allocator, "{s}\r\n", .{raw_line});
                    defer self.allocator.free(msg);
                    _ = net.socket.writeNonBlocking(e.relay_fd, msg) catch {};
                }
            },
            .files => {
                if (self.filesys_cmd_fn) |ffn| {
                    try ffn(self.filesys_ctx, self, e, line, reactor_opt);
                } else {
                    if (std.ascii.eqlIgnoreCase(line, ".quit") or std.ascii.eqlIgnoreCase(line, "quit")) {
                        e.dtype = .chat;
                        try self.sendIdx(e.idx, "*** Returning to party line.");
                    } else {
                        try self.sendIdx(e.idx, "Filesys module not loaded.");
                    }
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
        self.sendBannerFile(e, self.bot.config.paths.motd);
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

        // 1. Accept any pending incoming connections on `.listen` sockets and listening `.send` sockets.
        var snap_listeners: std.ArrayList(*DccEntry) = .empty;
        defer snap_listeners.deinit(self.allocator);
        for (self.entries.items) |e| {
            if (e.dtype == .listen or (e.dtype == .send and e.xfer_listening and e.listener != null)) {
                try snap_listeners.append(self.allocator, e);
            }
        }
        for (snap_listeners.items) |le| {
            if (le.dtype == .send and le.xfer_listening) {
                self.acceptTransferListener(le, reactor_opt) catch {};
            } else {
                self.acceptFromListener(le, reactor_opt, now_s) catch {};
            }
        }

        // 2. Drive I/O & timeouts on client entries.
        var to_close: std.ArrayList(i64) = .empty;
        defer to_close.deinit(self.allocator);
        var lost_idxs: std.ArrayList(i64) = .empty;
        defer lost_idxs.deinit(self.allocator);
        var snap_clients: std.ArrayList(*DccEntry) = .empty;
        defer snap_clients.deinit(self.allocator);
        for (self.entries.items) |e| {
            if (e.dtype != .listen and (e.fd >= 0 or e.relay_fd >= 0)) try snap_clients.append(self.allocator, e);
        }

        var rbuf: [4096]u8 = undefined;
        var filtered: std.ArrayList(u8) = .empty;
        defer filtered.deinit(self.allocator);

        for (snap_clients.items) |e| {
            // Check entry still exists (not closed by prior command).
            if (self.findByIdx(e.idx) == null) continue;
            if (e.dtype == .send or e.dtype == .get) {
                _ = self.flushEntryWrite(e) catch {};
                continue;
            }

            if ((e.dtype == .telnet_id or e.dtype == .telnet_pw or e.dtype == .telnet_new) and
                self.bot.config.security.password_timeout > 0 and
                (now_s - e.last_activity) >= @as(i64, self.bot.config.security.password_timeout))
            {
                var t_idx_b: [24]u8 = undefined;
                const t_idx_s = std.fmt.bufPrint(&t_idx_b, "{d}", .{e.idx}) catch "0";
                const t_fr = core.flags.FlagRecord{};
                _ = self.bot.binds.trigger("tout", t_idx_s, &t_fr, .{}, &.{t_idx_s});
                try to_close.append(self.allocator, e.idx);
                continue;
            }

            if (e.tls) |*t| {
                if (!t.handshakeDone()) {
                    const st = t.stepHandshake(e.fd) catch {
                        try lost_idxs.append(self.allocator, e.idx);
                        try to_close.append(self.allocator, e.idx);
                        continue;
                    };
                    if (st == .established) {
                        var tls_idx_b: [24]u8 = undefined;
                        const tls_idx_s = std.fmt.bufPrint(&tls_idx_b, "{d}", .{e.idx}) catch "0";
                        const tls_fr = core.flags.FlagRecord{};
                        _ = self.bot.binds.trigger("tls", tls_idx_s, &tls_fr, .{}, &.{tls_idx_s});

                        if (e.dtype == .telnet_id and self.bot.config.ssl.cert_auth >= 1) {
                            e.tls_prompt_pending = false;
                            if (self.findUserByTlsCert(t)) |u| {
                                const party_ok = !self.bot.config.security.require_p or
                                    (u.flags & (core.flags.USER_PARTY | core.flags.USER_MASTER | core.flags.USER_OWNER)) != 0;
                                if (party_ok) {
                                    self.sendIdx(e.idx, "Authenticated via SSL certificate fingerprint.") catch {};
                                    self.promoteToPartyline(e, u.handle) catch {};
                                } else if (self.bot.config.ssl.cert_auth >= 2) {
                                    self.sendIdx(e.idx, "No partyline access for certificate user.") catch {};
                                    try to_close.append(self.allocator, e.idx);
                                    continue;
                                } else {
                                    self.sendTelnetLoginPrompt(e) catch {};
                                }
                            } else if (self.bot.config.ssl.cert_auth >= 2) {
                                self.sendIdx(e.idx, "Certificate fingerprint authorization required.") catch {};
                                try to_close.append(self.allocator, e.idx);
                                continue;
                            } else {
                                self.sendTelnetLoginPrompt(e) catch {};
                            }
                        } else if (e.tls_prompt_pending) {
                            e.tls_prompt_pending = false;
                            self.sendTelnetLoginPrompt(e) catch {};
                        }
                    }
                    if (st != .established) continue;
                }
            }

            _ = self.flushEntryWrite(e) catch {
                try lost_idxs.append(self.allocator, e.idx);
                try to_close.append(self.allocator, e.idx);
                continue;
            };

            while (e.fd >= 0) {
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
                    try lost_idxs.append(self.allocator, e.idx);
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
            if (self.findByIdx(e.idx) != null and (e.dtype == .relay or e.dtype == .relaying) and e.relay_fd >= 0) {
                if (e.relay_connecting) {
                    if (net.socket.checkConnectComplete(e.relay_fd)) |_| {
                        e.relay_connecting = false;
                        e.dtype = .relaying;
                        self.sendIdx(e.idx, "*** Relay connected. Type *exit* to return.") catch {};
                    } else |err| switch (err) {
                        error.ConnectionRefused, error.ConnectionTimedOut, error.NetworkUnreachable, error.HostUnreachable, error.ConnectionResetByPeer => {
                            net.socket.closeFd(e.relay_fd);
                            e.relay_fd = -1;
                            e.relay_connecting = false;
                            e.dtype = .chat;
                            self.sendIdx(e.idx, "*** Relay connection failed.") catch {};
                        },
                        else => {},
                    }
                }
                if (e.relay_fd >= 0 and !e.relay_connecting) {
                    while (net.socket.readNonBlocking(e.relay_fd, &rbuf) catch blk: {
                        net.socket.closeFd(e.relay_fd);
                        e.relay_fd = -1;
                        e.dtype = .chat;
                        self.sendIdx(e.idx, "*** Relay closed.") catch {};
                        break :blk null;
                    }) |rn| {
                        if (rn == 0) {
                            net.socket.closeFd(e.relay_fd);
                            e.relay_fd = -1;
                            e.dtype = .chat;
                            self.sendIdx(e.idx, "*** Relay connection closed.") catch {};
                            break;
                        }
                        try e.relay_line_buf.push(rbuf[0..rn]);
                        while (e.relay_line_buf.nextLine() catch null) |rline| {
                            defer self.allocator.free(rline);
                            self.sendIdx(e.idx, rline) catch {};
                        }
                        if (rn < rbuf.len) break;
                    }
                }
            }
            if (self.findByIdx(e.idx) != null) {
                _ = self.flushEntryWrite(e) catch {};
            }
        }

        for (to_close.items) |cid| {
            const is_lost = for (lost_idxs.items) |lid| {
                if (lid == cid) break true;
            } else false;
            if (is_lost) {
                if (self.findByIdx(cid)) |le| {
                    var idx_b: [24]u8 = undefined;
                    var sock_b: [24]u8 = undefined;
                    const idx_s = std.fmt.bufPrint(&idx_b, "{d}", .{le.idx}) catch "0";
                    const sock_s = std.fmt.bufPrint(&sock_b, "{d}", .{le.fd}) catch "-1";
                    const lfr = core.flags.FlagRecord{};
                    _ = self.bot.binds.trigger("lost", idx_s, &lfr, .{}, &.{ idx_s, le.host, sock_s });
                }
            }
            self.closeEntry(cid, reactor_opt);
        }
    }
};

test "DccManager extended partyline cmds, console logs, and dccScriptCallBridge" {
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

    _ = try users.addUser("Admin", null, core.flags.USER_OWNER | core.flags.USER_MASTER | core.flags.USER_OP | core.flags.USER_BOTMAST | core.flags.USER_PARTY);
    _ = try chans.addChannel("#zig");

    var bot = try script.egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();
    bot.now_override_s = 1_700_000_000;

    var dm = DccManager.init(a, &bot, null);
    defer dm.deinit();
    dm.installDccHook();

    const sess = try dm.addVirtualSession("Admin", "localhost", 0);

    try dm.handleInputLine(sess, ".+ban *!*@bad.example #zig test ban", null);
    try std.testing.expect(chans.findByDname("#zig").?.bans.equals("*!*@bad.example") != null);
    try dm.handleInputLine(sess, ".stick *!*@bad.example #zig", null);
    try std.testing.expect(chans.findByDname("#zig").?.bans.isSticky("*!*@bad.example"));
    try dm.handleInputLine(sess, ".bans #zig", null);
    try std.testing.expect(std.mem.indexOf(u8, sess.out_capture.items, "[sticky]") != null);
    try dm.handleInputLine(sess, ".op #zig Alice", null);
    try dm.handleInputLine(sess, ".kickban #zig Bob bye", null);
    try std.testing.expect(bot.mode_queue.items.len >= 3);
    try dm.handleInputLine(sess, ".page 24", null);
    try std.testing.expectEqual(@as(u16, 24), sess.page_lines);

    // Console log delivery
    sess.console = core.flags.LOG_MISC;
    dm.onLogLine(core.flags.LOG_MISC, "*", "[12:00:00] Test console line\n");
    try std.testing.expect(std.mem.indexOf(u8, sess.out_capture.items, "Test console line") != null);

    // DCC script API bridge
    var v_used = try bot.call("dccused", &.{});
    defer v_used.deinit(a);
    try std.testing.expectEqual(@as(i64, 1), v_used.integer);

    var v_idx = try bot.call("hand2idx", &.{.{ .string = @constCast("Admin") }});
    defer v_idx.deinit(a);
    try std.testing.expectEqual(sess.idx, v_idx.integer);

    var v_valid = try bot.call("valididx", &.{.{ .integer = sess.idx }});
    defer v_valid.deinit(a);
    try std.testing.expect(v_valid.boolean);

    var v_hand = try bot.call("idx2hand", &.{.{ .integer = sess.idx }});
    defer v_hand.deinit(a);
    try std.testing.expectEqualStrings("Admin", v_hand.string);

    var v_away = try bot.call("setdccaway", &.{ .{ .integer = sess.idx }, .{ .string = @constCast("lunch") } });
    defer v_away.deinit(a);
    var v_get_away = try bot.call("getdccaway", &.{.{ .integer = sess.idx }});
    defer v_get_away.deinit(a);
    try std.testing.expectEqualStrings("lunch", v_get_away.string);

    var v_list = try bot.call("dcclist", &.{});
    defer v_list.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), v_list.list.len);
}

test "DccManager .strip, .page pagination, control sockets, dcc_flood_thr, must_be_owner, .relay loopback, and ctcp_chat" {
    const a = std.testing.allocator;
    const config_mod = @import("../config/root.zig");
    var cfg = try config_mod.config.EggConfig.initDefault(a);
    defer cfg.deinit();
    cfg.security.dcc_flood_thr = 2;
    cfg.security.must_be_owner = 2;
    a.free(cfg.bot.owner);
    cfg.bot.owner = try a.dupe(u8, "RealOwner");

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

    _ = try users.addUser("OtherOwner", null, core.flags.USER_OWNER | core.flags.USER_PARTY);
    _ = try users.addUser("Flooder", null, core.flags.USER_PARTY);

    var bot = try script.egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();
    bot.now_override_s = 1000;

    const eng = try script.tcl_egg.TclEngine.init(a, &bot);
    defer eng.deinit();

    var dm = DccManager.init(a, &bot, null);
    defer dm.deinit();
    dm.installDccHook();

    // 1. .strip +bc strips IRC bold & color codes
    const s1 = try dm.addVirtualSession("OtherOwner", "localhost", 0);
    try dm.handleInputLine(s1, ".strip +bc", null);
    s1.out_capture.clearRetainingCapacity();
    try dm.sendIdx(s1.idx, "\x02\x0304Hello\x02 World");
    try std.testing.expectEqualStrings("Hello World\r\n", s1.out_capture.items);

    // 2. .page 2 paginates output cleanly and continues on blank line / stops on q
    try dm.handleInputLine(s1, ".page 2", null);
    s1.out_capture.clearRetainingCapacity();
    s1.page_sent = 0;
    try dm.sendIdx(s1.idx, "L1");
    try dm.sendIdx(s1.idx, "L2");
    try dm.sendIdx(s1.idx, "L3");
    try dm.sendIdx(s1.idx, "L4");
    try std.testing.expect(std.mem.indexOf(u8, s1.out_capture.items, "[More - hit return to continue, 'q' to quit]") != null);
    try std.testing.expect(std.mem.indexOf(u8, s1.out_capture.items, "L3") == null);
    s1.out_capture.clearRetainingCapacity();
    try dm.handleInputLine(s1, "", null);
    try std.testing.expect(std.mem.indexOf(u8, s1.out_capture.items, "L3") != null);
    try std.testing.expect(std.mem.indexOf(u8, s1.out_capture.items, "L4") != null);

    // 3. must_be_owner=2 denies .tcl for owner handle not in config.bot.owner
    s1.page_lines = 0;
    s1.out_capture.clearRetainingCapacity();
    try dm.handleInputLine(s1, ".tcl expr 1+1", null);
    try std.testing.expect(std.mem.indexOf(u8, s1.out_capture.items, "Permission denied") != null);

    // 4. control <idx> <proc> switches session to .script & dispatches lines until proc returns 1
    a.free(try eng.eval(
        \\set ctrl_lines {}
        \\proc my_ctrl {idx text} {
        \\  global ctrl_lines
        \\  lappend ctrl_lines "$idx:$text"
        \\  if {$text eq "stop"} { return 1 }
        \\  return 0
        \\}
    ));
    const sc = try dm.addVirtualSession("CtrlUser", "localhost", 0);
    const sc_idx = sc.idx;
    var vc = try bot.call("control", &.{ .{ .integer = sc_idx }, .{ .string = @constCast("my_ctrl") } });
    defer vc.deinit(a);
    try std.testing.expectEqual(DccType.script, sc.dtype);
    try dm.handleInputLine(sc, "hello script", null);
    try std.testing.expect(dm.findByIdx(sc_idx) != null);
    try dm.handleInputLine(sc, "stop", null);
    try std.testing.expect(dm.findByIdx(sc_idx) == null);
    const cl = try eng.eval("set ctrl_lines");
    defer a.free(cl);
    try std.testing.expect(std.mem.indexOf(u8, cl, "hello script") != null);
    try std.testing.expect(std.mem.indexOf(u8, cl, ":stop") != null);

    // 5. dcc_flood_thr boots non-owner after >2 lines in 60s
    const fl = try dm.addVirtualSession("Flooder", "localhost", 0);
    const fl_idx = fl.idx;
    try dm.handleInputLine(fl, "hi 1", null);
    try dm.handleInputLine(fl, "hi 2", null);
    try dm.handleInputLine(fl, "hi 3", null);
    try std.testing.expect(dm.findByIdx(fl_idx) == null);

    // 6. ctcp_chat opens listener and returns DCC CHAT chat <u32> <port>
    var cc = try dm.bot.hooks.dcc_call_fn.?(dm.bot.hooks.dcc_ctx, a, "ctcp_chat", &.{
        .{ .string = @constCast("Alice") },
        .{ .string = @constCast("Alice!a@b") },
        .{ .string = @constCast("Alice") },
        .{ .string = @constCast("CHAT") },
        .{ .string = @constCast("") },
    });
    defer cc.deinit(a);
    try std.testing.expect(std.mem.startsWith(u8, cc.string, "DCC CHAT chat 2130706433 "));

    // 7. .relay connects to remote bot listener, proxies lines, and *exit* returns to partyline
    var remote_srv = try net.socket.ListenerSocket.bindAndListen(core.cidr.IpAddr.parse("127.0.0.1").?, 0, 4);
    defer remote_srv.deinit();
    const rbot = try users.addUser("HubBot", null, core.flags.USER_BOT);
    try rbot.setBotAddr("127.0.0.1", remote_srv.port, remote_srv.port, false, false);
    const rsess = try dm.addVirtualSession("OtherOwner", "localhost", 0);
    rsess.out_capture.clearRetainingCapacity();
    try dm.handleInputLine(rsess, ".relay HubBot", null);
    var acc_fd: std.posix.fd_t = -1;
    for (0..30) |_| {
        try dm.step(null, 1_001_000);
        if (acc_fd < 0) {
            if (try remote_srv.accept()) |acc| acc_fd = acc.fd;
        }
        if (acc_fd >= 0 and rsess.dtype == .relaying) break;
        net.socket.sleepMs(2);
    }
    try std.testing.expect(acc_fd >= 0);
    defer net.socket.closeFd(acc_fd);
    try std.testing.expectEqual(DccType.relaying, rsess.dtype);
    _ = try net.socket.writeNonBlocking(acc_fd, "welcome from hub\r\n");
    rsess.out_capture.clearRetainingCapacity();
    for (0..20) |_| {
        try dm.step(null, 1_002_000);
        if (std.mem.indexOf(u8, rsess.out_capture.items, "welcome from hub") != null) break;
        net.socket.sleepMs(2);
    }
    try std.testing.expect(std.mem.indexOf(u8, rsess.out_capture.items, "welcome from hub") != null);
    try dm.handleInputLine(rsess, "*exit*", null);
    try std.testing.expectEqual(DccType.chat, rsess.dtype);
}

test "DccManager parity gaps: listen/tout/lost binds, stealth, paranoid_telnet_flood, dcc_sanitycheck, whois_fields, notify_newusers, and new dot cmds" {
    const a = std.testing.allocator;
    const chan_path = ".zig-cache/dcc_cmd_chans_test.chan";
    store.backend.deleteFileIfExists(a, chan_path);
    defer store.backend.deleteFileIfExists(a, chan_path);

    const config_mod = @import("../config/root.zig");
    var cfg = try config_mod.config.EggConfig.initDefault(a);
    defer cfg.deinit();
    a.free(cfg.paths.chanfile);
    cfg.paths.chanfile = try a.dupe(u8, chan_path);
    a.free(cfg.bot.notify_newusers);
    cfg.bot.notify_newusers = try a.dupe(u8, "Admin");
    a.free(cfg.bot.whois_fields);
    cfg.bot.whois_fields = try a.dupe(u8, "email url");
    cfg.security.open_telnets = true;
    a.free(cfg.security.telnet_flood);
    cfg.security.telnet_flood = try a.dupe(u8, "2:60");
    cfg.security.dcc_sanitycheck = true;
    cfg.security.password_timeout = 1;

    var users = store.userdb.UserDb.init(a);
    defer users.deinit();
    const admin = try users.addUser("Admin", "*!*@127.0.0.1", core.flags.USER_OWNER | core.flags.USER_MASTER | core.flags.USER_OP);
    try admin.setXtra("email", "admin@example.org");

    var chans = store.channels.ChannelDb.init(a);
    defer chans.deinit();
    _ = try chans.addChannel("#paritydcc");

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

    const Probe = struct {
        var listen_hits: usize = 0;
        var tout_hits: usize = 0;
        var lost_hits: usize = 0;
        fn onListen(_: ?*anyopaque, _: []const []const u8) script.binds.BindResult {
            listen_hits += 1;
            return .ok;
        }
        fn onTout(_: ?*anyopaque, _: []const []const u8) script.binds.BindResult {
            tout_hits += 1;
            return .ok;
        }
        fn onLost(_: ?*anyopaque, _: []const []const u8) script.binds.BindResult {
            lost_hits += 1;
            return .ok;
        }
    };
    Probe.listen_hits = 0;
    Probe.tout_hits = 0;
    Probe.lost_hits = 0;
    _ = try binds.bind("listen", "-", "*", "p_listen", .{ .native = .{ .func = Probe.onListen } });
    _ = try binds.bind("tout", "-", "*", "p_tout", .{ .native = .{ .func = Probe.onTout } });
    _ = try binds.bind("lost", "-", "*", "p_lost", .{ .native = .{ .func = Probe.onLost } });

    var dm = DccManager.init(a, &bot, null);
    defer dm.deinit();
    dm.installDccHook();

    // 1. paranoid_telnet_flood: 0 exempts USER_OP host 127.0.0.1, 1 throttles it
    cfg.security.paranoid_telnet_flood = false;
    try std.testing.expect(!try dm.recordTelnetAttempt("127.0.0.1", 100));
    try std.testing.expect(!try dm.recordTelnetAttempt("127.0.0.1", 101));
    try std.testing.expect(!try dm.recordTelnetAttempt("127.0.0.1", 102));
    cfg.security.paranoid_telnet_flood = true;
    try std.testing.expect(!try dm.recordTelnetAttempt("127.0.0.1", 200));
    try std.testing.expect(!try dm.recordTelnetAttempt("127.0.0.1", 201));
    try std.testing.expect(try dm.recordTelnetAttempt("127.0.0.1", 202));
    a.free(cfg.security.telnet_flood);
    cfg.security.telnet_flood = try a.dupe(u8, ""); // disable flood limit for accept test below

    // 2. Real loopback listener accept: stealth=1 suppresses banner/prompt + triggers listen, tout, lost binds
    cfg.security.stealth = true;
    a.free(cfg.security.stealth_prompt);
    cfg.security.stealth_prompt = try a.dupe(u8, "");
    const listener_entry = try dm.addListener(core.cidr.IpAddr.parse("127.0.0.1").?, 0, false, .users, null);
    const client_conn = try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, listener_entry.port, null);
    defer net.socket.closeFd(client_conn.fd);
    net.socket.sleepMs(5);
    try dm.step(null, 1_000_000);
    try std.testing.expect(Probe.listen_hits >= 1);

    // Find accepted telnet_id entry and check no prompt sent when stealth=1
    var tn_idx: ?i64 = null;
    for (dm.entries.items) |ent| {
        if (ent.dtype == .telnet_id) tn_idx = ent.idx;
    }
    try std.testing.expect(tn_idx != null);
    net.socket.sleepMs(5);
    var rbuf: [256]u8 = undefined;
    try std.testing.expect((try net.socket.readNonBlocking(client_conn.fd, &rbuf)) == null);

    // Trigger tout on idle telnet_new past password_timeout=1s, and verify lost bind on peer EOF
    try dm.step(null, 1_002_000);
    try std.testing.expect(Probe.tout_hits >= 1);

    // Open a second connection and close client side immediately -> EOF triggers lost bind
    const client2 = try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, listener_entry.port, null);
    net.socket.sleepMs(5);
    try dm.step(null, 1_003_000);
    net.socket.closeFd(client2.fd);
    net.socket.sleepMs(5);
    try dm.step(null, 1_003_100);
    try std.testing.expect(Probe.lost_hits >= 1);

    // 3. notify_newusers on NEW registration
    const reg_sess = try dm.addVirtualSession("telnet", "127.0.0.1", 0);
    reg_sess.dtype = .telnet_id;
    try dm.handleInputLine(reg_sess, "NEW", null);
    try dm.handleInputLine(reg_sess, "FreshUser", null);
    try std.testing.expectEqual(@as(usize, 1), bot.notes_box.items.len);
    try std.testing.expectEqualStrings("Admin", bot.notes_box.items[0].to);
    try std.testing.expect(std.mem.indexOf(u8, bot.notes_box.items[0].msg, "FreshUser") != null);

    // 4. dcc_sanitycheck rejects port < 1024 on incoming CTCP DCC CHAT
    const before_entries = dm.entries.items.len;
    var bad_chat = try dm.bot.hooks.dcc_call_fn.?(dm.bot.hooks.dcc_ctx, a, "ctcp_chat", &.{
        .{ .string = @constCast("Alice") },
        .{ .string = @constCast("Alice!a@b") },
        .{ .string = @constCast("Alice") },
        .{ .string = @constCast("DCC") },
        .{ .string = @constCast("CHAT chat 2130706433 80") },
    });
    defer bad_chat.deinit(a);
    try std.testing.expectEqualStrings("", bad_chat.string);
    try std.testing.expectEqual(before_entries, dm.entries.items.len);

    // 5. whois_fields, .resetconsole, .chanlist, .chansave, .chanload, .debug
    const adm_sess = try dm.addVirtualSession("Admin", "127.0.0.1", 0);
    adm_sess.console = core.flags.LOG_MISC;
    adm_sess.out_capture.clearRetainingCapacity();
    try dm.handleInputLine(adm_sess, ".whois Admin", null);
    try std.testing.expect(std.mem.indexOf(u8, adm_sess.out_capture.items, "email: admin@example.org") != null);

    try dm.handleInputLine(adm_sess, ".resetconsole", null);
    try std.testing.expectEqual(core.flags.logModes(cfg.behaviour.console_flags, cfg.logging.raw_log), adm_sess.console);

    adm_sess.out_capture.clearRetainingCapacity();
    try dm.handleInputLine(adm_sess, ".chanlist", null);
    try std.testing.expect(std.mem.indexOf(u8, adm_sess.out_capture.items, "#paritydcc") != null);

    try dm.handleInputLine(adm_sess, ".chansave", null);
    try dm.handleInputLine(adm_sess, ".chanload", null);
    try std.testing.expect(chans.findByDname("#paritydcc") != null);

    adm_sess.out_capture.clearRetainingCapacity();
    try dm.handleInputLine(adm_sess, ".debug", null);
    try std.testing.expect(std.mem.indexOf(u8, adm_sess.out_capture.items, "Debug: users=") != null);

    // 6. script bridge: strip, idx2ip, idx2host
    var sv1 = try bot.call("strip", &.{ .{ .integer = adm_sess.idx }, .{ .string = @constCast("+bc") } });
    defer sv1.deinit(a);
    try std.testing.expectEqualStrings("bc", sv1.string);
    var vip = try bot.call("idx2ip", &.{.{ .integer = adm_sess.idx }});
    defer vip.deinit(a);
    try std.testing.expectEqualStrings("127.0.0.1", vip.string);
    var vhost = try bot.call("idx2host", &.{.{ .integer = adm_sess.idx }});
    defer vhost.deinit(a);
    try std.testing.expectEqualStrings("127.0.0.1", vhost.string);

    // 7. New dot commands: .stickexempt/.stickinvite, .assoc/.killassoc, .note, .+bothost/.-bothost, .chbotattr, .chcomment, .botinfo, .trace, .dccstat
    const pch = chans.findByDname("#paritydcc").?;
    try pch.exempts.add("*!*@ex.org", "Admin", "ex", 0, 1000, 1000, false, false);
    try pch.invites.add("*!*@in.org", "Admin", "in", 0, 1000, 1000, false, false);
    try dm.handleInputLine(adm_sess, ".stickexempt *!*@ex.org #paritydcc", null);
    try std.testing.expect(pch.exempts.isSticky("*!*@ex.org"));
    try dm.handleInputLine(adm_sess, ".unstickexempt *!*@ex.org #paritydcc", null);
    try std.testing.expect(!pch.exempts.isSticky("*!*@ex.org"));
    try dm.handleInputLine(adm_sess, ".stickinvite *!*@in.org #paritydcc", null);
    try std.testing.expect(pch.invites.isSticky("*!*@in.org"));
    try dm.handleInputLine(adm_sess, ".unstickinvite *!*@in.org #paritydcc", null);
    try std.testing.expect(!pch.invites.isSticky("*!*@in.org"));

    try dm.handleInputLine(adm_sess, ".assoc 5 lounge", null);
    try std.testing.expectEqualStrings("lounge", bot.assocs.get("5").?);
    try dm.handleInputLine(adm_sess, ".killassoc 5", null);
    try std.testing.expect(bot.assocs.get("5") == null);

    try dm.handleInputLine(adm_sess, ".note Admin local test note", null);
    try std.testing.expectEqualStrings("local test note", bot.notes_box.items[bot.notes_box.items.len - 1].msg);

    _ = try users.addUser("LeafX", null, core.flags.USER_BOT);
    try dm.handleInputLine(adm_sess, ".+bothost LeafX *!*@leaf.net", null);
    try std.testing.expect(users.getByHandle("LeafX").?.hosts.items.len == 1);
    try dm.handleInputLine(adm_sess, ".chbotattr LeafX +gs", null);
    try std.testing.expect((users.getByHandle("LeafX").?.bot_flags & core.flags.BOT_SHARE) != 0);
    try dm.handleInputLine(adm_sess, ".-bothost LeafX *!*@leaf.net", null);
    try std.testing.expect(users.getByHandle("LeafX").?.hosts.items.len == 0);
    try dm.handleInputLine(adm_sess, ".chcomment Admin sysowner", null);
    try std.testing.expectEqualStrings("sysowner", admin.comment.?);

    adm_sess.out_capture.clearRetainingCapacity();
    try dm.handleInputLine(adm_sess, ".botinfo", null);
    try std.testing.expect(std.mem.indexOf(u8, adm_sess.out_capture.items, "Botinfo:") != null);
    adm_sess.out_capture.clearRetainingCapacity();
    try dm.handleInputLine(adm_sess, ".trace LeafX", null);
    try std.testing.expect(std.mem.indexOf(u8, adm_sess.out_capture.items, "not linked") != null);
    adm_sess.out_capture.clearRetainingCapacity();
    try dm.handleInputLine(adm_sess, ".dccstat", null);
    try std.testing.expect(std.mem.indexOf(u8, adm_sess.out_capture.items, "IDX  HANDLE") != null);

    // 8. acceptFromListener dispatches HOOK_DCC_TELNET_HOSTRESOLVED (118)
    const HrProbe = struct {
        var hits: usize = 0;
        fn onMod(_: ?*anyopaque, hook_id: u8) void {
            if (hook_id == 118) hits += 1;
        }
    };
    HrProbe.hits = 0;
    bot.hooks.mod_hook_fn = HrProbe.onMod;
    const hr_conn = try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, listener_entry.port, null);
    defer net.socket.closeFd(hr_conn.fd);
    net.socket.sleepMs(5);
    try dm.step(null, 1_004_000);
    try std.testing.expect(HrProbe.hits >= 1);

    // 9. DCC .save / .chansave / .chanload support WalKvStore backend
    const wal_path = ".zig-cache/dcc_wal_test.wal";
    store.backend.deleteFileIfExists(a, wal_path);
    defer store.backend.deleteFileIfExists(a, wal_path);
    cfg.paths.store_backend = .wal_kv;
    a.free(cfg.paths.wal_path);
    cfg.paths.wal_path = try a.dupe(u8, wal_path);
    try dm.handleInputLine(adm_sess, ".save", null);
    try dm.handleInputLine(adm_sess, ".chansave", null);
    _ = chans.removeChannel("#paritydcc");
    try dm.handleInputLine(adm_sess, ".chanload", null);
    try std.testing.expect(chans.findByDname("#paritydcc") != null);
}

test "DCC TLS listener ssl-cert-auth=1 auto-logins matching certfp and ssl-cert-auth=2 rejects unknown" {
    const a = std.testing.allocator;
    const ecdsa_p256 = @import("../crypto/ecdsa_p256.zig");
    const pem = @import("../proto/pem.zig");
    const x509_selfsign = @import("../proto/x509_selfsign.zig");

    const buildCertCtx = struct {
        fn build(alloc: std.mem.Allocator, seed_b: u8, cn: []const u8, der_out: *[1024]u8) !struct { ctx: net.tls_stream.TlsContext, der: []const u8 } {
            const kp = try ecdsa_p256.generateDeterministic(@splat(seed_b));
            const der = try x509_selfsign.buildSelfSignedEcdsaP256(der_out, .{
                .common_name = cn,
                .dns_names = &.{cn},
                .not_before = 1_704_067_200,
                .not_after = 1_924_991_999,
                .serial = &.{seed_b},
                .key_pair = kp,
                .is_ca = false,
            });
            var c_pem_buf: [2048]u8 = undefined;
            const c_pem = try pem.encode(&c_pem_buf, "CERTIFICATE", der);
            var sec1: [39]u8 = undefined;
            sec1[0] = 0x30;
            sec1[1] = 37;
            sec1[2] = 0x02;
            sec1[3] = 0x01;
            sec1[4] = 0x01;
            sec1[5] = 0x04;
            sec1[6] = 32;
            @memcpy(sec1[7..39], &kp.secret_key.bytes);
            var k_pem_buf: [256]u8 = undefined;
            const k_pem = try pem.encode(&k_pem_buf, "EC PRIVATE KEY", &sec1);
            var ctx = net.tls_stream.TlsContext.init(alloc);
            errdefer ctx.deinit();
            try ctx.loadCertAndKeyFromMemory(c_pem, k_pem);
            return .{ .ctx = ctx, .der = der };
        }
    }.build;

    var srv_der_buf: [1024]u8 = undefined;
    var srv_built = try buildCertCtx(a, 0x71, "dcc-srv.local", &srv_der_buf);
    defer srv_built.ctx.deinit();

    var cli_der_buf: [1024]u8 = undefined;
    var cli_built = try buildCertCtx(a, 0x72, "CertUser", &cli_der_buf);
    defer cli_built.ctx.deinit();

    var fp_buf: [128]u8 = undefined;
    const cli_fp = try net.tls_stream.formatCertFpColonHex(cli_built.der, .sha256, &fp_buf);

    const cfg_mod = @import("../config/config.zig");
    var cfg = try cfg_mod.EggConfig.initDefault(a);
    defer cfg.deinit();
    cfg.ssl.cert_auth = 1;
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

    const cu = try users.addUser("CertUser", null, core.flags.USER_PARTY | core.flags.USER_OP);
    try cu.setOptStr(&cu.fprint, cli_fp, false);

    var dm = DccManager.init(a, &bot, &srv_built.ctx);
    defer dm.deinit();
    const listen_e = try dm.addListener(core.cidr.IpAddr.parse("127.0.0.1").?, 0, true, .all, null);

    // 1. ssl-cert-auth=1 auto-promotes matching fingerprint user straight to partyline
    {
        const conn = try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, listen_e.port, null);
        defer net.socket.closeFd(conn.fd);
        var cli_tls = try net.tls_stream.TlsStream.initClient(a, &cli_built.ctx, .{
            .server_name = "dcc-srv.local",
            .verify_mode = .none,
            .force_version = .tls13_only,
            .now_unix_seconds = 1_750_000_000,
        });
        defer cli_tls.deinit();

        var got_text: std.ArrayList(u8) = .empty;
        defer got_text.deinit(a);
        var rbuf: [512]u8 = undefined;
        for (0..100) |_| {
            try dm.step(null, 1_750_000_000_000);
            if (!cli_tls.handshakeDone()) {
                _ = try cli_tls.stepHandshake(conn.fd);
            } else {
                switch (try cli_tls.readPlaintext(conn.fd, &rbuf)) {
                    .data => |n| try got_text.appendSlice(a, rbuf[0..n]),
                    .would_block, .eof => {},
                }
            }
            if (std.mem.indexOf(u8, got_text.items, "*** CertUser joined the party line.") != null) break;
            net.socket.sleepMs(2);
        }
        try std.testing.expect(std.mem.indexOf(u8, got_text.items, "Authenticated via SSL certificate fingerprint.") != null);
        try std.testing.expect(dm.findByNick("CertUser") != null);
    }

    // 2. ssl-cert-auth=2 rejects client with unmatched certfp
    cfg.ssl.cert_auth = 2;
    var nocert_ctx = net.tls_stream.TlsContext.init(a);
    defer nocert_ctx.deinit();
    {
        const conn = try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, listen_e.port, null);
        defer net.socket.closeFd(conn.fd);
        var cli_tls = try net.tls_stream.TlsStream.initClient(a, &nocert_ctx, .{
            .server_name = "dcc-srv.local",
            .verify_mode = .none,
            .force_version = .tls13_only,
            .now_unix_seconds = 1_750_000_000,
        });
        defer cli_tls.deinit();

        var got_text: std.ArrayList(u8) = .empty;
        defer got_text.deinit(a);
        var rbuf: [512]u8 = undefined;
        var closed = false;
        for (0..100) |_| {
            try dm.step(null, 1_750_000_000_000);
            if (!cli_tls.handshakeDone()) {
                _ = try cli_tls.stepHandshake(conn.fd);
            } else {
                switch (cli_tls.readPlaintext(conn.fd, &rbuf) catch {
                    closed = true;
                    break;
                }) {
                    .data => |n| try got_text.appendSlice(a, rbuf[0..n]),
                    .eof => {
                        closed = true;
                        break;
                    },
                    .would_block => {},
                }
            }
            if (closed and dm.entries.items.len == 1) break;
            net.socket.sleepMs(2);
        }
        try std.testing.expect(std.mem.indexOf(u8, got_text.items, "Certificate fingerprint authorization required.") != null);
    }
}
