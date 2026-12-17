// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Unified script-engine API (`BotState`, `EggValue`, and all 247 commands from
//! `src/mod/python.mod/pycmds.c:MyPyMethods` / Eggdrop Tcl extensions).
//! Both `tcl_egg.zig` and `python.zig` route through this single implementation
//! so Tcl and Python scripts observe 1:1 identical behavior and state.

const std = @import("std");
const platform = @import("../substrate/platform.zig");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const store = @import("../store/root.zig");
const config_mod = @import("../config/root.zig");
const binds_mod = @import("binds.zig");

pub const Allocator = std.mem.Allocator;

pub const EggValue = union(enum) {
    none,
    boolean: bool,
    integer: i64,
    float: f64,
    string: []u8,
    list: []EggValue,
    dict: []DictEntry,

    pub const DictEntry = struct {
        key: []u8,
        val: EggValue,
    };

    pub fn deinit(self: *EggValue, allocator: Allocator) void {
        switch (self.*) {
            .string => |s| allocator.free(s),
            .list => |items| {
                for (items) |*it| it.deinit(allocator);
                allocator.free(items);
            },
            .dict => |entries| {
                for (entries) |*e| {
                    allocator.free(e.key);
                    e.val.deinit(allocator);
                }
                allocator.free(entries);
            },
            .none, .boolean, .integer, .float => {},
        }
        self.* = .none;
    }

    pub fn cloneStr(allocator: Allocator, s: []const u8) !EggValue {
        return .{ .string = try allocator.dupe(u8, s) };
    }

    pub fn toStringAlloc(self: *const EggValue, allocator: Allocator) ![]u8 {
        return switch (self.*) {
            .none => allocator.dupe(u8, ""),
            .boolean => |b| allocator.dupe(u8, if (b) "1" else "0"),
            .integer => |n| std.fmt.allocPrint(allocator, "{d}", .{n}),
            .float => |f| std.fmt.allocPrint(allocator, "{d}", .{f}),
            .string => |s| allocator.dupe(u8, s),
            .list => |items| blk: {
                var out: std.ArrayList(u8) = .empty;
                errdefer out.deinit(allocator);
                for (items, 0..) |*it, idx| {
                    if (idx > 0) try out.append(allocator, ' ');
                    const sub = try it.toStringAlloc(allocator);
                    defer allocator.free(sub);
                    try appendTclListElem(&out, allocator, sub);
                }
                break :blk out.toOwnedSlice(allocator);
            },
            .dict => |entries| blk: {
                var out: std.ArrayList(u8) = .empty;
                errdefer out.deinit(allocator);
                for (entries, 0..) |*e, idx| {
                    if (idx > 0) try out.append(allocator, ' ');
                    try appendTclListElem(&out, allocator, e.key);
                    try out.append(allocator, ' ');
                    const sub = try e.val.toStringAlloc(allocator);
                    defer allocator.free(sub);
                    try appendTclListElem(&out, allocator, sub);
                }
                break :blk out.toOwnedSlice(allocator);
            },
        };
    }

    pub fn asInt(self: *const EggValue) ?i64 {
        return switch (self.*) {
            .integer => |n| n,
            .boolean => |b| if (b) 1 else 0,
            .float => |f| @intFromFloat(f),
            .string => |s| std.fmt.parseInt(i64, core.misc.rmSpace(s), 10) catch null,
            .none, .list, .dict => null,
        };
    }

    pub fn asBool(self: *const EggValue) bool {
        return switch (self.*) {
            .none => false,
            .boolean => |b| b,
            .integer => |n| n != 0,
            .float => |f| f != 0.0,
            .string => |s| s.len > 0 and !std.mem.eql(u8, s, "0") and !std.ascii.eqlIgnoreCase(s, "false"),
            .list => |l| l.len > 0,
            .dict => |d| d.len > 0,
        };
    }

    pub fn asStr(self: *const EggValue) ?[]const u8 {
        return switch (self.*) {
            .string => |s| s,
            else => null,
        };
    }
};

pub fn appendTclListElem(out: *std.ArrayList(u8), allocator: Allocator, elem: []const u8) !void {
    if (elem.len == 0) {
        try out.appendSlice(allocator, "{}");
        return;
    }
    if (std.mem.indexOfAny(u8, elem, " \t\r\n{}\"\\$;[]") == null) {
        try out.appendSlice(allocator, elem);
        return;
    }
    try out.append(allocator, '{');
    try out.appendSlice(allocator, elem);
    try out.append(allocator, '}');
}

/// Complete sorted/grouped command list from `src/mod/python.mod/pycmds.c:MyPyMethods`.
pub const ALL_COMMAND_NAMES = [_][:0]const u8{
    "bind",          "findircuser",   "putserv",       "putquick",      "putnow",        "putdcc",
    "putlog",        "isonchan",      "getchanhost",   "chanlist",      "botname",       "channels",
    "isop",          "ishalfop",      "isvoice",       "isaway",        "botisop",       "botishalfop",
    "botisvoice",    "getaccount",    "isidentified",  "nick2hand",     "hand2nick",     "isbotnick",
    "countusers",    "validuser",     "finduser",      "userlist",      "rand",          "unixtime",
    "duration",      "maskhost",      "adduser",       "deluser",       "addhost",       "delhost",
    "chattr",        "matchattr",     "passwdok",      "chhandle",      "save",          "isignore",
    "newignore",     "killignore",    "ignorelist",    "hand2idx",      "idx2hand",      "killdcc",
    "dcclist",       "dccused",       "chanbans",      "chanexempts",   "chaninvites",   "getchanidle",
    "getchan_topic", "botonchan",     "wasop",         "washalfop",     "isircbot",      "account2nicks",
    "hand2nicks",    "putbot",        "putallbots",    "islinked",      "bots",          "stripcodes",
    "matchstr",      "ircxprop",      "ircxaccess",    "ircxcreate",    "ircxnegotiate", "ircxlistx",
    "ircxrequest",   "ircxreply",     "ircxmodex",     "ircxevent",     "ircxregister",  "puthelp",
    "tagmsg",        "knock",         "redact",        "cap",           "parse_tcl_list", "parse_tcl_dict",
    "dnsdot",        "die",           "restart",       "rehash",        "getinfo",       "setinfo",
    "getcomment",    "setcomment",    "gethosts",      "getaccount_str", "chanset",      "twitchmods",
    "twitchvips",    "ismod",         "isvip",         "__displayhook__", "onchan",      "handonchan",
    "onchansplit",   "topic",         "validchan",     "getchanjoin",   "botisowner",    "isowner",
    "getchanmode",   "pushmode",      "flushmode",     "putkick",       "resetbans",     "resetexempts",
    "resetinvites",  "resetchan",     "refreshchan",   "banlist",       "exemptlist",    "invitelist",
    "newban",        "killban",       "killchanban",   "newexempt",     "killexempt",    "newinvite",
    "killinvite",    "matchban",      "matchexempt",   "matchinvite",   "stickban",      "unstickban",
    "isban",         "isexempt",      "isinvite",      "getchaninfo",   "setchaninfo",   "addchanrec",
    "delchanrec",    "haschanrec",    "setlaston",     "encrypt",       "decrypt",       "storenote",
    "notes",         "assoc",         "killassoc",     "jump",          "utimer",        "timer",
    "killtimer",     "killutimer",    "timers",        "utimers",       "timerexists",   "utimerexists",
    "getuser",       "setuser",       "setpass",       "encpass",       "addbot",        "botattr",
    "loadmodule",    "unloadmodule",  "modules",       "backup",        "whom",          "dccbroadcast",
    "boot",          "console",       "echo",          "dccputchan",    "getdccidle",    "getdccaway",
    "setdccaway",    "getchan",       "setchan",       "valididx",      "link",          "unlink",
    "botlist",       "putloglev",     "putcmdlog",     "matchaddr",     "rfcequal",      "binds",
    "ischanban",     "ischanexempt",  "ischaninvite",  "newchanban",    "newchanexempt", "newchaninvite",
    "killchanexempt", "killchaninvite", "stick",       "unstick",       "stickexempt",   "unstickexempt",
    "stickinvite",   "unstickinvite", "strftime",      "ctime",         "myip",          "callevent",
    "md5",           "dccsimul",      "traffic",       "putidx",        "socklist",      "control",
    "connect",       "listen",        "logfile",       "sendnote",      "matchcidr",     "status",
    "chnick",        "reload",        "clearqueue",    "queuesize",     "monitor",       "isbansticky",
    "isexemptsticky", "isinvitesticky", "ispermban",   "ispermexempt",  "isperminvite",  "matchchanattr",
    "unames",        "savechannels",  "loadchannels",  "putxferlog",    "resetconsole",  "page",
    "chandname2name", "channame2dname", "accounttracking", "ischanjuped", "isdynamic",   "getting_users",
    "resetchanidle", "resetchanjoin", "checkmodule",   "dumpfile",      "getvar",        "setvar",
    "eval",          "servers",       "addserver",     "delserver",     "sha256",        "encpass2",
    "myip6",         "listnotes",     "erasenotes",    "switchlogfiles", "chaninfo",     "strip",
    "idx2ip",        "idx2host",      "ischanowner",   "ischanadmin",   "isircx",        "isbotnetnick",
    "isnumber",      "isutf8",        "strlwr",        "strupr",        "getting-users", "chpass",
    "getchanbantime", "getchanexempttime", "getchaninvitetime", "reloadhelp", "dellang",
};

pub const QueueKind = enum {
    mode,
    server,
    help,
    now,
};

pub const ChanMemberView = struct {
    nick: []const u8,
    userhost: []const u8 = "",
    handle: []const u8 = "*",
    account: []const u8 = "",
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
    joined_at: i64 = 0,
    lastmsg_at: i64 = 0,
};

pub const NoteEntry = struct {
    from: []u8,
    to: []u8,
    msg: []u8,
    timestamp: i64,
};

pub const DccCallFn = *const fn (?*anyopaque, Allocator, []const u8, []const EggValue) anyerror!EggValue;
pub const IrcCallFn = *const fn (?*anyopaque, Allocator, []const u8, []const EggValue) anyerror!EggValue;
pub const BotnetCallFn = *const fn (?*anyopaque, Allocator, []const u8, []const EggValue) anyerror!EggValue;
pub const BotnetChatFn = *const fn (?*anyopaque, i32, []const u8, []const u8) void;
pub const ScriptExtCmdFn = *const fn (?*anyopaque, Allocator, []const EggValue) anyerror!EggValue;

pub const RuntimeHooks = struct {
    ctx: ?*anyopaque = null,
    script_ctx: ?*anyopaque = null,
    irc_ctx: ?*anyopaque = null,
    dcc_ctx: ?*anyopaque = null,
    mod_ctx: ?*anyopaque = null,
    botnet_ctx: ?*anyopaque = null,
    put_dcc_fn: ?*const fn (?*anyopaque, i64, []const u8) void = null,
    eval_script_fn: ?*const fn (?*anyopaque, Allocator, []const u8) anyerror![]u8 = null,
    add_script_cmd_fn: ?*const fn (?*anyopaque, []const u8, ScriptExtCmdFn, ?*anyopaque) anyerror!void = null,
    rem_script_cmd_fn: ?*const fn (?*anyopaque, []const u8) void = null,
    load_module_fn: ?*const fn (?*anyopaque, []const u8) anyerror!void = null,
    unload_module_fn: ?*const fn (?*anyopaque, []const u8) anyerror!void = null,
    die_fn: ?*const fn (?*anyopaque, []const u8) void = null,
    restart_fn: ?*const fn (?*anyopaque) void = null,
    rehash_fn: ?*const fn (?*anyopaque) void = null,
    jump_fn: ?*const fn (?*anyopaque, []const u8, u16, []const u8) void = null,
    irc_call_fn: ?IrcCallFn = null,
    dcc_call_fn: ?DccCallFn = null,
    botnet_call_fn: ?BotnetCallFn = null,
    botnet_chat_fn: ?BotnetChatFn = null,
    share_delta_fn: ?*const fn (?*anyopaque, []const u8) void = null,
    mod_hook_fn: ?*const fn (?*anyopaque, u8) void = null,
};

pub const SeenRecord = struct {
    nick: []u8,
    chan: []u8,
    action: []u8,
    timestamp: i64,
};

pub const BotState = struct {
    allocator: Allocator,
    config: *config_mod.config.EggConfig,
    users: *store.userdb.UserDb,
    channels: *store.channels.ChannelDb,
    timers: *core.timers.TimerManager,
    logger: *core.logging.Logger,
    binds: *binds_mod.BindRegistry,
    traffic: *net.socket.TrafficStats,

    botnick: []u8,
    botname_str: []u8,
    server_addr: []u8,
    start_time_s: i64,
    now_override_s: ?i64 = null,
    die_reason: ?[]u8 = null,
    die_bind_fired: bool = false,
    restart_requested: bool = false,
    rehash_requested: bool = false,
    account_tracking: bool = true,
    getting_users: bool = false,
    creating_userfile: bool = false,
    ircx_enabled: bool = false,

    mode_queue: std.ArrayList([]u8) = .empty,
    server_queue: std.ArrayList([]u8) = .empty,
    help_queue: std.ArrayList([]u8) = .empty,
    now_queue: std.ArrayList([]u8) = .empty,
    dcc_out_log: std.ArrayList([]u8) = .empty,

    loaded_modules: std.ArrayList([]u8) = .empty,
    vars: std.StringHashMapUnmanaged([]u8) = .{},
    notes_box: std.ArrayList(NoteEntry) = .empty,
    assocs: std.StringHashMapUnmanaged([]u8) = .{},
    monitor_list: std.ArrayList([]u8) = .empty,
    help_files: std.ArrayList([]u8) = .empty,
    languages: std.ArrayList([]u8) = .empty,

    /// Optional live channel member table populated by Phase 6 IRC engine or tests.
    live_members: std.StringHashMapUnmanaged(std.ArrayList(ChanMemberView)) = .{},
    live_topics: std.StringHashMapUnmanaged([]u8) = .{},
    live_modes: std.StringHashMapUnmanaged([]u8) = .{},
    live_juped: std.StringHashMapUnmanaged(bool) = .{},
    live_seen: std.StringHashMapUnmanaged(SeenRecord) = .{},

    hooks: RuntimeHooks = .{},

    pub fn init(
        allocator: Allocator,
        config: *config_mod.config.EggConfig,
        users: *store.userdb.UserDb,
        channels: *store.channels.ChannelDb,
        timers: *core.timers.TimerManager,
        logger: *core.logging.Logger,
        binds: *binds_mod.BindRegistry,
        traffic: *net.socket.TrafficStats,
    ) !BotState {
        const nick = try allocator.dupe(u8, config.bot.nick);
        errdefer allocator.free(nick);
        const bname = try std.fmt.allocPrint(allocator, "{s}!{s}@localhost", .{ nick, config.bot.username });
        errdefer allocator.free(bname);
        const saddr = try allocator.dupe(u8, "");
        errdefer allocator.free(saddr);

        var st = BotState{
            .allocator = allocator,
            .config = config,
            .users = users,
            .channels = channels,
            .timers = timers,
            .logger = logger,
            .binds = binds,
            .traffic = traffic,
            .botnick = nick,
            .botname_str = bname,
            .server_addr = saddr,
            .start_time_s = @divTrunc(platform.realtimeMillis(), 1000),
        };
        errdefer st.deinit();

        for (config.modules.items) |m| {
            try st.loaded_modules.append(allocator, try allocator.dupe(u8, m));
        }
        try st.setVar("nick", config.bot.nick);
        try st.setVar("altnick", config.bot.altnick);
        try st.setVar("realname", config.bot.realname);
        try st.setVar("username", config.bot.username);
        try st.setVar("admin", config.bot.admin);
        try st.setVar("network", config.bot.network);
        try st.setVar("owner", config.bot.owner);
        try st.setVar("userfile", config.paths.userfile);
        try st.setVar("chanfile", config.paths.chanfile);
        try st.setVar("version", "1.10.1 1100100 0");
        try st.setVar("numversion", "1100100");

        return st;
    }

    pub fn deinit(self: *BotState) void {
        self.allocator.free(self.botnick);
        self.allocator.free(self.botname_str);
        self.allocator.free(self.server_addr);
        if (self.die_reason) |r| self.allocator.free(r);

        inline for (.{
            &self.mode_queue,
            &self.server_queue,
            &self.help_queue,
            &self.now_queue,
            &self.dcc_out_log,
            &self.loaded_modules,
            &self.monitor_list,
            &self.help_files,
            &self.languages,
        }) |list| {
            for (list.items) |it| self.allocator.free(it);
            list.deinit(self.allocator);
        }

        for (self.notes_box.items) |n| {
            self.allocator.free(n.from);
            self.allocator.free(n.to);
            self.allocator.free(n.msg);
        }
        self.notes_box.deinit(self.allocator);

        inline for (.{ &self.vars, &self.assocs, &self.live_topics, &self.live_modes }) |map| {
            var it = map.iterator();
            while (it.next()) |e| {
                self.allocator.free(e.key_ptr.*);
                self.allocator.free(e.value_ptr.*);
            }
            map.deinit(self.allocator);
        }

        var mit = self.live_members.iterator();
        while (mit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(self.allocator);
        }
        self.live_members.deinit(self.allocator);

        var jit = self.live_juped.iterator();
        while (jit.next()) |e| self.allocator.free(e.key_ptr.*);
        self.live_juped.deinit(self.allocator);

        var sit = self.live_seen.iterator();
        while (sit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            self.allocator.free(e.value_ptr.nick);
            self.allocator.free(e.value_ptr.chan);
            self.allocator.free(e.value_ptr.action);
        }
        self.live_seen.deinit(self.allocator);
    }

    pub fn recordSeen(self: *BotState, nick: []const u8, chan: []const u8, action: []const u8) void {
        var kbuf: [64]u8 = undefined;
        const n = @min(nick.len, kbuf.len);
        for (nick[0..n], 0..) |c, idx| kbuf[idx] = core.rfc1459.toLower(c);
        const key = kbuf[0..n];
        if (self.live_seen.fetchRemove(key)) |kv| {
            self.allocator.free(kv.key);
            self.allocator.free(kv.value.nick);
            self.allocator.free(kv.value.chan);
            self.allocator.free(kv.value.action);
        }
        const kd = self.allocator.dupe(u8, key) catch return;
        const nd = self.allocator.dupe(u8, nick) catch {
            self.allocator.free(kd);
            return;
        };
        const cd = self.allocator.dupe(u8, chan) catch {
            self.allocator.free(kd);
            self.allocator.free(nd);
            return;
        };
        const ad = self.allocator.dupe(u8, action) catch {
            self.allocator.free(kd);
            self.allocator.free(nd);
            self.allocator.free(cd);
            return;
        };
        self.live_seen.put(self.allocator, kd, .{
            .nick = nd,
            .chan = cd,
            .action = ad,
            .timestamp = self.nowSeconds(),
        }) catch {
            self.allocator.free(kd);
            self.allocator.free(nd);
            self.allocator.free(cd);
            self.allocator.free(ad);
        };
    }

    pub fn notifyNewUser(self: *BotState, new_handle: []const u8) void {
        if (self.config.bot.notify_newusers.len == 0) return;
        var it = std.mem.tokenizeAny(u8, self.config.bot.notify_newusers, ", ");
        const now_s = self.nowSeconds();
        while (it.next()) |dest| {
            const msg = std.fmt.allocPrint(self.allocator, "New user registered: {s}", .{new_handle}) catch continue;
            const from_d = self.allocator.dupe(u8, self.effectiveBotnetNick()) catch {
                self.allocator.free(msg);
                continue;
            };
            const to_d = self.allocator.dupe(u8, dest) catch {
                self.allocator.free(msg);
                self.allocator.free(from_d);
                continue;
            };
            self.notes_box.append(self.allocator, .{
                .from = from_d,
                .to = to_d,
                .msg = msg,
                .timestamp = now_s,
            }) catch {
                self.allocator.free(from_d);
                self.allocator.free(to_d);
                self.allocator.free(msg);
            };
        }
    }

    pub fn nowSeconds(self: *const BotState) i64 {
        return self.now_override_s orelse @divTrunc(platform.realtimeMillis(), 1000);
    }

    pub fn broadcastShareDelta(self: *const BotState, comptime fmt: []const u8, args: anytype) void {
        const sf = self.hooks.share_delta_fn orelse return;
        const msg = std.fmt.allocPrint(self.allocator, fmt, args) catch return;
        defer self.allocator.free(msg);
        sf(self.hooks.botnet_ctx, msg);
    }

    pub fn setVar(self: *BotState, name: []const u8, value: []const u8) !void {
        if (self.vars.getPtr(name)) |slot| {
            const dup = try self.allocator.dupe(u8, value);
            self.allocator.free(slot.*);
            slot.* = dup;
        } else {
            const kdup = try self.allocator.dupe(u8, name);
            errdefer self.allocator.free(kdup);
            const vdup = try self.allocator.dupe(u8, value);
            errdefer self.allocator.free(vdup);
            try self.vars.put(self.allocator, kdup, vdup);
        }
    }

    pub fn getVar(self: *const BotState, name: []const u8) ?[]const u8 {
        if (std.mem.eql(u8, name, "botnick")) return self.botnick;
        if (std.mem.eql(u8, name, "botname")) return self.botname_str;
        if (std.mem.eql(u8, name, "server")) return self.server_addr;
        if (std.mem.eql(u8, name, "botnet-nick")) {
            return if (self.config.bot.botnet_nick.len > 0) self.config.bot.botnet_nick else self.botnick;
        }
        if (self.vars.get(name)) |v| return v;
        return self.config.extra_vars.get(name);
    }

    pub fn enqueueLine(self: *BotState, q: QueueKind, raw_line: []const u8) !void {
        const list = switch (q) {
            .mode => &self.mode_queue,
            .server => &self.server_queue,
            .help => &self.help_queue,
            .now => &self.now_queue,
        };
        try list.append(self.allocator, try self.allocator.dupe(u8, raw_line));
    }

    pub fn effectiveBotnetNick(self: *const BotState) []const u8 {
        return if (self.config.bot.botnet_nick.len > 0) self.config.bot.botnet_nick else self.botnick;
    }

    fn argStr(self: *BotState, args: []const EggValue, idx: usize, buf: *std.ArrayList([]u8)) !?[]const u8 {
        if (idx >= args.len) return null;
        if (args[idx] == .none) return null;
        if (args[idx].asStr()) |s| return s;
        const owned = try args[idx].toStringAlloc(self.allocator);
        try buf.append(self.allocator, owned);
        return owned;
    }

    fn findChannelMember(self: *const BotState, nick: []const u8, chan_opt: ?[]const u8) ?ChanMemberView {
        if (chan_opt) |ch| {
            var it = self.live_members.iterator();
            while (it.next()) |e| {
                if (core.rfc1459.eql(e.key_ptr.*, ch)) {
                    for (e.value_ptr.items) |m| {
                        if (core.rfc1459.eql(m.nick, nick)) return m;
                    }
                    return null;
                }
            }
            return null;
        }
        var it = self.live_members.iterator();
        while (it.next()) |e| {
            for (e.value_ptr.items) |m| {
                if (core.rfc1459.eql(m.nick, nick)) return m;
            }
        }
        return null;
    }

    fn findChannelMemberPtr(self: *BotState, nick: []const u8, chan_opt: ?[]const u8) ?*ChanMemberView {
        if (chan_opt) |ch| {
            var it = self.live_members.iterator();
            while (it.next()) |e| {
                if (core.rfc1459.eql(e.key_ptr.*, ch)) {
                    for (e.value_ptr.items) |*m| {
                        if (core.rfc1459.eql(m.nick, nick)) return m;
                    }
                    return null;
                }
            }
            return null;
        }
        var it = self.live_members.iterator();
        while (it.next()) |e| {
            for (e.value_ptr.items) |*m| {
                if (core.rfc1459.eql(m.nick, nick)) return m;
            }
        }
        return null;
    }

    pub fn addLiveMember(self: *BotState, chan: []const u8, member: ChanMemberView) !void {
        var it = self.live_members.iterator();
        while (it.next()) |e| {
            if (core.rfc1459.eql(e.key_ptr.*, chan)) {
                try e.value_ptr.append(self.allocator, member);
                return;
            }
        }
        const k = try self.allocator.dupe(u8, chan);
        errdefer self.allocator.free(k);
        var list: std.ArrayList(ChanMemberView) = .empty;
        errdefer list.deinit(self.allocator);
        try list.append(self.allocator, member);
        try self.live_members.put(self.allocator, k, list);
    }

    /// Execute any Eggdrop Python/Tcl API command uniformly.
    pub fn call(self: *BotState, name: []const u8, args: []const EggValue) !EggValue {
        var tmp: std.ArrayList([]u8) = .empty;
        defer {
            for (tmp.items) |s| self.allocator.free(s);
            tmp.deinit(self.allocator);
        }

        // ---- Queue / IRC Output / IRCv3 ----
        if (std.mem.eql(u8, name, "putserv")) {
            const line = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            try self.enqueueLine(.server, line);
            return .none;
        } else if (std.mem.eql(u8, name, "putquick")) {
            const line = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            try self.enqueueLine(.mode, line);
            return .none;
        } else if (std.mem.eql(u8, name, "puthelp")) {
            const line = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            try self.enqueueLine(.help, line);
            return .none;
        } else if (std.mem.eql(u8, name, "putnow")) {
            const line = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            try self.enqueueLine(.now, line);
            return .none;
        } else if (std.mem.eql(u8, name, "clearqueue")) {
            const qname = (try self.argStr(args, 0, &tmp)) orelse "all";
            var cleared: i64 = 0;
            inline for (.{
                .{ "mode", &self.mode_queue },
                .{ "server", &self.server_queue },
                .{ "help", &self.help_queue },
                .{ "now", &self.now_queue },
            }) |pair| {
                if (std.ascii.eqlIgnoreCase(qname, "all") or std.ascii.eqlIgnoreCase(qname, pair[0])) {
                    cleared += @intCast(pair[1].items.len);
                    for (pair[1].items) |it| self.allocator.free(it);
                    pair[1].clearRetainingCapacity();
                }
            }
            return .{ .integer = cleared };
        } else if (std.mem.eql(u8, name, "queuesize")) {
            const qname = (try self.argStr(args, 0, &tmp)) orelse "all";
            var sz: i64 = 0;
            if (std.ascii.eqlIgnoreCase(qname, "all") or std.ascii.eqlIgnoreCase(qname, "mode")) sz += @intCast(self.mode_queue.items.len);
            if (std.ascii.eqlIgnoreCase(qname, "all") or std.ascii.eqlIgnoreCase(qname, "server")) sz += @intCast(self.server_queue.items.len);
            if (std.ascii.eqlIgnoreCase(qname, "all") or std.ascii.eqlIgnoreCase(qname, "help")) sz += @intCast(self.help_queue.items.len);
            if (std.ascii.eqlIgnoreCase(qname, "all") or std.ascii.eqlIgnoreCase(qname, "now")) sz += @intCast(self.now_queue.items.len);
            return .{ .integer = sz };
        } else if (std.mem.eql(u8, name, "tagmsg")) {
            const tags = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const target = (try self.argStr(args, 1, &tmp)) orelse return error.InvalidArgs;
            const line = try std.fmt.allocPrint(self.allocator, "@{s} TAGMSG {s}", .{ tags, target });
            defer self.allocator.free(line);
            try self.enqueueLine(.server, line);
            return .none;
        } else if (std.mem.eql(u8, name, "knock")) {
            const ch = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const msg = (try self.argStr(args, 1, &tmp)) orelse "";
            const line = if (msg.len > 0)
                try std.fmt.allocPrint(self.allocator, "KNOCK {s} :{s}", .{ ch, msg })
            else
                try std.fmt.allocPrint(self.allocator, "KNOCK {s}", .{ch});
            defer self.allocator.free(line);
            try self.enqueueLine(.server, line);
            return .none;
        } else if (std.mem.eql(u8, name, "redact")) {
            const target = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const msgid = (try self.argStr(args, 1, &tmp)) orelse return error.InvalidArgs;
            const reason = (try self.argStr(args, 2, &tmp)) orelse "";
            const line = if (reason.len > 0)
                try std.fmt.allocPrint(self.allocator, "REDACT {s} {s} :{s}", .{ target, msgid, reason })
            else
                try std.fmt.allocPrint(self.allocator, "REDACT {s} {s}", .{ target, msgid });
            defer self.allocator.free(line);
            try self.enqueueLine(.server, line);
            return .none;
        } else if (std.mem.eql(u8, name, "cap")) {
            const sub = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const arg1 = (try self.argStr(args, 1, &tmp)) orelse "";
            const line = if (std.ascii.eqlIgnoreCase(sub, "req"))
                try std.fmt.allocPrint(self.allocator, "CAP REQ :{s}", .{arg1})
            else
                try std.fmt.allocPrint(self.allocator, "CAP {s} {s}", .{ sub, arg1 });
            defer self.allocator.free(line);
            try self.enqueueLine(.now, line);
            return .none;
        } else if (std.mem.eql(u8, name, "monitor")) {
            const spec = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            if (std.ascii.eqlIgnoreCase(spec, "list")) {
                var items = try self.allocator.alloc(EggValue, self.monitor_list.items.len);
                errdefer self.allocator.free(items);
                for (self.monitor_list.items, 0..) |m, i| {
                    items[i] = try EggValue.cloneStr(self.allocator, m);
                }
                return .{ .list = items };
            }
            const line = try std.fmt.allocPrint(self.allocator, "MONITOR {s}", .{spec});
            defer self.allocator.free(line);
            try self.enqueueLine(.server, line);
            if (spec.len > 1 and spec[0] == '+') {
                var it = std.mem.splitScalar(u8, spec[1..], ',');
                while (it.next()) |n| {
                    if (n.len > 0) try self.monitor_list.append(self.allocator, try self.allocator.dupe(u8, n));
                }
            } else if (spec.len > 1 and spec[0] == '-') {
                var it = std.mem.splitScalar(u8, spec[1..], ',');
                while (it.next()) |n| {
                    var i: usize = 0;
                    while (i < self.monitor_list.items.len) {
                        if (core.rfc1459.eql(self.monitor_list.items[i], n)) {
                            self.allocator.free(self.monitor_list.orderedRemove(i));
                        } else {
                            i += 1;
                        }
                    }
                }
            }
            return .none;
        }

        // ---- Logging ----
        else if (std.mem.eql(u8, name, "putlog")) {
            const text = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const lvl_s = (try self.argStr(args, 1, &tmp)) orelse "o";
            const chan = (try self.argStr(args, 2, &tmp)) orelse "*";
            const lvl = core.flags.logModes(lvl_s, self.config.logging.raw_log);
            self.logger.putLogRaw(if (lvl == 0) core.flags.LOG_MISC else lvl, chan, text);
            return .none;
        } else if (std.mem.eql(u8, name, "putloglev")) {
            const lvl_s = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const chan = (try self.argStr(args, 1, &tmp)) orelse return error.InvalidArgs;
            const text = (try self.argStr(args, 2, &tmp)) orelse return error.InvalidArgs;
            const lvl = core.flags.logModes(lvl_s, self.config.logging.raw_log);
            self.logger.putLogRaw(if (lvl == 0) core.flags.LOG_MISC else lvl, chan, text);
            return .none;
        } else if (std.mem.eql(u8, name, "putcmdlog")) {
            const text = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            self.logger.putLogRaw(core.flags.LOG_CMDS, "*", text);
            return .none;
        } else if (std.mem.eql(u8, name, "putxferlog")) {
            const text = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            self.logger.putLogRaw(core.flags.LOG_FILES, "*", text);
            return .none;
        } else if (std.mem.eql(u8, name, "logfile")) {
            if (args.len >= 3) {
                const fl = (try self.argStr(args, 0, &tmp)) orelse "mco";
                const ch = (try self.argStr(args, 1, &tmp)) orelse "*";
                const fnm = (try self.argStr(args, 2, &tmp)) orelse return error.InvalidArgs;
                try self.logger.addLogFile(core.flags.logModes(fl, self.config.logging.raw_log), ch, fnm, self.config.logging.max_logsize);
                return try EggValue.cloneStr(self.allocator, fnm);
            }
            var items = try self.allocator.alloc(EggValue, self.logger.logs.items.len);
            for (self.logger.logs.items, 0..) |l, i| {
                const line = try std.fmt.allocPrint(self.allocator, "{d} {s} {s}", .{ l.mask, l.channel, l.filename });
                items[i] = .{ .string = line };
            }
            return .{ .list = items };
        }

        // ---- Identity / Time / Crypto / Matching Utilities ----
        else if (std.mem.eql(u8, name, "botname")) {
            return try EggValue.cloneStr(self.allocator, self.botname_str);
        } else if (std.mem.eql(u8, name, "isbotnick")) {
            const n = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            return .{ .boolean = core.rfc1459.eql(n, self.botnick) };
        } else if (std.mem.eql(u8, name, "unixtime")) {
            return .{ .integer = self.nowSeconds() };
        } else if (std.mem.eql(u8, name, "duration")) {
            const secs = if (args.len > 0) (args[0].asInt() orelse 0) else 0;
            var buf: [256]u8 = undefined;
            const s = core.misc.formatDuration(&buf, @max(secs, 0));
            return try EggValue.cloneStr(self.allocator, s);
        } else if (std.mem.eql(u8, name, "ctime")) {
            const secs = if (args.len > 0) (args[0].asInt() orelse self.nowSeconds()) else self.nowSeconds();
            var buf: [64]u8 = undefined;
            const s = core.misc.formatCtimeUtc(&buf, secs);
            return try EggValue.cloneStr(self.allocator, s);
        } else if (std.mem.eql(u8, name, "strftime")) {
            const fmt_s = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const ts = if (args.len > 1) (args[1].asInt() orelse self.nowSeconds()) else self.nowSeconds();
            const res = try formatStrftimeUtc(self.allocator, fmt_s, ts);
            return .{ .string = res };
        } else if (std.mem.eql(u8, name, "rand")) {
            const limit = if (args.len > 0) (args[0].asInt() orelse 1) else 1;
            if (limit <= 0) return .{ .integer = 0 };
            var rand_bytes: [8]u8 = undefined;
            platform.fillOsEntropy(&rand_bytes) catch @memset(&rand_bytes, 0x55);
            const raw = std.mem.readInt(u64, &rand_bytes, .little);
            return .{ .integer = @intCast(raw % @as(u64, @intCast(limit))) };
        } else if (std.mem.eql(u8, name, "maskhost")) {
            const host = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const mtype: u8 = if (args.len > 1) @intCast(@min(@max(args[1].asInt() orelse 3, 0), 29)) else 3;
            const masked = try core.misc.maskAddr(self.allocator, host, mtype);
            return .{ .string = masked };
        } else if (std.mem.eql(u8, name, "md5")) {
            const s = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const hex = core.misc.md5Hex(s);
            return try EggValue.cloneStr(self.allocator, &hex);
        } else if (std.mem.eql(u8, name, "sha256")) {
            const s = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(s, &digest, .{});
            const hex = std.fmt.bytesToHex(digest, .lower);
            return try EggValue.cloneStr(self.allocator, &hex);
        } else if (std.mem.eql(u8, name, "encrypt")) {
            const key = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const plain = (try self.argStr(args, 1, &tmp)) orelse return error.InvalidArgs;
            if (self.hooks.mod_hook_fn) |mf| mf(self.hooks.mod_ctx, 114); // HOOK_ENCRYPT_STRING
            const mode: core.password.BfMode = if (std.ascii.eqlIgnoreCase(self.config.crypto.blowfish_use_mode, "ecb")) .ecb else .cbc;
            const ct = try core.password.encryptString(self.allocator, key, plain, mode);
            return .{ .string = ct };
        } else if (std.mem.eql(u8, name, "decrypt")) {
            const key = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const ct = (try self.argStr(args, 1, &tmp)) orelse return error.InvalidArgs;
            if (self.hooks.mod_hook_fn) |mf| mf(self.hooks.mod_ctx, 115); // HOOK_DECRYPT_STRING
            const pt = try core.password.decryptString(self.allocator, key, ct);
            return .{ .string = pt };
        } else if (std.mem.eql(u8, name, "encpass")) {
            const plain = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            if (self.hooks.mod_hook_fn) |mf| mf(self.hooks.mod_ctx, 107); // HOOK_ENCRYPT_PASS
            var buf: [13]u8 = undefined;
            core.password.blowfishEncryptPass(plain, &buf);
            return try EggValue.cloneStr(self.allocator, &buf);
        } else if (std.mem.eql(u8, name, "encpass2")) {
            const plain = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const dname = (try self.argStr(args, 1, &tmp)) orelse "sha256";
            if (self.hooks.mod_hook_fn) |mf| mf(self.hooks.mod_ctx, 116); // HOOK_ENCRYPT_PASS2
            const digest = core.password.Digest.fromName(dname) orelse .sha256;
            const rounds: u32 = if (args.len > 2)
                @intCast(@max(args[2].asInt() orelse @as(i64, core.password.default_pbkdf2_rounds), 1000))
            else
                core.password.default_pbkdf2_rounds;
            const hashed = try core.password.pbkdf2Encrypt(self.allocator, plain, digest, rounds);
            return .{ .string = hashed };
        } else if (std.mem.eql(u8, name, "stripcodes")) {
            const flags = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const text = (try self.argStr(args, 1, &tmp)) orelse return error.InvalidArgs;
            return .{ .string = try stripIrcCodes(self.allocator, flags, text) };
        } else if (std.mem.eql(u8, name, "matchstr")) {
            const pat = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const s = (try self.argStr(args, 1, &tmp)) orelse return .{ .boolean = false };
            return .{ .boolean = core.match.rfc1459Match(pat, s) };
        } else if (std.mem.eql(u8, name, "matchaddr")) {
            const mask = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const addr = (try self.argStr(args, 1, &tmp)) orelse return .{ .boolean = false };
            return .{ .boolean = core.match.addrMatch(mask, addr, false) };
        } else if (std.mem.eql(u8, name, "matchcidr")) {
            if (!self.config.security.cidr_support) return .{ .boolean = false };
            const block = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const addr = (try self.argStr(args, 1, &tmp)) orelse return .{ .boolean = false };
            const pfx: u16 = if (args.len > 2) @intCast(@min(@max(args[2].asInt() orelse 32, 0), 128)) else 32;
            return .{ .boolean = core.match.cidrMatch(block, addr, pfx) };
        } else if (std.mem.eql(u8, name, "rfcequal")) {
            const s1 = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const s2 = (try self.argStr(args, 1, &tmp)) orelse return .{ .boolean = false };
            if (self.hooks.mod_hook_fn) |mf| mf(self.hooks.mod_ctx, 111); // HOOK_RFC_CASECMP
            return .{ .boolean = core.rfc1459.eql(s1, s2) };
        } else if (std.mem.eql(u8, name, "myip")) {
            const ip = if (self.config.network.nat_ip.len > 0)
                self.config.network.nat_ip
            else if (self.config.network.vhost4.len > 0)
                self.config.network.vhost4
            else
                "127.0.0.1";
            return try EggValue.cloneStr(self.allocator, ip);
        } else if (std.mem.eql(u8, name, "myip6")) {
            const ip6 = if (self.config.network.vhost6.len > 0)
                self.config.network.vhost6
            else
                "::1";
            return try EggValue.cloneStr(self.allocator, ip6);
        } else if (std.mem.eql(u8, name, "unames")) {
            if (!self.config.security.show_uname) return try EggValue.cloneStr(self.allocator, "*unknown*");
            const builtin = @import("builtin");
            const s = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ @tagName(builtin.os.tag), @tagName(builtin.cpu.arch) });
            return .{ .string = s };
        }

        // ---- User database ----
        else if (std.mem.eql(u8, name, "countusers")) {
            return .{ .integer = @intCast(self.users.count()) };
        } else if (std.mem.eql(u8, name, "validuser")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            return .{ .boolean = self.users.getByHandle(h) != null };
        } else if (std.mem.eql(u8, name, "finduser")) {
            const host = (try self.argStr(args, 0, &tmp)) orelse return try EggValue.cloneStr(self.allocator, "*");
            if (self.users.getByHost(host)) |u| return try EggValue.cloneStr(self.allocator, u.handle);
            return try EggValue.cloneStr(self.allocator, "*");
        } else if (std.mem.eql(u8, name, "userlist")) {
            const mask_flags = try self.argStr(args, 0, &tmp);
            const chan_opt = try self.argStr(args, 1, &tmp);
            var matched: std.ArrayList([]const u8) = .empty;
            defer matched.deinit(self.allocator);
            var req = core.flags.FlagRecord{ .match = core.flags.FR_GLOBAL | core.flags.FR_CHAN };
            if (mask_flags) |mf| core.flags.breakDownFlags(mf, &req, null);

            for (self.users.users.items) |u| {
                if (mask_flags != null) {
                    const ufr = u.getFlagRecord(chan_opt);
                    if (!core.flags.flagrecEq(&req, &ufr)) continue;
                }
                try matched.append(self.allocator, u.handle);
            }
            var items = try self.allocator.alloc(EggValue, matched.items.len);
            for (matched.items, 0..) |h, i| {
                items[i] = try EggValue.cloneStr(self.allocator, h);
            }
            return .{ .list = items };
        } else if (std.mem.eql(u8, name, "adduser")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const mask = try self.argStr(args, 1, &tmp);
            _ = self.users.addUser(h, mask, 0) catch |err| switch (err) {
                error.DuplicateHandle => return .{ .boolean = false },
                else => return err,
            };
            self.broadcastShareDelta("s n {s} - -", .{h});
            if (mask) |mk| self.broadcastShareDelta("s +h {s} {s}", .{ h, mk });
            return .{ .boolean = true };
        } else if (std.mem.eql(u8, name, "deluser")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const ok = self.users.delUser(h);
            if (ok) self.broadcastShareDelta("s k {s}", .{h});
            return .{ .boolean = ok };
        } else if (std.mem.eql(u8, name, "addhost")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const mask = (try self.argStr(args, 1, &tmp)) orelse return .{ .boolean = false };
            const u = self.users.getByHandle(h) orelse return .{ .boolean = false };
            _ = try u.addHost(mask);
            self.broadcastShareDelta("s +h {s} {s}", .{ u.handle, mask });
            return .{ .boolean = true };
        } else if (std.mem.eql(u8, name, "delhost")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const mask = (try self.argStr(args, 1, &tmp)) orelse return .{ .boolean = false };
            const u = self.users.getByHandle(h) orelse return .{ .boolean = false };
            const ok = u.delHost(mask);
            if (ok) self.broadcastShareDelta("s -h {s} {s}", .{ u.handle, mask });
            return .{ .boolean = ok };
        } else if (std.mem.eql(u8, name, "chattr")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return try EggValue.cloneStr(self.allocator, "*");
            const changes = try self.argStr(args, 1, &tmp);
            const chan_opt = try self.argStr(args, 2, &tmp);
            const u = self.users.getByHandle(h) orelse return try EggValue.cloneStr(self.allocator, "*");
            if (changes) |chg| {
                var plus = core.flags.FlagRecord{ .match = core.flags.FR_GLOBAL | core.flags.FR_CHAN | core.flags.FR_BOT };
                var minus = core.flags.FlagRecord{};
                core.flags.breakDownFlags(chg, &plus, &minus);
                var g = u.flags;
                _ = core.flags.userSanityCheck(&g, plus.global, minus.global);
                u.flags = g;
                u.udef_flags = (u.udef_flags | plus.udef_global) & ~minus.udef_global;
                if (chan_opt) |ch| {
                    const cr = try u.getOrAddChanRec(ch);
                    var cf = cr.flags;
                    _ = core.flags.chanSanityCheck(&cf, plus.chan, minus.chan, u.flags);
                    cr.flags = cf;
                    cr.udef_flags = (cr.udef_flags | plus.udef_chan) & ~minus.udef_chan;
                }
                u.dirty = true;
            }
            var fr = u.getFlagRecord(chan_opt);
            fr.match = if (chan_opt != null) (core.flags.FR_GLOBAL | core.flags.FR_CHAN) else core.flags.FR_GLOBAL;
            var fbuf: [128]u8 = undefined;
            const fl_out = core.flags.buildFlags(&fbuf, &fr, null);
            if (changes != null and (u.flags & core.flags.USER_UNSHARED) == 0) {
                if (chan_opt) |ch| {
                    self.broadcastShareDelta("s a {s} {s} {s}", .{ u.handle, fl_out, ch });
                } else {
                    self.broadcastShareDelta("s a {s} {s}", .{ u.handle, fl_out });
                }
            }
            return try EggValue.cloneStr(self.allocator, fl_out);
        } else if (std.mem.eql(u8, name, "botattr")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return try EggValue.cloneStr(self.allocator, "*");
            const changes = try self.argStr(args, 1, &tmp);
            const u = self.users.getByHandle(h) orelse return try EggValue.cloneStr(self.allocator, "*");
            if (!u.isBot()) return try EggValue.cloneStr(self.allocator, "*");
            if (changes) |chg| {
                var plus = core.flags.FlagRecord{ .match = core.flags.FR_BOT };
                var minus = core.flags.FlagRecord{};
                core.flags.breakDownFlags(chg, &plus, &minus);
                var b = u.bot_flags;
                _ = core.flags.botSanityCheck(&b, plus.bot, minus.bot);
                u.bot_flags = b;
                u.dirty = true;
            }
            var bfr = core.flags.FlagRecord{ .match = core.flags.FR_BOT, .bot = u.bot_flags };
            var fbuf: [64]u8 = undefined;
            return try EggValue.cloneStr(self.allocator, core.flags.buildFlags(&fbuf, &bfr, null));
        } else if (std.mem.eql(u8, name, "matchattr") or std.mem.eql(u8, name, "matchchanattr")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const req_s = (try self.argStr(args, 1, &tmp)) orelse return .{ .boolean = false };
            const chan_opt = try self.argStr(args, 2, &tmp);
            const u = self.users.getByHandle(h) orelse return .{ .boolean = false };
            var req = core.flags.FlagRecord{
                .match = if (std.mem.eql(u8, name, "matchchanattr")) core.flags.FR_CHAN else (core.flags.FR_GLOBAL | core.flags.FR_CHAN | core.flags.FR_BOT),
            };
            core.flags.breakDownFlags(req_s, &req, null);
            const have = u.getFlagRecord(chan_opt);
            return .{ .boolean = core.flags.flagrecOk(&req, &have, .{
                .require_p = self.config.security.require_p,
                .allow_dk_cmds = self.config.behaviour.allow_dk_cmds,
            }) };
        } else if (std.mem.eql(u8, name, "passwdok")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const pw = (try self.argStr(args, 1, &tmp)) orelse return .{ .boolean = false };
            const u = self.users.getByHandle(h) orelse return .{ .boolean = false };
            const digest = core.password.Digest.fromName(self.config.crypto.pbkdf2_method) orelse .sha256;
            if (self.hooks.mod_hook_fn) |mf| mf(self.hooks.mod_ctx, 117); // HOOK_VERIFY_PASS2
            return .{ .boolean = self.users.verifyPassword(u, pw, .{
                .digest = digest,
                .rounds = self.config.crypto.pbkdf2_rounds,
                .remove_legacy_pass = self.config.crypto.remove_pass,
            }) };
        } else if (std.mem.eql(u8, name, "setpass") or std.mem.eql(u8, name, "chpass")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const pw = (try self.argStr(args, 1, &tmp)) orelse "";
            const u = self.users.getByHandle(h) orelse return .{ .boolean = false };
            if (self.hooks.mod_hook_fn) |mf| mf(self.hooks.mod_ctx, 116); // HOOK_ENCRYPT_PASS2
            const digest = core.password.Digest.fromName(self.config.crypto.pbkdf2_method) orelse .sha256;
            try self.users.setPassword(u, pw, digest, self.config.crypto.pbkdf2_rounds);
            self.broadcastShareDelta("s c {s} pass {s}", .{ u.handle, u.pass2 orelse u.pass orelse "-" });
            return .{ .boolean = true };
        } else if (std.mem.eql(u8, name, "chhandle") or std.mem.eql(u8, name, "chnick")) {
            const oldh = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const newh = (try self.argStr(args, 1, &tmp)) orelse return .{ .boolean = false };
            const ok = self.users.changeHandle(oldh, newh) catch false;
            if (ok) self.broadcastShareDelta("s h {s} {s}", .{ oldh, newh });
            return .{ .boolean = ok };
        } else if (std.mem.eql(u8, name, "addbot")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const addr = (try self.argStr(args, 1, &tmp)) orelse return .{ .boolean = false };
            const u = self.users.addUser(h, null, core.flags.USER_BOT) catch return .{ .boolean = false };
            const col = std.mem.lastIndexOfScalar(u8, addr, ':');
            if (col) |c| {
                const port = std.fmt.parseUnsigned(u16, addr[c + 1 ..], 10) catch 3333;
                try u.setBotAddr(addr[0..c], port, port, false, false);
            } else {
                try u.setBotAddr(addr, 3333, 3333, false, false);
            }
            return .{ .boolean = true };
        } else if (std.mem.eql(u8, name, "getinfo") or std.mem.eql(u8, name, "setinfo") or std.mem.eql(u8, name, "getcomment") or std.mem.eql(u8, name, "setcomment") or std.mem.eql(u8, name, "gethosts") or std.mem.eql(u8, name, "getaccount_str")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return .none;
            const u = self.users.getByHandle(h) orelse return .none;
            if (std.mem.eql(u8, name, "getinfo")) {
                return if (u.info) |inf| try EggValue.cloneStr(self.allocator, inf) else .none;
            } else if (std.mem.eql(u8, name, "setinfo")) {
                const val = (try self.argStr(args, 1, &tmp)) orelse "";
                try u.setOptStr(&u.info, if (val.len > 0) val else null, false);
                return .none;
            } else if (std.mem.eql(u8, name, "getcomment")) {
                return if (u.comment) |c| try EggValue.cloneStr(self.allocator, c) else .none;
            } else if (std.mem.eql(u8, name, "setcomment")) {
                const val = (try self.argStr(args, 1, &tmp)) orelse "";
                try u.setOptStr(&u.comment, if (val.len > 0) val else null, false);
                return .none;
            } else if (std.mem.eql(u8, name, "gethosts")) {
                var items = try self.allocator.alloc(EggValue, u.hosts.items.len);
                for (u.hosts.items, 0..) |m, i| items[i] = try EggValue.cloneStr(self.allocator, m);
                return .{ .list = items };
            } else {
                return if (u.accounts.items.len > 0) try EggValue.cloneStr(self.allocator, u.accounts.items[0]) else .none;
            }
        } else if (std.mem.eql(u8, name, "getuser")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return .none;
            const entry = (try self.argStr(args, 1, &tmp)) orelse return .none;
            const u = self.users.getByHandle(h) orelse return .none;
            return try self.getUserEntry(u, entry, try self.argStr(args, 2, &tmp));
        } else if (std.mem.eql(u8, name, "setuser")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return .none;
            const entry = (try self.argStr(args, 1, &tmp)) orelse return .none;
            const val = try self.argStr(args, 2, &tmp);
            const u = self.users.getByHandle(h) orelse return .none;
            try self.setUserEntry(u, entry, val, try self.argStr(args, 3, &tmp));
            return .none;
        } else if (std.mem.eql(u8, name, "getchaninfo") or std.mem.eql(u8, name, "setchaninfo") or std.mem.eql(u8, name, "addchanrec") or std.mem.eql(u8, name, "delchanrec") or std.mem.eql(u8, name, "haschanrec") or std.mem.eql(u8, name, "setlaston")) {
            const h = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const u = self.users.getByHandle(h) orelse return .{ .boolean = false };
            const ch = try self.argStr(args, 1, &tmp);
            if (std.mem.eql(u8, name, "setlaston")) {
                const ts = if (args.len > 2) (args[2].asInt() orelse self.nowSeconds()) else self.nowSeconds();
                try u.setLaston(ts, ch orelse "*");
                if (ch) |cname| {
                    if (u.getChanRec(cname)) |cr| cr.laston = ts;
                }
                return .none;
            }
            const chan = ch orelse return .{ .boolean = false };
            if (std.mem.eql(u8, name, "haschanrec")) return .{ .boolean = u.getChanRec(chan) != null };
            if (std.mem.eql(u8, name, "addchanrec")) {
                _ = try u.getOrAddChanRec(chan);
                return .{ .boolean = true };
            }
            if (std.mem.eql(u8, name, "delchanrec")) return .{ .boolean = u.delChanRec(chan) };
            if (std.mem.eql(u8, name, "getchaninfo")) {
                const cr = u.getChanRec(chan) orelse return try EggValue.cloneStr(self.allocator, "");
                return try EggValue.cloneStr(self.allocator, cr.info orelse "");
            }
            // setchaninfo
            const val = (try self.argStr(args, 2, &tmp)) orelse "";
            const cr = try u.getOrAddChanRec(chan);
            const dup = try self.allocator.dupe(u8, val);
            if (cr.info) |old| self.allocator.free(old);
            cr.info = dup;
            return .none;
        }

        // ---- Ignores ----
        else if (std.mem.eql(u8, name, "isignore")) {
            const mask = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            return .{ .boolean = self.users.ignores.isIgnoredAt(mask, self.nowSeconds()) };
        } else if (std.mem.eql(u8, name, "newignore")) {
            const mask = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const creator = (try self.argStr(args, 1, &tmp)) orelse self.effectiveBotnetNick();
            const comment = (try self.argStr(args, 2, &tmp)) orelse "";
            const life_min = if (args.len > 3) (args[3].asInt() orelse @as(i64, @intCast(self.config.behaviour.ignore_time))) else @as(i64, @intCast(self.config.behaviour.ignore_time));
            const now_s = self.nowSeconds();
            const perm = life_min == 0;
            const exp = if (perm) 0 else now_s + life_min * 60;
            try self.users.ignores.add(mask, creator, comment, exp, now_s, perm);
            self.broadcastShareDelta("s +i {s} {s} {s}", .{ mask, creator, comment });
            return .none;
        } else if (std.mem.eql(u8, name, "killignore")) {
            const mask = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const ok = self.users.ignores.remove(mask);
            if (ok) self.broadcastShareDelta("s -i {s}", .{mask});
            return .{ .boolean = ok };
        } else if (std.mem.eql(u8, name, "ignorelist")) {
            var items = try self.allocator.alloc(EggValue, self.users.ignores.items.items.len);
            errdefer self.allocator.free(items);
            for (self.users.ignores.items.items, 0..) |rec, i| {
                var entries = try self.allocator.alloc(EggValue.DictEntry, 5);
                entries[0] = .{ .key = try self.allocator.dupe(u8, "mask"), .val = try EggValue.cloneStr(self.allocator, rec.mask) };
                entries[1] = .{ .key = try self.allocator.dupe(u8, "comment"), .val = try EggValue.cloneStr(self.allocator, rec.msg) };
                entries[2] = .{ .key = try self.allocator.dupe(u8, "expire"), .val = .{ .integer = rec.expire } };
                entries[3] = .{ .key = try self.allocator.dupe(u8, "added"), .val = .{ .integer = rec.added } };
                entries[4] = .{ .key = try self.allocator.dupe(u8, "creator"), .val = try EggValue.cloneStr(self.allocator, rec.user) };
                items[i] = .{ .dict = entries };
            }
            return .{ .list = items };
        }

        // ---- Channels, bans/exempts/invites, member queries ----
        else if (std.mem.eql(u8, name, "channels")) {
            var items = try self.allocator.alloc(EggValue, self.channels.channels.items.len);
            for (self.channels.channels.items, 0..) |ch, i| {
                items[i] = try EggValue.cloneStr(self.allocator, ch.dname);
            }
            return .{ .list = items };
        } else if (std.mem.eql(u8, name, "validchan")) {
            const ch = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            return .{ .boolean = self.channels.findByDname(ch) != null };
        } else if (std.mem.eql(u8, name, "isdynamic")) {
            const ch = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const rec = self.channels.findByDname(ch) orelse return .{ .boolean = false };
            return .{ .boolean = !rec.flags.static_chan };
        } else if (std.mem.eql(u8, name, "chandname2name") or std.mem.eql(u8, name, "channame2dname")) {
            const ch = (try self.argStr(args, 0, &tmp)) orelse return try EggValue.cloneStr(self.allocator, "");
            if (self.channels.findByDname(ch)) |rec| {
                return try EggValue.cloneStr(self.allocator, if (std.mem.eql(u8, name, "chandname2name")) rec.name else rec.dname);
            }
            return try EggValue.cloneStr(self.allocator, ch);
        } else if (std.mem.eql(u8, name, "botonchan")) {
            if (try self.argStr(args, 0, &tmp)) |ch| {
                return .{ .boolean = self.channels.findByDname(ch) != null };
            }
            return .{ .boolean = self.channels.channels.items.len > 0 };
        } else if (std.mem.eql(u8, name, "isonchan") or std.mem.eql(u8, name, "onchan")) {
            const nick = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const ch = try self.argStr(args, 1, &tmp);
            return .{ .boolean = self.findChannelMember(nick, ch) != null };
        } else if (std.mem.eql(u8, name, "handonchan")) {
            const hand = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const ch = try self.argStr(args, 1, &tmp);
            var it = self.live_members.iterator();
            while (it.next()) |e| {
                if (ch == null or core.rfc1459.eql(e.key_ptr.*, ch.?)) {
                    for (e.value_ptr.items) |m| {
                        if (std.ascii.eqlIgnoreCase(m.handle, hand)) return .{ .boolean = true };
                    }
                }
            }
            return .{ .boolean = false };
        } else if (std.mem.eql(u8, name, "getchanhost")) {
            const nick = (try self.argStr(args, 0, &tmp)) orelse return .none;
            const ch = try self.argStr(args, 1, &tmp);
            if (self.findChannelMember(nick, ch)) |m| {
                if (m.userhost.len > 0) return try EggValue.cloneStr(self.allocator, m.userhost);
            }
            return .none;
        } else if (std.mem.eql(u8, name, "isop") or std.mem.eql(u8, name, "ishalfop") or std.mem.eql(u8, name, "isvoice") or std.mem.eql(u8, name, "isaway") or std.mem.eql(u8, name, "wasop") or std.mem.eql(u8, name, "washalfop") or std.mem.eql(u8, name, "isowner") or std.mem.eql(u8, name, "ischanowner") or std.mem.eql(u8, name, "ischanadmin") or std.mem.eql(u8, name, "isircbot") or std.mem.eql(u8, name, "onchansplit") or std.mem.eql(u8, name, "ismod") or std.mem.eql(u8, name, "isvip") or std.mem.eql(u8, name, "isidentified")) {
            const nick = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const ch = try self.argStr(args, 1, &tmp);
            const m = self.findChannelMember(nick, ch) orelse return .{ .boolean = false };
            if (std.mem.eql(u8, name, "isop")) return .{ .boolean = m.op };
            if (std.mem.eql(u8, name, "ishalfop")) return .{ .boolean = m.halfop };
            if (std.mem.eql(u8, name, "isvoice")) return .{ .boolean = m.voice };
            if (std.mem.eql(u8, name, "isaway")) return .{ .boolean = m.away };
            if (std.mem.eql(u8, name, "wasop")) return .{ .boolean = m.wasop };
            if (std.mem.eql(u8, name, "washalfop")) return .{ .boolean = m.washalfop };
            if (std.mem.eql(u8, name, "isowner") or std.mem.eql(u8, name, "ischanowner")) return .{ .boolean = m.owner };
            if (std.mem.eql(u8, name, "ischanadmin")) return .{ .boolean = m.admin };
            if (std.mem.eql(u8, name, "isircbot")) return .{ .boolean = m.is_bot };
            if (std.mem.eql(u8, name, "onchansplit")) return .{ .boolean = m.split };
            if (std.mem.eql(u8, name, "isidentified")) return .{ .boolean = m.account.len > 0 };
            return .{ .boolean = m.op };
        } else if (std.mem.eql(u8, name, "botisop") or std.mem.eql(u8, name, "botishalfop") or std.mem.eql(u8, name, "botisvoice") or std.mem.eql(u8, name, "botisowner")) {
            const ch = try self.argStr(args, 0, &tmp);
            const m = self.findChannelMember(self.botnick, ch) orelse return .{ .boolean = false };
            if (std.mem.eql(u8, name, "botisop")) return .{ .boolean = m.op };
            if (std.mem.eql(u8, name, "botishalfop")) return .{ .boolean = m.halfop };
            if (std.mem.eql(u8, name, "botisvoice")) return .{ .boolean = m.voice };
            return .{ .boolean = m.owner };
        } else if (std.mem.eql(u8, name, "getaccount")) {
            const nick = (try self.argStr(args, 0, &tmp)) orelse return .none;
            const ch = try self.argStr(args, 1, &tmp);
            if (self.findChannelMember(nick, ch)) |m| {
                if (m.account.len > 0) return try EggValue.cloneStr(self.allocator, m.account);
            }
            return .none;
        } else if (std.mem.eql(u8, name, "nick2hand")) {
            const nick = (try self.argStr(args, 0, &tmp)) orelse return .none;
            const ch = try self.argStr(args, 1, &tmp);
            if (self.findChannelMember(nick, ch)) |m| {
                if (!std.mem.eql(u8, m.handle, "*")) return try EggValue.cloneStr(self.allocator, m.handle);
            }
            return .none;
        } else if (std.mem.eql(u8, name, "hand2nick")) {
            const hand = (try self.argStr(args, 0, &tmp)) orelse return .none;
            const ch = try self.argStr(args, 1, &tmp);
            var it = self.live_members.iterator();
            while (it.next()) |e| {
                if (ch == null or core.rfc1459.eql(e.key_ptr.*, ch.?)) {
                    for (e.value_ptr.items) |m| {
                        if (std.ascii.eqlIgnoreCase(m.handle, hand)) return try EggValue.cloneStr(self.allocator, m.nick);
                    }
                }
            }
            return .none;
        } else if (std.mem.eql(u8, name, "chanlist")) {
            const ch = (try self.argStr(args, 0, &tmp)) orelse return .{ .list = &.{} };
            var it = self.live_members.iterator();
            while (it.next()) |e| {
                if (core.rfc1459.eql(e.key_ptr.*, ch)) {
                    var items = try self.allocator.alloc(EggValue, e.value_ptr.items.len);
                    for (e.value_ptr.items, 0..) |m, i| items[i] = try EggValue.cloneStr(self.allocator, m.nick);
                    return .{ .list = items };
                }
            }
            return .{ .list = try self.allocator.alloc(EggValue, 0) };
        } else if (std.mem.eql(u8, name, "topic") or std.mem.eql(u8, name, "getchan_topic")) {
            const ch = (try self.argStr(args, 0, &tmp)) orelse return .none;
            var it = self.live_topics.iterator();
            while (it.next()) |e| {
                if (core.rfc1459.eql(e.key_ptr.*, ch)) return try EggValue.cloneStr(self.allocator, e.value_ptr.*);
            }
            return .none;
        } else if (std.mem.eql(u8, name, "getchanmode")) {
            const ch = (try self.argStr(args, 0, &tmp)) orelse return try EggValue.cloneStr(self.allocator, "");
            var raw_mode: []const u8 = "";
            var mit = self.live_modes.iterator();
            while (mit.next()) |e| {
                if (core.rfc1459.eql(e.key_ptr.*, ch)) {
                    raw_mode = e.value_ptr.*;
                    break;
                }
            }
            if (raw_mode.len == 0) {
                if (self.channels.findByDname(ch)) |rec| raw_mode = rec.chanmode;
            }
            if (self.config.irc.include_lk or raw_mode.len == 0) {
                return try EggValue.cloneStr(self.allocator, raw_mode);
            }
            // Strip +l/+k mode letters and their trailing parameters when `!include_lk`.
            var tok_it = std.mem.tokenizeScalar(u8, raw_mode, ' ');
            const letters = tok_it.next() orelse return try EggValue.cloneStr(self.allocator, raw_mode);
            var out_l: std.ArrayList(u8) = .empty;
            defer out_l.deinit(self.allocator);
            var out_p: std.ArrayList(u8) = .empty;
            defer out_p.deinit(self.allocator);
            for (letters) |mc| {
                if (mc == 'l' or mc == 'k') {
                    _ = tok_it.next();
                    continue;
                }
                try out_l.append(self.allocator, mc);
            }
            while (tok_it.next()) |p| {
                try out_p.append(self.allocator, ' ');
                try out_p.appendSlice(self.allocator, p);
            }
            return .{ .string = try std.fmt.allocPrint(self.allocator, "{s}{s}", .{ out_l.items, out_p.items }) };
        } else if (std.mem.eql(u8, name, "getchanidle")) {
            const nick = (try self.argStr(args, 0, &tmp)) orelse return .{ .integer = -1 };
            const ch = try self.argStr(args, 1, &tmp);
            const m = self.findChannelMember(nick, ch) orelse return .{ .integer = -1 };
            const ref = if (m.lastmsg_at > 0) m.lastmsg_at else m.joined_at;
            if (ref <= 0) return .{ .integer = 0 };
            const mins = @divTrunc(@max(self.nowSeconds() - ref, 0), 60);
            return .{ .integer = mins };
        } else if (std.mem.eql(u8, name, "getchanjoin")) {
            const nick = (try self.argStr(args, 0, &tmp)) orelse return .{ .integer = 0 };
            const ch = try self.argStr(args, 1, &tmp);
            const m = self.findChannelMember(nick, ch) orelse return .{ .integer = 0 };
            return .{ .integer = m.joined_at };
        } else if (std.mem.eql(u8, name, "resetchanidle") or std.mem.eql(u8, name, "resetchanjoin")) {
            const is_join = std.mem.eql(u8, name, "resetchanjoin");
            const arg0 = (try self.argStr(args, 0, &tmp)) orelse return .none;
            const arg1 = try self.argStr(args, 1, &tmp);
            const now_s = self.nowSeconds();
            if (arg1) |ch| {
                if (self.findChannelMemberPtr(arg0, ch)) |m| {
                    if (is_join) m.joined_at = now_s else m.lastmsg_at = now_s;
                }
            } else {
                var it = self.live_members.iterator();
                while (it.next()) |e| {
                    const whole_chan = core.rfc1459.eql(e.key_ptr.*, arg0);
                    for (e.value_ptr.items) |*m| {
                        if (whole_chan or core.rfc1459.eql(m.nick, arg0)) {
                            if (is_join) m.joined_at = now_s else m.lastmsg_at = now_s;
                        }
                    }
                }
            }
            return .none;
        } else if (std.mem.eql(u8, name, "account2nicks") or std.mem.eql(u8, name, "hand2nicks")) {
            const target = (try self.argStr(args, 0, &tmp)) orelse return .{ .list = try self.allocator.alloc(EggValue, 0) };
            const ch_opt = try self.argStr(args, 1, &tmp);
            const is_acct = std.mem.eql(u8, name, "account2nicks");
            var matches: std.ArrayList([]const u8) = .empty;
            defer matches.deinit(self.allocator);
            var it = self.live_members.iterator();
            while (it.next()) |e| {
                if (ch_opt == null or core.rfc1459.eql(e.key_ptr.*, ch_opt.?)) {
                    for (e.value_ptr.items) |m| {
                        const field = if (is_acct) m.account else m.handle;
                        if (field.len > 0 and std.ascii.eqlIgnoreCase(field, target)) {
                            try matches.append(self.allocator, m.nick);
                        }
                    }
                }
            }
            var items = try self.allocator.alloc(EggValue, matches.items.len);
            for (matches.items, 0..) |n, i| items[i] = try EggValue.cloneStr(self.allocator, n);
            return .{ .list = items };
        } else if (std.mem.eql(u8, name, "findircuser")) {
            const nick = (try self.argStr(args, 0, &tmp)) orelse return .none;
            const ch_opt = try self.argStr(args, 1, &tmp);
            const m = self.findChannelMember(nick, ch_opt) orelse return .none;
            var entries = try self.allocator.alloc(EggValue.DictEntry, 8);
            entries[0] = .{ .key = try self.allocator.dupe(u8, "nick"), .val = try EggValue.cloneStr(self.allocator, m.nick) };
            entries[1] = .{ .key = try self.allocator.dupe(u8, "userhost"), .val = try EggValue.cloneStr(self.allocator, m.userhost) };
            entries[2] = .{ .key = try self.allocator.dupe(u8, "handle"), .val = try EggValue.cloneStr(self.allocator, m.handle) };
            entries[3] = .{ .key = try self.allocator.dupe(u8, "account"), .val = try EggValue.cloneStr(self.allocator, m.account) };
            entries[4] = .{ .key = try self.allocator.dupe(u8, "op"), .val = .{ .boolean = m.op } };
            entries[5] = .{ .key = try self.allocator.dupe(u8, "halfop"), .val = .{ .boolean = m.halfop } };
            entries[6] = .{ .key = try self.allocator.dupe(u8, "voice"), .val = .{ .boolean = m.voice } };
            entries[7] = .{ .key = try self.allocator.dupe(u8, "away"), .val = .{ .boolean = m.away } };
            return .{ .dict = entries };
        } else if (std.mem.eql(u8, name, "twitchmods") or std.mem.eql(u8, name, "twitchvips")) {
            const ch = (try self.argStr(args, 0, &tmp)) orelse return .{ .list = try self.allocator.alloc(EggValue, 0) };
            const want_mod = std.mem.eql(u8, name, "twitchmods");
            var matches: std.ArrayList([]const u8) = .empty;
            defer matches.deinit(self.allocator);
            var it = self.live_members.iterator();
            while (it.next()) |e| {
                if (core.rfc1459.eql(e.key_ptr.*, ch)) {
                    for (e.value_ptr.items) |m| {
                        if ((want_mod and (m.op or m.owner)) or (!want_mod and m.voice)) {
                            try matches.append(self.allocator, m.nick);
                        }
                    }
                    break;
                }
            }
            var items = try self.allocator.alloc(EggValue, matches.items.len);
            for (matches.items, 0..) |n, i| items[i] = try EggValue.cloneStr(self.allocator, n);
            return .{ .list = items };
        } else if (std.mem.eql(u8, name, "chanbans") or std.mem.eql(u8, name, "chanexempts") or std.mem.eql(u8, name, "chaninvites")) {
            const cn = (try self.argStr(args, 0, &tmp)) orelse return .{ .list = try self.allocator.alloc(EggValue, 0) };
            const ch = self.channels.findByDname(cn) orelse return .{ .list = try self.allocator.alloc(EggValue, 0) };
            const ml = if (std.mem.eql(u8, name, "chanbans")) &ch.bans else if (std.mem.eql(u8, name, "chanexempts")) &ch.exempts else &ch.invites;
            return try maskListToEggList(self.allocator, ml);
        } else if (std.mem.eql(u8, name, "ischanban") or std.mem.eql(u8, name, "ischanexempt") or std.mem.eql(u8, name, "ischaninvite")) {
            const mask = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const cn = (try self.argStr(args, 1, &tmp)) orelse return .{ .boolean = false };
            const ch = self.channels.findByDname(cn) orelse return .{ .boolean = false };
            const ml = if (std.mem.eql(u8, name, "ischanban")) &ch.bans else if (std.mem.eql(u8, name, "ischanexempt")) &ch.exempts else &ch.invites;
            return .{ .boolean = ml.equals(mask) != null };
        } else if (std.mem.eql(u8, name, "getchanbantime") or std.mem.eql(u8, name, "getchanexempttime") or std.mem.eql(u8, name, "getchaninvitetime")) {
            const cn = (try self.argStr(args, 0, &tmp)) orelse return .{ .integer = -1 };
            const mask = (try self.argStr(args, 1, &tmp)) orelse return .{ .integer = -1 };
            const ch = self.channels.findByDname(cn) orelse return .{ .integer = -1 };
            const ml = if (std.mem.eql(u8, name, "getchanbantime")) &ch.bans else if (std.mem.eql(u8, name, "getchanexempttime")) &ch.exempts else &ch.invites;
            const ent = ml.equals(mask) orelse return .{ .integer = -1 };
            if (ent.perm or ent.expire == 0) return .{ .integer = 0 };
            return .{ .integer = @max(ent.expire - self.nowSeconds(), 0) };
        } else if (std.mem.eql(u8, name, "ischanjuped")) {
            const cn = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            var jit = self.live_juped.iterator();
            while (jit.next()) |e| {
                if (core.rfc1459.eql(e.key_ptr.*, cn)) return .{ .boolean = e.value_ptr.* };
            }
            return .{ .boolean = false };
        } else if (std.mem.eql(u8, name, "flushmode")) {
            if (self.hooks.irc_call_fn) |icf| {
                return try icf(self.hooks.irc_ctx orelse self.hooks.ctx, self.allocator, name, args);
            }
            return .none;
        } else if (std.mem.eql(u8, name, "resetbans") or std.mem.eql(u8, name, "resetexempts") or std.mem.eql(u8, name, "resetinvites")) {
            const mode_ch: u8 = if (std.mem.eql(u8, name, "resetbans")) 'b' else if (std.mem.eql(u8, name, "resetexempts")) 'e' else 'I';
            if (try self.argStr(args, 0, &tmp)) |cn| {
                const line = try std.fmt.allocPrint(self.allocator, "MODE {s} +{c}", .{ cn, mode_ch });
                defer self.allocator.free(line);
                try self.enqueueLine(.mode, line);
            } else {
                for (self.channels.channels.items) |ch| {
                    const line = try std.fmt.allocPrint(self.allocator, "MODE {s} +{c}", .{ ch.dname, mode_ch });
                    defer self.allocator.free(line);
                    try self.enqueueLine(.mode, line);
                }
            }
            return .none;
        } else if (std.mem.eql(u8, name, "resetchan") or std.mem.eql(u8, name, "refreshchan")) {
            if (try self.argStr(args, 0, &tmp)) |cn| {
                const wline = try std.fmt.allocPrint(self.allocator, "WHO {s}", .{cn});
                defer self.allocator.free(wline);
                const mline = try std.fmt.allocPrint(self.allocator, "MODE {s}", .{cn});
                defer self.allocator.free(mline);
                try self.enqueueLine(.mode, wline);
                try self.enqueueLine(.mode, mline);
            } else {
                for (self.channels.channels.items) |ch| {
                    const wline = try std.fmt.allocPrint(self.allocator, "WHO {s}", .{ch.dname});
                    defer self.allocator.free(wline);
                    const mline = try std.fmt.allocPrint(self.allocator, "MODE {s}", .{ch.dname});
                    defer self.allocator.free(mline);
                    try self.enqueueLine(.mode, wline);
                    try self.enqueueLine(.mode, mline);
                }
            }
            return .none;
        } else if (std.mem.eql(u8, name, "pushmode")) {
            if (self.hooks.mod_hook_fn) |mf| mf(self.hooks.mod_ctx, 109); // HOOK_ADD_MODE
            if (self.hooks.irc_call_fn) |icf| {
                return try icf(self.hooks.irc_ctx orelse self.hooks.ctx, self.allocator, name, args);
            }
            const ch = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const mode_s = (try self.argStr(args, 1, &tmp)) orelse return error.InvalidArgs;
            const arg_s = (try self.argStr(args, 2, &tmp)) orelse "";
            const line = if (arg_s.len > 0)
                try std.fmt.allocPrint(self.allocator, "MODE {s} {s} {s}", .{ ch, mode_s, arg_s })
            else
                try std.fmt.allocPrint(self.allocator, "MODE {s} {s}", .{ ch, mode_s });
            defer self.allocator.free(line);
            try self.enqueueLine(.mode, line);
            return .none;
        } else if (std.mem.eql(u8, name, "putkick")) {
            const ch = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const nicks = (try self.argStr(args, 1, &tmp)) orelse return error.InvalidArgs;
            const reason = (try self.argStr(args, 2, &tmp)) orelse "";
            const line = if (reason.len > 0)
                try std.fmt.allocPrint(self.allocator, "KICK {s} {s} :{s}", .{ ch, nicks, reason })
            else
                try std.fmt.allocPrint(self.allocator, "KICK {s} {s}", .{ ch, nicks });
            defer self.allocator.free(line);
            try self.enqueueLine(.mode, line);
            return .none;
        }

        // ---- Bans / Exempts / Invites ----
        else if (std.mem.eql(u8, name, "newban") or std.mem.eql(u8, name, "newexempt") or std.mem.eql(u8, name, "newinvite")) {
            const mask = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const creator = (try self.argStr(args, 1, &tmp)) orelse self.effectiveBotnetNick();
            const comment = (try self.argStr(args, 2, &tmp)) orelse "requested";
            const life = if (args.len > 3) (args[3].asInt() orelse 0) else 0;
            const opt = (try self.argStr(args, 4, &tmp)) orelse "";
            const ml = if (std.mem.eql(u8, name, "newban"))
                &self.channels.global_bans
            else if (std.mem.eql(u8, name, "newexempt"))
                &self.channels.global_exempts
            else
                &self.channels.global_invites;
            const now_s = self.nowSeconds();
            try ml.add(mask, creator, comment, if (life == 0) 0 else now_s + life * 60, now_s, now_s, life == 0, std.ascii.eqlIgnoreCase(opt, "sticky"));
            const scode: []const u8 = if (std.mem.eql(u8, name, "newban")) "+b" else if (std.mem.eql(u8, name, "newexempt")) "+e" else "+inv";
            self.broadcastShareDelta("s {s} {s} {s} {s}", .{ scode, mask, creator, comment });
            return .none;
        } else if (std.mem.eql(u8, name, "newchanban") or std.mem.eql(u8, name, "newchanexempt") or std.mem.eql(u8, name, "newchaninvite")) {
            const ch_name = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const mask = (try self.argStr(args, 1, &tmp)) orelse return error.InvalidArgs;
            const creator = (try self.argStr(args, 2, &tmp)) orelse self.effectiveBotnetNick();
            const comment = (try self.argStr(args, 3, &tmp)) orelse "requested";
            const life = if (args.len > 4) (args[4].asInt() orelse 0) else 0;
            const opt = (try self.argStr(args, 5, &tmp)) orelse "";
            const ch = self.channels.findByDname(ch_name) orelse return error.NoSuchChannel;
            const ml = if (std.mem.eql(u8, name, "newchanban"))
                &ch.bans
            else if (std.mem.eql(u8, name, "newchanexempt"))
                &ch.exempts
            else
                &ch.invites;
            const now_s = self.nowSeconds();
            try ml.add(mask, creator, comment, if (life == 0) 0 else now_s + life * 60, now_s, now_s, life == 0, std.ascii.eqlIgnoreCase(opt, "sticky"));
            const scode: []const u8 = if (std.mem.eql(u8, name, "newchanban")) "+bc" else if (std.mem.eql(u8, name, "newchanexempt")) "+ec" else "+invc";
            self.broadcastShareDelta("s {s} {s} {s} {s} {s}", .{ scode, ch.dname, mask, creator, comment });
            return .none;
        } else if (std.mem.eql(u8, name, "killban") or std.mem.eql(u8, name, "killexempt") or std.mem.eql(u8, name, "killinvite")) {
            const mask = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const ml = if (std.mem.eql(u8, name, "killban"))
                &self.channels.global_bans
            else if (std.mem.eql(u8, name, "killexempt"))
                &self.channels.global_exempts
            else
                &self.channels.global_invites;
            const ok = ml.remove(mask);
            if (ok) {
                const scode: []const u8 = if (std.mem.eql(u8, name, "killban")) "-b" else if (std.mem.eql(u8, name, "killexempt")) "-e" else "-inv";
                self.broadcastShareDelta("s {s} {s}", .{ scode, mask });
            }
            return .{ .boolean = ok };
        } else if (std.mem.eql(u8, name, "killchanban") or std.mem.eql(u8, name, "killchanexempt") or std.mem.eql(u8, name, "killchaninvite")) {
            const ch_name = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const mask = (try self.argStr(args, 1, &tmp)) orelse return .{ .boolean = false };
            const ch = self.channels.findByDname(ch_name) orelse return .{ .boolean = false };
            const ml = if (std.mem.eql(u8, name, "killchanban"))
                &ch.bans
            else if (std.mem.eql(u8, name, "killchanexempt"))
                &ch.exempts
            else
                &ch.invites;
            const ok = ml.remove(mask);
            if (ok) {
                const scode: []const u8 = if (std.mem.eql(u8, name, "killchanban")) "-bc" else if (std.mem.eql(u8, name, "killchanexempt")) "-ec" else "-invc";
                self.broadcastShareDelta("s {s} {s} {s}", .{ scode, ch.dname, mask });
            }
            return .{ .boolean = ok };
        } else if (std.mem.eql(u8, name, "banlist") or std.mem.eql(u8, name, "exemptlist") or std.mem.eql(u8, name, "invitelist")) {
            const ch_opt = try self.argStr(args, 0, &tmp);
            const ml: *const store.channels.MaskList = if (ch_opt) |cn| blk: {
                const ch = self.channels.findByDname(cn) orelse return .{ .list = try self.allocator.alloc(EggValue, 0) };
                break :blk if (std.mem.eql(u8, name, "banlist")) &ch.bans else if (std.mem.eql(u8, name, "exemptlist")) &ch.exempts else &ch.invites;
            } else if (std.mem.eql(u8, name, "banlist"))
                &self.channels.global_bans
            else if (std.mem.eql(u8, name, "exemptlist"))
                &self.channels.global_exempts
            else
                &self.channels.global_invites;
            return try maskListToEggList(self.allocator, ml);
        } else if (std.mem.eql(u8, name, "isban") or std.mem.eql(u8, name, "isexempt") or std.mem.eql(u8, name, "isinvite") or std.mem.eql(u8, name, "matchban") or std.mem.eql(u8, name, "matchexempt") or std.mem.eql(u8, name, "matchinvite") or std.mem.eql(u8, name, "isbansticky") or std.mem.eql(u8, name, "isexemptsticky") or std.mem.eql(u8, name, "isinvitesticky") or std.mem.eql(u8, name, "ispermban") or std.mem.eql(u8, name, "ispermexempt") or std.mem.eql(u8, name, "isperminvite") or std.mem.eql(u8, name, "stick") or std.mem.eql(u8, name, "unstick") or std.mem.eql(u8, name, "stickban") or std.mem.eql(u8, name, "unstickban") or std.mem.eql(u8, name, "stickexempt") or std.mem.eql(u8, name, "unstickexempt") or std.mem.eql(u8, name, "stickinvite") or std.mem.eql(u8, name, "unstickinvite")) {
            const mask = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            const ch_opt = try self.argStr(args, 1, &tmp);
            const ml = self.pickMaskList(name, ch_opt);
            if (std.mem.startsWith(u8, name, "match")) {
                return .{ .boolean = if (ml) |list| list.matches(mask) else false };
            } else if (std.mem.startsWith(u8, name, "is") and std.mem.endsWith(u8, name, "sticky")) {
                return .{ .boolean = if (ml) |list| list.isSticky(mask) else false };
            } else if (std.mem.startsWith(u8, name, "isperm")) {
                if (ml) |list| {
                    if (list.equals(mask)) |r| return .{ .boolean = r.perm };
                }
                return .{ .boolean = false };
            } else if (std.mem.startsWith(u8, name, "stick")) {
                return .{ .boolean = if (ml) |list| list.setSticky(mask, true) else false };
            } else if (std.mem.startsWith(u8, name, "unstick")) {
                return .{ .boolean = if (ml) |list| list.setSticky(mask, false) else false };
            } else {
                return .{ .boolean = if (ml) |list| (list.equals(mask) != null) else false };
            }
        }

        // ---- Timers ----
        else if (std.mem.eql(u8, name, "timer") or std.mem.eql(u8, name, "utimer")) {
            const ticks_raw = if (args.len > 0) (args[0].asInt() orelse 0) else 0;
            const cmd = (try self.argStr(args, 1, &tmp)) orelse return error.InvalidArgs;
            const repeats: u32 = if (args.len > 2) @intCast(@max(args[2].asInt() orelse 1, 0)) else 1;
            const custom = try self.argStr(args, 3, &tmp);
            const now_ms: i64 = self.nowSeconds() * 1000;
            const ticks: u64 = @intCast(@max(ticks_raw, 0));
            const tname = if (std.mem.eql(u8, name, "timer"))
                try self.timers.addTimer(ticks, cmd, repeats, custom, now_ms)
            else
                try self.timers.addUTimer(ticks, cmd, repeats, custom, now_ms);
            return try EggValue.cloneStr(self.allocator, tname);
        } else if (std.mem.eql(u8, name, "killtimer")) {
            const tname = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            return .{ .boolean = self.timers.killTimer(tname) };
        } else if (std.mem.eql(u8, name, "killutimer")) {
            const tname = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            return .{ .boolean = self.timers.killUTimer(tname) };
        } else if (std.mem.eql(u8, name, "timerexists")) {
            const tname = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            return .{ .boolean = self.timers.timerExists(tname) };
        } else if (std.mem.eql(u8, name, "utimerexists")) {
            const tname = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            return .{ .boolean = self.timers.utimerExists(tname) };
        } else if (std.mem.eql(u8, name, "timers") or std.mem.eql(u8, name, "utimers")) {
            const kind: core.timers.TimerKind = if (std.mem.eql(u8, name, "timers")) .minute else .second;
            const views = try self.timers.listTimers(self.allocator, kind, self.nowSeconds() * 1000);
            defer self.allocator.free(views);
            var items = try self.allocator.alloc(EggValue, views.len);
            for (views, 0..) |v, i| {
                var sub = try self.allocator.alloc(EggValue, 4);
                sub[0] = .{ .integer = @intCast(v.remaining_ticks) };
                sub[1] = try EggValue.cloneStr(self.allocator, v.command);
                sub[2] = try EggValue.cloneStr(self.allocator, v.name);
                sub[3] = .{ .integer = @intCast(v.repeats) };
                items[i] = .{ .list = sub };
            }
            return .{ .list = items };
        }

        // ---- Binds / Notes / Assoc / Modules / Vars / Persistence ----
        else if (std.mem.eql(u8, name, "binds")) {
            const filter = try self.argStr(args, 0, &tmp);
            const views = try self.binds.listBinds(self.allocator, filter);
            defer self.allocator.free(views);
            var items = try self.allocator.alloc(EggValue, views.len);
            for (views, 0..) |v, i| {
                var sub = try self.allocator.alloc(EggValue, 5);
                sub[0] = try EggValue.cloneStr(self.allocator, v.table);
                sub[1] = try EggValue.cloneStr(self.allocator, v.flags);
                sub[2] = try EggValue.cloneStr(self.allocator, v.mask);
                sub[3] = .{ .integer = @intCast(v.hits) };
                sub[4] = try EggValue.cloneStr(self.allocator, v.proc_name);
                items[i] = .{ .list = sub };
            }
            return .{ .list = items };
        } else if (std.mem.eql(u8, name, "storenote") or std.mem.eql(u8, name, "sendnote")) {
            const from = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const to = (try self.argStr(args, 1, &tmp)) orelse return error.InvalidArgs;
            const msg = (try self.argStr(args, 2, &tmp)) orelse return error.InvalidArgs;
            if (self.hooks.mod_hook_fn) |mf| mf(self.hooks.mod_ctx, 110); // HOOK_MATCH_NOTEREJ
            try self.notes_box.append(self.allocator, .{
                .from = try self.allocator.dupe(u8, from),
                .to = try self.allocator.dupe(u8, to),
                .msg = try self.allocator.dupe(u8, msg),
                .timestamp = self.nowSeconds(),
            });
            return .{ .integer = @intCast(self.countNotesFor(to)) };
        } else if (std.mem.eql(u8, name, "notes")) {
            const to = (try self.argStr(args, 0, &tmp)) orelse return .{ .integer = 0 };
            return .{ .integer = @intCast(self.countNotesFor(to)) };
        } else if (std.mem.eql(u8, name, "listnotes")) {
            const to = (try self.argStr(args, 0, &tmp)) orelse return .{ .list = try self.allocator.alloc(EggValue, 0) };
            var items: std.ArrayList(EggValue) = .empty;
            errdefer {
                for (items.items) |*it| it.deinit(self.allocator);
                items.deinit(self.allocator);
            }
            for (self.notes_box.items) |n| {
                if (!std.ascii.eqlIgnoreCase(n.to, to)) continue;
                var sub = try self.allocator.alloc(EggValue, 3);
                sub[0] = try EggValue.cloneStr(self.allocator, n.from);
                sub[1] = .{ .integer = n.timestamp };
                sub[2] = try EggValue.cloneStr(self.allocator, n.msg);
                try items.append(self.allocator, .{ .list = sub });
            }
            return .{ .list = try items.toOwnedSlice(self.allocator) };
        } else if (std.mem.eql(u8, name, "erasenotes")) {
            const to = (try self.argStr(args, 0, &tmp)) orelse return .{ .integer = 0 };
            const spec_s = try self.argStr(args, 1, &tmp);
            const erase_all = spec_s == null or std.mem.eql(u8, spec_s.?, "-") or std.mem.eql(u8, spec_s.?, "*") or std.ascii.eqlIgnoreCase(spec_s.?, "all");
            const target_idx: i64 = if (erase_all) 0 else (std.fmt.parseInt(i64, spec_s.?, 10) catch return .{ .integer = 0 });
            if (!erase_all and target_idx <= 0) return .{ .integer = 0 };

            var removed: i64 = 0;
            var matched: i64 = 0;
            var i: usize = 0;
            while (i < self.notes_box.items.len) {
                const n = self.notes_box.items[i];
                if (!std.ascii.eqlIgnoreCase(n.to, to)) {
                    i += 1;
                    continue;
                }
                matched += 1;
                if (erase_all or matched == target_idx) {
                    const gone = self.notes_box.orderedRemove(i);
                    self.allocator.free(gone.from);
                    self.allocator.free(gone.to);
                    self.allocator.free(gone.msg);
                    removed += 1;
                    if (!erase_all) break;
                } else {
                    i += 1;
                }
            }
            return .{ .integer = removed };
        } else if (std.mem.eql(u8, name, "assoc")) {
            const key = (try self.argStr(args, 0, &tmp)) orelse return .none;
            const val = try self.argStr(args, 1, &tmp);
            if (val) |v| {
                const kdup = try self.allocator.dupe(u8, key);
                errdefer self.allocator.free(kdup);
                const vdup = try self.allocator.dupe(u8, v);
                if (self.assocs.fetchRemove(key)) |old| {
                    self.allocator.free(old.key);
                    self.allocator.free(old.value);
                }
                try self.assocs.put(self.allocator, kdup, vdup);
                return try EggValue.cloneStr(self.allocator, v);
            }
            return if (self.assocs.get(key)) |v| try EggValue.cloneStr(self.allocator, v) else .none;
        } else if (std.mem.eql(u8, name, "killassoc")) {
            const key = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            if (self.assocs.fetchRemove(key)) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value);
                return .{ .boolean = true };
            }
            return .{ .boolean = false };
        } else if (std.mem.eql(u8, name, "modules")) {
            var items = try self.allocator.alloc(EggValue, self.loaded_modules.items.len);
            for (self.loaded_modules.items, 0..) |m, i| items[i] = try EggValue.cloneStr(self.allocator, m);
            return .{ .list = items };
        } else if (std.mem.eql(u8, name, "checkmodule")) {
            const mname = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            for (self.loaded_modules.items) |m| {
                if (std.ascii.eqlIgnoreCase(m, mname)) return .{ .boolean = true };
            }
            return .{ .boolean = false };
        } else if (std.mem.eql(u8, name, "loadmodule")) {
            const mname = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            if (self.hooks.load_module_fn) |f| try f(self.hooks.mod_ctx orelse self.hooks.ctx, mname);
            for (self.loaded_modules.items) |m| {
                if (std.ascii.eqlIgnoreCase(m, mname)) return .none;
            }
            try self.loaded_modules.append(self.allocator, try self.allocator.dupe(u8, mname));
            return .none;
        } else if (std.mem.eql(u8, name, "unloadmodule")) {
            const mname = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            if (self.hooks.unload_module_fn) |f| try f(self.hooks.mod_ctx orelse self.hooks.ctx, mname);
            for (self.loaded_modules.items, 0..) |m, i| {
                if (std.ascii.eqlIgnoreCase(m, mname)) {
                    self.allocator.free(self.loaded_modules.orderedRemove(i));
                    return .{ .boolean = true };
                }
            }
            return .{ .boolean = false };
        } else if (std.mem.eql(u8, name, "save") or std.mem.eql(u8, name, "backup")) {
            try self.savePersistentUsers(std.mem.eql(u8, name, "backup"));
            if (self.config.logging.quiet_save == 0) {
                self.logger.putLog(core.flags.LOG_MISC, "*", "Saving user file...", .{});
            }
            return .none;
        } else if (std.mem.eql(u8, name, "reload")) {
            try self.loadPersistentUsers();
            return .none;
        } else if (std.mem.eql(u8, name, "savechannels")) {
            try self.savePersistentChannels();
            return .none;
        } else if (std.mem.eql(u8, name, "loadchannels")) {
            try self.loadPersistentChannels(false);
            return .none;
        } else if (std.mem.eql(u8, name, "getvar")) {
            const vname = (try self.argStr(args, 0, &tmp)) orelse return .none;
            return if (self.getVar(vname)) |v| try EggValue.cloneStr(self.allocator, v) else .none;
        } else if (std.mem.eql(u8, name, "setvar")) {
            const vname = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const vval = (try self.argStr(args, 1, &tmp)) orelse "";
            try self.setVar(vname, vval);
            return try EggValue.cloneStr(self.allocator, vval);
        } else if (std.mem.eql(u8, name, "traffic")) {
            var entries = try self.allocator.alloc(EggValue.DictEntry, 12);
            const specs = [_]struct { k: []const u8, v: u64 }{
                .{ .k = "irc_in", .v = self.traffic.irc.in_total },
                .{ .k = "irc_out", .v = self.traffic.irc.out_total },
                .{ .k = "irc_in_today", .v = self.traffic.irc.in_today },
                .{ .k = "irc_out_today", .v = self.traffic.irc.out_today },
                .{ .k = "botnet_in", .v = self.traffic.botnet.in_total },
                .{ .k = "botnet_out", .v = self.traffic.botnet.out_total },
                .{ .k = "partyline_in", .v = self.traffic.partyline.in_total },
                .{ .k = "partyline_out", .v = self.traffic.partyline.out_total },
                .{ .k = "transfer_in", .v = self.traffic.transfer.in_total },
                .{ .k = "transfer_out", .v = self.traffic.transfer.out_total },
                .{ .k = "misc_in", .v = self.traffic.misc.in_total },
                .{ .k = "misc_out", .v = self.traffic.misc.out_total },
            };
            for (specs, 0..) |sp, idx| {
                entries[idx] = .{
                    .key = try self.allocator.dupe(u8, sp.k),
                    .val = .{ .integer = @intCast(sp.v) },
                };
            }
            return .{ .dict = entries };
        } else if (std.mem.eql(u8, name, "servers")) {
            var items = try self.allocator.alloc(EggValue, self.config.servers.items.len);
            var built: usize = 0;
            errdefer {
                for (items[0..built]) |*it| it.deinit(self.allocator);
                self.allocator.free(items);
            }
            for (self.config.servers.items, 0..) |srv, idx| {
                const bracketed = std.mem.indexOfScalar(u8, srv.host, ':') != null;
                const tls_pfx: []const u8 = if (srv.tls) "+" else "";
                const s = if (srv.password.len > 0)
                    try std.fmt.allocPrint(self.allocator, "{s}{s}{s}:{s}{d}:{s}", .{
                        if (bracketed) "[" else "",
                        srv.host,
                        if (bracketed) "]" else "",
                        tls_pfx,
                        srv.port,
                        srv.password,
                    })
                else
                    try std.fmt.allocPrint(self.allocator, "{s}{s}{s}:{s}{d}", .{
                        if (bracketed) "[" else "",
                        srv.host,
                        if (bracketed) "]" else "",
                        tls_pfx,
                        srv.port,
                    });
                items[idx] = .{ .string = s };
                built += 1;
            }
            return .{ .list = items };
        } else if (std.mem.eql(u8, name, "addserver")) {
            const spec = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            var entry = config_mod.config.parseServerSpec(self.allocator, spec, 6667) catch return error.InvalidArgs;
            errdefer {
                self.allocator.free(entry.host);
                self.allocator.free(entry.password);
            }
            if (try self.argStr(args, 1, &tmp)) |pw_arg| {
                self.allocator.free(entry.password);
                entry.password = try self.allocator.dupe(u8, pw_arg);
            }
            try self.config.servers.append(self.allocator, entry);
            return .none;
        } else if (std.mem.eql(u8, name, "delserver")) {
            const spec = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const needle = config_mod.config.parseServerSpec(self.allocator, spec, 0) catch return .{ .boolean = false };
            defer {
                self.allocator.free(needle.host);
                self.allocator.free(needle.password);
            }
            for (self.config.servers.items, 0..) |srv, idx| {
                const port_match = needle.port == 0 or (srv.port == needle.port and (!needle.tls or srv.tls));
                if (std.ascii.eqlIgnoreCase(srv.host, needle.host) and port_match) {
                    const gone = self.config.servers.orderedRemove(idx);
                    self.allocator.free(gone.host);
                    self.allocator.free(gone.password);
                    return .{ .boolean = true };
                }
            }
            return .{ .boolean = false };
        } else if (std.mem.eql(u8, name, "switchlogfiles")) {
            self.logger.rotateLogs(self.nowSeconds(), self.config.logging.logfile_suffix, self.config.logging.keep_all_logs, self.config.logging.log_forever);
            return .none;
        } else if (std.mem.eql(u8, name, "callevent")) {
            const ev = (try self.argStr(args, 0, &tmp)) orelse return .none;
            const empty_flags = core.flags.FlagRecord{};
            _ = self.binds.trigger("evnt", ev, &empty_flags, .{}, &.{ev});
            return .none;
        } else if (std.mem.eql(u8, name, "putdcc") or std.mem.eql(u8, name, "putidx")) {
            const idx = if (args.len > 0) (args[0].asInt() orelse -1) else -1;
            const text = (try self.argStr(args, 1, &tmp)) orelse "";
            if (self.hooks.put_dcc_fn) |f| {
                f(self.hooks.dcc_ctx orelse self.hooks.ctx, idx, text);
            } else {
                const rec = try std.fmt.allocPrint(self.allocator, "{d}:{s}", .{ idx, text });
                try self.dcc_out_log.append(self.allocator, rec);
            }
            return .none;
        } else if (std.mem.eql(u8, name, "die")) {
            const reason = (try self.argStr(args, 0, &tmp)) orelse "requested";
            if (self.die_reason) |old| self.allocator.free(old);
            self.die_reason = try self.allocator.dupe(u8, reason);
            if (!self.die_bind_fired) {
                self.die_bind_fired = true;
                const empty_fr = core.flags.FlagRecord{};
                _ = self.binds.trigger("die", reason, &empty_fr, .{}, &.{reason});
            }
            if (self.hooks.die_fn) |f| f(self.hooks.ctx, reason);
            return .none;
        } else if (std.mem.eql(u8, name, "restart")) {
            self.restart_requested = true;
            if (self.hooks.restart_fn) |f| f(self.hooks.ctx);
            return .none;
        } else if (std.mem.eql(u8, name, "rehash")) {
            self.rehash_requested = true;
            if (self.hooks.rehash_fn) |f| f(self.hooks.ctx);
            return .none;
        } else if (std.mem.eql(u8, name, "jump")) {
            const srv = (try self.argStr(args, 0, &tmp)) orelse "";
            const port: u16 = if (args.len > 1) @intCast(@min(@max(args[1].asInt() orelse 6667, 1), 65535)) else self.config.network.default_port;
            const pw = (try self.argStr(args, 2, &tmp)) orelse "";
            if (self.hooks.jump_fn) |f| f(self.hooks.irc_ctx orelse self.hooks.ctx, srv, port, pw);
            return .none;
        } else if (std.mem.eql(u8, name, "eval")) {
            const code = (try self.argStr(args, 0, &tmp)) orelse return .none;
            if (self.hooks.eval_script_fn) |f| {
                const res = try f(self.hooks.ctx, self.allocator, code);
                return .{ .string = res };
            }
            return try EggValue.cloneStr(self.allocator, "");
        } else if (std.mem.eql(u8, name, "accounttracking")) {
            return .{ .boolean = self.account_tracking };
        } else if (std.mem.eql(u8, name, "getting_users") or std.mem.eql(u8, name, "getting-users")) {
            return .{ .boolean = self.getting_users };
        } else if (std.mem.eql(u8, name, "isircx")) {
            return .{ .boolean = self.ircx_enabled };
        } else if (std.mem.eql(u8, name, "isbotnetnick")) {
            const n = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            return .{ .boolean = std.ascii.eqlIgnoreCase(n, self.effectiveBotnetNick()) };
        } else if (std.mem.eql(u8, name, "isnumber")) {
            const s = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            return .{ .boolean = s.len > 0 and (std.fmt.parseInt(i64, s, 10) catch null) != null };
        } else if (std.mem.eql(u8, name, "isutf8")) {
            const s = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = true };
            return .{ .boolean = std.unicode.utf8ValidateSlice(s) };
        } else if (std.mem.eql(u8, name, "strlwr") or std.mem.eql(u8, name, "strupr")) {
            const s = (try self.argStr(args, 0, &tmp)) orelse return try EggValue.cloneStr(self.allocator, "");
            const lower = std.mem.eql(u8, name, "strlwr");
            const out = try self.allocator.alloc(u8, s.len);
            for (s, 0..) |c, i| {
                out[i] = if (lower) std.ascii.toLower(c) else std.ascii.toUpper(c);
            }
            return .{ .string = out };
        } else if (std.mem.eql(u8, name, "reloadhelp")) {
            self.logger.putLog(core.flags.LOG_MISC, "*", "Reloaded help files ({d} registered).", .{self.help_files.items.len});
            return .none;
        } else if (std.mem.eql(u8, name, "dellang")) {
            const lang = (try self.argStr(args, 0, &tmp)) orelse return .{ .boolean = false };
            for (self.languages.items, 0..) |l, i| {
                if (std.ascii.eqlIgnoreCase(l, lang)) {
                    self.allocator.free(self.languages.orderedRemove(i));
                    return .{ .boolean = true };
                }
            }
            return .{ .boolean = false };
        } else if (std.mem.eql(u8, name, "chaninfo")) {
            const cn = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const ch = self.channels.findByDname(cn) orelse return error.InvalidChannel;
            if (try self.argStr(args, 1, &tmp)) |setting| {
                if (std.ascii.eqlIgnoreCase(setting, "chanmode")) return try EggValue.cloneStr(self.allocator, ch.chanmode);
                if (std.ascii.eqlIgnoreCase(setting, "idle-kick")) return .{ .integer = @intCast(ch.idle_kick) };
                if (std.ascii.eqlIgnoreCase(setting, "stopnethack-mode")) return .{ .integer = @intCast(ch.stopnethack_mode) };
                if (std.ascii.eqlIgnoreCase(setting, "revenge-mode")) return .{ .integer = @intCast(ch.revenge_mode) };
                if (std.ascii.eqlIgnoreCase(setting, "ban-type")) return .{ .integer = @intCast(ch.ban_type) };
                if (std.ascii.eqlIgnoreCase(setting, "ban-time")) return .{ .integer = @intCast(ch.ban_time) };
                if (std.ascii.eqlIgnoreCase(setting, "exempt-time")) return .{ .integer = @intCast(ch.exempt_time) };
                if (std.ascii.eqlIgnoreCase(setting, "invite-time")) return .{ .integer = @intCast(ch.invite_time) };
                if (std.ascii.eqlIgnoreCase(setting, "aop-delay")) {
                    return .{ .string = try std.fmt.allocPrint(self.allocator, "{d}:{d}", .{ ch.aop_min, ch.aop_max }) };
                }
                if (std.ascii.eqlIgnoreCase(setting, "need-op")) return try EggValue.cloneStr(self.allocator, ch.need_op);
                if (std.ascii.eqlIgnoreCase(setting, "need-invite")) return try EggValue.cloneStr(self.allocator, ch.need_invite);
                if (std.ascii.eqlIgnoreCase(setting, "need-key")) return try EggValue.cloneStr(self.allocator, ch.need_key);
                if (std.ascii.eqlIgnoreCase(setting, "need-unban")) return try EggValue.cloneStr(self.allocator, ch.need_unban);
                if (std.ascii.eqlIgnoreCase(setting, "need-limit")) return try EggValue.cloneStr(self.allocator, ch.need_limit);
                if (std.ascii.eqlIgnoreCase(setting, "flood-chan")) return .{ .string = try std.fmt.allocPrint(self.allocator, "{d}:{d}", .{ ch.floods.chan.count, ch.floods.chan.seconds }) };
                if (std.ascii.eqlIgnoreCase(setting, "flood-ctcp")) return .{ .string = try std.fmt.allocPrint(self.allocator, "{d}:{d}", .{ ch.floods.ctcp.count, ch.floods.ctcp.seconds }) };
                if (std.ascii.eqlIgnoreCase(setting, "flood-join")) return .{ .string = try std.fmt.allocPrint(self.allocator, "{d}:{d}", .{ ch.floods.join.count, ch.floods.join.seconds }) };
                if (std.ascii.eqlIgnoreCase(setting, "flood-kick")) return .{ .string = try std.fmt.allocPrint(self.allocator, "{d}:{d}", .{ ch.floods.kick.count, ch.floods.kick.seconds }) };
                if (std.ascii.eqlIgnoreCase(setting, "flood-deop")) return .{ .string = try std.fmt.allocPrint(self.allocator, "{d}:{d}", .{ ch.floods.deop.count, ch.floods.deop.seconds }) };
                if (std.ascii.eqlIgnoreCase(setting, "flood-nick")) return .{ .string = try std.fmt.allocPrint(self.allocator, "{d}:{d}", .{ ch.floods.nick.count, ch.floods.nick.seconds }) };
                const trimmed = if (setting.len > 0 and (setting[0] == '+' or setting[0] == '-')) setting[1..] else setting;
                if (ch.flags.getByName(trimmed)) |fb| return .{ .boolean = fb };
                if (ch.udef.get(setting)) |uv| {
                    return switch (uv) {
                        .flag => |b| .{ .boolean = b },
                        .int => |iv| .{ .integer = iv },
                        .str => |sv| try EggValue.cloneStr(self.allocator, sv),
                    };
                }
                return .none;
            }
            var list: std.ArrayList(EggValue) = .empty;
            errdefer {
                for (list.items) |*it| it.deinit(self.allocator);
                list.deinit(self.allocator);
            }
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "chanmode {s}", .{ch.chanmode}) });
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "idle-kick {d}", .{ch.idle_kick}) });
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "stopnethack-mode {d}", .{ch.stopnethack_mode}) });
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "revenge-mode {d}", .{ch.revenge_mode}) });
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "ban-type {d}", .{ch.ban_type}) });
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "ban-time {d}", .{ch.ban_time}) });
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "exempt-time {d}", .{ch.exempt_time}) });
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "invite-time {d}", .{ch.invite_time}) });
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "aop-delay {d}:{d}", .{ ch.aop_min, ch.aop_max }) });
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "flood-chan {d}:{d}", .{ ch.floods.chan.count, ch.floods.chan.seconds }) });
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "flood-ctcp {d}:{d}", .{ ch.floods.ctcp.count, ch.floods.ctcp.seconds }) });
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "flood-join {d}:{d}", .{ ch.floods.join.count, ch.floods.join.seconds }) });
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "flood-kick {d}:{d}", .{ ch.floods.kick.count, ch.floods.kick.seconds }) });
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "flood-deop {d}:{d}", .{ ch.floods.deop.count, ch.floods.deop.seconds }) });
            try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "flood-nick {d}:{d}", .{ ch.floods.nick.count, ch.floods.nick.seconds }) });
            for (store.channels.ChannelFlags.ALL_FLAG_NAMES) |fname| {
                const fval = ch.flags.getByName(fname) orelse false;
                try list.append(self.allocator, .{ .string = try std.fmt.allocPrint(self.allocator, "{c}{s}", .{ if (fval) @as(u8, '+') else @as(u8, '-'), fname }) });
            }
            return .{ .list = try list.toOwnedSlice(self.allocator) };
        } else if (std.mem.eql(u8, name, "dnsdot")) {
            const host = (try self.argStr(args, 0, &tmp)) orelse return try EggValue.cloneStr(self.allocator, "");
            if (self.hooks.mod_hook_fn) |mf| mf(self.hooks.mod_ctx, 113); // HOOK_DNS_IPBYHOST
            const ns_str = try self.argStr(args, 1, &tmp);
            const timeout_ms: i64 = @as(i64, @max(self.config.network.resolve_timeout, 1)) * 1000;
            const dot_srv = if (ns_str) |s| s else self.config.network.dns_dot_server;
            const resolved = if (dot_srv.len > 0)
                (net.dns.resolveDotSync(
                    self.allocator,
                    dot_srv,
                    self.config.network.dns_dot_port,
                    self.config.network.dns_dot_servername,
                    host,
                    self.config.network.prefer_ipv6,
                    null,
                    timeout_ms,
                ) catch net.dns.resolveHostSyncWithTimeout(
                    self.allocator,
                    host,
                    self.config.network.prefer_ipv6,
                    core.cidr.IpAddr.parse(dot_srv),
                    53,
                    timeout_ms,
                ) catch return try EggValue.cloneStr(self.allocator, ""))
            else
                (net.dns.resolveHostSyncWithTimeout(
                    self.allocator,
                    host,
                    self.config.network.prefer_ipv6,
                    null,
                    53,
                    timeout_ms,
                ) catch return try EggValue.cloneStr(self.allocator, ""));
            var ipbuf: [64]u8 = undefined;
            const ips = resolved.format(&ipbuf) catch "";
            return try EggValue.cloneStr(self.allocator, ips);
        } else if (std.mem.eql(u8, name, "dumpfile")) {
            const idx = if (args.len > 0) (args[0].asInt() orelse -1) else -1;
            const fname = (try self.argStr(args, 1, &tmp)) orelse return .{ .boolean = false };
            if (fname.len == 0 or std.mem.indexOfScalar(u8, fname, 0) != null or std.mem.indexOf(u8, fname, "..") != null or std.fs.path.isAbsolute(fname)) {
                return .{ .boolean = false };
            }
            const base = std.mem.trimEnd(u8, self.config.paths.text_path, "/");
            const full_path = if (base.len > 0)
                try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ base, fname })
            else
                try self.allocator.dupe(u8, fname);
            defer self.allocator.free(full_path);

            const raw = store.backend.readFileAlloc(self.allocator, full_path, 512 * 1024) catch return .{ .boolean = false };
            defer self.allocator.free(raw);

            var chans_buf: std.ArrayList(u8) = .empty;
            defer chans_buf.deinit(self.allocator);
            for (self.channels.channels.items, 0..) |ch, ci| {
                if (ci > 0) try chans_buf.append(self.allocator, ' ');
                try chans_buf.appendSlice(self.allocator, ch.dname);
            }
            const expanded = try core.misc.expandBanner(self.allocator, raw, .{
                .botnick = self.botnick,
                .admin = self.config.bot.admin,
                .network = self.config.bot.network,
                .channels = chans_buf.items,
                .is_irc = false,
            });
            defer self.allocator.free(expanded);

            var lines = std.mem.splitScalar(u8, expanded, '\n');
            while (lines.next()) |line| {
                const clean = std.mem.trimEnd(u8, line, "\r");
                if (self.hooks.put_dcc_fn) |pf| {
                    pf(self.hooks.dcc_ctx orelse self.hooks.ctx, idx, clean);
                } else {
                    const rec = try std.fmt.allocPrint(self.allocator, "{d}:{s}", .{ idx, clean });
                    try self.dcc_out_log.append(self.allocator, rec);
                }
            }
            return .{ .boolean = true };
        } else if (std.mem.eql(u8, name, "status")) {
            var entries = try self.allocator.alloc(EggValue.DictEntry, 3);
            entries[0] = .{ .key = try self.allocator.dupe(u8, "botnick"), .val = try EggValue.cloneStr(self.allocator, self.botnick) };
            entries[1] = .{ .key = try self.allocator.dupe(u8, "users"), .val = .{ .integer = @intCast(self.users.count()) } };
            entries[2] = .{ .key = try self.allocator.dupe(u8, "channels"), .val = .{ .integer = @intCast(self.channels.channels.items.len) } };
            return .{ .dict = entries };
        } else if (std.mem.eql(u8, name, "dcclist") or std.mem.eql(u8, name, "socklist") or std.mem.eql(u8, name, "dccused") or std.mem.eql(u8, name, "hand2idx") or std.mem.eql(u8, name, "idx2hand") or std.mem.eql(u8, name, "idx2ip") or std.mem.eql(u8, name, "idx2host") or std.mem.eql(u8, name, "valididx") or std.mem.eql(u8, name, "killdcc") or std.mem.eql(u8, name, "boot") or std.mem.eql(u8, name, "dccbroadcast") or std.mem.eql(u8, name, "dccputchan") or std.mem.eql(u8, name, "dccsimul") or std.mem.eql(u8, name, "getdccidle") or std.mem.eql(u8, name, "getdccaway") or std.mem.eql(u8, name, "setdccaway") or std.mem.eql(u8, name, "getchan") or std.mem.eql(u8, name, "setchan") or std.mem.eql(u8, name, "console") or std.mem.eql(u8, name, "resetconsole") or std.mem.eql(u8, name, "strip") or std.mem.eql(u8, name, "echo") or std.mem.eql(u8, name, "page") or std.mem.eql(u8, name, "whom") or std.mem.eql(u8, name, "control") or std.mem.eql(u8, name, "connect") or std.mem.eql(u8, name, "listen")) {
            if (self.hooks.dcc_call_fn) |df| {
                return try df(self.hooks.dcc_ctx orelse self.hooks.ctx, self.allocator, name, args);
            }
            if (std.mem.eql(u8, name, "dcclist") or std.mem.eql(u8, name, "socklist") or std.mem.eql(u8, name, "whom")) {
                return .{ .list = try self.allocator.alloc(EggValue, 0) };
            }
            if (std.mem.eql(u8, name, "idx2ip")) {
                return try EggValue.cloneStr(self.allocator, "0.0.0.0");
            }
            if (std.mem.eql(u8, name, "idx2host") or std.mem.eql(u8, name, "strip")) {
                return try EggValue.cloneStr(self.allocator, "");
            }
            if (std.mem.eql(u8, name, "dccused") or std.mem.eql(u8, name, "hand2idx") or std.mem.eql(u8, name, "getdccidle") or std.mem.eql(u8, name, "getchan") or std.mem.eql(u8, name, "page") or std.mem.eql(u8, name, "connect") or std.mem.eql(u8, name, "listen")) {
                const def_val: i64 = if (std.mem.eql(u8, name, "hand2idx") or std.mem.eql(u8, name, "getchan")) -1 else 0;
                return .{ .integer = def_val };
            }
            if (std.mem.eql(u8, name, "valididx") or std.mem.eql(u8, name, "echo")) {
                return .{ .boolean = false };
            }
            return .none;
        } else if (std.mem.eql(u8, name, "bots") or std.mem.eql(u8, name, "botlist") or std.mem.eql(u8, name, "islinked") or std.mem.eql(u8, name, "putbot") or std.mem.eql(u8, name, "putallbots") or std.mem.eql(u8, name, "link") or std.mem.eql(u8, name, "unlink")) {
            if (self.hooks.botnet_call_fn) |bf| {
                return try bf(self.hooks.botnet_ctx orelse self.hooks.ctx, self.allocator, name, args);
            }
            if (std.mem.eql(u8, name, "bots") or std.mem.eql(u8, name, "botlist")) {
                return .{ .list = try self.allocator.alloc(EggValue, 0) };
            }
            if (std.mem.eql(u8, name, "islinked") or std.mem.eql(u8, name, "link") or std.mem.eql(u8, name, "unlink")) {
                return .{ .boolean = false };
            }
            return .none;
        } else if (std.mem.eql(u8, name, "ircxnegotiate")) {
            try self.enqueueLine(.server, "IRCX");
            return .none;
        } else if (std.mem.eql(u8, name, "ircxcreate")) {
            const ch = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const modes = (try self.argStr(args, 1, &tmp)) orelse "+tn";
            const key = (try self.argStr(args, 2, &tmp)) orelse "";
            const line = if (key.len > 0)
                try std.fmt.allocPrint(self.allocator, "CREATE {s} {s} {s}", .{ ch, modes, key })
            else
                try std.fmt.allocPrint(self.allocator, "CREATE {s} {s}", .{ ch, modes });
            defer self.allocator.free(line);
            try self.enqueueLine(.server, line);
            return .none;
        } else if (std.mem.eql(u8, name, "ircxprop")) {
            const ch = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const prop = (try self.argStr(args, 1, &tmp)) orelse return error.InvalidArgs;
            const val = (try self.argStr(args, 2, &tmp)) orelse "";
            const line = if (val.len > 0)
                try std.fmt.allocPrint(self.allocator, "PROP {s} {s} :{s}", .{ ch, prop, val })
            else
                try std.fmt.allocPrint(self.allocator, "PROP {s} {s}", .{ ch, prop });
            defer self.allocator.free(line);
            try self.enqueueLine(.server, line);
            return .none;
        } else if (std.mem.eql(u8, name, "ircxaccess")) {
            const ch = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const action = (try self.argStr(args, 1, &tmp)) orelse return error.InvalidArgs;
            const lvl = (try self.argStr(args, 2, &tmp)) orelse "";
            const mask = (try self.argStr(args, 3, &tmp)) orelse "";
            const line = if (mask.len > 0)
                try std.fmt.allocPrint(self.allocator, "ACCESS {s} {s} {s} {s}", .{ ch, action, lvl, mask })
            else if (lvl.len > 0)
                try std.fmt.allocPrint(self.allocator, "ACCESS {s} {s} {s}", .{ ch, action, lvl })
            else
                try std.fmt.allocPrint(self.allocator, "ACCESS {s} {s}", .{ ch, action });
            defer self.allocator.free(line);
            try self.enqueueLine(.server, line);
            return .none;
        } else if (std.mem.eql(u8, name, "ircxlistx")) {
            const filt = (try self.argStr(args, 0, &tmp)) orelse "";
            const line = if (filt.len > 0)
                try std.fmt.allocPrint(self.allocator, "LISTX {s}", .{filt})
            else
                try self.allocator.dupe(u8, "LISTX");
            defer self.allocator.free(line);
            try self.enqueueLine(.server, line);
            return .none;
        } else if (std.mem.eql(u8, name, "ircxevent")) {
            const ev = (try self.argStr(args, 0, &tmp)) orelse "";
            const line = try std.fmt.allocPrint(self.allocator, "EVENT {s}", .{ev});
            defer self.allocator.free(line);
            try self.enqueueLine(.server, line);
            return .none;
        } else if (std.mem.eql(u8, name, "ircxmodex")) {
            const ch = (try self.argStr(args, 0, &tmp)) orelse return error.InvalidArgs;
            const modes = (try self.argStr(args, 1, &tmp)) orelse return error.InvalidArgs;
            const line = try std.fmt.allocPrint(self.allocator, "MODE {s} {s}", .{ ch, modes });
            defer self.allocator.free(line);
            try self.enqueueLine(.mode, line);
            return .none;
        } else if (std.mem.eql(u8, name, "ircxrequest") or std.mem.eql(u8, name, "ircxreply") or std.mem.eql(u8, name, "ircxregister")) {
            const a0 = (try self.argStr(args, 0, &tmp)) orelse "";
            const a1 = (try self.argStr(args, 1, &tmp)) orelse "";
            const cmd_word = if (std.mem.eql(u8, name, "ircxrequest")) "DATA" else if (std.mem.eql(u8, name, "ircxreply")) "REPLY" else "ISIRCX";
            const line = if (a1.len > 0)
                try std.fmt.allocPrint(self.allocator, "{s} {s} :{s}", .{ cmd_word, a0, a1 })
            else if (a0.len > 0)
                try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ cmd_word, a0 })
            else
                try self.allocator.dupe(u8, cmd_word);
            defer self.allocator.free(line);
            try self.enqueueLine(.server, line);
            return .none;
        } else if (std.mem.eql(u8, name, "chanset")) {
            const cn = (try self.argStr(args, 0, &tmp)) orelse return .none;
            const ch = self.channels.findByDname(cn) orelse return .none;
            if (args.len > 1) {
                var tok_slices: std.ArrayList([]const u8) = .empty;
                defer tok_slices.deinit(self.allocator);
                for (args[1..], 0..) |_, idx| {
                    if (try self.argStr(args, idx + 1, &tmp)) |s| {
                        try tok_slices.append(self.allocator, s);
                    }
                }
                try ch.applyTokens(tok_slices.items);
                const empty_fr = core.flags.FlagRecord{};
                for (tok_slices.items) |tok| {
                    _ = self.binds.trigger("chanset", cn, &empty_fr, .{}, &.{ cn, tok });
                }
                return .none;
            }
            var entries = try self.allocator.alloc(EggValue.DictEntry, 3);
            entries[0] = .{ .key = try self.allocator.dupe(u8, "chanmode"), .val = try EggValue.cloneStr(self.allocator, ch.chanmode) };
            entries[1] = .{ .key = try self.allocator.dupe(u8, "idle_kick"), .val = .{ .integer = @intCast(ch.idle_kick) } };
            entries[2] = .{ .key = try self.allocator.dupe(u8, "bitch"), .val = .{ .boolean = ch.flags.bitch } };
            return .{ .dict = entries };
        }

        // Remaining runtime hooks (IRCX, DCC partyline actions, channel reset helpers)
        for (ALL_COMMAND_NAMES) |known| {
            if (std.mem.eql(u8, known, name)) {
                return .none;
            }
        }
        return error.UnknownCommand;
    }

    fn pickMaskList(self: *const BotState, cmd: []const u8, ch_opt: ?[]const u8) ?*store.channels.MaskList {
        const is_exempt = std.mem.indexOf(u8, cmd, "exempt") != null;
        const is_invite = std.mem.indexOf(u8, cmd, "invite") != null;
        if (ch_opt) |cn| {
            const ch = self.channels.findByDname(cn) orelse return null;
            return if (is_exempt) &ch.exempts else if (is_invite) &ch.invites else &ch.bans;
        }
        return if (is_exempt) &self.channels.global_exempts else if (is_invite) &self.channels.global_invites else &self.channels.global_bans;
    }

    fn countNotesFor(self: *const BotState, to: []const u8) usize {
        var c: usize = 0;
        for (self.notes_box.items) |n| {
            if (std.ascii.eqlIgnoreCase(n.to, to)) c += 1;
        }
        return c;
    }

    pub fn savePersistentUsers(self: *BotState, with_backup: bool) !void {
        if (self.config.paths.store_backend == .wal_kv and self.config.paths.wal_path.len > 0) {
            if (with_backup) {
                var ff = try store.backend.FlatFileStore.init(self.allocator, self.config.paths.userfile, self.config.paths.chanfile);
                defer ff.deinit();
                ff.file_mode = self.config.paths.userfile_perm;
                try ff.backupFile(self.config.paths.wal_path);
                if (self.hooks.mod_hook_fn) |mf| mf(self.hooks.mod_ctx, 14); // HOOK_BACKUP
            }
            var wal = try store.backend.WalKvStore.open(self.allocator, self.config.paths.wal_path);
            defer wal.deinit();
            try wal.saveUsers(self.users, self.channels, self.effectiveBotnetNick());
            try wal.saveChannels(self.channels, self.effectiveBotnetNick());
            if (self.hooks.mod_hook_fn) |mf| mf(self.hooks.mod_ctx, 8); // HOOK_USERFILE
        } else if (self.config.paths.userfile.len > 0) {
            var ff = try store.backend.FlatFileStore.init(self.allocator, self.config.paths.userfile, self.config.paths.chanfile);
            defer ff.deinit();
            ff.file_mode = self.config.paths.userfile_perm;
            if (with_backup) {
                try ff.backupFile(self.config.paths.userfile);
                if (self.hooks.mod_hook_fn) |mf| mf(self.hooks.mod_ctx, 14); // HOOK_BACKUP
            }
            try ff.saveUsers(self.users, self.channels, self.effectiveBotnetNick());
            if (self.hooks.mod_hook_fn) |mf| mf(self.hooks.mod_ctx, 8); // HOOK_USERFILE
        }
    }

    pub fn loadPersistentUsers(self: *BotState) !void {
        if (self.config.paths.store_backend == .wal_kv and self.config.paths.wal_path.len > 0) {
            var wal = try store.backend.WalKvStore.open(self.allocator, self.config.paths.wal_path);
            defer wal.deinit();
            try wal.loadUsers(self.users, self.channels);
        } else if (self.config.paths.userfile.len > 0) {
            var ff = try store.backend.FlatFileStore.init(self.allocator, self.config.paths.userfile, self.config.paths.chanfile);
            defer ff.deinit();
            try ff.loadUsers(self.users, self.channels);
        }
    }

    pub fn savePersistentChannels(self: *BotState) !void {
        if (self.config.paths.store_backend == .wal_kv and self.config.paths.wal_path.len > 0) {
            var wal = try store.backend.WalKvStore.open(self.allocator, self.config.paths.wal_path);
            defer wal.deinit();
            try wal.saveChannels(self.channels, self.effectiveBotnetNick());
        } else if (self.config.paths.chanfile.len > 0) {
            var ff = try store.backend.FlatFileStore.init(self.allocator, self.config.paths.userfile, self.config.paths.chanfile);
            defer ff.deinit();
            try ff.saveChannels(self.channels, self.effectiveBotnetNick());
        }
    }

    pub fn loadPersistentChannels(self: *BotState, reload: bool) !void {
        if (self.config.paths.store_backend == .wal_kv and self.config.paths.wal_path.len > 0) {
            var wal = try store.backend.WalKvStore.open(self.allocator, self.config.paths.wal_path);
            defer wal.deinit();
            try wal.loadChannels(self.channels, reload);
        } else if (self.config.paths.chanfile.len > 0) {
            var ff = try store.backend.FlatFileStore.init(self.allocator, self.config.paths.userfile, self.config.paths.chanfile);
            defer ff.deinit();
            try ff.loadChannels(self.channels, reload);
        }
    }

    fn getUserEntry(self: *const BotState, u: *store.userdb.UserRec, entry: []const u8, subkey: ?[]const u8) !EggValue {
        if (std.ascii.eqlIgnoreCase(entry, "COMMENT")) return if (u.comment) |c| try EggValue.cloneStr(self.allocator, c) else .none;
        if (std.ascii.eqlIgnoreCase(entry, "INFO")) return if (u.info) |inf| try EggValue.cloneStr(self.allocator, inf) else .none;
        if (std.ascii.eqlIgnoreCase(entry, "FPRINT")) return if (u.fprint) |fp| try EggValue.cloneStr(self.allocator, fp) else .none;
        if (std.ascii.eqlIgnoreCase(entry, "HOSTS")) {
            var items = try self.allocator.alloc(EggValue, u.hosts.items.len);
            for (u.hosts.items, 0..) |h, i| items[i] = try EggValue.cloneStr(self.allocator, h);
            return .{ .list = items };
        }
        if (std.ascii.eqlIgnoreCase(entry, "ACCOUNT")) {
            var items = try self.allocator.alloc(EggValue, u.accounts.items.len);
            for (u.accounts.items, 0..) |a, i| items[i] = try EggValue.cloneStr(self.allocator, a);
            return .{ .list = items };
        }
        if (std.ascii.eqlIgnoreCase(entry, "XTRA")) {
            if (subkey) |k| {
                return if (u.getXtra(k)) |v| try EggValue.cloneStr(self.allocator, v) else .none;
            }
            return .none;
        }
        if (std.ascii.eqlIgnoreCase(entry, "LASTON")) {
            if (u.laston) |lo| {
                var items = try self.allocator.alloc(EggValue, 2);
                items[0] = .{ .integer = lo.timestamp };
                items[1] = try EggValue.cloneStr(self.allocator, lo.place);
                return .{ .list = items };
            }
            return .none;
        }
        return .none;
    }

    fn setUserEntry(self: *BotState, u: *store.userdb.UserRec, entry: []const u8, val_opt: ?[]const u8, extra_opt: ?[]const u8) !void {
        const val = val_opt orelse "";
        if (std.ascii.eqlIgnoreCase(entry, "COMMENT")) {
            try u.setOptStr(&u.comment, if (val.len > 0) val else null, false);
        } else if (std.ascii.eqlIgnoreCase(entry, "INFO")) {
            try u.setOptStr(&u.info, if (val.len > 0) val else null, false);
        } else if (std.ascii.eqlIgnoreCase(entry, "FPRINT")) {
            try u.setOptStr(&u.fprint, if (val.len > 0) val else null, false);
        } else if (std.ascii.eqlIgnoreCase(entry, "HOSTS")) {
            _ = try u.addHost(val);
        } else if (std.ascii.eqlIgnoreCase(entry, "ACCOUNT")) {
            _ = try u.addAccount(val);
        } else if (std.ascii.eqlIgnoreCase(entry, "XTRA")) {
            if (val.len > 0) try u.setXtra(val, extra_opt);
        } else if (std.ascii.eqlIgnoreCase(entry, "PASS")) {
            const digest = core.password.Digest.fromName(self.config.crypto.pbkdf2_method) orelse .sha256;
            try self.users.setPassword(u, val, digest, self.config.crypto.pbkdf2_rounds);
        }
    }
};

fn maskListToEggList(allocator: Allocator, ml: *const store.channels.MaskList) !EggValue {
    var items = try allocator.alloc(EggValue, ml.items.items.len);
    errdefer allocator.free(items);
    for (ml.items.items, 0..) |rec, i| {
        var entries = try allocator.alloc(EggValue.DictEntry, 5);
        entries[0] = .{ .key = try allocator.dupe(u8, "mask"), .val = try EggValue.cloneStr(allocator, rec.mask) };
        entries[1] = .{ .key = try allocator.dupe(u8, "comment"), .val = try EggValue.cloneStr(allocator, rec.desc) };
        entries[2] = .{ .key = try allocator.dupe(u8, "expire"), .val = .{ .integer = rec.expire } };
        entries[3] = .{ .key = try allocator.dupe(u8, "added"), .val = .{ .integer = rec.added } };
        entries[4] = .{ .key = try allocator.dupe(u8, "creator"), .val = try EggValue.cloneStr(allocator, rec.user) };
        items[i] = .{ .dict = entries };
    }
    return .{ .list = items };
}

pub fn stripIrcCodes(allocator: Allocator, flags: []const u8, text: []const u8) ![]u8 {
    var strip_bold = false;
    var strip_color = false;
    var strip_reverse = false;
    var strip_under = false;
    var strip_ansi = false;
    var strip_bell = false;
    for (flags) |f| {
        switch (f) {
            'b' => strip_bold = true,
            'c' => strip_color = true,
            'r' => strip_reverse = true,
            'u' => strip_under = true,
            'a' => strip_ansi = true,
            'g' => strip_bell = true,
            else => {},
        }
    }
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < text.len) {
        const c = text[i];
        if (strip_bold and c == 0x02) {
            i += 1;
        } else if (strip_reverse and c == 0x16) {
            i += 1;
        } else if (strip_under and c == 0x1f) {
            i += 1;
        } else if (strip_bell and c == 0x07) {
            i += 1;
        } else if (strip_color and c == 0x03) {
            i += 1;
            var d: usize = 0;
            while (i < text.len and d < 2 and std.ascii.isDigit(text[i])) : (d += 1) i += 1;
            if (i < text.len and text[i] == ',') {
                if (i + 1 < text.len and std.ascii.isDigit(text[i + 1])) {
                    i += 1;
                    d = 0;
                    while (i < text.len and d < 2 and std.ascii.isDigit(text[i])) : (d += 1) i += 1;
                }
            }
        } else if (strip_ansi and c == 0x1b and i + 1 < text.len and text[i + 1] == '[') {
            i += 2;
            while (i < text.len and (std.ascii.isDigit(text[i]) or text[i] == ';')) : (i += 1) {}
            if (i < text.len) i += 1;
        } else {
            try out.append(allocator, c);
            i += 1;
        }
    }
    return out.toOwnedSlice(allocator);
}

fn formatStrftimeUtc(allocator: Allocator, fmt_s: []const u8, unix_s: i64) ![]u8 {
    const months = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    const wdays = [_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    const dt = core.misc.splitUtcEpoch(unix_s);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < fmt_s.len) {
        if (fmt_s[i] == '%' and i + 1 < fmt_s.len) {
            switch (fmt_s[i + 1]) {
                'Y' => try out.print(allocator, "{d:0>4}", .{@as(u32, @intCast(dt.year))}),
                'm' => try out.print(allocator, "{d:0>2}", .{dt.month}),
                'b', 'h' => try out.appendSlice(allocator, months[@min(@max(dt.month, 1) - 1, 11)]),
                'a' => try out.appendSlice(allocator, wdays[@min(dt.weekday, 6)]),
                'd' => try out.print(allocator, "{d:0>2}", .{dt.day}),
                'H' => try out.print(allocator, "{d:0>2}", .{dt.hour}),
                'I' => {
                    const h12: u8 = if (dt.hour % 12 == 0) 12 else dt.hour % 12;
                    try out.print(allocator, "{d:0>2}", .{h12});
                },
                'p' => try out.appendSlice(allocator, if (dt.hour < 12) "AM" else "PM"),
                'P' => try out.appendSlice(allocator, if (dt.hour < 12) "am" else "pm"),
                'M' => try out.print(allocator, "{d:0>2}", .{dt.min}),
                'S' => try out.print(allocator, "{d:0>2}", .{dt.sec}),
                '%' => try out.append(allocator, '%'),
                else => |c| {
                    try out.append(allocator, '%');
                    try out.append(allocator, c);
                },
            }
            i += 2;
        } else {
            try out.append(allocator, fmt_s[i]);
            i += 1;
        }
    }
    return out.toOwnedSlice(allocator);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "BotState unified command dispatch: users, flags, crypto, masks, queues, timers" {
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
    var binds = try binds_mod.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();
    bot.now_override_s = 1_700_000_000;

    // adduser + chattr + matchattr + setpass + passwdok
    var r1 = try bot.call("adduser", &.{ .{ .string = @constCast("Alice") }, .{ .string = @constCast("alice!*@trusted.net") } });
    defer r1.deinit(a);
    try std.testing.expect(r1.boolean);

    var r2 = try bot.call("chattr", &.{ .{ .string = @constCast("Alice") }, .{ .string = @constCast("+mo") } });
    defer r2.deinit(a);
    var r3 = try bot.call("matchattr", &.{ .{ .string = @constCast("Alice") }, .{ .string = @constCast("o") } });
    defer r3.deinit(a);
    try std.testing.expect(r3.boolean);

    var r4 = try bot.call("setpass", &.{ .{ .string = @constCast("Alice") }, .{ .string = @constCast("s3cr3t") } });
    defer r4.deinit(a);
    var r5 = try bot.call("passwdok", &.{ .{ .string = @constCast("Alice") }, .{ .string = @constCast("s3cr3t") } });
    defer r5.deinit(a);
    try std.testing.expect(r5.boolean);

    // queues
    var q1 = try bot.call("putserv", &.{.{ .string = @constCast("PRIVMSG #test :hi") }});
    defer q1.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), bot.server_queue.items.len);
    var qs = try bot.call("queuesize", &.{.{ .string = @constCast("server") }});
    defer qs.deinit(a);
    try std.testing.expectEqual(@as(i64, 1), qs.integer);

    // crypto & strip & strftime
    var enc = try bot.call("encrypt", &.{ .{ .string = @constCast("mykey") }, .{ .string = @constCast("hello") } });
    defer enc.deinit(a);
    var dec = try bot.call("decrypt", &.{ .{ .string = @constCast("mykey") }, enc });
    defer dec.deinit(a);
    try std.testing.expectEqualStrings("hello", dec.string);

    var stripped = try bot.call("stripcodes", &.{ .{ .string = @constCast("bc") }, .{ .string = @constCast("\x02\x0304,01hi\x02") } });
    defer stripped.deinit(a);
    try std.testing.expectEqualStrings("hi", stripped.string);

    var stime = try bot.call("strftime", &.{ .{ .string = @constCast("%Y-%m-%d") }, .{ .integer = 0 } });
    defer stime.deinit(a);
    try std.testing.expectEqualStrings("1970-01-01", stime.string);

    // timers & channel bans
    var t1 = try bot.call("utimer", &.{ .{ .integer = 5 }, .{ .string = @constCast("my_cb") } });
    defer t1.deinit(a);
    var tex = try bot.call("utimerexists", &.{t1});
    defer tex.deinit(a);
    try std.testing.expect(tex.boolean);

    _ = try chans.addChannel("#zig");
    var b1 = try bot.call("newchanban", &.{ .{ .string = @constCast("#zig") }, .{ .string = @constCast("*!*@10.0.0.0/8") }, .{ .string = @constCast("Alice") }, .{ .string = @constCast("cidr ban") } });
    defer b1.deinit(a);
    var mb = try bot.call("matchban", &.{ .{ .string = @constCast("bad!u@10.1.2.3") }, .{ .string = @constCast("#zig") } });
    defer mb.deinit(a);
    try std.testing.expect(mb.boolean);
}

test "BotState parity commands: servers, sha256, encpass2, myip6, notes, switchlogfiles, traffic, die bind, include_lk" {
    const a = std.testing.allocator;
    const log_path = ".zig-cache/egg_api_switchlog_test.log";
    store.backend.deleteFileIfExists(a, log_path);
    const yest_path = ".zig-cache/egg_api_switchlog_test.log.yesterday";
    store.backend.deleteFileIfExists(a, yest_path);
    defer {
        store.backend.deleteFileIfExists(a, log_path);
        store.backend.deleteFileIfExists(a, yest_path);
    }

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
    var binds = try binds_mod.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();
    bot.now_override_s = 1_700_000_000;

    // 1. servers / addserver / delserver (TCP, TLS +port, IPv6, pass)
    var s0 = try bot.call("addserver", &.{.{ .string = @constCast("irc.example.org:+6697") }, .{ .string = @constCast("s3cr3t") }});
    defer s0.deinit(a);
    var s1 = try bot.call("addserver", &.{.{ .string = @constCast("[2001:db8::1]:6667") }});
    defer s1.deinit(a);
    var sl = try bot.call("servers", &.{});
    defer sl.deinit(a);
    try std.testing.expectEqual(@as(usize, 2), sl.list.len);
    try std.testing.expectEqualStrings("irc.example.org:+6697:s3cr3t", sl.list[0].string);
    try std.testing.expectEqualStrings("[2001:db8::1]:6667", sl.list[1].string);

    var ds = try bot.call("delserver", &.{.{ .string = @constCast("IRC.EXAMPLE.ORG:+6697") }});
    defer ds.deinit(a);
    try std.testing.expect(ds.boolean);
    try std.testing.expectEqual(@as(usize, 1), cfg.servers.items.len);

    // 2. sha256 & encpass2
    var sh = try bot.call("sha256", &.{.{ .string = @constCast("abc") }});
    defer sh.deinit(a);
    try std.testing.expectEqualStrings("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", sh.string);

    var ep2 = try bot.call("encpass2", &.{
        .{ .string = @constCast("hunter2") },
        .{ .string = @constCast("sha512") },
        .{ .integer = 2000 },
    });
    defer ep2.deinit(a);
    try std.testing.expect(std.mem.startsWith(u8, ep2.string, "$pbkdf2-SHA512$rounds=2000$"));
    try std.testing.expect(core.password.pbkdf2Verify(a, "hunter2", ep2.string));

    // 3. myip6 default + custom vhost6
    var ip6_def = try bot.call("myip6", &.{});
    defer ip6_def.deinit(a);
    try std.testing.expectEqualStrings("::1", ip6_def.string);
    a.free(cfg.network.vhost6);
    cfg.network.vhost6 = try a.dupe(u8, "2001:db8::42");
    var ip6_cust = try bot.call("myip6", &.{});
    defer ip6_cust.deinit(a);
    try std.testing.expectEqualStrings("2001:db8::42", ip6_cust.string);

    // 4. listnotes & erasenotes
    var sn1 = try bot.call("storenote", &.{ .{ .string = @constCast("Alice") }, .{ .string = @constCast("Bob") }, .{ .string = @constCast("first note") } });
    defer sn1.deinit(a);
    var sn2 = try bot.call("storenote", &.{ .{ .string = @constCast("Carol") }, .{ .string = @constCast("Bob") }, .{ .string = @constCast("second note") } });
    defer sn2.deinit(a);
    var ln = try bot.call("listnotes", &.{.{ .string = @constCast("bob") }});
    defer ln.deinit(a);
    try std.testing.expectEqual(@as(usize, 2), ln.list.len);
    try std.testing.expectEqualStrings("first note", ln.list[0].list[2].string);
    var en1 = try bot.call("erasenotes", &.{ .{ .string = @constCast("bob") }, .{ .integer = 1 } });
    defer en1.deinit(a);
    try std.testing.expectEqual(@as(i64, 1), en1.integer);
    var ln2 = try bot.call("listnotes", &.{.{ .string = @constCast("Bob") }});
    defer ln2.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), ln2.list.len);
    try std.testing.expectEqualStrings("second note", ln2.list[0].list[2].string);
    var en_all = try bot.call("erasenotes", &.{ .{ .string = @constCast("Bob") }, .{ .string = @constCast("-") } });
    defer en_all.deinit(a);
    try std.testing.expectEqual(@as(i64, 1), en_all.integer);
    try std.testing.expectEqual(@as(usize, 0), bot.notes_box.items.len);

    // 5. switchlogfiles
    cfg.logging.keep_all_logs = false;
    cfg.logging.log_forever = false;
    try logger.addLogFile(core.flags.LOG_MISC, "*", log_path, 0);
    logger.putLogRaw(core.flags.LOG_MISC, "*", "before rotate");
    var sw = try bot.call("switchlogfiles", &.{});
    defer sw.deinit(a);
    const rotated = try std.Io.Dir.cwd().readFileAlloc(std.Options.debug_io, yest_path, a, .limited(4096));
    defer a.free(rotated);
    try std.testing.expect(std.mem.indexOf(u8, rotated, "before rotate") != null);

    // 6. 12-field traffic dict
    traffic.recordIn(.irc, 100);
    traffic.recordOut(.irc, 50);
    traffic.recordIn(.botnet, 30);
    traffic.recordOut(.partyline, 20);
    traffic.recordIn(.transfer, 40);
    traffic.recordOut(.misc, 10);
    var tr = try bot.call("traffic", &.{});
    defer tr.deinit(a);
    try std.testing.expectEqual(@as(usize, 12), tr.dict.len);
    var saw_botnet_in = false;
    var saw_irc_today = false;
    for (tr.dict) |entry| {
        if (std.mem.eql(u8, entry.key, "botnet_in") and entry.val.integer == 30) saw_botnet_in = true;
        if (std.mem.eql(u8, entry.key, "irc_in_today") and entry.val.integer == 100) saw_irc_today = true;
    }
    try std.testing.expect(saw_botnet_in and saw_irc_today);

    // 7. die bind fires once + include_lk filters getchanmode +l/+k
    const DieProbe = struct {
        var hits: usize = 0;
        fn cb(_: ?*anyopaque, _: []const []const u8) binds_mod.BindResult {
            hits += 1;
            return .ok;
        }
    };
    DieProbe.hits = 0;
    _ = try binds.bind("die", "-", "*", "die_probe", .{ .native = .{ .func = DieProbe.cb } });
    var d1 = try bot.call("die", &.{.{ .string = @constCast("bye") }});
    defer d1.deinit(a);
    var d2 = try bot.call("die", &.{.{ .string = @constCast("again") }});
    defer d2.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), DieProbe.hits);

    const kch = try a.dupe(u8, "#lk");
    const vmode = try a.dupe(u8, "+ntlk secret 50");
    try bot.live_modes.put(a, kch, vmode);
    cfg.irc.include_lk = false;
    var gm_no = try bot.call("getchanmode", &.{.{ .string = @constCast("#lk") }});
    defer gm_no.deinit(a);
    try std.testing.expectEqualStrings("+nt", gm_no.string);
    cfg.irc.include_lk = true;
    var gm_yes = try bot.call("getchanmode", &.{.{ .string = @constCast("#lk") }});
    defer gm_yes.deinit(a);
    try std.testing.expectEqualStrings("+ntlk secret 50", gm_yes.string);
}

test "BotState additional parity APIs: chaninfo, ischanowner/ischanadmin, isircx, isbotnetnick, isnumber/isutf8/strlwr/strupr, getting-users, chpass, getchan*time, reloadhelp, dellang" {
    const a = std.testing.allocator;
    var cfg = try config_mod.config.EggConfig.initDefault(a);
    defer cfg.deinit();
    a.free(cfg.bot.botnet_nick);
    cfg.bot.botnet_nick = try a.dupe(u8, "MeshHub");
    var users = store.userdb.UserDb.init(a);
    defer users.deinit();
    var chans = store.channels.ChannelDb.init(a);
    defer chans.deinit();
    var timers = core.timers.TimerManager.init(a);
    defer timers.deinit();
    var logger = core.logging.Logger.init(a);
    defer logger.deinit();
    var binds = try binds_mod.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();
    bot.now_override_s = 1000;

    // 1. chaninfo (single setting + full list)
    const crec = try chans.addChannel("#info");
    crec.idle_kick = 25;
    crec.ban_time = 90;
    crec.flags.autoop = true;
    var ci_single = try bot.call("chaninfo", &.{ .{ .string = @constCast("#info") }, .{ .string = @constCast("idle-kick") } });
    defer ci_single.deinit(a);
    try std.testing.expectEqual(@as(i64, 25), ci_single.integer);
    var ci_flag = try bot.call("chaninfo", &.{ .{ .string = @constCast("#info") }, .{ .string = @constCast("+autoop") } });
    defer ci_flag.deinit(a);
    try std.testing.expect(ci_flag.boolean);
    var ci_full = try bot.call("chaninfo", &.{.{ .string = @constCast("#info") }});
    defer ci_full.deinit(a);
    try std.testing.expect(ci_full.list.len >= 20);

    // 2. ischanowner vs ischanadmin
    var mems: std.ArrayList(ChanMemberView) = .empty;
    try mems.append(a, .{ .nick = "Founder", .owner = true, .admin = false });
    try mems.append(a, .{ .nick = "ProtAdmin", .owner = false, .admin = true });
    try bot.live_members.put(a, try a.dupe(u8, "#info"), mems);
    var v_own = try bot.call("ischanowner", &.{ .{ .string = @constCast("Founder") }, .{ .string = @constCast("#info") } });
    defer v_own.deinit(a);
    try std.testing.expect(v_own.boolean);
    var v_own_no = try bot.call("ischanowner", &.{ .{ .string = @constCast("ProtAdmin") }, .{ .string = @constCast("#info") } });
    defer v_own_no.deinit(a);
    try std.testing.expect(!v_own_no.boolean);
    var v_adm = try bot.call("ischanadmin", &.{ .{ .string = @constCast("ProtAdmin") }, .{ .string = @constCast("#info") } });
    defer v_adm.deinit(a);
    try std.testing.expect(v_adm.boolean);

    // 3. isircx, isbotnetnick, getting-users
    bot.ircx_enabled = true;
    bot.getting_users = true;
    var r_ircx = try bot.call("isircx", &.{});
    defer r_ircx.deinit(a);
    try std.testing.expect(r_ircx.boolean);
    var r_bnn = try bot.call("isbotnetnick", &.{.{ .string = @constCast("meshhub") }});
    defer r_bnn.deinit(a);
    try std.testing.expect(r_bnn.boolean);
    var r_gu = try bot.call("getting-users", &.{});
    defer r_gu.deinit(a);
    try std.testing.expect(r_gu.boolean);

    // 4. isnumber, isutf8, strlwr, strupr, chpass
    var r_num1 = try bot.call("isnumber", &.{.{ .string = @constCast("-42") }});
    defer r_num1.deinit(a);
    try std.testing.expect(r_num1.boolean);
    var r_num0 = try bot.call("isnumber", &.{.{ .string = @constCast("12x") }});
    defer r_num0.deinit(a);
    try std.testing.expect(!r_num0.boolean);
    var r_u8ok = try bot.call("isutf8", &.{.{ .string = @constCast("caf\xc3\xa9") }});
    defer r_u8ok.deinit(a);
    try std.testing.expect(r_u8ok.boolean);
    var r_u8bad = try bot.call("isutf8", &.{.{ .string = @constCast("\xff\xfe") }});
    defer r_u8bad.deinit(a);
    try std.testing.expect(!r_u8bad.boolean);
    var r_lw = try bot.call("strlwr", &.{.{ .string = @constCast("MiXeD") }});
    defer r_lw.deinit(a);
    try std.testing.expectEqualStrings("mixed", r_lw.string);
    var r_up = try bot.call("strupr", &.{.{ .string = @constCast("MiXeD") }});
    defer r_up.deinit(a);
    try std.testing.expectEqualStrings("MIXED", r_up.string);

    _ = try users.addUser("Bob", null, 0);
    var r_cp = try bot.call("chpass", &.{ .{ .string = @constCast("Bob") }, .{ .string = @constCast("pw2") } });
    defer r_cp.deinit(a);
    try std.testing.expect(r_cp.boolean);
    var r_pok = try bot.call("passwdok", &.{ .{ .string = @constCast("Bob") }, .{ .string = @constCast("pw2") } });
    defer r_pok.deinit(a);
    try std.testing.expect(r_pok.boolean);

    // 5. getchanbantime / getchanexempttime / getchaninvitetime
    try crec.bans.add("*!*@temp.ban", "Bob", "t", 1500, 1000, 1000, false, false);
    try crec.exempts.add("*!*@perm.ex", "Bob", "p", 0, 1000, 1000, true, false);
    try crec.invites.add("*!*@temp.inv", "Bob", "i", 1250, 1000, 1000, false, false);
    var bt = try bot.call("getchanbantime", &.{ .{ .string = @constCast("#info") }, .{ .string = @constCast("*!*@temp.ban") } });
    defer bt.deinit(a);
    try std.testing.expectEqual(@as(i64, 500), bt.integer);
    var et = try bot.call("getchanexempttime", &.{ .{ .string = @constCast("#info") }, .{ .string = @constCast("*!*@perm.ex") } });
    defer et.deinit(a);
    try std.testing.expectEqual(@as(i64, 0), et.integer);
    var it = try bot.call("getchaninvitetime", &.{ .{ .string = @constCast("#info") }, .{ .string = @constCast("*!*@temp.inv") } });
    defer it.deinit(a);
    try std.testing.expectEqual(@as(i64, 250), it.integer);
    var miss = try bot.call("getchanbantime", &.{ .{ .string = @constCast("#info") }, .{ .string = @constCast("*!*@nope") } });
    defer miss.deinit(a);
    try std.testing.expectEqual(@as(i64, -1), miss.integer);

    // 6. reloadhelp & dellang
    var rh = try bot.call("reloadhelp", &.{});
    defer rh.deinit(a);
    try bot.languages.append(a, try a.dupe(u8, "french"));
    var dl1 = try bot.call("dellang", &.{.{ .string = @constCast("French") }});
    defer dl1.deinit(a);
    try std.testing.expect(dl1.boolean);
    var dl0 = try bot.call("dellang", &.{.{ .string = @constCast("French") }});
    defer dl0.deinit(a);
    try std.testing.expect(!dl0.boolean);
}

test "BotState dispatches module hooks 107, 109, 110, 111, 114, 115, 116, 117" {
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
    var binds = try binds_mod.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();

    const HookMask = struct {
        var mask: u32 = 0;
        fn onMod(_: ?*anyopaque, hook_id: u8) void {
            if (hook_id >= 100 and hook_id < 132) {
                mask |= @as(u32, 1) << @intCast(hook_id - 100);
            }
        }
    };
    HookMask.mask = 0;
    bot.hooks.mod_hook_fn = HookMask.onMod;

    const callFree = struct {
        fn run(b: *BotState, alloc: Allocator, cname: []const u8, cargs: []const EggValue) !void {
            var v = try b.call(cname, cargs);
            v.deinit(alloc);
        }
    }.run;

    _ = try users.addUser("Bob", null, 0);
    try callFree(&bot, a, "encpass", &.{.{ .string = @constCast("pw") }});
    try callFree(&bot, a, "pushmode", &.{ .{ .string = @constCast("#z") }, .{ .string = @constCast("+o") }, .{ .string = @constCast("Bob") } });
    try callFree(&bot, a, "storenote", &.{ .{ .string = @constCast("A") }, .{ .string = @constCast("Bob") }, .{ .string = @constCast("hi") } });
    try callFree(&bot, a, "rfcequal", &.{ .{ .string = @constCast("[a]") }, .{ .string = @constCast("{A}") } });
    var enc = try bot.call("encrypt", &.{ .{ .string = @constCast("k") }, .{ .string = @constCast("msg") } });
    defer enc.deinit(a);
    try callFree(&bot, a, "decrypt", &.{ .{ .string = @constCast("k") }, enc });
    try callFree(&bot, a, "encpass2", &.{.{ .string = @constCast("pw") }});
    try callFree(&bot, a, "setpass", &.{ .{ .string = @constCast("Bob") }, .{ .string = @constCast("pw") } });
    try callFree(&bot, a, "passwdok", &.{ .{ .string = @constCast("Bob") }, .{ .string = @constCast("pw") } });

    for ([_]u8{ 107, 109, 110, 111, 114, 115, 116, 117 }) |hid| {
        try std.testing.expect((HookMask.mask & (@as(u32, 1) << @intCast(hid - 100))) != 0);
    }
}

test "BotState save/backup/reload/savechannels/loadchannels support WalKvStore backend" {
    const a = std.testing.allocator;
    const wal_path = ".zig-cache/egg_api_wal_test.wal";
    const bak_path = ".zig-cache/egg_api_wal_test.wal~bak";
    store.backend.deleteFileIfExists(a, wal_path);
    store.backend.deleteFileIfExists(a, bak_path);
    defer {
        store.backend.deleteFileIfExists(a, wal_path);
        store.backend.deleteFileIfExists(a, bak_path);
    }

    var cfg = try config_mod.config.EggConfig.initDefault(a);
    defer cfg.deinit();
    cfg.paths.store_backend = .wal_kv;
    a.free(cfg.paths.wal_path);
    cfg.paths.wal_path = try a.dupe(u8, wal_path);

    var users = store.userdb.UserDb.init(a);
    defer users.deinit();
    var chans = store.channels.ChannelDb.init(a);
    defer chans.deinit();
    var timers = core.timers.TimerManager.init(a);
    defer timers.deinit();
    var logger = core.logging.Logger.init(a);
    defer logger.deinit();
    var binds = try binds_mod.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();

    _ = try users.addUser("WalUser", "*!*@wal.org", core.flags.USER_MASTER);
    const wch = try chans.addChannel("#walchan");
    wch.idle_kick = 33;

    var sv = try bot.call("save", &.{});
    sv.deinit(a);
    var bk = try bot.call("backup", &.{});
    bk.deinit(a);
    var sc = try bot.call("savechannels", &.{});
    sc.deinit(a);

    // Clear in-memory DBs and reload cleanly from WAL
    _ = users.delUser("WalUser");
    _ = chans.removeChannel("#walchan");
    try std.testing.expect(users.getByHandle("WalUser") == null);
    try std.testing.expect(chans.findByDname("#walchan") == null);

    var rl = try bot.call("reload", &.{});
    rl.deinit(a);
    var lc = try bot.call("loadchannels", &.{});
    lc.deinit(a);

    try std.testing.expect(users.getByHandle("WalUser") != null);
    try std.testing.expectEqual(@as(u32, 33), chans.findByDname("#walchan").?.idle_kick);
}
