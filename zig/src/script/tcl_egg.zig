// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop Tcl command bindings & runtime bridge (`src/tcl*.c` parity) over the
//! pure-Zig Tcl 9.1 interpreter (`tcl.zig`, with Tcl 8.x compatibility layer in
//! `tcl_compat.zig`) and unified `BotState` (`egg_api.zig`).

const std = @import("std");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const store = @import("../store/root.zig");
const binds_mod = @import("binds.zig");
const egg_api = @import("egg_api.zig");
const tcl = @import("tcl.zig");

pub const UdefKind = enum { flag, int, str };

pub const ExtCmdEntry = struct {
    func: egg_api.ScriptExtCmdFn,
    ctx: ?*anyopaque,
};

pub const PendingTclDns = struct {
    engine: *TclEngine,
    req_id: u64,
    target: []u8,
    cb_proc: []u8,
    extra: [][]u8,

    pub fn deinit(self: *PendingTclDns, allocator: std.mem.Allocator) void {
        allocator.free(self.target);
        allocator.free(self.cb_proc);
        for (self.extra) |ex| allocator.free(ex);
        allocator.free(self.extra);
        allocator.destroy(self);
    }
};

pub const TclEngine = struct {
    allocator: std.mem.Allocator,
    interp: tcl.Interp,
    bot: *egg_api.BotState,
    worker_pool: ?*net.worker_pool.WorkerPool = null,
    shutting_down: bool = false,
    dns_req_seq: u64 = 0,
    pending_dns: std.ArrayList(*PendingTclDns) = .empty,
    udef_defs: std.StringHashMapUnmanaged(UdefKind) = .{},
    ext_cmds: std.StringHashMapUnmanaged(ExtCmdEntry) = .{},

    pub fn init(allocator: std.mem.Allocator, bot: *egg_api.BotState) !*TclEngine {
        const self = try allocator.create(TclEngine);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .interp = try tcl.Interp.init(allocator),
            .bot = bot,
        };
        errdefer self.interp.deinit();

        try self.syncGlobals();
        try self.registerEggCommands();
        const pkg_res = try self.interp.eval("package provide eggdrop 1.10.1");
        self.allocator.free(pkg_res);

        bot.binds.tcl_dispatcher = dispatchTclBind;
        bot.binds.tcl_ctx = self;
        if (bot.hooks.eval_script_fn == null) {
            bot.hooks.ctx = self;
            bot.hooks.eval_script_fn = hookEvalScript;
        }
        bot.hooks.script_ctx = self;
        bot.hooks.add_script_cmd_fn = hookAddExtCmd;
        bot.hooks.rem_script_cmd_fn = hookRemExtCmd;
        return self;
    }

    pub fn deinit(self: *TclEngine) void {
        if (self.bot.hooks.script_ctx == @as(?*anyopaque, self)) {
            if (self.bot.hooks.add_script_cmd_fn == hookAddExtCmd) self.bot.hooks.add_script_cmd_fn = null;
            if (self.bot.hooks.rem_script_cmd_fn == hookRemExtCmd) self.bot.hooks.rem_script_cmd_fn = null;
            self.bot.hooks.script_ctx = null;
        }
        if (self.bot.hooks.ctx == @as(?*anyopaque, self)) {
            if (self.bot.hooks.eval_script_fn == hookEvalScript) self.bot.hooks.eval_script_fn = null;
            self.bot.hooks.ctx = null;
        }
        if (self.bot.binds.tcl_ctx == @as(?*anyopaque, self)) {
            self.bot.binds.tcl_dispatcher = null;
            self.bot.binds.tcl_ctx = null;
        }
        var it = self.udef_defs.iterator();
        while (it.next()) |e| self.allocator.free(e.key_ptr.*);
        self.udef_defs.deinit(self.allocator);

        var eit = self.ext_cmds.iterator();
        while (eit.next()) |e| self.allocator.free(e.key_ptr.*);
        self.ext_cmds.deinit(self.allocator);

        for (self.pending_dns.items) |pd| pd.deinit(self.allocator);
        self.pending_dns.deinit(self.allocator);

        self.interp.deinit();
        self.allocator.destroy(self);
    }

    fn hookEvalScript(ctx: ?*anyopaque, allocator: std.mem.Allocator, code: []const u8) anyerror![]u8 {
        const self: *TclEngine = @ptrCast(@alignCast(ctx.?));
        const res = try self.eval(code);
        defer self.allocator.free(res);
        return allocator.dupe(u8, res);
    }

    fn hookAddExtCmd(ctx: ?*anyopaque, name: []const u8, func: egg_api.ScriptExtCmdFn, cmd_ctx: ?*anyopaque) anyerror!void {
        const self: *TclEngine = @ptrCast(@alignCast(ctx.?));
        if (self.ext_cmds.getPtr(name)) |slot| {
            slot.* = .{ .func = func, .ctx = cmd_ctx };
        } else {
            const k = try self.allocator.dupe(u8, name);
            errdefer self.allocator.free(k);
            try self.ext_cmds.put(self.allocator, k, .{ .func = func, .ctx = cmd_ctx });
        }
        try self.interp.registerCommand(name, extCmdTrampoline, self);
    }

    fn hookRemExtCmd(ctx: ?*anyopaque, name: []const u8) void {
        const self: *TclEngine = @ptrCast(@alignCast(ctx.?));
        self.interp.unregisterCommand(name);
        if (self.ext_cmds.fetchRemove(name)) |kv| self.allocator.free(kv.key);
    }

    pub fn syncGlobals(self: *TclEngine) !void {
        try self.interp.setGlobalVar("nick", self.bot.config.bot.nick);
        try self.interp.setGlobalVar("botnick", self.bot.botnick);
        try self.interp.setGlobalVar("botname", self.bot.botname_str);
        try self.interp.setGlobalVar("altnick", self.bot.config.bot.altnick);
        try self.interp.setGlobalVar("username", self.bot.config.bot.username);
        try self.interp.setGlobalVar("realname", self.bot.config.bot.realname);
        try self.interp.setGlobalVar("admin", self.bot.config.bot.admin);
        try self.interp.setGlobalVar("network", self.bot.config.bot.network);
        try self.interp.setGlobalVar("owner", self.bot.config.bot.owner);
        try self.interp.setGlobalVar("userfile", self.bot.config.paths.userfile);
        try self.interp.setGlobalVar("chanfile", self.bot.config.paths.chanfile);
        try self.interp.setGlobalVar("help-path", self.bot.config.paths.help_path);
        try self.interp.setGlobalVar("text-path", self.bot.config.paths.text_path);
        try self.interp.setGlobalVar("mod-path", self.bot.config.paths.mod_path);
        try self.interp.setGlobalVar("notefile", self.bot.config.paths.notefile);
        try self.interp.setGlobalVar("version", "1.10.1 1100100 0");
        try self.interp.setGlobalVar("numversion", "1100100");
        try self.interp.setGlobalVar("server", self.bot.server_addr);
        try self.interp.setGlobalVar("server-online", "0");
        const up = try std.fmt.allocPrint(self.allocator, "{d}", .{self.bot.start_time_s});
        defer self.allocator.free(up);
        try self.interp.setGlobalVar("uptime", up);

        // Standard Eggdrop IRC/behaviour Tcl globals expected by shipped scripts (e.g. sentinel.tcl)
        const km = try std.fmt.allocPrint(self.allocator, "{d}", .{self.bot.config.irc.kick_method});
        defer self.allocator.free(km);
        try self.interp.setGlobalVar("kick-method", km);
        try self.interp.setGlobalVar("modes-per-line", "6");
        try self.interp.setGlobalVar("keep-nick", if (self.bot.config.irc.keep_nick) "1" else "0");
        try self.interp.setGlobalVar("learn-users", if (self.bot.config.irc.learn_users) "1" else "0");
        try self.interp.setGlobalVar("trigger-on-ignore", if (self.bot.config.behaviour.trigger_on_ignore) "1" else "0");
        try self.interp.setGlobalVar("botnet-nick", if (self.bot.config.bot.botnet_nick.len > 0) self.bot.config.bot.botnet_nick else self.bot.botnick);
        if (self.interp.getVar("init-server") == null) try self.interp.setGlobalVar("init-server", "");
        if (self.interp.getVar("strict-host") == null) try self.interp.setGlobalVar("strict-host", "0");
    }

    pub fn eval(self: *TclEngine, script: []const u8) ![]u8 {
        return self.interp.eval(script) catch |err| switch (err) {
            error.ReturnSignal => {
                self.interp.return_code = .ok;
                return self.allocator.dupe(u8, self.interp.result);
            },
            else => return err,
        };
    }

    pub fn setCompatMode(self: *TclEngine, mode: tcl.CompatMode) !void {
        try self.interp.setCompatMode(mode);
    }

    pub fn sourceFile(self: *TclEngine, path: []const u8) ![]u8 {
        return self.interp.invoke(&.{ "source", path });
    }

    pub fn sourceFileWithCompat(self: *TclEngine, path: []const u8, mode: tcl.CompatMode) ![]u8 {
        return self.interp.invoke(&.{ "source", "-compat", @tagName(mode), path });
    }

    fn registerEggCommands(self: *TclEngine) !void {
        // Unified `egg_api` surface
        for (egg_api.ALL_COMMAND_NAMES) |cname| {
            // Skip Python-only internals or Tcl builtins (`eval` stays Tcl's own `eval`)
            if (std.mem.eql(u8, cname, "__displayhook__") or
                std.mem.eql(u8, cname, "parse_tcl_list") or
                std.mem.eql(u8, cname, "parse_tcl_dict") or
                std.mem.eql(u8, cname, "eval") or
                std.mem.eql(u8, cname, "bind"))
            {
                continue;
            }
            try self.interp.registerCommand(cname, eggApiTrampoline, self);
        }

        // Tcl-specific Eggdrop commands
        try self.interp.registerCommand("bind", tclBind, self);
        try self.interp.registerCommand("unbind", tclUnbind, self);
        try self.interp.registerCommand("channel", tclChannel, self);
        try self.interp.registerCommand("setudef", tclSetUdef, self);
        try self.interp.registerCommand("renudef", tclRenUdef, self);
        try self.interp.registerCommand("deludef", tclDelUdef, self);
        try self.interp.registerCommand("getudefs", tclGetUdefs, self);
        try self.interp.registerCommand("dnslookup", tclDnsLookup, self);
        try self.interp.registerCommand("ircxautoowner", tclIrcxAutoOwner, self);
        try self.interp.registerCommand("loadhelp", tclLoadHelp, self);
        try self.interp.registerCommand("unloadhelp", tclUnloadHelp, self);
        try self.interp.registerCommand("addlang", tclAddLang, self);
        try self.interp.registerCommand("addlangsection", tclAddLang, self);
        try self.interp.registerCommand("dellangsection", tclDelLang, self);
        try self.interp.registerCommand("loadmodule", tclLoadModule, self);
        try self.interp.registerCommand("unloadmodule", tclUnloadModule, self);
    }

    fn dispatchTclBind(ctx: ?*anyopaque, proc_name: []const u8, args: []const []const u8) binds_mod.BindResult {
        const self: *TclEngine = @ptrCast(@alignCast(ctx.?));
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(self.allocator);
        argv.append(self.allocator, proc_name) catch return .nomatch;
        for (args) |a| argv.append(self.allocator, a) catch return .nomatch;

        const out = self.interp.invoke(argv.items) catch |err| {
            self.bot.logger.putLog(core.flags.LOG_MISC, "*", "Tcl bind error ({s}): {s} ({s})", .{
                proc_name, @errorName(err), self.interp.result,
            });
            return .ok;
        };
        defer self.allocator.free(out);

        if (std.mem.eql(u8, out, "1")) return .executed;
        return .ok;
    }
};

fn extCmdTrampoline(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    const cmd_name = args[0];
    const entry = engine.ext_cmds.get(cmd_name) orelse return interp.fail("invalid command name \"{s}\"", .{cmd_name});

    var egg_args = try interp.allocator.alloc(egg_api.EggValue, args.len - 1);
    defer interp.allocator.free(egg_args);
    for (args[1..], 0..) |a, i| {
        egg_args[i] = .{ .string = @constCast(a) };
    }

    var res = entry.func(entry.ctx, engine.bot.allocator, egg_args) catch |err| {
        return interp.fail("{s}: {s}", .{ cmd_name, @errorName(err) });
    };
    defer res.deinit(engine.bot.allocator);
    return res.toStringAlloc(interp.allocator);
}

fn eggApiTrampoline(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    const cmd_name = args[0];

    var egg_args = try interp.allocator.alloc(egg_api.EggValue, args.len - 1);
    defer interp.allocator.free(egg_args);
    for (args[1..], 0..) |a, i| {
        egg_args[i] = .{ .string = @constCast(a) };
    }

    var res = engine.bot.call(cmd_name, egg_args) catch |err| {
        return interp.fail("eggdrop command \"{s}\" failed: {s}", .{ cmd_name, @errorName(err) });
    };
    defer res.deinit(engine.bot.allocator);

    // Special Eggdrop dict-list formatting for `ignorelist` / `banlist` in Tcl? Keep EggValue -> Tcl string!
    return res.toStringAlloc(interp.allocator);
}

fn tclBind(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    if (args.len < 4 or args.len > 5) return interp.fail("wrong # args: should be \"bind type flags mask ?proc?\"", .{});
    const btype = args[1];
    const bflags = args[2];
    const bmask = args[3];
    if (args.len == 4) {
        // 4-arg form in Eggdrop returns existing proc name bound to (type, mask) or empty
        const views = try engine.bot.binds.listBinds(interp.allocator, btype);
        defer interp.allocator.free(views);
        for (views) |v| {
            if (std.ascii.eqlIgnoreCase(v.mask, bmask)) {
                return interp.allocator.dupe(u8, v.proc_name);
            }
        }
        return interp.allocator.dupe(u8, "");
    }
    const proc_name = args[4];
    _ = engine.bot.binds.bindTcl(btype, bflags, bmask, proc_name) catch |err| {
        return interp.fail("bind {s} failed: {s}", .{ btype, @errorName(err) });
    };
    return interp.allocator.dupe(u8, bmask);
}

fn tclUnbind(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    if (args.len != 5) return interp.fail("wrong # args: should be \"unbind type flags mask proc\"", .{});
    const removed = engine.bot.binds.unbind(args[1], args[3], args[4]);
    _ = removed;
    return interp.allocator.dupe(u8, args[3]);
}

fn appendChannelSettingList(out: *std.ArrayList(u8), a: std.mem.Allocator, k: []const u8, v: []const u8) !void {
    if (out.items.len > 0) try out.append(a, ' ');
    try egg_api.appendTclListElem(out, a, k);
    try out.append(a, ' ');
    try egg_api.appendTclListElem(out, a, v);
}

fn formatChannelInfoAlloc(engine: *TclEngine, a: std.mem.Allocator, ch: *const store.channels.ChannelRecord) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);

    try appendChannelSettingList(&out, a, "chanmode", ch.chanmode);
    try out.print(a, " idle-kick {d} stopnethack-mode {d} revenge-mode {d}", .{
        ch.idle_kick, ch.stopnethack_mode, ch.revenge_mode,
    });
    try appendChannelSettingList(&out, a, "need-op", ch.need_op);
    try appendChannelSettingList(&out, a, "need-invite", ch.need_invite);
    try appendChannelSettingList(&out, a, "need-key", ch.need_key);
    try appendChannelSettingList(&out, a, "need-unban", ch.need_unban);
    try appendChannelSettingList(&out, a, "need-limit", ch.need_limit);
    try out.print(
        a,
        " flood-chan {d}:{d} flood-ctcp {d}:{d} flood-join {d}:{d} flood-kick {d}:{d} flood-deop {d}:{d} flood-nick {d}:{d}",
        .{
            ch.floods.chan.count, ch.floods.chan.seconds,
            ch.floods.ctcp.count, ch.floods.ctcp.seconds,
            ch.floods.join.count, ch.floods.join.seconds,
            ch.floods.kick.count, ch.floods.kick.seconds,
            ch.floods.deop.count, ch.floods.deop.seconds,
            ch.floods.nick.count, ch.floods.nick.seconds,
        },
    );
    try out.print(a, " aop-delay {d}:{d} ban-type {d} ban-time {d} exempt-time {d} invite-time {d} msg-rate {d}", .{
        ch.aop_min, ch.aop_max, ch.ban_type, ch.ban_time, ch.exempt_time, ch.invite_time, ch.msg_rate,
    });

    for (store.channels.ChannelFlags.ALL_FLAG_NAMES) |fname| {
        const val = ch.flags.getByName(fname) orelse false;
        try out.print(a, " {c}{s}", .{ if (val) @as(u8, '+') else @as(u8, '-'), fname });
    }

    var udef_it = engine.udef_defs.iterator();
    while (udef_it.next()) |ud| {
        const uname = ud.key_ptr.*;
        const kind = ud.value_ptr.*;
        if (ch.udef.get(uname)) |uv| {
            switch (uv) {
                .flag => |b| try out.print(a, " {c}{s}", .{ if (b) @as(u8, '+') else @as(u8, '-'), uname }),
                .int => |n| {
                    var nbuf: [32]u8 = undefined;
                    const ns = std.fmt.bufPrint(&nbuf, "{d}", .{n}) catch "0";
                    try appendChannelSettingList(&out, a, uname, ns);
                },
                .str => |s| try appendChannelSettingList(&out, a, uname, s),
            }
        } else {
            switch (kind) {
                .flag => try out.print(a, " -{s}", .{uname}),
                .int => try appendChannelSettingList(&out, a, uname, "0"),
                .str => try appendChannelSettingList(&out, a, uname, ""),
            }
        }
    }
    return out.toOwnedSlice(a);
}

fn applyChannelUdefTokens(engine: *TclEngine, ch: *store.channels.ChannelRecord, tokens: []const []const u8) !void {
    var i: usize = 0;
    while (i < tokens.len) {
        const tok = tokens[i];
        if (tok.len > 1 and (tok[0] == '+' or tok[0] == '-')) {
            const name = tok[1..];
            if (engine.udef_defs.get(name)) |k| {
                if (k == .flag) {
                    try ch.setUdef(name, .{ .flag = tok[0] == '+' });
                    i += 1;
                    continue;
                }
            }
        }
        if (i + 1 < tokens.len) {
            if (engine.udef_defs.get(tok)) |k| {
                const val = tokens[i + 1];
                switch (k) {
                    .flag => {
                        const b = std.mem.eql(u8, val, "1") or std.ascii.eqlIgnoreCase(val, "true");
                        try ch.setUdef(tok, .{ .flag = b });
                        i += 2;
                        continue;
                    },
                    .int => {
                        const n = std.fmt.parseInt(i64, val, 10) catch 0;
                        try ch.setUdef(tok, .{ .int = n });
                        i += 2;
                        continue;
                    },
                    .str => {
                        const s = try ch.allocator.dupe(u8, val);
                        errdefer ch.allocator.free(s);
                        try ch.setUdef(tok, .{ .str = s });
                        i += 2;
                        continue;
                    },
                }
            }
        }
        i += 1;
    }
}

fn tclChannel(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return interp.fail("wrong # args: should be \"channel subcommand ?arg ...?\"", .{});
    const sub = args[1];
    if (std.mem.eql(u8, sub, "add") and args.len >= 3) {
        const ch = engine.bot.channels.addChannel(args[2]) catch |err| {
            return interp.fail("channel add failed: {s}", .{@errorName(err)});
        };
        if (args.len >= 4 and args[3].len > 0) {
            var toks = try store.channels.splitTclTokens(interp.allocator, args[3]);
            defer {
                for (toks.items) |t| interp.allocator.free(t);
                toks.deinit(interp.allocator);
            }
            var slices: std.ArrayList([]const u8) = .empty;
            defer slices.deinit(interp.allocator);
            for (toks.items) |t| try slices.append(interp.allocator, t);
            try ch.applyTokens(slices.items);
            try applyChannelUdefTokens(engine, ch, slices.items);
        }
        return interp.allocator.dupe(u8, "");
    } else if (std.mem.eql(u8, sub, "set") and args.len >= 4) {
        const ch = engine.bot.channels.findByDname(args[2]) orelse return interp.fail("no such channel {s}", .{args[2]});
        try ch.applyTokens(args[3..]);
        try applyChannelUdefTokens(engine, ch, args[3..]);
        const empty_fr = core.flags.FlagRecord{};
        for (args[3..]) |tok| {
            _ = engine.bot.binds.trigger("chanset", ch.dname, &empty_fr, .{}, &.{ ch.dname, tok });
        }
        return interp.allocator.dupe(u8, "");
    } else if (std.mem.eql(u8, sub, "remove") and args.len >= 3) {
        _ = engine.bot.channels.removeChannel(args[2]);
        return interp.allocator.dupe(u8, "");
    } else if (std.mem.eql(u8, sub, "info") and args.len >= 3) {
        const ch = engine.bot.channels.findByDname(args[2]) orelse return interp.fail("no such channel {s}", .{args[2]});
        return formatChannelInfoAlloc(engine, interp.allocator, ch);
    } else if (std.mem.eql(u8, sub, "get") and args.len >= 4) {
        const ch = engine.bot.channels.findByDname(args[2]) orelse return interp.fail("no such channel {s}", .{args[2]});
        const key = args[3];
        if (std.mem.eql(u8, key, "chanmode")) return interp.allocator.dupe(u8, ch.chanmode);
        if (std.mem.eql(u8, key, "idle-kick")) return std.fmt.allocPrint(interp.allocator, "{d}", .{ch.idle_kick});
        if (std.mem.eql(u8, key, "stopnethack-mode")) return std.fmt.allocPrint(interp.allocator, "{d}", .{ch.stopnethack_mode});
        if (std.mem.eql(u8, key, "revenge-mode")) return std.fmt.allocPrint(interp.allocator, "{d}", .{ch.revenge_mode});
        if (std.mem.eql(u8, key, "need-op")) return interp.allocator.dupe(u8, ch.need_op);
        if (std.mem.eql(u8, key, "need-invite")) return interp.allocator.dupe(u8, ch.need_invite);
        if (std.mem.eql(u8, key, "need-key")) return interp.allocator.dupe(u8, ch.need_key);
        if (std.mem.eql(u8, key, "need-unban")) return interp.allocator.dupe(u8, ch.need_unban);
        if (std.mem.eql(u8, key, "need-limit")) return interp.allocator.dupe(u8, ch.need_limit);
        if (std.mem.eql(u8, key, "flood-chan")) return std.fmt.allocPrint(interp.allocator, "{d}:{d}", .{ ch.floods.chan.count, ch.floods.chan.seconds });
        if (std.mem.eql(u8, key, "flood-ctcp")) return std.fmt.allocPrint(interp.allocator, "{d}:{d}", .{ ch.floods.ctcp.count, ch.floods.ctcp.seconds });
        if (std.mem.eql(u8, key, "flood-join")) return std.fmt.allocPrint(interp.allocator, "{d}:{d}", .{ ch.floods.join.count, ch.floods.join.seconds });
        if (std.mem.eql(u8, key, "flood-kick")) return std.fmt.allocPrint(interp.allocator, "{d}:{d}", .{ ch.floods.kick.count, ch.floods.kick.seconds });
        if (std.mem.eql(u8, key, "flood-deop")) return std.fmt.allocPrint(interp.allocator, "{d}:{d}", .{ ch.floods.deop.count, ch.floods.deop.seconds });
        if (std.mem.eql(u8, key, "flood-nick")) return std.fmt.allocPrint(interp.allocator, "{d}:{d}", .{ ch.floods.nick.count, ch.floods.nick.seconds });
        if (std.mem.eql(u8, key, "aop-delay")) return std.fmt.allocPrint(interp.allocator, "{d}:{d}", .{ ch.aop_min, ch.aop_max });
        if (std.mem.eql(u8, key, "ban-type")) return std.fmt.allocPrint(interp.allocator, "{d}", .{ch.ban_type});
        if (std.mem.eql(u8, key, "ban-time")) return std.fmt.allocPrint(interp.allocator, "{d}", .{ch.ban_time});
        if (std.mem.eql(u8, key, "exempt-time")) return std.fmt.allocPrint(interp.allocator, "{d}", .{ch.exempt_time});
        if (std.mem.eql(u8, key, "invite-time")) return std.fmt.allocPrint(interp.allocator, "{d}", .{ch.invite_time});
        if (std.mem.eql(u8, key, "msg-rate")) return std.fmt.allocPrint(interp.allocator, "{d}", .{ch.msg_rate});
        if (ch.flags.getByName(key)) |b| return interp.allocator.dupe(u8, if (b) "1" else "0");
        if (ch.udef.get(key)) |uv| {
            return switch (uv) {
                .flag => |b| interp.allocator.dupe(u8, if (b) "1" else "0"),
                .int => |n| std.fmt.allocPrint(interp.allocator, "{d}", .{n}),
                .str => |s| interp.allocator.dupe(u8, s),
            };
        }
        if (engine.udef_defs.get(key)) |ukind| {
            return switch (ukind) {
                .flag, .int => interp.allocator.dupe(u8, "0"),
                .str => interp.allocator.dupe(u8, ""),
            };
        }
        return interp.allocator.dupe(u8, "");
    }
    return interp.allocator.dupe(u8, "");
}

fn parseUdefKind(s: []const u8) ?UdefKind {
    if (std.mem.eql(u8, s, "flag")) return .flag;
    if (std.mem.eql(u8, s, "int")) return .int;
    if (std.mem.eql(u8, s, "str")) return .str;
    return null;
}

fn tclSetUdef(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    if (args.len != 3) return interp.fail("wrong # args: should be \"setudef flag|int|str name\"", .{});
    const kind = parseUdefKind(args[1]) orelse return interp.fail("invalid udef type \"{s}\": must be flag, int, or str", .{args[1]});
    if (!engine.udef_defs.contains(args[2])) {
        try engine.udef_defs.put(engine.allocator, try engine.allocator.dupe(u8, args[2]), kind);
    }
    return interp.allocator.dupe(u8, "");
}

fn tclRenUdef(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    if (args.len != 4) return interp.fail("wrong # args: should be \"renudef flag|int|str oldname newname\"", .{});
    const kind = parseUdefKind(args[1]) orelse return interp.fail("invalid udef type \"{s}\"", .{args[1]});
    if (engine.udef_defs.fetchRemove(args[2])) |kv| {
        engine.allocator.free(kv.key);
        if (!engine.udef_defs.contains(args[3])) {
            try engine.udef_defs.put(engine.allocator, try engine.allocator.dupe(u8, args[3]), kind);
        }
        for (engine.bot.channels.channels.items) |ch| {
            if (ch.udef.fetchRemove(args[2])) |ckv| {
                ch.allocator.free(ckv.key);
                const kdup = try ch.allocator.dupe(u8, args[3]);
                try ch.udef.put(ch.allocator, kdup, ckv.value);
            }
        }
    }
    return interp.allocator.dupe(u8, "");
}

fn tclDelUdef(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    if (args.len != 3) return interp.fail("wrong # args: should be \"deludef flag|int|str name\"", .{});
    _ = parseUdefKind(args[1]) orelse return interp.fail("invalid udef type \"{s}\"", .{args[1]});
    if (engine.udef_defs.fetchRemove(args[2])) |kv| {
        engine.allocator.free(kv.key);
        for (engine.bot.channels.channels.items) |ch| {
            if (ch.udef.fetchRemove(args[2])) |ckv| {
                ch.allocator.free(ckv.key);
                var val = ckv.value;
                val.deinit(ch.allocator);
            }
        }
    }
    return interp.allocator.dupe(u8, "");
}

fn tclGetUdefs(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    if (args.len > 2) return interp.fail("wrong # args: should be \"getudefs ?flag|int|str?\"", .{});
    const filter_kind: ?UdefKind = if (args.len == 2)
        (parseUdefKind(args[1]) orelse return interp.fail("invalid udef type \"{s}\"", .{args[1]}))
    else
        null;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(interp.allocator);
    var it = engine.udef_defs.iterator();
    while (it.next()) |e| {
        if (filter_kind) |fk| {
            if (e.value_ptr.* != fk) continue;
        }
        if (out.items.len > 0) try out.append(interp.allocator, ' ');
        try egg_api.appendTclListElem(&out, interp.allocator, e.key_ptr.*);
    }
    return out.toOwnedSlice(interp.allocator);
}

    fn invokeDnsCallback(engine: *TclEngine, pd: *PendingTclDns, ip_str: []const u8, host_str: []const u8, status_str: []const u8) void {
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(engine.allocator);
        argv.append(engine.allocator, pd.cb_proc) catch return;
        argv.append(engine.allocator, ip_str) catch return;
        argv.append(engine.allocator, host_str) catch return;
        argv.append(engine.allocator, status_str) catch return;
        for (pd.extra) |a| argv.append(engine.allocator, a) catch return;
        const out = engine.interp.invoke(argv.items) catch |err| {
            engine.bot.logger.putLog(core.flags.LOG_MISC, "*", "Tcl dnslookup callback error ({s}): {s} ({s})", .{
                pd.cb_proc, @errorName(err), engine.interp.result,
            });
            return;
        };
        engine.allocator.free(out);
    }

    fn takePendingDns(engine: *TclEngine, pd: *PendingTclDns) void {
        for (engine.pending_dns.items, 0..) |item, idx| {
            if (item == pd) {
                _ = engine.pending_dns.orderedRemove(idx);
                break;
            }
        }
    }

    fn onAsyncHostResolved(raw: ?*anyopaque, req_id: u64, _: []const u8, addr_opt: ?core.cidr.IpAddr) void {
        const pd: *PendingTclDns = @ptrCast(@alignCast(raw.?));
        const engine = pd.engine;
        takePendingDns(engine, pd);
        defer pd.deinit(engine.allocator);
        if (engine.shutting_down or pd.req_id != req_id) return;
        var ipbuf: [64]u8 = undefined;
        if (addr_opt) |ip| {
            const ip_str = ip.format(&ipbuf) catch "0.0.0.0";
            invokeDnsCallback(engine, pd, ip_str, pd.target, "1");
        } else {
            invokeDnsCallback(engine, pd, "0.0.0.0", pd.target, "0");
        }
    }

    fn onAsyncPtrResolved(raw: ?*anyopaque, req_id: u64, ip_str: []const u8, host_opt: ?[]const u8) void {
        const pd: *PendingTclDns = @ptrCast(@alignCast(raw.?));
        const engine = pd.engine;
        takePendingDns(engine, pd);
        defer pd.deinit(engine.allocator);
        if (engine.shutting_down or pd.req_id != req_id) return;
        invokeDnsCallback(engine, pd, ip_str, host_opt orelse ip_str, "1");
    }

fn tclDnsLookup(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    if (args.len < 3) return interp.fail("wrong # args: should be \"dnslookup ip-or-host callback ?arg ...?\"", .{});
    const target = args[1];
    const cb_proc = args[2];
    const extra = args[3..];

    if (engine.worker_pool) |wp| {
        engine.dns_req_seq +%= 1;
        const req_id = engine.dns_req_seq;
        const pd = try engine.allocator.create(PendingTclDns);
        errdefer engine.allocator.destroy(pd);
        const ex_slice = try engine.allocator.alloc([]u8, extra.len);
        var filled: usize = 0;
        errdefer {
            for (ex_slice[0..filled]) |s| engine.allocator.free(s);
            engine.allocator.free(ex_slice);
        }
        for (extra, 0..) |ea, idx| {
            ex_slice[idx] = try engine.allocator.dupe(u8, ea);
            filled += 1;
        }
        const tdup = try engine.allocator.dupe(u8, target);
        errdefer engine.allocator.free(tdup);
        const cbdup = try engine.allocator.dupe(u8, cb_proc);
        errdefer engine.allocator.free(cbdup);
        pd.* = .{
            .engine = engine,
            .req_id = req_id,
            .target = tdup,
            .cb_proc = cbdup,
            .extra = ex_slice,
        };
        try engine.pending_dns.append(engine.allocator, pd);

        if (core.cidr.IpAddr.parse(target)) |ip| {
            if (engine.bot.hooks.mod_hook_fn) |mf| mf(engine.bot.hooks.mod_ctx, 112); // HOOK_DNS_HOSTBYIP
            var ipbuf: [64]u8 = undefined;
            const ip_fmt = ip.format(&ipbuf) catch target;
            wp.resolvePtrAsync(ip, ip_fmt, req_id, onAsyncPtrResolved, pd) catch {
                takePendingDns(engine, pd);
                pd.deinit(engine.allocator);
                return interp.fail("dnslookup dispatch failed", .{});
            };
        } else {
            if (engine.bot.hooks.mod_hook_fn) |mf| mf(engine.bot.hooks.mod_ctx, 113); // HOOK_DNS_IPBYHOST
            _ = wp.resolveHostAsync(target, engine.bot.config.network.prefer_ipv6, req_id, onAsyncHostResolved, pd) catch {
                takePendingDns(engine, pd);
                pd.deinit(engine.allocator);
                return interp.fail("dnslookup dispatch failed", .{});
            };
        }
        return interp.allocator.dupe(u8, "");
    }

    var ipbuf: [64]u8 = undefined;
    var ip_str: []const u8 = target;
    var host_str: []const u8 = target;
    var status_str: []const u8 = "0";
    var owned_host: ?[]u8 = null;
    defer if (owned_host) |h| interp.allocator.free(h);

    if (core.cidr.IpAddr.parse(target)) |ip| {
        if (engine.bot.hooks.mod_hook_fn) |mf| mf(engine.bot.hooks.mod_ctx, 112); // HOOK_DNS_HOSTBYIP
        ip_str = ip.format(&ipbuf) catch target;
        if (net.dns.resolvePtrSync(interp.allocator, ip) catch null) |ptr| {
            owned_host = ptr;
            host_str = ptr;
            status_str = "1";
        } else {
            host_str = ip_str;
            status_str = "1";
        }
    } else {
        if (engine.bot.hooks.mod_hook_fn) |mf| mf(engine.bot.hooks.mod_ctx, 113); // HOOK_DNS_IPBYHOST
        if (net.dns.resolveHostSync(interp.allocator, target, engine.bot.config.network.prefer_ipv6) catch null) |ip| {
            ip_str = ip.format(&ipbuf) catch target;
            status_str = "1";
        } else {
            ip_str = "0.0.0.0";
            status_str = "0";
        }
    }

    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(interp.allocator);
    try argv.append(interp.allocator, cb_proc);
    try argv.append(interp.allocator, ip_str);
    try argv.append(interp.allocator, host_str);
    try argv.append(interp.allocator, status_str);
    for (extra) |a| try argv.append(interp.allocator, a);

    const out = try interp.invoke(argv.items);
    interp.allocator.free(out);
    return interp.allocator.dupe(u8, "");
}

fn tclLoadHelp(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    if (args.len != 2) return interp.fail("wrong # args: should be \"loadhelp helpfile\"", .{});
    for (engine.bot.help_files.items) |h| {
        if (std.mem.eql(u8, h, args[1])) return interp.allocator.dupe(u8, "");
    }
    try engine.bot.help_files.append(engine.bot.allocator, try engine.bot.allocator.dupe(u8, args[1]));
    return interp.allocator.dupe(u8, "");
}

fn tclUnloadHelp(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    if (args.len != 2) return interp.fail("wrong # args: should be \"unloadhelp helpfile\"", .{});
    var i: usize = 0;
    while (i < engine.bot.help_files.items.len) {
        if (std.mem.eql(u8, engine.bot.help_files.items[i], args[1])) {
            engine.bot.allocator.free(engine.bot.help_files.orderedRemove(i));
        } else i += 1;
    }
    return interp.allocator.dupe(u8, "");
}

fn tclAddLang(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return interp.fail("wrong # args: should be \"{s} lang\"", .{args[0]});
    for (engine.bot.languages.items) |l| {
        if (std.ascii.eqlIgnoreCase(l, args[1])) return interp.allocator.dupe(u8, "");
    }
    try engine.bot.languages.append(engine.bot.allocator, try engine.bot.allocator.dupe(u8, args[1]));
    return interp.allocator.dupe(u8, "");
}

fn tclDelLang(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    if (args.len != 2) return interp.fail("wrong # args: should be \"dellangsection lang\"", .{});
    var i: usize = 0;
    while (i < engine.bot.languages.items.len) {
        if (std.ascii.eqlIgnoreCase(engine.bot.languages.items[i], args[1])) {
            engine.bot.allocator.free(engine.bot.languages.orderedRemove(i));
        } else i += 1;
    }
    return interp.allocator.dupe(u8, "");
}

fn tclIrcxAutoOwner(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    if (args.len < 4) return interp.fail("wrong # args", .{});
    if (engine.bot.channels.findByDname(args[1])) |ch| {
        const key_dup = try ch.allocator.dupe(u8, args[2]);
        ch.allocator.free(ch.ircx_ownerkey);
        ch.ircx_ownerkey = key_dup;
        ch.ircx_create = !std.mem.eql(u8, args[3], "0");
        if (args.len >= 5) {
            const mdup = try ch.allocator.dupe(u8, args[4]);
            ch.allocator.free(ch.ircx_create_modes);
            ch.ircx_create_modes = mdup;
        }
    }
    return interp.allocator.dupe(u8, "");
}

fn tclLoadModule(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    return eggApiTrampoline(interp, ctx, args);
}

fn tclUnloadModule(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    return eggApiTrampoline(interp, ctx, args);
}

// ---------------------------------------------------------------------------
// Tests (including real shipped Eggdrop Tcl scripts!)
// ---------------------------------------------------------------------------

const config_mod = @import("../config/root.zig");

fn makeTestContext(allocator: std.mem.Allocator) !struct {
    cfg: config_mod.config.EggConfig,
    users: store.userdb.UserDb,
    chans: store.channels.ChannelDb,
    timers: core.timers.TimerManager,
    logger: core.logging.Logger,
    binds: binds_mod.BindRegistry,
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
        .binds = try binds_mod.BindRegistry.initDefaults(allocator),
        .traffic = .{},
    };
}

test "TclEngine bind trigger, putserv, adduser/chattr/matchattr, and channel commands" {
    const a = std.testing.allocator;
    var ctx = try makeTestContext(a);
    defer ctx.deinit();

    var bot = try egg_api.BotState.init(a, &ctx.cfg, &ctx.users, &ctx.chans, &ctx.timers, &ctx.logger, &ctx.binds, &ctx.traffic);
    defer bot.deinit();

    const eng = try TclEngine.init(a, &bot);
    defer eng.deinit();

    const script =
        \\adduser Alice alice!*@trusted.example
        \\chattr Alice +mo
        \\channel add #eggdrop { +bitch chanmode +nt }
        \\bind pub o "!greet" pub:greet
        \\proc pub:greet {nick uhost hand chan text} {
        \\  putserv "PRIVMSG $chan :Hello $nick ($hand)!"
        \\  return 1
        \\}
        \\matchattr Alice o
    ;
    const out = try eng.eval(script);
    defer a.free(out);
    try std.testing.expectEqualStrings("1", out);

    // Trigger `pub` bind
    const op_flags = core.flags.FlagRecord{
        .match = core.flags.FR_GLOBAL | core.flags.FR_CHAN,
        .global = core.flags.USER_OP,
    };
    const bres = ctx.binds.trigger("pub", "!greet", &op_flags, .{}, &.{ "AliceNick", "alice@trusted", "Alice", "#eggdrop", "hi" });
    try std.testing.expectEqual(binds_mod.BindResult.executed, bres);
    try std.testing.expectEqual(@as(usize, 1), bot.server_queue.items.len);
    try std.testing.expectEqualStrings("PRIVMSG #eggdrop :Hello AliceNick (Alice)!", bot.server_queue.items[0]);
}

test "TclEngine executes real shipped Eggdrop Tcl scripts (action.fix.tcl, dccwhois.tcl, alltools.tcl, compat.tcl)" {
    const a = std.testing.allocator;
    var ctx = try makeTestContext(a);
    defer ctx.deinit();

    var bot = try egg_api.BotState.init(a, &ctx.cfg, &ctx.users, &ctx.chans, &ctx.timers, &ctx.logger, &ctx.binds, &ctx.traffic);
    defer bot.deinit();
    try bot.setVar("owner", "Alice, Bob");
    bot.now_override_s = 1_700_000_000;

    const eng = try TclEngine.init(a, &bot);
    defer eng.deinit();

    // Pre-register built-in *dcc:whois to test dccwhois.tcl bind rewriting
    _ = try ctx.binds.bindTcl("dcc", "to|o", "whois", "*dcc:whois");

    // 1. action.fix.tcl
    if (store.backend.fileExists("../scripts/action.fix.tcl")) {
        const r = try eng.sourceFile("../scripts/action.fix.tcl");
        a.free(r);
        const filt_res = try eng.eval("filt:dcc_action 1 \"\x01ACTION dances around\x01\"");
        defer a.free(filt_res);
        try std.testing.expectEqualStrings(".me dances around", filt_res);
    }

    // 2. dccwhois.tcl
    if (store.backend.fileExists("../scripts/dccwhois.tcl")) {
        const r = try eng.sourceFile("../scripts/dccwhois.tcl");
        a.free(r);
        try std.testing.expectEqualStrings("to|o", eng.interp.getVar("dccwhois_flags").?);
    }

    // 3. alltools.tcl
    if (store.backend.fileExists("../scripts/alltools.tcl")) {
        const r = try eng.sourceFile("../scripts/alltools.tcl");
        a.free(r);
        const r2 = try eng.eval("list [isnumber 12345] [isnumber 12a45] [ordnumber 23] [testip 192.168.1.5] [testip 999.1.1.1] [number_to_number 7]");
        defer a.free(r2);
        try std.testing.expectEqualStrings("1 0 23rd 1 0 Seven", r2);
    }

    // 4. compat.tcl
    if (store.backend.fileExists("../scripts/compat.tcl")) {
        const r = try eng.sourceFile("../scripts/compat.tcl");
        a.free(r);
        _ = try ctx.users.addUser("Alice", null, core.flags.USER_OWNER);
        const r2 = try eng.eval("setemail Alice alice@zigdrop.org; list [getemail Alice] [string length [date]]");
        defer a.free(r2);
        try std.testing.expect(std.mem.startsWith(u8, r2, "alice@zigdrop.org "));
    }
}

test "TclEngine loads and runs multiple shipped and Eggheads Tcl scripts simultaneously" {
    const a = std.testing.allocator;
    var ctx = try makeTestContext(a);
    defer ctx.deinit();

    var bot = try egg_api.BotState.init(a, &ctx.cfg, &ctx.users, &ctx.chans, &ctx.timers, &ctx.logger, &ctx.binds, &ctx.traffic);
    defer bot.deinit();
    try bot.setVar("owner", "Alice, Bob");
    bot.now_override_s = 1_700_000_000;

    const eng = try TclEngine.init(a, &bot);
    defer eng.deinit();

    // Common Eggdrop config variables expected by multiple scripts
    _ = try ctx.binds.bindTcl("dcc", "to|o", "whois", "*dcc:whois");
    _ = try ctx.chans.addChannel("#zigdrop");
    const setup_out = try eng.eval(
        \\set init-server ""
        \\set keep-nick 1
        \\set acrostartcmd "!acro"
        \\set peak_flags "-"
        \\set ai_msgbots 0
        \\set ai_msgs {"hi"}
        \\set ai_time 10
        \\set ai_uidle 5
        \\set cl_timer 0
        \\set cl_server 0
        \\set cl_grace 0
        \\set cl_log 0
        \\set cl_priority ""
        \\set compat(flags_to_use) "-"
        \\set compat(same_letter_percent) 5
        \\set compat(different_letter_percent) 2
    );
    a.free(setup_out);

    const multi_scripts = [_][]const u8{
        "../scripts/alltools.tcl",
        "../scripts/action.fix.tcl",
        "../scripts/compat.tcl",
        "../scripts/dccwhois.tcl",
        "../scripts/cmd_resolve.tcl",
        "../scripts/getops.tcl",
        "../scripts/klined.tcl",
        "../scripts/notes2.tcl",
        "../scripts/perf_track.tcl",
        "../scripts/ques5.tcl",
        "../scripts/quotepong.tcl",
        "../scripts/userinfo.tcl",
        "../scripts/sentinel.tcl",
        "../scripts/eggheads/slowvoice.tcl",
        "../scripts/eggheads/aidle.tcl",
        "../scripts/eggheads/chanlimit.tcl",
        "../scripts/eggheads/compatibility.tcl",
        "../scripts/eggheads/resolve.tcl",
        "../scripts/eggheads/acro.tcl",
        "../scripts/eggheads/badwords.tcl",
    };

    var loaded_count: usize = 0;
    for (multi_scripts) |spath| {
        if (!store.backend.fileExists(spath)) continue;
        const res = eng.sourceFile(spath) catch |err| {
            std.debug.print("FAILED sourcing {s}: {s} ({s})\n", .{ spath, @errorName(err), eng.interp.result });
            return err;
        };
        a.free(res);
        loaded_count += 1;
    }
    // Remove temp files created by klined.tcl / badwords.tcl test execution
    std.Io.Dir.cwd().deleteFile(std.testing.io, "klines") catch {};
    std.Io.Dir.cwd().deleteFile(std.testing.io, ".badwords.dat") catch {};
    try std.testing.expect(loaded_count >= 10);

    // Verify alltools + compat + multiple scripts share interpreter globals and procs seamlessly.
    try std.testing.expect(eng.interp.getVar("alltools_loaded") != null);
    try std.testing.expect(eng.interp.getVar("acrover") != null);
    const cross_eval = try eng.eval(
        \\set combo "[duration 90] | [ordnumber 3] | [string length [unixtime]]"
    );
    defer a.free(cross_eval);
    try std.testing.expect(std.mem.indexOf(u8, cross_eval, "1 minute 30 seconds | 3rd |") != null);

    // Trigger compatibility.tcl's `!compat` pub bind and slowvoice.tcl's channel mode udef cleanly.
    const set_compat = try eng.eval("channel set #zigdrop +compat");
    a.free(set_compat);
    const empty_fr = core.flags.FlagRecord{};
    const pub_res = ctx.binds.trigger("pub", "!compat", &empty_fr, .{}, &.{ "Alice", "a@h", "*", "#zigdrop", "Alice" });
    try std.testing.expect(pub_res == .ok or pub_res == .executed);
}

test "TclEngine loads and runs Tcl scripts downloaded from eggheads.org/scripts/" {
    const a = std.testing.allocator;
    var ctx = try makeTestContext(a);
    defer ctx.deinit();

    var bot = try egg_api.BotState.init(a, &ctx.cfg, &ctx.users, &ctx.chans, &ctx.timers, &ctx.logger, &ctx.binds, &ctx.traffic);
    defer bot.deinit();
    try bot.setVar("owner", "Alice");
    bot.now_override_s = 1_700_000_000;

    const eng = try TclEngine.init(a, &bot);
    defer eng.deinit();

    _ = try ctx.chans.addChannel("#zigdrop");
    const setup = try eng.eval(
        \\set alltools_loaded 1
        \\set allt_version 204
        \\set acrostartcmd "!acro"
    );
    a.free(setup);

    // Pure-Eggdrop Tcl scripts from https://www.eggheads.org/scripts/
    const site_scripts = [_][]const u8{
        "../scripts/alltools.tcl",
        "../scripts/compat.tcl",
        "../scripts/eggheads-site/arbchanmodes.tcl",
        "../scripts/eggheads-site/listmode.tcl",
        "../scripts/eggheads-site/maskhost-fix.tcl",
        "../scripts/eggheads-site/quietunset.tcl",
        "../scripts/eggheads-site/selflog.tcl",
        "../scripts/eggheads-site/mc_bad_words5_1_12.tcl",
        "../scripts/eggheads-site/acro.tcl",
        "../scripts/eggheads-site/YoutubeTitle.tcl",
        "../scripts/eggheads-site/PublicQuotesSystem_v1_32/public_quotes_system.tcl",
        "../scripts/eggheads-site/t-2.html.tcl",
    };

    var loaded: usize = 0;
    for (site_scripts) |spath| {
        if (!store.backend.fileExists(spath)) continue;
        const r = eng.sourceFile(spath) catch |err| {
            std.debug.print("FAILED site script {s}: {s} ({s})\n", .{ spath, @errorName(err), eng.interp.result });
            return err;
        };
        a.free(r);
        loaded += 1;
    }
    std.Io.Dir.cwd().deleteFile(std.testing.io, ".badwords.dat") catch {};
    std.Io.Dir.cwd().deleteFile(std.testing.io, "LamestBot.listmode") catch {};
    std.Io.Dir.cwd().deleteFile(std.testing.io, "quotes.db") catch {};
    try std.testing.expect(loaded >= 8);

    // Invoke maskhost-fix.tcl overridden `maskhost` proc
    const mh = try eng.eval("maskhost Alice!~ident@user123.users.quakenet.org");
    defer a.free(mh);
    try std.testing.expectEqualStrings("*!*@user123.users.quakenet.org", mh);

    // Scripts using pure-Zig `package require http` load cleanly in Zigdrop
    if (store.backend.fileExists("../scripts/eggheads-site/IpBL.tcl")) {
        const ipbl_r = try eng.sourceFile("../scripts/eggheads-site/IpBL.tcl");
        a.free(ipbl_r);
    }

    // Verify Tcl 9.1 monotonic tcl::timer coexists with Eggdrop's IRC `timer`, and auto-detected Tcl 8 scripts were recorded.
    const coex = try eng.eval(
        \\set t0 [tcl::timer now]
        \\set eid [timer 5 {putlog "hello"}]
        \\killtimer $eid
        \\set d [tcl::compat detected]
        \\set m_arb [dict get [dict get $d "../scripts/eggheads-site/arbchanmodes.tcl"] mode]
        \\set m_lst [dict get [dict get $d "../scripts/eggheads-site/listmode.tcl"] mode]
        \\set m_mhf [dict get [dict get $d "../scripts/eggheads-site/maskhost-fix.tcl"] mode]
        \\list [info tclversion] [expr {[tcl::timer elapsed $t0] >= 0}] $m_arb $m_lst $m_mhf
    );
    defer a.free(coex);
    try std.testing.expectEqualStrings("9.1 1 tcl8 tcl8 tcl8", coex);
}

test "TclEngine channel info, renudef/deludef/getudefs, dnslookup/dnsdot, dumpfile, live queries, loadhelp/addlang" {
    const a = std.testing.allocator;
    var ctx = try makeTestContext(a);
    defer ctx.deinit();

    var bot = try egg_api.BotState.init(a, &ctx.cfg, &ctx.users, &ctx.chans, &ctx.timers, &ctx.logger, &ctx.binds, &ctx.traffic);
    defer bot.deinit();
    bot.now_override_s = 1_700_000_000;

    try bot.addLiveMember("#zig", .{
        .nick = "Alice",
        .userhost = "~a@h",
        .handle = "AliceH",
        .account = "alice_acct",
        .op = true,
        .joined_at = 1_699_999_000,
        .lastmsg_at = 1_699_999_700,
    });

    const eng = try TclEngine.init(a, &bot);
    defer eng.deinit();

    // Create a temporary text banner file under `.zig-cache`
    try store.backend.atomicWriteFile(a, ".zig-cache/test_motd.txt", "Hello %B!", 0o644);
    defer store.backend.deleteFileIfExists(a, ".zig-cache/test_motd.txt");
    a.free(bot.config.paths.text_path);
    bot.config.paths.text_path = try a.dupe(u8, ".zig-cache");

    const script =
        \\setudef flag customflag
        \\setudef int customnum
        \\channel add #zig { +bitch +protectfriends +customflag customnum 42 }
        \\renudef int customnum renamednum
        \\set u_all [getudefs]
        \\set c_info [channel info #zig]
        \\set g_bitch [channel get #zig bitch]
        \\set g_pf [channel get #zig protectfriends]
        \\set g_cf [channel get #zig customflag]
        \\set g_rn [channel get #zig renamednum]
        \\deludef flag customflag
        \\loadhelp cmds.help
        \\addlang english
        \\proc dns_cb {ip host ok arg} { global dns_res; set dns_res "$ip:$host:$ok:$arg" }
        \\dnslookup 127.0.0.1 dns_cb tag1
        \\set dd [dnsdot 192.0.2.55]
        \\set df [dumpfile 7 test_motd.txt]
        \\newchanban #zig *!*@spam.net Admin spam
        \\set cb [llength [chanbans #zig]]
        \\set iscb [ischanban *!*@spam.net #zig]
        \\set idle [getchanidle Alice #zig]
        \\set joined [getchanjoin Alice #zig]
        \\set a2n [account2nicks alice_acct #zig]
        \\set h2n [hand2nicks AliceH #zig]
        \\ircxprop #zig TOPIC "Welcome"
        \\list $g_bitch $g_pf $g_cf $g_rn [expr {[string first "+protectfriends" $c_info] >= 0}] $dns_res $dd $df $cb $iscb $idle $joined $a2n $h2n
    ;
    const res = try eng.eval(script);
    defer a.free(res);
    try std.testing.expectEqualStrings("1 1 1 42 1 127.0.0.1:127.0.0.1:1:tag1 192.0.2.55 1 1 1 5 1699999000 Alice Alice", res);
    try std.testing.expectEqual(@as(usize, 1), bot.help_files.items.len);
    try std.testing.expectEqual(@as(usize, 1), bot.languages.items.len);
    try std.testing.expect(bot.dcc_out_log.items.len >= 1);
    try std.testing.expect(std.mem.indexOf(u8, bot.dcc_out_log.items[0], "Hello Zigdrop!") != null);
}

test "TclEngine dnslookup dispatches HOOK_DNS_HOSTBYIP (112) and HOOK_DNS_IPBYHOST (113)" {
    const a = std.testing.allocator;
    var ctx = try makeTestContext(a);
    defer ctx.deinit();

    var bot = try egg_api.BotState.init(a, &ctx.cfg, &ctx.users, &ctx.chans, &ctx.timers, &ctx.logger, &ctx.binds, &ctx.traffic);
    defer bot.deinit();

    const DnsProbe = struct {
        var h_ip: usize = 0;
        var h_host: usize = 0;
        fn onModHook(_: ?*anyopaque, hook_id: u8) void {
            if (hook_id == 112) h_ip += 1;
            if (hook_id == 113) h_host += 1;
        }
    };
    DnsProbe.h_ip = 0;
    DnsProbe.h_host = 0;
    bot.hooks.mod_hook_fn = DnsProbe.onModHook;

    var eng = try TclEngine.init(a, &bot);
    defer eng.deinit();

    const r = try eng.eval(
        \\proc cb {ip host ok} {}
        \\dnslookup 127.0.0.1 cb
        \\dnslookup localhost cb
    );
    defer a.free(r);
    try std.testing.expectEqual(@as(usize, 1), DnsProbe.h_ip);
    try std.testing.expectEqual(@as(usize, 1), DnsProbe.h_host);

    // Async dnslookup through WorkerPool wakes Reactor and delivers Tcl callback via drainCompletions
    var reactor = try net.reactor.Reactor.initWithBackend(a, 16, .poll);
    defer reactor.deinit();
    const wp = try net.worker_pool.WorkerPool.init(a, 2, &reactor);
    defer {
        eng.shutting_down = true;
        wp.deinit();
    }
    eng.worker_pool = wp;
    defer eng.worker_pool = null;

    const r_async = try eng.eval(
        \\set async_ptr_res ""
        \\set async_host_res ""
        \\proc async_ptr_cb {ip host ok tag} { global async_ptr_res; set async_ptr_res "$ip:$ok:$tag" }
        \\proc async_host_cb {ip host ok tag} { global async_host_res; set async_host_res "$ip:$host:$ok:$tag" }
        \\dnslookup 127.0.0.1 async_ptr_cb ptrok
        \\dnslookup localhost async_host_cb hostok
    );
    defer a.free(r_async);

    var evs: [8]net.reactor.Event = undefined;
    for (0..200) |_| {
        _ = try reactor.poll(&evs, 5);
        _ = wp.drainCompletions();
        const p_res: []const u8 = eng.interp.getVar("async_ptr_res") orelse "";
        const h_res: []const u8 = eng.interp.getVar("async_host_res") orelse "";
        if (p_res.len > 0 and h_res.len > 0) break;
        net.socket.sleepMs(2);
    }
    try std.testing.expectEqualStrings("127.0.0.1:1:ptrok", eng.interp.getVar("async_ptr_res").?);
    try std.testing.expectEqualStrings("127.0.0.1:localhost:1:hostok", eng.interp.getVar("async_host_res").?);
}
