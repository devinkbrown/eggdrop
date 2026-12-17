// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop Tcl command bindings & runtime bridge (`src/tcl*.c` parity) over the
//! pure-Zig Tcl 8.6 interpreter (`tcl.zig`) and unified `BotState` (`egg_api.zig`).

const std = @import("std");
const core = @import("../core/root.zig");
const store = @import("../store/root.zig");
const binds_mod = @import("binds.zig");
const egg_api = @import("egg_api.zig");
const tcl = @import("tcl.zig");

pub const UdefKind = enum { flag, int, str };

pub const TclEngine = struct {
    allocator: std.mem.Allocator,
    interp: tcl.Interp,
    bot: *egg_api.BotState,
    udef_defs: std.StringHashMapUnmanaged(UdefKind) = .{},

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
        return self;
    }

    pub fn deinit(self: *TclEngine) void {
        if (self.bot.hooks.ctx == @as(?*anyopaque, self) and self.bot.hooks.eval_script_fn == hookEvalScript) {
            self.bot.hooks.eval_script_fn = null;
            self.bot.hooks.ctx = null;
        }
        if (self.bot.binds.tcl_ctx == @as(?*anyopaque, self)) {
            self.bot.binds.tcl_dispatcher = null;
            self.bot.binds.tcl_ctx = null;
        }
        var it = self.udef_defs.iterator();
        while (it.next()) |e| self.allocator.free(e.key_ptr.*);
        self.udef_defs.deinit(self.allocator);
        self.interp.deinit();
        self.allocator.destroy(self);
    }

    fn hookEvalScript(ctx: ?*anyopaque, allocator: std.mem.Allocator, code: []const u8) anyerror![]u8 {
        const self: *TclEngine = @ptrCast(@alignCast(ctx.?));
        const res = try self.eval(code);
        defer self.allocator.free(res);
        return allocator.dupe(u8, res);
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

    pub fn sourceFile(self: *TclEngine, path: []const u8) ![]u8 {
        return self.interp.invoke(&.{ "source", path });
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
        try self.interp.registerCommand("ircxautoowner", tclIrcxAutoOwner, self);
        try self.interp.registerCommand("loadhelp", tclNoop, self);
        try self.interp.registerCommand("addlang", tclNoop, self);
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
        }
        return interp.allocator.dupe(u8, "");
    } else if (std.mem.eql(u8, sub, "set") and args.len >= 4) {
        const ch = engine.bot.channels.findByDname(args[2]) orelse return interp.fail("no such channel {s}", .{args[2]});
        try ch.applyTokens(args[3..]);
        return interp.allocator.dupe(u8, "");
    } else if (std.mem.eql(u8, sub, "remove") and args.len >= 3) {
        _ = engine.bot.channels.removeChannel(args[2]);
        return interp.allocator.dupe(u8, "");
    } else if (std.mem.eql(u8, sub, "get") and args.len >= 4) {
        const ch = engine.bot.channels.findByDname(args[2]) orelse return interp.fail("no such channel {s}", .{args[2]});
        if (std.mem.eql(u8, args[3], "chanmode")) return interp.allocator.dupe(u8, ch.chanmode);
        if (std.mem.eql(u8, args[3], "bitch")) return interp.allocator.dupe(u8, if (ch.flags.bitch) "1" else "0");
        if (std.mem.eql(u8, args[3], "autoop")) return interp.allocator.dupe(u8, if (ch.flags.autoop) "1" else "0");
        if (std.mem.eql(u8, args[3], "idle-kick")) return std.fmt.allocPrint(interp.allocator, "{d}", .{ch.idle_kick});
        if (ch.udef.get(args[3])) |uv| {
            return switch (uv) {
                .flag => |b| interp.allocator.dupe(u8, if (b) "1" else "0"),
                .int => |n| std.fmt.allocPrint(interp.allocator, "{d}", .{n}),
                .str => |s| interp.allocator.dupe(u8, s),
            };
        }
        return interp.allocator.dupe(u8, "");
    }
    return interp.allocator.dupe(u8, "");
}

fn tclSetUdef(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    const engine: *TclEngine = @ptrCast(@alignCast(ctx.?));
    if (args.len != 3) return interp.fail("wrong # args: should be \"setudef flag|int|str name\"", .{});
    const kind: UdefKind = if (std.mem.eql(u8, args[1], "flag"))
        .flag
    else if (std.mem.eql(u8, args[1], "int"))
        .int
    else
        .str;
    if (!engine.udef_defs.contains(args[2])) {
        try engine.udef_defs.put(engine.allocator, try engine.allocator.dupe(u8, args[2]), kind);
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

fn tclNoop(interp: *tcl.Interp, _: ?*anyopaque, _: []const []const u8) tcl.EvalError![]u8 {
    return interp.allocator.dupe(u8, "");
}

// ---------------------------------------------------------------------------
// Tests (including real shipped Eggdrop Tcl scripts!)
// ---------------------------------------------------------------------------

const config_mod = @import("../config/root.zig");
const net = @import("../net/root.zig");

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

    // External-C-package scripts (`package require http` / `tdom`) fail cleanly with TclError
    if (store.backend.fileExists("../scripts/eggheads-site/IpBL.tcl")) {
        try std.testing.expectError(error.TclError, eng.sourceFile("../scripts/eggheads-site/IpBL.tcl"));
        try std.testing.expect(std.mem.indexOf(u8, eng.interp.result, "can't find package http") != null);
    }
}
