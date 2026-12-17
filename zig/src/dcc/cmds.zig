// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop partyline `.dot` commands (`src/cmds.c`, `src/tcldcc.c` parity).
//! Dispatches `bind dcc` hooks FIRST, then falls back to all built-in Eggdrop
//! partyline commands with proper flag validation.

const std = @import("std");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const store = @import("../store/root.zig");
const script = @import("../script/root.zig");
const dcc = @import("dcc.zig");

pub fn dispatchDotCommand(
    mgr: *dcc.DccManager,
    e: *dcc.DccEntry,
    raw_line: []const u8,
    reactor_opt: ?*net.reactor.Reactor,
) !void {
    const trimmed = core.misc.rmSpace(raw_line);
    if (trimmed.len < 2 or trimmed[0] != '.') return;

    var rest: []const u8 = trimmed[1..];
    const cmd = core.misc.newSplit(&rest);
    const args = core.misc.rmSpace(rest);

    var idx_buf: [24]u8 = undefined;
    const idx_s = std.fmt.bufPrint(&idx_buf, "{d}", .{e.idx}) catch "0";
    const fr = mgr.userFlagRec(e.nick, null);
    const flag_opts = core.flags.FlagCheckOpts{
        .require_p = mgr.bot.config.security.require_p,
        .allow_dk_cmds = mgr.bot.config.behaviour.allow_dk_cmds,
    };

    // 1. Check user-registered `bind dcc` handlers first (exact Eggdrop priority).
    const bres = mgr.bot.binds.trigger("dcc", cmd, &fr, flag_opts, &.{ e.nick, idx_s, args });
    if (bres != .nomatch) return;

    // 2. Built-in Eggdrop dot-commands.
    if (std.ascii.eqlIgnoreCase(cmd, "who") or std.ascii.eqlIgnoreCase(cmd, "whom")) {
        try cmdWho(mgr, e);
    } else if (std.ascii.eqlIgnoreCase(cmd, "quit")) {
        try mgr.sendIdx(e.idx, "Goodbye!");
        mgr.closeEntry(e.idx, reactor_opt);
    } else if (std.ascii.eqlIgnoreCase(cmd, "echo")) {
        e.echo = if (args.len > 0) std.ascii.eqlIgnoreCase(args, "on") else !e.echo;
        try mgr.sendFmtIdx(e.idx, "Echo is now {s}.", .{if (e.echo) "on" else "off"});
    } else if (std.ascii.eqlIgnoreCase(cmd, "away")) {
        const msg = if (args.len > 0) args else "Away from keyboard";
        try e.setAway(msg);
        try mgr.sendFmtIdx(e.idx, "You are now marked away ({s}).", .{msg});
        var ch_buf: [24]u8 = undefined;
        const ch_s = std.fmt.bufPrint(&ch_buf, "{d}", .{e.chan}) catch "0";
        _ = mgr.bot.binds.trigger("away", e.nick, &fr, .{}, &.{ mgr.bot.effectiveBotnetNick(), idx_s, msg });
        _ = ch_s;
    } else if (std.ascii.eqlIgnoreCase(cmd, "back")) {
        try e.setAway(null);
        try mgr.sendIdx(e.idx, "You are no longer marked away.");
        _ = mgr.bot.binds.trigger("away", e.nick, &fr, .{}, &.{ mgr.bot.effectiveBotnetNick(), idx_s, "" });
    } else if (std.ascii.eqlIgnoreCase(cmd, "chat")) {
        const target = args;
        const new_chan: i32 = if (target.len == 0 or std.ascii.eqlIgnoreCase(target, "on"))
            0
        else if (std.ascii.eqlIgnoreCase(target, "off"))
            -1
        else if (target[0] == '*')
            100000 + (std.fmt.parseInt(i32, target[1..], 10) catch 0)
        else
            std.fmt.parseInt(i32, target, 10) catch 0;
        e.chan = new_chan;
        try mgr.sendFmtIdx(e.idx, "Placed on partyline channel {d}.", .{e.chan});
    } else if (std.ascii.eqlIgnoreCase(cmd, "console")) {
        if (args.len > 0) e.console = core.flags.logModes(args, mgr.bot.config.logging.raw_log);
        try mgr.sendFmtIdx(e.idx, "Console flags updated (0x{x}).", .{e.console});
    } else if (std.ascii.eqlIgnoreCase(cmd, "me")) {
        const msg = try std.fmt.allocPrint(mgr.allocator, "* {s} {s}", .{ e.nick, args });
        defer mgr.allocator.free(msg);
        try mgr.broadcastPartyline(e.chan, e.idx, msg);
        var ch_buf: [24]u8 = undefined;
        const ch_s = std.fmt.bufPrint(&ch_buf, "{d}", .{e.chan}) catch "0";
        _ = mgr.bot.binds.trigger("act", args, &fr, .{}, &.{ e.nick, ch_s, args });
    } else if (std.ascii.eqlIgnoreCase(cmd, "say")) {
        if (!requireOp(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var rest2 = args;
        const first = core.misc.newSplit(&rest2);
        const target: []const u8 = if (first.len > 0 and (first[0] == '#' or first[0] == '&'))
            first
        else if (mgr.bot.channels.channels.items.len > 0)
            mgr.bot.channels.channels.items[0].dname
        else
            return mgr.sendIdx(e.idx, "No active channel.");
        const body = if (first.len > 0 and (first[0] == '#' or first[0] == '&')) core.misc.rmSpace(rest2) else args;
        const line = try std.fmt.allocPrint(mgr.allocator, "PRIVMSG {s} :{s}", .{ target, body });
        defer mgr.allocator.free(line);
        try mgr.bot.enqueueLine(.server, line);
        try mgr.sendFmtIdx(e.idx, "Said to {s}: {s}", .{ target, body });
    } else if (std.ascii.eqlIgnoreCase(cmd, "status")) {
        const up = mgr.bot.nowSeconds() - mgr.bot.start_time_s;
        try mgr.sendFmtIdx(
            e.idx,
            "I am {s}, running Zigdrop 1.10.1 (uptime {d}s, users={d}, channels={d}, server={s}).",
            .{
                mgr.bot.botnick,
                up,
                mgr.bot.users.count(),
                mgr.bot.channels.channels.items.len,
                if (mgr.bot.server_addr.len > 0) mgr.bot.server_addr else "(not connected)",
            },
        );
    } else if (std.ascii.eqlIgnoreCase(cmd, "uptime")) {
        const up = mgr.bot.nowSeconds() - mgr.bot.start_time_s;
        try mgr.sendFmtIdx(e.idx, "Uptime: {d} seconds.", .{up});
    } else if (std.ascii.eqlIgnoreCase(cmd, "traffic")) {
        const t = mgr.bot.traffic;
        try mgr.sendFmtIdx(
            e.idx,
            "Traffic: IRC in={d} out={d} | Partyline in={d} out={d} | Botnet in={d} out={d}",
            .{ t.irc.in_total, t.irc.out_total, t.partyline.in_total, t.partyline.out_total, t.botnet.in_total, t.botnet.out_total },
        );
    } else if (std.ascii.eqlIgnoreCase(cmd, "servers")) {
        for (mgr.bot.config.servers.items, 0..) |s, i| {
            try mgr.sendFmtIdx(e.idx, "  [{d}] {s}:{d}{s}", .{ i + 1, s.host, s.port, if (s.tls) " (TLS)" else "" });
        }
        if (mgr.bot.config.servers.items.len == 0) try mgr.sendIdx(e.idx, "No servers configured.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "channels")) {
        for (mgr.bot.channels.channels.items) |ch| {
            try mgr.sendFmtIdx(e.idx, "  {s} ({s})", .{ ch.dname, ch.chanmode });
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "bans")) {
        try mgr.sendFmtIdx(e.idx, "Global bans: {d}", .{mgr.bot.channels.global_bans.items.items.len});
        for (mgr.bot.channels.global_bans.items.items) |b| {
            try mgr.sendFmtIdx(e.idx, "  {s} ({s})", .{ b.mask, b.desc });
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "ignores")) {
        try mgr.sendFmtIdx(e.idx, "Ignores: {d}", .{mgr.bot.users.ignores.items.items.len});
        for (mgr.bot.users.ignores.items.items) |ig| {
            try mgr.sendFmtIdx(e.idx, "  {s} ({s})", .{ ig.mask, ig.msg });
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "+user")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const h = core.misc.newSplit(&r2);
        const mask = core.misc.rmSpace(r2);
        if (h.len == 0) return mgr.sendIdx(e.idx, "Usage: .+user <handle> [hostmask]");
        _ = mgr.bot.users.addUser(h, if (mask.len > 0) mask else null, 0) catch {
            return mgr.sendIdx(e.idx, "Failed (duplicate or invalid handle).");
        };
        try mgr.sendFmtIdx(e.idx, "Added {s}.", .{h});
    } else if (std.ascii.eqlIgnoreCase(cmd, "-user")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.users.delUser(args)) {
            try mgr.sendFmtIdx(e.idx, "Deleted {s}.", .{args});
        } else {
            try mgr.sendIdx(e.idx, "No such user.");
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "+host")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const h = core.misc.newSplit(&r2);
        const mask = core.misc.rmSpace(r2);
        const u = mgr.bot.users.getByHandle(h) orelse return mgr.sendIdx(e.idx, "No such user.");
        _ = try u.addHost(mask);
        try mgr.sendFmtIdx(e.idx, "Added host {s} to {s}.", .{ mask, h });
    } else if (std.ascii.eqlIgnoreCase(cmd, "-host")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const h = core.misc.newSplit(&r2);
        const mask = core.misc.rmSpace(r2);
        const u = mgr.bot.users.getByHandle(h) orelse return mgr.sendIdx(e.idx, "No such user.");
        _ = u.delHost(mask);
        try mgr.sendFmtIdx(e.idx, "Removed host {s} from {s}.", .{ mask, h });
    } else if (std.ascii.eqlIgnoreCase(cmd, "chattr")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const h = core.misc.newSplit(&r2);
        const chg = core.misc.newSplit(&r2);
        const ch_opt = core.misc.rmSpace(r2);
        const u = mgr.bot.users.getByHandle(h) orelse return mgr.sendIdx(e.idx, "No such user.");
        var plus = core.flags.FlagRecord{ .match = core.flags.FR_GLOBAL | core.flags.FR_CHAN };
        var minus = core.flags.FlagRecord{};
        core.flags.breakDownFlags(chg, &plus, &minus);
        var g = u.flags;
        _ = core.flags.userSanityCheck(&g, plus.global, minus.global);
        u.flags = g;
        if (ch_opt.len > 0) {
            const cr = try u.getOrAddChanRec(ch_opt);
            var cf = cr.flags;
            _ = core.flags.chanSanityCheck(&cf, plus.chan, minus.chan, u.flags);
            cr.flags = cf;
        }
        var ufr = u.getFlagRecord(if (ch_opt.len > 0) ch_opt else null);
        ufr.match = if (ch_opt.len > 0) (core.flags.FR_GLOBAL | core.flags.FR_CHAN) else core.flags.FR_GLOBAL;
        var fbuf: [128]u8 = undefined;
        try mgr.sendFmtIdx(e.idx, "Flags for {s}: {s}", .{ u.handle, core.flags.buildFlags(&fbuf, &ufr, null) });
    } else if (std.ascii.eqlIgnoreCase(cmd, "botattr")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const h = core.misc.newSplit(&r2);
        const chg = core.misc.newSplit(&r2);
        const u = mgr.bot.users.getByHandle(h) orelse return mgr.sendIdx(e.idx, "No such bot.");
        if (!u.isBot()) return mgr.sendIdx(e.idx, "Not a bot.");
        var plus = core.flags.FlagRecord{ .match = core.flags.FR_BOT };
        var minus = core.flags.FlagRecord{};
        core.flags.breakDownFlags(chg, &plus, &minus);
        var bf = u.bot_flags;
        _ = core.flags.botSanityCheck(&bf, plus.bot, minus.bot);
        u.bot_flags = bf;
        var bfr = core.flags.FlagRecord{ .match = core.flags.FR_BOT, .bot = bf };
        var fbuf: [64]u8 = undefined;
        try mgr.sendFmtIdx(e.idx, "Bot flags for {s}: {s}", .{ u.handle, core.flags.buildFlags(&fbuf, &bfr, null) });
    } else if (std.ascii.eqlIgnoreCase(cmd, "+bot")) {
        if (!requireBotmast(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const h = core.misc.newSplit(&r2);
        const addr = core.misc.rmSpace(r2);
        const u = mgr.bot.users.addUser(h, null, core.flags.USER_BOT) catch return mgr.sendIdx(e.idx, "Failed to add bot.");
        if (addr.len > 0) {
            if (std.mem.lastIndexOfScalar(u8, addr, ':')) |col| {
                const port = std.fmt.parseUnsigned(u16, addr[col + 1 ..], 10) catch 3333;
                try u.setBotAddr(addr[0..col], port, port, false, false);
            } else {
                try u.setBotAddr(addr, 3333, 3333, false, false);
            }
        }
        try mgr.sendFmtIdx(e.idx, "Added bot {s}.", .{h});
    } else if (std.ascii.eqlIgnoreCase(cmd, "-bot")) {
        if (!requireBotmast(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.users.delUser(args)) {
            try mgr.sendFmtIdx(e.idx, "Deleted bot {s}.", .{args});
        } else {
            try mgr.sendIdx(e.idx, "No such bot.");
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "chpass")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const h = core.misc.newSplit(&r2);
        const pw = core.misc.rmSpace(r2);
        const u = mgr.bot.users.getByHandle(h) orelse return mgr.sendIdx(e.idx, "No such user.");
        const digest = core.password.Digest.fromName(mgr.bot.config.crypto.pbkdf2_method) orelse .sha256;
        try mgr.bot.users.setPassword(u, pw, digest, mgr.bot.config.crypto.pbkdf2_rounds);
        try mgr.sendFmtIdx(e.idx, "Password changed for {s}.", .{u.handle});
    } else if (std.ascii.eqlIgnoreCase(cmd, "chhandle")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const oldh = core.misc.newSplit(&r2);
        const newh = core.misc.rmSpace(r2);
        const ok = mgr.bot.users.changeHandle(oldh, newh) catch false;
        try mgr.sendIdx(e.idx, if (ok) "Handle changed." else "Failed to change handle.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "+chan")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        _ = try mgr.bot.channels.addChannel(args);
        try mgr.sendFmtIdx(e.idx, "Added channel {s}.", .{args});
    } else if (std.ascii.eqlIgnoreCase(cmd, "-chan")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.channels.removeChannel(args)) {
            try mgr.sendFmtIdx(e.idx, "Removed channel {s}.", .{args});
        } else {
            try mgr.sendIdx(e.idx, "No such channel.");
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "chanset")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const cname = core.misc.newSplit(&r2);
        const ch = mgr.bot.channels.findByDname(cname) orelse return mgr.sendIdx(e.idx, "No such channel.");
        while (r2.len > 0) {
            const opt = core.misc.newSplit(&r2);
            if (opt.len > 1 and (opt[0] == '+' or opt[0] == '-')) {
                _ = ch.flags.setByName(opt[1..], opt[0] == '+');
            }
        }
        try mgr.sendFmtIdx(e.idx, "Channel settings updated for {s}.", .{ch.dname});
    } else if (std.ascii.eqlIgnoreCase(cmd, "chaninfo")) {
        const ch = mgr.bot.channels.findByDname(args) orelse return mgr.sendIdx(e.idx, "No such channel.");
        try mgr.sendFmtIdx(e.idx, "Channel {s}: modes={s} bans={d} autoop={any} bitch={any}", .{
            ch.dname, ch.chanmode, ch.bans.items.items.len, ch.flags.autoop, ch.flags.bitch,
        });
    } else if (std.ascii.eqlIgnoreCase(cmd, "whois") or std.ascii.eqlIgnoreCase(cmd, "match")) {
        for (mgr.bot.users.users.items) |u| {
            if (args.len == 0 or core.match.wildMatchPer(args, u.handle)) {
                var ufr = u.getFlagRecord(null);
                var fbuf: [64]u8 = undefined;
                try mgr.sendFmtIdx(e.idx, "  {s:<12} flags={s} hosts={d}", .{
                    u.handle, core.flags.buildFlags(&fbuf, &ufr, null), u.hosts.items.len,
                });
            }
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "boot")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const target = core.misc.newSplit(&r2);
        const reason = core.misc.rmSpace(r2);
        if (mgr.findByNick(target)) |te| {
            _ = mgr.bootIdx(te.idx, if (reason.len > 0) reason else "booted", reactor_opt);
            try mgr.sendFmtIdx(e.idx, "Booted {s}.", .{target});
        } else {
            try mgr.sendIdx(e.idx, "No such user online.");
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "save")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.config.paths.userfile.len > 0) {
            const uf = try mgr.bot.users.writeUserfileV4(mgr.allocator, mgr.bot.channels, mgr.bot.effectiveBotnetNick());
            defer mgr.allocator.free(uf);
            try store.backend.atomicWriteFile(mgr.allocator, mgr.bot.config.paths.userfile, uf, 0o600);
        }
        try mgr.sendIdx(e.idx, "Saving user file...");
    } else if (std.ascii.eqlIgnoreCase(cmd, "rehash")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        mgr.bot.rehash_requested = true;
        if (mgr.bot.hooks.rehash_fn) |rf| rf(mgr.bot.hooks.ctx);
        try mgr.sendIdx(e.idx, "Rehashing.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "restart")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        mgr.bot.restart_requested = true;
        if (mgr.bot.hooks.restart_fn) |rf| rf(mgr.bot.hooks.ctx);
        try mgr.sendIdx(e.idx, "Restarting.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "die")) {
        if (!requireOwner(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const rsn = if (args.len > 0) args else "authorized shutdown";
        mgr.bot.die_reason = try mgr.bot.allocator.dupe(u8, rsn);
        if (mgr.bot.hooks.die_fn) |df| df(mgr.bot.hooks.ctx, rsn);
        try mgr.sendFmtIdx(e.idx, "Dying ({s}).", .{rsn});
    } else if (std.ascii.eqlIgnoreCase(cmd, "tcl")) {
        if (!requireOwner(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.hooks.eval_script_fn) |ef| {
            const out = ef(mgr.bot.hooks.ctx, mgr.allocator, args) catch |err| {
                return mgr.sendFmtIdx(e.idx, "Tcl error: {s}", .{@errorName(err)});
            };
            defer mgr.allocator.free(out);
            try mgr.sendFmtIdx(e.idx, "Tcl: {s}", .{out});
        } else {
            try mgr.sendIdx(e.idx, "Tcl hook not active.");
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "set")) {
        if (!requireOwner(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const vname = core.misc.newSplit(&r2);
        const vval = core.misc.rmSpace(r2);
        if (vname.len == 0) return mgr.sendIdx(e.idx, "Usage: .set <var> [val]");
        if (vval.len > 0) {
            try mgr.bot.setVar(vname, vval);
            try mgr.sendFmtIdx(e.idx, "Set {s} = {s}", .{ vname, vval });
        } else {
            const cur = mgr.bot.getVar(vname) orelse "";
            try mgr.sendFmtIdx(e.idx, "{s} = {s}", .{ vname, cur });
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "binds")) {
        const list = try mgr.bot.binds.listBinds(mgr.allocator, if (args.len > 0) args else null);
        defer mgr.allocator.free(list);
        for (list) |b| {
            try mgr.sendFmtIdx(e.idx, "  {s:<8} {s:<6} {s:<16} {d:>4} {s}", .{ b.table, b.flags, b.mask, b.hits, b.proc_name });
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "modules")) {
        for (mgr.bot.loaded_modules.items) |m| {
            try mgr.sendFmtIdx(e.idx, "  Module: {s}", .{m});
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "loadmodule")) {
        if (!requireOwner(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.hooks.load_module_fn) |lf| {
            lf(mgr.bot.hooks.ctx, args) catch |err| {
                return mgr.sendFmtIdx(e.idx, "Failed to load {s}: {s}", .{ args, @errorName(err) });
            };
        }
        try mgr.sendFmtIdx(e.idx, "Loaded module {s}.", .{args});
    } else if (std.ascii.eqlIgnoreCase(cmd, "unloadmodule")) {
        if (!requireOwner(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.hooks.unload_module_fn) |uf| {
            uf(mgr.bot.hooks.ctx, args) catch |err| {
                return mgr.sendFmtIdx(e.idx, "Failed to unload {s}: {s}", .{ args, @errorName(err) });
            };
        }
        try mgr.sendFmtIdx(e.idx, "Unloaded module {s}.", .{args});
    } else if (std.ascii.eqlIgnoreCase(cmd, "bots")) {
        try mgr.sendFmtIdx(e.idx, "Bots: {s}", .{mgr.bot.effectiveBotnetNick()});
    } else if (std.ascii.eqlIgnoreCase(cmd, "help")) {
        try mgr.sendIdx(e.idx, "Commands: .who .whom .say .me .chat .away .back .status .+user .chattr .binds .modules .quit");
    } else {
        try mgr.sendFmtIdx(e.idx, "What? Try '.help' (unknown command '.{s}').", .{cmd});
    }
}

fn cmdWho(mgr: *dcc.DccManager, e: *dcc.DccEntry) !void {
    try mgr.sendIdx(e.idx, "Party line members:");
    for (mgr.entries.items) |member| {
        if (member.dtype != .chat) continue;
        try mgr.sendFmtIdx(e.idx, "  [{d}] {s:<12} ({s}) chan={d}{s}", .{
            member.idx,
            member.nick,
            member.host,
            member.chan,
            if (member.away != null) " (away)" else "",
        });
    }
}

fn requireOp(fr: *const core.flags.FlagRecord) bool {
    return fr.globOp() or fr.globMaster() or fr.globOwner();
}

fn requireMaster(fr: *const core.flags.FlagRecord) bool {
    return fr.globMaster() or fr.globOwner();
}

fn requireBotmast(fr: *const core.flags.FlagRecord) bool {
    return fr.globBotmast() or fr.globMaster() or fr.globOwner();
}

fn requireOwner(fr: *const core.flags.FlagRecord) bool {
    return fr.globOwner();
}
