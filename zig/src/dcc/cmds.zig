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
) anyerror!void {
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
    if (std.ascii.eqlIgnoreCase(cmd, "who")) {
        try cmdWho(mgr, e);
    } else if (std.ascii.eqlIgnoreCase(cmd, "whom")) {
        try cmdWhom(mgr, e);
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
        if (mgr.bot.config.security.show_uname) {
            const builtin = @import("builtin");
            try mgr.sendFmtIdx(
                e.idx,
                "I am {s}, running Zigdrop 1.10.1 ({s}/{s}, uptime {d}s, users={d}, channels={d}, server={s}).",
                .{
                    mgr.bot.botnick,
                    @tagName(builtin.os.tag),
                    @tagName(builtin.cpu.arch),
                    up,
                    mgr.bot.users.count(),
                    mgr.bot.channels.channels.items.len,
                    if (mgr.bot.server_addr.len > 0) mgr.bot.server_addr else "(not connected)",
                },
            );
        } else {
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
        }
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
        try cmdListMasks(mgr, e, .ban, args);
    } else if (std.ascii.eqlIgnoreCase(cmd, "exempts")) {
        try cmdListMasks(mgr, e, .exempt, args);
    } else if (std.ascii.eqlIgnoreCase(cmd, "invites")) {
        try cmdListMasks(mgr, e, .invite, args);
    } else if (std.ascii.eqlIgnoreCase(cmd, "+ban") or std.ascii.eqlIgnoreCase(cmd, "+exempt") or std.ascii.eqlIgnoreCase(cmd, "+invite")) {
        if (!requireOp(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const kind: store.channels.MaskKind = if (cmd[1] == 'b' or cmd[1] == 'B') .ban else if (cmd[1] == 'e' or cmd[1] == 'E') .exempt else .invite;
        try cmdAddMask(mgr, e, kind, args);
    } else if (std.ascii.eqlIgnoreCase(cmd, "-ban") or std.ascii.eqlIgnoreCase(cmd, "-exempt") or std.ascii.eqlIgnoreCase(cmd, "-invite")) {
        if (!requireOp(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const kind: store.channels.MaskKind = if (cmd[1] == 'b' or cmd[1] == 'B') .ban else if (cmd[1] == 'e' or cmd[1] == 'E') .exempt else .invite;
        try cmdDelMask(mgr, e, kind, args);
    } else if (std.ascii.eqlIgnoreCase(cmd, "stick") or std.ascii.eqlIgnoreCase(cmd, "unstick") or
        std.ascii.eqlIgnoreCase(cmd, "stickexempt") or std.ascii.eqlIgnoreCase(cmd, "unstickexempt") or
        std.ascii.eqlIgnoreCase(cmd, "stickinvite") or std.ascii.eqlIgnoreCase(cmd, "unstickinvite"))
    {
        if (!requireOp(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const sticky = !std.ascii.startsWithIgnoreCase(cmd, "unstick");
        const kind: store.channels.MaskKind = if (std.mem.indexOf(u8, cmd, "exempt") != null)
            .exempt
        else if (std.mem.indexOf(u8, cmd, "invite") != null)
            .invite
        else
            .ban;
        var r2 = args;
        const mask = core.misc.newSplit(&r2);
        const ch_opt = core.misc.newSplit(&r2);
        var ok = false;
        if (ch_opt.len > 0) {
            if (mgr.bot.channels.findByDname(ch_opt)) |ch| {
                const ml = switch (kind) {
                    .ban => &ch.bans,
                    .exempt => &ch.exempts,
                    .invite => &ch.invites,
                };
                ok = ml.setSticky(mask, sticky);
            }
        } else {
            const gml = switch (kind) {
                .ban => &mgr.bot.channels.global_bans,
                .exempt => &mgr.bot.channels.global_exempts,
                .invite => &mgr.bot.channels.global_invites,
            };
            ok = gml.setSticky(mask, sticky);
        }
        try mgr.sendIdx(e.idx, if (ok) "Updated sticky status." else "No such mask.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "ignores")) {
        try mgr.sendFmtIdx(e.idx, "Ignores: {d}", .{mgr.bot.users.ignores.items.items.len});
        for (mgr.bot.users.ignores.items.items) |ig| {
            try mgr.sendFmtIdx(e.idx, "  {s} ({s}) by {s}", .{ ig.mask, ig.msg, ig.user });
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "+ignore")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const mask = core.misc.newSplit(&r2);
        if (mask.len == 0) return mgr.sendIdx(e.idx, "Usage: .+ignore <hostmask> [comment]");
        const comment = if (core.misc.rmSpace(r2).len > 0) core.misc.rmSpace(r2) else "ignored";
        const now_s = mgr.bot.nowSeconds();
        const mins: i64 = @intCast(mgr.bot.config.behaviour.ignore_time);
        try mgr.bot.users.ignores.add(mask, e.nick, comment, if (mins == 0) 0 else now_s + mins * 60, now_s, mins == 0);
        mgr.bot.broadcastShareDelta("+i {s} {s} {s}", .{ mask, e.nick, comment });
        try mgr.sendFmtIdx(e.idx, "Added ignore: {s}", .{mask});
    } else if (std.ascii.eqlIgnoreCase(cmd, "-ignore")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const ig_mask = core.misc.rmSpace(args);
        if (mgr.bot.users.ignores.remove(ig_mask)) {
            mgr.bot.broadcastShareDelta("-i {s}", .{ig_mask});
            try mgr.sendFmtIdx(e.idx, "Removed ignore: {s}", .{args});
        } else {
            try mgr.sendIdx(e.idx, "No such ignore.");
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
        mgr.bot.broadcastShareDelta("n {s} - -", .{h});
        if (mask.len > 0) mgr.bot.broadcastShareDelta("+h {s} {s}", .{ h, mask });
        try mgr.sendFmtIdx(e.idx, "Added {s}.", .{h});
    } else if (std.ascii.eqlIgnoreCase(cmd, "-user")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.users.delUser(args)) {
            mgr.bot.broadcastShareDelta("k {s}", .{core.misc.rmSpace(args)});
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
        mgr.bot.broadcastShareDelta("+h {s} {s}", .{ u.handle, mask });
        try mgr.sendFmtIdx(e.idx, "Added host {s} to {s}.", .{ mask, h });
    } else if (std.ascii.eqlIgnoreCase(cmd, "-host")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const h = core.misc.newSplit(&r2);
        const mask = core.misc.rmSpace(r2);
        const u = mgr.bot.users.getByHandle(h) orelse return mgr.sendIdx(e.idx, "No such user.");
        if (u.delHost(mask)) {
            mgr.bot.broadcastShareDelta("-h {s} {s}", .{ u.handle, mask });
        }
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
        const fl_str = core.flags.buildFlags(&fbuf, &ufr, null);
        if (ch_opt.len > 0) {
            var gbuf: [64]u8 = undefined;
            var gfr = core.flags.FlagRecord{ .match = core.flags.FR_GLOBAL, .global = u.flags };
            var cbuf: [64]u8 = undefined;
            var cfr = core.flags.FlagRecord{ .match = core.flags.FR_CHAN, .chan = ufr.chan };
            mgr.bot.broadcastShareDelta("a {s} {s} {s}", .{ u.handle, core.flags.buildFlags(&gbuf, &gfr, null), "" });
            mgr.bot.broadcastShareDelta("a {s} {s} {s}", .{ u.handle, core.flags.buildFlags(&cbuf, &cfr, null), ch_opt });
        } else {
            mgr.bot.broadcastShareDelta("a {s} {s}", .{ u.handle, fl_str });
        }
        try mgr.sendFmtIdx(e.idx, "Flags for {s}: {s}", .{ u.handle, fl_str });
    } else if (std.ascii.eqlIgnoreCase(cmd, "botattr") or std.ascii.eqlIgnoreCase(cmd, "chbotattr")) {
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
    } else if (std.ascii.eqlIgnoreCase(cmd, "+bothost") or std.ascii.eqlIgnoreCase(cmd, "-bothost")) {
        if (!requireBotmast(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const is_add = cmd[0] == '+';
        var r2 = args;
        const h = core.misc.newSplit(&r2);
        const mask = core.misc.rmSpace(r2);
        if (h.len == 0 or mask.len == 0) return mgr.sendIdx(e.idx, "Usage: .+bothost <bot> <hostmask>");
        const u = mgr.bot.users.getByHandle(h) orelse return mgr.sendIdx(e.idx, "No such bot.");
        if (!u.isBot()) return mgr.sendIdx(e.idx, "Not a bot.");
        if (is_add) {
            _ = try u.addHost(mask);
            mgr.bot.broadcastShareDelta("+h {s} {s}", .{ u.handle, mask });
            try mgr.sendFmtIdx(e.idx, "Added host {s} to bot {s}.", .{ mask, u.handle });
        } else if (u.delHost(mask)) {
            mgr.bot.broadcastShareDelta("-h {s} {s}", .{ u.handle, mask });
            try mgr.sendFmtIdx(e.idx, "Removed host {s} from bot {s}.", .{ mask, u.handle });
        } else {
            try mgr.sendIdx(e.idx, "No such hostmask.");
        }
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
        mgr.bot.broadcastShareDelta("c {s} pass {s}", .{ u.handle, u.pass2 orelse "-" });
        try mgr.sendFmtIdx(e.idx, "Password changed for {s}.", .{u.handle});
    } else if (std.ascii.eqlIgnoreCase(cmd, "chhandle")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const oldh = core.misc.newSplit(&r2);
        const newh = core.misc.rmSpace(r2);
        const ok = mgr.bot.users.changeHandle(oldh, newh) catch false;
        if (ok) mgr.bot.broadcastShareDelta("h {s} {s}", .{ oldh, newh });
        try mgr.sendIdx(e.idx, if (ok) "Handle changed." else "Failed to change handle.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "+chan")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        _ = try mgr.bot.channels.addChannel(args);
        mgr.bot.broadcastShareDelta("nc {s}", .{core.misc.rmSpace(args)});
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
                if (mgr.bot.config.bot.whois_fields.len > 0) {
                    var wf_it = std.mem.tokenizeAny(u8, mgr.bot.config.bot.whois_fields, " \t,");
                    while (wf_it.next()) |wfield| {
                        if (u.getXtra(wfield)) |wval| {
                            try mgr.sendFmtIdx(e.idx, "    {s}: {s}", .{ wfield, wval });
                        }
                    }
                }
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
        if (mgr.bot.hooks.mod_hook_fn) |mf| mf(mgr.bot.hooks.mod_ctx, 8); // HOOK_USERFILE
        if (mgr.bot.config.logging.quiet_save == 0) {
            mgr.bot.logger.putLog(core.flags.LOG_MISC, "*", "Saving user file...", .{});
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
        if (!requireConfigOwner(mgr, e, &fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const rsn = if (args.len > 0) args else "authorized shutdown";
        mgr.bot.die_reason = try mgr.bot.allocator.dupe(u8, rsn);
        if (mgr.bot.hooks.die_fn) |df| df(mgr.bot.hooks.ctx, rsn);
        try mgr.sendFmtIdx(e.idx, "Dying ({s}).", .{rsn});
    } else if (std.ascii.eqlIgnoreCase(cmd, "tcl")) {
        if (!requireConfigOwner(mgr, e, &fr)) return mgr.sendIdx(e.idx, "Permission denied.");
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
        if (!requireConfigOwner(mgr, e, &fr)) return mgr.sendIdx(e.idx, "Permission denied.");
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
            lf(mgr.bot.hooks.mod_ctx orelse mgr.bot.hooks.ctx, args) catch |err| {
                return mgr.sendFmtIdx(e.idx, "Failed to load {s}: {s}", .{ args, @errorName(err) });
            };
        }
        try mgr.sendFmtIdx(e.idx, "Loaded module {s}.", .{args});
    } else if (std.ascii.eqlIgnoreCase(cmd, "unloadmodule")) {
        if (!requireOwner(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.hooks.unload_module_fn) |uf| {
            uf(mgr.bot.hooks.mod_ctx orelse mgr.bot.hooks.ctx, args) catch |err| {
                return mgr.sendFmtIdx(e.idx, "Failed to unload {s}: {s}", .{ args, @errorName(err) });
            };
        }
        try mgr.sendFmtIdx(e.idx, "Unloaded module {s}.", .{args});
    } else if (std.ascii.eqlIgnoreCase(cmd, "op") or std.ascii.eqlIgnoreCase(cmd, "deop") or
        std.ascii.eqlIgnoreCase(cmd, "voice") or std.ascii.eqlIgnoreCase(cmd, "devoice") or
        std.ascii.eqlIgnoreCase(cmd, "halfop") or std.ascii.eqlIgnoreCase(cmd, "dehalfop"))
    {
        if (!requireOp(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const mode_flag: []const u8 = if (std.ascii.eqlIgnoreCase(cmd, "op"))
            "+o"
        else if (std.ascii.eqlIgnoreCase(cmd, "deop"))
            "-o"
        else if (std.ascii.eqlIgnoreCase(cmd, "voice"))
            "+v"
        else if (std.ascii.eqlIgnoreCase(cmd, "devoice"))
            "-v"
        else if (std.ascii.eqlIgnoreCase(cmd, "halfop"))
            "+h"
        else
            "-h";
        try cmdChanModeTarget(mgr, e, mode_flag, args);
    } else if (std.ascii.eqlIgnoreCase(cmd, "kick") or std.ascii.eqlIgnoreCase(cmd, "kickban")) {
        if (!requireOp(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        try cmdKickOrBan(mgr, e, std.ascii.eqlIgnoreCase(cmd, "kickban"), args);
    } else if (std.ascii.eqlIgnoreCase(cmd, "topic")) {
        if (!requireOp(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const first = core.misc.newSplit(&r2);
        const chan = resolveChanArg(mgr, first) orelse return mgr.sendIdx(e.idx, "No active channel.");
        const body = if (first.len > 0 and (first[0] == '#' or first[0] == '&')) core.misc.rmSpace(r2) else args;
        const line = try std.fmt.allocPrint(mgr.allocator, "TOPIC {s} :{s}", .{ chan, body });
        defer mgr.allocator.free(line);
        try mgr.bot.enqueueLine(.server, line);
        try mgr.sendFmtIdx(e.idx, "Set topic on {s}.", .{chan});
    } else if (std.ascii.eqlIgnoreCase(cmd, "act")) {
        if (!requireOp(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const first = core.misc.newSplit(&r2);
        const chan = resolveChanArg(mgr, first) orelse return mgr.sendIdx(e.idx, "No active channel.");
        const body = if (first.len > 0 and (first[0] == '#' or first[0] == '&')) core.misc.rmSpace(r2) else args;
        const line = try std.fmt.allocPrint(mgr.allocator, "PRIVMSG {s} :\x01ACTION {s}\x01", .{ chan, body });
        defer mgr.allocator.free(line);
        try mgr.bot.enqueueLine(.server, line);
        try mgr.sendFmtIdx(e.idx, "Action to {s}: {s}", .{ chan, body });
    } else if (std.ascii.eqlIgnoreCase(cmd, "msg")) {
        if (!requireOp(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const target = core.misc.newSplit(&r2);
        const body = core.misc.rmSpace(r2);
        if (target.len == 0 or body.len == 0) return mgr.sendIdx(e.idx, "Usage: .msg <nick|chan> <text>");
        const line = try std.fmt.allocPrint(mgr.allocator, "PRIVMSG {s} :{s}", .{ target, body });
        defer mgr.allocator.free(line);
        try mgr.bot.enqueueLine(.server, line);
        try mgr.sendFmtIdx(e.idx, "Msg to {s}: {s}", .{ target, body });
    } else if (std.ascii.eqlIgnoreCase(cmd, "dump")) {
        if (!requireOwner(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (args.len == 0) return mgr.sendIdx(e.idx, "Usage: .dump <raw IRC line>");
        try mgr.bot.enqueueLine(.now, args);
        try mgr.sendIdx(e.idx, "Sent raw IRC line.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "nick")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const newn = core.misc.rmSpace(args);
        if (newn.len == 0) return mgr.sendIdx(e.idx, "Usage: .nick <newnick>");
        const line = try std.fmt.allocPrint(mgr.allocator, "NICK {s}", .{newn});
        defer mgr.allocator.free(line);
        try mgr.bot.enqueueLine(.now, line);
        try mgr.sendFmtIdx(e.idx, "Changing nick to {s}...", .{newn});
    } else if (std.ascii.eqlIgnoreCase(cmd, "newpass")) {
        const pw = core.misc.rmSpace(args);
        if (pw.len == 0) return mgr.sendIdx(e.idx, "Usage: .newpass <newpass>");
        const u = mgr.bot.users.getByHandle(e.nick) orelse return mgr.sendIdx(e.idx, "No user record.");
        const digest = core.password.Digest.fromName(mgr.bot.config.crypto.pbkdf2_method) orelse .sha256;
        try mgr.bot.users.setPassword(u, pw, digest, mgr.bot.config.crypto.pbkdf2_rounds);
        mgr.bot.broadcastShareDelta("c {s} pass {s}", .{ u.handle, u.pass2 orelse "-" });
        try mgr.sendIdx(e.idx, "Password changed.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "jump")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const srv = core.misc.newSplit(&r2);
        const port_s = core.misc.newSplit(&r2);
        const pw = core.misc.rmSpace(r2);
        const port = std.fmt.parseUnsigned(u16, port_s, 10) catch mgr.bot.config.network.default_port;
        if (mgr.bot.hooks.jump_fn) |jf| jf(mgr.bot.hooks.irc_ctx orelse mgr.bot.hooks.ctx, srv, port, pw);
        try mgr.sendIdx(e.idx, "Jumping server...");
    } else if (std.ascii.eqlIgnoreCase(cmd, "+server")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const spec = core.misc.newSplit(&r2);
        if (spec.len == 0) return mgr.sendIdx(e.idx, "Usage: .+server <host[:port]> [password]");
        const pw = core.misc.rmSpace(r2);
        var host = spec;
        var port: u16 = mgr.bot.config.network.default_port;
        var use_tls = false;
        if (std.mem.lastIndexOfScalar(u8, spec, ':')) |col| {
            host = spec[0..col];
            const pstr = spec[col + 1 ..];
            if (pstr.len > 0 and pstr[0] == '+') {
                use_tls = true;
                port = std.fmt.parseUnsigned(u16, pstr[1..], 10) catch port;
            } else {
                port = std.fmt.parseUnsigned(u16, pstr, 10) catch port;
            }
        }
        try mgr.bot.config.servers.append(mgr.bot.config.allocator, .{
            .host = try mgr.bot.config.allocator.dupe(u8, host),
            .port = port,
            .tls = use_tls,
            .password = try mgr.bot.config.allocator.dupe(u8, pw),
        });
        try mgr.sendFmtIdx(e.idx, "Added server {s}:{d}.", .{ host, port });
    } else if (std.ascii.eqlIgnoreCase(cmd, "-server")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const target = core.misc.rmSpace(args);
        if (target.len == 0) return mgr.sendIdx(e.idx, "Usage: .-server <host>");
        var removed: usize = 0;
        var i: usize = 0;
        while (i < mgr.bot.config.servers.items.len) {
            if (std.ascii.eqlIgnoreCase(mgr.bot.config.servers.items[i].host, target)) {
                var old = mgr.bot.config.servers.orderedRemove(i);
                old.deinit(mgr.bot.config.allocator);
                removed += 1;
            } else i += 1;
        }
        try mgr.sendFmtIdx(e.idx, "Removed {d} matching server(s).", .{removed});
    } else if (std.ascii.eqlIgnoreCase(cmd, "adduser")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const h = core.misc.newSplit(&r2);
        const mask = core.misc.rmSpace(r2);
        if (h.len == 0) return mgr.sendIdx(e.idx, "Usage: .adduser <handle> [hostmask]");
        _ = mgr.bot.users.addUser(h, if (mask.len > 0) mask else null, 0) catch return mgr.sendIdx(e.idx, "Failed (duplicate or invalid handle).");
        mgr.bot.broadcastShareDelta("n {s} - -", .{h});
        if (mask.len > 0) mgr.bot.broadcastShareDelta("+h {s} {s}", .{ h, mask });
        try mgr.sendFmtIdx(e.idx, "Added user {s}.", .{h});
    } else if (std.ascii.eqlIgnoreCase(cmd, "deluser")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.users.delUser(args)) {
            mgr.bot.broadcastShareDelta("k {s}", .{core.misc.rmSpace(args)});
            try mgr.sendFmtIdx(e.idx, "Deleted {s}.", .{args});
        } else {
            try mgr.sendIdx(e.idx, "No such user.");
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "chinfo") or std.ascii.eqlIgnoreCase(cmd, "comment") or std.ascii.eqlIgnoreCase(cmd, "chcomment")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const h = core.misc.newSplit(&r2);
        const text = core.misc.rmSpace(r2);
        const u = mgr.bot.users.getByHandle(h) orelse return mgr.sendIdx(e.idx, "No such user.");
        if (std.ascii.eqlIgnoreCase(cmd, "chinfo")) {
            try u.setOptStr(&u.info, if (text.len > 0) text else null, false);
            mgr.bot.broadcastShareDelta("c {s} info {s}", .{ u.handle, text });
            try mgr.sendFmtIdx(e.idx, "Updated info for {s}.", .{u.handle});
        } else {
            try u.setOptStr(&u.comment, if (text.len > 0) text else null, false);
            mgr.bot.broadcastShareDelta("c {s} comment {s}", .{ u.handle, text });
            try mgr.sendFmtIdx(e.idx, "Updated comment for {s}.", .{u.handle});
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "chaddr")) {
        if (!requireBotmast(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const h = core.misc.newSplit(&r2);
        const addr = core.misc.newSplit(&r2);
        const u = mgr.bot.users.getByHandle(h) orelse return mgr.sendIdx(e.idx, "No such bot.");
        if (!u.isBot() or addr.len == 0) return mgr.sendIdx(e.idx, "Usage: .chaddr <bot> <host[:port]>");
        if (std.mem.lastIndexOfScalar(u8, addr, ':')) |col| {
            const port = std.fmt.parseUnsigned(u16, addr[col + 1 ..], 10) catch 3333;
            try u.setBotAddr(addr[0..col], port, port, false, false);
        } else {
            try u.setBotAddr(addr, 3333, 3333, false, false);
        }
        try mgr.sendFmtIdx(e.idx, "Updated address for bot {s}.", .{u.handle});
    } else if (std.ascii.eqlIgnoreCase(cmd, "su")) {
        if (!requireOwner(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const h = core.misc.rmSpace(args);
        if (h.len == 0) return mgr.sendIdx(e.idx, "Usage: .su <handle>");
        const u = mgr.bot.users.getByHandle(h) orelse return mgr.sendIdx(e.idx, "No such user.");
        try e.setNick(u.handle);
        try mgr.sendFmtIdx(e.idx, "Handle switched to {s}.", .{u.handle});
    } else if (std.ascii.eqlIgnoreCase(cmd, "page")) {
        const val = core.misc.rmSpace(args);
        if (val.len == 0) {
            try mgr.sendFmtIdx(e.idx, "Page size is {d}.", .{e.page_lines});
        } else if (std.ascii.eqlIgnoreCase(val, "off")) {
            e.page_lines = 0;
            try mgr.sendIdx(e.idx, "Paging disabled.");
        } else {
            e.page_lines = std.fmt.parseUnsigned(u16, val, 10) catch e.page_lines;
            try mgr.sendFmtIdx(e.idx, "Page size set to {d}.", .{e.page_lines});
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "strip")) {
        const spec = core.misc.rmSpace(args);
        if (spec.len > 0) {
            var adding = true;
            for (spec) |ch| {
                switch (ch) {
                    '+' => adding = true,
                    '-' => adding = false,
                    'b' => e.strip_flags = if (adding) (e.strip_flags | dcc.STRIP_BOLD) else (e.strip_flags & ~dcc.STRIP_BOLD),
                    'r' => e.strip_flags = if (adding) (e.strip_flags | dcc.STRIP_REV) else (e.strip_flags & ~dcc.STRIP_REV),
                    'u' => e.strip_flags = if (adding) (e.strip_flags | dcc.STRIP_UNDER) else (e.strip_flags & ~dcc.STRIP_UNDER),
                    'a' => e.strip_flags = if (adding) (e.strip_flags | dcc.STRIP_ANSI) else (e.strip_flags & ~dcc.STRIP_ANSI),
                    'c' => e.strip_flags = if (adding) (e.strip_flags | dcc.STRIP_COLOR) else (e.strip_flags & ~dcc.STRIP_COLOR),
                    'g' => e.strip_flags = if (adding) (e.strip_flags | dcc.STRIP_BELL) else (e.strip_flags & ~dcc.STRIP_BELL),
                    else => {},
                }
            }
        }
        var fbuf: [8]u8 = undefined;
        var flen: usize = 0;
        if ((e.strip_flags & dcc.STRIP_BOLD) != 0) {
            fbuf[flen] = 'b';
            flen += 1;
        }
        if ((e.strip_flags & dcc.STRIP_COLOR) != 0) {
            fbuf[flen] = 'c';
            flen += 1;
        }
        if ((e.strip_flags & dcc.STRIP_REV) != 0) {
            fbuf[flen] = 'r';
            flen += 1;
        }
        if ((e.strip_flags & dcc.STRIP_UNDER) != 0) {
            fbuf[flen] = 'u';
            flen += 1;
        }
        if ((e.strip_flags & dcc.STRIP_ANSI) != 0) {
            fbuf[flen] = 'a';
            flen += 1;
        }
        if ((e.strip_flags & dcc.STRIP_BELL) != 0) {
            fbuf[flen] = 'g';
            flen += 1;
        }
        try mgr.sendFmtIdx(e.idx, "Strip flags: {s}", .{if (flen > 0) fbuf[0..flen] else "(none)"});
    } else if (std.ascii.eqlIgnoreCase(cmd, "relay")) {
        if (!requireOp(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const target = core.misc.rmSpace(args);
        if (target.len == 0) return mgr.sendIdx(e.idx, "Usage: .relay <bot>");
        const bu = mgr.bot.users.getByHandle(target) orelse return mgr.sendIdx(e.idx, "No such bot.");
        const ba = bu.botaddr orelse return mgr.sendIdx(e.idx, "Bot has no address.");
        const port = if (ba.relay_port > 0) ba.relay_port else ba.telnet_port;
        const ip = net.dns.resolveHostSync(mgr.allocator, ba.address, mgr.bot.config.network.prefer_ipv6) catch return mgr.sendIdx(e.idx, "Could not resolve bot address.");
        const local_ip = net.socket.selectLocalBind(ip, mgr.bot.config.network.vhost4, mgr.bot.config.network.vhost6);
        const conn = net.socket.connectNonBlocking(ip, port, local_ip) catch return mgr.sendIdx(e.idx, "Failed to initiate relay connection.");
        if (e.relay_fd >= 0) net.socket.closeFd(e.relay_fd);
        e.relay_fd = conn.fd;
        e.relay_connecting = !conn.connected;
        e.dtype = if (conn.connected) .relaying else .relay;
        try mgr.sendFmtIdx(e.idx, "Connecting relay to {s} ({s}:{d})...", .{ bu.handle, ba.address, port });
    } else if (std.ascii.eqlIgnoreCase(cmd, "fixcodes")) {
        e.telnet_mode = !e.telnet_mode;
        try mgr.sendFmtIdx(e.idx, "Telnet fixcodes: {s}.", .{if (e.telnet_mode) "telnet" else "raw"});
    } else if (std.ascii.eqlIgnoreCase(cmd, "simul")) {
        if (!requireConfigOwner(mgr, e, &fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var r2 = args;
        const target = core.misc.newSplit(&r2);
        const sim_cmd = core.misc.rmSpace(r2);
        const te = mgr.findByNick(target) orelse return mgr.sendIdx(e.idx, "No such user online.");
        try mgr.handleInputLine(te, sim_cmd, reactor_opt);
        try mgr.sendFmtIdx(e.idx, "Simulated input as {s}.", .{target});
    } else if (std.ascii.eqlIgnoreCase(cmd, "timers") or std.ascii.eqlIgnoreCase(cmd, "utimers")) {
        const kind: core.timers.TimerKind = if (std.ascii.eqlIgnoreCase(cmd, "timers")) .minute else .second;
        const views = try mgr.bot.timers.listTimers(mgr.allocator, kind, mgr.bot.nowSeconds() * 1000);
        defer mgr.allocator.free(views);
        try mgr.sendFmtIdx(e.idx, "{s} ({d}):", .{ cmd, views.len });
        for (views) |v| {
            try mgr.sendFmtIdx(e.idx, "  {s}: {d} ticks, cmd={s}", .{ v.name, v.remaining_ticks, v.command });
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "reload")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.config.paths.userfile.len > 0) {
            var ff = try store.backend.FlatFileStore.init(mgr.allocator, mgr.bot.config.paths.userfile, mgr.bot.config.paths.chanfile);
            defer ff.deinit();
            try ff.loadUsers(mgr.bot.users, mgr.bot.channels);
        }
        try mgr.sendIdx(e.idx, "Reloaded userfile.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "backup")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.config.paths.userfile.len > 0) {
            var ff = try store.backend.FlatFileStore.init(mgr.allocator, mgr.bot.config.paths.userfile, mgr.bot.config.paths.chanfile);
            defer ff.deinit();
            try ff.backupFile(mgr.bot.config.paths.userfile);
            if (mgr.bot.hooks.mod_hook_fn) |mf| mf(mgr.bot.hooks.mod_ctx, 14); // HOOK_BACKUP
            try ff.saveUsers(mgr.bot.users, mgr.bot.channels, mgr.bot.effectiveBotnetNick());
            if (mgr.bot.hooks.mod_hook_fn) |mf| mf(mgr.bot.hooks.mod_ctx, 8); // HOOK_USERFILE
        }
        if (mgr.bot.config.logging.quiet_save == 0) {
            mgr.bot.logger.putLog(core.flags.LOG_MISC, "*", "Backing up user file...", .{});
        }
        try mgr.sendIdx(e.idx, "Backed up userfile.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "resetbans") or std.ascii.eqlIgnoreCase(cmd, "resetexempts") or std.ascii.eqlIgnoreCase(cmd, "resetinvites") or std.ascii.eqlIgnoreCase(cmd, "reset")) {
        if (!requireOp(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const cn = if (args.len > 0) core.misc.rmSpace(args) else if (mgr.bot.channels.channels.items.len > 0) mgr.bot.channels.channels.items[0].dname else return mgr.sendIdx(e.idx, "No channel.");
        const mchar: u8 = if (std.ascii.eqlIgnoreCase(cmd, "resetexempts")) 'e' else if (std.ascii.eqlIgnoreCase(cmd, "resetinvites")) 'I' else 'b';
        const line = try std.fmt.allocPrint(mgr.allocator, "MODE {s} +{c}", .{ cn, mchar });
        defer mgr.allocator.free(line);
        try mgr.bot.enqueueLine(.mode, line);
        try mgr.sendFmtIdx(e.idx, "Requested +{c} list refresh on {s}.", .{ mchar, cn });
    } else if (std.ascii.eqlIgnoreCase(cmd, "flush")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        for ([_]*std.ArrayList([]u8){ &mgr.bot.mode_queue, &mgr.bot.server_queue, &mgr.bot.help_queue, &mgr.bot.now_queue }) |q| {
            for (q.items) |it| mgr.allocator.free(it);
            q.clearRetainingCapacity();
        }
        try mgr.sendIdx(e.idx, "Flushed outgoing IRC queues.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "chansave")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.config.paths.chanfile.len == 0) {
            try mgr.sendIdx(e.idx, "No chanfile configured.");
        } else {
            var st = try store.backend.FlatFileStore.init(mgr.allocator, mgr.bot.config.paths.userfile, mgr.bot.config.paths.chanfile);
            defer st.deinit();
            try st.saveChannels(mgr.bot.channels, mgr.bot.effectiveBotnetNick());
            try mgr.sendIdx(e.idx, "Saved channel file.");
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "chanload")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.config.paths.chanfile.len == 0) {
            try mgr.sendIdx(e.idx, "No chanfile configured.");
        } else {
            var st = try store.backend.FlatFileStore.init(mgr.allocator, mgr.bot.config.paths.userfile, mgr.bot.config.paths.chanfile);
            defer st.deinit();
            try st.loadChannels(mgr.bot.channels, true);
            try mgr.sendIdx(e.idx, "Reloaded channel file.");
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "chanlist")) {
        if (!requireOp(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        if (mgr.bot.channels.channels.items.len == 0) {
            try mgr.sendIdx(e.idx, "No channels defined.");
        } else {
            for (mgr.bot.channels.channels.items) |ch| {
                const mcount: usize = if (mgr.bot.live_members.get(ch.dname)) |ml| ml.items.len else 0;
                const mode_s: []const u8 = mgr.bot.live_modes.get(ch.dname) orelse (if (ch.chanmode.len > 0) ch.chanmode else "(none)");
                const kind_s: []const u8 = if (ch.flags.static_chan) "static" else "dynamic";
                try mgr.sendFmtIdx(e.idx, "  {s} ({s}) members={d} mode={s}", .{ ch.dname, kind_s, mcount, mode_s });
            }
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "resetconsole")) {
        e.console = core.flags.logModes(mgr.bot.config.behaviour.console_flags, mgr.bot.config.logging.raw_log);
        try mgr.sendFmtIdx(e.idx, "Console flags reset to default (0x{x}).", .{e.console});
    } else if (std.ascii.eqlIgnoreCase(cmd, "debug")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        var bind_cnt: usize = 0;
        for (mgr.bot.binds.tables.items) |tbl| {
            if (tbl.deleted) continue;
            for (tbl.groups.items) |grp| {
                if (grp.deleted) continue;
                for (grp.entries.items) |ent| {
                    if (!ent.deleted) bind_cnt += 1;
                }
            }
        }
        try mgr.sendFmtIdx(
            e.idx,
            "Debug: users={d} chans={d} dcc={d} binds={d} timers={d} utimers={d} queues=[m:{d} s:{d} h:{d} n:{d}] traffic=[irc:{d}/{d} botnet:{d}/{d} partyline:{d}/{d}]",
            .{
                mgr.bot.users.count(),
                mgr.bot.channels.channels.items.len,
                mgr.entries.items.len,
                bind_cnt,
                mgr.bot.timers.timers.items.len,
                mgr.bot.timers.utimers.items.len,
                mgr.bot.mode_queue.items.len,
                mgr.bot.server_queue.items.len,
                mgr.bot.help_queue.items.len,
                mgr.bot.now_queue.items.len,
                mgr.bot.traffic.irc.in_total,
                mgr.bot.traffic.irc.out_total,
                mgr.bot.traffic.botnet.in_total,
                mgr.bot.traffic.botnet.out_total,
                mgr.bot.traffic.partyline.in_total,
                mgr.bot.traffic.partyline.out_total,
            },
        );
    } else if (std.ascii.eqlIgnoreCase(cmd, "banner")) {
        mgr.sendBannerFile(e, mgr.bot.config.paths.telnet_banner);
    } else if (std.ascii.eqlIgnoreCase(cmd, "motd")) {
        mgr.sendBannerFile(e, mgr.bot.config.paths.motd);
    } else if (std.ascii.eqlIgnoreCase(cmd, "assoc")) {
        var r2 = args;
        const cid = core.misc.newSplit(&r2);
        const cname = core.misc.rmSpace(r2);
        if (cid.len == 0) {
            if (mgr.bot.assocs.count() == 0) {
                try mgr.sendIdx(e.idx, "No channel associations.");
            } else {
                var ait = mgr.bot.assocs.iterator();
                while (ait.next()) |kv| {
                    try mgr.sendFmtIdx(e.idx, "  {s} -> {s}", .{ kv.key_ptr.*, kv.value_ptr.* });
                }
            }
        } else if (cname.len == 0) {
            if (mgr.bot.assocs.get(cid)) |val| {
                try mgr.sendFmtIdx(e.idx, "Channel {s} is '{s}'.", .{ cid, val });
            } else {
                try mgr.sendFmtIdx(e.idx, "No association for channel {s}.", .{cid});
            }
        } else {
            if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
            const kdup = try mgr.allocator.dupe(u8, cid);
            errdefer mgr.allocator.free(kdup);
            const vdup = try mgr.allocator.dupe(u8, cname);
            if (mgr.bot.assocs.fetchRemove(cid)) |old| {
                mgr.allocator.free(old.key);
                mgr.allocator.free(old.value);
            }
            try mgr.bot.assocs.put(mgr.allocator, kdup, vdup);
            try mgr.sendFmtIdx(e.idx, "Associated channel {s} with '{s}'.", .{ cid, cname });
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "killassoc")) {
        if (!requireMaster(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const cid = core.misc.rmSpace(args);
        if (cid.len == 0) return mgr.sendIdx(e.idx, "Usage: .killassoc <chan_id>");
        if (mgr.bot.assocs.fetchRemove(cid)) |old| {
            mgr.allocator.free(old.key);
            mgr.allocator.free(old.value);
            try mgr.sendFmtIdx(e.idx, "Removed association for channel {s}.", .{cid});
        } else {
            try mgr.sendFmtIdx(e.idx, "No association for channel {s}.", .{cid});
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "note")) {
        var r2 = args;
        const target = core.misc.newSplit(&r2);
        const body = core.misc.rmSpace(r2);
        if (target.len == 0 or body.len == 0) return mgr.sendIdx(e.idx, "Usage: .note <handle[@bot]> <message>");
        if (std.mem.indexOfScalar(u8, target, '@')) |at| {
            const to_nick = target[0..at];
            const to_bot = target[at + 1 ..];
            var ok = false;
            if (mgr.bot.hooks.botnet_call_fn) |bf| {
                var res = try bf(mgr.bot.hooks.botnet_ctx, mgr.allocator, "sendnote", &.{
                    .{ .string = @constCast(e.nick) },
                    .{ .string = @constCast(to_nick) },
                    .{ .string = @constCast(to_bot) },
                    .{ .string = @constCast(body) },
                });
                ok = res.asBool();
                res.deinit(mgr.allocator);
            }
            try mgr.sendIdx(e.idx, if (ok) "Sent remote note." else "Could not route remote note.");
        } else {
            try mgr.bot.notes_box.append(mgr.allocator, .{
                .from = try mgr.allocator.dupe(u8, e.nick),
                .to = try mgr.allocator.dupe(u8, target),
                .msg = try mgr.allocator.dupe(u8, body),
                .timestamp = mgr.bot.nowSeconds(),
            });
            try mgr.sendFmtIdx(e.idx, "Stored note for {s}.", .{target});
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "botinfo")) {
        try mgr.sendFmtIdx(e.idx, "Botinfo: {s} (Zigdrop 1.10.1)", .{mgr.bot.effectiveBotnetNick()});
        if (mgr.bot.hooks.botnet_call_fn) |bf| {
            var res = try bf(mgr.bot.hooks.botnet_ctx, mgr.allocator, "botlist", &.{});
            defer res.deinit(mgr.allocator);
            if (res == .list) {
                for (res.list) |row| {
                    if (row == .list and row.list.len >= 4) {
                        const b = try row.list[0].toStringAlloc(mgr.allocator);
                        defer mgr.allocator.free(b);
                        const up = try row.list[1].toStringAlloc(mgr.allocator);
                        defer mgr.allocator.free(up);
                        const v = try row.list[2].toStringAlloc(mgr.allocator);
                        defer mgr.allocator.free(v);
                        const sf = try row.list[3].toStringAlloc(mgr.allocator);
                        defer mgr.allocator.free(sf);
                        try mgr.sendFmtIdx(e.idx, "  {s} via {s} (v{s} share={s})", .{ b, up, v, sf });
                    }
                }
            }
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "trace")) {
        const target = core.misc.rmSpace(args);
        if (target.len == 0) return mgr.sendIdx(e.idx, "Usage: .trace <bot>");
        if (mgr.bot.hooks.botnet_call_fn) |bf| {
            var res = try bf(mgr.bot.hooks.botnet_ctx, mgr.allocator, "trace", &.{.{ .string = @constCast(target) }});
            defer res.deinit(mgr.allocator);
            const path = try res.toStringAlloc(mgr.allocator);
            defer mgr.allocator.free(path);
            if (path.len > 0) {
                try mgr.sendFmtIdx(e.idx, "Trace result: {s}", .{path});
            } else {
                try mgr.sendFmtIdx(e.idx, "Bot '{s}' is not linked.", .{target});
            }
        } else {
            try mgr.sendFmtIdx(e.idx, "Bot '{s}' is not linked.", .{target});
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "dccstat")) {
        const now_s = mgr.bot.nowSeconds();
        try mgr.sendIdx(e.idx, "IDX  HANDLE       TYPE       CHAN  IDLE  HOST");
        for (mgr.entries.items) |ent| {
            const idle_s = @max(now_s - ent.last_activity, 0);
            try mgr.sendFmtIdx(e.idx, "{d: >3}  {s: <12} {s: <10} {d: >4}  {d: >4}s {s}", .{
                ent.idx, ent.nick, @tagName(ent.dtype), ent.chan, idle_s, ent.host,
            });
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "bots")) {
        try cmdBots(mgr, e);
    } else if (std.ascii.eqlIgnoreCase(cmd, "bottree") or std.ascii.eqlIgnoreCase(cmd, "vbottree")) {
        try cmdBotTree(mgr, e);
    } else if (std.ascii.eqlIgnoreCase(cmd, "link")) {
        if (!requireBotmast(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const target = core.misc.rmSpace(args);
        if (target.len == 0) return mgr.sendIdx(e.idx, "Usage: .link <bot>");
        try cmdLink(mgr, e, target, true);
    } else if (std.ascii.eqlIgnoreCase(cmd, "unlink")) {
        if (!requireBotmast(&fr)) return mgr.sendIdx(e.idx, "Permission denied.");
        const target = core.misc.rmSpace(args);
        if (target.len == 0) return mgr.sendIdx(e.idx, "Usage: .unlink <bot>");
        try cmdLink(mgr, e, target, false);
    } else if (std.ascii.eqlIgnoreCase(cmd, "help")) {
        try cmdHelp(mgr, e, args);
    } else {
        try mgr.sendFmtIdx(e.idx, "What? Try '.help' (unknown command '.{s}').", .{cmd});
    }
}

fn resolveChanArg(mgr: *dcc.DccManager, tok: []const u8) ?[]const u8 {
    if (tok.len > 0 and (tok[0] == '#' or tok[0] == '&')) return tok;
    if (mgr.bot.channels.channels.items.len > 0) return mgr.bot.channels.channels.items[0].dname;
    return null;
}

fn cmdChanModeTarget(mgr: *dcc.DccManager, e: *dcc.DccEntry, mode_flag: []const u8, args: []const u8) !void {
    var r2 = args;
    const first = core.misc.newSplit(&r2);
    const has_chan = first.len > 0 and (first[0] == '#' or first[0] == '&');
    const chan = resolveChanArg(mgr, first) orelse return mgr.sendIdx(e.idx, "No active channel.");
    const nick = if (has_chan) core.misc.newSplit(&r2) else first;
    if (nick.len == 0) return mgr.sendFmtIdx(e.idx, "Usage: .op [#chan] <nick>", .{});
    const line = try std.fmt.allocPrint(mgr.allocator, "MODE {s} {s} {s}", .{ chan, mode_flag, nick });
    defer mgr.allocator.free(line);
    try mgr.bot.enqueueLine(.mode, line);
    try mgr.sendFmtIdx(e.idx, "Queued MODE {s} {s} {s}.", .{ chan, mode_flag, nick });
}

fn cmdKickOrBan(mgr: *dcc.DccManager, e: *dcc.DccEntry, ban_first: bool, args: []const u8) !void {
    var r2 = args;
    const first = core.misc.newSplit(&r2);
    const has_chan = first.len > 0 and (first[0] == '#' or first[0] == '&');
    const chan = resolveChanArg(mgr, first) orelse return mgr.sendIdx(e.idx, "No active channel.");
    const nick = if (has_chan) core.misc.newSplit(&r2) else first;
    const reason = if (core.misc.rmSpace(r2).len > 0) core.misc.rmSpace(r2) else "requested";
    if (nick.len == 0) return mgr.sendIdx(e.idx, "Usage: .kick [chan] <nick> [reason]");
    if (ban_first) {
        const bline = try std.fmt.allocPrint(mgr.allocator, "MODE {s} +b {s}!*@*", .{ chan, nick });
        defer mgr.allocator.free(bline);
        try mgr.bot.enqueueLine(.mode, bline);
    }
    const kline = try std.fmt.allocPrint(mgr.allocator, "KICK {s} {s} :{s}", .{ chan, nick, reason });
    defer mgr.allocator.free(kline);
    try mgr.bot.enqueueLine(.mode, kline);
    try mgr.sendFmtIdx(e.idx, "Kicked {s} from {s}.", .{ nick, chan });
}

fn pickChanMaskList(mgr: *dcc.DccManager, kind: store.channels.MaskKind, ch_opt: ?[]const u8) ?*store.channels.MaskList {
    if (ch_opt) |cn| {
        const ch = mgr.bot.channels.findByDname(cn) orelse return null;
        return switch (kind) {
            .ban => &ch.bans,
            .exempt => &ch.exempts,
            .invite => &ch.invites,
        };
    }
    return switch (kind) {
        .ban => &mgr.bot.channels.global_bans,
        .exempt => &mgr.bot.channels.global_exempts,
        .invite => &mgr.bot.channels.global_invites,
    };
}

fn cmdListMasks(mgr: *dcc.DccManager, e: *dcc.DccEntry, kind: store.channels.MaskKind, args: []const u8) !void {
    const ch_arg = core.misc.rmSpace(args);
    const label = switch (kind) {
        .ban => "bans",
        .exempt => "exempts",
        .invite => "invites",
    };
    const gl = pickChanMaskList(mgr, kind, null).?;
    if (ch_arg.len == 0 or std.ascii.eqlIgnoreCase(ch_arg, "all")) {
        try mgr.sendFmtIdx(e.idx, "Global {s}: {d}", .{ label, gl.items.items.len });
        for (gl.items.items, 1..) |rec, idx| {
            try mgr.sendFmtIdx(e.idx, "  [{d}] {s} ({s}) {s}", .{ idx, rec.mask, rec.desc, if (rec.sticky) "[sticky]" else "" });
        }
    }
    for (mgr.bot.channels.channels.items) |ch| {
        if (ch_arg.len > 0 and !std.ascii.eqlIgnoreCase(ch_arg, "all") and !core.rfc1459.eql(ch.dname, ch_arg)) continue;
        const cl = pickChanMaskList(mgr, kind, ch.dname).?;
        if (cl.items.items.len == 0 and !std.ascii.eqlIgnoreCase(ch_arg, ch.dname)) continue;
        try mgr.sendFmtIdx(e.idx, "{s} {s}: {d}", .{ ch.dname, label, cl.items.items.len });
        for (cl.items.items, 1..) |rec, idx| {
            try mgr.sendFmtIdx(e.idx, "  [{d}] {s} ({s}) {s}", .{ idx, rec.mask, rec.desc, if (rec.sticky) "[sticky]" else "" });
        }
    }
}

fn cmdAddMask(mgr: *dcc.DccManager, e: *dcc.DccEntry, kind: store.channels.MaskKind, args: []const u8) !void {
    var r2 = args;
    const mask = core.misc.newSplit(&r2);
    if (mask.len == 0) return mgr.sendIdx(e.idx, "Usage: .+ban|+exempt|+invite <mask> [#chan] [reason]");
    var ch_opt: ?[]const u8 = null;
    const next = core.misc.rmSpace(r2);
    if (next.len > 0 and (next[0] == '#' or next[0] == '&')) {
        ch_opt = core.misc.newSplit(&r2);
    }
    const reason = if (core.misc.rmSpace(r2).len > 0) core.misc.rmSpace(r2) else "requested";
    const ml = pickChanMaskList(mgr, kind, ch_opt) orelse return mgr.sendIdx(e.idx, "No such channel.");
    const now_s = mgr.bot.nowSeconds();
    try ml.add(mask, e.nick, reason, now_s + 120 * 60, now_s, now_s, false, false);
    const kind_code: []const u8 = switch (kind) {
        .ban => "b",
        .exempt => "e",
        .invite => "inv",
    };
    if (ch_opt) |cn| {
        mgr.bot.broadcastShareDelta("+{s}c {s} {s} {s} {s}", .{ kind_code, cn, mask, e.nick, reason });
    } else {
        mgr.bot.broadcastShareDelta("+{s} {s} {s} {s}", .{ kind_code, mask, e.nick, reason });
    }
    try mgr.sendFmtIdx(e.idx, "Added {s}{s}{s}.", .{ mask, if (ch_opt != null) " on " else "", ch_opt orelse "" });
}

fn cmdDelMask(mgr: *dcc.DccManager, e: *dcc.DccEntry, kind: store.channels.MaskKind, args: []const u8) !void {
    var r2 = args;
    const mask = core.misc.newSplit(&r2);
    const ch_tok = core.misc.newSplit(&r2);
    const ch_opt: ?[]const u8 = if (ch_tok.len > 0) ch_tok else null;
    const ml = pickChanMaskList(mgr, kind, ch_opt) orelse return mgr.sendIdx(e.idx, "No such channel.");
    if (ml.remove(mask)) {
        const kind_code: []const u8 = switch (kind) {
            .ban => "b",
            .exempt => "e",
            .invite => "inv",
        };
        if (ch_opt) |cn| {
            mgr.bot.broadcastShareDelta("-{s}c {s} {s}", .{ kind_code, cn, mask });
        } else {
            mgr.bot.broadcastShareDelta("-{s} {s}", .{ kind_code, mask });
        }
        try mgr.sendFmtIdx(e.idx, "Removed {s}.", .{mask});
    } else {
        try mgr.sendIdx(e.idx, "Not found.");
    }
}

fn cmdBots(mgr: *dcc.DccManager, e: *dcc.DccEntry) !void {
    if (mgr.bot.hooks.botnet_call_fn) |bf| {
        var res = try bf(mgr.bot.hooks.botnet_ctx, mgr.allocator, "bots", &.{});
        defer res.deinit(mgr.allocator);
        const s = try res.toStringAlloc(mgr.allocator);
        defer mgr.allocator.free(s);
        try mgr.sendFmtIdx(e.idx, "Bots: {s} {s}", .{ mgr.bot.effectiveBotnetNick(), s });
        return;
    }
    try mgr.sendFmtIdx(e.idx, "Bots: {s}", .{mgr.bot.effectiveBotnetNick()});
}

fn cmdBotTree(mgr: *dcc.DccManager, e: *dcc.DccEntry) !void {
    if (mgr.bot.hooks.botnet_call_fn) |bf| {
        var res = try bf(mgr.bot.hooks.botnet_ctx, mgr.allocator, "bottree", &.{});
        defer res.deinit(mgr.allocator);
        const s = try res.toStringAlloc(mgr.allocator);
        defer mgr.allocator.free(s);
        var lines = std.mem.splitScalar(u8, s, '\n');
        while (lines.next()) |ln| {
            if (ln.len > 0) try mgr.sendIdx(e.idx, ln);
        }
        return;
    }
    try mgr.sendIdx(e.idx, mgr.bot.effectiveBotnetNick());
}

fn cmdLink(mgr: *dcc.DccManager, e: *dcc.DccEntry, target: []const u8, do_link: bool) !void {
    if (mgr.bot.hooks.botnet_call_fn) |bf| {
        var arg_val = try script.egg_api.EggValue.cloneStr(mgr.allocator, target);
        defer arg_val.deinit(mgr.allocator);
        var res = try bf(mgr.bot.hooks.botnet_ctx, mgr.allocator, if (do_link) "link" else "unlink", &.{arg_val});
        defer res.deinit(mgr.allocator);
        try mgr.sendFmtIdx(e.idx, "{s} {s}: {s}", .{
            if (do_link) "Link" else "Unlink",
            target,
            if (res.asBool()) "initiated" else "failed",
        });
        return;
    }
    try mgr.sendIdx(e.idx, "Botnet engine not active.");
}

fn cmdWhom(mgr: *dcc.DccManager, e: *dcc.DccEntry) !void {
    try cmdWho(mgr, e);
    if (mgr.bot.hooks.botnet_call_fn) |bf| {
        var res = try bf(mgr.bot.hooks.botnet_ctx, mgr.allocator, "remote_party", &.{});
        defer res.deinit(mgr.allocator);
        const s = try res.toStringAlloc(mgr.allocator);
        defer mgr.allocator.free(s);
        if (s.len > 0) try mgr.sendFmtIdx(e.idx, "Remote party: {s}", .{s});
    }
}

fn cmdHelp(mgr: *dcc.DccManager, e: *dcc.DccEntry, args: []const u8) !void {
    const topic = core.misc.rmSpace(args);
    if (topic.len > 0 and !std.ascii.eqlIgnoreCase(topic, "all")) {
        try mgr.sendFmtIdx(e.idx, "Help for '.{s}': try '.{s} ...' or '.help' for all commands.", .{ topic, topic });
        return;
    }
    try mgr.sendIdx(e.idx, "Partyline: .who .whom .chat .me .away .back .echo .console .page .motd .banner .quit");
    try mgr.sendIdx(e.idx, "Channel/Ops: .say .act .msg .topic .op .deop .voice .devoice .halfop .dehalfop .kick .kickban");
    try mgr.sendIdx(e.idx, "Lists: .+ban .-ban .bans .stick .unstick .+exempt .-exempt .exempts .+invite .-invite .invites .+ignore .-ignore .ignores");
    try mgr.sendIdx(e.idx, "Users/Bots: .+user .-user .+host .-host .chattr .+bot .-bot .botattr .chaddr .chpass .newpass .chhandle .chinfo .comment .whois .match .bots .bottree .link .unlink .boot .su");
    try mgr.sendIdx(e.idx, "Admin: .+chan .-chan .chanset .chaninfo .resetbans .reset .flush .timers .utimers .binds .modules .loadmodule .unloadmodule .save .backup .reload .rehash .restart .jump .nick .dump .tcl .set .simul .status .uptime .traffic .die");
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

fn requireConfigOwner(mgr: *const dcc.DccManager, e: *const dcc.DccEntry, fr: *const core.flags.FlagRecord) bool {
    if (!fr.globOwner()) return false;
    if (mgr.bot.config.security.must_be_owner >= 2) {
        var it = std.mem.tokenizeAny(u8, mgr.bot.config.bot.owner, ", \t");
        var matched = false;
        while (it.next()) |tok| {
            if (std.ascii.eqlIgnoreCase(tok, e.nick)) {
                matched = true;
                break;
            }
        }
        if (!matched) return false;
    }
    return true;
}
