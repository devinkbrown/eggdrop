// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Pure-Zig implementations of the 10 core Eggdrop modules whose engines live in Phases 2–7:
//! `blowfish`, `pbkdf2`, `channels`, `server`, `irc`, `share`, `dns`, `python`, `twitch`, `webui`.

const std = @import("std");
const core = @import("../core/root.zig");
const reg = @import("registry.zig");

pub fn registerAll(mgr: *reg.ModuleManager) !void {
    try mgr.registerBuiltin("blowfish", startBlowfish);
    try mgr.registerBuiltin("pbkdf2", startPbkdf2);
    try mgr.registerBuiltin("channels", startChannels);
    try mgr.registerBuiltin("server", startServer);
    try mgr.registerBuiltin("irc", startIrc);
    try mgr.registerBuiltin("share", startShare);
    try mgr.registerBuiltin("dns", startDns);
    try mgr.registerBuiltin("python", startPython);
    try mgr.registerBuiltin("twitch", startTwitch);
    try mgr.registerBuiltin("webui", startWebui);
}

fn startBlowfish(_: *reg.ModuleManager) !reg.ModuleInitResult {
    return .{ .major = 2, .minor = 2 };
}

fn startPbkdf2(_: *reg.ModuleManager) !reg.ModuleInitResult {
    return .{ .major = 1, .minor = 0 };
}

fn channelsMinutelyHook(ctx: ?*anyopaque) void {
    const mgr: *reg.ModuleManager = @ptrCast(@alignCast(ctx.?));
    const now_s = mgr.bot.nowSeconds();
    _ = mgr.bot.channels.global_bans.expireNow(now_s);
    _ = mgr.bot.channels.global_exempts.expireNow(now_s);
    _ = mgr.bot.channels.global_invites.expireNow(now_s);
    for (mgr.bot.channels.channels.items) |ch| {
        _ = ch.bans.expireNow(now_s);
        _ = ch.exempts.expireNow(now_s);
        _ = ch.invites.expireNow(now_s);
    }
}

fn channelsClose(mgr: *reg.ModuleManager, _: *reg.ModuleInfo) void {
    mgr.hooks.delHook(.minutely, channelsMinutelyHook);
}

fn startChannels(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    try mgr.hooks.addHook(.minutely, channelsMinutelyHook, mgr);
    return .{
        .major = 1,
        .minor = 1,
        .close_fn = channelsClose,
        .report_fn = struct {
            fn rep(m: *reg.ModuleManager, _: *reg.ModuleInfo, a: std.mem.Allocator, out: *std.ArrayList(u8), details: bool) !void {
                if (details) {
                    try out.print(a, "    Managing {d} channel(s)\n", .{m.bot.channels.channels.items.len});
                }
            }
        }.rep,
    };
}

fn startServer(_: *reg.ModuleManager) !reg.ModuleInitResult {
    return .{ .major = 1, .minor = 5 };
}

fn startIrc(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    try mgr.addDependency("irc", "server", 1, 5);
    try mgr.addDependency("irc", "channels", 1, 0);
    return .{ .major = 1, .minor = 5 };
}

fn startShare(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    try mgr.addDependency("share", "channels", 1, 0);
    return .{ .major = 2, .minor = 4 };
}

fn startDns(_: *reg.ModuleManager) !reg.ModuleInitResult {
    return .{ .major = 1, .minor = 2 };
}

fn startPython(_: *reg.ModuleManager) !reg.ModuleInitResult {
    return .{ .major = 1, .minor = 0 };
}

fn startTwitch(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    try mgr.addDependency("twitch", "server", 1, 5);
    return .{ .major = 1, .minor = 0 };
}

fn startWebui(_: *reg.ModuleManager) !reg.ModuleInitResult {
    return .{ .major = 1, .minor = 0 };
}
