// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop Phase 7 Botnet & Userfile Sharing (`zig/src/botnet/`).

pub const protocol = @import("protocol.zig");
pub const share = @import("share.zig");

const std = @import("std");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const store = @import("../store/root.zig");
const config_mod = @import("../config/root.zig");
const script = @import("../script/root.zig");

test {
    _ = protocol;
    _ = share;
}

test "ircu base64 integer codec roundtrip" {
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("A", protocol.intToBase64(0, &buf));
    try std.testing.expectEqual(@as(i32, 0), protocol.base64ToInt("A"));
    try std.testing.expectEqual(@as(i32, 4095), protocol.base64ToInt("]]"));
    const s = protocol.intToBase64(1100100, &buf);
    try std.testing.expectEqual(@as(i32, 1100100), protocol.base64ToInt(s));
}

test "Live 2-bot loopback botnet link, bind bot, full userfile share, and delta sync" {
    const a = std.testing.allocator;

    // Hub bot setup
    var hcfg = try config_mod.config.EggConfig.initDefault(a);
    defer hcfg.deinit();
    var husers = store.userdb.UserDb.init(a);
    defer husers.deinit();
    var hchans = store.channels.ChannelDb.init(a);
    defer hchans.deinit();
    var htimers = core.timers.TimerManager.init(a);
    defer htimers.deinit();
    var hlog = core.logging.Logger.init(a);
    defer hlog.deinit();
    var hbinds = try script.binds.BindRegistry.initDefaults(a);
    defer hbinds.deinit();
    var htraf = net.socket.TrafficStats{};

    var hbot = try script.egg_api.BotState.init(a, &hcfg, &husers, &hchans, &htimers, &hlog, &hbinds, &htraf);
    defer hbot.deinit();
    a.free(hbot.botnick);
    hbot.botnick = try a.dupe(u8, "HubBot");

    const hub_leaf_rec = try husers.addUser("LeafBot", null, core.flags.USER_BOT);
    hub_leaf_rec.bot_flags = core.flags.BOT_LEAF | core.flags.BOT_SHARE | core.flags.BOT_PASSIVE;
    try husers.setPassword(hub_leaf_rec, "linksecret", .sha256, 128);
    const alice = try husers.addUser("Alice", "alice!*@trusted.net", core.flags.USER_OWNER | core.flags.USER_OP);
    _ = try alice.addAccount("alice_acct");

    // Leaf bot setup
    var lcfg = try config_mod.config.EggConfig.initDefault(a);
    defer lcfg.deinit();
    var lusers = store.userdb.UserDb.init(a);
    defer lusers.deinit();
    var lchans = store.channels.ChannelDb.init(a);
    defer lchans.deinit();
    var ltimers = core.timers.TimerManager.init(a);
    defer ltimers.deinit();
    var llog = core.logging.Logger.init(a);
    defer llog.deinit();
    var lbinds = try script.binds.BindRegistry.initDefaults(a);
    defer lbinds.deinit();
    var ltraf = net.socket.TrafficStats{};

    var lbot = try script.egg_api.BotState.init(a, &lcfg, &lusers, &lchans, &ltimers, &llog, &lbinds, &ltraf);
    defer lbot.deinit();
    a.free(lbot.botnick);
    lbot.botnick = try a.dupe(u8, "LeafBot");

    const leng = try script.tcl_egg.TclEngine.init(a, &lbot);
    defer leng.deinit();
    a.free(try leng.eval(
        \\set bot_msgs {}
        \\bind bot - pingmsg on_botmsg
        \\proc on_botmsg {from cmd arg} { global bot_msgs; lappend bot_msgs "$from:$cmd:$arg" }
    ));

    const leaf_hub_rec = try lusers.addUser("HubBot", null, core.flags.USER_BOT);
    leaf_hub_rec.bot_flags = core.flags.BOT_HUB | core.flags.BOT_SHARE | core.flags.BOT_AGGRESSIVE;
    try lusers.setPassword(leaf_hub_rec, "linksecret", .sha256, 128);

    var hub = protocol.BotnetEngine.init(a, &hbot, null);
    defer hub.deinit();
    var leaf = protocol.BotnetEngine.init(a, &lbot, null);
    defer leaf.deinit();

    const hub_port = try hub.listenBots(core.cidr.IpAddr.parse("127.0.0.1").?, 0);
    _ = try leaf.connectBot("HubBot", core.cidr.IpAddr.parse("127.0.0.1").?, hub_port, false);

    // Run protocol + full userfile share (`u?` -> `uy` -> `us` -> `#4v:` -> `e` -> `!`).
    for (0..80) |i| {
        const now_ms: i64 = @as(i64, @intCast(i)) * 10 + 1000;
        try hub.step(now_ms);
        try leaf.step(now_ms);
        const llink = leaf.findLinkByNick("HubBot");
        if (llink != null and llink.?.state == .linked and
            llink.?.share_peer != null and llink.?.share_peer.?.state == .synced and
            lusers.getByHandle("Alice") != null)
        {
            break;
        }
        net.socket.sleepMs(2);
    }

    try std.testing.expect(hub.inChain("LeafBot"));
    try std.testing.expect(leaf.inChain("HubBot"));
    try std.testing.expect(lusers.getByHandle("Alice") != null);
    try std.testing.expect(lusers.getByAccount("alice_acct") != null);

    // Send directed botnet zapf (`z`) message + incremental share delta (`n` + `+b`).
    try hub.sendZapf("LeafBot", "pingmsg", "hello_leaf");
    const hub_leaf_link = hub.findLinkByNick("LeafBot").?;
    try hub_leaf_link.sendLine("s n Bob - o");
    try hub_leaf_link.sendLine("s +b *!*@evil.host HubBot spam");

    for (0..30) |i| {
        try hub.step(2000 + @as(i64, @intCast(i)) * 10);
        try leaf.step(2000 + @as(i64, @intCast(i)) * 10);
        if (lusers.getByHandle("Bob") != null and lchans.global_bans.matches("evil!u@evil.host")) break;
        net.socket.sleepMs(2);
    }

    try std.testing.expect(lusers.getByHandle("Bob") != null);
    try std.testing.expect(lchans.global_bans.matches("evil!u@evil.host"));

    const bot_msgs = try leng.eval("set bot_msgs");
    defer a.free(bot_msgs);
    try std.testing.expect(std.mem.indexOf(u8, bot_msgs, "HubBot:pingmsg:hello_leaf") != null);

    const tree = try hub.formatBotTreeAlloc(a);
    defer a.free(tree);
    try std.testing.expect(std.mem.indexOf(u8, tree, "LeafBot") != null);
}
