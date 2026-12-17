// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop Phase 7 DCC / Partyline / Telnet subsystem (`zig/src/dcc/`).

pub const dcc = @import("dcc.zig");
pub const cmds = @import("cmds.zig");

const std = @import("std");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const store = @import("../store/root.zig");
const config_mod = @import("../config/root.zig");
const script = @import("../script/root.zig");

test {
    _ = dcc;
    _ = cmds;
}

test "Live loopback TCP Telnet login (IAC + PBKDF2) + partyline commands + bind dcc" {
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

    const owner = try users.addUser("Admin", "*!admin@*", core.flags.USER_OWNER | core.flags.USER_MASTER | core.flags.USER_OP | core.flags.USER_PARTY);
    try users.setPassword(owner, "pass1234", .sha256, 256);

    var bot = try script.egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();

    const eng = try script.tcl_egg.TclEngine.init(a, &bot);
    defer eng.deinit();
    a.free(try eng.eval(
        \\bind dcc - hello dcc:hello
        \\proc dcc:hello {hand idx text} {
        \\  putdcc $idx "HELLO_DCC:$hand:$text"
        \\  return 0
        \\}
    ));

    var mgr = dcc.DccManager.init(a, &bot, null);
    defer mgr.deinit();
    mgr.installDccHook();

    const listener = try mgr.addListener(core.cidr.IpAddr.parse("127.0.0.1").?, 0, false, .all, null);
    const conn = try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, listener.port, null);
    defer net.socket.closeFd(conn.fd);

    var cli_lb = net.socket.LineBuffer.init(a, 4096);
    defer cli_lb.deinit();
    var out_all: std.ArrayList(u8) = .empty;
    defer out_all.deinit(a);

    var rbuf: [2048]u8 = undefined;
    var step_stage: u8 = 0;

    for (0..100) |i| {
        const now_ms: i64 = @as(i64, @intCast(i)) * 10 + 5000;
        try mgr.step(null, now_ms);

        while (try net.socket.readNonBlocking(conn.fd, &rbuf)) |n| {
            if (n == 0) break;
            try out_all.appendSlice(a, rbuf[0..n]);
        }

        if (step_stage == 0 and std.mem.indexOf(u8, out_all.items, "nickname.") != null) {
            // Send handle wrapped with Telnet IAC negotiation bytes.
            const raw = "\xFF\xFD\x03Admin\r\n";
            _ = try net.socket.writeNonBlocking(conn.fd, raw);
            step_stage = 1;
        } else if (step_stage == 1 and std.mem.indexOf(u8, out_all.items, "password.") != null) {
            _ = try net.socket.writeNonBlocking(conn.fd, "pass1234\r\n");
            step_stage = 2;
        } else if (step_stage == 2 and std.mem.indexOf(u8, out_all.items, "joined the party line.") != null) {
            _ = try net.socket.writeNonBlocking(conn.fd, ".+user Bob *!bob@example\r\n.chattr Bob +o\r\n.status\r\n.hello zigworld\r\n.who\r\n");
            step_stage = 3;
        } else if (step_stage == 3 and std.mem.indexOf(u8, out_all.items, "Party line members:") != null and std.mem.indexOf(u8, out_all.items, "HELLO_DCC:Admin:zigworld") != null) {
            break;
        }
        net.socket.sleepMs(2);
    }

    try std.testing.expect(std.mem.indexOf(u8, out_all.items, "Added Bob.") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_all.items, "I am Zigdrop") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_all.items, "HELLO_DCC:Admin:zigworld") != null);
    try std.testing.expect(users.getByHandle("Bob") != null);
    try std.testing.expect(users.getByHandle("Bob").?.getFlagRecord(null).globOp());
}
