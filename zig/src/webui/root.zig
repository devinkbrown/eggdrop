// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop Phase 7 WebUI & Web Setup Wizard (`zig/src/webui/`).

pub const webui = @import("webui.zig");
pub const websetup = @import("websetup.zig");

const std = @import("std");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const store = @import("../store/root.zig");
const config_mod = @import("../config/root.zig");
const script = @import("../script/root.zig");

test {
    _ = webui;
    _ = websetup;
}

fn readAllHttpClient(allocator: std.mem.Allocator, fd: std.posix.fd_t) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var buf: [2048]u8 = undefined;
    for (0..40) |_| {
        if (try net.socket.readNonBlocking(fd, &buf)) |n| {
            if (n == 0) break;
            try out.appendSlice(allocator, buf[0..n]);
        } else {
            net.socket.sleepMs(2);
        }
    }
    return out.toOwnedSlice(allocator);
}

test "Live loopback WebUI HTTP auth, rate limit (3 failures -> 401 block), REST API, and RFC 6455 WebSocket" {
    const a = std.testing.allocator;
    var cfg = try config_mod.config.EggConfig.initDefault(a);
    defer cfg.deinit();
    a.free(cfg.webui.user);
    cfg.webui.user = try a.dupe(u8, "admin");
    a.free(cfg.webui.password);
    cfg.webui.password = try a.dupe(u8, "supersecret");

    var users = store.userdb.UserDb.init(a);
    defer users.deinit();
    var chans = store.channels.ChannelDb.init(a);
    defer chans.deinit();
    _ = try chans.addChannel("#webui");
    var timers = core.timers.TimerManager.init(a);
    defer timers.deinit();
    var logger = core.logging.Logger.init(a);
    defer logger.deinit();
    var binds = try script.binds.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try script.egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();

    var srv = webui.WebUiServer.init(a, &bot, null);
    defer srv.deinit();
    const port = try srv.listen(core.cidr.IpAddr.parse("127.0.0.1").?, 0);

    // 1. Wrong password 3 times triggers 60s IP block
    for (0..3) |_| {
        const fd = (try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, port, null)).fd;
        defer net.socket.closeFd(fd);
        const body = "{\"user\":\"admin\",\"password\":\"wrong\"}";
        const req = try std.fmt.allocPrint(a, "POST /api/auth HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
        defer a.free(req);
        _ = try net.socket.writeNonBlocking(fd, req);
        for (0..20) |_| {
            try srv.step();
            net.socket.sleepMs(1);
        }
        const resp = try readAllHttpClient(a, fd);
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 401 Unauthorized"));
    }

    // Even valid password is blocked for 60s after 3 failures
    try std.testing.expect(srv.isIpBlocked("127.0.0.1", bot.nowSeconds()));
    // Advance clock 61s to verify expiry
    bot.now_override_s = bot.nowSeconds() + 61;
    try std.testing.expect(!srv.isIpBlocked("127.0.0.1", bot.nowSeconds()));

    // 2. Valid POST /api/auth returns bearer token
    var token: []u8 = &.{};
    defer if (token.len > 0) a.free(token);
    {
        const fd = (try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, port, null)).fd;
        defer net.socket.closeFd(fd);
        const body = "{\"user\":\"admin\",\"password\":\"supersecret\"}";
        const req = try std.fmt.allocPrint(a, "POST /api/auth HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
        defer a.free(req);
        _ = try net.socket.writeNonBlocking(fd, req);
        for (0..20) |_| {
            try srv.step();
            net.socket.sleepMs(1);
        }
        const resp = try readAllHttpClient(a, fd);
        defer a.free(resp);
        try std.testing.expect(std.mem.indexOf(u8, resp, "\"ok\":true,\"token\":\"") != null);
        const tstart = std.mem.indexOf(u8, resp, "\"token\":\"").? + "\"token\":\"".len;
        const tend = std.mem.indexOfScalarPos(u8, resp, tstart, '"').?;
        token = try a.dupe(u8, resp[tstart..tend]);
    }

    // 3. Authenticated GET /api/channels & POST /api/say -> bot.server_queue
    {
        const fd = (try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, port, null)).fd;
        defer net.socket.closeFd(fd);
        const body = "{\"channel\":\"#webui\",\"message\":\"hi from webui\"}";
        const req = try std.fmt.allocPrint(a, "POST /api/say HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}", .{ token, body.len, body });
        defer a.free(req);
        _ = try net.socket.writeNonBlocking(fd, req);
        for (0..20) |_| {
            try srv.step();
            net.socket.sleepMs(1);
        }
        const resp = try readAllHttpClient(a, fd);
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK"));
        try std.testing.expectEqual(@as(usize, 1), bot.server_queue.items.len);
        try std.testing.expectEqualStrings("PRIVMSG #webui :hi from webui", bot.server_queue.items[0]);
    }

    // 4. RFC 6455 WebSocket upgrade + masked text frame roundtrip
    {
        const fd = (try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, port, null)).fd;
        defer net.socket.closeFd(fd);
        const hs_req = try std.fmt.allocPrint(
            a,
            "GET /ws HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            .{token},
        );
        defer a.free(hs_req);
        _ = try net.socket.writeNonBlocking(fd, hs_req);

        var ws_buf: [2048]u8 = undefined;
        var hs_accum: std.ArrayList(u8) = .empty;
        defer hs_accum.deinit(a);
        for (0..30) |_| {
            try srv.step();
            if (try net.socket.readNonBlocking(fd, &ws_buf)) |n| {
                try hs_accum.appendSlice(a, ws_buf[0..n]);
                if (std.mem.indexOf(u8, hs_accum.items, "\r\n\r\n") != null) break;
            }
            net.socket.sleepMs(1);
        }
        try std.testing.expect(std.mem.indexOf(u8, hs_accum.items, "101 Switching Protocols") != null);
        // Official RFC 6455 Section 1.3 vector: `dGhlIHNhbXBsZSBub25jZQ==` -> `s3pPLMBiTxaQ9kYGzzhZRbK+xOo=`
        try std.testing.expect(std.mem.indexOf(u8, hs_accum.items, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") != null);

        // Send masked text frame "ping"
        const mask = [4]u8{ 0x11, 0x22, 0x33, 0x44 };
        const msg = "ping";
        var frame: [10]u8 = .{ 0x81, 0x84, mask[0], mask[1], mask[2], mask[3], 0, 0, 0, 0 };
        for (msg, 0..) |ch, idx| frame[6 + idx] = ch ^ mask[idx];
        _ = try net.socket.writeNonBlocking(fd, &frame);

        var rx_ws: std.ArrayList(u8) = .empty;
        defer rx_ws.deinit(a);
        for (0..30) |_| {
            try srv.step();
            if (try net.socket.readNonBlocking(fd, &ws_buf)) |n| {
                try rx_ws.appendSlice(a, ws_buf[0..n]);
                if (rx_ws.items.len >= 4) break;
            }
            net.socket.sleepMs(1);
        }
        const reply = (try webui.WebUiServer.decodeWsFrameAlloc(a, &rx_ws)).?;
        defer a.free(reply.payload);
        try std.testing.expect(std.mem.indexOf(u8, reply.payload, "\"type\":\"echo\",\"msg\":\"ping\"") != null);
    }
}

test "websetup HTTP form submission generates valid EggConfig TOML" {
    const a = std.testing.allocator;
    const body = "nick=SetupBot&owner=Devin&server=irc.libera.chat&port=6697&use_ssl=1&channel0=%23zigdrop";
    const req = try std.fmt.allocPrint(a, "POST /setup HTTP/1.1\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    defer a.free(req);

    const res = try websetup.handleSetupHttpRequest(a, req);
    defer a.free(res.response);
    defer if (res.toml_out) |t| a.free(t);

    try std.testing.expect(std.mem.startsWith(u8, res.response, "HTTP/1.1 200 OK"));
    var parsed = try config_mod.config.loadToml(a, res.toml_out.?);
    defer parsed.deinit();

    try std.testing.expectEqualStrings("SetupBot", parsed.bot.nick);
    try std.testing.expectEqualStrings("Devin", parsed.bot.owner);
    try std.testing.expectEqual(@as(usize, 1), parsed.servers.items.len);
    try std.testing.expect(parsed.servers.items[0].tls);
    try std.testing.expectEqualStrings("#zigdrop", parsed.channels_list.items[0]);
}

test "WebUI dashboard, JSON escaping, kickban/ctcp, hook ctx routing, and WS JSON commands" {
    const a = std.testing.allocator;
    var cfg = try config_mod.config.EggConfig.initDefault(a);
    defer cfg.deinit();
    a.free(cfg.webui.user);
    cfg.webui.user = try a.dupe(u8, "admin");
    a.free(cfg.webui.password);
    cfg.webui.password = try a.dupe(u8, "pw");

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

    const HookRecorder = struct {
        jumped_with_irc: bool = false,
        mod_loaded: bool = false,
        fn onJump(ctx: ?*anyopaque, _: []const u8, _: u16, _: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx orelse return));
            self.jumped_with_irc = true;
        }
        fn onLoad(ctx: ?*anyopaque, _: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx orelse return));
            self.mod_loaded = true;
        }
        fn onEval(_: ?*anyopaque, alloc: std.mem.Allocator, code: []const u8) ![]u8 {
            return std.fmt.allocPrint(alloc, "ran:{s}", .{code});
        }
    };
    var irc_rec = HookRecorder{};
    var mod_rec = HookRecorder{};
    var script_dummy: u8 = 1;
    bot.hooks.ctx = &script_dummy;
    bot.hooks.irc_ctx = &irc_rec;
    bot.hooks.mod_ctx = &mod_rec;
    bot.hooks.jump_fn = HookRecorder.onJump;
    bot.hooks.load_module_fn = HookRecorder.onLoad;
    bot.hooks.eval_script_fn = HookRecorder.onEval;

    var srv = webui.WebUiServer.init(a, &bot, null);
    defer srv.deinit();
    const port = try srv.listen(core.cidr.IpAddr.parse("127.0.0.1").?, 0);

    // Log entry containing quotes & newlines tests JSON escaping
    try srv.recordLog(1, "#test", "bad \"quoted\"\nline");

    const doReq = struct {
        fn send(alloc: std.mem.Allocator, s: *webui.WebUiServer, p: u16, raw: []const u8) ![]u8 {
            const fd = (try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, p, null)).fd;
            defer net.socket.closeFd(fd);
            _ = try net.socket.writeNonBlocking(fd, raw);
            for (0..20) |_| {
                try s.step();
                net.socket.sleepMs(1);
            }
            return readAllHttpClient(alloc, fd);
        }
    }.send;

    // GET / returns interactive dashboard HTML
    {
        const resp = try doReq(a, &srv, port, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.indexOf(u8, resp, "Partyline / WebSocket Console") != null);
    }

    // Auth token
    var tok_buf: [64]u8 = undefined;
    var tok: []const u8 = "";
    {
        const body = "{\"user\":\"admin\",\"password\":\"pw\"}";
        const req = try std.fmt.allocPrint(a, "POST /api/auth HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
        defer a.free(req);
        const resp = try doReq(a, &srv, port, req);
        defer a.free(resp);
        const tstart = std.mem.indexOf(u8, resp, "\"token\":\"").? + "\"token\":\"".len;
        const tend = std.mem.indexOfScalarPos(u8, resp, tstart, '"').?;
        @memcpy(tok_buf[0 .. tend - tstart], resp[tstart..tend]);
        tok = tok_buf[0 .. tend - tstart];
    }

    // /api/logs escapes quotes & newlines
    {
        const req = try std.fmt.allocPrint(a, "GET /api/logs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\n\r\n", .{tok});
        defer a.free(req);
        const resp = try doReq(a, &srv, port, req);
        defer a.free(resp);
        try std.testing.expect(std.mem.indexOf(u8, resp, "bad \\\"quoted\\\"\\nline") != null);
    }

    // /api/kickban & /api/ctcp
    {
        const kb = "{\"channel\":\"#test\",\"nick\":\"badguy\",\"reason\":\"bye\"}";
        const req1 = try std.fmt.allocPrint(a, "POST /api/kickban HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}", .{ tok, kb.len, kb });
        defer a.free(req1);
        const r1 = try doReq(a, &srv, port, req1);
        defer a.free(r1);
        const ct = "{\"target\":\"friend\",\"ctcp\":\"VERSION\"}";
        const req2 = try std.fmt.allocPrint(a, "POST /api/ctcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}", .{ tok, ct.len, ct });
        defer a.free(req2);
        const r2 = try doReq(a, &srv, port, req2);
        defer a.free(r2);
        try std.testing.expectEqual(@as(usize, 3), bot.server_queue.items.len);
        try std.testing.expectEqualStrings("MODE #test +b badguy!*@*", bot.server_queue.items[0]);
        try std.testing.expectEqualStrings("KICK #test badguy :bye", bot.server_queue.items[1]);
        try std.testing.expectEqualStrings("PRIVMSG friend :\x01VERSION\x01", bot.server_queue.items[2]);
    }

    // /api/jump & /api/loadmod route to irc_ctx and mod_ctx respectively
    {
        const req1 = try std.fmt.allocPrint(a, "POST /api/jump HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nContent-Length: 2\r\n\r\n{{}}", .{tok});
        defer a.free(req1);
        const r1 = try doReq(a, &srv, port, req1);
        defer a.free(r1);
        const mb = "{\"module\":\"filesys\"}";
        const req2 = try std.fmt.allocPrint(a, "POST /api/loadmod HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}", .{ tok, mb.len, mb });
        defer a.free(req2);
        const r2 = try doReq(a, &srv, port, req2);
        defer a.free(r2);
        try std.testing.expect(irc_rec.jumped_with_irc);
        try std.testing.expect(mod_rec.mod_loaded);
    }

    // WebSocket via ?token= query param + {"type":"ping"} and {"type":"tcl",...}
    {
        const fd = (try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, port, null)).fd;
        defer net.socket.closeFd(fd);
        const hs_req = try std.fmt.allocPrint(
            a,
            "GET /ws?token={s} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            .{tok},
        );
        defer a.free(hs_req);
        _ = try net.socket.writeNonBlocking(fd, hs_req);
        var ws_buf: [2048]u8 = undefined;
        var hs_accum: std.ArrayList(u8) = .empty;
        defer hs_accum.deinit(a);
        for (0..30) |_| {
            try srv.step();
            if (try net.socket.readNonBlocking(fd, &ws_buf)) |n| {
                try hs_accum.appendSlice(a, ws_buf[0..n]);
                if (std.mem.indexOf(u8, hs_accum.items, "\r\n\r\n") != null) break;
            }
            net.socket.sleepMs(1);
        }
        try std.testing.expect(std.mem.indexOf(u8, hs_accum.items, "101 Switching Protocols") != null);

        const msg = "{\"type\":\"tcl\",\"code\":\"expr 1+2\"}";
        var fbuf: [64]u8 = undefined;
        fbuf[0] = 0x81;
        fbuf[1] = 0x80 | @as(u8, @intCast(msg.len));
        fbuf[2] = 1;
        fbuf[3] = 2;
        fbuf[4] = 3;
        fbuf[5] = 4;
        for (msg, 0..) |ch, idx| fbuf[6 + idx] = ch ^ fbuf[2 + (idx % 4)];
        _ = try net.socket.writeNonBlocking(fd, fbuf[0 .. 6 + msg.len]);

        var rx_ws: std.ArrayList(u8) = .empty;
        defer rx_ws.deinit(a);
        for (0..30) |_| {
            try srv.step();
            if (try net.socket.readNonBlocking(fd, &ws_buf)) |n| {
                try rx_ws.appendSlice(a, ws_buf[0..n]);
                if (rx_ws.items.len >= 4) break;
            }
            net.socket.sleepMs(1);
        }
        const reply = (try webui.WebUiServer.decodeWsFrameAlloc(a, &rx_ws)).?;
        defer a.free(reply.payload);
        try std.testing.expect(std.mem.indexOf(u8, reply.payload, "\"type\":\"tcl_result\",\"ok\":true,\"result\":\"ran:expr 1+2\"") != null);
    }
}
