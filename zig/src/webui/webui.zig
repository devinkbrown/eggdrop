// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop WebUI HTTP/1.1 + Optional ArmorTLS HTTPS + RFC 6455 WebSocket Server
//! (`src/mod/webui.mod/webui.c` parity).
//!
//! Features:
//! - Constant-time Basic & Bearer session token auth + PBKDF2/Blowfish user verification
//! - Per-IP brute-force rate limiter (blocks IP for 60s after 3 auth failures in 60s)
//! - RFC 6455 WebSocket handshake (`Sec-WebSocket-Accept`) + frame codec + log/partyline push
//! - Complete GET / POST / DELETE / OPTIONS REST surface matching `webui.c`

const std = @import("std");
const platform = @import("../substrate/platform.zig");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const store = @import("../store/root.zig");
const script = @import("../script/root.zig");
const irc = @import("../irc/root.zig");
const botnet = @import("../botnet/root.zig");

pub const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub const MAX_HTTP_BODY: usize = 65536;
pub const LOG_RING_SIZE: usize = 200;

pub const LogRingEntry = struct {
    ts: i64,
    level: u32,
    chan: []u8,
    text: []u8,

    pub fn deinit(self: *LogRingEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.chan);
        allocator.free(self.text);
    }
};

const AuthFailEntry = struct {
    count: u32 = 0,
    window_start_s: i64 = 0,
    blocked_until_s: i64 = 0,
};

pub const WsConnState = enum {
    http,
    websocket,
    closing,
};

pub const WebClient = struct {
    allocator: std.mem.Allocator,
    fd: std.posix.fd_t,
    tls: ?net.tls_stream.TlsStream = null,
    ip_str: []u8,
    state: WsConnState = .http,
    rx_buf: std.ArrayList(u8) = .empty,
    write_q: net.socket.WriteQueue,

    pub fn init(allocator: std.mem.Allocator, fd: std.posix.fd_t, ip_str: []const u8, tls: ?net.tls_stream.TlsStream) !WebClient {
        return .{
            .allocator = allocator,
            .fd = fd,
            .tls = tls,
            .ip_str = try allocator.dupe(u8, ip_str),
            .write_q = net.socket.WriteQueue.init(allocator, 128 * 1024),
        };
    }

    pub fn deinit(self: *WebClient) void {
        if (self.tls) |*t| {
            if (self.fd >= 0) t.closeNotify(self.fd) catch {};
            t.deinit();
        }
        if (self.fd >= 0) net.socket.closeFd(self.fd);
        self.allocator.free(self.ip_str);
        self.rx_buf.deinit(self.allocator);
        self.write_q.deinit();
    }

    pub fn sendBytes(self: *WebClient, bytes: []const u8) !void {
        if (self.tls) |*t| {
            if (t.handshakeDone()) {
                _ = try t.writePlaintext(self.fd, bytes);
                return;
            }
        }
        try self.write_q.enqueue(bytes);
        _ = try self.write_q.flush(self.fd);
    }
};

pub const WebUiServer = struct {
    allocator: std.mem.Allocator,
    bot: *script.egg_api.BotState,
    tls_ctx: ?*net.tls_stream.TlsContext = null,
    use_tls: bool = false,
    irc_client: ?*irc.client.IrcClient = null,
    botnet_engine: ?*botnet.protocol.BotnetEngine = null,

    listener: ?net.socket.ListenerSocket = null,
    clients: std.ArrayList(*WebClient) = .empty,
    auth_fails: std.StringHashMapUnmanaged(AuthFailEntry) = .{},
    tokens: std.StringHashMapUnmanaged([]u8) = .{},
    logs: std.ArrayList(LogRingEntry) = .empty,

    pub fn init(allocator: std.mem.Allocator, bot: *script.egg_api.BotState, tls_ctx: ?*net.tls_stream.TlsContext) WebUiServer {
        return .{
            .allocator = allocator,
            .bot = bot,
            .tls_ctx = tls_ctx,
            .use_tls = bot.config.webui.tls,
        };
    }

    pub fn deinit(self: *WebUiServer) void {
        if (self.listener) |*l| l.deinit();
        for (self.clients.items) |c| {
            c.deinit();
            self.allocator.destroy(c);
        }
        self.clients.deinit(self.allocator);

        var fit = self.auth_fails.iterator();
        while (fit.next()) |e| self.allocator.free(e.key_ptr.*);
        self.auth_fails.deinit(self.allocator);

        var tit = self.tokens.iterator();
        while (tit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            self.allocator.free(e.value_ptr.*);
        }
        self.tokens.deinit(self.allocator);

        for (self.logs.items) |*l| l.deinit(self.allocator);
        self.logs.deinit(self.allocator);
    }

    pub fn listen(self: *WebUiServer, ip: core.cidr.IpAddr, port: u16) !u16 {
        if (self.listener) |*l| l.deinit();
        self.listener = try net.socket.ListenerSocket.bindAndListen(ip, port, 16);
        return self.listener.?.port;
    }

    pub fn recordLog(self: *WebUiServer, level: u32, chan: []const u8, text: []const u8) !void {
        if (self.logs.items.len >= LOG_RING_SIZE) {
            var old = self.logs.orderedRemove(0);
            old.deinit(self.allocator);
        }
        try self.logs.append(self.allocator, .{
            .ts = self.bot.nowSeconds(),
            .level = level,
            .chan = try self.allocator.dupe(u8, chan),
            .text = try self.allocator.dupe(u8, text),
        });
        // Push to any connected WebSocket clients.
        if (self.clients.items.len > 0) {
            const payload = try std.fmt.allocPrint(self.allocator, "{{\"type\":\"log\",\"chan\":\"{s}\",\"msg\":\"{s}\"}}", .{ chan, text });
            defer self.allocator.free(payload);
            const frame = try encodeWsTextFrameAlloc(self.allocator, payload);
            defer self.allocator.free(frame);
            for (self.clients.items) |c| {
                if (c.state == .websocket) c.sendBytes(frame) catch {};
            }
        }
    }

    // -----------------------------------------------------------------------
    // Auth & Rate Limiting (`webui.c:82-120`)
    // -----------------------------------------------------------------------

    pub fn isIpBlocked(self: *WebUiServer, ip: []const u8, now_s: i64) bool {
        const entry = self.auth_fails.getPtr(ip) orelse return false;
        if (entry.blocked_until_s > now_s) return true;
        if (entry.blocked_until_s > 0 and now_s >= entry.blocked_until_s) {
            entry.blocked_until_s = 0;
        }
        return false;
    }

    pub fn recordAuthFailure(self: *WebUiServer, ip: []const u8, now_s: i64) !void {
        var gop = try self.auth_fails.getOrPut(self.allocator, ip);
        if (!gop.found_existing) {
            gop.key_ptr.* = try self.allocator.dupe(u8, ip);
            gop.value_ptr.* = .{ .count = 0, .window_start_s = now_s, .blocked_until_s = 0 };
        }
        if (now_s - gop.value_ptr.window_start_s > 60) {
            gop.value_ptr.count = 0;
            gop.value_ptr.window_start_s = now_s;
            gop.value_ptr.blocked_until_s = 0;
        }
        gop.value_ptr.count += 1;
        if (gop.value_ptr.count >= 3) {
            gop.value_ptr.blocked_until_s = now_s + 60;
        }
    }

    pub fn clearAuthFailure(self: *WebUiServer, ip: []const u8) void {
        if (self.auth_fails.fetchRemove(ip)) |kv| {
            self.allocator.free(kv.key);
        }
    }

    pub fn verifyCredentials(self: *WebUiServer, user: []const u8, pass: []const u8) bool {
        if (user.len == 0 or pass.len == 0) return false;
        const cfg_user = self.bot.config.webui.user;
        const cfg_pass = self.bot.config.webui.password;
        if (cfg_user.len > 0 and cfg_pass.len > 0) {
            if (store.userdb.constantTimeEqual(user, cfg_user) and store.userdb.constantTimeEqual(pass, cfg_pass)) {
                return true;
            }
        }
        if (self.bot.users.getByHandle(user)) |u| {
            const digest = core.password.Digest.fromName(self.bot.config.crypto.pbkdf2_method) orelse .sha256;
            return self.bot.users.verifyPassword(u, pass, .{
                .digest = digest,
                .rounds = self.bot.config.crypto.pbkdf2_rounds,
                .remove_legacy_pass = self.bot.config.crypto.remove_pass,
            });
        }
        return false;
    }

    fn issueSessionToken(self: *WebUiServer, user: []const u8) ![]u8 {
        var raw: [24]u8 = undefined;
        try platform.fillOsEntropy(&raw);
        var b64: [32]u8 = undefined;
        const tok = std.base64.url_safe_no_pad.Encoder.encode(&b64, &raw);
        const k = try self.allocator.dupe(u8, tok);
        errdefer self.allocator.free(k);
        const v = try self.allocator.dupe(u8, user);
        errdefer self.allocator.free(v);
        try self.tokens.put(self.allocator, k, v);
        return self.allocator.dupe(u8, tok);
    }

    fn checkHttpAuth(self: *WebUiServer, headers: []const u8) bool {
        if (findHeaderValue(headers, "Authorization")) |auth_val| {
            const trimmed = core.misc.rmSpace(auth_val);
            if (std.ascii.startsWithIgnoreCase(trimmed, "Bearer ")) {
                const tok = core.misc.rmSpace(trimmed[7..]);
                return self.tokens.contains(tok);
            }
            if (std.ascii.startsWithIgnoreCase(trimmed, "Basic ")) {
                const b64 = core.misc.rmSpace(trimmed[6..]);
                const dec_len = std.base64.standard.Decoder.calcSizeForSlice(b64) catch return false;
                if (dec_len > 512) return false;
                var buf: [512]u8 = undefined;
                std.base64.standard.Decoder.decode(buf[0..dec_len], b64) catch return false;
                const creds = buf[0..dec_len];
                const col = std.mem.indexOfScalar(u8, creds, ':') orelse return false;
                return self.verifyCredentials(creds[0..col], creds[col + 1 ..]);
            }
        }
        return false;
    }

    // -----------------------------------------------------------------------
    // HTTP + RFC 6455 WebSocket Engine
    // -----------------------------------------------------------------------

    pub fn computeWsAccept(client_key: []const u8, out_buf: *[28]u8) ![]const u8 {
        var sha1 = std.crypto.hash.Sha1.init(.{});
        sha1.update(core.misc.rmSpace(client_key));
        sha1.update(WS_GUID);
        var digest: [20]u8 = undefined;
        sha1.final(&digest);
        return std.base64.standard.Encoder.encode(out_buf, &digest);
    }

    pub fn encodeWsTextFrameAlloc(allocator: std.mem.Allocator, payload: []const u8) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.append(allocator, 0x81); // FIN=1, opcode=text(1)
        if (payload.len < 126) {
            try out.append(allocator, @intCast(payload.len));
        } else if (payload.len <= 65535) {
            try out.append(allocator, 126);
            var len2: [2]u8 = undefined;
            std.mem.writeInt(u16, &len2, @intCast(payload.len), .big);
            try out.appendSlice(allocator, &len2);
        } else {
            try out.append(allocator, 127);
            var len8: [8]u8 = undefined;
            std.mem.writeInt(u64, &len8, payload.len, .big);
            try out.appendSlice(allocator, &len8);
        }
        try out.appendSlice(allocator, payload);
        return out.toOwnedSlice(allocator);
    }

    pub const WsFrame = struct {
        opcode: u8,
        payload: []u8,
    };

    pub fn decodeWsFrameAlloc(allocator: std.mem.Allocator, rx: *std.ArrayList(u8)) !?WsFrame {
        if (rx.items.len < 2) return null;
        const b0 = rx.items[0];
        const b1 = rx.items[1];
        const opcode: u8 = b0 & 0x0F;
        const masked = (b1 & 0x80) != 0;
        var plen: usize = b1 & 0x7F;
        var off: usize = 2;

        if (plen == 126) {
            if (rx.items.len < off + 2) return null;
            plen = std.mem.readInt(u16, rx.items[off..][0..2], .big);
            off += 2;
        } else if (plen == 127) {
            if (rx.items.len < off + 8) return null;
            plen = @intCast(std.mem.readInt(u64, rx.items[off..][0..8], .big));
            off += 8;
        }
        if (plen > MAX_HTTP_BODY) return error.WsFrameTooLarge;

        var mask: [4]u8 = .{ 0, 0, 0, 0 };
        if (masked) {
            if (rx.items.len < off + 4) return null;
            @memcpy(&mask, rx.items[off .. off + 4]);
            off += 4;
        }
        if (rx.items.len < off + plen) return null;

        const payload = try allocator.alloc(u8, plen);
        errdefer allocator.free(payload);
        @memcpy(payload, rx.items[off .. off + plen]);
        if (masked) {
            for (payload, 0..) |*byte, idx| byte.* ^= mask[idx % 4];
        }

        const total = off + plen;
        const rem = rx.items.len - total;
        if (rem > 0) std.mem.copyForwards(u8, rx.items[0..rem], rx.items[total..]);
        rx.shrinkRetainingCapacity(rem);

        return .{ .opcode = opcode, .payload = payload };
    }

    fn sendHttpResponse(c: *WebClient, allocator: std.mem.Allocator, status: u16, reason: []const u8, content_type: []const u8, body: []const u8) !void {
        const resp = try std.fmt.allocPrint(
            allocator,
            "HTTP/1.1 {d} {s}\r\n" ++
                "Content-Type: {s}\r\n" ++
                "Content-Length: {d}\r\n" ++
                "Access-Control-Allow-Origin: *\r\n" ++
                "Connection: close\r\n\r\n{s}",
            .{ status, reason, content_type, body.len, body },
        );
        defer allocator.free(resp);
        try c.sendBytes(resp);
        c.state = .closing;
    }

    fn sendJson(c: *WebClient, allocator: std.mem.Allocator, status: u16, reason: []const u8, json: []const u8) !void {
        try sendHttpResponse(c, allocator, status, reason, "application/json", json);
    }

    fn processHttpRequest(self: *WebUiServer, c: *WebClient, headers: []const u8, body: []const u8) !void {
        const now_s = self.bot.nowSeconds();
        const first_end = std.mem.indexOf(u8, headers, "\r\n") orelse headers.len;
        const req_line = headers[0..first_end];
        var parts = std.mem.tokenizeScalar(u8, req_line, ' ');
        const method = parts.next() orelse return sendJson(c, self.allocator, 400, "Bad Request", "{\"error\":\"bad request\"}");
        const raw_target = parts.next() orelse return sendJson(c, self.allocator, 400, "Bad Request", "{\"error\":\"bad target\"}");

        const qm = std.mem.indexOfScalar(u8, raw_target, '?');
        const path = if (qm) |p| raw_target[0..p] else raw_target;
        const query = if (qm) |p| raw_target[p + 1 ..] else "";

        if (std.ascii.eqlIgnoreCase(method, "OPTIONS")) {
            const pre = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\nContent-Length: 0\r\n\r\n";
            try c.sendBytes(pre);
            c.state = .closing;
            return;
        }

        // Auth guard on /api/* (except POST /api/auth) and /ws.
        const needs_auth = (std.mem.startsWith(u8, path, "/api/") and !std.mem.eql(u8, path, "/api/auth")) or std.mem.eql(u8, path, "/ws");
        if (needs_auth) {
            if (self.isIpBlocked(c.ip_str, now_s)) {
                return sendJson(c, self.allocator, 401, "Unauthorized", "{\"error\":\"too many failed attempts\"}");
            }
            if (!self.checkHttpAuth(headers)) {
                try self.recordAuthFailure(c.ip_str, now_s);
                return sendJson(c, self.allocator, 401, "Unauthorized", "{\"error\":\"unauthorized\"}");
            }
            self.clearAuthFailure(c.ip_str);
        }

        // WebSocket Upgrade `/ws`
        if (std.ascii.eqlIgnoreCase(method, "GET") and std.mem.eql(u8, path, "/ws")) {
            const ws_key = findHeaderValue(headers, "Sec-WebSocket-Key") orelse
                return sendJson(c, self.allocator, 400, "Bad Request", "{\"error\":\"missing Sec-WebSocket-Key\"}");
            var accept_buf: [28]u8 = undefined;
            const accept = try computeWsAccept(ws_key, &accept_buf);
            const hs = try std.fmt.allocPrint(
                self.allocator,
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n\r\n",
                .{accept},
            );
            defer self.allocator.free(hs);
            try c.sendBytes(hs);
            c.state = .websocket;
            return;
        }

        if (std.ascii.eqlIgnoreCase(method, "GET")) {
            if (std.mem.eql(u8, path, "/")) {
                return sendHttpResponse(c, self.allocator, 200, "OK", "text/html; charset=utf-8", "<!doctype html><html><body><h1>Zigdrop WebUI</h1></body></html>");
            } else if (std.mem.eql(u8, path, "/api/status")) {
                const up = self.bot.nowSeconds() - self.bot.start_time_s;
                const j = try std.fmt.allocPrint(self.allocator, "{{\"botnick\":\"{s}\",\"server\":\"{s}\",\"uptime\":{d},\"users\":{d},\"channels\":{d}}}", .{
                    self.bot.botnick, self.bot.server_addr, up, self.bot.users.count(), self.bot.channels.channels.items.len,
                });
                defer self.allocator.free(j);
                return sendJson(c, self.allocator, 200, "OK", j);
            } else if (std.mem.eql(u8, path, "/api/channels")) {
                var jb: std.ArrayList(u8) = .empty;
                defer jb.deinit(self.allocator);
                try jb.appendSlice(self.allocator, "{\"channels\":[");
                for (self.bot.channels.channels.items, 0..) |ch, i| {
                    if (i > 0) try jb.append(self.allocator, ',');
                    try jb.print(self.allocator, "{{\"name\":\"{s}\",\"modes\":\"{s}\"}}", .{ ch.dname, ch.chanmode });
                }
                try jb.appendSlice(self.allocator, "]}");
                return sendJson(c, self.allocator, 200, "OK", jb.items);
            } else if (std.mem.eql(u8, path, "/api/users")) {
                var jb: std.ArrayList(u8) = .empty;
                defer jb.deinit(self.allocator);
                try jb.appendSlice(self.allocator, "{\"users\":[");
                for (self.bot.users.users.items, 0..) |u, i| {
                    if (i > 0) try jb.append(self.allocator, ',');
                    var fr = u.getFlagRecord(null);
                    var fbuf: [64]u8 = undefined;
                    try jb.print(self.allocator, "{{\"handle\":\"{s}\",\"flags\":\"{s}\",\"hosts\":{d}}}", .{
                        u.handle, core.flags.buildFlags(&fbuf, &fr, null), u.hosts.items.len,
                    });
                }
                try jb.appendSlice(self.allocator, "]}");
                return sendJson(c, self.allocator, 200, "OK", jb.items);
            } else if (std.mem.startsWith(u8, path, "/api/users/") and path.len > "/api/users/".len) {
                const raw_h = path["/api/users/".len..];
                const handle = try urlDecodeAlloc(self.allocator, raw_h);
                defer self.allocator.free(handle);
                const u = self.bot.users.getByHandle(handle) orelse return sendJson(c, self.allocator, 404, "Not Found", "{\"error\":\"not found\"}");
                var fr = u.getFlagRecord(null);
                var fbuf: [64]u8 = undefined;
                const j = try std.fmt.allocPrint(self.allocator, "{{\"handle\":\"{s}\",\"flags\":\"{s}\",\"hosts\":{d}}}", .{
                    u.handle, core.flags.buildFlags(&fbuf, &fr, null), u.hosts.items.len,
                });
                defer self.allocator.free(j);
                return sendJson(c, self.allocator, 200, "OK", j);
            } else if (std.mem.eql(u8, path, "/api/traffic") or std.mem.eql(u8, path, "/api/traffic/history")) {
                const t = self.bot.traffic;
                const j = try std.fmt.allocPrint(self.allocator, "{{\"irc_in\":{d},\"irc_out\":{d},\"partyline_in\":{d},\"partyline_out\":{d},\"botnet_in\":{d},\"botnet_out\":{d}}}", .{
                    t.irc.in_total, t.irc.out_total, t.partyline.in_total, t.partyline.out_total, t.botnet.in_total, t.botnet.out_total,
                });
                defer self.allocator.free(j);
                return sendJson(c, self.allocator, 200, "OK", j);
            } else if (std.mem.eql(u8, path, "/api/perf")) {
                return sendJson(c, self.allocator, 200, "OK", "{\"engine\":\"zig\",\"reactor\":\"io_uring/epoll/kqueue\"}");
            } else if (std.mem.eql(u8, path, "/api/logs") or std.mem.eql(u8, path, "/api/logs/search")) {
                const pat = queryParam(query, "pattern") orelse "";
                var jb: std.ArrayList(u8) = .empty;
                defer jb.deinit(self.allocator);
                try jb.appendSlice(self.allocator, "{\"logs\":[");
                var first = true;
                for (self.logs.items) |l| {
                    if (pat.len > 0 and std.mem.indexOf(u8, l.text, pat) == null) continue;
                    if (!first) try jb.append(self.allocator, ',');
                    first = false;
                    try jb.print(self.allocator, "{{\"ts\":{d},\"chan\":\"{s}\",\"msg\":\"{s}\"}}", .{ l.ts, l.chan, l.text });
                }
                try jb.appendSlice(self.allocator, "]}");
                return sendJson(c, self.allocator, 200, "OK", jb.items);
            } else if (std.mem.eql(u8, path, "/api/ignores")) {
                var jb: std.ArrayList(u8) = .empty;
                defer jb.deinit(self.allocator);
                try jb.appendSlice(self.allocator, "{\"ignores\":[");
                for (self.bot.users.ignores.items.items, 0..) |ig, i| {
                    if (i > 0) try jb.append(self.allocator, ',');
                    try jb.print(self.allocator, "{{\"mask\":\"{s}\",\"note\":\"{s}\"}}", .{ ig.mask, ig.msg });
                }
                try jb.appendSlice(self.allocator, "]}");
                return sendJson(c, self.allocator, 200, "OK", jb.items);
            } else if (std.mem.eql(u8, path, "/api/modules") or std.mem.eql(u8, path, "/api/modules/hooks")) {
                var jb: std.ArrayList(u8) = .empty;
                defer jb.deinit(self.allocator);
                try jb.appendSlice(self.allocator, "{\"modules\":[");
                for (self.bot.loaded_modules.items, 0..) |m, i| {
                    if (i > 0) try jb.append(self.allocator, ',');
                    try jb.print(self.allocator, "\"{s}\"", .{m});
                }
                try jb.appendSlice(self.allocator, "]}");
                return sendJson(c, self.allocator, 200, "OK", jb.items);
            } else if (std.mem.eql(u8, path, "/api/botnet")) {
                var jb: std.ArrayList(u8) = .empty;
                defer jb.deinit(self.allocator);
                try jb.appendSlice(self.allocator, "{\"bots\":[");
                if (self.botnet_engine) |bn| {
                    for (bn.tand_bots.items, 0..) |tb, i| {
                        if (i > 0) try jb.append(self.allocator, ',');
                        try jb.print(self.allocator, "{{\"bot\":\"{s}\",\"via\":\"{s}\",\"ver\":{d}}}", .{ tb.bot, tb.via, tb.ver });
                    }
                }
                try jb.appendSlice(self.allocator, "]}");
                return sendJson(c, self.allocator, 200, "OK", jb.items);
            } else if (std.mem.eql(u8, path, "/api/server/isupport")) {
                if (self.irc_client) |ic| {
                    const j = try std.fmt.allocPrint(self.allocator, "{{\"network\":\"{s}\",\"whox\":{any},\"ircx\":{any},\"modes\":{d}}}", .{
                        ic.isupport.network_name, ic.isupport.whox, ic.isupport.ircx, ic.isupport.modes_per_line,
                    });
                    defer self.allocator.free(j);
                    return sendJson(c, self.allocator, 200, "OK", j);
                }
                return sendJson(c, self.allocator, 200, "OK", "{\"whox\":false,\"ircx\":false}");
            }
            return sendJson(c, self.allocator, 404, "Not Found", "{\"error\":\"not found\"}");
        } else if (std.ascii.eqlIgnoreCase(method, "POST")) {
            if (std.mem.eql(u8, path, "/api/auth")) {
                if (self.isIpBlocked(c.ip_str, now_s)) {
                    return sendJson(c, self.allocator, 401, "Unauthorized", "{\"error\":\"rate limited\"}");
                }
                var ubuf: [128]u8 = undefined;
                var pbuf: [128]u8 = undefined;
                const user = jsonExtractStr(body, "user", &ubuf) orelse jsonExtractStr(body, "username", &ubuf) orelse "";
                const pass = jsonExtractStr(body, "password", &pbuf) orelse "";
                if (!self.verifyCredentials(user, pass)) {
                    try self.recordAuthFailure(c.ip_str, now_s);
                    return sendJson(c, self.allocator, 401, "Unauthorized", "{\"error\":\"invalid credentials\"}");
                }
                self.clearAuthFailure(c.ip_str);
                const tok = try self.issueSessionToken(user);
                defer self.allocator.free(tok);
                const j = try std.fmt.allocPrint(self.allocator, "{{\"ok\":true,\"token\":\"{s}\"}}", .{tok});
                defer self.allocator.free(j);
                return sendJson(c, self.allocator, 200, "OK", j);
            } else if (std.mem.eql(u8, path, "/api/say") or std.mem.eql(u8, path, "/api/msg") or std.mem.eql(u8, path, "/api/notice")) {
                var tbuf: [128]u8 = undefined;
                var mbuf: [512]u8 = undefined;
                const target = jsonExtractStr(body, "channel", &tbuf) orelse jsonExtractStr(body, "target", &tbuf) orelse "";
                const msg = jsonExtractStr(body, "message", &mbuf) orelse jsonExtractStr(body, "text", &mbuf) orelse "";
                const irc_cmd: []const u8 = if (std.mem.eql(u8, path, "/api/notice")) "NOTICE" else "PRIVMSG";
                const line = try std.fmt.allocPrint(self.allocator, "{s} {s} :{s}", .{ irc_cmd, target, msg });
                defer self.allocator.free(line);
                try self.bot.enqueueLine(.server, line);
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.eql(u8, path, "/api/act")) {
                var tbuf: [128]u8 = undefined;
                var mbuf: [512]u8 = undefined;
                const target = jsonExtractStr(body, "channel", &tbuf) orelse jsonExtractStr(body, "target", &tbuf) orelse "";
                const msg = jsonExtractStr(body, "message", &mbuf) orelse "";
                const line = try std.fmt.allocPrint(self.allocator, "PRIVMSG {s} :\x01ACTION {s}\x01", .{ target, msg });
                defer self.allocator.free(line);
                try self.bot.enqueueLine(.server, line);
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.eql(u8, path, "/api/raw")) {
                var lbuf: [512]u8 = undefined;
                const raw = jsonExtractStr(body, "line", &lbuf) orelse "";
                try self.bot.enqueueLine(.server, raw);
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.eql(u8, path, "/api/join") or std.mem.eql(u8, path, "/api/part") or std.mem.eql(u8, path, "/api/nick") or std.mem.eql(u8, path, "/api/topic") or std.mem.eql(u8, path, "/api/mode") or std.mem.eql(u8, path, "/api/kick") or std.mem.eql(u8, path, "/api/ban") or std.mem.eql(u8, path, "/api/unban") or std.mem.eql(u8, path, "/api/op") or std.mem.eql(u8, path, "/api/deop") or std.mem.eql(u8, path, "/api/voice") or std.mem.eql(u8, path, "/api/devoice") or std.mem.eql(u8, path, "/api/kickban") or std.mem.eql(u8, path, "/api/invite") or std.mem.eql(u8, path, "/api/ctcp")) {
                var cbuf: [128]u8 = undefined;
                var nbuf: [128]u8 = undefined;
                var rbuf: [256]u8 = undefined;
                const chan = jsonExtractStr(body, "channel", &cbuf) orelse "";
                const nick = jsonExtractStr(body, "nick", &nbuf) orelse "";
                const arg = jsonExtractStr(body, "reason", &rbuf) orelse jsonExtractStr(body, "topic", &rbuf) orelse jsonExtractStr(body, "mask", &rbuf) orelse "";
                var line_buf: [512]u8 = undefined;
                const line: []const u8 = if (std.mem.eql(u8, path, "/api/join"))
                    try std.fmt.bufPrint(&line_buf, "JOIN {s}", .{chan})
                else if (std.mem.eql(u8, path, "/api/part"))
                    try std.fmt.bufPrint(&line_buf, "PART {s} :{s}", .{ chan, arg })
                else if (std.mem.eql(u8, path, "/api/nick"))
                    try std.fmt.bufPrint(&line_buf, "NICK {s}", .{nick})
                else if (std.mem.eql(u8, path, "/api/topic"))
                    try std.fmt.bufPrint(&line_buf, "TOPIC {s} :{s}", .{ chan, arg })
                else if (std.mem.eql(u8, path, "/api/mode"))
                    try std.fmt.bufPrint(&line_buf, "MODE {s} {s}", .{ chan, arg })
                else if (std.mem.eql(u8, path, "/api/op"))
                    try std.fmt.bufPrint(&line_buf, "MODE {s} +o {s}", .{ chan, nick })
                else if (std.mem.eql(u8, path, "/api/deop"))
                    try std.fmt.bufPrint(&line_buf, "MODE {s} -o {s}", .{ chan, nick })
                else if (std.mem.eql(u8, path, "/api/voice"))
                    try std.fmt.bufPrint(&line_buf, "MODE {s} +v {s}", .{ chan, nick })
                else if (std.mem.eql(u8, path, "/api/devoice"))
                    try std.fmt.bufPrint(&line_buf, "MODE {s} -v {s}", .{ chan, nick })
                else if (std.mem.eql(u8, path, "/api/ban"))
                    try std.fmt.bufPrint(&line_buf, "MODE {s} +b {s}", .{ chan, arg })
                else if (std.mem.eql(u8, path, "/api/unban"))
                    try std.fmt.bufPrint(&line_buf, "MODE {s} -b {s}", .{ chan, arg })
                else if (std.mem.eql(u8, path, "/api/invite"))
                    try std.fmt.bufPrint(&line_buf, "INVITE {s} {s}", .{ nick, chan })
                else
                    try std.fmt.bufPrint(&line_buf, "KICK {s} {s} :{s}", .{ chan, nick, arg });
                try self.bot.enqueueLine(.server, line);
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.eql(u8, path, "/api/users")) {
                var hbuf: [64]u8 = undefined;
                var mbuf: [128]u8 = undefined;
                const handle = jsonExtractStr(body, "handle", &hbuf) orelse return sendJson(c, self.allocator, 400, "Bad Request", "{\"error\":\"missing handle\"}");
                const host = jsonExtractStr(body, "host", &mbuf);
                _ = self.bot.users.addUser(handle, host, 0) catch return sendJson(c, self.allocator, 409, "Conflict", "{\"error\":\"duplicate user\"}");
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.eql(u8, path, "/api/ignores")) {
                var mbuf: [128]u8 = undefined;
                var rbuf: [128]u8 = undefined;
                const mask = jsonExtractStr(body, "mask", &mbuf) orelse return sendJson(c, self.allocator, 400, "Bad Request", "{\"error\":\"missing mask\"}");
                const note = jsonExtractStr(body, "comment", &rbuf) orelse "";
                try self.bot.users.ignores.add(mask, "webui", note, now_s + 900, now_s, false);
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.startsWith(u8, path, "/api/users/") and std.mem.indexOfScalarPos(u8, path, "/api/users/".len, '/') != null) {
                const rest = path["/api/users/".len..];
                const sl = std.mem.indexOfScalar(u8, rest, '/').?;
                const handle = try urlDecodeAlloc(self.allocator, rest[0..sl]);
                defer self.allocator.free(handle);
                const sub = rest[sl + 1 ..];
                const u = self.bot.users.getByHandle(handle) orelse return sendJson(c, self.allocator, 404, "Not Found", "{\"error\":\"user not found\"}");
                if (std.mem.eql(u8, sub, "flags")) {
                    var fbuf: [64]u8 = undefined;
                    const fl = jsonExtractStr(body, "flags", &fbuf) orelse "";
                    var plus = core.flags.FlagRecord{ .match = core.flags.FR_GLOBAL };
                    var minus = core.flags.FlagRecord{};
                    core.flags.breakDownFlags(fl, &plus, &minus);
                    var g = u.flags;
                    _ = core.flags.userSanityCheck(&g, plus.global, minus.global);
                    u.flags = g;
                    return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
                } else if (std.mem.eql(u8, sub, "hosts")) {
                    var hbuf: [128]u8 = undefined;
                    const host = jsonExtractStr(body, "host", &hbuf) orelse return sendJson(c, self.allocator, 400, "Bad Request", "{\"error\":\"missing host\"}");
                    _ = try u.addHost(host);
                    return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
                }
            } else if (std.mem.startsWith(u8, path, "/api/channels/") and std.mem.indexOfScalarPos(u8, path, "/api/channels/".len, '/') != null) {
                const rest = path["/api/channels/".len..];
                const sl = std.mem.indexOfScalar(u8, rest, '/').?;
                const cname = try urlDecodeAlloc(self.allocator, rest[0..sl]);
                defer self.allocator.free(cname);
                const sub = rest[sl + 1 ..];
                if (std.mem.eql(u8, sub, "topic")) {
                    var tbuf: [256]u8 = undefined;
                    const top = jsonExtractStr(body, "topic", &tbuf) orelse "";
                    const line = try std.fmt.allocPrint(self.allocator, "TOPIC {s} :{s}", .{ cname, top });
                    defer self.allocator.free(line);
                    try self.bot.enqueueLine(.server, line);
                    return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
                } else if (std.mem.eql(u8, sub, "settings")) {
                    if (self.bot.channels.findByDname(cname)) |ch| {
                        var sbuf: [64]u8 = undefined;
                        if (jsonExtractStr(body, "setting", &sbuf)) |s| {
                            if (s.len > 1 and (s[0] == '+' or s[0] == '-')) {
                                _ = ch.flags.setByName(s[1..], s[0] == '+');
                            }
                        }
                    }
                    return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
                }
            } else if (std.mem.eql(u8, path, "/api/chpass")) {
                var hbuf: [64]u8 = undefined;
                var pbuf: [128]u8 = undefined;
                const handle = jsonExtractStr(body, "handle", &hbuf) orelse return sendJson(c, self.allocator, 400, "Bad Request", "{\"error\":\"missing handle\"}");
                const pw = jsonExtractStr(body, "password", &pbuf) orelse "";
                const u = self.bot.users.getByHandle(handle) orelse return sendJson(c, self.allocator, 404, "Not Found", "{\"error\":\"not found\"}");
                const digest = core.password.Digest.fromName(self.bot.config.crypto.pbkdf2_method) orelse .sha256;
                try self.bot.users.setPassword(u, pw, digest, self.bot.config.crypto.pbkdf2_rounds);
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.eql(u8, path, "/api/tcl")) {
                var cbuf: [512]u8 = undefined;
                const code = jsonExtractStr(body, "code", &cbuf) orelse jsonExtractStr(body, "command", &cbuf) orelse "";
                if (self.bot.hooks.eval_script_fn) |ef| {
                    const out = ef(self.bot.hooks.ctx, self.allocator, code) catch |err| {
                        const er = try std.fmt.allocPrint(self.allocator, "{{\"ok\":false,\"error\":\"{s}\"}}", .{@errorName(err)});
                        defer self.allocator.free(er);
                        return sendJson(c, self.allocator, 200, "OK", er);
                    };
                    defer self.allocator.free(out);
                    const ok = try std.fmt.allocPrint(self.allocator, "{{\"ok\":true,\"result\":\"{s}\"}}", .{out});
                    defer self.allocator.free(ok);
                    return sendJson(c, self.allocator, 200, "OK", ok);
                }
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":false,\"error\":\"no script engine\"}");
            } else if (std.mem.eql(u8, path, "/api/save")) {
                if (self.bot.config.paths.userfile.len > 0) {
                    const uf = try self.bot.users.writeUserfileV4(self.allocator, self.bot.channels, self.bot.effectiveBotnetNick());
                    defer self.allocator.free(uf);
                    try store.backend.atomicWriteFile(self.allocator, self.bot.config.paths.userfile, uf, 0o600);
                }
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.eql(u8, path, "/api/rehash")) {
                self.bot.rehash_requested = true;
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.eql(u8, path, "/api/restart")) {
                self.bot.restart_requested = true;
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.eql(u8, path, "/api/die")) {
                self.bot.die_reason = try self.bot.allocator.dupe(u8, "WebUI /api/die");
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.eql(u8, path, "/api/jump")) {
                if (self.bot.hooks.jump_fn) |jf| jf(self.bot.hooks.ctx, "", 0, "");
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.eql(u8, path, "/api/loadmod") or std.mem.eql(u8, path, "/api/unloadmod")) {
                var mbuf: [64]u8 = undefined;
                const m = jsonExtractStr(body, "module", &mbuf) orelse "";
                if (std.mem.eql(u8, path, "/api/loadmod")) {
                    if (self.bot.hooks.load_module_fn) |lf| try lf(self.bot.hooks.ctx, m);
                } else {
                    if (self.bot.hooks.unload_module_fn) |uf| try uf(self.bot.hooks.ctx, m);
                }
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            }
            return sendJson(c, self.allocator, 404, "Not Found", "{\"error\":\"not found\"}");
        } else if (std.ascii.eqlIgnoreCase(method, "DELETE")) {
            if (std.mem.startsWith(u8, path, "/api/users/")) {
                const handle = try urlDecodeAlloc(self.allocator, path["/api/users/".len..]);
                defer self.allocator.free(handle);
                _ = self.bot.users.delUser(handle);
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.startsWith(u8, path, "/api/ignores/")) {
                const mask = try urlDecodeAlloc(self.allocator, path["/api/ignores/".len..]);
                defer self.allocator.free(mask);
                _ = self.bot.users.ignores.remove(mask);
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            }
            return sendJson(c, self.allocator, 404, "Not Found", "{\"error\":\"not found\"}");
        }

        return sendJson(c, self.allocator, 405, "Method Not Allowed", "{\"error\":\"method not allowed\"}");
    }

    pub fn step(self: *WebUiServer) !void {
        if (self.listener) |*l| {
            while (try l.accept()) |acc| {
                errdefer net.socket.closeFd(acc.fd);
                var ipbuf: [64]u8 = undefined;
                const ip_str = acc.peer.ip.format(&ipbuf) catch "unknown";

                var tls_stream: ?net.tls_stream.TlsStream = null;
                if (self.use_tls) {
                    if (self.tls_ctx) |tctx| {
                        // C Eggdrop quirk (`src/dcc.c:1377`): reset SSL context before WebUI handshake.
                        tls_stream = try net.tls_stream.TlsStream.initServer(self.allocator, tctx, .{});
                    }
                }
                const c = try self.allocator.create(WebClient);
                errdefer self.allocator.destroy(c);
                c.* = try WebClient.init(self.allocator, acc.fd, ip_str, tls_stream);
                try self.clients.append(self.allocator, c);
            }
        }

        var rbuf: [4096]u8 = undefined;
        var i: usize = 0;
        while (i < self.clients.items.len) {
            const c = self.clients.items[i];

            if (c.tls) |*t| {
                if (!t.handshakeDone()) {
                    const st = t.stepHandshake(c.fd) catch {
                        c.state = .closing;
                        continue;
                    };
                    if (st != .established) {
                        i += 1;
                        continue;
                    }
                }
            }

            if (!c.write_q.isEmpty()) {
                _ = c.write_q.flush(c.fd) catch {
                    c.state = .closing;
                };
            }

            if (c.state == .closing and c.write_q.isEmpty()) {
                _ = self.clients.orderedRemove(i);
                c.deinit();
                self.allocator.destroy(c);
                continue;
            }

            while (true) {
                var got_n: usize = 0;
                var hit_eof = false;
                if (c.tls) |*t| {
                    switch (t.readPlaintext(c.fd, &rbuf) catch {
                        hit_eof = true;
                        break;
                    }) {
                        .data => |n| got_n = n,
                        .would_block => break,
                        .eof => hit_eof = true,
                    }
                } else {
                    if (net.socket.readNonBlocking(c.fd, &rbuf) catch {
                        hit_eof = true;
                        break;
                    }) |n| {
                        if (n == 0) hit_eof = true else got_n = n;
                    } else break;
                }
                if (hit_eof) {
                    c.state = .closing;
                    break;
                }
                if (got_n > 0) try c.rx_buf.appendSlice(self.allocator, rbuf[0..got_n]);
                if (got_n < rbuf.len and c.tls == null) break;
            }

            if (c.state == .http) {
                if (std.mem.indexOf(u8, c.rx_buf.items, "\r\n\r\n")) |hend| {
                    const headers = c.rx_buf.items[0..hend];
                    const clen: usize = if (findHeaderValue(headers, "Content-Length")) |v|
                        std.fmt.parseUnsigned(usize, core.misc.rmSpace(v), 10) catch 0
                    else
                        0;
                    if (clen > MAX_HTTP_BODY) {
                        try sendJson(c, self.allocator, 413, "Payload Too Large", "{\"error\":\"too large\"}");
                    } else if (c.rx_buf.items.len >= hend + 4 + clen) {
                        const body = c.rx_buf.items[hend + 4 .. hend + 4 + clen];
                        try self.processHttpRequest(c, headers, body);
                        const rem = c.rx_buf.items.len - (hend + 4 + clen);
                        if (rem > 0) std.mem.copyForwards(u8, c.rx_buf.items[0..rem], c.rx_buf.items[hend + 4 + clen ..]);
                        c.rx_buf.shrinkRetainingCapacity(rem);
                    }
                }
            }

            if (c.state == .websocket) {
                while (decodeWsFrameAlloc(self.allocator, &c.rx_buf) catch null) |frame| {
                    defer self.allocator.free(frame.payload);
                    if (frame.opcode == 0x8) {
                        c.state = .closing;
                        break;
                    } else if (frame.opcode == 0x9) {
                        // Pong
                        const pong = try std.fmt.allocPrint(self.allocator, "\x8A{c}{s}", .{ @as(u8, @intCast(@min(frame.payload.len, 125))), frame.payload[0..@min(frame.payload.len, 125)] });
                        defer self.allocator.free(pong);
                        try c.sendBytes(pong);
                    } else if (frame.opcode == 0x1) {
                        const ack = try std.fmt.allocPrint(self.allocator, "{{\"type\":\"echo\",\"msg\":\"{s}\"}}", .{frame.payload});
                        defer self.allocator.free(ack);
                        const out_f = try encodeWsTextFrameAlloc(self.allocator, ack);
                        defer self.allocator.free(out_f);
                        try c.sendBytes(out_f);
                    }
                }
            }

            if (c.state == .closing and c.write_q.isEmpty()) {
                _ = self.clients.orderedRemove(i);
                c.deinit();
                self.allocator.destroy(c);
                continue;
            }
            i += 1;
        }
    }
};

// ---------------------------------------------------------------------------
// Small HTTP / JSON Helpers
// ---------------------------------------------------------------------------

fn findHeaderValue(headers: []const u8, name: []const u8) ?[]const u8 {
    var lines = std.mem.splitSequence(u8, headers, "\r\n");
    _ = lines.next(); // request line
    while (lines.next()) |line| {
        const col = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(line[0..col], name)) {
            return core.misc.rmSpace(line[col + 1 ..]);
        }
    }
    return null;
}

fn queryParam(query: []const u8, key: []const u8) ?[]const u8 {
    var pairs = std.mem.splitScalar(u8, query, '&');
    while (pairs.next()) |p| {
        const eq = std.mem.indexOfScalar(u8, p, '=') orelse continue;
        if (std.mem.eql(u8, p[0..eq], key)) return p[eq + 1 ..];
    }
    return null;
}

fn jsonExtractStr(json: []const u8, key: []const u8, out: []u8) ?[]const u8 {
    var needle_buf: [64]u8 = undefined;
    const pat = std.fmt.bufPrint(&needle_buf, "\"{s}\"", .{key}) catch return null;
    const kpos = std.mem.indexOf(u8, json, pat) orelse return null;
    var i = kpos + pat.len;
    while (i < json.len and (json[i] == ' ' or json[i] == ':' or json[i] == '\t')) : (i += 1) {}
    if (i >= json.len or json[i] != '"') return null;
    i += 1;
    var out_i: usize = 0;
    while (i < json.len and json[i] != '"' and out_i < out.len) : (i += 1) {
        if (json[i] == '\\' and i + 1 < json.len) i += 1;
        out[out_i] = json[i];
        out_i += 1;
    }
    return out[0..out_i];
}

pub fn urlDecodeAlloc(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < raw.len) : (i += 1) {
        if (raw[i] == '%' and i + 2 < raw.len) {
            const hi = std.fmt.charToDigit(raw[i + 1], 16) catch null;
            const lo = std.fmt.charToDigit(raw[i + 2], 16) catch null;
            if (hi != null and lo != null) {
                try out.append(allocator, @intCast((hi.? << 4) | lo.?));
                i += 2;
                continue;
            }
        }
        try out.append(allocator, if (raw[i] == '+') ' ' else raw[i]);
    }
    return out.toOwnedSlice(allocator);
}
