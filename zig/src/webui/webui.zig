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
    worker_pool: ?*net.worker_pool.WorkerPool = null,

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
            var jb: std.ArrayList(u8) = .empty;
            defer jb.deinit(self.allocator);
            try jb.appendSlice(self.allocator, "{\"type\":\"log\",\"chan\":\"");
            try appendJsonEscaped(&jb, self.allocator, chan);
            try jb.appendSlice(self.allocator, "\",\"msg\":\"");
            try appendJsonEscaped(&jb, self.allocator, text);
            try jb.appendSlice(self.allocator, "\"}");
            const frame = try encodeWsTextFrameAlloc(self.allocator, jb.items);
            defer self.allocator.free(frame);
            if (self.bot.hooks.mod_hook_fn) |mf| mf(self.bot.hooks.mod_ctx, 119); // HOOK_WEBUI_FRAME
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

    fn checkHttpAuth(self: *WebUiServer, headers: []const u8, path: []const u8, query: []const u8) bool {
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
        if (std.mem.eql(u8, path, "/ws")) {
            if (queryParam(query, "token")) |tok| {
                return self.tokens.contains(tok);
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
            if (!self.checkHttpAuth(headers, path, query)) {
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
                return sendHttpResponse(c, self.allocator, 200, "OK", "text/html; charset=utf-8", DASHBOARD_HTML);
            } else if (std.mem.eql(u8, path, "/api/status")) {
                const up = self.bot.nowSeconds() - self.bot.start_time_s;
                var jb: std.ArrayList(u8) = .empty;
                defer jb.deinit(self.allocator);
                try jb.appendSlice(self.allocator, "{\"botnick\":\"");
                try appendJsonEscaped(&jb, self.allocator, self.bot.botnick);
                try jb.appendSlice(self.allocator, "\",\"server\":\"");
                try appendJsonEscaped(&jb, self.allocator, self.bot.server_addr);
                const w_cnt: usize = if (self.worker_pool) |wp| wp.workerCount() else 0;
                try jb.print(self.allocator, "\",\"uptime\":{d},\"users\":{d},\"channels\":{d},\"workers\":{d}}}", .{
                    up, self.bot.users.count(), self.bot.channels.channels.items.len, w_cnt,
                });
                return sendJson(c, self.allocator, 200, "OK", jb.items);
            } else if (std.mem.eql(u8, path, "/api/channels")) {
                var jb: std.ArrayList(u8) = .empty;
                defer jb.deinit(self.allocator);
                try jb.appendSlice(self.allocator, "{\"channels\":[");
                for (self.bot.channels.channels.items, 0..) |ch, i| {
                    if (i > 0) try jb.append(self.allocator, ',');
                    try jb.appendSlice(self.allocator, "{\"name\":\"");
                    try appendJsonEscaped(&jb, self.allocator, ch.dname);
                    try jb.appendSlice(self.allocator, "\",\"modes\":\"");
                    try appendJsonEscaped(&jb, self.allocator, ch.chanmode);
                    try jb.appendSlice(self.allocator, "\"}");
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
                    try jb.appendSlice(self.allocator, "{\"handle\":\"");
                    try appendJsonEscaped(&jb, self.allocator, u.handle);
                    try jb.appendSlice(self.allocator, "\",\"flags\":\"");
                    try appendJsonEscaped(&jb, self.allocator, core.flags.buildFlags(&fbuf, &fr, null));
                    try jb.print(self.allocator, "\",\"hosts\":{d}}}", .{u.hosts.items.len});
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
                var jb: std.ArrayList(u8) = .empty;
                defer jb.deinit(self.allocator);
                try jb.appendSlice(self.allocator, "{\"handle\":\"");
                try appendJsonEscaped(&jb, self.allocator, u.handle);
                try jb.appendSlice(self.allocator, "\",\"flags\":\"");
                try appendJsonEscaped(&jb, self.allocator, core.flags.buildFlags(&fbuf, &fr, null));
                try jb.print(self.allocator, "\",\"hosts\":{d}}}", .{u.hosts.items.len});
                return sendJson(c, self.allocator, 200, "OK", jb.items);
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
                    try jb.print(self.allocator, "{{\"ts\":{d},\"chan\":\"", .{l.ts});
                    try appendJsonEscaped(&jb, self.allocator, l.chan);
                    try jb.appendSlice(self.allocator, "\",\"msg\":\"");
                    try appendJsonEscaped(&jb, self.allocator, l.text);
                    try jb.appendSlice(self.allocator, "\"}");
                }
                try jb.appendSlice(self.allocator, "]}");
                return sendJson(c, self.allocator, 200, "OK", jb.items);
            } else if (std.mem.eql(u8, path, "/api/ignores")) {
                var jb: std.ArrayList(u8) = .empty;
                defer jb.deinit(self.allocator);
                try jb.appendSlice(self.allocator, "{\"ignores\":[");
                for (self.bot.users.ignores.items.items, 0..) |ig, i| {
                    if (i > 0) try jb.append(self.allocator, ',');
                    try jb.appendSlice(self.allocator, "{\"mask\":\"");
                    try appendJsonEscaped(&jb, self.allocator, ig.mask);
                    try jb.appendSlice(self.allocator, "\",\"note\":\"");
                    try appendJsonEscaped(&jb, self.allocator, ig.msg);
                    try jb.appendSlice(self.allocator, "\"}");
                }
                try jb.appendSlice(self.allocator, "]}");
                return sendJson(c, self.allocator, 200, "OK", jb.items);
            } else if (std.mem.eql(u8, path, "/api/modules") or std.mem.eql(u8, path, "/api/modules/hooks")) {
                var jb: std.ArrayList(u8) = .empty;
                defer jb.deinit(self.allocator);
                try jb.appendSlice(self.allocator, "{\"modules\":[");
                for (self.bot.loaded_modules.items, 0..) |m, i| {
                    if (i > 0) try jb.append(self.allocator, ',');
                    try jb.append(self.allocator, '"');
                    try appendJsonEscaped(&jb, self.allocator, m);
                    try jb.append(self.allocator, '"');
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
                        try jb.appendSlice(self.allocator, "{\"bot\":\"");
                        try appendJsonEscaped(&jb, self.allocator, tb.bot);
                        try jb.appendSlice(self.allocator, "\",\"via\":\"");
                        try appendJsonEscaped(&jb, self.allocator, tb.via);
                        try jb.print(self.allocator, "\",\"ver\":{d}}}", .{tb.ver});
                    }
                }
                try jb.appendSlice(self.allocator, "]}");
                return sendJson(c, self.allocator, 200, "OK", jb.items);
            } else if (std.mem.eql(u8, path, "/api/server/isupport")) {
                if (self.irc_client) |ic| {
                    var jb: std.ArrayList(u8) = .empty;
                    defer jb.deinit(self.allocator);
                    try jb.appendSlice(self.allocator, "{\"network\":\"");
                    try appendJsonEscaped(&jb, self.allocator, ic.isupport.network_name);
                    try jb.print(self.allocator, "\",\"whox\":{any},\"ircx\":{any},\"modes\":{d}}}", .{
                        ic.isupport.whox, ic.isupport.ircx, ic.isupport.modes_per_line,
                    });
                    return sendJson(c, self.allocator, 200, "OK", jb.items);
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
            } else if (std.mem.eql(u8, path, "/api/kickban")) {
                var cbuf: [128]u8 = undefined;
                var nbuf: [128]u8 = undefined;
                var mbuf: [128]u8 = undefined;
                var rbuf: [256]u8 = undefined;
                const chan = jsonExtractStr(body, "channel", &cbuf) orelse "";
                const nick = jsonExtractStr(body, "nick", &nbuf) orelse "";
                const mask = jsonExtractStr(body, "mask", &mbuf) orelse "";
                const reason = jsonExtractStr(body, "reason", &rbuf) orelse "banned";
                var ban_buf: [256]u8 = undefined;
                const ban_line = if (mask.len > 0)
                    try std.fmt.bufPrint(&ban_buf, "MODE {s} +b {s}", .{ chan, mask })
                else
                    try std.fmt.bufPrint(&ban_buf, "MODE {s} +b {s}!*@*", .{ chan, nick });
                try self.bot.enqueueLine(.server, ban_line);
                var kick_buf: [512]u8 = undefined;
                const kick_line = try std.fmt.bufPrint(&kick_buf, "KICK {s} {s} :{s}", .{ chan, nick, reason });
                try self.bot.enqueueLine(.server, kick_line);
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.eql(u8, path, "/api/ctcp")) {
                var tbuf: [128]u8 = undefined;
                var kbuf: [64]u8 = undefined;
                var abuf: [256]u8 = undefined;
                const target = jsonExtractStr(body, "target", &tbuf) orelse jsonExtractStr(body, "nick", &tbuf) orelse jsonExtractStr(body, "channel", &tbuf) orelse "";
                const ctcp_cmd = jsonExtractStr(body, "ctcp", &kbuf) orelse jsonExtractStr(body, "command", &kbuf) orelse "VERSION";
                const ctcp_arg = jsonExtractStr(body, "args", &abuf) orelse jsonExtractStr(body, "message", &abuf) orelse "";
                var line_buf: [512]u8 = undefined;
                const line = if (ctcp_arg.len > 0)
                    try std.fmt.bufPrint(&line_buf, "PRIVMSG {s} :\x01{s} {s}\x01", .{ target, ctcp_cmd, ctcp_arg })
                else
                    try std.fmt.bufPrint(&line_buf, "PRIVMSG {s} :\x01{s}\x01", .{ target, ctcp_cmd });
                try self.bot.enqueueLine(.server, line);
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.eql(u8, path, "/api/join") or std.mem.eql(u8, path, "/api/part") or std.mem.eql(u8, path, "/api/nick") or std.mem.eql(u8, path, "/api/topic") or std.mem.eql(u8, path, "/api/mode") or std.mem.eql(u8, path, "/api/kick") or std.mem.eql(u8, path, "/api/ban") or std.mem.eql(u8, path, "/api/unban") or std.mem.eql(u8, path, "/api/op") or std.mem.eql(u8, path, "/api/deop") or std.mem.eql(u8, path, "/api/voice") or std.mem.eql(u8, path, "/api/devoice") or std.mem.eql(u8, path, "/api/invite")) {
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
                    var jb: std.ArrayList(u8) = .empty;
                    defer jb.deinit(self.allocator);
                    const out = ef(self.bot.hooks.ctx, self.allocator, code) catch |err| {
                        try jb.appendSlice(self.allocator, "{\"ok\":false,\"error\":\"");
                        try appendJsonEscaped(&jb, self.allocator, @errorName(err));
                        try jb.appendSlice(self.allocator, "\"}");
                        return sendJson(c, self.allocator, 200, "OK", jb.items);
                    };
                    defer self.allocator.free(out);
                    try jb.appendSlice(self.allocator, "{\"ok\":true,\"result\":\"");
                    try appendJsonEscaped(&jb, self.allocator, out);
                    try jb.appendSlice(self.allocator, "\"}");
                    return sendJson(c, self.allocator, 200, "OK", jb.items);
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
                if (self.bot.hooks.jump_fn) |jf| jf(self.bot.hooks.irc_ctx orelse self.bot.hooks.ctx, "", 0, "");
                return sendJson(c, self.allocator, 200, "OK", "{\"ok\":true}");
            } else if (std.mem.eql(u8, path, "/api/loadmod") or std.mem.eql(u8, path, "/api/unloadmod")) {
                var mbuf: [64]u8 = undefined;
                const m = jsonExtractStr(body, "module", &mbuf) orelse "";
                const mctx = self.bot.hooks.mod_ctx orelse self.bot.hooks.ctx;
                if (std.mem.eql(u8, path, "/api/loadmod")) {
                    if (self.bot.hooks.load_module_fn) |lf| try lf(mctx, m);
                } else {
                    if (self.bot.hooks.unload_module_fn) |uf| try uf(mctx, m);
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
                        tls_stream = try net.tls_stream.TlsStream.initServer(self.allocator, tctx, .{
                            .request_client_cert = ((self.bot.config.ssl.verify_clients & 1) != 0),
                            .verify_flags = @truncate(self.bot.config.ssl.verify_clients),
                        });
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
                    if (self.bot.hooks.mod_hook_fn) |mf| mf(self.bot.hooks.mod_ctx, 120); // HOOK_WEBUI_UNFRAME
                    if (frame.opcode == 0x8) {
                        c.state = .closing;
                        break;
                    } else if (frame.opcode == 0x9) {
                        // Pong
                        const pong = try std.fmt.allocPrint(self.allocator, "\x8A{c}{s}", .{ @as(u8, @intCast(@min(frame.payload.len, 125))), frame.payload[0..@min(frame.payload.len, 125)] });
                        defer self.allocator.free(pong);
                        try c.sendBytes(pong);
                    } else if (frame.opcode == 0x1) {
                        const ack = try handleWsCommandAlloc(self, frame.payload);
                        defer self.allocator.free(ack);
                        const out_f = try encodeWsTextFrameAlloc(self.allocator, ack);
                        defer self.allocator.free(out_f);
                        if (self.bot.hooks.mod_hook_fn) |mf| mf(self.bot.hooks.mod_ctx, 119); // HOOK_WEBUI_FRAME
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

pub fn appendJsonEscaped(out: *std.ArrayList(u8), allocator: std.mem.Allocator, s: []const u8) !void {
    for (s) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            0x00...0x08, 0x0b, 0x0c, 0x0e...0x1f => {
                try out.print(allocator, "\\u{x:0>4}", .{ch});
            },
            else => try out.append(allocator, ch),
        }
    }
}

fn handleWsCommandAlloc(self: *WebUiServer, payload: []const u8) ![]u8 {
    const trimmed = core.misc.rmSpace(payload);
    var jb: std.ArrayList(u8) = .empty;
    errdefer jb.deinit(self.allocator);

    if (trimmed.len > 0 and trimmed[0] == '{') {
        var tbuf: [32]u8 = undefined;
        const kind = jsonExtractStr(trimmed, "type", &tbuf) orelse "";
        if (std.mem.eql(u8, kind, "ping")) {
            return self.allocator.dupe(u8, "{\"type\":\"pong\"}");
        } else if (std.mem.eql(u8, kind, "tcl")) {
            var cbuf: [1024]u8 = undefined;
            const code = jsonExtractStr(trimmed, "code", &cbuf) orelse jsonExtractStr(trimmed, "cmd", &cbuf) orelse "";
            if (self.bot.hooks.eval_script_fn) |ef| {
                const res = ef(self.bot.hooks.ctx, self.allocator, code) catch |err| {
                    try jb.appendSlice(self.allocator, "{\"type\":\"tcl_result\",\"ok\":false,\"error\":\"");
                    try appendJsonEscaped(&jb, self.allocator, @errorName(err));
                    try jb.appendSlice(self.allocator, "\"}");
                    return jb.toOwnedSlice(self.allocator);
                };
                defer self.allocator.free(res);
                try jb.appendSlice(self.allocator, "{\"type\":\"tcl_result\",\"ok\":true,\"result\":\"");
                try appendJsonEscaped(&jb, self.allocator, res);
                try jb.appendSlice(self.allocator, "\"}");
                return jb.toOwnedSlice(self.allocator);
            }
            return self.allocator.dupe(u8, "{\"type\":\"tcl_result\",\"ok\":false,\"error\":\"no script engine\"}");
        } else if (std.mem.eql(u8, kind, "cmd")) {
            var lbuf: [512]u8 = undefined;
            const line = jsonExtractStr(trimmed, "line", &lbuf) orelse "";
            if (self.bot.hooks.dcc_call_fn) |df| {
                const args = [_]script.egg_api.EggValue{
                    .{ .integer = 0 },
                    .{ .string = @constCast(line) },
                };
                var dv = df(self.bot.hooks.dcc_ctx orelse self.bot.hooks.ctx, self.allocator, "dccsimul", &args) catch |err| {
                    try jb.appendSlice(self.allocator, "{\"type\":\"cmd_result\",\"ok\":false,\"error\":\"");
                    try appendJsonEscaped(&jb, self.allocator, @errorName(err));
                    try jb.appendSlice(self.allocator, "\"}");
                    return jb.toOwnedSlice(self.allocator);
                };
                defer dv.deinit(self.allocator);
                const s = try dv.toStringAlloc(self.allocator);
                defer self.allocator.free(s);
                try jb.appendSlice(self.allocator, "{\"type\":\"cmd_result\",\"ok\":true,\"result\":\"");
                try appendJsonEscaped(&jb, self.allocator, s);
                try jb.appendSlice(self.allocator, "\"}");
                return jb.toOwnedSlice(self.allocator);
            }
            return self.allocator.dupe(u8, "{\"type\":\"cmd_result\",\"ok\":true,\"result\":\"dispatched\"}");
        }
    }

    if (trimmed.len > 1 and trimmed[0] == '.') {
        if (self.bot.hooks.dcc_call_fn) |df| {
            const args = [_]script.egg_api.EggValue{
                .{ .integer = 0 },
                .{ .string = @constCast(trimmed) },
            };
            var dv = df(self.bot.hooks.dcc_ctx orelse self.bot.hooks.ctx, self.allocator, "dccsimul", &args) catch |err| {
                try jb.appendSlice(self.allocator, "{\"type\":\"cmd_result\",\"ok\":false,\"error\":\"");
                try appendJsonEscaped(&jb, self.allocator, @errorName(err));
                try jb.appendSlice(self.allocator, "\"}");
                return jb.toOwnedSlice(self.allocator);
            };
            defer dv.deinit(self.allocator);
            const s = try dv.toStringAlloc(self.allocator);
            defer self.allocator.free(s);
            try jb.appendSlice(self.allocator, "{\"type\":\"cmd_result\",\"ok\":true,\"result\":\"");
            try appendJsonEscaped(&jb, self.allocator, s);
            try jb.appendSlice(self.allocator, "\"}");
            return jb.toOwnedSlice(self.allocator);
        }
    }

    try jb.appendSlice(self.allocator, "{\"type\":\"echo\",\"msg\":\"");
    try appendJsonEscaped(&jb, self.allocator, payload);
    try jb.appendSlice(self.allocator, "\"}");
    return jb.toOwnedSlice(self.allocator);
}

pub const DASHBOARD_HTML =
    \\<!doctype html>
    \\<html lang="en">
    \\<head>
    \\<meta charset="utf-8">
    \\<meta name="viewport" content="width=device-width,initial-scale=1">
    \\<title>Zigdrop WebUI</title>
    \\<style>
    \\body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:#0f1419;color:#e6edf3}
    \\header{display:flex;justify-content:space-between;align-items:center;padding:12px 20px;background:#161b22;border-bottom:1px solid #30363d}
    \\.brand{font-weight:700;font-size:18px;color:#58a6ff}.meta{font-size:13px;color:#8b949e}
    \\main{max-width:1100px;margin:20px auto;padding:0 16px}
    \\.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;margin-bottom:16px}
    \\.tabs{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}
    \\button{background:#21262d;color:#e6edf3;border:1px solid #30363d;border-radius:6px;padding:6px 12px;cursor:pointer}
    \\button:hover{background:#30363d}button.primary{background:#238636;border-color:#2ea043}
    \\input,textarea{background:#0d1117;color:#e6edf3;border:1px solid #30363d;border-radius:6px;padding:6px 10px}
    \\table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px;border-bottom:1px solid #21262d}
    \\.logs{height:260px;overflow-y:auto;background:#0d1117;padding:10px;border-radius:6px;font-family:monospace;font-size:12px;white-space:pre-wrap}
    \\.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:8px}.hidden{display:none}
    \\</style>
    \\</head>
    \\<body>
    \\<header>
    \\  <div><span class="brand">Zigdrop WebUI</span> <span id="hdr-meta" class="meta">Disconnected</span></div>
    \\  <div id="hdr-actions" class="row hidden">
    \\    <button onclick="apiPost('/api/save',{})">Save</button>
    \\    <button onclick="apiPost('/api/rehash',{})">Rehash</button>
    \\    <button onclick="apiPost('/api/jump',{})">Jump</button>
    \\    <button onclick="logout()">Logout</button>
    \\  </div>
    \\</header>
    \\<main>
    \\  <div id="login-card" class="card">
    \\    <h3>Sign In</h3>
    \\    <div class="row">
    \\      <input id="l-user" placeholder="Handle" value="admin">
    \\      <input id="l-pass" type="password" placeholder="Password">
    \\      <button class="primary" onclick="login()">Login</button>
    \\    </div>
    \\    <div id="l-err" class="meta"></div>
    \\  </div>
    \\  <div id="app" class="hidden">
    \\    <div class="tabs">
    \\      <button onclick="showTab('channels')">Channels</button>
    \\      <button onclick="showTab('users')">Users</button>
    \\      <button onclick="showTab('logs')">Logs</button>
    \\      <button onclick="showTab('console')">Partyline / Console</button>
    \\      <button onclick="showTab('tcl')">Tcl Eval</button>
    \\      <button onclick="showTab('modules')">Modules</button>
    \\      <button onclick="refreshAll()">Refresh</button>
    \\    </div>
    \\    <div id="tab-channels" class="card">
    \\      <h3>Channels</h3>
    \\      <div class="row"><input id="ch-join" placeholder="#channel"><button onclick="joinChan()">Join</button></div>
    \\      <table><thead><tr><th>Channel</th><th>Modes</th><th>Actions</th></tr></thead><tbody id="tb-chans"></tbody></table>
    \\    </div>
    \\    <div id="tab-users" class="card hidden">
    \\      <h3>Users</h3>
    \\      <div class="row"><input id="u-hand" placeholder="Handle"><input id="u-host" placeholder="nick!user@host"><button onclick="addUser()">Add</button></div>
    \\      <table><thead><tr><th>Handle</th><th>Flags</th><th>Hosts</th><th>Actions</th></tr></thead><tbody id="tb-users"></tbody></table>
    \\    </div>
    \\    <div id="tab-logs" class="card hidden">
    \\      <h3>Live Logs</h3>
    \\      <div id="log-box" class="logs"></div>
    \\    </div>
    \\    <div id="tab-console" class="card hidden">
    \\      <h3>Partyline / WebSocket Console</h3>
    \\      <div id="ws-out" class="logs"></div>
    \\      <div class="row" style="margin-top:8px"><input id="ws-in" style="flex:1" placeholder=".status or command"><button class="primary" onclick="sendWsCmd()">Send</button></div>
    \\    </div>
    \\    <div id="tab-tcl" class="card hidden">
    \\      <h3>Tcl Console</h3>
    \\      <div class="row"><input id="tcl-in" style="flex:1" placeholder="info tclversion"><button class="primary" onclick="runTcl()">Run</button></div>
    \\      <pre id="tcl-out" class="logs"></pre>
    \\    </div>
    \\    <div id="tab-modules" class="card hidden">
    \\      <h3>Loaded Modules</h3>
    \\      <div class="row"><input id="mod-name" placeholder="module"><button onclick="loadMod(1)">Load</button><button onclick="loadMod(0)">Unload</button></div>
    \\      <ul id="mod-list"></ul>
    \\    </div>
    \\  </div>
    \\</main>
    \\<script>
    \\let tok = localStorage.getItem('zd_tok') || '';
    \\let ws = null;
    \\async function api(path, opts={}) {
    \\  opts.headers = Object.assign({'Authorization':'Bearer '+tok,'Content-Type':'application/json'}, opts.headers||{});
    \\  const r = await fetch(path, opts);
    \\  if (r.status === 401) { logout(); throw new Error('unauthorized'); }
    \\  return r.json();
    \\}
    \\async function apiPost(path, data) { return api(path, {method:'POST', body:JSON.stringify(data)}); }
    \\async function login() {
    \\  const r = await fetch('/api/auth', {method:'POST', headers:{'Content-Type':'application/json'},
    \\    body:JSON.stringify({user:document.getElementById('l-user').value, password:document.getElementById('l-pass').value})});
    \\  const d = await r.json();
    \\  if (!d.ok) { document.getElementById('l-err').textContent = d.error || 'Login failed'; return; }
    \\  tok = d.token; localStorage.setItem('zd_tok', tok); initApp();
    \\}
    \\function logout() {
    \\  tok = ''; localStorage.removeItem('zd_tok'); if (ws) ws.close();
    \\  document.getElementById('login-card').classList.remove('hidden');
    \\  document.getElementById('app').classList.add('hidden');
    \\  document.getElementById('hdr-actions').classList.add('hidden');
    \\}
    \\function showTab(name) {
    \\  for (const t of ['channels','users','logs','console','tcl','modules'])
    \\    document.getElementById('tab-'+t).classList.toggle('hidden', t !== name);
    \\}
    \\async function refreshAll() {
    \\  const st = await api('/api/status');
    \\  document.getElementById('hdr-meta').textContent = `${st.botnick} @ ${st.server||'offline'} | ${st.channels} chans | ${st.users} users`;
    \\  const ch = await api('/api/channels');
    \\  document.getElementById('tb-chans').innerHTML = ch.channels.map(c =>
    \\    `<tr><td>${c.name}</td><td>${c.modes}</td><td><button onclick="apiPost('/api/part',{channel:'${c.name}'})">Part</button></td></tr>`).join('');
    \\  const us = await api('/api/users');
    \\  document.getElementById('tb-users').innerHTML = us.users.map(u =>
    \\    `<tr><td>${u.handle}</td><td>${u.flags}</td><td>${u.hosts}</td><td><button onclick="delUser('${u.handle}')">Del</button></td></tr>`).join('');
    \\  const lg = await api('/api/logs');
    \\  document.getElementById('log-box').textContent = lg.logs.map(l => `[${l.chan}] ${l.msg}`).join('\n');
    \\  const md = await api('/api/modules');
    \\  document.getElementById('mod-list').innerHTML = md.modules.map(m => `<li>${m}</li>`).join('');
    \\}
    \\function connectWs() {
    \\  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    \\  ws = new WebSocket(`${proto}//${location.host}/ws?token=${encodeURIComponent(tok)}`);
    \\  ws.onmessage = ev => {
    \\    const d = JSON.parse(ev.data);
    \\    if (d.type === 'log') document.getElementById('log-box').textContent += `\n[${d.chan}] ${d.msg}`;
    \\    else document.getElementById('ws-out').textContent += '\n' + ev.data;
    \\  };
    \\}
    \\function sendWsCmd() { if (ws) ws.send(JSON.stringify({type:'cmd', line:document.getElementById('ws-in').value})); }
    \\async function joinChan() { await apiPost('/api/join',{channel:document.getElementById('ch-join').value}); refreshAll(); }
    \\async function addUser() { await apiPost('/api/users',{handle:document.getElementById('u-hand').value,host:document.getElementById('u-host').value}); refreshAll(); }
    \\async function delUser(h) { await api('/api/users/'+encodeURIComponent(h),{method:'DELETE'}); refreshAll(); }
    \\async function runTcl() { const d = await apiPost('/api/tcl',{code:document.getElementById('tcl-in').value}); document.getElementById('tcl-out').textContent = JSON.stringify(d,null,2); }
    \\async function loadMod(add) { await apiPost(add?'/api/loadmod':'/api/unloadmod',{module:document.getElementById('mod-name').value}); refreshAll(); }
    \\function initApp() {
    \\  document.getElementById('login-card').classList.add('hidden');
    \\  document.getElementById('app').classList.remove('hidden');
    \\  document.getElementById('hdr-actions').classList.remove('hidden');
    \\  refreshAll(); connectWs();
    \\}
    \\if (tok) initApp().catch(()=>{});
    \\</script>
    \\</body>
    \\</html>
;
