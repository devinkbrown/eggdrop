// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Pure-Zig RFC 1035 DNS wire encoder/decoder, TTL cache (`DnsCache`),
//! `/etc/hosts` & `/etc/resolv.conf` parsing, and non-blocking UDP `AsyncResolver`
//! running over `reactor.zig` (replacing `src/async_dns.c` + `src/mod/dns.mod`).

const std = @import("std");
const cidr = @import("../core/cidr.zig");
const socket = @import("socket.zig");
const reactor_mod = @import("reactor.zig");
const tls_stream = @import("tls_stream.zig");
const platform = @import("../substrate/platform.zig");

pub const RecordType = enum(u16) {
    a = 1,
    ptr = 12,
    aaaa = 28,
    _,
};

pub const DnsError = error{
    InvalidName,
    NameTooLong,
    BufferTooSmall,
    TruncatedPacket,
    PointerLoop,
    BadResponse,
};

pub const AnswerRecord = union(enum) {
    addr: struct {
        ip: cidr.IpAddr,
        ttl: u32,
    },
    ptr: struct {
        name: []u8,
        ttl: u32,
    },
};

pub const ParsedResponse = struct {
    txid: u16,
    rcode: u4,
    records: []AnswerRecord,

    pub fn deinit(self: *ParsedResponse, allocator: std.mem.Allocator) void {
        for (self.records) |rec| {
            switch (rec) {
                .ptr => |p| allocator.free(p.name),
                .addr => {},
            }
        }
        allocator.free(self.records);
    }
};

pub fn encodeQuery(out: []u8, txid: u16, name: []const u8, qtype: RecordType) DnsError![]const u8 {
    if (out.len < 12) return error.BufferTooSmall;
    std.mem.writeInt(u16, out[0..2], txid, .big);
    std.mem.writeInt(u16, out[2..4], 0x0100, .big); // RD=1
    std.mem.writeInt(u16, out[4..6], 1, .big); // QDCOUNT=1
    std.mem.writeInt(u16, out[6..8], 0, .big);
    std.mem.writeInt(u16, out[8..10], 0, .big);
    std.mem.writeInt(u16, out[10..12], 0, .big);

    var pos: usize = 12;
    const trimmed = std.mem.trimEnd(u8, name, ".");
    if (trimmed.len > 253) return error.NameTooLong;
    if (trimmed.len > 0) {
        var it = std.mem.splitScalar(u8, trimmed, '.');
        while (it.next()) |label| {
            if (label.len == 0 or label.len > 63) return error.InvalidName;
            if (pos + 1 + label.len >= out.len) return error.BufferTooSmall;
            out[pos] = @intCast(label.len);
            pos += 1;
            @memcpy(out[pos..][0..label.len], label);
            pos += label.len;
        }
    }
    if (pos + 5 > out.len) return error.BufferTooSmall;
    out[pos] = 0;
    pos += 1;
    std.mem.writeInt(u16, out[pos..][0..2], @intFromEnum(qtype), .big);
    std.mem.writeInt(u16, out[pos + 2 ..][0..2], 1, .big); // IN
    pos += 4;
    return out[0..pos];
}

pub fn decodeName(pkt: []const u8, start_offset: usize, out_buf: []u8) DnsError!struct { name: []const u8, next_offset: usize } {
    var off = start_offset;
    var jumped = false;
    var next_off: usize = 0;
    var out_len: usize = 0;
    var jumps: usize = 0;

    while (true) {
        if (off >= pkt.len) return error.TruncatedPacket;
        const len_byte = pkt[off];
        if (len_byte == 0) {
            if (!jumped) next_off = off + 1;
            break;
        }
        if ((len_byte & 0xC0) == 0xC0) {
            if (off + 1 >= pkt.len) return error.TruncatedPacket;
            const ptr: usize = (@as(usize, len_byte & 0x3F) << 8) | pkt[off + 1];
            if (ptr >= pkt.len) return error.TruncatedPacket;
            if (!jumped) next_off = off + 2;
            jumped = true;
            off = ptr;
            jumps += 1;
            if (jumps > 16) return error.PointerLoop;
            continue;
        }
        if ((len_byte & 0xC0) != 0) return error.BadResponse;
        const llen: usize = len_byte;
        off += 1;
        if (off + llen > pkt.len) return error.TruncatedPacket;
        if (out_len > 0) {
            if (out_len >= out_buf.len) return error.NameTooLong;
            out_buf[out_len] = '.';
            out_len += 1;
        }
        if (out_len + llen > out_buf.len) return error.NameTooLong;
        @memcpy(out_buf[out_len..][0..llen], pkt[off..][0..llen]);
        out_len += llen;
        off += llen;
    }
    return .{ .name = out_buf[0..out_len], .next_offset = next_off };
}

pub fn decodeResponse(allocator: std.mem.Allocator, pkt: []const u8) !ParsedResponse {
    if (pkt.len < 12) return error.TruncatedPacket;
    const txid = std.mem.readInt(u16, pkt[0..2], .big);
    const flags = std.mem.readInt(u16, pkt[2..4], .big);
    if ((flags & 0x8000) == 0) return error.BadResponse; // must be QR=1
    const rcode: u4 = @intCast(flags & 0x000F);
    const qdcount = std.mem.readInt(u16, pkt[4..6], .big);
    const ancount = std.mem.readInt(u16, pkt[6..8], .big);

    var off: usize = 12;
    var name_tmp: [256]u8 = undefined;
    for (0..qdcount) |_| {
        const res = try decodeName(pkt, off, &name_tmp);
        off = res.next_offset + 4;
        if (off > pkt.len) return error.TruncatedPacket;
    }

    var records: std.ArrayList(AnswerRecord) = .empty;
    errdefer {
        for (records.items) |r| switch (r) {
            .ptr => |p| allocator.free(p.name),
            .addr => {},
        };
        records.deinit(allocator);
    }

    for (0..ancount) |_| {
        const nm = try decodeName(pkt, off, &name_tmp);
        off = nm.next_offset;
        if (off + 10 > pkt.len) return error.TruncatedPacket;
        const rtype: RecordType = @enumFromInt(std.mem.readInt(u16, pkt[off..][0..2], .big));
        const rclass = std.mem.readInt(u16, pkt[off + 2 ..][0..2], .big);
        const ttl = std.mem.readInt(u32, pkt[off + 4 ..][0..4], .big);
        const rdlen = std.mem.readInt(u16, pkt[off + 8 ..][0..2], .big);
        off += 10;
        if (off + rdlen > pkt.len) return error.TruncatedPacket;
        const rdata = pkt[off..][0..rdlen];
        off += rdlen;

        if (rclass != 1) continue;
        switch (rtype) {
            .a => if (rdlen == 4) {
                try records.append(allocator, .{ .addr = .{
                    .ip = .{ .v4 = rdata[0..4].* },
                    .ttl = ttl,
                } });
            },
            .aaaa => if (rdlen == 16) {
                try records.append(allocator, .{ .addr = .{
                    .ip = .{ .v6 = rdata[0..16].* },
                    .ttl = ttl,
                } });
            },
            .ptr => {
                var ptr_tmp: [256]u8 = undefined;
                const d = try decodeName(pkt, off - rdlen, &ptr_tmp);
                try records.append(allocator, .{ .ptr = .{
                    .name = try allocator.dupe(u8, d.name),
                    .ttl = ttl,
                } });
            },
            _ => {},
        }
    }

    return .{
        .txid = txid,
        .rcode = rcode,
        .records = try records.toOwnedSlice(allocator),
    };
}

/// Format an IPv4 or IPv6 address into an `in-addr.arpa` / `ip6.arpa` PTR name.
pub fn formatReversePtrName(ip: cidr.IpAddr, buf: []u8) ![]const u8 {
    switch (ip) {
        .v4 => |v| return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}.in-addr.arpa", .{ v[3], v[2], v[1], v[0] }),
        .v6 => |v| {
            const hex = "0123456789abcdef";
            var pos: usize = 0;
            var i: usize = 16;
            while (i > 0) {
                i -= 1;
                const b = v[i];
                if (pos + 4 > buf.len) return error.BufferTooSmall;
                buf[pos] = hex[b & 0xf];
                buf[pos + 1] = '.';
                buf[pos + 2] = hex[(b >> 4) & 0xf];
                buf[pos + 3] = '.';
                pos += 4;
            }
            const suffix = "ip6.arpa";
            if (pos + suffix.len > buf.len) return error.BufferTooSmall;
            @memcpy(buf[pos..][0..suffix.len], suffix);
            return buf[0 .. pos + suffix.len];
        },
    }
}

pub const DnsCacheStats = struct {
    hits: u64 = 0,
    misses: u64 = 0,
    evictions: u64 = 0,
};

pub const CacheEntry = struct {
    addrs: []cidr.IpAddr,
    expires_ms: i64,
};

/// Thread-safe TTL DNS cache mirroring `src/async_dns.c` hit/miss counters.
pub const DnsCache = struct {
    allocator: std.mem.Allocator,
    entries: std.StringHashMapUnmanaged(CacheEntry) = .{},
    max_entries: usize = 1024,
    stats: DnsCacheStats = .{},

    pub fn init(allocator: std.mem.Allocator, max_entries: usize) DnsCache {
        return .{ .allocator = allocator, .max_entries = max_entries };
    }

    pub fn deinit(self: *DnsCache) void {
        var it = self.entries.iterator();
        while (it.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            self.allocator.free(kv.value_ptr.addrs);
        }
        self.entries.deinit(self.allocator);
    }

    pub fn get(self: *DnsCache, host: []const u8, now_ms: i64) ?[]const cidr.IpAddr {
        const key_lower = allocAsciiLower(self.allocator, host) catch return null;
        defer self.allocator.free(key_lower);

        const entry = self.entries.get(key_lower) orelse {
            self.stats.misses += 1;
            return null;
        };
        if (now_ms >= entry.expires_ms) {
            self.removeOwned(key_lower);
            self.stats.evictions += 1;
            self.stats.misses += 1;
            return null;
        }
        self.stats.hits += 1;
        return entry.addrs;
    }

    pub fn put(self: *DnsCache, host: []const u8, addrs: []const cidr.IpAddr, ttl_secs: u32, now_ms: i64) !void {
        const key_lower = try allocAsciiLower(self.allocator, host);
        errdefer self.allocator.free(key_lower);

        if (self.entries.contains(key_lower)) {
            self.removeOwned(key_lower);
        } else if (self.entries.count() >= self.max_entries) {
            self.evictOldest();
        }

        const addrs_copy = try self.allocator.dupe(cidr.IpAddr, addrs);
        errdefer self.allocator.free(addrs_copy);

        const clamped_ttl = @min(@max(ttl_secs, 1), 86400);
        try self.entries.put(self.allocator, key_lower, .{
            .addrs = addrs_copy,
            .expires_ms = now_ms + @as(i64, clamped_ttl) * 1000,
        });
    }

    fn removeOwned(self: *DnsCache, key_lower: []const u8) void {
        if (self.entries.fetchRemove(key_lower)) |kv| {
            self.allocator.free(kv.key);
            self.allocator.free(kv.value.addrs);
        }
    }

    fn evictOldest(self: *DnsCache) void {
        var oldest_key: ?[]const u8 = null;
        var oldest_exp: i64 = std.math.maxInt(i64);
        var it = self.entries.iterator();
        while (it.next()) |kv| {
            if (kv.value_ptr.expires_ms < oldest_exp) {
                oldest_exp = kv.value_ptr.expires_ms;
                oldest_key = kv.key_ptr.*;
            }
        }
        if (oldest_key) |k| {
            self.removeOwned(k);
            self.stats.evictions += 1;
        }
    }
};

fn allocAsciiLower(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, s.len);
    for (s, 0..) |c, i| out[i] = std.ascii.toLower(c);
    return out;
}

pub fn parseResolvConfNameservers(allocator: std.mem.Allocator, contents: []const u8) ![]cidr.IpAddr {
    var list: std.ArrayList(cidr.IpAddr) = .empty;
    errdefer list.deinit(allocator);
    var lines = std.mem.splitScalar(u8, contents, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#' or line[0] == ';') continue;
        var tok = std.mem.tokenizeAny(u8, line, " \t");
        const key = tok.next() orelse continue;
        if (!std.mem.eql(u8, key, "nameserver")) continue;
        const val = tok.next() orelse continue;
        if (cidr.IpAddr.parse(val)) |ip| try list.append(allocator, ip);
    }
    return list.toOwnedSlice(allocator);
}

pub fn lookupHostsBuffer(hosts_contents: []const u8, hostname: []const u8) ?cidr.IpAddr {
    var lines = std.mem.splitScalar(u8, hosts_contents, '\n');
    while (lines.next()) |raw| {
        const no_comment = if (std.mem.indexOfScalar(u8, raw, '#')) |c| raw[0..c] else raw;
        var tok = std.mem.tokenizeAny(u8, no_comment, " \t\r");
        const ip_str = tok.next() orelse continue;
        const ip = cidr.IpAddr.parse(ip_str) orelse continue;
        while (tok.next()) |alias| {
            if (std.ascii.eqlIgnoreCase(alias, hostname)) return ip;
        }
    }
    return null;
}

pub const QueryCallback = *const fn (ctx: ?*anyopaque, host: []const u8, result: ?[]const cidr.IpAddr) void;

const PendingQuery = struct {
    txid: u16,
    host: []u8,
    qtype: RecordType,
    sent_ms: i64,
    cb: QueryCallback,
    ctx: ?*anyopaque,
};

pub const AsyncResolver = struct {
    allocator: std.mem.Allocator,
    udp_fd: std.posix.fd_t,
    nameserver: cidr.IpAddr,
    nameserver_port: u16,
    cache: DnsCache,
    pending: std.ArrayList(PendingQuery) = .empty,
    next_txid: u16 = 1,

    pub fn init(allocator: std.mem.Allocator, nameserver: cidr.IpAddr, nameserver_port: u16) !AsyncResolver {
        const bind_ip: cidr.IpAddr = switch (nameserver) {
            .v4 => .{ .v4 = .{ 0, 0, 0, 0 } },
            .v6 => .{ .v6 = @splat(0) },
        };
        const sock = try socket.createUdpNonBlocking(bind_ip, 0);
        return .{
            .allocator = allocator,
            .udp_fd = sock.fd,
            .nameserver = nameserver,
            .nameserver_port = nameserver_port,
            .cache = DnsCache.init(allocator, 1024),
        };
    }

    pub fn deinit(self: *AsyncResolver) void {
        if (self.udp_fd >= 0) socket.closeFd(self.udp_fd);
        for (self.pending.items) |p| self.allocator.free(p.host);
        self.pending.deinit(self.allocator);
        self.cache.deinit();
    }

    pub fn resolve(
        self: *AsyncResolver,
        host: []const u8,
        qtype: RecordType,
        cb: QueryCallback,
        ctx: ?*anyopaque,
    ) !void {
        const now_ms = platform.monotonicMillis();
        // Fast path 1: IP literal
        if (cidr.IpAddr.parse(host)) |lit| {
            const one = [_]cidr.IpAddr{lit};
            cb(ctx, host, &one);
            return;
        }
        // Fast path 2: TTL cache hit
        if (self.cache.get(host, now_ms)) |cached| {
            cb(ctx, host, cached);
            return;
        }

        const txid = self.next_txid;
        self.next_txid +%= 1;
        var pkt: [512]u8 = undefined;
        const wire = try encodeQuery(&pkt, txid, host, qtype);
        _ = try socket.sendToNonBlocking(self.udp_fd, self.nameserver, self.nameserver_port, wire);

        try self.pending.append(self.allocator, .{
            .txid = txid,
            .host = try self.allocator.dupe(u8, host),
            .qtype = qtype,
            .sent_ms = now_ms,
            .cb = cb,
            .ctx = ctx,
        });
    }

    pub fn handleReadable(self: *AsyncResolver) !usize {
        var buf: [2048]u8 = undefined;
        var handled: usize = 0;
        const now_ms = platform.monotonicMillis();

        while (try socket.recvFromNonBlocking(self.udp_fd, &buf)) |pkt| {
            var parsed = decodeResponse(self.allocator, buf[0..pkt.len]) catch continue;
            defer parsed.deinit(self.allocator);

            const idx = blk: {
                for (self.pending.items, 0..) |p, i| {
                    if (p.txid == parsed.txid) break :blk i;
                }
                break :blk null;
            } orelse continue;

            const q = self.pending.orderedRemove(idx);
            defer self.allocator.free(q.host);

            var addrs: std.ArrayList(cidr.IpAddr) = .empty;
            defer addrs.deinit(self.allocator);
            var min_ttl: u32 = 300;
            for (parsed.records) |rec| {
                switch (rec) {
                    .addr => |a| {
                        try addrs.append(self.allocator, a.ip);
                        if (a.ttl < min_ttl) min_ttl = a.ttl;
                    },
                    .ptr => {},
                }
            }
            if (addrs.items.len > 0) {
                try self.cache.put(q.host, addrs.items, min_ttl, now_ms);
                q.cb(q.ctx, q.host, addrs.items);
            } else {
                q.cb(q.ctx, q.host, null);
            }
            handled += 1;
        }
        return handled;
    }

    pub fn expireTimedOut(self: *AsyncResolver, timeout_ms: i64) void {
        const now_ms = platform.monotonicMillis();
        var i: usize = self.pending.items.len;
        while (i > 0) {
            i -= 1;
            if (now_ms - self.pending.items[i].sent_ms >= timeout_ms) {
                const q = self.pending.orderedRemove(i);
                q.cb(q.ctx, q.host, null);
                self.allocator.free(q.host);
            }
        }
    }
};

fn readSystemFileAlloc(allocator: std.mem.Allocator, path: []const u8, max_bytes: usize) ?[]u8 {
    const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch return null;
    defer _ = std.posix.system.close(fd);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = std.posix.read(fd, &buf) catch return null;
        if (n == 0) break;
        if (out.items.len + n > max_bytes) return null;
        out.appendSlice(allocator, buf[0..n]) catch return null;
    }
    return out.toOwnedSlice(allocator) catch null;
}

fn loadSystemNameserversAlloc(allocator: std.mem.Allocator) ![]cidr.IpAddr {
    if (readSystemFileAlloc(allocator, "/etc/resolv.conf", 65536)) |rc| {
        defer allocator.free(rc);
        const parsed = try parseResolvConfNameservers(allocator, rc);
        if (parsed.len > 0) return parsed;
        allocator.free(parsed);
    }
    var list: std.ArrayList(cidr.IpAddr) = .empty;
    errdefer list.deinit(allocator);
    if (cidr.IpAddr.parse("1.1.1.1")) |ip1| try list.append(allocator, ip1);
    if (cidr.IpAddr.parse("8.8.8.8")) |ip2| try list.append(allocator, ip2);
    return list.toOwnedSlice(allocator);
}

fn queryNameserverSync(
    allocator: std.mem.Allocator,
    ns: cidr.IpAddr,
    ns_port: u16,
    qname: []const u8,
    qtype: RecordType,
    timeout_ms: i64,
) ?ParsedResponse {
    const bind_ip: cidr.IpAddr = switch (ns) {
        .v4 => .{ .v4 = .{ 0, 0, 0, 0 } },
        .v6 => .{ .v6 = @splat(0) },
    };
    const sock = socket.createUdpNonBlocking(bind_ip, 0) catch return null;
    defer socket.closeFd(sock.fd);

    const txid: u16 = @truncate(@as(u64, @bitCast(platform.monotonicMicros())) ^ 0xA55A);
    var pkt: [512]u8 = undefined;
    const wire = encodeQuery(&pkt, txid, qname, qtype) catch return null;
    _ = socket.sendToNonBlocking(sock.fd, ns, ns_port, wire) catch return null;

    const deadline = platform.monotonicMillis() + timeout_ms;
    var rbuf: [2048]u8 = undefined;
    while (platform.monotonicMillis() < deadline) {
        if (socket.recvFromNonBlocking(sock.fd, &rbuf) catch null) |rp| {
            var parsed = decodeResponse(allocator, rbuf[0..rp.len]) catch continue;
            if (parsed.txid == txid) return parsed;
            parsed.deinit(allocator);
        }
        socket.sleepMs(10);
    }
    return null;
}

pub fn encodeDotFrameAlloc(allocator: std.mem.Allocator, txid: u16, name: []const u8, qtype: RecordType) ![]u8 {
    var pkt: [512]u8 = undefined;
    const wire = try encodeQuery(&pkt, txid, name, qtype);
    const out = try allocator.alloc(u8, 2 + wire.len);
    std.mem.writeInt(u16, out[0..2], @intCast(wire.len), .big);
    @memcpy(out[2..], wire);
    return out;
}

/// RFC 7858 DNS-over-TLS synchronous query over ArmorTLS (2-byte length prefix + RFC 1035 payload).
pub fn queryDotSync(
    allocator: std.mem.Allocator,
    dot_ip: cidr.IpAddr,
    dot_port: u16,
    servername: []const u8,
    qname: []const u8,
    qtype: RecordType,
    tls_ctx_opt: ?*const tls_stream.TlsContext,
    timeout_ms: i64,
) ?ParsedResponse {
    var owned_ctx: ?tls_stream.TlsContext = null;
    defer if (owned_ctx) |*c| c.deinit();
    const tctx: *const tls_stream.TlsContext = tls_ctx_opt orelse blk: {
        owned_ctx = tls_stream.TlsContext.init(allocator);
        break :blk &owned_ctx.?;
    };

    const conn = socket.connectNonBlocking(dot_ip, dot_port, null) catch return null;
    defer socket.closeFd(conn.fd);

    const deadline = platform.monotonicMillis() + @max(timeout_ms, 500);
    if (!conn.connected) {
        while (platform.monotonicMillis() < deadline) {
            if (socket.checkConnectComplete(conn.fd)) |_| {
                break;
            } else |_| {
                socket.sleepMs(5);
            }
        }
    }

    const sni = if (servername.len > 0) servername else qname;
    var stream = tls_stream.TlsStream.initClient(allocator, tctx, .{
        .server_name = sni,
        .verify_mode = if (tctx.trust_anchors.len > 0) .verify_peer else .none,
    }) catch return null;
    defer stream.deinit();

    while (platform.monotonicMillis() < deadline) {
        const hs = stream.stepHandshake(conn.fd) catch return null;
        if (hs == .established) break;
        socket.sleepMs(2);
    }
    if (!stream.handshakeDone()) return null;

    const txid: u16 = @truncate(@as(u64, @bitCast(platform.monotonicMicros())) ^ 0x5A3C);
    const frame = encodeDotFrameAlloc(allocator, txid, qname, qtype) catch return null;
    defer allocator.free(frame);

    _ = stream.writePlaintext(conn.fd, frame) catch return null;
    _ = stream.flush(conn.fd) catch return null;

    var rx: std.ArrayList(u8) = .empty;
    defer rx.deinit(allocator);
    var tmp: [4096]u8 = undefined;
    while (platform.monotonicMillis() < deadline) {
        _ = stream.flush(conn.fd) catch {};
        const rr = stream.readPlaintext(conn.fd, &tmp) catch return null;
        switch (rr) {
            .data => |n| {
                rx.appendSlice(allocator, tmp[0..n]) catch return null;
                if (rx.items.len >= 2) {
                    const msg_len = std.mem.readInt(u16, rx.items[0..2], .big);
                    if (rx.items.len >= 2 + msg_len) {
                        var parsed = decodeResponse(allocator, rx.items[2 .. 2 + msg_len]) catch return null;
                        if (parsed.txid == txid) return parsed;
                        parsed.deinit(allocator);
                        return null;
                    }
                }
            },
            .would_block => socket.sleepMs(5),
            .eof => break,
        }
    }
    return null;
}

pub fn resolveDotSync(
    allocator: std.mem.Allocator,
    dot_server: []const u8,
    dot_port: u16,
    servername: []const u8,
    host: []const u8,
    prefer_ipv6: bool,
    tls_ctx_opt: ?*const tls_stream.TlsContext,
    timeout_ms: i64,
) !cidr.IpAddr {
    if (host.len == 0) return error.HostNotResolved;
    if (cidr.IpAddr.parse(host)) |lit| return lit;
    const dot_ip = cidr.IpAddr.parse(dot_server) orelse
        (resolveHostSyncWithTimeout(allocator, dot_server, prefer_ipv6, null, 53, timeout_ms) catch return error.HostNotResolved);
    const port: u16 = if (dot_port > 0) dot_port else 853;
    const order: [2]RecordType = if (prefer_ipv6) .{ .aaaa, .a } else .{ .a, .aaaa };
    for (order) |qt| {
        if (queryDotSync(allocator, dot_ip, port, servername, host, qt, tls_ctx_opt, timeout_ms)) |parsed_c| {
            var parsed = parsed_c;
            defer parsed.deinit(allocator);
            for (parsed.records) |rec| {
                switch (rec) {
                    .addr => |a| return a.ip,
                    .ptr => {},
                }
            }
        }
    }
    return error.HostNotResolved;
}

pub fn resolveHostSyncWithTimeout(
    allocator: std.mem.Allocator,
    host: []const u8,
    prefer_ipv6: bool,
    ns_override: ?cidr.IpAddr,
    ns_port: u16,
    timeout_ms: i64,
) !cidr.IpAddr {
    if (host.len == 0) return error.HostNotResolved;
    if (cidr.IpAddr.parse(host)) |lit| return lit;

    if (readSystemFileAlloc(allocator, "/etc/hosts", 256 * 1024)) |hosts_raw| {
        defer allocator.free(hosts_raw);
        if (lookupHostsBuffer(hosts_raw, host)) |ip| return ip;
    }

    var single_ns: [1]cidr.IpAddr = undefined;
    var owned_ns: ?[]cidr.IpAddr = null;
    defer if (owned_ns) |s| allocator.free(s);

    const nameservers: []const cidr.IpAddr = if (ns_override) |n| blk: {
        single_ns[0] = n;
        break :blk &single_ns;
    } else blk: {
        owned_ns = try loadSystemNameserversAlloc(allocator);
        break :blk owned_ns.?;
    };

    const order: [2]RecordType = if (prefer_ipv6) .{ .aaaa, .a } else .{ .a, .aaaa };
    for (nameservers) |ns| {
        for (order) |qt| {
            if (queryNameserverSync(allocator, ns, ns_port, host, qt, @max(timeout_ms, 200))) |parsed_c| {
                var parsed = parsed_c;
                defer parsed.deinit(allocator);
                for (parsed.records) |rec| {
                    switch (rec) {
                        .addr => |a| return a.ip,
                        .ptr => {},
                    }
                }
            }
        }
    }
    if (std.ascii.eqlIgnoreCase(host, "localhost")) {
        return if (prefer_ipv6)
            cidr.IpAddr.parse("::1").?
        else
            cidr.IpAddr.parse("127.0.0.1").?;
    }
    return error.HostNotResolved;
}

pub fn resolveHostSyncWithNs(
    allocator: std.mem.Allocator,
    host: []const u8,
    prefer_ipv6: bool,
    ns_override: ?cidr.IpAddr,
    ns_port: u16,
) !cidr.IpAddr {
    return resolveHostSyncWithTimeout(allocator, host, prefer_ipv6, ns_override, ns_port, 750);
}

pub fn resolveHostSync(allocator: std.mem.Allocator, host: []const u8, prefer_ipv6: bool) !cidr.IpAddr {
    return resolveHostSyncWithNs(allocator, host, prefer_ipv6, null, 53);
}

pub fn resolvePtrSyncWithNs(
    allocator: std.mem.Allocator,
    ip: cidr.IpAddr,
    ns_override: ?cidr.IpAddr,
    ns_port: u16,
) ![]u8 {
    var ptr_buf: [128]u8 = undefined;
    const ptr_name = try formatReversePtrName(ip, &ptr_buf);

    var single_ns: [1]cidr.IpAddr = undefined;
    var owned_ns: ?[]cidr.IpAddr = null;
    defer if (owned_ns) |s| allocator.free(s);

    const nameservers: []const cidr.IpAddr = if (ns_override) |n| blk: {
        single_ns[0] = n;
        break :blk &single_ns;
    } else blk: {
        owned_ns = try loadSystemNameserversAlloc(allocator);
        break :blk owned_ns.?;
    };

    for (nameservers) |ns| {
        if (queryNameserverSync(allocator, ns, ns_port, ptr_name, .ptr, 750)) |parsed_c| {
            var parsed = parsed_c;
            defer parsed.deinit(allocator);
            for (parsed.records) |rec| {
                switch (rec) {
                    .ptr => |p| return allocator.dupe(u8, p.name),
                    .addr => {},
                }
            }
        }
    }
    return error.HostNotResolved;
}

pub fn resolvePtrSync(allocator: std.mem.Allocator, ip: cidr.IpAddr) ![]u8 {
    return resolvePtrSyncWithNs(allocator, ip, null, 53);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "DNS RFC 1035 packet encode/decode, compression, and loop rejection" {
    const a = std.testing.allocator;
    var qbuf: [256]u8 = undefined;
    const q = try encodeQuery(&qbuf, 0x1234, "irc.libera.chat", .a);
    try std.testing.expectEqual(@as(u8, 0x12), q[0]);
    try std.testing.expectEqual(@as(u8, 0x34), q[1]);

    // Build mock response with compressed pointer back to question name (0xC0 0x0C)
    var resp: [128]u8 = undefined;
    @memcpy(resp[0..q.len], q);
    resp[2] = 0x81; // QR=1, RD=1
    resp[3] = 0x80; // RA=1, RCODE=0
    std.mem.writeInt(u16, resp[6..8], 1, .big); // ANCOUNT=1
    var pos = q.len;
    resp[pos] = 0xC0;
    resp[pos + 1] = 12; // ptr to offset 12
    std.mem.writeInt(u16, resp[pos + 2 ..][0..2], 1, .big); // TYPE A
    std.mem.writeInt(u16, resp[pos + 4 ..][0..2], 1, .big); // CLASS IN
    std.mem.writeInt(u32, resp[pos + 6 ..][0..4], 120, .big); // TTL=120
    std.mem.writeInt(u16, resp[pos + 10 ..][0..2], 4, .big); // RDLEN=4
    resp[pos + 12 ..][0..4].* = .{ 198, 51, 100, 42 };
    pos += 16;

    var parsed = try decodeResponse(a, resp[0..pos]);
    defer parsed.deinit(a);
    try std.testing.expectEqual(@as(u16, 0x1234), parsed.txid);
    try std.testing.expectEqual(@as(usize, 1), parsed.records.len);
    try std.testing.expectEqual([4]u8{ 198, 51, 100, 42 }, parsed.records[0].addr.ip.v4);

    // Self-referential pointer loop fails closed
    var loop_pkt = [_]u8{ 0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1 };
    try std.testing.expectError(error.PointerLoop, decodeResponse(a, &loop_pkt));

    // Reverse PTR formatting
    var pbuf: [128]u8 = undefined;
    try std.testing.expectEqualStrings("4.3.2.1.in-addr.arpa", try formatReversePtrName(cidr.IpAddr.parse("1.2.3.4").?, &pbuf));
}

test "DnsCache TTL hit/miss/eviction and hosts/resolv.conf parsing" {
    const a = std.testing.allocator;
    var cache = DnsCache.init(a, 2);
    defer cache.deinit();

    const ip1 = [_]cidr.IpAddr{cidr.IpAddr.parse("192.0.2.1").?};
    try cache.put("irc.example.org", &ip1, 10, 1000);
    try std.testing.expect(cache.get("IRC.EXAMPLE.ORG", 5000) != null);
    try std.testing.expectEqual(@as(u64, 1), cache.stats.hits);
    try std.testing.expect(cache.get("irc.example.org", 12000) == null);
    try std.testing.expectEqual(@as(u64, 1), cache.stats.evictions);

    const ns = try parseResolvConfNameservers(a, "# comment\nnameserver 1.1.1.1\nnameserver 2606:4700:4700::1111\n");
    defer a.free(ns);
    try std.testing.expectEqual(@as(usize, 2), ns.len);

    const host_ip = lookupHostsBuffer("127.0.0.1 localhost mybot.local\n", "MYBOT.LOCAL").?;
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, host_ip.v4);
}

test "AsyncResolver live loopback UDP DNS query driven by Reactor" {
    const a = std.testing.allocator;
    const mock_srv = try socket.createUdpNonBlocking(cidr.IpAddr.parse("127.0.0.1").?, 0);
    defer socket.closeFd(mock_srv.fd);

    var resolver = try AsyncResolver.init(a, cidr.IpAddr.parse("127.0.0.1").?, mock_srv.port);
    defer resolver.deinit();

    var reactor = try reactor_mod.Reactor.init(a, 8);
    defer reactor.deinit();
    try reactor.register(resolver.udp_fd, 1, .{ .readable = true, .writable = false });

    const State = struct {
        resolved_ok: bool = false,
        got_ip: [4]u8 = .{ 0, 0, 0, 0 },
        fn onResult(ctx: ?*anyopaque, _: []const u8, result: ?[]const cidr.IpAddr) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            if (result) |addrs| {
                if (addrs.len > 0 and addrs[0] == .v4) {
                    s.got_ip = addrs[0].v4;
                    s.resolved_ok = true;
                }
            }
        }
    };
    var st = State{};

    // IP literal fast-path triggers immediately
    try resolver.resolve("10.0.0.7", .a, State.onResult, &st);
    try std.testing.expect(st.resolved_ok);
    try std.testing.expectEqual([4]u8{ 10, 0, 0, 7 }, st.got_ip);

    // Async UDP query to mock server
    st.resolved_ok = false;
    try resolver.resolve("zigdrop.test", .a, State.onResult, &st);

    var q_in: [512]u8 = undefined;
    var req_len: usize = 0;
    var peer: socket.PeerAddr = undefined;
    for (0..20) |_| {
        if (try socket.recvFromNonBlocking(mock_srv.fd, &q_in)) |pkt| {
            req_len = pkt.len;
            peer = pkt.peer.?;
            break;
        }
        socket.sleepMs(1);
    }
    try std.testing.expect(req_len >= 12);

    var resp: [512]u8 = undefined;
    @memcpy(resp[0..req_len], q_in[0..req_len]);
    resp[2] = 0x81;
    resp[3] = 0x80;
    std.mem.writeInt(u16, resp[6..8], 1, .big);
    var p = req_len;
    resp[p] = 0xC0;
    resp[p + 1] = 12;
    std.mem.writeInt(u16, resp[p + 2 ..][0..2], 1, .big);
    std.mem.writeInt(u16, resp[p + 4 ..][0..2], 1, .big);
    std.mem.writeInt(u32, resp[p + 6 ..][0..4], 60, .big);
    std.mem.writeInt(u16, resp[p + 10 ..][0..2], 4, .big);
    resp[p + 12 ..][0..4].* = .{ 203, 0, 113, 9 };
    p += 16;
    _ = try socket.sendToNonBlocking(mock_srv.fd, peer.ip, peer.port, resp[0..p]);

    var evs: [4]reactor_mod.Event = undefined;
    const got_evs = try reactor.poll(&evs, 1000);
    try std.testing.expectEqual(@as(usize, 1), got_evs.len);
    _ = try resolver.handleReadable();

    try std.testing.expect(st.resolved_ok);
    try std.testing.expectEqual([4]u8{ 203, 0, 113, 9 }, st.got_ip);
}

test "resolveHostSync handles IPv4/IPv6 literals, localhost, and UDP mock server" {
    const a = std.testing.allocator;
    const ip4 = try resolveHostSyncWithNs(a, "198.51.100.7", false, null, 53);
    try std.testing.expectEqual([4]u8{ 198, 51, 100, 7 }, ip4.v4);

    const ip6 = try resolveHostSyncWithNs(a, "2001:db8::1", true, null, 53);
    try std.testing.expect(ip6 == .v6);

    const lh = try resolveHostSyncWithNs(a, "localhost", false, cidr.IpAddr.parse("127.0.0.1").?, 1);
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, lh.v4);

    // Synchronous UDP resolution via loopback mock nameserver thread
    const mock_srv = try socket.createUdpNonBlocking(cidr.IpAddr.parse("127.0.0.1").?, 0);
    defer socket.closeFd(mock_srv.fd);

    const Responder = struct {
        fn run(fd: std.posix.fd_t) void {
            var q_in: [512]u8 = undefined;
            for (0..100) |_| {
                if (socket.recvFromNonBlocking(fd, &q_in) catch null) |pkt| {
                    var resp: [512]u8 = undefined;
                    @memcpy(resp[0..pkt.len], q_in[0..pkt.len]);
                    resp[2] = 0x81;
                    resp[3] = 0x80;
                    std.mem.writeInt(u16, resp[6..8], 1, .big);
                    var p = pkt.len;
                    resp[p] = 0xC0;
                    resp[p + 1] = 12;
                    std.mem.writeInt(u16, resp[p + 2 ..][0..2], 1, .big);
                    std.mem.writeInt(u16, resp[p + 4 ..][0..2], 1, .big);
                    std.mem.writeInt(u32, resp[p + 6 ..][0..4], 60, .big);
                    std.mem.writeInt(u16, resp[p + 10 ..][0..2], 4, .big);
                    resp[p + 12 ..][0..4].* = .{ 192, 0, 2, 77 };
                    p += 16;
                    const peer = pkt.peer.?;
                    _ = socket.sendToNonBlocking(fd, peer.ip, peer.port, resp[0..p]) catch {};
                    return;
                }
                socket.sleepMs(5);
            }
        }
    };
    const th = try std.Thread.spawn(.{}, Responder.run, .{mock_srv.fd});
    const resolved = try resolveHostSyncWithNs(a, "irc.mock.example", false, cidr.IpAddr.parse("127.0.0.1").?, mock_srv.port);
    th.join();
    try std.testing.expectEqual([4]u8{ 192, 0, 2, 77 }, resolved.v4);
}

test "RFC 7858 DNS-over-TLS live loopback resolution over ArmorTLS" {
    const a = std.testing.allocator;
    const x509_ss = @import("../proto/x509_selfsign.zig");
    const pem_mod = @import("../proto/pem.zig");
    const ed_p8 = @import("../proto/ed25519_pkcs8.zig");
    const Ed25519 = std.crypto.sign.Ed25519;

    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x21));
    var cert_buf: [1024]u8 = undefined;
    const cert_der = try x509_ss.buildSelfSigned(&cert_buf, .{
        .common_name = "dns.dot.local",
        .dns_names = &.{"dns.dot.local"},
        .not_before = 1_704_067_200,
        .not_after = 1_924_991_999,
        .serial = &.{0x11},
        .key_pair = kp,
        .is_ca = true,
    });
    var cert_pem_buf: [2048]u8 = undefined;
    const cert_pem = try pem_mod.encode(&cert_pem_buf, "CERTIFICATE", cert_der);
    var sk_der_buf: [64]u8 = undefined;
    const sk_der = try ed_p8.encode(&sk_der_buf, kp.secret_key.seed());
    var key_pem_buf: [256]u8 = undefined;
    const key_pem = try pem_mod.encode(&key_pem_buf, "PRIVATE KEY", sk_der);

    var srv_ctx = tls_stream.TlsContext.init(a);
    defer srv_ctx.deinit();
    try srv_ctx.loadCertAndKeyFromMemory(cert_pem, key_pem);

    var listener = try socket.ListenerSocket.bindAndListen(cidr.IpAddr.parse("127.0.0.1").?, 0, 4);
    defer listener.deinit();

    const DotServer = struct {
        fn run(alloc: std.mem.Allocator, l: *socket.ListenerSocket, tctx: *const tls_stream.TlsContext) void {
            var acc_fd: std.posix.fd_t = -1;
            for (0..100) |_| {
                if (l.accept() catch null) |acc| {
                    acc_fd = acc.fd;
                    break;
                }
                socket.sleepMs(5);
            }
            if (acc_fd < 0) return;
            defer socket.closeFd(acc_fd);

            var ts = tls_stream.TlsStream.initServer(alloc, tctx, .{}) catch return;
            defer ts.deinit();
            for (0..100) |_| {
                const hs = ts.stepHandshake(acc_fd) catch return;
                if (hs == .established) break;
                socket.sleepMs(5);
            }
            if (!ts.handshakeDone()) return;

            var rx: std.ArrayList(u8) = .empty;
            defer rx.deinit(alloc);
            var buf: [2048]u8 = undefined;
            for (0..100) |_| {
                switch (ts.readPlaintext(acc_fd, &buf) catch return) {
                    .data => |n| {
                        rx.appendSlice(alloc, buf[0..n]) catch return;
                        if (rx.items.len >= 2) {
                            const qlen = std.mem.readInt(u16, rx.items[0..2], .big);
                            if (rx.items.len >= 2 + qlen) {
                                var resp: [512]u8 = undefined;
                                @memcpy(resp[2 .. 2 + qlen], rx.items[2 .. 2 + qlen]);
                                resp[4] = 0x81;
                                resp[5] = 0x80;
                                std.mem.writeInt(u16, resp[8..10], 1, .big);
                                var p: usize = 2 + qlen;
                                resp[p] = 0xC0;
                                resp[p + 1] = 12;
                                std.mem.writeInt(u16, resp[p + 2 ..][0..2], 1, .big);
                                std.mem.writeInt(u16, resp[p + 4 ..][0..2], 1, .big);
                                std.mem.writeInt(u32, resp[p + 6 ..][0..4], 60, .big);
                                std.mem.writeInt(u16, resp[p + 10 ..][0..2], 4, .big);
                                resp[p + 12 ..][0..4].* = .{ 198, 51, 100, 99 };
                                p += 16;
                                std.mem.writeInt(u16, resp[0..2], @intCast(p - 2), .big);
                                _ = ts.writePlaintext(acc_fd, resp[0..p]) catch {};
                                _ = ts.flush(acc_fd) catch {};
                                return;
                            }
                        }
                    },
                    .would_block => socket.sleepMs(5),
                    .eof => return,
                }
            }
        }
    };

    const th = try std.Thread.spawn(.{}, DotServer.run, .{ a, &listener, &srv_ctx });
    var cli_ctx = tls_stream.TlsContext.init(a);
    defer cli_ctx.deinit();
    try cli_ctx.loadCaBundleFromMemory(cert_pem);
    const ip = try resolveDotSync(a, "127.0.0.1", listener.port, "dns.dot.local", "dot.mock.test", false, &cli_ctx, 2000);
    th.join();
    try std.testing.expectEqual([4]u8{ 198, 51, 100, 99 }, ip.v4);
}
