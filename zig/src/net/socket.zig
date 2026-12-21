// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Non-blocking IPv4/IPv6 TCP/UDP socket helpers, bounded `LineBuffer`,
//! non-blocking `WriteQueue`, and Eggdrop `TrafficStats`.

const std = @import("std");
const cidr = @import("../core/cidr.zig");
const platform = @import("../substrate/platform.zig");

pub const TrafficCategory = enum {
    irc,
    botnet,
    partyline,
    transfer,
    misc,
};

pub const CategoryCounters = struct {
    in_today: u64 = 0,
    out_today: u64 = 0,
    in_total: u64 = 0,
    out_total: u64 = 0,
};

pub const TrafficStats = struct {
    irc: CategoryCounters = .{},
    botnet: CategoryCounters = .{},
    partyline: CategoryCounters = .{},
    transfer: CategoryCounters = .{},
    misc: CategoryCounters = .{},

    pub fn recordIn(self: *TrafficStats, cat: TrafficCategory, bytes: u64) void {
        const c = self.ptr(cat);
        c.in_today += bytes;
        c.in_total += bytes;
    }

    pub fn recordOut(self: *TrafficStats, cat: TrafficCategory, bytes: u64) void {
        const c = self.ptr(cat);
        c.out_today += bytes;
        c.out_total += bytes;
    }

    pub fn resetDaily(self: *TrafficStats) void {
        inline for (.{ &self.irc, &self.botnet, &self.partyline, &self.transfer, &self.misc }) |c| {
            c.in_today = 0;
            c.out_today = 0;
        }
    }

    fn ptr(self: *TrafficStats, cat: TrafficCategory) *CategoryCounters {
        return switch (cat) {
            .irc => &self.irc,
            .botnet => &self.botnet,
            .partyline => &self.partyline,
            .transfer => &self.transfer,
            .misc => &self.misc,
        };
    }
};

pub const PeerAddr = struct {
    ip: cidr.IpAddr,
    port: u16,
};

fn toPosixSockaddr(ip: cidr.IpAddr, port: u16) struct { storage: std.posix.sockaddr.storage, len: std.posix.socklen_t } {
    var storage: std.posix.sockaddr.storage = std.mem.zeroes(std.posix.sockaddr.storage);
    switch (ip) {
        .v4 => |bytes| {
            const sa: *std.posix.sockaddr.in = @ptrCast(@alignCast(&storage));
            sa.* = .{
                .family = std.posix.AF.INET,
                .port = std.mem.nativeToBig(u16, port),
                .addr = @bitCast(bytes),
            };
            return .{ .storage = storage, .len = @sizeOf(std.posix.sockaddr.in) };
        },
        .v6 => |bytes| {
            const sa: *std.posix.sockaddr.in6 = @ptrCast(@alignCast(&storage));
            sa.* = .{
                .family = std.posix.AF.INET6,
                .port = std.mem.nativeToBig(u16, port),
                .flowinfo = 0,
                .addr = bytes,
                .scope_id = 0,
            };
            return .{ .storage = storage, .len = @sizeOf(std.posix.sockaddr.in6) };
        },
    }
}

fn fromPosixSockaddr(storage: *const std.posix.sockaddr.storage) ?PeerAddr {
    const family: std.posix.sa_family_t = @as(*const std.posix.sockaddr, @ptrCast(storage)).family;
    if (family == std.posix.AF.INET) {
        const sa: *const std.posix.sockaddr.in = @ptrCast(@alignCast(storage));
        return .{
            .ip = .{ .v4 = @bitCast(sa.addr) },
            .port = std.mem.bigToNative(u16, sa.port),
        };
    } else if (family == std.posix.AF.INET6) {
        const sa: *const std.posix.sockaddr.in6 = @ptrCast(@alignCast(storage));
        return .{
            .ip = .{ .v6 = sa.addr },
            .port = std.mem.bigToNative(u16, sa.port),
        };
    }
    return null;
}

const builtin = @import("builtin");

fn sysSocket(domain: u32, sock_type: u32, protocol: u32) !std.posix.fd_t {
    const rc = std.posix.system.socket(domain, sock_type, protocol);
    return switch (std.posix.errno(rc)) {
        .SUCCESS => @intCast(rc),
        else => |e| std.posix.unexpectedErrno(e),
    };
}

fn sysBind(fd: std.posix.fd_t, addr: *const std.posix.sockaddr, len: std.posix.socklen_t) !void {
    const rc = std.posix.system.bind(fd, addr, len);
    return switch (std.posix.errno(rc)) {
        .SUCCESS => {},
        .ADDRINUSE => error.AddressInUse,
        .ADDRNOTAVAIL => error.AddressNotAvailable,
        else => |e| std.posix.unexpectedErrno(e),
    };
}

fn sysListen(fd: std.posix.fd_t, backlog: u31) !void {
    const rc = std.posix.system.listen(fd, @intCast(backlog));
    return switch (std.posix.errno(rc)) {
        .SUCCESS => {},
        .ADDRINUSE => error.AddressInUse,
        else => |e| std.posix.unexpectedErrno(e),
    };
}

fn sysGetsockname(fd: std.posix.fd_t, addr: *std.posix.sockaddr, len: *std.posix.socklen_t) !void {
    const rc = std.posix.system.getsockname(fd, addr, len);
    return switch (std.posix.errno(rc)) {
        .SUCCESS => {},
        else => |e| std.posix.unexpectedErrno(e),
    };
}

pub fn setTcpNoDelay(fd: std.posix.fd_t, enabled: bool) void {
    const val: i32 = if (enabled) 1 else 0;
    _ = std.posix.system.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, @ptrCast(&val), @sizeOf(i32));
}

pub fn closeFd(fd: std.posix.fd_t) void {
    _ = std.posix.system.close(fd);
}

pub fn sleepMs(ms: u32) void {
    if (comptime builtin.os.tag == .linux) {
        var req = std.os.linux.timespec{
            .sec = @intCast(ms / 1000),
            .nsec = @intCast((ms % 1000) * 1_000_000),
        };
        _ = std.os.linux.nanosleep(&req, null);
    } else {
        std.Io.sleep(std.testing.io, .fromMilliseconds(ms), .awake) catch {};
    }
}

pub const ListenerSocket = struct {
    fd: std.posix.fd_t,
    port: u16,

    pub fn bindAndListen(ip: cidr.IpAddr, port: u16, backlog: u31) !ListenerSocket {
        const family: u32 = switch (ip) {
            .v4 => std.posix.AF.INET,
            .v6 => std.posix.AF.INET6,
        };
        const fd = try sysSocket(
            family,
            std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC,
            std.posix.IPPROTO.TCP,
        );
        errdefer closeFd(fd);

        const one: i32 = 1;
        try std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, std.mem.asBytes(&one));

        var sa = toPosixSockaddr(ip, port);
        try sysBind(fd, @ptrCast(&sa.storage), sa.len);
        try sysListen(fd, backlog);

        var actual_sa: std.posix.sockaddr.storage = std.mem.zeroes(std.posix.sockaddr.storage);
        var actual_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
        try sysGetsockname(fd, @ptrCast(&actual_sa), &actual_len);
        const peer = fromPosixSockaddr(&actual_sa) orelse return error.InvalidAddress;

        return .{ .fd = fd, .port = peer.port };
    }

    pub fn parsePortRange(spec: []const u8) ?struct { min: u16, max: u16 } {
        const trimmed = std.mem.trim(u8, spec, " \t\r\n");
        if (trimmed.len == 0) return null;
        const sep = std.mem.indexOfAny(u8, trimmed, ":-") orelse {
            const p = std.fmt.parseUnsigned(u16, trimmed, 10) catch return null;
            if (p == 0) return null;
            return .{ .min = p, .max = p };
        };
        const p1 = std.fmt.parseUnsigned(u16, std.mem.trim(u8, trimmed[0..sep], " \t"), 10) catch return null;
        const p2 = std.fmt.parseUnsigned(u16, std.mem.trim(u8, trimmed[sep + 1 ..], " \t"), 10) catch return null;
        if (p1 == 0 or p2 < p1) return null;
        return .{ .min = p1, .max = p2 };
    }

    pub fn bindInRange(ip: cidr.IpAddr, range_spec: []const u8, fallback_port: u16, backlog: u31) !ListenerSocket {
        if (parsePortRange(range_spec)) |r| {
            var p: u32 = r.min;
            while (p <= r.max) : (p += 1) {
                if (bindAndListen(ip, @intCast(p), backlog)) |sock| {
                    return sock;
                } else |_| {}
            }
            return error.AddressInUse;
        }
        return bindAndListen(ip, fallback_port, backlog);
    }

    pub fn deinit(self: *ListenerSocket) void {
        if (self.fd >= 0) {
            closeFd(self.fd);
            self.fd = -1;
        }
    }

    pub fn accept(self: *ListenerSocket) !?struct { fd: std.posix.fd_t, peer: PeerAddr } {
        var sa: std.posix.sockaddr.storage = std.mem.zeroes(std.posix.sockaddr.storage);
        var len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
        const flags: u32 = std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC;
        const cfd: std.posix.fd_t = if (comptime builtin.os.tag == .linux) blk: {
            const lrc = std.os.linux.accept4(self.fd, @ptrCast(&sa), &len, flags);
            break :blk switch (std.os.linux.errno(lrc)) {
                .SUCCESS => @intCast(lrc),
                .AGAIN => return null,
                else => |e| return std.posix.unexpectedErrno(e),
            };
        } else blk: {
            const rc = std.posix.system.accept(self.fd, @ptrCast(&sa), &len);
            break :blk switch (std.posix.errno(rc)) {
                .SUCCESS => @intCast(rc),
                .AGAIN => return null,
                else => |e| return std.posix.unexpectedErrno(e),
            };
        };
        const peer = fromPosixSockaddr(&sa) orelse {
            closeFd(cfd);
            return error.InvalidAddress;
        };
        setTcpNoDelay(cfd, true);
        return .{ .fd = cfd, .peer = peer };
    }
};

pub fn selectLocalBind(remote_ip: cidr.IpAddr, vhost4: []const u8, vhost6: []const u8) ?cidr.IpAddr {
    switch (remote_ip) {
        .v4 => {
            if (vhost4.len == 0) return null;
            const parsed = cidr.IpAddr.parse(vhost4) orelse return null;
            return switch (parsed) {
                .v4 => parsed,
                .v6 => null,
            };
        },
        .v6 => {
            if (vhost6.len == 0) return null;
            const parsed = cidr.IpAddr.parse(vhost6) orelse return null;
            return switch (parsed) {
                .v6 => parsed,
                .v4 => null,
            };
        },
    }
}

pub fn connectNonBlocking(ip: cidr.IpAddr, port: u16, local_bind: ?cidr.IpAddr) !struct { fd: std.posix.fd_t, connected: bool } {
    const family: u32 = switch (ip) {
        .v4 => std.posix.AF.INET,
        .v6 => std.posix.AF.INET6,
    };
    const fd = try sysSocket(
        family,
        std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC,
        std.posix.IPPROTO.TCP,
    );
    errdefer closeFd(fd);
    setTcpNoDelay(fd, true);

    if (local_bind) |lip| {
        const lsa = toPosixSockaddr(lip, 0);
        try sysBind(fd, @ptrCast(&lsa.storage), lsa.len);
    }

    const rsa = toPosixSockaddr(ip, port);
    while (true) {
        const rc = std.posix.system.connect(fd, @ptrCast(&rsa.storage), rsa.len);
        switch (std.posix.errno(rc)) {
            .SUCCESS => return .{ .fd = fd, .connected = true },
            .INPROGRESS, .AGAIN => return .{ .fd = fd, .connected = false },
            .INTR => continue,
            .CONNREFUSED => return error.ConnectionRefused,
            else => |e| return std.posix.unexpectedErrno(e),
        }
    }
}

pub fn checkConnectComplete(fd: std.posix.fd_t) !void {
    var err_val: i32 = 0;
    var err_len: std.posix.socklen_t = @sizeOf(i32);
    const rc = std.posix.system.getsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.ERROR, @ptrCast(&err_val), &err_len);
    if (std.posix.errno(rc) != .SUCCESS) return error.SocketError;
    if (err_val != 0) {
        return switch (@as(std.posix.E, @enumFromInt(@as(u16, @intCast(err_val))))) {
            .CONNREFUSED => error.ConnectionRefused,
            .TIMEDOUT => error.ConnectionTimedOut,
            .NETUNREACH => error.NetworkUnreachable,
            .HOSTUNREACH => error.HostUnreachable,
            else => error.ConnectionResetByPeer,
        };
    }
}

pub fn readNonBlocking(fd: std.posix.fd_t, buf: []u8) !?usize {
    const n = std.posix.read(fd, buf) catch |err| switch (err) {
        error.WouldBlock => return null,
        else => return err,
    };
    return n; // 0 indicates EOF
}

pub fn writeNonBlocking(fd: std.posix.fd_t, data: []const u8) !?usize {
    while (true) {
        const rc = std.posix.system.write(fd, data.ptr, data.len);
        switch (std.posix.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .AGAIN => return null,
            .INTR => continue,
            .PIPE => return error.BrokenPipe,
            .CONNRESET => return error.ConnectionResetByPeer,
            else => |e| return std.posix.unexpectedErrno(e),
        }
    }
}

pub fn createUdpNonBlocking(ip: cidr.IpAddr, port: u16) !struct { fd: std.posix.fd_t, port: u16 } {
    const family: u32 = switch (ip) {
        .v4 => std.posix.AF.INET,
        .v6 => std.posix.AF.INET6,
    };
    const fd = try sysSocket(
        family,
        std.posix.SOCK.DGRAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC,
        std.posix.IPPROTO.UDP,
    );
    errdefer closeFd(fd);

    const sa = toPosixSockaddr(ip, port);
    try sysBind(fd, @ptrCast(&sa.storage), sa.len);

    var actual_sa: std.posix.sockaddr.storage = std.mem.zeroes(std.posix.sockaddr.storage);
    var actual_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
    try sysGetsockname(fd, @ptrCast(&actual_sa), &actual_len);
    const peer = fromPosixSockaddr(&actual_sa) orelse return error.InvalidAddress;
    return .{ .fd = fd, .port = peer.port };
}

pub fn sendToNonBlocking(fd: std.posix.fd_t, ip: cidr.IpAddr, port: u16, data: []const u8) !?usize {
    const sa = toPosixSockaddr(ip, port);
    while (true) {
        const rc = std.posix.system.sendto(fd, data.ptr, data.len, 0, @ptrCast(&sa.storage), sa.len);
        switch (std.posix.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .AGAIN => return null,
            .INTR => continue,
            .NETUNREACH, .HOSTUNREACH, .ACCES, .PERM => return error.NetworkUnreachable,
            else => |e| return std.posix.unexpectedErrno(e),
        }
    }
}

pub fn recvFromNonBlocking(fd: std.posix.fd_t, buf: []u8) !?struct { len: usize, peer: ?PeerAddr } {
    var sa: std.posix.sockaddr.storage = std.mem.zeroes(std.posix.sockaddr.storage);
    var slen: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
    while (true) {
        const rc = std.posix.system.recvfrom(fd, buf.ptr, buf.len, 0, @ptrCast(&sa), &slen);
        switch (std.posix.errno(rc)) {
            .SUCCESS => return .{ .len = @intCast(rc), .peer = fromPosixSockaddr(&sa) },
            .AGAIN => return null,
            .INTR => continue,
            else => |e| return std.posix.unexpectedErrno(e),
        }
    }
}

/// Bounded line-framing buffer splitting on `\r\n` or `\n` (replaces `op_linebuf`).
pub const LineBuffer = struct {
    allocator: std.mem.Allocator,
    buf: std.ArrayList(u8) = .empty,
    max_line_len: usize,

    pub fn init(allocator: std.mem.Allocator, max_line_len: usize) LineBuffer {
        return .{ .allocator = allocator, .max_line_len = max_line_len };
    }

    pub fn deinit(self: *LineBuffer) void {
        self.buf.deinit(self.allocator);
    }

    pub fn push(self: *LineBuffer, bytes: []const u8) !void {
        if (self.buf.items.len + bytes.len > self.max_line_len * 4) {
            return error.LineBufferOverflow;
        }
        try self.buf.appendSlice(self.allocator, bytes);
    }

    /// Pop next complete `\n`- or `\r\n`-terminated line (caller owns returned slice).
    /// Returns `null` if no newline yet; returns `error.LineTooLong` if a single line
    /// exceeds `max_line_len`.
    pub fn nextLine(self: *LineBuffer) !?[]u8 {
        if (std.mem.indexOfScalar(u8, self.buf.items, '\n')) |nl| {
            if (nl > self.max_line_len) return error.LineTooLong;
            var end = nl;
            if (end > 0 and self.buf.items[end - 1] == '\r') end -= 1;
            const line = try self.allocator.dupe(u8, self.buf.items[0..end]);
            const remain = self.buf.items.len - (nl + 1);
            if (remain > 0) {
                std.mem.copyForwards(u8, self.buf.items[0..remain], self.buf.items[nl + 1 ..]);
            }
            self.buf.shrinkRetainingCapacity(remain);
            return line;
        }
        if (self.buf.items.len > self.max_line_len) return error.LineTooLong;
        return null;
    }
};

/// Bounded non-blocking output queue with partial-write consumption.
pub const WriteQueue = struct {
    allocator: std.mem.Allocator,
    buf: std.ArrayList(u8) = .empty,
    max_bytes: usize,

    pub fn init(allocator: std.mem.Allocator, max_bytes: usize) WriteQueue {
        return .{ .allocator = allocator, .max_bytes = max_bytes };
    }

    pub fn deinit(self: *WriteQueue) void {
        self.buf.deinit(self.allocator);
    }

    pub fn isEmpty(self: *const WriteQueue) bool {
        return self.buf.items.len == 0;
    }

    pub fn pendingLen(self: *const WriteQueue) usize {
        return self.buf.items.len;
    }

    pub fn enqueue(self: *WriteQueue, data: []const u8) !void {
        if (self.buf.items.len + data.len > self.max_bytes) return error.WriteQueueFull;
        try self.buf.appendSlice(self.allocator, data);
    }

    pub fn flush(self: *WriteQueue, fd: std.posix.fd_t) !usize {
        var total: usize = 0;
        while (self.buf.items.len > 0) {
            const wrote = (try writeNonBlocking(fd, self.buf.items)) orelse break;
            if (wrote == 0) break;
            total += wrote;
            const rem = self.buf.items.len - wrote;
            if (rem > 0) {
                std.mem.copyForwards(u8, self.buf.items[0..rem], self.buf.items[wrote..]);
            }
            self.buf.shrinkRetainingCapacity(rem);
        }
        return total;
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "Loopback non-blocking TCP listen, connect, accept, and LineBuffer/WriteQueue" {
    const a = std.testing.allocator;
    var listener = try ListenerSocket.bindAndListen(cidr.IpAddr.parse("127.0.0.1").?, 0, 8);
    defer listener.deinit();

    const conn = try connectNonBlocking(cidr.IpAddr.parse("127.0.0.1").?, listener.port, null);
    defer closeFd(conn.fd);

    var accepted_fd: std.posix.fd_t = -1;
    for (0..50) |_| {
        if (try listener.accept()) |acc| {
            accepted_fd = acc.fd;
            break;
        }
        sleepMs(1);
    }
    try std.testing.expect(accepted_fd >= 0);
    defer closeFd(accepted_fd);
    try checkConnectComplete(conn.fd);

    var wq = WriteQueue.init(a, 4096);
    defer wq.deinit();
    try wq.enqueue("PING :123\r\nPRIVMSG #test :hi\n");
    _ = try wq.flush(conn.fd);
    try std.testing.expect(wq.isEmpty());

    var lb = LineBuffer.init(a, 512);
    defer lb.deinit();
    var rbuf: [128]u8 = undefined;
    for (0..50) |_| {
        if (try readNonBlocking(accepted_fd, &rbuf)) |n| {
            try lb.push(rbuf[0..n]);
            if (lb.buf.items.len >= 29) break;
        }
        sleepMs(1);
    }

    const l1 = (try lb.nextLine()).?;
    defer a.free(l1);
    try std.testing.expectEqualStrings("PING :123", l1);

    const l2 = (try lb.nextLine()).?;
    defer a.free(l2);
    try std.testing.expectEqualStrings("PRIVMSG #test :hi", l2);
    try std.testing.expect((try lb.nextLine()) == null);
}

test "LineBuffer max line length and TrafficStats" {
    var lb = LineBuffer.init(std.testing.allocator, 8);
    defer lb.deinit();
    try lb.push("123456789\n");
    try std.testing.expectError(error.LineTooLong, lb.nextLine());

    var ts = TrafficStats{};
    ts.recordIn(.irc, 100);
    ts.recordOut(.botnet, 50);
    try std.testing.expectEqual(@as(u64, 100), ts.irc.in_today);
    try std.testing.expectEqual(@as(u64, 50), ts.botnet.out_total);
    ts.resetDaily();
    try std.testing.expectEqual(@as(u64, 0), ts.irc.in_today);
    try std.testing.expectEqual(@as(u64, 100), ts.irc.in_total);
}

test "ListenerSocket parsePortRange and bindInRange" {
    const r1 = ListenerSocket.parsePortRange("41000-41010").?;
    try std.testing.expectEqual(@as(u16, 41000), r1.min);
    try std.testing.expectEqual(@as(u16, 41010), r1.max);
    const r2 = ListenerSocket.parsePortRange("41020:41030").?;
    try std.testing.expectEqual(@as(u16, 41020), r2.min);
    try std.testing.expectEqual(@as(u16, 41030), r2.max);
    try std.testing.expect(ListenerSocket.parsePortRange("bad") == null);

    var sock = try ListenerSocket.bindInRange(cidr.IpAddr.parse("127.0.0.1").?, "41100-41120", 0, 4);
    defer sock.deinit();
    try std.testing.expect(sock.port >= 41100 and sock.port <= 41120);
}

test "selectLocalBind chooses matching IPv4/IPv6 vhost and rejects wrong-family bindings" {
    const v4_dst = cidr.IpAddr.parse("93.184.216.34").?;
    const v6_dst = cidr.IpAddr.parse("2001:db8::1").?;

    // Dual-stack both set
    const b4 = selectLocalBind(v4_dst, "192.0.2.10", "2001:db8::10").?;
    try std.testing.expect(b4 == .v4);
    try std.testing.expectEqual([4]u8{ 192, 0, 2, 10 }, b4.v4);

    const b6 = selectLocalBind(v6_dst, "192.0.2.10", "2001:db8::10").?;
    try std.testing.expect(b6 == .v6);
    try std.testing.expectEqual(@as(u8, 0x20), b6.v6[0]);

    // Wrong-family only or empty returns null cleanly
    try std.testing.expect(selectLocalBind(v6_dst, "192.0.2.10", "") == null);
    try std.testing.expect(selectLocalBind(v4_dst, "", "2001:db8::10") == null);
    try std.testing.expect(selectLocalBind(v4_dst, "2001:db8::10", "2001:db8::10") == null);
    try std.testing.expect(selectLocalBind(v6_dst, "192.0.2.10", "192.0.2.10") == null);
}

pub const ProxyKind = enum {
    socks5,
    socks4,
    telnet_passthru,
};

pub const ProxySpec = struct {
    kind: ProxyKind,
    host: []const u8,
    port: u16,
};

pub fn parseFirewallSpec(raw_in: []const u8) ?ProxySpec {
    var s = std.mem.trim(u8, raw_in, " \t\r\n");
    if (s.len == 0) return null;

    var kind: ProxyKind = .socks5;
    var def_port: u16 = 1080;
    if (s[0] == '!') {
        kind = .telnet_passthru;
        def_port = 23;
        s = std.mem.trimStart(u8, s[1..], " \t");
    } else if (std.ascii.startsWithIgnoreCase(s, "socks5://")) {
        kind = .socks5;
        def_port = 1080;
        s = s[9..];
    } else if (std.ascii.startsWithIgnoreCase(s, "socks4a://")) {
        kind = .socks4;
        def_port = 1080;
        s = s[10..];
    } else if (std.ascii.startsWithIgnoreCase(s, "socks4://")) {
        kind = .socks4;
        def_port = 1080;
        s = s[9..];
    }
    if (s.len == 0) return null;

    if (s[0] == '[') {
        const end_b = std.mem.indexOfScalar(u8, s, ']') orelse return null;
        const host = s[1..end_b];
        if (host.len == 0) return null;
        var port = def_port;
        if (end_b + 1 < s.len and s[end_b + 1] == ':') {
            port = std.fmt.parseUnsigned(u16, s[end_b + 2 ..], 10) catch return null;
        }
        return .{ .kind = kind, .host = host, .port = port };
    }
    if (std.mem.lastIndexOfScalar(u8, s, ':')) |col| {
        if (std.mem.indexOfScalar(u8, s[0..col], ':') == null) {
            const host = s[0..col];
            const port = std.fmt.parseUnsigned(u16, s[col + 1 ..], 10) catch return null;
            if (host.len == 0 or port == 0) return null;
            return .{ .kind = kind, .host = host, .port = port };
        }
    }
    return .{ .kind = kind, .host = s, .port = def_port };
}

fn writeAllWithTimeout(fd: std.posix.fd_t, data: []const u8, deadline_ms: i64) !void {
    var off: usize = 0;
    while (off < data.len) {
        if (try writeNonBlocking(fd, data[off..])) |n| {
            off += n;
            continue;
        }
        const rem = deadline_ms - platform.monotonicMillis();
        if (rem <= 0) return error.ConnectionTimedOut;
        var pfd = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.OUT, .revents = 0 }};
        const rc = try std.posix.poll(&pfd, @intCast(@min(rem, 100)));
        if (rc > 0 and (pfd[0].revents & (std.posix.POLL.ERR | std.posix.POLL.HUP)) != 0) {
            return error.ProxyFailed;
        }
    }
}

fn readExactWithTimeout(fd: std.posix.fd_t, buf: []u8, deadline_ms: i64) !void {
    var off: usize = 0;
    while (off < buf.len) {
        if (try readNonBlocking(fd, buf[off..])) |n| {
            if (n == 0) return error.ProxyClosed;
            off += n;
            continue;
        }
        const rem = deadline_ms - platform.monotonicMillis();
        if (rem <= 0) return error.ConnectionTimedOut;
        var pfd = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
        const rc = try std.posix.poll(&pfd, @intCast(@min(rem, 100)));
        if (rc > 0 and (pfd[0].revents & std.posix.POLL.ERR) != 0) {
            return error.ProxyFailed;
        }
    }
}

/// Complete an outbound SOCKS5 (RFC 1928), SOCKS4/4a, or Sun telnet-passthru proxy
/// CONNECT negotiation on an already-connected socket `fd`.
pub fn negotiateProxySync(
    fd: std.posix.fd_t,
    kind: ProxyKind,
    dest_host: []const u8,
    dest_ip: ?cidr.IpAddr,
    dest_port: u16,
    timeout_ms: i64,
) !void {
    const deadline_ms = platform.monotonicMillis() + @max(timeout_ms, 500);
    const parsed_ip = dest_ip orelse cidr.IpAddr.parse(dest_host);

    switch (kind) {
        .telnet_passthru => {
            var buf: [384]u8 = undefined;
            const msg = try std.fmt.bufPrint(&buf, "{s} {d}\r\n", .{ dest_host, dest_port });
            try writeAllWithTimeout(fd, msg, deadline_ms);
        },
        .socks4 => {
            var req: [300]u8 = undefined;
            req[0] = 0x04;
            req[1] = 0x01; // CONNECT
            std.mem.writeInt(u16, req[2..4], dest_port, .big);
            var len: usize = 8;
            if (parsed_ip) |ip| {
                switch (ip) {
                    .v4 => |b| {
                        @memcpy(req[4..8], &b);
                        req[8] = 0; // empty userid
                        len = 9;
                    },
                    .v6 => return error.ProxyAddressUnsupported,
                }
            } else {
                // SOCKS4a: 0.0.0.1 + empty user + hostname\0
                req[4] = 0;
                req[5] = 0;
                req[6] = 0;
                req[7] = 1;
                req[8] = 0;
                if (dest_host.len == 0 or dest_host.len > 255) return error.NameTooLong;
                @memcpy(req[9 .. 9 + dest_host.len], dest_host);
                req[9 + dest_host.len] = 0;
                len = 10 + dest_host.len;
            }
            try writeAllWithTimeout(fd, req[0..len], deadline_ms);
            var resp: [8]u8 = undefined;
            try readExactWithTimeout(fd, &resp, deadline_ms);
            if (resp[0] != 0x00 or resp[1] != 0x5A) return error.ProxyRejected;
        },
        .socks5 => {
            // Greeting: VER=5, NMETHODS=1, NO AUTH(0)
            try writeAllWithTimeout(fd, &.{ 0x05, 0x01, 0x00 }, deadline_ms);
            var auth_rep: [2]u8 = undefined;
            try readExactWithTimeout(fd, &auth_rep, deadline_ms);
            if (auth_rep[0] != 0x05 or auth_rep[1] != 0x00) return error.ProxyAuthFailed;

            var req: [300]u8 = undefined;
            req[0] = 0x05;
            req[1] = 0x01; // CONNECT
            req[2] = 0x00; // RSV
            var off: usize = 4;
            if (parsed_ip) |ip| {
                switch (ip) {
                    .v4 => |b| {
                        req[3] = 0x01;
                        @memcpy(req[4..8], &b);
                        off = 8;
                    },
                    .v6 => |b| {
                        req[3] = 0x04;
                        @memcpy(req[4..20], &b);
                        off = 20;
                    },
                }
            } else {
                if (dest_host.len == 0 or dest_host.len > 255) return error.NameTooLong;
                req[3] = 0x03;
                req[4] = @intCast(dest_host.len);
                @memcpy(req[5 .. 5 + dest_host.len], dest_host);
                off = 5 + dest_host.len;
            }
            std.mem.writeInt(u16, req[off..][0..2], dest_port, .big);
            try writeAllWithTimeout(fd, req[0 .. off + 2], deadline_ms);

            var hdr: [4]u8 = undefined;
            try readExactWithTimeout(fd, &hdr, deadline_ms);
            if (hdr[0] != 0x05 or hdr[1] != 0x00) return error.ProxyRejected;
            const addr_tail: usize = switch (hdr[3]) {
                0x01 => 4 + 2,
                0x04 => 16 + 2,
                0x03 => blk: {
                    var lbuf: [1]u8 = undefined;
                    try readExactWithTimeout(fd, &lbuf, deadline_ms);
                    break :blk @as(usize, lbuf[0]) + 2;
                },
                else => return error.ProxyProtocolError,
            };
            var drain: [260]u8 = undefined;
            try readExactWithTimeout(fd, drain[0..addr_tail], deadline_ms);
        },
    }
}

test "parseFirewallSpec and negotiateProxySync over loopback SOCKS5, SOCKS4a, and telnet passthru" {
    const p5 = parseFirewallSpec("socks5://proxy.example:1080").?;
    try std.testing.expectEqual(ProxyKind.socks5, p5.kind);
    try std.testing.expectEqualStrings("proxy.example", p5.host);
    try std.testing.expectEqual(@as(u16, 1080), p5.port);

    const p4 = parseFirewallSpec("socks4a://127.0.0.1:9050").?;
    try std.testing.expectEqual(ProxyKind.socks4, p4.kind);
    try std.testing.expectEqual(@as(u16, 9050), p4.port);

    const pt = parseFirewallSpec("!sun-barr.ebay:3666").?;
    try std.testing.expectEqual(ProxyKind.telnet_passthru, pt.kind);
    try std.testing.expectEqualStrings("sun-barr.ebay", pt.host);
    try std.testing.expectEqual(@as(u16, 3666), pt.port);

    // 1. Live SOCKS5 loopback handshake
    {
        var l = try ListenerSocket.bindAndListen(cidr.IpAddr.parse("127.0.0.1").?, 0, 4);
        defer l.deinit();
        const conn = try connectNonBlocking(cidr.IpAddr.parse("127.0.0.1").?, l.port, null);
        defer closeFd(conn.fd);

        const Server5 = struct {
            fn run(listener: *ListenerSocket) void {
                var acc_fd: std.posix.fd_t = -1;
                for (0..50) |_| {
                    if (listener.accept() catch null) |acc| {
                        acc_fd = acc.fd;
                        break;
                    }
                    sleepMs(1);
                }
                if (acc_fd < 0) return;
                defer closeFd(acc_fd);
                var g: [3]u8 = undefined;
                readExactWithTimeout(acc_fd, &g, platform.monotonicMillis() + 2000) catch return;
                writeAllWithTimeout(acc_fd, &.{ 0x05, 0x00 }, platform.monotonicMillis() + 2000) catch return;
                var req: [64]u8 = undefined;
                var got: usize = 0;
                for (0..50) |_| {
                    if (readNonBlocking(acc_fd, req[got..]) catch null) |n| {
                        got += n;
                        if (got >= 15) break;
                    }
                    sleepMs(1);
                }
                if (got >= 7 and req[0] == 0x05 and req[3] == 0x03) {
                    writeAllWithTimeout(acc_fd, &.{ 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1A, 0x0B }, platform.monotonicMillis() + 2000) catch {};
                }
            }
        };
        const th = try std.Thread.spawn(.{}, Server5.run, .{&l});
        defer th.join();
        try negotiateProxySync(conn.fd, .socks5, "irc.libera.chat", null, 6697, 2000);
    }

    // 2. Live SOCKS4a loopback handshake
    {
        var l = try ListenerSocket.bindAndListen(cidr.IpAddr.parse("127.0.0.1").?, 0, 4);
        defer l.deinit();
        const conn = try connectNonBlocking(cidr.IpAddr.parse("127.0.0.1").?, l.port, null);
        defer closeFd(conn.fd);

        const Server4 = struct {
            fn run(listener: *ListenerSocket) void {
                var acc_fd: std.posix.fd_t = -1;
                for (0..50) |_| {
                    if (listener.accept() catch null) |acc| {
                        acc_fd = acc.fd;
                        break;
                    }
                    sleepMs(1);
                }
                if (acc_fd < 0) return;
                defer closeFd(acc_fd);
                var req: [64]u8 = undefined;
                for (0..50) |_| {
                    if (readNonBlocking(acc_fd, &req) catch null) |n| {
                        if (n >= 10 and req[0] == 0x04 and req[1] == 0x01) {
                            writeAllWithTimeout(acc_fd, &.{ 0x00, 0x5A, 0x1A, 0x0B, 127, 0, 0, 1 }, platform.monotonicMillis() + 2000) catch {};
                            break;
                        }
                    }
                    sleepMs(1);
                }
            }
        };
        const th = try std.Thread.spawn(.{}, Server4.run, .{&l});
        defer th.join();
        try negotiateProxySync(conn.fd, .socks4, "irc.libera.chat", null, 6667, 2000);
    }
}
