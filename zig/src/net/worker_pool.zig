// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Pure-Zig Multithreaded Worker Pool for Zigdrop.
//! Offloads blocking DNS resolution, atomic state writes, and background I/O
//! from the single-threaded reactor, waking `Reactor.poll()` immediately on
//! completion via eventfd/self-pipe so all state mutations run safely on the
//! main reactor thread.

const std = @import("std");
const builtin = @import("builtin");
const cidr = @import("../core/cidr.zig");
const platform = @import("../substrate/platform.zig");
const socket = @import("socket.zig");
const reactor_mod = @import("reactor.zig");
const dns = @import("dns.zig");

pub const JobFn = *const fn (*anyopaque) void;
pub const CompletionFn = *const fn (*anyopaque) void;
pub const DnsResolveCallback = *const fn (ctx: ?*anyopaque, req_id: u64, host: []const u8, addr: ?cidr.IpAddr) void;

pub const Job = struct {
    run_fn: JobFn,
    ctx: *anyopaque,
};

pub const Completion = struct {
    deliver_fn: CompletionFn,
    ctx: *anyopaque,
};

fn lockSpin(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.Thread.yield() catch {};
}

fn futexWait(seq: *std.atomic.Value(u32), expected: u32) void {
    if (comptime builtin.os.tag == .linux) {
        _ = std.os.linux.futex_4arg(
            &seq.raw,
            .{ .cmd = .WAIT, .private = true },
            expected,
            null,
        );
    } else {
        socket.sleepMs(1);
    }
}

fn futexWakeAll(seq: *std.atomic.Value(u32)) void {
    if (comptime builtin.os.tag == .linux) {
        _ = std.os.linux.futex_3arg(
            &seq.raw,
            .{ .cmd = .WAKE, .private = true },
            std.math.maxInt(i32),
        );
    }
}

/// Mutex-serialized allocator adapter so worker threads can safely use any backing
/// `std.mem.Allocator` (including single-threaded or testing allocators).
pub const MutexAllocator = struct {
    backing: std.mem.Allocator,
    mutex: std.atomic.Mutex = .unlocked,

    pub fn allocator(self: *MutexAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = alloc,
        .resize = resize,
        .remap = remap,
        .free = free,
    };

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *MutexAllocator = @ptrCast(@alignCast(ctx));
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        return self.backing.rawAlloc(len, alignment, ret_addr);
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *MutexAllocator = @ptrCast(@alignCast(ctx));
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        return self.backing.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *MutexAllocator = @ptrCast(@alignCast(ctx));
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        return self.backing.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *MutexAllocator = @ptrCast(@alignCast(ctx));
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        self.backing.rawFree(memory, alignment, ret_addr);
    }
};

pub const WorkerPool = struct {
    backing_allocator: std.mem.Allocator,
    mutex_alloc: MutexAllocator,
    wake_reactor: ?*reactor_mod.Reactor = null,

    threads: []std.Thread = &.{},
    queue_mutex: std.atomic.Mutex = .unlocked,
    jobs: std.ArrayList(Job) = .empty,
    completions_mutex: std.atomic.Mutex = .unlocked,
    completions: std.ArrayList(Completion) = .empty,

    dns_mutex: std.atomic.Mutex = .unlocked,
    dns_cache: dns.DnsCache,

    wake_seq: std.atomic.Value(u32) = .init(0),
    in_flight: std.atomic.Value(usize) = .init(0),
    shutdown: std.atomic.Value(bool) = .init(false),
    completed_jobs: std.atomic.Value(u64) = .init(0),

    pub fn init(allocator: std.mem.Allocator, requested_threads: u16, wake_reactor: ?*reactor_mod.Reactor) !*WorkerPool {
        const self = try allocator.create(WorkerPool);
        errdefer allocator.destroy(self);

        self.* = .{
            .backing_allocator = allocator,
            .mutex_alloc = .{ .backing = allocator },
            .wake_reactor = wake_reactor,
            .dns_cache = undefined,
        };
        self.dns_cache = dns.DnsCache.init(self.mutex_alloc.allocator(), 1024);
        errdefer self.dns_cache.deinit();

        const n_threads: usize = if (requested_threads > 0)
            @min(@as(usize, requested_threads), 64)
        else
            std.math.clamp(std.Thread.getCpuCount() catch 2, 2, 8);

        self.threads = try allocator.alloc(std.Thread, n_threads);
        errdefer allocator.free(self.threads);

        var spawned: usize = 0;
        errdefer {
            self.shutdown.store(true, .release);
            _ = self.wake_seq.fetchAdd(1, .release);
            futexWakeAll(&self.wake_seq);
            for (self.threads[0..spawned]) |th| th.join();
        }
        for (0..n_threads) |i| {
            self.threads[i] = try std.Thread.spawn(.{}, workerLoop, .{self});
            spawned += 1;
        }
        return self;
    }

    pub fn deinit(self: *WorkerPool) void {
        self.shutdown.store(true, .release);
        _ = self.wake_seq.fetchAdd(1, .release);
        futexWakeAll(&self.wake_seq);
        for (self.threads) |th| th.join();

        _ = self.drainCompletions();

        const ts_alloc = self.mutex_alloc.allocator();
        self.jobs.deinit(ts_alloc);
        self.completions.deinit(ts_alloc);
        self.dns_cache.deinit();
        self.backing_allocator.free(self.threads);
        self.backing_allocator.destroy(self);
    }

    pub fn workerCount(self: *const WorkerPool) usize {
        return self.threads.len;
    }

    pub fn threadSafeAllocator(self: *WorkerPool) std.mem.Allocator {
        return self.mutex_alloc.allocator();
    }

    fn workerLoop(self: *WorkerPool) void {
        const ts_alloc = self.mutex_alloc.allocator();
        while (true) {
            var job_opt: ?Job = null;
            var idle_seq: u32 = 0;
            {
                lockSpin(&self.queue_mutex);
                defer self.queue_mutex.unlock();
                if (self.jobs.items.len > 0) {
                    job_opt = self.jobs.orderedRemove(0);
                    _ = self.in_flight.fetchAdd(1, .acq_rel);
                } else {
                    idle_seq = self.wake_seq.load(.acquire);
                }
            }
            if (job_opt) |job| {
                job.run_fn(job.ctx);
                _ = self.completed_jobs.fetchAdd(1, .acq_rel);
                _ = self.in_flight.fetchSub(1, .acq_rel);
                continue;
            }
            if (self.shutdown.load(.acquire)) break;
            futexWait(&self.wake_seq, idle_seq);
        }
        _ = ts_alloc;
    }

    pub fn submit(self: *WorkerPool, run_fn: JobFn, ctx: *anyopaque) !void {
        const ts_alloc = self.mutex_alloc.allocator();
        {
            lockSpin(&self.queue_mutex);
            defer self.queue_mutex.unlock();
            try self.jobs.append(ts_alloc, .{ .run_fn = run_fn, .ctx = ctx });
        }
        _ = self.wake_seq.fetchAdd(1, .release);
        futexWakeAll(&self.wake_seq);
    }

    pub fn postCompletion(self: *WorkerPool, deliver_fn: CompletionFn, ctx: *anyopaque) void {
        const ts_alloc = self.mutex_alloc.allocator();
        {
            lockSpin(&self.completions_mutex);
            defer self.completions_mutex.unlock();
            self.completions.append(ts_alloc, .{ .deliver_fn = deliver_fn, .ctx = ctx }) catch return;
        }
        if (self.wake_reactor) |r| r.wake();
    }

    pub fn drainCompletions(self: *WorkerPool) usize {
        var batch: [128]Completion = undefined;
        var total: usize = 0;
        while (true) {
            var count: usize = 0;
            {
                lockSpin(&self.completions_mutex);
                defer self.completions_mutex.unlock();
                if (self.completions.items.len == 0) break;
                count = @min(self.completions.items.len, batch.len);
                @memcpy(batch[0..count], self.completions.items[0..count]);
                const rem = self.completions.items.len - count;
                if (rem > 0) {
                    std.mem.copyForwards(Completion, self.completions.items[0..rem], self.completions.items[count..]);
                }
                self.completions.shrinkRetainingCapacity(rem);
            }
            for (batch[0..count]) |comp| {
                comp.deliver_fn(comp.ctx);
                total += 1;
            }
        }
        return total;
    }

    pub fn waitIdle(self: *WorkerPool) void {
        var spins: usize = 0;
        while (spins < 5000) : (spins += 1) {
            const pending_jobs = blk: {
                lockSpin(&self.queue_mutex);
                defer self.queue_mutex.unlock();
                break :blk self.jobs.items.len;
            };
            if (pending_jobs == 0 and self.in_flight.load(.acquire) == 0) break;
            socket.sleepMs(1);
        }
        _ = self.drainCompletions();
    }

    pub fn lookupCachedOrLiteral(self: *WorkerPool, host: []const u8) ?cidr.IpAddr {
        if (cidr.IpAddr.parse(host)) |lit| return lit;
        const now_ms = platform.monotonicMillis();
        lockSpin(&self.dns_mutex);
        defer self.dns_mutex.unlock();
        if (self.dns_cache.get(host, now_ms)) |addrs| {
            if (addrs.len > 0) return addrs[0];
        }
        return null;
    }

    const DnsJob = struct {
        pool: *WorkerPool,
        host: []u8,
        prefer_ipv6: bool,
        req_id: u64,
        ns_override: ?cidr.IpAddr = null,
        ns_port: u16 = 53,
        cb: DnsResolveCallback,
        cb_ctx: ?*anyopaque,
        result: ?cidr.IpAddr = null,

        fn run(raw: *anyopaque) void {
            const j: *DnsJob = @ptrCast(@alignCast(raw));
            const alloc = j.pool.threadSafeAllocator();
            if (dns.resolveHostSyncWithTimeout(alloc, j.host, j.prefer_ipv6, j.ns_override, j.ns_port, 3000)) |ip| {
                j.result = ip;
                const one = [_]cidr.IpAddr{ip};
                const now_ms = platform.monotonicMillis();
                lockSpin(&j.pool.dns_mutex);
                j.pool.dns_cache.put(j.host, &one, 300, now_ms) catch {};
                j.pool.dns_mutex.unlock();
            } else |_| {
                j.result = null;
            }
            j.pool.postCompletion(deliver, j);
        }

        fn deliver(raw: *anyopaque) void {
            const j: *DnsJob = @ptrCast(@alignCast(raw));
            const alloc = j.pool.threadSafeAllocator();
            defer {
                alloc.free(j.host);
                alloc.destroy(j);
            }
            j.cb(j.cb_ctx, j.req_id, j.host, j.result);
        }
    };

    /// Resolve `host` off the main thread when not already an IP literal or cached.
    /// Returns `true` if resolved synchronously from literal/cache (`cb` already invoked),
    /// or `false` if dispatched to the background worker pool (`cb` will fire on main thread).
    pub fn resolveHostAsync(
        self: *WorkerPool,
        host: []const u8,
        prefer_ipv6: bool,
        req_id: u64,
        cb: DnsResolveCallback,
        cb_ctx: ?*anyopaque,
    ) !bool {
        return self.resolveHostAsyncWithNs(host, prefer_ipv6, null, 53, req_id, cb, cb_ctx);
    }

    pub fn resolveHostAsyncWithNs(
        self: *WorkerPool,
        host: []const u8,
        prefer_ipv6: bool,
        ns_override: ?cidr.IpAddr,
        ns_port: u16,
        req_id: u64,
        cb: DnsResolveCallback,
        cb_ctx: ?*anyopaque,
    ) !bool {
        if (self.lookupCachedOrLiteral(host)) |hit| {
            cb(cb_ctx, req_id, host, hit);
            return true;
        }
        const alloc = self.threadSafeAllocator();
        const job = try alloc.create(DnsJob);
        errdefer alloc.destroy(job);
        job.* = .{
            .pool = self,
            .host = try alloc.dupe(u8, host),
            .prefer_ipv6 = prefer_ipv6,
            .req_id = req_id,
            .ns_override = ns_override,
            .ns_port = ns_port,
            .cb = cb,
            .cb_ctx = cb_ctx,
        };
        errdefer alloc.free(job.host);
        try self.submit(DnsJob.run, job);
        return false;
    }

    const AtomicWriteJob = struct {
        pool: *WorkerPool,
        path: []u8,
        data: []u8,
        mode: std.posix.mode_t,

        fn writeAll(fd: std.posix.fd_t, data: []const u8) !void {
            var off: usize = 0;
            while (off < data.len) {
                const rc = std.posix.system.write(fd, data[off..].ptr, data.len - off);
                switch (std.posix.errno(rc)) {
                    .SUCCESS => {
                        const n: usize = @intCast(rc);
                        if (n == 0) return error.Unexpected;
                        off += n;
                    },
                    .INTR => continue,
                    else => return error.WriteFailed,
                }
            }
        }

        fn run(raw: *anyopaque) void {
            const j: *AtomicWriteJob = @ptrCast(@alignCast(raw));
            const alloc = j.pool.threadSafeAllocator();
            defer {
                alloc.free(j.path);
                alloc.free(j.data);
                alloc.destroy(j);
            }
            const tmp_path = std.fmt.allocPrint(alloc, "{s}.tmp", .{j.path}) catch return;
            defer alloc.free(tmp_path);

            const fd = std.posix.openat(
                std.posix.AT.FDCWD,
                tmp_path,
                .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true },
                j.mode,
            ) catch return;
            writeAll(fd, j.data) catch {
                _ = std.posix.system.close(fd);
                return;
            };
            _ = std.posix.system.fsync(fd);
            _ = std.posix.system.close(fd);

            const old_z = alloc.allocSentinel(u8, tmp_path.len, 0) catch return;
            defer alloc.free(old_z);
            @memcpy(old_z, tmp_path);
            const new_z = alloc.allocSentinel(u8, j.path.len, 0) catch return;
            defer alloc.free(new_z);
            @memcpy(new_z, j.path);
            _ = std.posix.system.renameat(std.posix.AT.FDCWD, old_z.ptr, std.posix.AT.FDCWD, new_z.ptr);
        }
    };

    /// Schedule a crash-safe temp+fsync+rename write off the main reactor thread.
    pub fn submitAtomicWrite(self: *WorkerPool, path: []const u8, data: []const u8, mode: std.posix.mode_t) !void {
        const alloc = self.threadSafeAllocator();
        const job = try alloc.create(AtomicWriteJob);
        errdefer alloc.destroy(job);
        job.* = .{
            .pool = self,
            .path = try alloc.dupe(u8, path),
            .data = try alloc.dupe(u8, data),
            .mode = mode,
        };
        errdefer {
            alloc.free(job.path);
            alloc.free(job.data);
        }
        try self.submit(AtomicWriteJob.run, job);
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "WorkerPool concurrent job fan-out wakes Reactor and drains completions" {
    const a = std.testing.allocator;
    var reactor = try reactor_mod.Reactor.initWithBackend(a, 16, .poll);
    defer reactor.deinit();

    const pool = try WorkerPool.init(a, 4, &reactor);
    defer pool.deinit();
    try std.testing.expectEqual(@as(usize, 4), pool.workerCount());

    const TaskCtx = struct {
        pool: *WorkerPool,
        input: u32,
        worker_done: bool = false,
        delivered_sum: *std.atomic.Value(u64),

        fn run(raw: *anyopaque) void {
            const c: *@This() = @ptrCast(@alignCast(raw));
            c.worker_done = true;
            c.pool.postCompletion(deliver, c);
        }

        fn deliver(raw: *anyopaque) void {
            const c: *@This() = @ptrCast(@alignCast(raw));
            if (c.worker_done) _ = c.delivered_sum.fetchAdd(c.input, .acq_rel);
        }
    };

    var sum = std.atomic.Value(u64).init(0);
    var tasks: [32]TaskCtx = undefined;
    for (&tasks, 0..) |*t, i| {
        t.* = .{ .pool = pool, .input = @intCast(i + 1), .delivered_sum = &sum };
        try pool.submit(TaskCtx.run, t);
    }

    var evs: [8]reactor_mod.Event = undefined;
    var drained: usize = 0;
    for (0..200) |_| {
        _ = try reactor.poll(&evs, 5);
        drained += pool.drainCompletions();
        if (drained == 32) break;
        socket.sleepMs(1);
    }
    try std.testing.expectEqual(@as(usize, 32), drained);
    try std.testing.expectEqual(@as(u64, 528), sum.load(.acquire));
}

test "WorkerPool resolveHostAsync fast-path literal, worker UDP DNS resolution, and cache hit" {
    const a = std.testing.allocator;
    var reactor = try reactor_mod.Reactor.initWithBackend(a, 16, .poll);
    defer reactor.deinit();

    const pool = try WorkerPool.init(a, 2, &reactor);
    defer pool.deinit();

    const CbCtx = struct {
        count: usize = 0,
        last_req_id: u64 = 0,
        last_ip: ?cidr.IpAddr = null,

        fn onResolved(raw: ?*anyopaque, req_id: u64, _: []const u8, addr: ?cidr.IpAddr) void {
            const c: *@This() = @ptrCast(@alignCast(raw.?));
            c.count += 1;
            c.last_req_id = req_id;
            c.last_ip = addr;
        }
    };

    // 1. Literal fast path resolves inline without queuing.
    var cb = CbCtx{};
    const lit_immediate = try pool.resolveHostAsync("127.0.0.1", false, 1, CbCtx.onResolved, &cb);
    try std.testing.expect(lit_immediate);
    try std.testing.expectEqual(@as(usize, 1), cb.count);
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &cb.last_ip.?.v4);

    // 2. Worker thread resolves domain against local UDP mock DNS server.
    const mock_srv = try socket.createUdpNonBlocking(cidr.IpAddr.parse("127.0.0.1").?, 0);
    defer socket.closeFd(mock_srv.fd);

    const Responder = struct {
        fn run(fd: std.posix.fd_t) void {
            var rbuf: [512]u8 = undefined;
            for (0..200) |_| {
                if (socket.recvFromNonBlocking(fd, &rbuf) catch null) |pkt| {
                    if (pkt.len >= 12) {
                        var resp: [64]u8 = @splat(0);
                        resp[0] = rbuf[0];
                        resp[1] = rbuf[1];
                        resp[2] = 0x81;
                        resp[3] = 0x80;
                        resp[5] = 1; // qd=1
                        resp[7] = 1; // an=1
                        var off: usize = 12;
                        while (off < pkt.len and off < resp.len - 20) {
                            const b = rbuf[off];
                            resp[off] = b;
                            off += 1;
                            if (b == 0) break;
                        }
                        if (off + 4 <= pkt.len) {
                            @memcpy(resp[off .. off + 4], rbuf[off .. off + 4]);
                            off += 4;
                        }
                        // Pointer answer A 10.42.0.9 TTL=60
                        resp[off] = 0xc0;
                        resp[off + 1] = 12;
                        resp[off + 2] = 0;
                        resp[off + 3] = 1;
                        resp[off + 4] = 0;
                        resp[off + 5] = 1;
                        resp[off + 6] = 0;
                        resp[off + 7] = 0;
                        resp[off + 8] = 0;
                        resp[off + 9] = 60;
                        resp[off + 10] = 0;
                        resp[off + 11] = 4;
                        resp[off + 12] = 10;
                        resp[off + 13] = 42;
                        resp[off + 14] = 0;
                        resp[off + 15] = 9;
                        if (pkt.peer) |peer| {
                            _ = socket.sendToNonBlocking(fd, peer.ip, peer.port, resp[0 .. off + 16]) catch {};
                        }
                        break;
                    }
                }
                socket.sleepMs(2);
            }
        }
    };
    const th = try std.Thread.spawn(.{}, Responder.run, .{mock_srv.fd});
    defer th.join();

    const async_immediate = try pool.resolveHostAsyncWithNs(
        "async.worker.test",
        false,
        cidr.IpAddr.parse("127.0.0.1").?,
        mock_srv.port,
        2,
        CbCtx.onResolved,
        &cb,
    );
    try std.testing.expect(!async_immediate);
    var evs: [8]reactor_mod.Event = undefined;
    for (0..200) |_| {
        _ = try reactor.poll(&evs, 5);
        _ = pool.drainCompletions();
        if (cb.count >= 2) break;
        socket.sleepMs(2);
    }
    try std.testing.expectEqual(@as(usize, 2), cb.count);
    try std.testing.expectEqual(@as(u64, 2), cb.last_req_id);
    try std.testing.expectEqualSlices(u8, &.{ 10, 42, 0, 9 }, &cb.last_ip.?.v4);

    // 3. Subsequent resolve hits TTL cache synchronously.
    const cache_immediate = try pool.resolveHostAsync("async.worker.test", false, 3, CbCtx.onResolved, &cb);
    try std.testing.expect(cache_immediate);
    try std.testing.expectEqual(@as(usize, 3), cb.count);
    try std.testing.expectEqualSlices(u8, &.{ 10, 42, 0, 9 }, &cb.last_ip.?.v4);
}
