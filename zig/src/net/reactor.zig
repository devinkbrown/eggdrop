// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Modern zero-C Zig event reactor replacing `libop`'s event loop.
//! Backends:
//!   - Linux: `io_uring` (with automatic runtime fallback to `epoll` when
//!     `io_uring_setup` is restricted/unavailable), plus explicit `.epoll` / `.poll`.
//!   - BSD / macOS: `kqueue`, plus `.poll`.
//!   - Portable fallback: `poll`.

const std = @import("std");
const builtin = @import("builtin");

pub const Backend = enum {
    auto,
    io_uring,
    epoll,
    kqueue,
    poll,

    pub fn name(self: Backend) []const u8 {
        return switch (self) {
            .auto => "auto",
            .io_uring => "io_uring",
            .epoll => "epoll",
            .kqueue => "kqueue",
            .poll => "poll",
        };
    }
};

pub const Interest = packed struct {
    readable: bool = true,
    writable: bool = false,
};

pub const Event = struct {
    fd: std.posix.fd_t,
    token: u64,
    readable: bool = false,
    writable: bool = false,
    err: bool = false,
    hup: bool = false,
};

pub const Metrics = struct {
    submitted: u64 = 0,
    completed: u64 = 0,
    wakeups: u64 = 0,
    active_fds: usize = 0,
    hwm_fds: usize = 0,
};

const FdState = struct {
    fd: std.posix.fd_t,
    token: u64,
    interest: Interest,
    generation: u32 = 1,
    armed: bool = false,
    active_op_id: u64 = 0,
};

const OpTarget = struct {
    fd: std.posix.fd_t,
    generation: u32,
};

const WAKE_TAG: u64 = 0xFFFF_FFFF_FFFF_0001;
const TIMEOUT_TAG_MASK: u64 = 0x8000_0000_0000_0000;
const CANCEL_TAG_MASK: u64 = 0x4000_0000_0000_0000;

pub const Reactor = struct {
    allocator: std.mem.Allocator,
    backend: Backend,
    fds: std.AutoHashMapUnmanaged(std.posix.fd_t, FdState) = .{},
    metrics: Metrics = .{},

    // Linux io_uring state
    ring: if (builtin.os.tag == .linux) ?std.os.linux.IoUring else void =
        if (builtin.os.tag == .linux) null else {},
    uring_ops: std.AutoHashMapUnmanaged(u64, OpTarget) = .{},
    next_op_id: u64 = 1,
    timeout_seq: u64 = 1,
    wake_armed: bool = false,

    // Linux epoll state
    epoll_fd: if (builtin.os.tag == .linux) std.posix.fd_t else void =
        if (builtin.os.tag == .linux) -1 else {},

    // BSD/macOS kqueue state
    kqueue_fd: if (builtin.os.tag.isDarwin() or builtin.os.tag == .freebsd or builtin.os.tag == .openbsd or builtin.os.tag == .netbsd) std.posix.fd_t else void =
        if (builtin.os.tag.isDarwin() or builtin.os.tag == .freebsd or builtin.os.tag == .openbsd or builtin.os.tag == .netbsd) -1 else {},

    // Wakeup notification fd (eventfd on Linux, self-pipe elsewhere)
    wake_read_fd: std.posix.fd_t = -1,
    wake_write_fd: std.posix.fd_t = -1,
    wake_is_eventfd: bool = false,

    pub fn init(allocator: std.mem.Allocator, max_fds: u16) !Reactor {
        return initWithBackend(allocator, max_fds, .auto);
    }

    pub fn initWithBackend(allocator: std.mem.Allocator, max_fds: u16, requested: Backend) !Reactor {
        var self = Reactor{
            .allocator = allocator,
            .backend = .poll,
        };
        errdefer self.deinit();

        try self.initWakeFd();

        switch (builtin.os.tag) {
            .linux => {
                const target: Backend = switch (requested) {
                    .auto => .io_uring,
                    .io_uring, .epoll, .poll => requested,
                    .kqueue => return error.UnsupportedBackend,
                };
                if (target == .io_uring) {
                    const ring_entries: u16 = @max(@as(u16, 64), std.math.ceilPowerOfTwo(u16, max_fds) catch 1024);
                    if (std.os.linux.IoUring.init(ring_entries, 0)) |r| {
                        self.ring = r;
                        self.backend = .io_uring;
                        return self;
                    } else |_| {
                        if (requested == .io_uring) return error.IoUringUnavailable;
                        // Fall through to epoll when .auto
                    }
                }
                if (target == .epoll or requested == .auto) {
                    const rc = std.os.linux.epoll_create1(std.os.linux.EPOLL.CLOEXEC);
                    switch (std.os.linux.errno(rc)) {
                        .SUCCESS => {
                            self.epoll_fd = @intCast(rc);
                            self.backend = .epoll;
                            var ev = std.os.linux.epoll_event{
                                .events = std.os.linux.EPOLL.IN,
                                .data = .{ .u64 = WAKE_TAG },
                            };
                            const add_rc = std.os.linux.epoll_ctl(self.epoll_fd, std.os.linux.EPOLL.CTL_ADD, self.wake_read_fd, &ev);
                            if (std.os.linux.errno(add_rc) != .SUCCESS) return error.EpollInitFailed;
                            return self;
                        },
                        else => {
                            if (requested == .epoll) return error.EpollInitFailed;
                        },
                    }
                }
                self.backend = .poll;
                return self;
            },
            else => {
                if (comptime builtin.os.tag.isDarwin() or builtin.os.tag == .freebsd or builtin.os.tag == .openbsd or builtin.os.tag == .netbsd) {
                    if (requested == .auto or requested == .kqueue) {
                        const kq = try std.posix.kqueue();
                        self.kqueue_fd = kq;
                        self.backend = .kqueue;
                        var kev = [1]std.posix.Kevent{.{
                            .ident = @intCast(self.wake_read_fd),
                            .filter = std.posix.system.EVFILT.READ,
                            .flags = std.posix.system.EV.ADD | std.posix.system.EV.ENABLE,
                            .fflags = 0,
                            .data = 0,
                            .udata = WAKE_TAG,
                        }};
                        _ = try std.posix.kevent(self.kqueue_fd, &kev, &.{}, null);
                        return self;
                    }
                }
                if (requested != .auto and requested != .poll) return error.UnsupportedBackend;
                self.backend = .poll;
                return self;
            },
        }
    }

    fn initWakeFd(self: *Reactor) !void {
        if (comptime builtin.os.tag == .linux) {
            const rc = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
            if (std.os.linux.errno(rc) == .SUCCESS) {
                const fd: std.posix.fd_t = @intCast(rc);
                self.wake_read_fd = fd;
                self.wake_write_fd = fd;
                self.wake_is_eventfd = true;
                return;
            }
        }
        if (comptime builtin.os.tag == .linux) {
            var fds: [2]std.posix.fd_t = undefined;
            const rc = std.os.linux.pipe2(&fds, .{ .NONBLOCK = true, .CLOEXEC = true });
            if (std.os.linux.errno(rc) != .SUCCESS) return error.PipeFailed;
            self.wake_read_fd = fds[0];
            self.wake_write_fd = fds[1];
            self.wake_is_eventfd = false;
            return;
        }
        var fds: [2]std.posix.fd_t = undefined;
        if (std.posix.errno(std.posix.system.pipe(&fds)) != .SUCCESS) return error.PipeFailed;
        self.wake_read_fd = fds[0];
        self.wake_write_fd = fds[1];
        self.wake_is_eventfd = false;
    }

    pub fn deinit(self: *Reactor) void {
        if (comptime builtin.os.tag == .linux) {
            if (self.ring) |*r| {
                r.deinit();
                self.ring = null;
            }
            if (self.epoll_fd >= 0) {
                _ = std.posix.system.close(self.epoll_fd);
                self.epoll_fd = -1;
            }
        }
        if (comptime builtin.os.tag.isDarwin() or builtin.os.tag == .freebsd or builtin.os.tag == .openbsd or builtin.os.tag == .netbsd) {
            if (self.kqueue_fd >= 0) {
                _ = std.posix.system.close(self.kqueue_fd);
                self.kqueue_fd = -1;
            }
        }
        if (self.wake_read_fd >= 0) {
            _ = std.posix.system.close(self.wake_read_fd);
            if (!self.wake_is_eventfd and self.wake_write_fd >= 0) {
                _ = std.posix.system.close(self.wake_write_fd);
            }
            self.wake_read_fd = -1;
            self.wake_write_fd = -1;
        }
        self.fds.deinit(self.allocator);
        self.uring_ops.deinit(self.allocator);
    }

    pub fn backendName(self: *const Reactor) []const u8 {
        return self.backend.name();
    }

    /// Thread-safe wakeup of a blocked `poll()` call.
    pub fn wake(self: *Reactor) void {
        const val: [8]u8 = @bitCast(@as(u64, 1));
        const slice: []const u8 = if (self.wake_is_eventfd) &val else val[0..1];
        _ = std.posix.system.write(self.wake_write_fd, slice.ptr, slice.len);
    }

    fn drainWake(self: *Reactor) void {
        var buf: [64]u8 = undefined;
        while (true) {
            const n = std.posix.read(self.wake_read_fd, &buf) catch break;
            if (n == 0) break;
        }
        self.wake_armed = false;
        self.metrics.wakeups += 1;
    }

    pub fn register(self: *Reactor, fd: std.posix.fd_t, token: u64, interest: Interest) !void {
        if (self.fds.contains(fd)) return error.AlreadyRegistered;
        try self.fds.put(self.allocator, fd, .{
            .fd = fd,
            .token = token,
            .interest = interest,
        });
        self.metrics.active_fds = self.fds.count();
        if (self.metrics.active_fds > self.metrics.hwm_fds) {
            self.metrics.hwm_fds = self.metrics.active_fds;
        }

        switch (self.backend) {
            .epoll => {
                if (comptime builtin.os.tag == .linux) {
                    var ev = std.os.linux.epoll_event{
                        .events = interestToEpoll(interest),
                        .data = .{ .fd = fd },
                    };
                    const rc = std.os.linux.epoll_ctl(self.epoll_fd, std.os.linux.EPOLL.CTL_ADD, fd, &ev);
                    if (std.os.linux.errno(rc) != .SUCCESS) {
                        _ = self.fds.remove(fd);
                        self.metrics.active_fds = self.fds.count();
                        return error.EpollCtlFailed;
                    }
                }
            },
            .kqueue => {
                try self.syncKqueue(fd, interest, true);
            },
            .io_uring, .poll, .auto => {},
        }
    }

    pub fn modify(self: *Reactor, fd: std.posix.fd_t, token: u64, interest: Interest) !void {
        const entry = self.fds.getPtr(fd) orelse return error.NotRegistered;
        entry.token = token;
        entry.interest = interest;
        entry.generation +%= 1;

        switch (self.backend) {
            .epoll => {
                if (comptime builtin.os.tag == .linux) {
                    var ev = std.os.linux.epoll_event{
                        .events = interestToEpoll(interest),
                        .data = .{ .fd = fd },
                    };
                    const rc = std.os.linux.epoll_ctl(self.epoll_fd, std.os.linux.EPOLL.CTL_MOD, fd, &ev);
                    if (std.os.linux.errno(rc) != .SUCCESS) return error.EpollCtlFailed;
                }
            },
            .io_uring => {
                if (comptime builtin.os.tag == .linux) {
                    if (entry.armed and self.ring != null) {
                        if (self.ring.?.poll_remove(CANCEL_TAG_MASK | entry.active_op_id, entry.active_op_id)) |_| {} else |_| {}
                        _ = self.uring_ops.remove(entry.active_op_id);
                        entry.armed = false;
                    }
                }
            },
            .kqueue => {
                try self.syncKqueue(fd, interest, true);
            },
            .poll, .auto => {},
        }
    }

    pub fn unregister(self: *Reactor, fd: std.posix.fd_t) void {
        const kv = self.fds.fetchRemove(fd) orelse return;
        const entry = kv.value;
        self.metrics.active_fds = self.fds.count();

        switch (self.backend) {
            .epoll => {
                if (comptime builtin.os.tag == .linux) {
                    _ = std.os.linux.epoll_ctl(self.epoll_fd, std.os.linux.EPOLL.CTL_DEL, fd, null);
                }
            },
            .io_uring => {
                if (comptime builtin.os.tag == .linux) {
                    if (entry.armed and self.ring != null) {
                        if (self.ring.?.poll_remove(CANCEL_TAG_MASK | entry.active_op_id, entry.active_op_id)) |_| {} else |_| {}
                        _ = self.uring_ops.remove(entry.active_op_id);
                    }
                }
            },
            .kqueue => {
                self.syncKqueue(fd, .{}, false) catch {};
            },
            .poll, .auto => {},
        }
    }

    pub fn poll(self: *Reactor, out: []Event, timeout_ms: i32) ![]Event {
        if (out.len == 0) return out[0..0];
        return switch (self.backend) {
            .io_uring => self.pollIoUring(out, timeout_ms),
            .epoll => self.pollEpoll(out, timeout_ms),
            .kqueue => self.pollKqueue(out, timeout_ms),
            .poll, .auto => self.pollPosix(out, timeout_ms),
        };
    }

    fn interestToEpoll(interest: Interest) u32 {
        var mask: u32 = std.os.linux.EPOLL.ERR | std.os.linux.EPOLL.HUP;
        if (interest.readable) mask |= std.os.linux.EPOLL.IN;
        if (interest.writable) mask |= std.os.linux.EPOLL.OUT;
        return mask;
    }

    fn interestToPoll(interest: Interest) i16 {
        var mask: i16 = 0;
        if (interest.readable) mask |= std.posix.POLL.IN;
        if (interest.writable) mask |= std.posix.POLL.OUT;
        return mask;
    }

    fn syncKqueue(self: *Reactor, fd: std.posix.fd_t, interest: Interest, enable: bool) !void {
        if (comptime builtin.os.tag.isDarwin() or builtin.os.tag == .freebsd or builtin.os.tag == .openbsd or builtin.os.tag == .netbsd) {
            const ev_add = std.posix.system.EV.ADD | std.posix.system.EV.ENABLE;
            const ev_del = std.posix.system.EV.DELETE;
            const changes: [2]std.posix.Kevent = .{
                .{
                    .ident = @intCast(fd),
                    .filter = std.posix.system.EVFILT.READ,
                    .flags = if (enable and interest.readable) ev_add else ev_del,
                    .fflags = 0,
                    .data = 0,
                    .udata = 0,
                },
                .{
                    .ident = @intCast(fd),
                    .filter = std.posix.system.EVFILT.WRITE,
                    .flags = if (enable and interest.writable) ev_add else ev_del,
                    .fflags = 0,
                    .data = 0,
                    .udata = 0,
                },
            };
            for (changes) |c| {
                const one = [_]std.posix.Kevent{c};
                _ = std.posix.kevent(self.kqueue_fd, &one, &.{}, null) catch |err| {
                    if (c.flags == ev_del and err == error.EventNotFound) continue;
                    return err;
                };
            }
        } else {}
    }

    fn pollEpoll(self: *Reactor, out: []Event, timeout_ms: i32) ![]Event {
        if (comptime builtin.os.tag != .linux) return out[0..0];
        var raw: [256]std.os.linux.epoll_event = undefined;
        const max_ev: u32 = @intCast(@min(out.len, raw.len));
        self.metrics.submitted += 1;

        while (true) {
            const rc = std.os.linux.epoll_wait(self.epoll_fd, &raw, max_ev, timeout_ms);
            switch (std.os.linux.errno(rc)) {
                .SUCCESS => {
                    const n: usize = @intCast(rc);
                    var count: usize = 0;
                    for (raw[0..n]) |ev| {
                        if (ev.data.u64 == WAKE_TAG) {
                            self.drainWake();
                            continue;
                        }
                        const fd: std.posix.fd_t = ev.data.fd;
                        const entry = self.fds.get(fd) orelse continue;
                        out[count] = .{
                            .fd = fd,
                            .token = entry.token,
                            .readable = (ev.events & std.os.linux.EPOLL.IN) != 0,
                            .writable = (ev.events & std.os.linux.EPOLL.OUT) != 0,
                            .err = (ev.events & std.os.linux.EPOLL.ERR) != 0,
                            .hup = (ev.events & (std.os.linux.EPOLL.HUP | std.os.linux.EPOLL.RDHUP)) != 0,
                        };
                        count += 1;
                    }
                    self.metrics.completed += count;
                    return out[0..count];
                },
                .INTR => continue,
                else => return error.EpollWaitFailed,
            }
        }
    }

    fn pollKqueue(self: *Reactor, out: []Event, timeout_ms: i32) ![]Event {
        if (comptime !(builtin.os.tag.isDarwin() or builtin.os.tag == .freebsd or builtin.os.tag == .openbsd or builtin.os.tag == .netbsd)) {
            return out[0..0];
        } else {
            var raw: [256]std.posix.Kevent = undefined;
            const max_ev = @min(out.len, raw.len);
            var ts: std.posix.timespec = undefined;
            const ts_ptr: ?*const std.posix.timespec = if (timeout_ms < 0) null else blk: {
                ts = .{
                    .sec = @divTrunc(timeout_ms, 1000),
                    .nsec = @as(isize, @rem(timeout_ms, 1000)) * 1_000_000,
                };
                break :blk &ts;
            };
            self.metrics.submitted += 1;
            const n = try std.posix.kevent(self.kqueue_fd, &.{}, raw[0..max_ev], ts_ptr);
            var count: usize = 0;
            for (raw[0..n]) |ev| {
                if (ev.udata == WAKE_TAG) {
                    self.drainWake();
                    continue;
                }
                const fd: std.posix.fd_t = @intCast(ev.ident);
                const entry = self.fds.get(fd) orelse continue;
                out[count] = .{
                    .fd = fd,
                    .token = entry.token,
                    .readable = ev.filter == std.posix.system.EVFILT.READ,
                    .writable = ev.filter == std.posix.system.EVFILT.WRITE,
                    .err = (ev.flags & std.posix.system.EV.ERROR) != 0,
                    .hup = (ev.flags & std.posix.system.EV.EOF) != 0,
                };
                count += 1;
            }
            self.metrics.completed += count;
            return out[0..count];
        }
    }

    fn pollPosix(self: *Reactor, out: []Event, timeout_ms: i32) ![]Event {
        var pfds: std.ArrayList(std.posix.pollfd) = .empty;
        defer pfds.deinit(self.allocator);

        try pfds.append(self.allocator, .{
            .fd = self.wake_read_fd,
            .events = std.posix.POLL.IN,
            .revents = 0,
        });
        var it = self.fds.valueIterator();
        while (it.next()) |entry| {
            const ev = interestToPoll(entry.interest);
            if (ev == 0) continue;
            try pfds.append(self.allocator, .{
                .fd = entry.fd,
                .events = ev,
                .revents = 0,
            });
        }

        self.metrics.submitted += 1;
        const ready = try std.posix.poll(pfds.items, timeout_ms);
        if (ready == 0) return out[0..0];

        if ((pfds.items[0].revents & std.posix.POLL.IN) != 0) {
            self.drainWake();
        }

        var count: usize = 0;
        for (pfds.items[1..]) |pfd| {
            if (pfd.revents == 0) continue;
            if (count >= out.len) break;
            const entry = self.fds.get(pfd.fd) orelse continue;
            out[count] = .{
                .fd = pfd.fd,
                .token = entry.token,
                .readable = (pfd.revents & std.posix.POLL.IN) != 0,
                .writable = (pfd.revents & std.posix.POLL.OUT) != 0,
                .err = (pfd.revents & (std.posix.POLL.ERR | std.posix.POLL.NVAL)) != 0,
                .hup = (pfd.revents & std.posix.POLL.HUP) != 0,
            };
            count += 1;
        }
        self.metrics.completed += count;
        return out[0..count];
    }

    fn pollIoUring(self: *Reactor, out: []Event, timeout_ms: i32) ![]Event {
        if (comptime builtin.os.tag != .linux) return out[0..0];
        const ring = &(self.ring.?);

        // Arm wakeup fd and all un-armed registered fds.
        if (!self.wake_armed) {
            if (ring.poll_add(WAKE_TAG, self.wake_read_fd, std.posix.POLL.IN)) |_| {
                self.wake_armed = true;
                self.metrics.submitted += 1;
            } else |_| {}
        }

        var it = self.fds.valueIterator();
        while (it.next()) |entry| {
            if (entry.armed) continue;
            const mask: u32 = @intCast(interestToPoll(entry.interest));
            if (mask == 0) continue;
            const op_id = self.next_op_id;
            self.next_op_id += 1;
            if (self.next_op_id >= CANCEL_TAG_MASK) self.next_op_id = 1;
            try self.uring_ops.put(self.allocator, op_id, .{
                .fd = entry.fd,
                .generation = entry.generation,
            });
            _ = ring.poll_add(op_id, entry.fd, mask) catch |err| {
                _ = self.uring_ops.remove(op_id);
                if (err == error.SubmissionQueueFull) {
                    _ = try ring.submit();
                    continue;
                }
                return err;
            };
            entry.armed = true;
            entry.active_op_id = op_id;
            self.metrics.submitted += 1;
        }

        var active_timeout_tag: ?u64 = null;
        var ts: std.os.linux.kernel_timespec = undefined;
        if (timeout_ms > 0) {
            ts = .{
                .sec = @divTrunc(timeout_ms, 1000),
                .nsec = @as(i64, @rem(timeout_ms, 1000)) * 1_000_000,
            };
            const ttag = TIMEOUT_TAG_MASK | self.timeout_seq;
            self.timeout_seq += 1;
            if (ring.timeout(ttag, &ts, 1, 0)) |_| {
                active_timeout_tag = ttag;
                self.metrics.submitted += 1;
            } else |_| {}
        }

        if (timeout_ms == 0) {
            _ = try ring.submit();
        } else {
            _ = ring.submit_and_wait(1) catch |err| switch (err) {
                error.SignalInterrupt => {},
                else => return err,
            };
        }

        var cqes: [256]std.os.linux.io_uring_cqe = undefined;
        const n = try ring.copy_cqes(&cqes, 0);

        var timeout_fired = false;
        var count: usize = 0;
        for (cqes[0..n]) |cqe| {
            if (cqe.user_data == WAKE_TAG) {
                self.drainWake();
                continue;
            }
            if ((cqe.user_data & TIMEOUT_TAG_MASK) != 0) {
                if (active_timeout_tag != null and cqe.user_data == active_timeout_tag.?) {
                    timeout_fired = true;
                }
                continue;
            }
            if ((cqe.user_data & CANCEL_TAG_MASK) != 0) {
                continue;
            }
            const target = self.uring_ops.fetchRemove(cqe.user_data) orelse continue;
            const entry = self.fds.getPtr(target.value.fd) orelse continue;
            if (entry.generation != target.value.generation) continue;
            entry.armed = false;

            if (cqe.res < 0) continue; // canceled or error
            const revents: u32 = @intCast(cqe.res);
            if (count < out.len) {
                out[count] = .{
                    .fd = entry.fd,
                    .token = entry.token,
                    .readable = (revents & std.posix.POLL.IN) != 0,
                    .writable = (revents & std.posix.POLL.OUT) != 0,
                    .err = (revents & (std.posix.POLL.ERR | std.posix.POLL.NVAL)) != 0,
                    .hup = (revents & std.posix.POLL.HUP) != 0,
                };
                count += 1;
            }
        }

        if (active_timeout_tag) |ttag| {
            if (!timeout_fired) {
                if (ring.timeout_remove(CANCEL_TAG_MASK | ttag, ttag, 0)) |_| {
                    _ = ring.submit() catch {};
                } else |_| {}
            }
        }

        self.metrics.completed += count;
        return out[0..count];
    }
};

// ---------------------------------------------------------------------------
// Tests (verifies auto/io_uring, epoll, and poll backends + cross-thread wake)
// ---------------------------------------------------------------------------

fn runBackendSmokeTest(backend: Backend) !void {
    var reactor = Reactor.initWithBackend(std.testing.allocator, 64, backend) catch |err| {
        if (err == error.IoUringUnavailable) return; // restricted kernel/seccomp
        return err;
    };
    defer reactor.deinit();

    var fds: [2]std.posix.fd_t = undefined;
    const p_rc = std.os.linux.pipe2(&fds, .{ .NONBLOCK = true, .CLOEXEC = true });
    try std.testing.expectEqual(std.posix.E.SUCCESS, std.os.linux.errno(p_rc));
    const pipe_fds = fds;
    defer _ = std.posix.system.close(pipe_fds[0]);
    defer _ = std.posix.system.close(pipe_fds[1]);

    try reactor.register(pipe_fds[0], 42, .{ .readable = true, .writable = false });

    var events: [16]Event = undefined;
    // Empty timeout returns 0 events
    const idle = try reactor.poll(&events, 5);
    try std.testing.expectEqual(@as(usize, 0), idle.len);

    // Writing to pipe wakes reactor with readable token 42
    _ = std.posix.system.write(pipe_fds[1], "x", 1);
    const ready = try reactor.poll(&events, 1000);
    try std.testing.expectEqual(@as(usize, 1), ready.len);
    try std.testing.expectEqual(@as(u64, 42), ready[0].token);
    try std.testing.expect(ready[0].readable);

    var drain: [8]u8 = undefined;
    _ = try std.posix.read(pipe_fds[0], &drain);

    // Modify interest to writable on write end
    reactor.unregister(pipe_fds[0]);
    try reactor.register(pipe_fds[1], 99, .{ .readable = false, .writable = true });
    const wready = try reactor.poll(&events, 1000);
    try std.testing.expectEqual(@as(usize, 1), wready.len);
    try std.testing.expectEqual(@as(u64, 99), wready[0].token);
    try std.testing.expect(wready[0].writable);
    reactor.unregister(pipe_fds[1]);
}

test "Reactor default, epoll, and poll backends" {
    try runBackendSmokeTest(.auto);
    if (comptime builtin.os.tag == .linux) {
        try runBackendSmokeTest(.epoll);
    }
    try runBackendSmokeTest(.poll);
}

test "Reactor cross-thread wake" {
    var reactor = try Reactor.init(std.testing.allocator, 32);
    defer reactor.deinit();

    const WakeWorker = struct {
        fn run(r: *Reactor) void {
            if (comptime builtin.os.tag == .linux) {
                var req = std.os.linux.timespec{ .sec = 0, .nsec = 15 * 1_000_000 };
                _ = std.os.linux.nanosleep(&req, null);
            } else {
                std.Io.sleep(std.testing.io, .fromMilliseconds(15), .awake) catch {};
            }
            r.wake();
        }
    };
    const t = try std.Thread.spawn(.{}, WakeWorker.run, .{&reactor});
    defer t.join();

    var events: [8]Event = undefined;
    const evs = try reactor.poll(&events, 2000);
    try std.testing.expectEqual(@as(usize, 0), evs.len);
    try std.testing.expect(reactor.metrics.wakeups >= 1);
}
