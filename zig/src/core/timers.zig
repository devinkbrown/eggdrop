// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop minute (`timer`) and second (`utimer`) timer queues.
//! Mirrors `src/chanprog.c` & `src/tclmisc.c` timer semantics (`timerN` IDs,
//! custom names, 0 = infinite repeats, 1 = one-shot, N = finite repeats).

const std = @import("std");

pub const TimerKind = enum {
    minute,
    second,

    pub fn tickMs(self: TimerKind) u64 {
        return switch (self) {
            .minute => 60_000,
            .second => 1_000,
        };
    }
};

pub const NativeCallback = *const fn (ctx: ?*anyopaque, timer_name: []const u8) void;

pub const TimerEntry = struct {
    id: u64,
    kind: TimerKind,
    interval_ticks: u64,
    next_fire_ms: i64,
    repeats: u32, // 0 = infinite, 1 = one-shot, N = N fires
    name: []u8,
    command: []u8,
    callback: ?NativeCallback = null,
    ctx: ?*anyopaque = null,
};

pub const TimerView = struct {
    remaining_ticks: u64,
    command: []const u8,
    name: []const u8,
    repeats: u32,
};

pub const TimerManager = struct {
    allocator: std.mem.Allocator,
    timers: std.ArrayList(TimerEntry) = .empty,
    utimers: std.ArrayList(TimerEntry) = .empty,
    next_id: u64 = 1,
    max_timers: usize = 4096,

    pub fn init(allocator: std.mem.Allocator) TimerManager {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *TimerManager) void {
        self.wipe(.minute);
        self.wipe(.second);
    }

    pub fn wipe(self: *TimerManager, kind: TimerKind) void {
        const list = self.listMut(kind);
        for (list.items) |*t| {
            self.allocator.free(t.name);
            self.allocator.free(t.command);
        }
        list.deinit(self.allocator);
        list.* = .empty;
    }

    fn listMut(self: *TimerManager, kind: TimerKind) *std.ArrayList(TimerEntry) {
        return switch (kind) {
            .minute => &self.timers,
            .second => &self.utimers,
        };
    }

    fn listConst(self: *const TimerManager, kind: TimerKind) *const std.ArrayList(TimerEntry) {
        return switch (kind) {
            .minute => &self.timers,
            .second => &self.utimers,
        };
    }

    pub fn addTimer(
        self: *TimerManager,
        minutes: u64,
        command: []const u8,
        repeats: u32,
        custom_name: ?[]const u8,
        now_ms: i64,
    ) ![]const u8 {
        return self.add(.minute, minutes, command, repeats, custom_name, now_ms, null, null);
    }

    pub fn addUTimer(
        self: *TimerManager,
        seconds: u64,
        command: []const u8,
        repeats: u32,
        custom_name: ?[]const u8,
        now_ms: i64,
    ) ![]const u8 {
        return self.add(.second, seconds, command, repeats, custom_name, now_ms, null, null);
    }

    pub fn add(
        self: *TimerManager,
        kind: TimerKind,
        interval_ticks: u64,
        command: []const u8,
        repeats: u32,
        custom_name: ?[]const u8,
        now_ms: i64,
        callback: ?NativeCallback,
        ctx: ?*anyopaque,
    ) ![]const u8 {
        const list = self.listMut(kind);
        if (list.items.len >= self.max_timers) return error.TooManyTimers;

        const id = self.next_id;
        self.next_id += 1;

        const name_owned = if (custom_name) |n|
            try self.allocator.dupe(u8, n)
        else
            try std.fmt.allocPrint(self.allocator, "timer{d}", .{id});
        errdefer self.allocator.free(name_owned);

        const cmd_owned = try self.allocator.dupe(u8, command);
        errdefer self.allocator.free(cmd_owned);

        const delta_ms: i64 = @intCast(interval_ticks * kind.tickMs());
        try list.append(self.allocator, .{
            .id = id,
            .kind = kind,
            .interval_ticks = interval_ticks,
            .next_fire_ms = now_ms + delta_ms,
            .repeats = repeats,
            .name = name_owned,
            .command = cmd_owned,
            .callback = callback,
            .ctx = ctx,
        });
        return list.items[list.items.len - 1].name;
    }

    pub fn killTimer(self: *TimerManager, name: []const u8) bool {
        return self.remove(.minute, name) > 0;
    }

    pub fn killUTimer(self: *TimerManager, name: []const u8) bool {
        return self.remove(.second, name) > 0;
    }

    pub fn remove(self: *TimerManager, kind: TimerKind, name: []const u8) usize {
        const list = self.listMut(kind);
        var removed: usize = 0;
        var i: usize = list.items.len;
        while (i > 0) {
            i -= 1;
            if (std.ascii.eqlIgnoreCase(list.items[i].name, name)) {
                const item = list.orderedRemove(i);
                self.allocator.free(item.name);
                self.allocator.free(item.command);
                removed += 1;
            }
        }
        return removed;
    }

    pub fn timerExists(self: *const TimerManager, name: []const u8) bool {
        return self.exists(.minute, name);
    }

    pub fn utimerExists(self: *const TimerManager, name: []const u8) bool {
        return self.exists(.second, name);
    }

    pub fn exists(self: *const TimerManager, kind: TimerKind, name: []const u8) bool {
        for (self.listConst(kind).items) |t| {
            if (std.ascii.eqlIgnoreCase(t.name, name)) return true;
        }
        return false;
    }

    pub fn listTimers(self: *const TimerManager, allocator: std.mem.Allocator, kind: TimerKind, now_ms: i64) ![]TimerView {
        const src = self.listConst(kind).items;
        const out = try allocator.alloc(TimerView, src.len);
        const tick_ms: i64 = @intCast(kind.tickMs());
        for (src, 0..) |t, i| {
            const rem: u64 = if (t.next_fire_ms > now_ms)
                @intCast(@divTrunc(t.next_fire_ms - now_ms, tick_ms))
            else
                0;
            out[i] = .{
                .remaining_ticks = rem,
                .command = t.command,
                .name = t.name,
                .repeats = t.repeats,
            };
        }
        return out;
    }

    pub fn nextTimeoutMs(self: *const TimerManager, now_ms: i64) ?u64 {
        var earliest: ?i64 = null;
        for ([_]TimerKind{ .second, .minute }) |kind| {
            for (self.listConst(kind).items) |t| {
                if (earliest == null or t.next_fire_ms < earliest.?) {
                    earliest = t.next_fire_ms;
                }
            }
        }
        const e = earliest orelse return null;
        if (e <= now_ms) return 0;
        return @intCast(e - now_ms);
    }

    pub const FireHandler = *const fn (ctx: ?*anyopaque, kind: TimerKind, name: []const u8, command: []const u8) void;

    /// Fire all timers due at `now_ms`. Safe if callbacks add or cancel timers.
    pub fn fireDue(self: *TimerManager, now_ms: i64, ctx: ?*anyopaque, handler: ?FireHandler) !usize {
        var fired: usize = 0;
        fired += try self.fireKind(.second, now_ms, ctx, handler);
        fired += try self.fireKind(.minute, now_ms, ctx, handler);
        return fired;
    }

    fn fireKind(
        self: *TimerManager,
        kind: TimerKind,
        now_ms: i64,
        ctx: ?*anyopaque,
        handler: ?FireHandler,
    ) !usize {
        const list = self.listMut(kind);
        var fired_ids: std.ArrayList(u64) = .empty;
        defer fired_ids.deinit(self.allocator);

        for (list.items) |t| {
            if (t.next_fire_ms <= now_ms) {
                try fired_ids.append(self.allocator, t.id);
            }
        }

        var count: usize = 0;
        for (fired_ids.items) |fid| {
            const idx = blk: {
                for (list.items, 0..) |t, i| {
                    if (t.id == fid) break :blk i;
                }
                break :blk null;
            } orelse continue;

            // Snapshot command/name/callback before invoking user code (which may mutate timers).
            const cmd_copy = try self.allocator.dupe(u8, list.items[idx].command);
            defer self.allocator.free(cmd_copy);
            const name_copy = try self.allocator.dupe(u8, list.items[idx].name);
            defer self.allocator.free(name_copy);
            const cb = list.items[idx].callback;
            const cb_ctx = list.items[idx].ctx;

            if (list.items[idx].repeats == 1) {
                const removed = list.orderedRemove(idx);
                self.allocator.free(removed.name);
                self.allocator.free(removed.command);
            } else {
                if (list.items[idx].repeats > 1) list.items[idx].repeats -= 1;
                const delta_ms: i64 = @intCast(list.items[idx].interval_ticks * kind.tickMs());
                list.items[idx].next_fire_ms = now_ms + delta_ms;
            }

            if (cb) |f| f(cb_ctx, name_copy);
            if (handler) |h| h(ctx, kind, name_copy, cmd_copy);
            count += 1;
        }
        return count;
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "TimerManager one-shot, finite repeat, infinite repeat, and cancel" {
    var tm = TimerManager.init(std.testing.allocator);
    defer tm.deinit();

    const t1 = try tm.addUTimer(5, "putlog one", 1, null, 1000);
    try std.testing.expectEqualStrings("timer1", t1);
    const t2 = try tm.addUTimer(3, "putlog two", 2, "my_repeat", 1000);
    try std.testing.expectEqualStrings("my_repeat", t2);
    _ = try tm.addTimer(1, "putlog inf", 0, "inf_min", 1000);

    try std.testing.expect(tm.utimerExists("timer1"));
    try std.testing.expect(tm.utimerExists("MY_REPEAT"));
    try std.testing.expect(tm.timerExists("inf_min"));
    try std.testing.expectEqual(@as(?u64, 3000), tm.nextTimeoutMs(1000));

    const Counter = struct {
        count: usize = 0,
        fn onFire(ctx: ?*anyopaque, _: TimerKind, _: []const u8, _: []const u8) void {
            const c: *usize = @ptrCast(@alignCast(ctx.?));
            c.* += 1;
        }
    };
    var fired_count: usize = 0;

    // t = 4000: my_repeat fires (1st of 2) -> rescheduled to 7000
    _ = try tm.fireDue(4000, &fired_count, Counter.onFire);
    try std.testing.expectEqual(@as(usize, 1), fired_count);
    try std.testing.expect(tm.utimerExists("my_repeat"));
    try std.testing.expectEqual(@as(?u64, 2000), tm.nextTimeoutMs(4000)); // timer1 at 6000

    // t = 7000: timer1 (one-shot) and my_repeat (2nd of 2) both expire and are removed
    _ = try tm.fireDue(7000, &fired_count, Counter.onFire);
    try std.testing.expectEqual(@as(usize, 3), fired_count);
    try std.testing.expect(!tm.utimerExists("timer1"));
    try std.testing.expect(!tm.utimerExists("my_repeat"));

    // t = 61000: inf_min fires and remains infinite
    _ = try tm.fireDue(61000, &fired_count, Counter.onFire);
    try std.testing.expectEqual(@as(usize, 4), fired_count);
    try std.testing.expect(tm.timerExists("inf_min"));

    try std.testing.expect(tm.killTimer("inf_min"));
    try std.testing.expect(!tm.timerExists("inf_min"));
    try std.testing.expectEqual(@as(?u64, null), tm.nextTimeoutMs(61000));
}
