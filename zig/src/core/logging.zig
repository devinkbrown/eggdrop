// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop multi-logfile, repeat-suppression, rotation, and console log dispatch.
//! Mirrors `src/misc.c:putlog` and `op_async_log_stats`.

const std = @import("std");
const flags_mod = @import("flags.zig");
const misc = @import("misc.zig");
const rfc1459 = @import("rfc1459.zig");
const platform = @import("../substrate/platform.zig");

pub const LogListener = *const fn (ctx: ?*anyopaque, level: u32, channel: []const u8, formatted_line: []const u8) void;
pub const LogBindHook = *const fn (ctx: ?*anyopaque, level: u32, channel: []const u8, raw_text: []const u8) void;

pub const LogStats = struct {
    lines_logged: u64 = 0,
    lines_dropped: u64 = 0,
    bytes_written: u64 = 0,
    rotations: u64 = 0,
};

pub const LogFile = struct {
    mask: u32,
    channel: []u8,
    filename: []u8,
    last_msg: []u8 = &.{},
    repeats: u32 = 0,
    max_size_kb: u64 = 0,
    bytes_written: u64 = 0,
};

pub const Logger = struct {
    allocator: std.mem.Allocator,
    logs: std.ArrayList(LogFile) = .empty,
    listeners: std.ArrayList(struct { cb: LogListener, ctx: ?*anyopaque }) = .empty,
    log_hook: ?LogBindHook = null,
    log_hook_ctx: ?*anyopaque = null,
    in_hook: bool = false,
    show_timestamp: bool = true,
    keep_all_logs: bool = false,
    raw_log: bool = false,
    to_stdout: bool = false,
    use_stderr: bool = false,
    stats: LogStats = .{},

    pub fn init(allocator: std.mem.Allocator) Logger {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Logger) void {
        for (self.logs.items) |*l| {
            self.allocator.free(l.channel);
            self.allocator.free(l.filename);
            if (l.last_msg.len > 0) self.allocator.free(l.last_msg);
        }
        self.logs.deinit(self.allocator);
        self.listeners.deinit(self.allocator);
    }

    pub fn addLogFile(
        self: *Logger,
        mask: u32,
        channel: []const u8,
        filename: []const u8,
        max_size_kb: u64,
    ) !void {
        const ch = try self.allocator.dupe(u8, channel);
        errdefer self.allocator.free(ch);
        const fn_owned = try self.allocator.dupe(u8, filename);
        errdefer self.allocator.free(fn_owned);
        try self.logs.append(self.allocator, .{
            .mask = mask,
            .channel = ch,
            .filename = fn_owned,
            .max_size_kb = max_size_kb,
        });
    }

    pub fn addListener(self: *Logger, cb: LogListener, ctx: ?*anyopaque) !void {
        try self.listeners.append(self.allocator, .{ .cb = cb, .ctx = ctx });
    }

    pub fn setLogBindHook(self: *Logger, hook: ?LogBindHook, ctx: ?*anyopaque) void {
        self.log_hook = hook;
        self.log_hook_ctx = ctx;
    }

    pub fn putLog(self: *Logger, level: u32, channel: []const u8, comptime fmt: []const u8, args: anytype) void {
        var msg_buf: [2048]u8 = undefined;
        const raw_msg = std.fmt.bufPrint(&msg_buf, fmt, args) catch blk: {
            self.stats.lines_dropped += 1;
            break :blk msg_buf[0..];
        };
        self.putLogRaw(level, channel, raw_msg);
    }

    pub fn putLogRaw(self: *Logger, level: u32, channel: []const u8, raw_msg: []const u8) void {
        if (!self.in_hook) {
            if (self.log_hook) |hook| {
                self.in_hook = true;
                defer self.in_hook = false;
                hook(self.log_hook_ctx, level, channel, raw_msg);
            }
        }

        const now_s = @divTrunc(platform.realtimeMillis(), 1000);
        const dt = misc.splitUtcEpoch(now_s);
        var stamp_buf: [16]u8 = undefined;
        const stamp = if (self.show_timestamp)
            std.fmt.bufPrint(&stamp_buf, "[{d:0>2}:{d:0>2}:{d:0>2}] ", .{ dt.hour, dt.min, dt.sec }) catch ""
        else
            "";

        var line_buf: [2200]u8 = undefined;
        const line = std.fmt.bufPrint(&line_buf, "{s}{s}\n", .{ stamp, raw_msg }) catch {
            self.stats.lines_dropped += 1;
            return;
        };

        self.stats.lines_logged += 1;

        if (!self.use_stderr) {
            for (self.logs.items) |*lf| {
                if ((lf.mask & level) == 0) continue;
                const ch_match = (channel.len > 0 and channel[0] == '*') or
                    (lf.channel.len > 0 and lf.channel[0] == '*') or
                    rfc1459.eql(channel, lf.channel);
                if (!ch_match) continue;

                if (lf.last_msg.len > 0 and rfc1459.eql(raw_msg, lf.last_msg)) {
                    lf.repeats += 1;
                    continue;
                }

                if (lf.repeats > 0) {
                    var rep_buf: [128]u8 = undefined;
                    const rep_line = std.fmt.bufPrint(
                        &rep_buf,
                        "{s}Last message repeated {d} time(s).\n",
                        .{ stamp, lf.repeats },
                    ) catch "";
                    self.writeToFile(lf, rep_line);
                    lf.repeats = 0;
                }
                self.writeToFile(lf, line);
                if (lf.last_msg.len > 0) self.allocator.free(lf.last_msg);
                lf.last_msg = self.allocator.dupe(u8, raw_msg) catch &.{};
            }
        }

        for (self.listeners.items) |l| {
            l.cb(l.ctx, level, channel, line);
        }

        if (self.to_stdout) {
            writeAllFd(std.posix.STDOUT_FILENO, line);
        } else if (self.use_stderr and (level & flags_mod.LOG_MISC) != 0) {
            writeAllFd(std.posix.STDERR_FILENO, line);
        }
    }

    pub fn flushRepeats(self: *Logger) void {
        const now_s = @divTrunc(platform.realtimeMillis(), 1000);
        const dt = misc.splitUtcEpoch(now_s);
        var stamp_buf: [16]u8 = undefined;
        const stamp = if (self.show_timestamp)
            std.fmt.bufPrint(&stamp_buf, "[{d:0>2}:{d:0>2}:{d:0>2}] ", .{ dt.hour, dt.min, dt.sec }) catch ""
        else
            "";
        for (self.logs.items) |*lf| {
            if (lf.repeats > 0) {
                var rep_buf: [128]u8 = undefined;
                const rep_line = std.fmt.bufPrint(
                    &rep_buf,
                    "{s}Last message repeated {d} time(s).\n",
                    .{ stamp, lf.repeats },
                ) catch "";
                self.writeToFile(lf, rep_line);
                lf.repeats = 0;
            }
        }
    }

    fn writeAllFd(fd: std.posix.fd_t, data: []const u8) void {
        var off: usize = 0;
        while (off < data.len) {
            const rc = std.posix.system.write(fd, data[off..].ptr, data.len - off);
            switch (std.posix.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) break;
                    off += @intCast(rc);
                },
                .INTR => continue,
                else => break,
            }
        }
    }

    fn writeToFile(self: *Logger, lf: *LogFile, data: []const u8) void {
        if (lf.max_size_kb > 0 and lf.bytes_written >= lf.max_size_kb * 1024) {
            var old_buf: [512]u8 = undefined;
            var new_buf: [512]u8 = undefined;
            const old_s = std.fmt.bufPrint(&old_buf, "{s}\x00", .{lf.filename}) catch null;
            const rot_s = std.fmt.bufPrint(&new_buf, "{s}.yesterday\x00", .{lf.filename}) catch null;
            if (old_s != null and rot_s != null) {
                const old_z: [*:0]const u8 = @ptrCast(old_s.?.ptr);
                const rot_z: [*:0]const u8 = @ptrCast(rot_s.?.ptr);
                _ = std.posix.system.renameat(std.posix.AT.FDCWD, old_z, std.posix.AT.FDCWD, rot_z);
            }
            lf.bytes_written = 0;
            self.stats.rotations += 1;
        }
        const fd = std.posix.openat(
            std.posix.AT.FDCWD,
            lf.filename,
            .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true, .CLOEXEC = true },
            0o644,
        ) catch {
            self.stats.lines_dropped += 1;
            return;
        };
        defer _ = std.posix.system.close(fd);
        var off: usize = 0;
        while (off < data.len) {
            const rc = std.posix.system.write(fd, data[off..].ptr, data.len - off);
            switch (std.posix.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) break;
                    off += @intCast(rc);
                },
                .INTR => continue,
                else => {
                    self.stats.lines_dropped += 1;
                    return;
                },
            }
        }
        lf.bytes_written += data.len;
        self.stats.bytes_written += data.len;
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "Logger filtering, repeat suppression, file writing, and listener dispatch" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const log_path = try std.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "eggdrop.log" });
    defer std.testing.allocator.free(log_path);

    var logger = Logger.init(std.testing.allocator);
    defer logger.deinit();
    logger.show_timestamp = false;

    try logger.addLogFile(flags_mod.LOG_MISC | flags_mod.LOG_PUBLIC, "#eggdrop", log_path, 0);

    const ListenerState = struct {
        count: usize = 0,
        fn onLine(ctx: ?*anyopaque, _: u32, _: []const u8, _: []const u8) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.count += 1;
        }
    };
    var lstate = ListenerState{};
    try logger.addListener(ListenerState.onLine, &lstate);

    // Filtered out by level and channel
    logger.putLog(flags_mod.LOG_DEBUG, "#eggdrop", "debug ignored", .{});
    logger.putLog(flags_mod.LOG_PUBLIC, "#other", "other chan ignored", .{});

    // Matching lines + repeat suppression
    logger.putLog(flags_mod.LOG_PUBLIC, "#EGGDROP", "hello world", .{});
    logger.putLog(flags_mod.LOG_PUBLIC, "#eggdrop", "hello world", .{});
    logger.putLog(flags_mod.LOG_PUBLIC, "#eggdrop", "hello world", .{});
    logger.putLog(flags_mod.LOG_MISC, "*", "bot started", .{});

    try std.testing.expectEqual(@as(usize, 6), lstate.count);

    const content = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, log_path, std.testing.allocator, .limited(4096));
    defer std.testing.allocator.free(content);
    try std.testing.expectEqualStrings(
        "hello world\nLast message repeated 2 time(s).\nbot started\n",
        content,
    );
}
