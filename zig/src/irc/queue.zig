// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop 3-tier IRC output priority queue (`mode`, `server`, `help` + immediate `now`),
//! duplicate-line suppression (`double-mode`, `double-server`, `double-help`),
//! `msg-rate` throttling, `out` bind hooks (`queued` / `sent`), `BotState` queue sync,
//! and channel `MODE` batching (`src/mod/server.mod/server.c`, `src/mod/irc.mod/mode.c`).

const std = @import("std");
const net = @import("../net/root.zig");
const core = @import("../core/root.zig");
const config_mod = @import("../config/root.zig");
const script = @import("../script/root.zig");

pub const QueueKind = script.egg_api.QueueKind;

pub const QueuedLine = struct {
    kind: QueueKind,
    line: []u8,

    pub fn deinit(self: *QueuedLine, allocator: std.mem.Allocator) void {
        allocator.free(self.line);
        self.* = undefined;
    }
};

pub const QueueConfig = struct {
    max_queue_msg: u32 = 300,
    double_mode: bool = true,
    double_server: bool = true,
    double_help: bool = true,
    /// Minimum interval in seconds between rate-limited (`mode`/`server`/`help`) lines.
    /// `0` disables artificial pacing.
    msg_rate_s: u32 = 2,
    /// Optional burst allowance in extra tokens (C Eggdrop allows 1 line immediately,
    /// then spaces at `msg-rate`).
    burst_tokens: u32 = 1,

    pub fn fromEggConfig(cfg: *const config_mod.config.EggConfig) QueueConfig {
        return .{
            .max_queue_msg = cfg.behaviour.max_queue_msg,
            .double_mode = cfg.behaviour.double_mode,
            .double_server = cfg.behaviour.double_server,
            .double_help = cfg.behaviour.double_help,
            .msg_rate_s = cfg.irc.msg_rate,
            .burst_tokens = 1,
        };
    }
};

pub const IrcQueue = struct {
    allocator: std.mem.Allocator,
    cfg: QueueConfig,
    now_q: std.ArrayList([]u8) = .empty,
    mode_q: std.ArrayList([]u8) = .empty,
    server_q: std.ArrayList([]u8) = .empty,
    help_q: std.ArrayList([]u8) = .empty,

    /// Token-bucket state in milliseconds for deterministic pacing.
    tokens_available: f64,
    last_refill_ms: i64 = 0,
    initialized_clock: bool = false,

    pub fn init(allocator: std.mem.Allocator, cfg: QueueConfig) IrcQueue {
        return .{
            .allocator = allocator,
            .cfg = cfg,
            .tokens_available = @floatFromInt(@max(cfg.burst_tokens, 1)),
        };
    }

    pub fn deinit(self: *IrcQueue) void {
        _ = self.clear(null);
        self.now_q.deinit(self.allocator);
        self.mode_q.deinit(self.allocator);
        self.server_q.deinit(self.allocator);
        self.help_q.deinit(self.allocator);
    }

    fn queuePtr(self: *IrcQueue, kind: QueueKind) *std.ArrayList([]u8) {
        return switch (kind) {
            .now => &self.now_q,
            .mode => &self.mode_q,
            .server => &self.server_q,
            .help => &self.help_q,
        };
    }

    fn queuePtrConst(self: *const IrcQueue, kind: QueueKind) *const std.ArrayList([]u8) {
        return switch (kind) {
            .now => &self.now_q,
            .mode => &self.mode_q,
            .server => &self.server_q,
            .help => &self.help_q,
        };
    }

    pub fn kindWireName(kind: QueueKind) []const u8 {
        return switch (kind) {
            .mode => "mode",
            .server => "server",
            .help => "help",
            .now => "noqueue",
        };
    }

    pub fn size(self: *const IrcQueue, kind: ?QueueKind) usize {
        if (kind) |k| return self.queuePtrConst(k).items.len;
        return self.now_q.items.len + self.mode_q.items.len + self.server_q.items.len + self.help_q.items.len;
    }

    /// Clear a single queue, or all queues when `kind == null`.
    pub fn clear(self: *IrcQueue, kind: ?QueueKind) usize {
        var cleared: usize = 0;
        const kinds = [_]QueueKind{ .now, .mode, .server, .help };
        for (kinds) |k| {
            if (kind == null or kind.? == k) {
                const q = self.queuePtr(k);
                cleared += q.items.len;
                for (q.items) |it| self.allocator.free(it);
                q.clearRetainingCapacity();
            }
        }
        return cleared;
    }

    fn allowsDuplicate(self: *const IrcQueue, kind: QueueKind) bool {
        return switch (kind) {
            .now => true,
            .mode => self.cfg.double_mode,
            .server => self.cfg.double_server,
            .help => self.cfg.double_help,
        };
    }

    fn triggerOutBind(binds_opt: ?*script.binds.BindRegistry, kind: QueueKind, line: []const u8, state: []const u8) bool {
        const binds = binds_opt orelse return false;
        var match_buf: [64]u8 = undefined;
        const qname = kindWireName(kind);
        const match_str = std.fmt.bufPrint(&match_buf, "{s} {s}", .{ qname, state }) catch return false;
        const empty_flags = core.flags.FlagRecord{};
        const args = [_][]const u8{ qname, line, state };
        const res = binds.trigger("out", match_str, &empty_flags, .{}, &args);
        return res == .executed or res == .quit;
    }

    /// Enqueue a raw IRC line into `kind`, checking duplicate suppression, `max-queue-msg`,
    /// and the Eggdrop `"out"` bind (`"<queue> queued"`).
    /// Returns `true` if queued, `false` if suppressed as duplicate or intercepted by `out` bind.
    pub fn enqueue(
        self: *IrcQueue,
        kind: QueueKind,
        raw_line: []const u8,
        binds_opt: ?*script.binds.BindRegistry,
    ) !bool {
        const line = std.mem.trimEnd(u8, raw_line, "\r\n");
        if (line.len == 0) return false;

        if (self.cfg.max_queue_msg > 0 and kind != .now and self.size(null) >= self.cfg.max_queue_msg) {
            return error.QueueFull;
        }

        const q = self.queuePtr(kind);
        if (!self.allowsDuplicate(kind)) {
            for (q.items) |existing| {
                if (std.mem.eql(u8, existing, line)) return false;
            }
        }

        if (triggerOutBind(binds_opt, kind, line, "queued")) return false;

        try q.append(self.allocator, try self.allocator.dupe(u8, line));
        return true;
    }

    /// Drain lines staged inside `BotState`'s script queues (`putnow`/`putquick`/`putserv`/`puthelp`)
    /// into this `IrcQueue`.
    pub fn pullFromBotState(self: *IrcQueue, bot: *script.egg_api.BotState) !void {
        const pairs = .{
            .{ QueueKind.now, &bot.now_queue },
            .{ QueueKind.mode, &bot.mode_queue },
            .{ QueueKind.server, &bot.server_queue },
            .{ QueueKind.help, &bot.help_queue },
        };
        inline for (pairs) |pair| {
            const kind = pair[0];
            const list = pair[1];
            for (list.items) |item| {
                _ = self.enqueue(kind, item, bot.binds) catch {};
                bot.allocator.free(item);
            }
            list.clearRetainingCapacity();
        }
    }

    fn refillTokens(self: *IrcQueue, now_ms: i64) void {
        if (!self.initialized_clock) {
            self.initialized_clock = true;
            self.last_refill_ms = now_ms;
            return;
        }
        if (now_ms <= self.last_refill_ms) return;
        const dt_ms: f64 = @floatFromInt(now_ms - self.last_refill_ms);
        self.last_refill_ms = now_ms;
        if (self.cfg.msg_rate_s == 0) {
            self.tokens_available = @floatFromInt(@max(self.cfg.burst_tokens, 1));
            return;
        }
        const rate_ms: f64 = @as(f64, @floatFromInt(self.cfg.msg_rate_s)) * 1000.0;
        const max_tok: f64 = @floatFromInt(@max(self.cfg.burst_tokens, 1));
        self.tokens_available = @min(max_tok, self.tokens_available + (dt_ms / rate_ms));
    }

    /// Pop the next ready line respecting Eggdrop priority (`now` -> `mode` -> `server` -> `help`)
    /// and `msg-rate` pacing. Caller owns returned `QueuedLine`.
    pub fn dequeueReady(self: *IrcQueue, now_ms: i64) ?QueuedLine {
        if (self.now_q.items.len > 0) {
            return .{ .kind = .now, .line = self.now_q.orderedRemove(0) };
        }

        self.refillTokens(now_ms);
        if (self.cfg.msg_rate_s > 0 and self.tokens_available < 1.0) {
            return null;
        }

        const rated_kinds = [_]QueueKind{ .mode, .server, .help };
        for (rated_kinds) |k| {
            const q = self.queuePtr(k);
            if (q.items.len > 0) {
                if (self.cfg.msg_rate_s > 0) self.tokens_available -= 1.0;
                return .{ .kind = k, .line = q.orderedRemove(0) };
            }
        }
        return null;
    }

    /// Move all currently ready lines into `wq` as `\r\n`-terminated IRC frames,
    /// firing `"out"` (`"<queue> sent"`) binds and updating `traffic`.
    /// Returns the number of lines pushed.
    pub fn flushToWriteQueue(
        self: *IrcQueue,
        now_ms: i64,
        wq: *net.socket.WriteQueue,
        binds_opt: ?*script.binds.BindRegistry,
        traffic: ?*net.socket.TrafficStats,
    ) !usize {
        var sent: usize = 0;
        while (self.dequeueReady(now_ms)) |qline_const| {
            var qline = qline_const;
            defer qline.deinit(self.allocator);

            _ = triggerOutBind(binds_opt, qline.kind, qline.line, "sent");
            try wq.enqueue(qline.line);
            try wq.enqueue("\r\n");
            if (traffic) |t| t.recordOut(.irc, qline.line.len + 2);
            sent += 1;
        }
        return sent;
    }

    /// Milliseconds until the next rated line becomes eligible, or `null` if queues are empty or ready now.
    pub fn msUntilNextSend(self: *IrcQueue, now_ms: i64) ?u32 {
        if (self.now_q.items.len > 0) return 0;
        if (self.mode_q.items.len == 0 and self.server_q.items.len == 0 and self.help_q.items.len == 0) {
            return null;
        }
        if (self.cfg.msg_rate_s == 0) return 0;
        self.refillTokens(now_ms);
        if (self.tokens_available >= 1.0) return 0;
        const need = 1.0 - self.tokens_available;
        const wait_f = need * @as(f64, @floatFromInt(self.cfg.msg_rate_s)) * 1000.0;
        return @intFromFloat(@ceil(wait_f));
    }
};

// ---------------------------------------------------------------------------
// Channel Mode Batcher (`src/mod/irc.mod/mode.c`)
// ---------------------------------------------------------------------------

pub const ModeOp = struct {
    adding: bool,
    mode: u8,
    param: ?[]u8 = null,

    pub fn deinit(self: *ModeOp, allocator: std.mem.Allocator) void {
        if (self.param) |p| allocator.free(p);
        self.* = undefined;
    }
};

pub const ModeBatcher = struct {
    allocator: std.mem.Allocator,
    modes_per_line: u16 = 4,
    mode_buf_length: u32 = 200,
    prevent_mixing: bool = false,
    pending: std.ArrayList(ModeOp) = .empty,

    pub fn init(allocator: std.mem.Allocator, modes_per_line: u16, mode_buf_length: u32) ModeBatcher {
        return .{
            .allocator = allocator,
            .modes_per_line = @max(modes_per_line, 1),
            .mode_buf_length = @max(mode_buf_length, 64),
        };
    }

    pub fn deinit(self: *ModeBatcher) void {
        for (self.pending.items) |*op| op.deinit(self.allocator);
        self.pending.deinit(self.allocator);
    }

    /// Queue a mode change, coalescing inverse/duplicate pending ops in the buffer
    /// (e.g. `+o alice` followed by `-o alice` cancels out before flushing).
    pub fn pushMode(self: *ModeBatcher, adding: bool, mode: u8, param_opt: ?[]const u8) !void {
        for (self.pending.items, 0..) |*op, idx| {
            if (op.mode != mode) continue;
            const same_param = if (op.param == null and param_opt == null)
                true
            else if (op.param != null and param_opt != null)
                core.rfc1459.eql(op.param.?, param_opt.?)
            else
                false;

            if (!same_param) continue;
            if (op.adding == adding) {
                // Exact duplicate pending mode — keep once.
                return;
            } else {
                // Direct opposite pending mode (`+x` vs `-x`) cancels out.
                var rem = self.pending.orderedRemove(idx);
                rem.deinit(self.allocator);
                return;
            }
        }

        const pdup = if (param_opt) |p| try self.allocator.dupe(u8, p) else null;
        errdefer if (pdup) |p| self.allocator.free(p);
        try self.pending.append(self.allocator, .{
            .adding = adding,
            .mode = mode,
            .param = pdup,
        });
    }

    /// Drain pending mode changes into optimal `MODE <chan> +oo-v arg1 arg2 arg3` lines,
    /// respecting both `modes_per_line` and `mode_buf_length`.
    pub fn flushLines(self: *ModeBatcher, allocator: std.mem.Allocator, channel: []const u8) !std.ArrayList([]u8) {
        var out: std.ArrayList([]u8) = .empty;
        errdefer {
            for (out.items) |l| allocator.free(l);
            out.deinit(allocator);
        }

        if (self.pending.items.len == 0) return out;

        var mode_chars: std.ArrayList(u8) = .empty;
        defer mode_chars.deinit(allocator);
        var params_buf: std.ArrayList(u8) = .empty;
        defer params_buf.deinit(allocator);

        var cur_sign: ?bool = null;
        var count: u16 = 0;

        for (self.pending.items) |*op| {
            const sign_cost: usize = if (cur_sign == null or cur_sign.? != op.adding) 1 else 0;
            const param_cost: usize = if (op.param) |p| 1 + p.len else 0;
            const base_len = "MODE ".len + channel.len + 1 + mode_chars.items.len + sign_cost + 1 + params_buf.items.len + param_cost;
            const is_user_op = (op.mode == 'o' or op.mode == 'h' or op.mode == 'v' or op.mode == 'q' or op.mode == 'a');
            const mix_break = if (self.prevent_mixing and count > 0) blk: {
                const prev_c = mode_chars.items[mode_chars.items.len - 1];
                const prev_user_op = (prev_c == 'o' or prev_c == 'h' or prev_c == 'v' or prev_c == 'q' or prev_c == 'a');
                break :blk (prev_user_op != is_user_op);
            } else false;

            if (count > 0 and (mix_break or count >= self.modes_per_line or base_len > self.mode_buf_length)) {
                const line = try std.fmt.allocPrint(allocator, "MODE {s} {s}{s}", .{
                    channel,
                    mode_chars.items,
                    params_buf.items,
                });
                try out.append(allocator, line);
                mode_chars.clearRetainingCapacity();
                params_buf.clearRetainingCapacity();
                cur_sign = null;
                count = 0;
            }

            if (cur_sign == null or cur_sign.? != op.adding) {
                try mode_chars.append(allocator, if (op.adding) '+' else '-');
                cur_sign = op.adding;
            }
            try mode_chars.append(allocator, op.mode);
            if (op.param) |p| {
                try params_buf.append(allocator, ' ');
                try params_buf.appendSlice(allocator, p);
            }
            count += 1;
        }

        if (count > 0) {
            const line = try std.fmt.allocPrint(allocator, "MODE {s} {s}{s}", .{
                channel,
                mode_chars.items,
                params_buf.items,
            });
            try out.append(allocator, line);
        }

        for (self.pending.items) |*op| op.deinit(self.allocator);
        self.pending.clearRetainingCapacity();
        return out;
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "IrcQueue priority order, duplicate suppression, max cap, out bind, and msg-rate pacing" {
    const a = std.testing.allocator;
    var binds = try script.binds.BindRegistry.initDefaults(a);
    defer binds.deinit();

    var q = IrcQueue.init(a, .{
        .max_queue_msg = 6,
        .double_mode = false,
        .double_server = false,
        .double_help = true,
        .msg_rate_s = 2,
        .burst_tokens = 1,
    });
    defer q.deinit();

    try std.testing.expect(try q.enqueue(.help, "NOTICE a :low", &binds));
    try std.testing.expect(try q.enqueue(.help, "NOTICE a :low", &binds)); // double_help=true allows dup
    try std.testing.expect(try q.enqueue(.server, "PRIVMSG #z :mid", &binds));
    try std.testing.expect(!(try q.enqueue(.server, "PRIVMSG #z :mid", &binds))); // double_server=false suppresses
    try std.testing.expect(try q.enqueue(.mode, "MODE #z +o alice", &binds));
    try std.testing.expect(!(try q.enqueue(.mode, "MODE #z +o alice", &binds))); // double_mode=false suppresses
    try std.testing.expect(try q.enqueue(.now, "PONG :urgent", &binds));

    var wq = net.socket.WriteQueue.init(a, 4096);
    defer wq.deinit();
    var traffic = net.socket.TrafficStats{};

    // At t=1000ms: `now` flushes immediately + 1 burst token allows `mode` line; `server`/`help` wait 2s each.
    const sent1 = try q.flushToWriteQueue(1000, &wq, &binds, &traffic);
    try std.testing.expectEqual(@as(usize, 2), sent1);
    try std.testing.expectEqualStrings("PONG :urgent\r\nMODE #z +o alice\r\n", wq.buf.items);

    // At t=2000ms (only 1s elapsed): still rate-limited.
    try std.testing.expectEqual(@as(usize, 0), try q.flushToWriteQueue(2000, &wq, &binds, &traffic));
    try std.testing.expectEqual(@as(?u32, 1000), q.msUntilNextSend(2000));

    // At t=3000ms (2s elapsed): `server` drains next.
    wq.buf.clearRetainingCapacity();
    try std.testing.expectEqual(@as(usize, 1), try q.flushToWriteQueue(3000, &wq, &binds, &traffic));
    try std.testing.expectEqualStrings("PRIVMSG #z :mid\r\n", wq.buf.items);
    try std.testing.expectEqual(@as(usize, 2), q.size(.help));
}

test "ModeBatcher coalesces opposing ops and splits lines by modes-per-line and buffer limit" {
    const a = std.testing.allocator;
    var b = ModeBatcher.init(a, 3, 200);
    defer b.deinit();

    try b.pushMode(true, 'o', "alice");
    try b.pushMode(true, 'o', "alice"); // duplicate ignored
    try b.pushMode(true, 'o', "bob");
    try b.pushMode(false, 'o', "bob"); // cancels bob
    try b.pushMode(false, 'v', "carol");
    try b.pushMode(true, 'i', null);
    try b.pushMode(true, 'k', "secret");

    var lines = try b.flushLines(a, "#zig");
    defer {
        for (lines.items) |l| a.free(l);
        lines.deinit(a);
    }

    try std.testing.expectEqual(@as(usize, 2), lines.items.len);
    try std.testing.expectEqualStrings("MODE #zig +o-v+i alice carol", lines.items[0]);
    try std.testing.expectEqualStrings("MODE #zig +k secret", lines.items[1]);
}
