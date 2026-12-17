// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop bind table registry (`src/tclhash.h` / `src/tclhash.c` parity).
//! Supports native Zig handlers, pure-Zig Tcl procs, and CPython callbacks,
//! flag-checked dispatch, stackable vs non-stackable tables, `cron`/`%`/`~`
//! wildcard matching, hit counters, and safe deferred garbage collection.

const std = @import("std");
const flags_mod = @import("../core/flags.zig");
const match = @import("../core/match.zig");
const rfc1459 = @import("../core/rfc1459.zig");

pub const MatchMode = enum {
    exact_ci,
    wild_per,
    cron,
};

pub const BindResult = enum(u8) {
    nomatch = 0,
    ok = 1,
    executed = 2,
    quit = 3,
    async_pending = 4,
};

pub const NativeFn = *const fn (ctx: ?*anyopaque, argv: []const []const u8) BindResult;

pub const BindCallback = union(enum) {
    native: struct {
        func: NativeFn,
        ctx: ?*anyopaque = null,
    },
    tcl: []u8, // owned proc/script name
    python: u64, // opaque callback ID registered in python engine

    pub fn deinit(self: *BindCallback, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .tcl => |name| allocator.free(name),
            .native, .python => {},
        }
        self.* = undefined;
    }

    pub fn displayName(self: *const BindCallback, buf: *[64]u8) []const u8 {
        return switch (self.*) {
            .tcl => |s| s,
            .native => "<native>",
            .python => |id| std.fmt.bufPrint(buf, "python:cb#{d}", .{id}) catch "python:cb",
        };
    }

    pub fn matchesName(self: *const BindCallback, pattern: []const u8) bool {
        var buf: [64]u8 = undefined;
        const name = self.displayName(&buf);
        return match.wildMatch(pattern, name);
    }
};

pub const BindEntry = struct {
    id: u64,
    flags: flags_mod.FlagRecord,
    raw_flags: []u8,
    mask: []u8,
    proc_name: []u8, // human name stored alongside callback (e.g. Tcl proc or py:<name>)
    callback: BindCallback,
    hits: u64 = 0,
    deleted: bool = false,

    pub fn deinit(self: *BindEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.raw_flags);
        allocator.free(self.mask);
        allocator.free(self.proc_name);
        self.callback.deinit(allocator);
        self.* = undefined;
    }
};

pub const BindMaskGroup = struct {
    mask: []u8,
    deleted: bool = false,
    entries: std.ArrayList(*BindEntry) = .empty,

    pub fn deinit(self: *BindMaskGroup, allocator: std.mem.Allocator) void {
        for (self.entries.items) |ent| {
            ent.deinit(allocator);
            allocator.destroy(ent);
        }
        self.entries.deinit(allocator);
        allocator.free(self.mask);
        self.* = undefined;
    }
};

pub const BindTable = struct {
    name: []u8,
    stackable: bool,
    match_mode: MatchMode,
    deleted: bool = false,
    groups: std.ArrayList(*BindMaskGroup) = .empty,

    pub fn deinit(self: *BindTable, allocator: std.mem.Allocator) void {
        for (self.groups.items) |grp| {
            grp.deinit(allocator);
            allocator.destroy(grp);
        }
        self.groups.deinit(allocator);
        allocator.free(self.name);
        self.* = undefined;
    }
};

pub const BindView = struct {
    table: []const u8,
    flags: []const u8,
    mask: []const u8,
    hits: u64,
    proc_name: []const u8,
};

pub const MatchedBind = struct {
    entry: *BindEntry,
    table_name: []const u8,
    stackable: bool,
};

pub const PythonDispatchFn = *const fn (ctx: ?*anyopaque, cb_id: u64, args: []const []const u8) BindResult;
pub const TclDispatchFn = *const fn (ctx: ?*anyopaque, proc_name: []const u8, args: []const []const u8) BindResult;

pub const BindRegistry = struct {
    allocator: std.mem.Allocator,
    tables: std.ArrayList(*BindTable) = .empty,
    next_id: u64 = 1,
    dispatch_depth: u32 = 0,
    needs_gc: bool = false,
    exclusive_binds: bool = false,

    tcl_dispatcher: ?TclDispatchFn = null,
    tcl_ctx: ?*anyopaque = null,
    python_dispatcher: ?PythonDispatchFn = null,
    python_ctx: ?*anyopaque = null,

    pub fn init(allocator: std.mem.Allocator) BindRegistry {
        return .{ .allocator = allocator };
    }

    pub fn initDefaults(allocator: std.mem.Allocator) !BindRegistry {
        var reg = BindRegistry.init(allocator);
        errdefer reg.deinit();

        const DefaultSpec = struct { name: []const u8, stackable: bool, mode: MatchMode };
        const defaults = [_]DefaultSpec{
            // Non-stackable command tables
            .{ .name = "dcc", .stackable = false, .mode = .exact_ci },
            .{ .name = "bot", .stackable = false, .mode = .exact_ci },
            .{ .name = "note", .stackable = false, .mode = .exact_ci },
            .{ .name = "msg", .stackable = false, .mode = .exact_ci },
            .{ .name = "pub", .stackable = false, .mode = .exact_ci },
            .{ .name = "fil", .stackable = false, .mode = .exact_ci },
            // Cron table
            .{ .name = "cron", .stackable = true, .mode = .cron },
            // Stackable wildcard/event tables
            .{ .name = "filt", .stackable = true, .mode = .wild_per },
            .{ .name = "unld", .stackable = true, .mode = .wild_per },
            .{ .name = "load", .stackable = true, .mode = .wild_per },
            .{ .name = "link", .stackable = true, .mode = .wild_per },
            .{ .name = "disc", .stackable = true, .mode = .wild_per },
            .{ .name = "nkch", .stackable = true, .mode = .wild_per },
            .{ .name = "away", .stackable = true, .mode = .wild_per },
            .{ .name = "chat", .stackable = true, .mode = .wild_per },
            .{ .name = "act", .stackable = true, .mode = .wild_per },
            .{ .name = "bcst", .stackable = true, .mode = .wild_per },
            .{ .name = "chon", .stackable = true, .mode = .wild_per },
            .{ .name = "chof", .stackable = true, .mode = .wild_per },
            .{ .name = "chpt", .stackable = true, .mode = .wild_per },
            .{ .name = "chjn", .stackable = true, .mode = .wild_per },
            .{ .name = "evnt", .stackable = true, .mode = .wild_per },
            .{ .name = "log", .stackable = true, .mode = .wild_per },
            .{ .name = "die", .stackable = true, .mode = .wild_per },
            .{ .name = "time", .stackable = true, .mode = .wild_per },
            .{ .name = "tls", .stackable = true, .mode = .wild_per },
            .{ .name = "msgm", .stackable = true, .mode = .wild_per },
            .{ .name = "pubm", .stackable = true, .mode = .wild_per },
            .{ .name = "join", .stackable = true, .mode = .wild_per },
            .{ .name = "part", .stackable = true, .mode = .wild_per },
            .{ .name = "nick", .stackable = true, .mode = .wild_per },
            .{ .name = "kick", .stackable = true, .mode = .wild_per },
            .{ .name = "mode", .stackable = true, .mode = .wild_per },
            .{ .name = "sign", .stackable = true, .mode = .wild_per },
            .{ .name = "topc", .stackable = true, .mode = .wild_per },
            .{ .name = "notc", .stackable = true, .mode = .wild_per },
            .{ .name = "raw", .stackable = true, .mode = .wild_per },
            .{ .name = "rawt", .stackable = true, .mode = .wild_per },
            .{ .name = "ctcp", .stackable = true, .mode = .wild_per },
            .{ .name = "ctcr", .stackable = true, .mode = .wild_per },
            .{ .name = "flud", .stackable = true, .mode = .wild_per },
            .{ .name = "wall", .stackable = true, .mode = .wild_per },
            .{ .name = "invt", .stackable = true, .mode = .wild_per },
            .{ .name = "need", .stackable = true, .mode = .wild_per },
            .{ .name = "splt", .stackable = true, .mode = .wild_per },
            .{ .name = "rejn", .stackable = true, .mode = .wild_per },
            .{ .name = "ircaway", .stackable = true, .mode = .wild_per },
            .{ .name = "awaynotify", .stackable = true, .mode = .wild_per },
            .{ .name = "account", .stackable = true, .mode = .wild_per },
            .{ .name = "chghost", .stackable = true, .mode = .wild_per },
            .{ .name = "isupport", .stackable = true, .mode = .wild_per },
            .{ .name = "out", .stackable = true, .mode = .wild_per },
            .{ .name = "monitor", .stackable = true, .mode = .wild_per },
            .{ .name = "stdreply", .stackable = true, .mode = .wild_per },
            .{ .name = "batch", .stackable = true, .mode = .wild_per },
            .{ .name = "rcvd", .stackable = true, .mode = .wild_per },
            .{ .name = "sent", .stackable = true, .mode = .wild_per },
            .{ .name = "lost", .stackable = true, .mode = .wild_per },
            .{ .name = "tout", .stackable = true, .mode = .wild_per },
            .{ .name = "chanset", .stackable = true, .mode = .wild_per },
            .{ .name = "ccht", .stackable = true, .mode = .wild_per },
            .{ .name = "cmsg", .stackable = true, .mode = .wild_per },
            .{ .name = "htgt", .stackable = true, .mode = .wild_per },
            .{ .name = "wspr", .stackable = true, .mode = .wild_per },
            .{ .name = "wspm", .stackable = true, .mode = .wild_per },
            .{ .name = "rmst", .stackable = true, .mode = .wild_per },
            .{ .name = "usst", .stackable = true, .mode = .wild_per },
            .{ .name = "usrntc", .stackable = true, .mode = .wild_per },
            .{ .name = "listen", .stackable = true, .mode = .wild_per },
        };
        for (defaults) |d| {
            _ = try reg.addTable(d.name, d.stackable, d.mode);
        }
        return reg;
    }

    pub fn deinit(self: *BindRegistry) void {
        for (self.tables.items) |tbl| {
            tbl.deinit(self.allocator);
            self.allocator.destroy(tbl);
        }
        self.tables.deinit(self.allocator);
    }

    pub fn findTable(self: *const BindRegistry, name: []const u8) ?*BindTable {
        for (self.tables.items) |tbl| {
            if (!tbl.deleted and std.ascii.eqlIgnoreCase(tbl.name, name)) return tbl;
        }
        return null;
    }

    pub fn addTable(self: *BindRegistry, name: []const u8, stackable: bool, mode: MatchMode) !*BindTable {
        if (self.findTable(name)) |existing| return existing;
        const tbl = try self.allocator.create(BindTable);
        errdefer self.allocator.destroy(tbl);
        tbl.* = .{
            .name = try self.allocator.dupe(u8, name),
            .stackable = stackable,
            .match_mode = mode,
        };
        try self.tables.append(self.allocator, tbl);
        return tbl;
    }

    pub fn removeTable(self: *BindRegistry, name: []const u8) bool {
        const tbl = self.findTable(name) orelse return false;
        tbl.deleted = true;
        self.needs_gc = true;
        if (self.dispatch_depth == 0) self.garbageCollect();
        return true;
    }

    fn parseBindFlags(flag_str: []const u8) flags_mod.FlagRecord {
        var fr = flags_mod.FlagRecord{
            .match = flags_mod.FR_GLOBAL | flags_mod.FR_CHAN | flags_mod.FR_BOT,
        };
        if (flag_str.len == 0 or std.mem.eql(u8, flag_str, "-") or std.mem.eql(u8, flag_str, "-|-")) {
            fr.match |= flags_mod.FR_OR;
            return fr;
        }
        flags_mod.breakDownFlags(flag_str, &fr, null);
        return fr;
    }

    fn findOrCreateGroup(self: *BindRegistry, tbl: *BindTable, mask: []const u8) !*BindMaskGroup {
        for (tbl.groups.items) |grp| {
            if (!grp.deleted and std.ascii.eqlIgnoreCase(grp.mask, mask)) return grp;
        }
        const grp = try self.allocator.create(BindMaskGroup);
        errdefer self.allocator.destroy(grp);
        grp.* = .{
            .mask = try self.allocator.dupe(u8, mask),
        };
        try tbl.groups.append(self.allocator, grp);
        return grp;
    }

    pub fn bind(
        self: *BindRegistry,
        table_name: []const u8,
        flag_str: []const u8,
        mask: []const u8,
        proc_name: []const u8,
        callback: BindCallback,
    ) !u64 {
        const tbl = self.findTable(table_name) orelse return error.UnknownBindTable;
        const grp = try self.findOrCreateGroup(tbl, mask);

        const parsed_flags = parseBindFlags(flag_str);

        if (!tbl.stackable) {
            // Non-stackable bind replaces all existing active entries for the same mask.
            for (grp.entries.items) |ent| {
                ent.deleted = true;
            }
            self.needs_gc = true;
        } else {
            // Stackable: avoid duplicating identical (mask, proc_name) entry; update flags/callback.
            for (grp.entries.items) |ent| {
                if (!ent.deleted and std.mem.eql(u8, ent.proc_name, proc_name)) {
                    const rf = try self.allocator.dupe(u8, if (flag_str.len == 0) "-" else flag_str);
                    self.allocator.free(ent.raw_flags);
                    ent.raw_flags = rf;
                    ent.flags = parsed_flags;
                    ent.callback.deinit(self.allocator);
                    ent.callback = callback;
                    return ent.id;
                }
            }
        }

        const id = self.next_id;
        self.next_id += 1;

        const ent = try self.allocator.create(BindEntry);
        errdefer self.allocator.destroy(ent);

        const rf = try self.allocator.dupe(u8, if (flag_str.len == 0) "-" else flag_str);
        errdefer self.allocator.free(rf);
        const m_dup = try self.allocator.dupe(u8, mask);
        errdefer self.allocator.free(m_dup);
        const p_dup = try self.allocator.dupe(u8, proc_name);
        errdefer self.allocator.free(p_dup);

        ent.* = .{
            .id = id,
            .flags = parsed_flags,
            .raw_flags = rf,
            .mask = m_dup,
            .proc_name = p_dup,
            .callback = callback,
        };
        try grp.entries.append(self.allocator, ent);
        if (self.dispatch_depth == 0 and self.needs_gc) self.garbageCollect();
        return id;
    }

    pub fn bindTcl(self: *BindRegistry, table_name: []const u8, flag_str: []const u8, mask: []const u8, proc_name: []const u8) !u64 {
        const cb_name = try self.allocator.dupe(u8, proc_name);
        errdefer self.allocator.free(cb_name);
        return self.bind(table_name, flag_str, mask, proc_name, .{ .tcl = cb_name });
    }

    pub fn bindNative(
        self: *BindRegistry,
        table_name: []const u8,
        flag_str: []const u8,
        mask: []const u8,
        proc_name: []const u8,
        func: NativeFn,
        ctx: ?*anyopaque,
    ) !u64 {
        return self.bind(table_name, flag_str, mask, proc_name, .{ .native = .{ .func = func, .ctx = ctx } });
    }

    pub fn unbind(self: *BindRegistry, table_name: []const u8, mask: []const u8, proc_name: []const u8) bool {
        const tbl = self.findTable(table_name) orelse return false;
        var found = false;
        for (tbl.groups.items) |grp| {
            if (grp.deleted) continue;
            if (!std.ascii.eqlIgnoreCase(grp.mask, mask)) continue;
            for (grp.entries.items) |ent| {
                if (!ent.deleted and std.mem.eql(u8, ent.proc_name, proc_name)) {
                    ent.deleted = true;
                    found = true;
                }
            }
        }
        if (found) {
            self.needs_gc = true;
            if (self.dispatch_depth == 0) self.garbageCollect();
        }
        return found;
    }

    pub fn unbindById(self: *BindRegistry, id: u64) bool {
        var found = false;
        for (self.tables.items) |tbl| {
            if (tbl.deleted) continue;
            for (tbl.groups.items) |grp| {
                if (grp.deleted) continue;
                for (grp.entries.items) |ent| {
                    if (!ent.deleted and ent.id == id) {
                        ent.deleted = true;
                        found = true;
                    }
                }
            }
        }
        if (found) {
            self.needs_gc = true;
            if (self.dispatch_depth == 0) self.garbageCollect();
        }
        return found;
    }

    pub fn garbageCollect(self: *BindRegistry) void {
        if (!self.needs_gc or self.dispatch_depth > 0) return;
        self.needs_gc = false;

        var ti: usize = 0;
        while (ti < self.tables.items.len) {
            const tbl = self.tables.items[ti];
            if (tbl.deleted) {
                _ = self.tables.orderedRemove(ti);
                tbl.deinit(self.allocator);
                self.allocator.destroy(tbl);
                continue;
            }
            var gi: usize = 0;
            while (gi < tbl.groups.items.len) {
                const grp = tbl.groups.items[gi];
                if (!grp.deleted) {
                    var ei: usize = 0;
                    while (ei < grp.entries.items.len) {
                        if (grp.entries.items[ei].deleted) {
                            const ent = grp.entries.orderedRemove(ei);
                            ent.deinit(self.allocator);
                            self.allocator.destroy(ent);
                        } else {
                            ei += 1;
                        }
                    }
                }
                if (grp.deleted or grp.entries.items.len == 0) {
                    _ = tbl.groups.orderedRemove(gi);
                    grp.deinit(self.allocator);
                    self.allocator.destroy(grp);
                } else {
                    gi += 1;
                }
            }
            ti += 1;
        }
    }

    pub fn matchMask(mode: MatchMode, mask: []const u8, text: []const u8) bool {
        return switch (mode) {
            .exact_ci => rfc1459.eql(mask, text),
            .wild_per => match.wildMatchPer(mask, text),
            .cron => match.cronMatch(mask, text),
        };
    }

    /// List binds matching `filter` (table name exact OR wildcard matching table/mask/proc_name,
    /// mirroring Eggdrop `binds [type/mask]`).
    pub fn listBinds(self: *const BindRegistry, allocator: std.mem.Allocator, filter: ?[]const u8) ![]BindView {
        var out: std.ArrayList(BindView) = .empty;
        errdefer out.deinit(allocator);

        for (self.tables.items) |tbl| {
            if (tbl.deleted) continue;
            for (tbl.groups.items) |grp| {
                if (grp.deleted) continue;
                for (grp.entries.items) |ent| {
                    if (ent.deleted) continue;
                    if (filter) |f| {
                        const matched = std.ascii.eqlIgnoreCase(tbl.name, f) or
                            match.wildMatchPer(f, tbl.name) or
                            match.wildMatchPer(f, grp.mask) or
                            match.wildMatchPer(f, ent.proc_name);
                        if (!matched) continue;
                    }
                    try out.append(allocator, .{
                        .table = tbl.name,
                        .flags = ent.raw_flags,
                        .mask = grp.mask,
                        .hits = ent.hits,
                        .proc_name = ent.proc_name,
                    });
                }
            }
        }
        return out.toOwnedSlice(allocator);
    }

    pub fn trigger(
        self: *BindRegistry,
        table_name: []const u8,
        match_str: []const u8,
        user_flags: *const flags_mod.FlagRecord,
        flag_opts: flags_mod.FlagCheckOpts,
        args: []const []const u8,
    ) BindResult {
        const tbl = self.findTable(table_name) orelse return .nomatch;

        self.dispatch_depth += 1;
        defer {
            self.dispatch_depth -= 1;
            if (self.dispatch_depth == 0 and self.needs_gc) self.garbageCollect();
        }

        // Snapshot matching active entries so callbacks calling bind/unbind don't invalidate iteration.
        var matched: std.ArrayList(*BindEntry) = .empty;
        defer matched.deinit(self.allocator);

        for (tbl.groups.items) |grp| {
            if (grp.deleted) continue;
            if (!matchMask(tbl.match_mode, grp.mask, match_str)) continue;
            for (grp.entries.items) |ent| {
                if (ent.deleted) continue;
                if (!flags_mod.flagrecOk(&ent.flags, user_flags, flag_opts)) continue;
                matched.append(self.allocator, ent) catch return .nomatch;
                if (!tbl.stackable) break;
            }
            if (!tbl.stackable and matched.items.len > 0) break;
        }

        if (matched.items.len == 0) return .nomatch;

        var final_res: BindResult = .ok;
        for (matched.items) |ent| {
            if (ent.deleted) continue;
            ent.hits += 1;
            const res = switch (ent.callback) {
                .native => |n| n.func(n.ctx, args),
                .tcl => |pname| if (self.tcl_dispatcher) |d| d(self.tcl_ctx, pname, args) else BindResult.ok,
                .python => |cb_id| if (self.python_dispatcher) |d| d(self.python_ctx, cb_id, args) else BindResult.ok,
            };
            if (res == .quit) return .quit;
            if (res == .executed) {
                final_res = .executed;
                if (!tbl.stackable or self.exclusive_binds) return .executed;
            }
        }
        return final_res;
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn testNativeHandler(ctx: ?*anyopaque, args: []const []const u8) BindResult {
    const counter: *usize = @ptrCast(@alignCast(ctx.?));
    counter.* += args.len + 1;
    return .executed;
}

test "BindRegistry stackable vs non-stackable, wildMatchPer, cronMatch, flag filtering, and listBinds" {
    const a = std.testing.allocator;
    var reg = try BindRegistry.initDefaults(a);
    defer reg.deinit();

    try std.testing.expect(reg.findTable("pub") != null);
    try std.testing.expect(reg.findTable("pubm") != null);
    try std.testing.expect(reg.findTable("cron") != null);
    try std.testing.expect(reg.findTable("ccht") != null);

    var hits_sum: usize = 0;

    // Non-stackable `pub`: second bind replaces first for the same trigger
    _ = try reg.bindNative("pub", "o|o", "!ping", "first:ping", testNativeHandler, &hits_sum);
    _ = try reg.bindNative("pub", "o|o", "!ping", "second:ping", testNativeHandler, &hits_sum);

    const listed_pub = try reg.listBinds(a, "pub");
    defer a.free(listed_pub);
    try std.testing.expectEqual(@as(usize, 1), listed_pub.len);
    try std.testing.expectEqualStrings("second:ping", listed_pub[0].proc_name);

    // Unprivileged user should NOT trigger `o|o`
    const no_flags = flags_mod.FlagRecord{ .match = flags_mod.FR_GLOBAL | flags_mod.FR_CHAN };
    try std.testing.expectEqual(BindResult.nomatch, reg.trigger("pub", "!ping", &no_flags, .{}, &.{"arg"}));
    try std.testing.expectEqual(@as(usize, 0), hits_sum);

    // Channel op user SHOULD trigger `o|o`
    const op_flags = flags_mod.FlagRecord{
        .match = flags_mod.FR_GLOBAL | flags_mod.FR_CHAN,
        .chan = flags_mod.USER_OP,
    };
    try std.testing.expectEqual(BindResult.executed, reg.trigger("pub", "!PING", &op_flags, .{}, &.{ "#chan", "arg" }));
    try std.testing.expectEqual(@as(usize, 3), hits_sum);

    // Stackable `pubm` with `%` / `~` wildcard
    _ = try reg.bindNative("pubm", "-", "#chan hello ~ world%", "pubm:a", testNativeHandler, &hits_sum);
    _ = try reg.bindNative("pubm", "-", "#chan *", "pubm:b", testNativeHandler, &hits_sum);
    const res_pubm = reg.trigger("pubm", "#chan hello   worldwide", &no_flags, .{}, &.{});
    try std.testing.expectEqual(BindResult.executed, res_pubm);
    try std.testing.expectEqual(@as(usize, 5), hits_sum); // both fired (+1 +1)

    // `cron` bind table
    _ = try reg.bindNative("cron", "-", "*/15 * * * *", "cron:quarter", testNativeHandler, &hits_sum);
    try std.testing.expectEqual(BindResult.executed, reg.trigger("cron", "30 12 01 06 2", &no_flags, .{}, &.{}));
    try std.testing.expectEqual(BindResult.nomatch, reg.trigger("cron", "31 12 01 06 2", &no_flags, .{}, &.{}));

    // Unbind & list filter by proc name
    const filtered = try reg.listBinds(a, "second:*");
    defer a.free(filtered);
    try std.testing.expectEqual(@as(usize, 1), filtered.len);
    try std.testing.expectEqual(@as(u64, 1), filtered[0].hits);

    try std.testing.expect(reg.unbind("pub", "!ping", "second:ping"));
    try std.testing.expect(!reg.unbind("pub", "!ping", "second:ping"));

    // exclusive_binds stops stackable tables after first matching executed bind
    reg.exclusive_binds = true;
    hits_sum = 0;
    const res_ex = reg.trigger("pubm", "#chan hello   worldwide", &no_flags, .{}, &.{});
    try std.testing.expectEqual(BindResult.executed, res_ex);
    try std.testing.expectEqual(@as(usize, 1), hits_sum);
}
