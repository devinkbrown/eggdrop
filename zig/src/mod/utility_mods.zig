// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Pure-Zig implementations of the 13 utility/extension Eggdrop modules:
//! `ctcp`, `console`, `notes`, `seen`, `assoc`, `uptime`, `ident`, `woobie`,
//! `msgcounter`, `compress`, `transfer`, `filesys`, `wire`.

const std = @import("std");
const platform = @import("../substrate/platform.zig");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const store = @import("../store/root.zig");
const script = @import("../script/root.zig");
const reg = @import("registry.zig");

pub fn registerAll(mgr: *reg.ModuleManager) !void {
    try mgr.registerBuiltin("ctcp", startCtcp);
    try mgr.registerBuiltin("console", startConsole);
    try mgr.registerBuiltin("notes", startNotes);
    try mgr.registerBuiltin("seen", startSeen);
    try mgr.registerBuiltin("assoc", startAssoc);
    try mgr.registerBuiltin("uptime", startUptime);
    try mgr.registerBuiltin("ident", startIdent);
    try mgr.registerBuiltin("woobie", startWoobie);
    try mgr.registerBuiltin("msgcounter", startMsgCounter);
    try mgr.registerBuiltin("compress", startCompress);
    try mgr.registerBuiltin("transfer", startTransfer);
    try mgr.registerBuiltin("filesys", startFilesys);
    try mgr.registerBuiltin("wire", startWire);
}

fn sendDccOut(mgr: *reg.ModuleManager, idx_s: []const u8, msg: []const u8) void {
    const idx = std.fmt.parseInt(i64, idx_s, 10) catch -1;
    if (mgr.dcc_mgr) |dm| {
        dm.sendIdx(idx, msg) catch {};
    } else if (mgr.bot.hooks.put_dcc_fn) |pf| {
        pf(mgr.bot.hooks.dcc_ctx orelse mgr.bot.hooks.ctx, idx, msg);
    } else {
        const rec = std.fmt.allocPrint(mgr.bot.allocator, "{d}:{s}", .{ idx, msg }) catch return;
        mgr.bot.dcc_out_log.append(mgr.bot.allocator, rec) catch mgr.bot.allocator.free(rec);
    }
}

// ---------------------------------------------------------------------------
// 1. woobie.mod
// ---------------------------------------------------------------------------

fn dccWoobie(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const mgr: *reg.ModuleManager = @ptrCast(@alignCast(ctx.?));
    if (args.len >= 2) sendDccOut(mgr, args[1], "WOOBIE!");
    return .executed;
}

fn woobieClose(mgr: *reg.ModuleManager, _: *reg.ModuleInfo) void {
    _ = mgr.bot.binds.unbind("dcc", "woobie", "dcc:woobie");
}

fn startWoobie(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    _ = try mgr.bot.binds.bindNative("dcc", "-", "woobie", "dcc:woobie", dccWoobie, mgr);
    return .{ .major = 1, .minor = 0, .close_fn = woobieClose };
}

// ---------------------------------------------------------------------------
// 2. ctcp.mod (`src/mod/ctcp.mod/ctcp.c`)
// ---------------------------------------------------------------------------

fn onCtcp(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const mgr: *reg.ModuleManager = @ptrCast(@alignCast(ctx.?));
    if (args.len < 6) return .ok;
    const nick = args[0];
    const kw = args[4];
    const par = args[5];
    const mode = mgr.bot.config.irc.ctcp_mode;
    if (mode == 2) return .executed; // completely silent

    var reply_buf: [256]u8 = undefined;
    const reply: ?[]const u8 = if (std.ascii.eqlIgnoreCase(kw, "VERSION"))
        (if (mode == 1) "VERSION ircN 8.00 +Eggdrop" else "VERSION Zigdrop 1.10.1")
    else if (std.ascii.eqlIgnoreCase(kw, "PING"))
        std.fmt.bufPrint(&reply_buf, "PING {s}", .{par}) catch null
    else if (std.ascii.eqlIgnoreCase(kw, "TIME"))
        std.fmt.bufPrint(&reply_buf, "TIME {d}", .{mgr.bot.nowSeconds()}) catch null
    else if (std.ascii.eqlIgnoreCase(kw, "CLIENTINFO"))
        "CLIENTINFO VERSION PING TIME CLIENTINFO FINGER USERINFO ECHO"
    else if (std.ascii.eqlIgnoreCase(kw, "FINGER"))
        mgr.bot.config.bot.realname
    else if (std.ascii.eqlIgnoreCase(kw, "USERINFO"))
        mgr.bot.config.bot.admin
    else if (std.ascii.eqlIgnoreCase(kw, "ECHO"))
        std.fmt.bufPrint(&reply_buf, "ECHO {s}", .{par}) catch null
    else
        null;

    if (reply) |r| {
        const line = std.fmt.allocPrint(mgr.allocator, "NOTICE {s} :\x01{s}\x01", .{ nick, r }) catch return .ok;
        defer mgr.allocator.free(line);
        mgr.bot.enqueueLine(.help, line) catch {};
        return .executed;
    }
    return .ok;
}

fn ctcpClose(mgr: *reg.ModuleManager, _: *reg.ModuleInfo) void {
    _ = mgr.bot.binds.unbind("ctcp", "*", "ctcp:handler");
}

fn startCtcp(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    _ = try mgr.bot.binds.bindNative("ctcp", "-", "*", "ctcp:handler", onCtcp, mgr);
    return .{ .major = 1, .minor = 0, .close_fn = ctcpClose };
}

// ---------------------------------------------------------------------------
// 3. console.mod (`src/mod/console.mod/console.c`)
// ---------------------------------------------------------------------------

fn onConsoleChof(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const mgr: *reg.ModuleManager = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return .ok;
    const handle = args[0];
    const idx = std.fmt.parseInt(i64, args[1], 10) catch return .ok;
    const dm = mgr.dcc_mgr orelse return .ok;
    const e = dm.findByIdx(idx) orelse return .ok;
    const u = mgr.bot.users.getByHandle(handle) orelse return .ok;
    var buf: [32]u8 = undefined;
    const hex = std.fmt.bufPrint(&buf, "0x{x}", .{e.console}) catch return .ok;
    u.setXtra("_console", hex) catch {};
    return .ok;
}

fn onConsoleChon(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const mgr: *reg.ModuleManager = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return .ok;
    const handle = args[0];
    const idx = std.fmt.parseInt(i64, args[1], 10) catch return .ok;
    const dm = mgr.dcc_mgr orelse return .ok;
    const e = dm.findByIdx(idx) orelse return .ok;
    const u = mgr.bot.users.getByHandle(handle) orelse return .ok;
    if (u.getXtra("_console")) |val| {
        if (std.mem.startsWith(u8, val, "0x")) {
            e.console = std.fmt.parseUnsigned(u32, val[2..], 16) catch e.console;
        }
    }
    return .ok;
}

fn dccConsoleStore(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const mgr: *reg.ModuleManager = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return .executed;
    _ = onConsoleChof(ctx, args);
    sendDccOut(mgr, args[1], "Stored your console settings.");
    return .executed;
}

fn consoleClose(mgr: *reg.ModuleManager, _: *reg.ModuleInfo) void {
    _ = mgr.bot.binds.unbind("chon", "*", "console:chon");
    _ = mgr.bot.binds.unbind("chof", "*", "console:chof");
    _ = mgr.bot.binds.unbind("dcc", "store", "console:store");
}

fn startConsole(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    _ = try mgr.bot.binds.bindNative("chon", "-", "*", "console:chon", onConsoleChon, mgr);
    _ = try mgr.bot.binds.bindNative("chof", "-", "*", "console:chof", onConsoleChof, mgr);
    _ = try mgr.bot.binds.bindNative("dcc", "-", "store", "console:store", dccConsoleStore, mgr);
    return .{ .major = 1, .minor = 2, .close_fn = consoleClose };
}

// ---------------------------------------------------------------------------
// 4. notes.mod (`src/mod/notes.mod/notes.c`)
// ---------------------------------------------------------------------------

pub const NoteItem = struct {
    from: []u8,
    to: []u8,
    msg: []u8,
    sent_at: i64,

    pub fn deinit(self: *NoteItem, allocator: std.mem.Allocator) void {
        allocator.free(self.from);
        allocator.free(self.to);
        allocator.free(self.msg);
    }
};

pub const NoteStore = struct {
    allocator: std.mem.Allocator,
    mgr: *reg.ModuleManager,
    max_notes: usize = 50,
    note_life_days: u32 = 60,
    items: std.ArrayList(NoteItem) = .empty,

    pub fn deinit(self: *NoteStore) void {
        for (self.items.items) |*n| n.deinit(self.allocator);
        self.items.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub fn storeNote(self: *NoteStore, from: []const u8, to: []const u8, msg: []const u8) !void {
        var count_for_to: usize = 0;
        for (self.items.items) |*n| {
            if (std.ascii.eqlIgnoreCase(n.to, to)) count_for_to += 1;
        }
        if (count_for_to >= self.max_notes) return error.MailboxFull;
        try self.items.append(self.allocator, .{
            .from = try self.allocator.dupe(u8, from),
            .to = try self.allocator.dupe(u8, to),
            .msg = try self.allocator.dupe(u8, msg),
            .sent_at = self.mgr.bot.nowSeconds(),
        });
    }

    pub fn countFor(self: *const NoteStore, to: []const u8) usize {
        var c: usize = 0;
        for (self.items.items) |*n| {
            if (std.ascii.eqlIgnoreCase(n.to, to)) c += 1;
        }
        return c;
    }

    pub fn eraseFor(self: *NoteStore, to: []const u8) usize {
        var erased: usize = 0;
        var i: usize = 0;
        while (i < self.items.items.len) {
            if (std.ascii.eqlIgnoreCase(self.items.items[i].to, to)) {
                var rem = self.items.orderedRemove(i);
                rem.deinit(self.allocator);
                erased += 1;
            } else i += 1;
        }
        return erased;
    }

    pub fn expireOld(self: *NoteStore, now_s: i64) usize {
        const max_age: i64 = @as(i64, self.note_life_days) * 86400;
        var removed: usize = 0;
        var i: usize = 0;
        while (i < self.items.items.len) {
            if ((now_s - self.items.items[i].sent_at) > max_age) {
                var rem = self.items.orderedRemove(i);
                rem.deinit(self.allocator);
                removed += 1;
            } else i += 1;
        }
        return removed;
    }

    pub fn saveToFile(self: *const NoteStore, path: []const u8) !void {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.allocator);
        for (self.items.items) |*n| {
            try out.print(self.allocator, "{s} {s} {d} :{s}\n", .{ n.to, n.from, n.sent_at, n.msg });
        }
        try store.backend.atomicWriteFile(self.allocator, path, out.items, 0o600);
    }

    pub fn loadFromFile(self: *NoteStore, path: []const u8) !void {
        const raw = try store.backend.readFileAlloc(self.allocator, path, 4 * 1024 * 1024);
        defer self.allocator.free(raw);
        for (self.items.items) |*n| n.deinit(self.allocator);
        self.items.clearRetainingCapacity();

        var lines = std.mem.splitScalar(u8, raw, '\n');
        while (lines.next()) |line| {
            var rest = core.misc.rmSpace(line);
            if (rest.len == 0) continue;
            const to = core.misc.newSplit(&rest);
            const from = core.misc.newSplit(&rest);
            const ts_s = core.misc.newSplit(&rest);
            const msg = if (rest.len > 0 and rest[0] == ':') rest[1..] else rest;
            const ts = std.fmt.parseInt(i64, ts_s, 10) catch 0;
            try self.items.append(self.allocator, .{
                .to = try self.allocator.dupe(u8, to),
                .from = try self.allocator.dupe(u8, from),
                .msg = try self.allocator.dupe(u8, msg),
                .sent_at = ts,
            });
        }
    }
};

fn dccNotes(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const ns: *NoteStore = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return .executed;
    const handle = args[0];
    const idx_s = args[1];
    var rest = if (args.len >= 3) args[2] else "";
    const sub = core.misc.newSplit(&rest);
    if (std.ascii.eqlIgnoreCase(sub, "read") or sub.len == 0) {
        var found: usize = 0;
        for (ns.items.items, 0..) |*n, i| {
            if (std.ascii.eqlIgnoreCase(n.to, handle)) {
                found += 1;
                const line = std.fmt.allocPrint(ns.allocator, "[{d}] From {s}: {s}", .{ i + 1, n.from, n.msg }) catch continue;
                defer ns.allocator.free(line);
                sendDccOut(ns.mgr, idx_s, line);
            }
        }
        if (found == 0) sendDccOut(ns.mgr, idx_s, "You have no notes.");
    } else if (std.ascii.eqlIgnoreCase(sub, "erase")) {
        const cnt = ns.eraseFor(handle);
        const line = std.fmt.allocPrint(ns.allocator, "Erased {d} note(s).", .{cnt}) catch return .executed;
        defer ns.allocator.free(line);
        sendDccOut(ns.mgr, idx_s, line);
    } else {
        const body = core.misc.rmSpace(rest);
        ns.storeNote(handle, sub, body) catch {
            sendDccOut(ns.mgr, idx_s, "Failed to store note.");
            return .executed;
        };
        sendDccOut(ns.mgr, idx_s, "Note stored.");
    }
    return .executed;
}

fn notesClose(mgr: *reg.ModuleManager, info: *reg.ModuleInfo) void {
    _ = mgr.bot.binds.unbind("dcc", "notes", "notes:cmd");
    if (info.ctx) |p| {
        const ns: *NoteStore = @ptrCast(@alignCast(p));
        ns.deinit();
    }
}

fn startNotes(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    const ns = try mgr.allocator.create(NoteStore);
    errdefer mgr.allocator.destroy(ns);
    ns.* = .{ .allocator = mgr.allocator, .mgr = mgr };
    _ = try mgr.bot.binds.bindNative("dcc", "-", "notes", "notes:cmd", dccNotes, ns);
    return .{ .major = 2, .minor = 2, .close_fn = notesClose, .ctx = ns };
}

// ---------------------------------------------------------------------------
// 5. seen.mod (`src/mod/seen.mod/seen.c`)
// ---------------------------------------------------------------------------

pub const SeenEntry = struct {
    nick: []u8,
    chan: []u8,
    action: []u8,
    when_s: i64,

    pub fn deinit(self: *SeenEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.nick);
        allocator.free(self.chan);
        allocator.free(self.action);
    }
};

pub const SeenDb = struct {
    allocator: std.mem.Allocator,
    mgr: *reg.ModuleManager,
    entries: std.StringHashMapUnmanaged(SeenEntry) = .{},

    pub fn deinit(self: *SeenDb) void {
        var it = self.entries.iterator();
        while (it.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(self.allocator);
        }
        self.entries.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub fn record(self: *SeenDb, nick: []const u8, chan: []const u8, action: []const u8) !void {
        var lbuf: [64]u8 = undefined;
        const n = @min(nick.len, lbuf.len);
        for (nick[0..n], 0..) |c, i| lbuf[i] = core.rfc1459.toLower(c);
        const key = lbuf[0..n];

        if (self.entries.fetchRemove(key)) |kv| {
            self.allocator.free(kv.key);
            var old = kv.value;
            old.deinit(self.allocator);
        }
        try self.entries.put(self.allocator, try self.allocator.dupe(u8, key), .{
            .nick = try self.allocator.dupe(u8, nick),
            .chan = try self.allocator.dupe(u8, chan),
            .action = try self.allocator.dupe(u8, action),
            .when_s = self.mgr.bot.nowSeconds(),
        });
    }

    pub fn lookup(self: *const SeenDb, nick: []const u8) ?SeenEntry {
        var lbuf: [64]u8 = undefined;
        const n = @min(nick.len, lbuf.len);
        for (nick[0..n], 0..) |c, i| lbuf[i] = core.rfc1459.toLower(c);
        return self.entries.get(lbuf[0..n]);
    }
};

fn onSeenJoin(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const db: *SeenDb = @ptrCast(@alignCast(ctx.?));
    if (args.len >= 4) db.record(args[0], args[3], "joined") catch {};
    return .ok;
}

fn onSeenPartSign(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const db: *SeenDb = @ptrCast(@alignCast(ctx.?));
    if (args.len >= 4) db.record(args[0], args[3], "left") catch {};
    return .ok;
}

fn onSeenPub(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const db: *SeenDb = @ptrCast(@alignCast(ctx.?));
    if (args.len < 5) return .ok;
    const chan = args[3];
    const who = core.misc.rmSpace(args[4]);
    if (who.len == 0) return .ok;
    const msg = if (db.lookup(who)) |e|
        std.fmt.allocPrint(db.allocator, "PRIVMSG {s} :{s} was last seen {s} {s} at {d}.", .{ chan, e.nick, e.action, e.chan, e.when_s }) catch return .ok
    else
        std.fmt.allocPrint(db.allocator, "PRIVMSG {s} :I have not seen {s}.", .{ chan, who }) catch return .ok;
    defer db.allocator.free(msg);
    db.mgr.bot.enqueueLine(.help, msg) catch {};
    return .executed;
}

fn dccSeen(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const db: *SeenDb = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return .executed;
    const target = if (args.len >= 3) core.misc.rmSpace(args[2]) else args[0];
    if (db.lookup(target)) |e| {
        const line = std.fmt.allocPrint(db.allocator, "{s} was last seen {s} {s} at {d}.", .{ e.nick, e.action, e.chan, e.when_s }) catch return .executed;
        defer db.allocator.free(line);
        sendDccOut(db.mgr, args[1], line);
    } else {
        sendDccOut(db.mgr, args[1], "Never seen.");
    }
    return .executed;
}

fn seenClose(mgr: *reg.ModuleManager, info: *reg.ModuleInfo) void {
    _ = mgr.bot.binds.unbind("join", "*", "seen:join");
    _ = mgr.bot.binds.unbind("part", "*", "seen:part");
    _ = mgr.bot.binds.unbind("sign", "*", "seen:sign");
    _ = mgr.bot.binds.unbind("pub", "!seen", "seen:pub");
    _ = mgr.bot.binds.unbind("dcc", "seen", "seen:dcc");
    if (info.ctx) |p| {
        const db: *SeenDb = @ptrCast(@alignCast(p));
        db.deinit();
    }
}

fn startSeen(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    const db = try mgr.allocator.create(SeenDb);
    errdefer mgr.allocator.destroy(db);
    db.* = .{ .allocator = mgr.allocator, .mgr = mgr };
    _ = try mgr.bot.binds.bindNative("join", "-", "*", "seen:join", onSeenJoin, db);
    _ = try mgr.bot.binds.bindNative("part", "-", "*", "seen:part", onSeenPartSign, db);
    _ = try mgr.bot.binds.bindNative("sign", "-", "*", "seen:sign", onSeenPartSign, db);
    _ = try mgr.bot.binds.bindNative("pub", "-", "!seen", "seen:pub", onSeenPub, db);
    _ = try mgr.bot.binds.bindNative("dcc", "-", "seen", "seen:dcc", dccSeen, db);
    return .{ .major = 1, .minor = 2, .close_fn = seenClose, .ctx = db };
}

// ---------------------------------------------------------------------------
// 6. assoc.mod & 7. uptime.mod & 8. msgcounter.mod & 9. wire.mod
// ---------------------------------------------------------------------------

fn dccAssoc(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const mgr: *reg.ModuleManager = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return .executed;
    var rest = if (args.len >= 3) args[2] else "";
    const ch = core.misc.newSplit(&rest);
    const name = core.misc.rmSpace(rest);
    if (ch.len > 0 and name.len > 0) {
        const k = mgr.bot.allocator.dupe(u8, ch) catch return .executed;
        const v = mgr.bot.allocator.dupe(u8, name) catch {
            mgr.bot.allocator.free(k);
            return .executed;
        };
        if (mgr.bot.assocs.fetchRemove(ch)) |kv| {
            mgr.bot.allocator.free(kv.key);
            mgr.bot.allocator.free(kv.value);
        }
        mgr.bot.assocs.put(mgr.bot.allocator, k, v) catch return .executed;
        sendDccOut(mgr, args[1], "Associated partyline channel name.");
    } else {
        sendDccOut(mgr, args[1], "Usage: .assoc <chan> <name>");
    }
    return .executed;
}

fn assocClose(mgr: *reg.ModuleManager, _: *reg.ModuleInfo) void {
    _ = mgr.bot.binds.unbind("dcc", "assoc", "assoc:cmd");
}

fn startAssoc(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    _ = try mgr.bot.binds.bindNative("dcc", "-", "assoc", "assoc:cmd", dccAssoc, mgr);
    return .{ .major = 2, .minor = 0, .close_fn = assocClose };
}

fn startUptime(_: *reg.ModuleManager) !reg.ModuleInitResult {
    return .{ .major = 1, .minor = 3 };
}

pub const MsgCounterState = struct {
    allocator: std.mem.Allocator,
    mgr: *reg.ModuleManager,
    counts: std.StringHashMapUnmanaged(u64) = .{},

    pub fn deinit(self: *MsgCounterState) void {
        var it = self.counts.iterator();
        while (it.next()) |e| self.allocator.free(e.key_ptr.*);
        self.counts.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub fn get(self: *const MsgCounterState, key: []const u8) u64 {
        return self.counts.get(key) orelse 0;
    }
};

fn onMsgCounterPubm(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const st: *MsgCounterState = @ptrCast(@alignCast(ctx.?));
    if (args.len < 4) return .ok;
    const chan = args[3];
    const gop = st.counts.getOrPut(st.allocator, chan) catch return .ok;
    if (!gop.found_existing) {
        gop.key_ptr.* = st.allocator.dupe(u8, chan) catch return .ok;
        gop.value_ptr.* = 0;
    }
    gop.value_ptr.* += 1;
    return .ok;
}

fn dccMsgCount(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const st: *MsgCounterState = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return .executed;
    const ch = if (args.len >= 3) core.misc.rmSpace(args[2]) else "";
    const cnt = st.get(ch);
    const line = std.fmt.allocPrint(st.allocator, "Messages on {s}: {d}", .{ ch, cnt }) catch return .executed;
    defer st.allocator.free(line);
    sendDccOut(st.mgr, args[1], line);
    return .executed;
}

fn msgCounterClose(mgr: *reg.ModuleManager, info: *reg.ModuleInfo) void {
    _ = mgr.bot.binds.unbind("pubm", "*", "msgcounter:pubm");
    _ = mgr.bot.binds.unbind("dcc", "msgcount", "msgcounter:dcc");
    if (info.ctx) |p| {
        const st: *MsgCounterState = @ptrCast(@alignCast(p));
        st.deinit();
    }
}

fn startMsgCounter(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    const st = try mgr.allocator.create(MsgCounterState);
    errdefer mgr.allocator.destroy(st);
    st.* = .{ .allocator = mgr.allocator, .mgr = mgr };
    _ = try mgr.bot.binds.bindNative("pubm", "-", "*", "msgcounter:pubm", onMsgCounterPubm, st);
    _ = try mgr.bot.binds.bindNative("dcc", "-", "msgcount", "msgcounter:dcc", dccMsgCount, st);
    return .{ .major = 1, .minor = 0, .close_fn = msgCounterClose, .ctx = st };
}

fn startWire(_: *reg.ModuleManager) !reg.ModuleInitResult {
    return .{ .major = 1, .minor = 0 };
}

// ---------------------------------------------------------------------------
// 10. ident.mod (RFC 1413)
// ---------------------------------------------------------------------------

pub fn formatIdentQueryAlloc(allocator: std.mem.Allocator, server_port: u16, client_port: u16) ![]u8 {
    return std.fmt.allocPrint(allocator, "{d} , {d}\r\n", .{ server_port, client_port });
}

pub fn parseIdentReply(reply: []const u8) ?[]const u8 {
    // `<sport> , <cport> : USERID : <opsys> : <userid>`
    const clean = std.mem.trimEnd(u8, reply, "\r\n");
    var col_it = std.mem.splitScalar(u8, clean, ':');
    _ = col_it.next() orelse return null; // ports
    const rtype = core.misc.rmSpace(col_it.next() orelse return null);
    if (!std.ascii.eqlIgnoreCase(rtype, "USERID")) return null;
    _ = col_it.next() orelse return null; // opsys
    const userid = core.misc.rmSpace(col_it.next() orelse return null);
    return if (userid.len > 0) userid else null;
}

fn startIdent(_: *reg.ModuleManager) !reg.ModuleInitResult {
    return .{ .major = 1, .minor = 0 };
}

// ---------------------------------------------------------------------------
// 11. compress.mod (Pure-Zig gzip using std.compress.flate)
// ---------------------------------------------------------------------------

pub fn isGzipMagic(bytes: []const u8) bool {
    return bytes.len >= 2 and bytes[0] == 0x1f and bytes[1] == 0x8b;
}

pub fn compressGzipAlloc(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    try aw.writer.ensureUnusedCapacity(64);

    const wbuf = try allocator.alloc(u8, std.compress.flate.max_window_len);
    defer allocator.free(wbuf);

    const comp = try allocator.create(std.compress.flate.Compress);
    defer allocator.destroy(comp);
    comp.* = try std.compress.flate.Compress.init(&aw.writer, wbuf, .gzip, .default);
    try comp.writer.writeAll(data);
    try comp.finish();
    return allocator.dupe(u8, aw.written());
}

pub fn decompressGzipAlloc(allocator: std.mem.Allocator, compressed: []const u8) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();

    var in_r: std.Io.Reader = .fixed(compressed);
    const dec = try allocator.create(std.compress.flate.Decompress);
    defer allocator.destroy(dec);
    dec.* = .init(&in_r, .gzip, &.{});
    _ = try dec.reader.streamRemaining(&aw.writer);
    return allocator.dupe(u8, aw.written());
}

fn startCompress(_: *reg.ModuleManager) !reg.ModuleInitResult {
    return .{ .major = 1, .minor = 2 };
}

// ---------------------------------------------------------------------------
// 12. transfer.mod (`src/mod/transfer.mod/`)
// ---------------------------------------------------------------------------

pub const DccTransfer = struct {
    filename: []const u8,
    total_bytes: u64,
    transferred_bytes: u64 = 0,
    started_at_ms: i64,
    is_send: bool,

    pub fn encodeAck(bytes_acked: u32) [4]u8 {
        var out: [4]u8 = undefined;
        std.mem.writeInt(u32, &out, bytes_acked, .big);
        return out;
    }

    pub fn decodeAck(raw: [4]u8) u32 {
        return std.mem.readInt(u32, &raw, .big);
    }

    pub fn bytesPerSec(self: *const DccTransfer, now_ms: i64) f64 {
        const dt_ms = @max(now_ms - self.started_at_ms, 1);
        return (@as(f64, @floatFromInt(self.transferred_bytes)) * 1000.0) / @as(f64, @floatFromInt(dt_ms));
    }

    pub fn etaSeconds(self: *const DccTransfer, now_ms: i64) u64 {
        const bps = self.bytesPerSec(now_ms);
        if (bps <= 0.0 or self.transferred_bytes >= self.total_bytes) return 0;
        const rem: f64 = @floatFromInt(self.total_bytes - self.transferred_bytes);
        return @intFromFloat(@ceil(rem / bps));
    }
};

fn startTransfer(_: *reg.ModuleManager) !reg.ModuleInitResult {
    return .{ .major = 2, .minor = 3 };
}

// ---------------------------------------------------------------------------
// 13. filesys.mod (`src/mod/filesys.mod/`)
// ---------------------------------------------------------------------------

pub const FileSys = struct {
    allocator: std.mem.Allocator,
    root_dir: []u8,
    cwd: []u8,
    descriptions: std.StringHashMapUnmanaged([]u8) = .{},

    pub fn init(allocator: std.mem.Allocator, root_dir: []const u8) !FileSys {
        return .{
            .allocator = allocator,
            .root_dir = try allocator.dupe(u8, std.mem.trimEnd(u8, root_dir, "/")),
            .cwd = try allocator.dupe(u8, ""),
        };
    }

    pub fn deinit(self: *FileSys) void {
        self.allocator.free(self.root_dir);
        self.allocator.free(self.cwd);
        var it = self.descriptions.iterator();
        while (it.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            self.allocator.free(e.value_ptr.*);
        }
        self.descriptions.deinit(self.allocator);
    }

    /// Resolve relative virtual path safely inside `root_dir`, rejecting any `..` escape or NUL byte.
    pub fn resolveSafePathAlloc(self: *const FileSys, rel: []const u8) ![]u8 {
        if (std.mem.indexOfScalar(u8, rel, 0) != null) return error.PathTraversalBlocked;
        var segs: std.ArrayList([]const u8) = .empty;
        defer segs.deinit(self.allocator);

        if (!std.mem.startsWith(u8, rel, "/") and self.cwd.len > 0) {
            var cw_it = std.mem.tokenizeScalar(u8, self.cwd, '/');
            while (cw_it.next()) |s| try segs.append(self.allocator, s);
        }

        var it = std.mem.tokenizeScalar(u8, rel, '/');
        while (it.next()) |seg| {
            if (std.mem.eql(u8, seg, ".")) continue;
            if (std.mem.eql(u8, seg, "..")) {
                if (segs.items.len == 0) return error.PathTraversalBlocked;
                _ = segs.pop();
            } else {
                try segs.append(self.allocator, seg);
            }
        }

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.allocator);
        try out.appendSlice(self.allocator, self.root_dir);
        for (segs.items) |s| {
            try out.append(self.allocator, '/');
            try out.appendSlice(self.allocator, s);
        }
        if (out.items.len == 0) try out.append(self.allocator, '/');
        return out.toOwnedSlice(allocatorOr(&self.allocator));
    }

    fn allocatorOr(a: *const std.mem.Allocator) std.mem.Allocator {
        return a.*;
    }

    pub fn setDesc(self: *FileSys, rel_path: []const u8, desc: []const u8) !void {
        const k = try self.allocator.dupe(u8, rel_path);
        errdefer self.allocator.free(k);
        const v = try self.allocator.dupe(u8, desc);
        errdefer self.allocator.free(v);
        if (self.descriptions.fetchRemove(rel_path)) |kv| {
            self.allocator.free(kv.key);
            self.allocator.free(kv.value);
        }
        try self.descriptions.put(self.allocator, k, v);
    }

    pub fn getDesc(self: *const FileSys, rel_path: []const u8) ?[]const u8 {
        return self.descriptions.get(rel_path);
    }
};

fn startFilesys(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    try mgr.addDependency("filesys", "transfer", 2, 0);
    return .{ .major = 2, .minor = 1 };
}
