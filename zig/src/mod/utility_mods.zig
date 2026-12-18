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
const dcc = @import("../dcc/root.zig");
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

fn loadBotNotesFile(bot: *script.egg_api.BotState, path: []const u8) void {
    if (path.len == 0 or !store.backend.fileExists(path)) return;
    const raw = store.backend.readFileAlloc(bot.allocator, path, 4 * 1024 * 1024) catch return;
    defer bot.allocator.free(raw);
    for (bot.notes_box.items) |n| {
        bot.allocator.free(n.from);
        bot.allocator.free(n.to);
        bot.allocator.free(n.msg);
    }
    bot.notes_box.clearRetainingCapacity();

    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line| {
        var rest = core.misc.rmSpace(line);
        if (rest.len == 0) continue;
        const to = core.misc.newSplit(&rest);
        const from = core.misc.newSplit(&rest);
        const ts_s = core.misc.newSplit(&rest);
        const msg = if (rest.len > 0 and rest[0] == ':') rest[1..] else rest;
        const ts = std.fmt.parseInt(i64, ts_s, 10) catch 0;
        bot.notes_box.append(bot.allocator, .{
            .from = bot.allocator.dupe(u8, from) catch continue,
            .to = bot.allocator.dupe(u8, to) catch continue,
            .msg = bot.allocator.dupe(u8, msg) catch continue,
            .timestamp = ts,
        }) catch {};
    }
}

fn saveBotNotesFile(bot: *const script.egg_api.BotState, path: []const u8) void {
    if (path.len == 0) return;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(bot.allocator);
    for (bot.notes_box.items) |n| {
        out.print(bot.allocator, "{s} {s} {d} :{s}\n", .{ n.to, n.from, n.timestamp, n.msg }) catch return;
    }
    store.backend.atomicWriteFile(bot.allocator, path, out.items, 0o600) catch {};
}

fn dccNotes(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const ns: *NoteStore = @ptrCast(@alignCast(ctx.?));
    const bot = ns.mgr.bot;
    if (args.len < 2) return .executed;
    const handle = args[0];
    const idx_s = args[1];
    var rest = if (args.len >= 3) args[2] else "";
    const sub = core.misc.newSplit(&rest);
    if (std.ascii.eqlIgnoreCase(sub, "read") or sub.len == 0) {
        var found: usize = 0;
        for (bot.notes_box.items) |n| {
            if (std.ascii.eqlIgnoreCase(n.to, handle)) {
                found += 1;
                const line = std.fmt.allocPrint(ns.allocator, "[{d}] From {s}: {s}", .{ found, n.from, n.msg }) catch continue;
                defer ns.allocator.free(line);
                sendDccOut(ns.mgr, idx_s, line);
            }
        }
        if (found == 0) sendDccOut(ns.mgr, idx_s, "You have no notes.");
    } else if (std.ascii.eqlIgnoreCase(sub, "erase")) {
        var cnt: usize = 0;
        var i: usize = 0;
        while (i < bot.notes_box.items.len) {
            if (std.ascii.eqlIgnoreCase(bot.notes_box.items[i].to, handle)) {
                const rem = bot.notes_box.orderedRemove(i);
                bot.allocator.free(rem.from);
                bot.allocator.free(rem.to);
                bot.allocator.free(rem.msg);
                cnt += 1;
            } else i += 1;
        }
        saveBotNotesFile(bot, bot.config.paths.notefile);
        const line = std.fmt.allocPrint(ns.allocator, "Erased {d} note(s).", .{cnt}) catch return .executed;
        defer ns.allocator.free(line);
        sendDccOut(ns.mgr, idx_s, line);
    } else {
        const body = core.misc.rmSpace(rest);
        if (body.len == 0) {
            sendDccOut(ns.mgr, idx_s, "Usage: .notes [read|erase|<handle> <message>]");
            return .executed;
        }
        var count_for_to: usize = 0;
        for (bot.notes_box.items) |n| {
            if (std.ascii.eqlIgnoreCase(n.to, sub)) count_for_to += 1;
        }
        if (count_for_to >= ns.max_notes) {
            sendDccOut(ns.mgr, idx_s, "Mailbox full.");
            return .executed;
        }
        bot.notes_box.append(bot.allocator, .{
            .from = bot.allocator.dupe(u8, handle) catch return .executed,
            .to = bot.allocator.dupe(u8, sub) catch return .executed,
            .msg = bot.allocator.dupe(u8, body) catch return .executed,
            .timestamp = bot.nowSeconds(),
        }) catch {
            sendDccOut(ns.mgr, idx_s, "Failed to store note.");
            return .executed;
        };
        saveBotNotesFile(bot, bot.config.paths.notefile);
        const empty_fr = core.flags.FlagRecord{};
        _ = bot.binds.trigger("note", sub, &empty_fr, .{}, &.{ handle, sub, body });
        sendDccOut(ns.mgr, idx_s, "Note stored.");
    }
    return .executed;
}

fn notesClose(mgr: *reg.ModuleManager, info: *reg.ModuleInfo) void {
    saveBotNotesFile(mgr.bot, mgr.bot.config.paths.notefile);
    _ = mgr.bot.binds.unbind("dcc", "notes", "notes:cmd");
    if (info.ctx) |p| {
        const ns: *NoteStore = @ptrCast(@alignCast(p));
        ns.deinit();
    }
}

fn startNotes(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    loadBotNotesFile(mgr.bot, mgr.bot.config.paths.notefile);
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
    if (args.len >= 4) {
        if (db.mgr.bot.channels.findByDname(args[3])) |crec| {
            if (!crec.flags.seen) return .ok;
        }
        db.record(args[0], args[3], "joined") catch {};
    }
    return .ok;
}

fn onSeenPartSign(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const db: *SeenDb = @ptrCast(@alignCast(ctx.?));
    if (args.len >= 4) {
        if (db.mgr.bot.channels.findByDname(args[3])) |crec| {
            if (!crec.flags.seen) return .ok;
        }
        db.record(args[0], args[3], "left") catch {};
    }
    return .ok;
}

fn onSeenPub(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const db: *SeenDb = @ptrCast(@alignCast(ctx.?));
    if (args.len < 5) return .ok;
    const chan = args[3];
    const who = core.misc.rmSpace(args[4]);
    if (who.len == 0) return .ok;
    var kbuf: [64]u8 = undefined;
    const kn = @min(who.len, kbuf.len);
    for (who[0..kn], 0..) |c, idx| kbuf[idx] = core.rfc1459.toLower(c);
    const msg = if (db.lookup(who)) |e|
        std.fmt.allocPrint(db.allocator, "PRIVMSG {s} :{s} was last seen {s} {s} at {d}.", .{ chan, e.nick, e.action, e.chan, e.when_s }) catch return .ok
    else if (db.mgr.bot.live_seen.get(kbuf[0..kn])) |se|
        std.fmt.allocPrint(db.allocator, "PRIVMSG {s} :{s} was last seen {s} {s} at {d}.", .{ chan, se.nick, se.action, se.chan, se.timestamp }) catch return .ok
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

pub fn buildUptimePacketAlloc(
    allocator: std.mem.Allocator,
    botnick: []const u8,
    server: []const u8,
    start_time_s: i64,
    now_s: i64,
) ![]u8 {
    return std.fmt.allocPrint(allocator, "{s}|{s}|{d}|{d}|Zigdrop 1.10.1", .{
        botnick,
        if (server.len > 0) server else "offline",
        start_time_s,
        now_s,
    });
}

const UptimeBeaconJob = struct {
    pool: *net.worker_pool.WorkerPool,
    host: []u8,
    pkt: []u8,
    prefer_ipv6: bool,

    fn run(raw: *anyopaque) void {
        const j: *UptimeBeaconJob = @ptrCast(@alignCast(raw));
        const alloc = j.pool.threadSafeAllocator();
        defer {
            alloc.free(j.host);
            alloc.free(j.pkt);
            alloc.destroy(j);
        }
        const ip = net.dns.resolveHostSync(alloc, j.host, j.prefer_ipv6) catch return;
        const sock = net.socket.createUdpNonBlocking(core.cidr.IpAddr.parse("0.0.0.0").?, 0) catch return;
        defer net.socket.closeFd(sock.fd);
        _ = net.socket.sendToNonBlocking(sock.fd, ip, 9969, j.pkt) catch {};
    }
};

fn onUptimeHourly(ctx: ?*anyopaque) void {
    const mgr: *reg.ModuleManager = @ptrCast(@alignCast(ctx.?));
    const host = mgr.bot.getVar("uptime-host") orelse "uptime.eggheads.org";
    if (mgr.worker_pool) |wp| {
        const ts_alloc = wp.threadSafeAllocator();
        const job = ts_alloc.create(UptimeBeaconJob) catch return;
        const hdup = ts_alloc.dupe(u8, host) catch {
            ts_alloc.destroy(job);
            return;
        };
        const pkt = buildUptimePacketAlloc(
            ts_alloc,
            mgr.bot.botnick,
            mgr.bot.server_addr,
            mgr.bot.start_time_s,
            mgr.bot.nowSeconds(),
        ) catch {
            ts_alloc.free(hdup);
            ts_alloc.destroy(job);
            return;
        };
        job.* = .{
            .pool = wp,
            .host = hdup,
            .pkt = pkt,
            .prefer_ipv6 = mgr.bot.config.network.prefer_ipv6,
        };
        wp.submit(UptimeBeaconJob.run, job) catch {
            ts_alloc.free(pkt);
            ts_alloc.free(hdup);
            ts_alloc.destroy(job);
        };
        return;
    }
    const ip = net.dns.resolveHostSync(mgr.allocator, host, mgr.bot.config.network.prefer_ipv6) catch return;
    const sock = net.socket.createUdpNonBlocking(core.cidr.IpAddr.parse("0.0.0.0").?, 0) catch return;
    defer net.socket.closeFd(sock.fd);
    const pkt = buildUptimePacketAlloc(
        mgr.allocator,
        mgr.bot.botnick,
        mgr.bot.server_addr,
        mgr.bot.start_time_s,
        mgr.bot.nowSeconds(),
    ) catch return;
    defer mgr.allocator.free(pkt);
    _ = net.socket.sendToNonBlocking(sock.fd, ip, 9969, pkt) catch {};
}

fn uptimeClose(mgr: *reg.ModuleManager, _: *reg.ModuleInfo) void {
    mgr.hooks.delHook(.hourly, onUptimeHourly);
}

fn startUptime(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    try mgr.hooks.addHook(.hourly, onUptimeHourly, mgr);
    return .{ .major = 1, .minor = 3, .close_fn = uptimeClose };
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

pub const WireState = struct {
    allocator: std.mem.Allocator,
    mgr: *reg.ModuleManager,
    key: []u8,

    pub fn deinit(self: *WireState) void {
        self.allocator.free(self.key);
        self.allocator.destroy(self);
    }

    pub fn setKey(self: *WireState, new_key: []const u8) !void {
        const dup = try self.allocator.dupe(u8, new_key);
        self.allocator.free(self.key);
        self.key = dup;
    }
};

fn dccWireKey(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const st: *WireState = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return .executed;
    const new_k = if (args.len >= 3) core.misc.rmSpace(args[2]) else "";
    if (new_k.len > 0) {
        st.setKey(new_k) catch {};
        sendDccOut(st.mgr, args[1], "Wire encryption key updated.");
    } else {
        sendDccOut(st.mgr, args[1], "Usage: .wirekey <passphrase>");
    }
    return .executed;
}

fn dccWire(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const st: *WireState = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return .executed;
    const msg = if (args.len >= 3) core.misc.rmSpace(args[2]) else "";
    if (msg.len == 0) {
        sendDccOut(st.mgr, args[1], "Usage: .wire <message> | .wire decrypt <cipher>");
        return .executed;
    }
    if (std.ascii.startsWithIgnoreCase(msg, "decrypt ")) {
        const cipher = core.misc.rmSpace(msg["decrypt ".len..]);
        const plain = core.password.decryptString(st.allocator, st.key, cipher) catch {
            sendDccOut(st.mgr, args[1], "Failed to decrypt wire message.");
            return .executed;
        };
        defer st.allocator.free(plain);
        const line = std.fmt.allocPrint(st.allocator, "[WIRE plain] {s}", .{plain}) catch return .executed;
        defer st.allocator.free(line);
        sendDccOut(st.mgr, args[1], line);
        return .executed;
    }
    const cipher = core.password.encryptString(st.allocator, st.key, msg, .cbc) catch return .executed;
    defer st.allocator.free(cipher);
    const out = std.fmt.allocPrint(st.allocator, "[WIRE:{s}] {s}", .{ args[0], cipher }) catch return .executed;
    defer st.allocator.free(out);
    if (st.mgr.dcc_mgr) |dm| {
        dm.broadcastPartyline(0, null, out) catch {};
    }
    if (st.mgr.bot.hooks.botnet_chat_fn) |bcf| {
        bcf(st.mgr.bot.hooks.botnet_ctx, 0, args[0], out);
    }
    return .executed;
}

fn wireClose(mgr: *reg.ModuleManager, info: *reg.ModuleInfo) void {
    _ = mgr.bot.binds.unbind("dcc", "wire", "wire:cmd");
    _ = mgr.bot.binds.unbind("dcc", "wirekey", "wire:key");
    if (info.ctx) |p| {
        const st: *WireState = @ptrCast(@alignCast(p));
        st.deinit();
    }
}

fn startWire(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    const st = try mgr.allocator.create(WireState);
    errdefer mgr.allocator.destroy(st);
    st.* = .{
        .allocator = mgr.allocator,
        .mgr = mgr,
        .key = try mgr.allocator.dupe(u8, "eggdrop"),
    };
    _ = try mgr.bot.binds.bindNative("dcc", "-", "wire", "wire:cmd", dccWire, st);
    _ = try mgr.bot.binds.bindNative("dcc", "-", "wirekey", "wire:key", dccWireKey, st);
    return .{ .major = 1, .minor = 0, .close_fn = wireClose, .ctx = st };
}

// ---------------------------------------------------------------------------
// 10. ident.mod (RFC 1413)
// ---------------------------------------------------------------------------

pub const IdentState = struct {
    allocator: std.mem.Allocator,
    mgr: *reg.ModuleManager,
    listener: ?net.socket.ListenerSocket = null,

    pub fn deinit(self: *IdentState) void {
        if (self.listener) |*l| l.deinit();
        self.allocator.destroy(self);
    }

    pub fn listenPort(self: *IdentState, ip: core.cidr.IpAddr, port: u16) !u16 {
        if (self.listener) |*l| l.deinit();
        self.listener = try net.socket.ListenerSocket.bindAndListen(ip, port, 8);
        return self.listener.?.port;
    }

    pub fn step(self: *IdentState) void {
        const l = &(self.listener orelse return);
        while (l.accept() catch null) |acc| {
            defer net.socket.closeFd(acc.fd);
            var buf: [128]u8 = undefined;
            var got: usize = 0;
            for (0..25) |_| {
                if (net.socket.readNonBlocking(acc.fd, buf[got..]) catch null) |n| {
                    if (n == 0) break;
                    got += n;
                    if (std.mem.indexOfScalar(u8, buf[0..got], '\n') != null or got >= buf.len) break;
                }
                net.socket.sleepMs(1);
            }
            const req = std.mem.trim(u8, buf[0..got], " \t\r\n");
            const uname = if (self.mgr.bot.config.bot.username.len > 0) self.mgr.bot.config.bot.username else self.mgr.bot.botnick;
            var out_buf: [256]u8 = undefined;
            const reply = std.fmt.bufPrint(&out_buf, "{s} : USERID : UNIX : {s}\r\n", .{ req, uname }) catch continue;
            _ = net.socket.writeNonBlocking(acc.fd, reply) catch {};
        }
    }

    pub fn queryWithConfigTimeout(
        self: *const IdentState,
        ip: core.cidr.IpAddr,
        ident_port: u16,
        server_port: u16,
        client_port: u16,
    ) ?[]u8 {
        const to_ms: i64 = @as(i64, @max(self.mgr.bot.config.behaviour.ident_timeout, 1)) * 1000;
        return queryIdentSync(self.allocator, ip, ident_port, server_port, client_port, to_ms);
    }
};

pub fn queryIdentSync(
    allocator: std.mem.Allocator,
    ip: core.cidr.IpAddr,
    ident_port: u16,
    server_port: u16,
    client_port: u16,
    timeout_ms: i64,
) ?[]u8 {
    const conn = net.socket.connectNonBlocking(ip, ident_port, null) catch return null;
    defer net.socket.closeFd(conn.fd);
    const deadline = platform.monotonicMillis() + @max(timeout_ms, 200);
    if (!conn.connected) {
        while (platform.monotonicMillis() < deadline) {
            if (net.socket.checkConnectComplete(conn.fd)) |_| break else |_| net.socket.sleepMs(2);
        }
    }
    const q = formatIdentQueryAlloc(allocator, server_port, client_port) catch return null;
    defer allocator.free(q);
    _ = net.socket.writeNonBlocking(conn.fd, q) catch return null;

    var buf: [256]u8 = undefined;
    var got: usize = 0;
    while (platform.monotonicMillis() < deadline) {
        if (net.socket.readNonBlocking(conn.fd, buf[got..]) catch null) |n| {
            if (n == 0) break;
            got += n;
            if (std.mem.indexOfScalar(u8, buf[0..got], '\n') != null or got >= buf.len) break;
        }
        net.socket.sleepMs(2);
    }
    const userid = parseIdentReply(buf[0..got]) orelse return null;
    return allocator.dupe(u8, userid) catch null;
}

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

fn onIdentSecondly(ctx: ?*anyopaque) void {
    const st: *IdentState = @ptrCast(@alignCast(ctx.?));
    st.step();
}

fn identClose(mgr: *reg.ModuleManager, info: *reg.ModuleInfo) void {
    mgr.hooks.delHook(.secondly, onIdentSecondly);
    if (info.ctx) |p| {
        const st: *IdentState = @ptrCast(@alignCast(p));
        st.deinit();
    }
}

fn startIdent(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    const st = try mgr.allocator.create(IdentState);
    errdefer mgr.allocator.destroy(st);
    st.* = .{ .allocator = mgr.allocator, .mgr = mgr };
    if (mgr.bot.getVar("ident-port")) |ps| {
        if (std.fmt.parseUnsigned(u16, ps, 10) catch null) |p| {
            _ = st.listenPort(core.cidr.IpAddr.parse("127.0.0.1").?, p) catch {};
        }
    }
    try mgr.hooks.addHook(.secondly, onIdentSecondly, st);
    return .{ .major = 1, .minor = 0, .close_fn = identClose, .ctx = st };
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

fn tclCompressFile(_: ?*anyopaque, alloc: std.mem.Allocator, args: []const script.egg_api.EggValue) !script.egg_api.EggValue {
    if (args.len < 1) return error.InvalidArgs;
    const src = try args[0].toStringAlloc(alloc);
    defer alloc.free(src);
    const dst = if (args.len > 1) try args[1].toStringAlloc(alloc) else try alloc.dupe(u8, src);
    defer alloc.free(dst);
    const raw = store.backend.readFileAlloc(alloc, src, 32 * 1024 * 1024) catch return .{ .integer = 0 };
    defer alloc.free(raw);
    const gz = try compressGzipAlloc(alloc, raw);
    defer alloc.free(gz);
    store.backend.atomicWriteFile(alloc, dst, gz, 0o600) catch return .{ .integer = 0 };
    return .{ .integer = 1 };
}

fn tclUncompressFile(_: ?*anyopaque, alloc: std.mem.Allocator, args: []const script.egg_api.EggValue) !script.egg_api.EggValue {
    if (args.len < 1) return error.InvalidArgs;
    const src = try args[0].toStringAlloc(alloc);
    defer alloc.free(src);
    const dst = if (args.len > 1) try args[1].toStringAlloc(alloc) else try alloc.dupe(u8, src);
    defer alloc.free(dst);
    const gz = store.backend.readFileAlloc(alloc, src, 32 * 1024 * 1024) catch return .{ .integer = 0 };
    defer alloc.free(gz);
    const plain = decompressGzipAlloc(alloc, gz) catch return .{ .integer = 0 };
    defer alloc.free(plain);
    store.backend.atomicWriteFile(alloc, dst, plain, 0o600) catch return .{ .integer = 0 };
    return .{ .integer = 1 };
}

fn tclIsCompressed(_: ?*anyopaque, alloc: std.mem.Allocator, args: []const script.egg_api.EggValue) !script.egg_api.EggValue {
    if (args.len < 1) return error.InvalidArgs;
    const src = try args[0].toStringAlloc(alloc);
    defer alloc.free(src);
    const data = store.backend.readFileAlloc(alloc, src, 64 * 1024) catch return .{ .integer = 2 };
    defer alloc.free(data);
    return .{ .integer = if (isGzipMagic(data)) 1 else 0 };
}

fn compressClose(mgr: *reg.ModuleManager, _: *reg.ModuleInfo) void {
    if (mgr.bot.hooks.rem_script_cmd_fn) |rf| {
        const sctx = mgr.bot.hooks.script_ctx orelse mgr.bot.hooks.ctx;
        rf(sctx, "compressfile");
        rf(sctx, "uncompressfile");
        rf(sctx, "iscompressed");
    }
}

fn startCompress(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    if (mgr.bot.hooks.add_script_cmd_fn) |af| {
        const sctx = mgr.bot.hooks.script_ctx orelse mgr.bot.hooks.ctx;
        try af(sctx, "compressfile", tclCompressFile, mgr);
        try af(sctx, "uncompressfile", tclUncompressFile, mgr);
        try af(sctx, "iscompressed", tclIsCompressed, mgr);
    }
    return .{ .major = 1, .minor = 2, .close_fn = compressClose };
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

pub fn stepTransfers(mgr: *reg.ModuleManager) void {
    const dm = mgr.dcc_mgr orelse return;
    var chunk: [16384]u8 = undefined;
    var i: usize = 0;
    while (i < dm.entries.items.len) {
        const e = dm.entries.items[i];
        if (e.dtype != .send and e.dtype != .get) {
            i += 1;
            continue;
        }
        if (e.dtype == .send and !e.xfer_listening and e.fd >= 0 and e.xfer_fd >= 0) {
            // Drain incoming 4-byte BE ACKs
            var ack_buf: [4]u8 = undefined;
            while (net.socket.readNonBlocking(e.fd, &ack_buf) catch null) |an| {
                if (an == 4) e.xfer_ack = DccTransfer.decodeAck(ack_buf) else break;
            }
            var rounds: usize = 0;
            while (e.xfer_offset < e.xfer_size and rounds < 4) : (rounds += 1) {
                const n = std.posix.read(e.xfer_fd, &chunk) catch 0;
                if (n == 0) break;
                dm.sendRawIdx(e.idx, chunk[0..n]) catch break;
                mgr.bot.traffic.recordOut(.transfer, n);
                e.xfer_offset += n;
            }
            if (e.xfer_offset >= e.xfer_size and e.write_q.isEmpty()) {
                const empty_fr = core.flags.FlagRecord{};
                const fname = e.xfer_file orelse "";
                _ = mgr.bot.binds.trigger("sent", fname, &empty_fr, .{}, &.{ e.nick, fname });
                dm.closeEntry(e.idx, null);
                continue;
            }
        } else if (e.dtype == .get and !e.xfer_resume_pending and e.fd >= 0 and e.xfer_fd >= 0) {
            while (net.socket.readNonBlocking(e.fd, &chunk) catch null) |gn| {
                if (gn == 0) break;
                _ = std.posix.system.write(e.xfer_fd, chunk[0..gn].ptr, gn);
                mgr.bot.traffic.recordIn(.transfer, gn);
                e.xfer_offset += gn;
                const ack = DccTransfer.encodeAck(@truncate(e.xfer_offset));
                dm.sendRawIdx(e.idx, &ack) catch {};
                if (gn < chunk.len) break;
            }
            if (e.xfer_size > 0 and e.xfer_offset >= e.xfer_size) {
                const empty_fr = core.flags.FlagRecord{};
                const fname = e.xfer_file orelse "";
                _ = mgr.bot.binds.trigger("rcvd", fname, &empty_fr, .{}, &.{ e.nick, fname });
                dm.closeEntry(e.idx, null);
                continue;
            }
        }
        i += 1;
    }
}

fn onTransferSecondly(ctx: ?*anyopaque) void {
    const mgr: *reg.ModuleManager = @ptrCast(@alignCast(ctx.?));
    stepTransfers(mgr);
}

fn dccStat(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const mgr: *reg.ModuleManager = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return .executed;
    const dm = mgr.dcc_mgr orelse return .executed;
    var count: usize = 0;
    for (dm.entries.items) |e| {
        if (e.dtype == .send or e.dtype == .get) {
            count += 1;
            const msg = std.fmt.allocPrint(mgr.allocator, "  [{d}] {s} {s}: {d}/{d} bytes", .{
                e.idx, @tagName(e.dtype), e.xfer_file orelse "?", e.xfer_offset, e.xfer_size,
            }) catch continue;
            defer mgr.allocator.free(msg);
            sendDccOut(mgr, args[1], msg);
        }
    }
    if (count == 0) sendDccOut(mgr, args[1], "No active file transfers.");
    return .executed;
}

fn dccCancel(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const mgr: *reg.ModuleManager = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return .executed;
    const dm = mgr.dcc_mgr orelse return .executed;
    const pattern = if (args.len >= 3) core.misc.rmSpace(args[2]) else "*";
    var cancelled: usize = 0;
    var i: usize = 0;
    while (i < dm.entries.items.len) {
        const e = dm.entries.items[i];
        if ((e.dtype == .send or e.dtype == .get) and core.match.wildMatchPer(pattern, e.xfer_file orelse "")) {
            dm.closeEntry(e.idx, null);
            cancelled += 1;
        } else i += 1;
    }
    const msg = std.fmt.allocPrint(mgr.allocator, "Cancelled {d} transfer(s).", .{cancelled}) catch return .executed;
    defer mgr.allocator.free(msg);
    sendDccOut(mgr, args[1], msg);
    return .executed;
}

fn tclDccSend(ctx: ?*anyopaque, alloc: std.mem.Allocator, args: []const script.egg_api.EggValue) !script.egg_api.EggValue {
    const mgr: *reg.ModuleManager = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return error.InvalidArgs;
    const fname = try args[0].toStringAlloc(alloc);
    defer alloc.free(fname);
    const nick = try args[1].toStringAlloc(alloc);
    defer alloc.free(nick);
    const fd = std.posix.openat(std.posix.AT.FDCWD, fname, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch return .{ .integer = 4 };
    errdefer net.socket.closeFd(fd);
    const end_off = std.posix.system.lseek(fd, 0, std.posix.SEEK.END);
    _ = std.posix.system.lseek(fd, 0, std.posix.SEEK.SET);
    const size: u64 = if (end_off > 0) @intCast(end_off) else 0;

    const dm = mgr.dcc_mgr orelse return .{ .integer = 3 };
    const le = try dm.addListener(core.cidr.IpAddr.parse("0.0.0.0").?, 0, false, .users, null);
    le.dtype = .send;
    le.xfer_listening = true;
    le.xfer_fd = fd;
    le.xfer_size = size;
    le.xfer_offset = 0;
    le.xfer_started_ms = platform.realtimeMillis();
    le.xfer_is_send = true;
    try le.setNick(nick);
    try le.setXferFile(std.fs.path.basename(fname));

    const ip_u32 = dm.advertisedIpv4U32();
    const line = try std.fmt.allocPrint(alloc, "PRIVMSG {s} :\x01DCC SEND {s} {d} {d} {d}\x01", .{
        nick, std.fs.path.basename(fname), ip_u32, le.port, size,
    });
    defer alloc.free(line);
    try mgr.bot.enqueueLine(.help, line);
    return .{ .integer = 0 };
}

fn transferClose(mgr: *reg.ModuleManager, _: *reg.ModuleInfo) void {
    mgr.hooks.delHook(.secondly, onTransferSecondly);
    mgr.hooks.delHook(.post_select, onTransferSecondly);
    _ = mgr.bot.binds.unbind("dcc", "dccstat", "transfer:stat");
    _ = mgr.bot.binds.unbind("dcc", "cancel", "transfer:cancel");
    if (mgr.bot.hooks.rem_script_cmd_fn) |rf| rf(mgr.bot.hooks.script_ctx orelse mgr.bot.hooks.ctx, "dccsend");
}

fn startTransfer(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    _ = try mgr.bot.binds.bindNative("dcc", "-", "dccstat", "transfer:stat", dccStat, mgr);
    _ = try mgr.bot.binds.bindNative("dcc", "-", "cancel", "transfer:cancel", dccCancel, mgr);
    try mgr.hooks.addHook(.secondly, onTransferSecondly, mgr);
    try mgr.hooks.addHook(.post_select, onTransferSecondly, mgr);
    if (mgr.bot.hooks.add_script_cmd_fn) |af| {
        try af(mgr.bot.hooks.script_ctx orelse mgr.bot.hooks.ctx, "dccsend", tclDccSend, mgr);
    }
    return .{ .major = 2, .minor = 3, .close_fn = transferClose };
}

// ---------------------------------------------------------------------------
// 13. filesys.mod (`src/mod/filesys.mod/`)
// ---------------------------------------------------------------------------

pub const FileSys = struct {
    allocator: std.mem.Allocator,
    root_dir: []u8,
    cwd: []u8,
    descriptions: std.StringHashMapUnmanaged([]u8) = .{},
    owners: std.StringHashMapUnmanaged([]u8) = .{},
    gots: std.StringHashMapUnmanaged(u64) = .{},
    links: std.StringHashMapUnmanaged([]u8) = .{},
    dir_flags: std.StringHashMapUnmanaged([]u8) = .{},

    pub fn init(allocator: std.mem.Allocator, root_dir: []const u8) !FileSys {
        return .{
            .allocator = allocator,
            .root_dir = try allocator.dupe(u8, std.mem.trimEnd(u8, root_dir, "/")),
            .cwd = try allocator.dupe(u8, ""),
        };
    }

    fn freeStrMap(allocator: std.mem.Allocator, map: *std.StringHashMapUnmanaged([]u8)) void {
        var it = map.iterator();
        while (it.next()) |e| {
            allocator.free(e.key_ptr.*);
            allocator.free(e.value_ptr.*);
        }
        map.deinit(allocator);
    }

    fn putStrMap(self: *FileSys, map: *std.StringHashMapUnmanaged([]u8), key: []const u8, val: []const u8) !void {
        const k = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(k);
        const v = try self.allocator.dupe(u8, val);
        errdefer self.allocator.free(v);
        if (map.fetchRemove(key)) |kv| {
            self.allocator.free(kv.key);
            self.allocator.free(kv.value);
        }
        try map.put(self.allocator, k, v);
    }

    pub fn deinit(self: *FileSys) void {
        self.allocator.free(self.root_dir);
        self.allocator.free(self.cwd);
        freeStrMap(self.allocator, &self.descriptions);
        freeStrMap(self.allocator, &self.owners);
        freeStrMap(self.allocator, &self.links);
        freeStrMap(self.allocator, &self.dir_flags);
        var git = self.gots.iterator();
        while (git.next()) |e| self.allocator.free(e.key_ptr.*);
        self.gots.deinit(self.allocator);
    }

    /// Resolve relative virtual path safely inside `root_dir`, rejecting any `..` escape or NUL byte.
    pub fn resolveSafePathAlloc(self: *const FileSys, rel: []const u8) ![]u8 {
        return self.resolveSafeFromCwdAlloc(self.cwd, rel);
    }

    pub fn resolveSafeFromCwdAlloc(self: *const FileSys, cwd_override: []const u8, rel: []const u8) ![]u8 {
        if (std.mem.indexOfScalar(u8, rel, 0) != null) return error.PathTraversalBlocked;
        var segs: std.ArrayList([]const u8) = .empty;
        defer segs.deinit(self.allocator);

        if (!std.mem.startsWith(u8, rel, "/") and cwd_override.len > 0) {
            var cw_it = std.mem.tokenizeScalar(u8, cwd_override, '/');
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
        return out.toOwnedSlice(self.allocator);
    }

    pub fn setDesc(self: *FileSys, rel_path: []const u8, desc: []const u8) !void {
        try self.putStrMap(&self.descriptions, rel_path, desc);
    }

    pub fn getDesc(self: *const FileSys, rel_path: []const u8) ?[]const u8 {
        return self.descriptions.get(rel_path);
    }

    pub fn setOwner(self: *FileSys, rel_path: []const u8, owner: []const u8) !void {
        try self.putStrMap(&self.owners, rel_path, owner);
    }

    pub fn getOwner(self: *const FileSys, rel_path: []const u8) ?[]const u8 {
        return self.owners.get(rel_path);
    }

    pub fn incGots(self: *FileSys, rel_path: []const u8) !void {
        if (self.gots.getPtr(rel_path)) |cnt| {
            cnt.* += 1;
            return;
        }
        const k = try self.allocator.dupe(u8, rel_path);
        errdefer self.allocator.free(k);
        try self.gots.put(self.allocator, k, 1);
    }

    pub fn getGots(self: *const FileSys, rel_path: []const u8) u64 {
        return self.gots.get(rel_path) orelse 0;
    }

    pub fn setLink(self: *FileSys, rel_path: []const u8, target: []const u8) !void {
        try self.putStrMap(&self.links, rel_path, target);
    }

    pub fn getLink(self: *const FileSys, rel_path: []const u8) ?[]const u8 {
        return self.links.get(rel_path);
    }

    pub fn setFlags(self: *FileSys, rel_path: []const u8, flags: []const u8) !void {
        try self.putStrMap(&self.dir_flags, rel_path, flags);
    }

    pub fn getFlags(self: *const FileSys, rel_path: []const u8) ?[]const u8 {
        return self.dir_flags.get(rel_path);
    }
};

pub const FilesysState = struct {
    allocator: std.mem.Allocator,
    mgr: *reg.ModuleManager,
    fs: FileSys,
    hidden: std.StringHashMapUnmanaged(void) = .{},

    pub fn deinit(self: *FilesysState) void {
        var it = self.hidden.iterator();
        while (it.next()) |e| self.allocator.free(e.key_ptr.*);
        self.hidden.deinit(self.allocator);
        self.fs.deinit();
        self.allocator.destroy(self);
    }
};

fn fsJoinCwdRel(alloc: std.mem.Allocator, cwd: []const u8, name: []const u8) ![]u8 {
    const clean_cwd = std.mem.trim(u8, cwd, "/");
    const clean_name = std.mem.trim(u8, name, "/");
    if (clean_cwd.len == 0) return alloc.dupe(u8, clean_name);
    if (clean_name.len == 0) return alloc.dupe(u8, clean_cwd);
    return std.fmt.allocPrint(alloc, "{s}/{s}", .{ clean_cwd, clean_name });
}

fn dccFiles(ctx: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const st: *FilesysState = @ptrCast(@alignCast(ctx.?));
    if (args.len < 2) return .executed;
    const dm = st.mgr.dcc_mgr orelse return .executed;
    const idx = std.fmt.parseInt(i64, args[1], 10) catch return .executed;
    const e = dm.findByIdx(idx) orelse return .executed;
    e.dtype = .files;
    e.setFilesCwd("") catch {};
    const empty_fr = core.flags.FlagRecord{};
    _ = st.mgr.bot.binds.trigger("fil", args[0], &empty_fr, .{}, &.{ args[0], args[1] });
    dm.sendIdx(idx, "Entered file area (/). Commands: .ls .cd .pwd .get .desc .mkdir .rmdir .rm .quit") catch {};
    return .executed;
}

fn dupeZ0(alloc: std.mem.Allocator, s: []const u8) ![:0]u8 {
    const buf = try alloc.allocSentinel(u8, s.len, 0);
    @memcpy(buf, s);
    return buf;
}

fn onFilesysLine(ctx: ?*anyopaque, dm: *dcc.dcc.DccManager, e: *dcc.dcc.DccEntry, line: []const u8, _: ?*net.reactor.Reactor) anyerror!void {
    const st: *FilesysState = @ptrCast(@alignCast(ctx.?));
    const trimmed = core.misc.rmSpace(line);
    if (trimmed.len == 0) return;
    var rest = if (trimmed[0] == '.') trimmed[1..] else trimmed;
    const cmd = core.misc.newSplit(&rest);
    const args = core.misc.rmSpace(rest);

    if (std.ascii.eqlIgnoreCase(cmd, "quit") or std.ascii.eqlIgnoreCase(cmd, "exit")) {
        e.dtype = .chat;
        try dm.sendIdx(e.idx, "*** Returning to party line.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "pwd")) {
        try dm.sendFmtIdx(e.idx, "Current directory: /{s}", .{e.files_cwd});
    } else if (std.ascii.eqlIgnoreCase(cmd, "cd")) {
        const target = if (std.mem.eql(u8, args, "/")) "" else args;
        if (std.mem.eql(u8, target, "")) {
            try e.setFilesCwd("");
            try dm.sendIdx(e.idx, "Changed directory to /");
            return;
        }
        const full = st.fs.resolveSafeFromCwdAlloc(e.files_cwd, target) catch {
            try dm.sendIdx(e.idx, "Invalid path.");
            return;
        };
        defer st.allocator.free(full);
        const rel = if (full.len > st.fs.root_dir.len) std.mem.trim(u8, full[st.fs.root_dir.len..], "/") else "";
        try e.setFilesCwd(rel);
        try dm.sendFmtIdx(e.idx, "Changed directory to /{s}", .{e.files_cwd});
    } else if (std.ascii.eqlIgnoreCase(cmd, "ls")) {
        const dir_path = st.fs.resolveSafeFromCwdAlloc(e.files_cwd, if (args.len > 0) args else ".") catch {
            try dm.sendIdx(e.idx, "Invalid directory.");
            return;
        };
        defer st.allocator.free(dir_path);
        const dir_fd = std.posix.openat(std.posix.AT.FDCWD, dir_path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0) catch {
            try dm.sendIdx(e.idx, "Could not open directory.");
            return;
        };
        defer _ = std.posix.system.close(dir_fd);
        try dm.sendFmtIdx(e.idx, "Listing /{s}:", .{e.files_cwd});
        var dent_buf: [4096]u8 align(@alignOf(std.os.linux.dirent64)) = undefined;
        while (true) {
            const nread = std.os.linux.getdents64(dir_fd, &dent_buf, dent_buf.len);
            if (std.os.linux.errno(nread) != .SUCCESS or nread == 0) break;
            var pos: usize = 0;
            while (pos < nread) {
                const ent: *const std.os.linux.dirent64 = @ptrCast(@alignCast(&dent_buf[pos]));
                const np: [*:0]const u8 = @ptrCast(&ent.name);
                const nm = std.mem.span(np);
                pos += ent.reclen;
                if (std.mem.eql(u8, nm, ".") or std.mem.eql(u8, nm, "..")) continue;
                if (st.hidden.contains(nm)) continue;
                const d = st.fs.getDesc(nm) orelse "";
                try dm.sendFmtIdx(e.idx, "  {s}{s}{s}", .{ nm, if (d.len > 0) " - " else "", d });
            }
        }
    } else if (std.ascii.eqlIgnoreCase(cmd, "mkdir")) {
        const p = st.fs.resolveSafeFromCwdAlloc(e.files_cwd, args) catch return dm.sendIdx(e.idx, "Invalid path.");
        defer st.allocator.free(p);
        const pz = try dupeZ0(st.allocator, p);
        defer st.allocator.free(pz);
        const ok = std.os.linux.errno(std.os.linux.mkdir(pz.ptr, 0o755)) == .SUCCESS;
        try dm.sendIdx(e.idx, if (ok) "Directory created." else "Failed to create directory.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "rmdir")) {
        const p = st.fs.resolveSafeFromCwdAlloc(e.files_cwd, args) catch return dm.sendIdx(e.idx, "Invalid path.");
        defer st.allocator.free(p);
        const pz = try dupeZ0(st.allocator, p);
        defer st.allocator.free(pz);
        const ok = std.os.linux.errno(std.os.linux.rmdir(pz.ptr)) == .SUCCESS;
        try dm.sendIdx(e.idx, if (ok) "Directory removed." else "Failed to remove directory.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "rm")) {
        const p = st.fs.resolveSafeFromCwdAlloc(e.files_cwd, args) catch return dm.sendIdx(e.idx, "Invalid path.");
        defer st.allocator.free(p);
        const pz = try dupeZ0(st.allocator, p);
        defer st.allocator.free(pz);
        const ok = std.os.linux.errno(std.os.linux.unlink(pz.ptr)) == .SUCCESS;
        try dm.sendIdx(e.idx, if (ok) "File deleted." else "Failed to delete file.");
    } else if (std.ascii.eqlIgnoreCase(cmd, "desc")) {
        var r2 = args;
        const fname = core.misc.newSplit(&r2);
        const desc = core.misc.rmSpace(r2);
        if (fname.len == 0) return dm.sendIdx(e.idx, "Usage: .desc <file> <description>");
        try st.fs.setDesc(fname, desc);
        try dm.sendFmtIdx(e.idx, "Description set for {s}.", .{fname});
    } else {
        try dm.sendFmtIdx(e.idx, "Unknown filesys command '{s}'.", .{cmd});
    }
}

fn fsTclDispatch(ctx: ?*anyopaque, alloc: std.mem.Allocator, name: []const u8, args: []const script.egg_api.EggValue) !script.egg_api.EggValue {
    const st: *FilesysState = @ptrCast(@alignCast(ctx.?));
    const EV = script.egg_api.EggValue;
    if (std.mem.eql(u8, name, "getpwd")) {
        return try EV.cloneStr(alloc, st.fs.cwd);
    } else if (std.mem.eql(u8, name, "setpwd")) {
        if (args.len < 1) return error.InvalidArgs;
        const d = try args[0].toStringAlloc(alloc);
        defer alloc.free(d);
        const p = try st.fs.resolveSafePathAlloc(d);
        defer st.allocator.free(p);
        const rel = if (p.len > st.fs.root_dir.len) std.mem.trim(u8, p[st.fs.root_dir.len..], "/") else "";
        const cdup = try st.fs.allocator.dupe(u8, rel);
        st.fs.allocator.free(st.fs.cwd);
        st.fs.cwd = cdup;
        return try EV.cloneStr(alloc, st.fs.cwd);
    } else if (std.mem.eql(u8, name, "setdesc")) {
        if (args.len < 2) return error.InvalidArgs;
        const f = try args[0].toStringAlloc(alloc);
        defer alloc.free(f);
        const d = try args[1].toStringAlloc(alloc);
        defer alloc.free(d);
        try st.fs.setDesc(f, d);
        return .none;
    } else if (std.mem.eql(u8, name, "getdesc")) {
        if (args.len < 1) return error.InvalidArgs;
        const f = try args[0].toStringAlloc(alloc);
        defer alloc.free(f);
        return try EV.cloneStr(alloc, st.fs.getDesc(f) orelse "");
    } else if (std.mem.eql(u8, name, "mkdir")) {
        if (args.len < 1) return error.InvalidArgs;
        const d = try args[0].toStringAlloc(alloc);
        defer alloc.free(d);
        const p = try st.fs.resolveSafePathAlloc(d);
        defer st.allocator.free(p);
        const pz = try dupeZ0(alloc, p);
        defer alloc.free(pz);
        return .{ .integer = if (std.os.linux.errno(std.os.linux.mkdir(pz.ptr, 0o755)) == .SUCCESS) 0 else 1 };
    } else if (std.mem.eql(u8, name, "rmdir")) {
        if (args.len < 1) return error.InvalidArgs;
        const d = try args[0].toStringAlloc(alloc);
        defer alloc.free(d);
        const p = try st.fs.resolveSafePathAlloc(d);
        defer st.allocator.free(p);
        const pz = try dupeZ0(alloc, p);
        defer alloc.free(pz);
        return .{ .integer = if (std.os.linux.errno(std.os.linux.rmdir(pz.ptr)) == .SUCCESS) 0 else 1 };
    } else if (std.mem.eql(u8, name, "mv") or std.mem.eql(u8, name, "cp")) {
        if (args.len < 2) return error.InvalidArgs;
        const s = try args[0].toStringAlloc(alloc);
        defer alloc.free(s);
        const d = try args[1].toStringAlloc(alloc);
        defer alloc.free(d);
        const sp = try st.fs.resolveSafePathAlloc(s);
        defer st.allocator.free(sp);
        const dp = try st.fs.resolveSafePathAlloc(d);
        defer st.allocator.free(dp);
        if (std.mem.eql(u8, name, "mv")) {
            const sz = try dupeZ0(alloc, sp);
            defer alloc.free(sz);
            const dz = try dupeZ0(alloc, dp);
            defer alloc.free(dz);
            return .{ .integer = if (std.os.linux.errno(std.os.linux.rename(sz.ptr, dz.ptr)) == .SUCCESS) 0 else 1 };
        } else {
            const data = store.backend.readFileAlloc(alloc, sp, 16 * 1024 * 1024) catch return .{ .integer = 1 };
            defer alloc.free(data);
            store.backend.atomicWriteFile(alloc, dp, data, 0o644) catch return .{ .integer = 1 };
            return .{ .integer = 0 };
        }
    } else if (std.mem.eql(u8, name, "hide") or std.mem.eql(u8, name, "unhide")) {
        if (args.len < 1) return error.InvalidArgs;
        const f = try args[0].toStringAlloc(alloc);
        defer alloc.free(f);
        if (std.mem.eql(u8, name, "hide")) {
            if (!st.hidden.contains(f)) try st.hidden.put(st.allocator, try st.allocator.dupe(u8, f), {});
        } else {
            if (st.hidden.fetchRemove(f)) |kv| st.allocator.free(kv.key);
        }
        return .none;
    } else if (std.mem.eql(u8, name, "getfiles") or std.mem.eql(u8, name, "getdirs")) {
        const sub = if (args.len > 0) try args[0].toStringAlloc(alloc) else try alloc.dupe(u8, ".");
        defer alloc.free(sub);
        const dp = try st.fs.resolveSafePathAlloc(sub);
        defer st.allocator.free(dp);
        const dir_fd = std.posix.openat(std.posix.AT.FDCWD, dp, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0) catch return .{ .list = try alloc.alloc(EV, 0) };
        defer _ = std.posix.system.close(dir_fd);
        const want_dirs = std.mem.eql(u8, name, "getdirs");
        var list: std.ArrayList(EV) = .empty;
        errdefer {
            for (list.items) |*it| it.deinit(alloc);
            list.deinit(alloc);
        }
        var dent_buf: [4096]u8 align(@alignOf(std.os.linux.dirent64)) = undefined;
        while (true) {
            const nread = std.os.linux.getdents64(dir_fd, &dent_buf, dent_buf.len);
            if (std.os.linux.errno(nread) != .SUCCESS or nread == 0) break;
            var pos: usize = 0;
            while (pos < nread) {
                const ent: *const std.os.linux.dirent64 = @ptrCast(@alignCast(&dent_buf[pos]));
                const np: [*:0]const u8 = @ptrCast(&ent.name);
                const nm = std.mem.span(np);
                pos += ent.reclen;
                if (std.mem.eql(u8, nm, ".") or std.mem.eql(u8, nm, "..")) continue;
                const is_dir = ent.type == std.os.linux.DT.DIR;
                if (is_dir == want_dirs) try list.append(alloc, try EV.cloneStr(alloc, nm));
            }
        }
        return .{ .list = try list.toOwnedSlice(alloc) };
    } else if (std.mem.eql(u8, name, "getowner") or std.mem.eql(u8, name, "getlink") or std.mem.eql(u8, name, "getflags")) {
        if (args.len < 1) return error.InvalidArgs;
        const f = try args[0].toStringAlloc(alloc);
        defer alloc.free(f);
        const val = if (std.mem.eql(u8, name, "getowner"))
            st.fs.getOwner(f)
        else if (std.mem.eql(u8, name, "getlink"))
            st.fs.getLink(f)
        else
            st.fs.getFlags(f);
        return try EV.cloneStr(alloc, val orelse "");
    } else if (std.mem.eql(u8, name, "setowner") or std.mem.eql(u8, name, "setlink") or std.mem.eql(u8, name, "setflags")) {
        if (args.len < 2) return error.InvalidArgs;
        const f = try args[0].toStringAlloc(alloc);
        defer alloc.free(f);
        const v = try args[1].toStringAlloc(alloc);
        defer alloc.free(v);
        if (std.mem.eql(u8, name, "setowner")) {
            try st.fs.setOwner(f, v);
        } else if (std.mem.eql(u8, name, "setlink")) {
            try st.fs.setLink(f, v);
        } else {
            try st.fs.setFlags(f, v);
        }
        return .none;
    } else if (std.mem.eql(u8, name, "getgots")) {
        if (args.len < 1) return error.InvalidArgs;
        const f = try args[0].toStringAlloc(alloc);
        defer alloc.free(f);
        return .{ .integer = @intCast(st.fs.getGots(f)) };
    } else if (std.mem.eql(u8, name, "filesend") or std.mem.eql(u8, name, "fileresend")) {
        if (args.len >= 1) {
            const f = try args[0].toStringAlloc(alloc);
            defer alloc.free(f);
            st.fs.incGots(f) catch {};
        }
        return try tclDccSend(st.mgr, alloc, args);
    }
    return .none;
}

fn fsWrap(comptime cname: []const u8) script.egg_api.ScriptExtCmdFn {
    return struct {
        fn call(ctx: ?*anyopaque, alloc: std.mem.Allocator, args: []const script.egg_api.EggValue) !script.egg_api.EggValue {
            return fsTclDispatch(ctx, alloc, cname, args);
        }
    }.call;
}

const FS_TCL_NAMES = [_][]const u8{
    "setpwd",   "getpwd",   "setdesc",  "getdesc",  "getfiles", "getdirs",
    "mkdir",    "rmdir",    "cp",       "mv",       "hide",     "unhide",
    "filesend", "fileresend", "getowner", "setowner", "getgots", "getlink",
    "setlink",  "getflags", "setflags",
};

fn filesysClose(mgr: *reg.ModuleManager, info: *reg.ModuleInfo) void {
    _ = mgr.bot.binds.unbind("dcc", "files", "filesys:cmd");
    if (mgr.dcc_mgr) |dm| {
        if (dm.filesys_cmd_fn == onFilesysLine) {
            dm.filesys_cmd_fn = null;
            dm.filesys_ctx = null;
        }
    }
    if (mgr.bot.hooks.rem_script_cmd_fn) |rf| {
        const sctx = mgr.bot.hooks.script_ctx orelse mgr.bot.hooks.ctx;
        for (FS_TCL_NAMES) |n| rf(sctx, n);
    }
    if (info.ctx) |p| {
        const st: *FilesysState = @ptrCast(@alignCast(p));
        st.deinit();
    }
}

fn startFilesys(mgr: *reg.ModuleManager) !reg.ModuleInitResult {
    try mgr.addDependency("filesys", "transfer", 2, 0);
    const root_dir = mgr.bot.getVar("files-path") orelse ".";
    const st = try mgr.allocator.create(FilesysState);
    errdefer mgr.allocator.destroy(st);
    st.* = .{
        .allocator = mgr.allocator,
        .mgr = mgr,
        .fs = try FileSys.init(mgr.allocator, root_dir),
    };
    _ = try mgr.bot.binds.bindNative("dcc", "-", "files", "filesys:cmd", dccFiles, st);
    if (mgr.dcc_mgr) |dm| {
        dm.filesys_cmd_fn = onFilesysLine;
        dm.filesys_ctx = st;
    }
    if (mgr.bot.hooks.add_script_cmd_fn) |af| {
        const sctx = mgr.bot.hooks.script_ctx orelse mgr.bot.hooks.ctx;
        inline for (FS_TCL_NAMES) |n| {
            try af(sctx, n, fsWrap(n), st);
        }
    }
    return .{ .major = 2, .minor = 1, .close_fn = filesysClose, .ctx = st };
}
