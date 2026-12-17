// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop user database, hostmask/account/certfp lookups, password hashing +
//! transparent Blowfish->PBKDF2 upgrade, flag manipulation, and 1:1 `#4v:`
//! userfile read/write parity (`src/userrec.c`, `src/users.c`, `src/userent.c`).

const std = @import("std");
const flags_mod = @import("../core/flags.zig");
const match = @import("../core/match.zig");
const misc = @import("../core/misc.zig");
const rfc1459 = @import("../core/rfc1459.zig");
const password = @import("../core/password.zig");
const ignores = @import("ignores.zig");
const channels = @import("channels.zig");

pub const HANDLEN: usize = 32;

pub const ChanUserRec = struct {
    channel: []u8,
    flags: u32 = 0,
    udef_flags: u32 = 0,
    laston: i64 = 0,
    info: ?[]u8 = null,

    pub fn deinit(self: *ChanUserRec, allocator: std.mem.Allocator) void {
        allocator.free(self.channel);
        if (self.info) |inf| allocator.free(inf);
        self.* = undefined;
    }
};

pub const BotAddr = struct {
    address: []u8,
    telnet_port: u16 = 0,
    relay_port: u16 = 0,
    ssl_bot: bool = false,
    ssl_relay: bool = false,

    pub fn deinit(self: *BotAddr, allocator: std.mem.Allocator) void {
        allocator.free(self.address);
        self.* = undefined;
    }
};

pub const LastonInfo = struct {
    timestamp: i64 = 0,
    place: []u8,

    pub fn deinit(self: *LastonInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.place);
        self.* = undefined;
    }
};

pub const UserRec = struct {
    allocator: std.mem.Allocator,
    handle: []u8,
    flags: u32 = 0,
    udef_flags: u32 = 0,
    bot_flags: u32 = 0,

    pass: ?[]u8 = null,
    pass2: ?[]u8 = null,
    comment: ?[]u8 = null,
    info: ?[]u8 = null,
    fprint: ?[]u8 = null,
    laston: ?LastonInfo = null,
    botaddr: ?BotAddr = null,

    hosts: std.ArrayList([]u8) = .empty,
    accounts: std.ArrayList([]u8) = .empty,
    xtra: std.StringHashMapUnmanaged([]u8) = .{},
    custom_entries: std.StringHashMapUnmanaged(std.ArrayList([]u8)) = .{},
    chanrecs: std.ArrayList(ChanUserRec) = .empty,

    dirty: bool = false,

    pub fn init(allocator: std.mem.Allocator, handle: []const u8) !UserRec {
        const clamped = if (handle.len > HANDLEN) handle[0..HANDLEN] else handle;
        return .{
            .allocator = allocator,
            .handle = try allocator.dupe(u8, clamped),
        };
    }

    pub fn deinit(self: *UserRec) void {
        self.allocator.free(self.handle);
        if (self.pass) |p| {
            std.crypto.secureZero(u8, p);
            self.allocator.free(p);
        }
        if (self.pass2) |p| {
            std.crypto.secureZero(u8, p);
            self.allocator.free(p);
        }
        if (self.comment) |c| self.allocator.free(c);
        if (self.info) |inf| self.allocator.free(inf);
        if (self.fprint) |fp| self.allocator.free(fp);
        if (self.laston) |*lo| lo.deinit(self.allocator);
        if (self.botaddr) |*ba| ba.deinit(self.allocator);

        for (self.hosts.items) |h| self.allocator.free(h);
        self.hosts.deinit(self.allocator);
        for (self.accounts.items) |acc| self.allocator.free(acc);
        self.accounts.deinit(self.allocator);

        var xit = self.xtra.iterator();
        while (xit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            self.allocator.free(e.value_ptr.*);
        }
        self.xtra.deinit(self.allocator);

        var cit = self.custom_entries.iterator();
        while (cit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            for (e.value_ptr.items) |v| self.allocator.free(v);
            e.value_ptr.deinit(self.allocator);
        }
        self.custom_entries.deinit(self.allocator);

        for (self.chanrecs.items) |*cr| cr.deinit(self.allocator);
        self.chanrecs.deinit(self.allocator);
    }

    pub fn isBot(self: *const UserRec) bool {
        return (self.flags & flags_mod.USER_BOT) != 0;
    }

    pub fn setOptStr(self: *UserRec, slot: *?[]u8, value: ?[]const u8, zero_old: bool) !void {
        if (value) |v| {
            const dup = try self.allocator.dupe(u8, v);
            if (slot.*) |old| {
                if (zero_old) std.crypto.secureZero(u8, old);
                self.allocator.free(old);
            }
            slot.* = dup;
        } else {
            if (slot.*) |old| {
                if (zero_old) std.crypto.secureZero(u8, old);
                self.allocator.free(old);
            }
            slot.* = null;
        }
        self.dirty = true;
    }

    pub fn addHost(self: *UserRec, mask: []const u8) !bool {
        if (mask.len == 0 or std.mem.eql(u8, mask, "none")) return false;
        for (self.hosts.items) |existing| {
            if (rfc1459.eql(existing, mask)) return false;
        }
        try self.hosts.append(self.allocator, try self.allocator.dupe(u8, mask));
        self.dirty = true;
        return true;
    }

    pub fn delHost(self: *UserRec, mask: []const u8) bool {
        for (self.hosts.items, 0..) |existing, idx| {
            if (rfc1459.eql(existing, mask)) {
                self.allocator.free(self.hosts.orderedRemove(idx));
                self.dirty = true;
                return true;
            }
        }
        return false;
    }

    pub fn addAccount(self: *UserRec, account: []const u8) !bool {
        if (account.len == 0 or std.mem.eql(u8, account, "none")) return false;
        for (self.accounts.items) |existing| {
            if (rfc1459.eql(existing, account)) return false;
        }
        try self.accounts.append(self.allocator, try self.allocator.dupe(u8, account));
        self.dirty = true;
        return true;
    }

    pub fn delAccount(self: *UserRec, account: []const u8) bool {
        for (self.accounts.items, 0..) |existing, idx| {
            if (rfc1459.eql(existing, account)) {
                self.allocator.free(self.accounts.orderedRemove(idx));
                self.dirty = true;
                return true;
            }
        }
        return false;
    }

    pub fn setXtra(self: *UserRec, key: []const u8, val: ?[]const u8) !void {
        var existing_key: ?[]const u8 = null;
        var it = self.xtra.iterator();
        while (it.next()) |e| {
            if (std.ascii.eqlIgnoreCase(e.key_ptr.*, key)) {
                existing_key = e.key_ptr.*;
                break;
            }
        }
        if (val) |v| {
            if (existing_key) |ek| {
                if (self.xtra.getPtr(ek)) |slot| {
                    const dup = try self.allocator.dupe(u8, v);
                    self.allocator.free(slot.*);
                    slot.* = dup;
                }
            } else {
                const kdup = try self.allocator.dupe(u8, key);
                errdefer self.allocator.free(kdup);
                const vdup = try self.allocator.dupe(u8, v);
                errdefer self.allocator.free(vdup);
                try self.xtra.put(self.allocator, kdup, vdup);
            }
        } else if (existing_key) |ek| {
            if (self.xtra.fetchRemove(ek)) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value);
            }
        }
        self.dirty = true;
    }

    pub fn getXtra(self: *const UserRec, key: []const u8) ?[]const u8 {
        var it = self.xtra.iterator();
        while (it.next()) |e| {
            if (std.ascii.eqlIgnoreCase(e.key_ptr.*, key)) return e.value_ptr.*;
        }
        return null;
    }

    pub fn appendCustomEntry(self: *UserRec, name: []const u8, value: []const u8) !void {
        if (self.custom_entries.getPtr(name)) |list| {
            try list.append(self.allocator, try self.allocator.dupe(u8, value));
        } else {
            const kdup = try self.allocator.dupe(u8, name);
            errdefer self.allocator.free(kdup);
            var list: std.ArrayList([]u8) = .empty;
            errdefer {
                for (list.items) |it| self.allocator.free(it);
                list.deinit(self.allocator);
            }
            try list.append(self.allocator, try self.allocator.dupe(u8, value));
            try self.custom_entries.put(self.allocator, kdup, list);
        }
        self.dirty = true;
    }

    pub fn getChanRec(self: *UserRec, chan: []const u8) ?*ChanUserRec {
        for (self.chanrecs.items) |*cr| {
            if (rfc1459.eql(cr.channel, chan)) return cr;
        }
        return null;
    }

    pub fn getChanRecConst(self: *const UserRec, chan: []const u8) ?*const ChanUserRec {
        for (self.chanrecs.items) |*cr| {
            if (rfc1459.eql(cr.channel, chan)) return cr;
        }
        return null;
    }

    pub fn getOrAddChanRec(self: *UserRec, chan: []const u8) !*ChanUserRec {
        if (self.getChanRec(chan)) |cr| return cr;
        try self.chanrecs.append(self.allocator, .{
            .channel = try self.allocator.dupe(u8, chan),
        });
        self.dirty = true;
        return &self.chanrecs.items[self.chanrecs.items.len - 1];
    }

    pub fn delChanRec(self: *UserRec, chan: []const u8) bool {
        for (self.chanrecs.items, 0..) |*cr, idx| {
            if (rfc1459.eql(cr.channel, chan)) {
                var removed = self.chanrecs.orderedRemove(idx);
                removed.deinit(self.allocator);
                self.dirty = true;
                return true;
            }
        }
        return false;
    }

    pub fn setLaston(self: *UserRec, ts: i64, place: []const u8) !void {
        const dup = try self.allocator.dupe(u8, place);
        if (self.laston) |*lo| {
            self.allocator.free(lo.place);
            lo.timestamp = ts;
            lo.place = dup;
        } else {
            self.laston = .{ .timestamp = ts, .place = dup };
        }
        self.dirty = true;
    }

    pub fn setBotAddr(self: *UserRec, addr: []const u8, telnet_port: u16, relay_port: u16, ssl_bot: bool, ssl_relay: bool) !void {
        const dup = try self.allocator.dupe(u8, addr);
        if (self.botaddr) |*ba| {
            self.allocator.free(ba.address);
        }
        self.botaddr = .{
            .address = dup,
            .telnet_port = telnet_port,
            .relay_port = relay_port,
            .ssl_bot = ssl_bot,
            .ssl_relay = ssl_relay,
        };
        self.dirty = true;
    }

    pub fn getFlagRecord(self: *const UserRec, chan: ?[]const u8) flags_mod.FlagRecord {
        var fr = flags_mod.FlagRecord{
            .match = flags_mod.FR_GLOBAL | flags_mod.FR_BOT,
            .global = self.flags,
            .udef_global = self.udef_flags,
            .bot = self.bot_flags,
        };
        if (chan) |ch_name| {
            fr.match |= flags_mod.FR_CHAN;
            if (self.getChanRecConst(ch_name)) |cr| {
                fr.chan = cr.flags;
                fr.udef_chan = cr.udef_flags;
            }
        }
        return fr;
    }

    pub fn setFlagRecord(self: *UserRec, fr: *const flags_mod.FlagRecord, chan: ?[]const u8) !void {
        if ((fr.match & flags_mod.FR_GLOBAL) != 0) {
            self.flags = flags_mod.sanityCheck(fr.global & flags_mod.USER_VALID);
            self.udef_flags = fr.udef_global & flags_mod.UDEF_VALID;
        }
        if ((fr.match & flags_mod.FR_BOT) != 0) {
            var b = fr.bot & flags_mod.BOT_VALID;
            _ = flags_mod.botSanityCheck(&b, 0, 0);
            self.bot_flags = b;
        }
        if ((fr.match & flags_mod.FR_CHAN) != 0) {
            if (chan) |ch_name| {
                const cr = try self.getOrAddChanRec(ch_name);
                var cf = fr.chan & flags_mod.CHAN_VALID;
                _ = flags_mod.chanSanityCheck(&cf, 0, 0, self.flags);
                cr.flags = cf;
                cr.udef_flags = fr.udef_chan & flags_mod.UDEF_VALID;
            }
        }
        self.dirty = true;
    }
};

fn hostSpecificityScore(mask: []const u8, host: []const u8) usize {
    if (!match.addrMatch(mask, host, false)) return 0;
    var lit: usize = 0;
    for (mask) |c| {
        if (c != '*' and c != '?' and c != '~' and c != '%') lit += 1;
    }
    // Always return >= 1 when matched even if mask was "*!*@*".
    return lit + 1;
}

fn sortUserCompare(_: void, a: *UserRec, b: *UserRec) bool {
    const a_bot = (a.flags & flags_mod.USER_BOT) != 0;
    const b_bot = (b.flags & flags_mod.USER_BOT) != 0;

    if (a_bot != b_bot) return a_bot; // bots before users

    if (a_bot) {
        inline for (.{ flags_mod.BOT_HUB, flags_mod.BOT_ALT, flags_mod.BOT_LEAF }) |bf| {
            const ah = (a.bot_flags & bf) != 0;
            const bh = (b.bot_flags & bf) != 0;
            if (ah != bh) return ah;
        }
    } else {
        inline for (.{ flags_mod.USER_OWNER, flags_mod.USER_MASTER, flags_mod.USER_OP }) |uf| {
            const ah = (a.flags & uf) != 0;
            const bh = (b.flags & uf) != 0;
            if (ah != bh) return ah;
        }
    }
    return std.ascii.orderIgnoreCase(a.handle, b.handle) == .lt;
}

pub const PasswordVerifyOpts = struct {
    digest: password.Digest = .sha256,
    rounds: u32 = password.default_pbkdf2_rounds,
    auto_upgrade_pbkdf2: bool = true,
    remove_legacy_pass: bool = true,
};

pub const UserDb = struct {
    allocator: std.mem.Allocator,
    users: std.ArrayList(*UserRec) = .empty,
    ignores: ignores.IgnoreList,

    pub fn init(allocator: std.mem.Allocator) UserDb {
        return .{
            .allocator = allocator,
            .ignores = ignores.IgnoreList.init(allocator),
        };
    }

    pub fn deinit(self: *UserDb) void {
        self.clear();
        self.users.deinit(self.allocator);
        self.ignores.deinit();
    }

    pub fn clear(self: *UserDb) void {
        for (self.users.items) |u| {
            u.deinit();
            self.allocator.destroy(u);
        }
        self.users.clearRetainingCapacity();
        self.ignores.clear();
    }

    pub fn count(self: *const UserDb) usize {
        return self.users.items.len;
    }

    pub fn getByHandle(self: *const UserDb, handle: []const u8) ?*UserRec {
        for (self.users.items) |u| {
            if (std.ascii.eqlIgnoreCase(u.handle, handle)) return u;
        }
        return null;
    }

    pub fn addUser(self: *UserDb, handle: []const u8, initial_host: ?[]const u8, initial_flags: u32) !*UserRec {
        if (handle.len == 0) return error.InvalidHandle;
        if (self.getByHandle(handle) != null) return error.DuplicateHandle;

        const u = try self.allocator.create(UserRec);
        errdefer self.allocator.destroy(u);
        u.* = try UserRec.init(self.allocator, handle);
        errdefer u.deinit();

        u.flags = flags_mod.sanityCheck(initial_flags & flags_mod.USER_VALID);
        if (initial_host) |h| {
            if (h.len > 0 and !std.mem.eql(u8, h, "none")) {
                _ = try u.addHost(h);
            }
        }
        u.dirty = true;
        try self.users.append(self.allocator, u);
        return u;
    }

    pub fn delUser(self: *UserDb, handle: []const u8) bool {
        for (self.users.items, 0..) |u, idx| {
            if (std.ascii.eqlIgnoreCase(u.handle, handle)) {
                _ = self.users.orderedRemove(idx);
                u.deinit();
                self.allocator.destroy(u);
                return true;
            }
        }
        return false;
    }

    pub fn changeHandle(self: *UserDb, old_handle: []const u8, new_handle: []const u8) !bool {
        if (new_handle.len == 0 or new_handle.len > HANDLEN) return error.InvalidHandle;
        const u = self.getByHandle(old_handle) orelse return false;
        if (!std.ascii.eqlIgnoreCase(old_handle, new_handle) and self.getByHandle(new_handle) != null) {
            return error.DuplicateHandle;
        }
        const dup = try self.allocator.dupe(u8, new_handle);
        self.allocator.free(u.handle);
        u.handle = dup;
        u.dirty = true;
        return true;
    }

    /// Best-specificity hostmask lookup (`src/userrec.c:get_user_by_host` parity).
    pub fn getByHost(self: *const UserDb, host_raw: []const u8) ?*UserRec {
        const host = misc.rmSpace(host_raw);
        if (host.len == 0) return null;
        var best: ?*UserRec = null;
        var best_score: usize = 0;
        for (self.users.items) |u| {
            for (u.hosts.items) |mask| {
                const score = hostSpecificityScore(mask, host);
                if (score > best_score) {
                    best_score = score;
                    best = u;
                }
            }
        }
        return best;
    }

    pub fn getByAccount(self: *const UserDb, account: []const u8) ?*UserRec {
        if (account.len == 0) return null;
        for (self.users.items) |u| {
            for (u.accounts.items) |acc| {
                if (rfc1459.eql(acc, account)) return u;
            }
        }
        return null;
    }

    pub fn getByCertfp(self: *const UserDb, fp: []const u8) ?*UserRec {
        if (fp.len == 0) return null;
        for (self.users.items) |u| {
            if (u.fprint) |ufp| {
                if (std.ascii.eqlIgnoreCase(ufp, fp)) return u;
            }
        }
        return null;
    }

    pub fn setPassword(self: *UserDb, u: *UserRec, plain: []const u8, digest: password.Digest, rounds: u32) !void {
        if (plain.len == 0 or std.mem.eql(u8, plain, "-")) {
            try u.setOptStr(&u.pass2, null, true);
            try u.setOptStr(&u.pass, null, true);
            return;
        }
        if (u.isBot()) {
            // Bot passwords are stored symmetrically/plaintext in C Eggdrop (`u->flags & USER_BOT`).
            try u.setOptStr(&u.pass, plain, true);
            try u.setOptStr(&u.pass2, null, true);
            return;
        }
        const phc = try password.pbkdf2Encrypt(self.allocator, plain, digest, rounds);
        defer {
            std.crypto.secureZero(u8, phc);
            self.allocator.free(phc);
        }
        try u.setOptStr(&u.pass2, phc, true);
        try u.setOptStr(&u.pass, null, true);
    }

    /// Verify password with 1:1 `u_pass_match` semantics:
    /// `"-"` checks whether password is unset; legacy Blowfish hashes auto-upgrade to PBKDF2.
    pub fn verifyPassword(self: *UserDb, u: *UserRec, candidate: []const u8, opts: PasswordVerifyOpts) bool {
        if (std.mem.eql(u8, candidate, "-")) {
            return u.pass2 == null and u.pass == null;
        }
        if (candidate.len == 0) return false;

        if (u.isBot()) {
            const cmp = u.pass2 orelse (u.pass orelse return false);
            return constantTimeEqual(cmp, candidate);
        }

        if (u.pass2) |p2| {
            return password.verifyPassword(self.allocator, p2, candidate);
        }
        if (u.pass) |p1| {
            if (!password.verifyPassword(self.allocator, p1, candidate)) return false;
            if (opts.auto_upgrade_pbkdf2) {
                if (password.pbkdf2Encrypt(self.allocator, candidate, opts.digest, opts.rounds)) |phc| {
                    defer {
                        std.crypto.secureZero(u8, phc);
                        self.allocator.free(phc);
                    }
                    u.setOptStr(&u.pass2, phc, true) catch {};
                    if (opts.remove_legacy_pass) {
                        u.setOptStr(&u.pass, null, true) catch {};
                    }
                } else |_| {}
            }
            return true;
        }
        return false;
    }

    pub fn sortUsers(self: *UserDb) void {
        std.mem.sort(*UserRec, self.users.items, {}, sortUserCompare);
    }

    pub fn clearAllDirtyFlags(self: *UserDb) void {
        for (self.users.items) |u| u.dirty = false;
    }

    /// Serialize complete `#4v:` userfile matching `src/userrec.c:write_userfile`,
    /// including ignores and channel/global bans/exempts/invites if `chan_db` is given.
    pub fn writeUserfileV4(
        self: *UserDb,
        allocator: std.mem.Allocator,
        chan_db: ?*const channels.ChannelDb,
        botnetnick: []const u8,
    ) ![]u8 {
        self.sortUsers();

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        try out.print(allocator, "#4v: Zigdrop -- {s} -- written\n", .{botnetnick});

        var flag_buf: [192]u8 = undefined;
        for (self.users.items) |u| {
            if (std.ascii.eqlIgnoreCase(u.handle, "-")) continue;

            var gfr = flags_mod.FlagRecord{
                .match = flags_mod.FR_GLOBAL,
                .global = u.flags,
                .udef_global = u.udef_flags,
            };
            const gstr = flags_mod.buildFlags(&flag_buf, &gfr, null);
            try out.print(allocator, "{s:<10} - {s:<24}\n", .{ u.handle, gstr });

            for (u.chanrecs.items) |cr| {
                var cfr = flags_mod.FlagRecord{
                    .match = flags_mod.FR_CHAN,
                    .chan = cr.flags,
                    .udef_chan = cr.udef_flags,
                };
                const cstr = flags_mod.buildFlags(&flag_buf, &cfr, null);
                try out.print(allocator, "! {s:<20} {d} {s:<10} {s}\n", .{
                    cr.channel,
                    cr.laston,
                    cstr,
                    cr.info orelse "",
                });
            }

            if (u.pass) |p| try out.print(allocator, "--PASS {s}\n", .{p});
            if (u.pass2) |p2| try out.print(allocator, "--PASS2 {s}\n", .{p2});
            if (u.comment) |c| try out.print(allocator, "--COMMENT {s}\n", .{c});
            if (u.info) |inf| try out.print(allocator, "--INFO {s}\n", .{inf});
            if (u.fprint) |fp| try out.print(allocator, "--FPRINT {s}\n", .{fp});
            if (u.laston) |lo| try out.print(allocator, "--LASTON {d} {s}\n", .{ lo.timestamp, lo.place });
            if (u.bot_flags != 0) {
                var bfr = flags_mod.FlagRecord{ .match = flags_mod.FR_BOT, .bot = u.bot_flags };
                const bstr = flags_mod.buildFlags(&flag_buf, &bfr, null);
                if (!std.mem.eql(u8, bstr, "-")) {
                    try out.print(allocator, "--BOTFL {s}\n", .{bstr});
                }
            }
            if (u.botaddr) |ba| {
                // Convert ':' -> ';' in address per `src/userent.c:botaddr_write_userfile`
                const esc_addr = try allocator.dupe(u8, ba.address);
                defer allocator.free(esc_addr);
                for (esc_addr) |*ch| {
                    if (ch.* == ':') ch.* = ';';
                }
                try out.print(allocator, "--BOTADDR {s}:{s}{d}/{s}{d}\n", .{
                    esc_addr,
                    @as([]const u8, if (ba.ssl_bot) "+" else ""),
                    ba.telnet_port,
                    @as([]const u8, if (ba.ssl_relay) "+" else ""),
                    ba.relay_port,
                });
            }
            for (u.hosts.items) |h| try out.print(allocator, "--HOSTS {s}\n", .{h});
            for (u.accounts.items) |acc| try out.print(allocator, "--ACCOUNT {s}\n", .{acc});

            var xit = u.xtra.iterator();
            while (xit.next()) |e| {
                try out.print(allocator, "--XTRA {s} {s}\n", .{ e.key_ptr.*, e.value_ptr.* });
            }
            var cit = u.custom_entries.iterator();
            while (cit.next()) |e| {
                for (e.value_ptr.items) |val| {
                    try out.print(allocator, "--{s} {s}\n", .{ e.key_ptr.*, val });
                }
            }
        }

        try self.ignores.writeV4(allocator, &out, botnetnick);

        if (chan_db) |cdb| {
            // Global & channel bans
            if (cdb.global_bans.count() > 0) {
                try out.appendSlice(allocator, channels.MaskKind.ban.globalHeader());
                try cdb.global_bans.writeV4Entries(allocator, &out, .ban, botnetnick);
            }
            for (cdb.channels.items) |ch| {
                if (ch.bans.count() > 0) {
                    try out.print(allocator, "::{s} bans\n", .{ch.dname});
                    try ch.bans.writeV4Entries(allocator, &out, .ban, botnetnick);
                }
            }
            // Global & channel exempts
            if (cdb.global_exempts.count() > 0) {
                try out.appendSlice(allocator, channels.MaskKind.exempt.globalHeader());
                try cdb.global_exempts.writeV4Entries(allocator, &out, .exempt, botnetnick);
            }
            for (cdb.channels.items) |ch| {
                if (ch.exempts.count() > 0) {
                    try out.print(allocator, "&&{s} exempts\n", .{ch.dname});
                    try ch.exempts.writeV4Entries(allocator, &out, .exempt, botnetnick);
                }
            }
            // Global & channel invites
            if (cdb.global_invites.count() > 0) {
                try out.appendSlice(allocator, channels.MaskKind.invite.globalHeader());
                try cdb.global_invites.writeV4Entries(allocator, &out, .invite, botnetnick);
            }
            for (cdb.channels.items) |ch| {
                if (ch.invites.count() > 0) {
                    try out.print(allocator, "$${s} invites\n", .{ch.dname});
                    try ch.invites.writeV4Entries(allocator, &out, .invite, botnetnick);
                }
            }
        }

        return out.toOwnedSlice(allocator);
    }

    /// Parse `#4v:` userfile into this UserDb (and optionally ChannelDb masks).
    pub fn readUserfileV4(self: *UserDb, content: []const u8, chan_db: ?*channels.ChannelDb) !void {
        const TargetSection = enum {
            none,
            user,
            ignore,
            ban_global,
            exempt_global,
            invite_global,
            ban_chan,
            exempt_chan,
            invite_chan,
        };

        var lines = std.mem.splitScalar(u8, content, '\n');
        const header = lines.next() orelse return error.InvalidUserfile;
        if (!std.mem.startsWith(u8, header, "#4v")) return error.InvalidUserfileVersion;

        self.clear();
        if (chan_db) |cdb| {
            cdb.global_bans.clear();
            cdb.global_exempts.clear();
            cdb.global_invites.clear();
            for (cdb.channels.items) |ch| {
                ch.bans.clear();
                ch.exempts.clear();
                ch.invites.clear();
            }
        }

        var sec: TargetSection = .none;
        var cur_user: ?*UserRec = null;
        var cur_chan: ?*channels.ChannelRecord = null;

        while (lines.next()) |raw| {
            const trimmed_right = std.mem.trimEnd(u8, raw, "\r");
            if (trimmed_right.len == 0 or trimmed_right[0] == '#' or trimmed_right[0] == ';') continue;

            var rest: []const u8 = trimmed_right;
            const code = misc.newSplit(&rest);
            rest = misc.rmSpace(rest);

            if (std.mem.eql(u8, code, "-")) {
                switch (sec) {
                    .ignore => try self.ignores.parseV4Entry(rest),
                    .ban_global => if (chan_db) |cdb| try cdb.global_bans.parseV4Entry(rest),
                    .ban_chan => if (cur_chan) |ch| try ch.bans.parseV4Entry(rest),
                    .user => if (cur_user) |u| {
                        var it = std.mem.splitScalar(u8, rest, ',');
                        while (it.next()) |part| {
                            const p = misc.rmSpace(part);
                            if (p.len > 0) _ = try u.addHost(p);
                        }
                    },
                    else => {},
                }
            } else if (std.mem.eql(u8, code, "%")) {
                switch (sec) {
                    .exempt_global => if (chan_db) |cdb| try cdb.global_exempts.parseV4Entry(rest),
                    .exempt_chan => if (cur_chan) |ch| try ch.exempts.parseV4Entry(rest),
                    else => {},
                }
            } else if (std.mem.eql(u8, code, "@")) {
                switch (sec) {
                    .invite_global => if (chan_db) |cdb| try cdb.global_invites.parseV4Entry(rest),
                    .invite_chan => if (cur_chan) |ch| try ch.invites.parseV4Entry(rest),
                    else => {},
                }
            } else if (std.mem.eql(u8, code, "!")) {
                if (cur_user) |u| {
                    var r2 = rest;
                    const chname = misc.newSplit(&r2);
                    const laston_s = misc.newSplit(&r2);
                    const fl = misc.newSplit(&r2);
                    const info = misc.rmSpace(r2);
                    if (chname.len > 0) {
                        var fr = flags_mod.FlagRecord{ .match = flags_mod.FR_CHAN };
                        flags_mod.breakDownFlags(fl, &fr, null);
                        const cr = try u.getOrAddChanRec(chname);
                        cr.laston = std.fmt.parseInt(i64, laston_s, 10) catch 0;
                        cr.flags = fr.chan & flags_mod.CHAN_VALID;
                        cr.udef_flags = fr.udef_chan & flags_mod.UDEF_VALID;
                        if (info.len > 0) {
                            const dup = try self.allocator.dupe(u8, info);
                            if (cr.info) |old| self.allocator.free(old);
                            cr.info = dup;
                        }
                    }
                }
            } else if (std.mem.startsWith(u8, code, "::")) {
                cur_user = null;
                const chname = code[2..];
                if (chan_db) |cdb| {
                    cur_chan = cdb.findByDname(chname) orelse try cdb.addChannel(chname);
                    sec = .ban_chan;
                } else {
                    sec = .none;
                }
            } else if (std.mem.startsWith(u8, code, "&&")) {
                cur_user = null;
                const chname = code[2..];
                if (chan_db) |cdb| {
                    cur_chan = cdb.findByDname(chname) orelse try cdb.addChannel(chname);
                    sec = .exempt_chan;
                } else {
                    sec = .none;
                }
            } else if (std.mem.startsWith(u8, code, "$$")) {
                cur_user = null;
                const chname = code[2..];
                if (chan_db) |cdb| {
                    cur_chan = cdb.findByDname(chname) orelse try cdb.addChannel(chname);
                    sec = .invite_chan;
                } else {
                    sec = .none;
                }
            } else if (std.mem.startsWith(u8, code, "--")) {
                if (cur_user) |u| {
                    const entry_name = code[2..];
                    if (std.ascii.eqlIgnoreCase(entry_name, "PASS")) {
                        if (!std.mem.eql(u8, rest, "-")) try u.setOptStr(&u.pass, rest, true);
                    } else if (std.ascii.eqlIgnoreCase(entry_name, "PASS2")) {
                        if (!std.mem.eql(u8, rest, "-")) try u.setOptStr(&u.pass2, rest, true);
                    } else if (std.ascii.eqlIgnoreCase(entry_name, "COMMENT")) {
                        try u.setOptStr(&u.comment, rest, false);
                    } else if (std.ascii.eqlIgnoreCase(entry_name, "INFO")) {
                        try u.setOptStr(&u.info, rest, false);
                    } else if (std.ascii.eqlIgnoreCase(entry_name, "FPRINT")) {
                        try u.setOptStr(&u.fprint, rest, false);
                    } else if (std.ascii.eqlIgnoreCase(entry_name, "HOSTS")) {
                        _ = try u.addHost(rest);
                    } else if (std.ascii.eqlIgnoreCase(entry_name, "ACCOUNT")) {
                        _ = try u.addAccount(rest);
                    } else if (std.ascii.eqlIgnoreCase(entry_name, "LASTON")) {
                        var lr = rest;
                        const ts_s = misc.newSplit(&lr);
                        const place = misc.rmSpace(lr);
                        const ts = std.fmt.parseInt(i64, ts_s, 10) catch 0;
                        try u.setLaston(ts, place);
                    } else if (std.ascii.eqlIgnoreCase(entry_name, "BOTFL")) {
                        var bfr = flags_mod.FlagRecord{ .match = flags_mod.FR_BOT };
                        flags_mod.breakDownFlags(rest, &bfr, null);
                        var bf = bfr.bot & flags_mod.BOT_VALID;
                        _ = flags_mod.botSanityCheck(&bf, 0, 0);
                        u.bot_flags = bf;
                    } else if (std.ascii.eqlIgnoreCase(entry_name, "BOTADDR")) {
                        try parseBotAddrEntry(u, rest);
                    } else if (std.ascii.eqlIgnoreCase(entry_name, "XTRA")) {
                        var xr = rest;
                        const xk = misc.newSplit(&xr);
                        const xv = misc.rmSpace(xr);
                        if (xk.len > 0) try u.setXtra(xk, xv);
                    } else {
                        try u.appendCustomEntry(entry_name, rest);
                    }
                }
            } else if (rfc1459.eql(code, channels.BAN_NAME)) {
                cur_user = null;
                cur_chan = null;
                sec = .ban_global;
            } else if (rfc1459.eql(code, ignores.IGNORE_NAME)) {
                cur_user = null;
                cur_chan = null;
                sec = .ignore;
            } else if (rfc1459.eql(code, channels.EXEMPT_NAME)) {
                cur_user = null;
                cur_chan = null;
                sec = .exempt_global;
            } else if (rfc1459.eql(code, channels.INVITE_NAME)) {
                cur_user = null;
                cur_chan = null;
                sec = .invite_global;
            } else if (code[0] == '*') {
                cur_user = null;
                cur_chan = null;
                sec = .none;
            } else {
                var r2 = rest;
                const pass_field = misc.newSplit(&r2);
                const attr_field = misc.newSplit(&r2);
                if (pass_field.len > 0 and attr_field.len > 0 and self.getByHandle(code) == null) {
                    var fr = flags_mod.FlagRecord{ .match = flags_mod.FR_GLOBAL };
                    flags_mod.breakDownFlags(attr_field, &fr, null);
                    const u = try self.addUser(code, null, fr.global);
                    u.udef_flags = fr.udef_global & flags_mod.UDEF_VALID;
                    if (!std.mem.eql(u8, pass_field, "-")) {
                        try u.setOptStr(&u.pass, pass_field, true);
                    }
                    u.dirty = false;
                    cur_user = u;
                    cur_chan = null;
                    sec = .user;
                } else {
                    cur_user = null;
                    sec = .none;
                }
            }
        }
        self.clearAllDirtyFlags();
    }
};

fn parseBotAddrEntry(u: *UserRec, raw: []const u8) !void {
    const colon = std.mem.indexOfScalar(u8, raw, ':') orelse return;
    const raw_addr = raw[0..colon];
    const ports_part = raw[colon + 1 ..];

    const addr = try u.allocator.dupe(u8, raw_addr);
    defer u.allocator.free(addr);
    for (addr) |*ch| {
        if (ch.* == ';') ch.* = ':';
    }

    const slash = std.mem.indexOfScalar(u8, ports_part, '/');
    var tel_s = if (slash) |sl| ports_part[0..sl] else ports_part;
    var rel_s = if (slash) |sl| ports_part[sl + 1 ..] else "0";

    var ssl_bot = false;
    var ssl_relay = false;
    if (tel_s.len > 0 and tel_s[0] == '+') {
        ssl_bot = true;
        tel_s = tel_s[1..];
    }
    if (rel_s.len > 0 and rel_s[0] == '+') {
        ssl_relay = true;
        rel_s = rel_s[1..];
    }
    const tel_port = std.fmt.parseUnsigned(u16, tel_s, 10) catch 0;
    const rel_port = std.fmt.parseUnsigned(u16, rel_s, 10) catch 0;
    try u.setBotAddr(addr, tel_port, rel_port, ssl_bot, ssl_relay);
}

pub fn constantTimeEqual(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |ca, cb| diff |= ca ^ cb;
    return diff == 0;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "UserDb CRUD, host specificity ordering, account/certfp lookups, and sort order" {
    const a = std.testing.allocator;
    var db = UserDb.init(a);
    defer db.deinit();

    const u_wild = try db.addUser("WildUser", "*!*@*", flags_mod.USER_OP);
    const u_spec = try db.addUser("Bob", "bob!ident@sub.example.com", flags_mod.USER_OWNER);
    const u_bot = try db.addUser("HubBot", "*!bot@hub.internal", flags_mod.USER_BOT);
    u_bot.bot_flags = flags_mod.BOT_HUB | flags_mod.BOT_SHUSER;

    try std.testing.expect(db.getByHandle("bob") == u_spec);
    // Specific host beats wildcard
    try std.testing.expect(db.getByHost("bob!ident@sub.example.com") == u_spec);
    try std.testing.expect(db.getByHost("random!user@other.org") == u_wild);

    _ = try u_spec.addAccount("bob_acct");
    try u_spec.setOptStr(&u_spec.fprint, "AA:BB:CC", false);
    try std.testing.expect(db.getByAccount("BOB_ACCT") == u_spec);
    try std.testing.expect(db.getByCertfp("aa:bb:cc") == u_spec);

    db.sortUsers();
    // HubBot (+b hub) -> Bob (+n) -> WildUser (+o)
    try std.testing.expectEqualStrings("HubBot", db.users.items[0].handle);
    try std.testing.expectEqualStrings("Bob", db.users.items[1].handle);
    try std.testing.expectEqualStrings("WildUser", db.users.items[2].handle);

    try std.testing.expect(try db.changeHandle("WildUser", "Alice"));
    try std.testing.expect(db.getByHandle("Alice") == u_wild);
    try std.testing.expect(db.delUser("Alice"));
    try std.testing.expectEqual(@as(usize, 2), db.count());
}

test "UserDb password verification and legacy Blowfish -> PBKDF2 transparent upgrade" {
    const a = std.testing.allocator;
    var db = UserDb.init(a);
    defer db.deinit();

    const u = try db.addUser("Legacy", null, flags_mod.USER_OP);
    try std.testing.expect(db.verifyPassword(u, "-", .{}));

    var bf_hash_buf: [13]u8 = undefined;
    password.blowfishEncryptPass("oldsecret", &bf_hash_buf);
    try u.setOptStr(&u.pass, &bf_hash_buf, true);

    try std.testing.expect(!db.verifyPassword(u, "wrong", .{ .rounds = 100 }));
    try std.testing.expect(db.verifyPassword(u, "oldsecret", .{ .rounds = 100 }));
    // Should have transparently upgraded to pass2 and removed legacy pass!
    try std.testing.expect(u.pass == null);
    try std.testing.expect(u.pass2 != null);
    try std.testing.expect(std.mem.startsWith(u8, u.pass2.?, "$pbkdf2-"));
    try std.testing.expect(db.verifyPassword(u, "oldsecret", .{ .rounds = 100 }));

    try db.setPassword(u, "newsecret", .sha256, 100);
    try std.testing.expect(db.verifyPassword(u, "newsecret", .{ .rounds = 100 }));
    try std.testing.expect(!db.verifyPassword(u, "oldsecret", .{ .rounds = 100 }));
}

test "UserDb complete #4v userfile serialization and parsing roundtrip" {
    const a = std.testing.allocator;
    var db = UserDb.init(a);
    defer db.deinit();
    var cdb = channels.ChannelDb.init(a);
    defer cdb.deinit();

    const ch = try cdb.addChannel("#zigdrop");
    try ch.bans.add("*!*@192.0.2.0/24", "Bob", "netban", 0, 100, 150, true, true);
    try ch.exempts.add("*!*@trusted.example", "Bob", "vip", 5000, 100, 120, false, false);
    try ch.invites.add("friend!*@*", "Bob", "inv", 0, 100, 120, true, false);
    try cdb.global_bans.add("*!spam@*.spam.org", "ZigBot", "global", 0, 50, 50, true, false);

    try db.ignores.add("*!*@2001:db8::/32", "Bob", "ignore v6", 0, 100, true);

    const bob = try db.addUser("Bob", "bob!~b@example.org", flags_mod.USER_OWNER);
    try db.setPassword(bob, "hunter2", .sha256, 50);
    try bob.setOptStr(&bob.comment, "Lead dev", false);
    try bob.setOptStr(&bob.fprint, "11:22:33", false);
    _ = try bob.addAccount("bob_nickserv");
    try bob.setXtra("email", "bob@example.org");
    try bob.setLaston(1700000000, "#zigdrop");
    const cr = try bob.getOrAddChanRec("#zigdrop");
    cr.flags = flags_mod.USER_OP | flags_mod.USER_AUTOOP;
    cr.laston = 1700000100;
    cr.info = try a.dupe(u8, "chan owner info");

    const hub = try db.addUser("Hub", null, flags_mod.USER_BOT);
    hub.bot_flags = flags_mod.BOT_HUB | flags_mod.BOT_AGGRESSIVE;
    try hub.setBotAddr("2001:db8::1", 3333, 4444, true, false);

    const text = try db.writeUserfileV4(a, &cdb, "ZigBot");
    defer a.free(text);

    var db2 = UserDb.init(a);
    defer db2.deinit();
    var cdb2 = channels.ChannelDb.init(a);
    defer cdb2.deinit();
    try db2.readUserfileV4(text, &cdb2);

    try std.testing.expectEqual(@as(usize, 2), db2.count());
    const bob2 = db2.getByHandle("bob").?;
    try std.testing.expect(db2.verifyPassword(bob2, "hunter2", .{}));
    try std.testing.expectEqualStrings("Lead dev", bob2.comment.?);
    try std.testing.expectEqualStrings("11:22:33", bob2.fprint.?);
    try std.testing.expect(db2.getByAccount("bob_nickserv") == bob2);
    try std.testing.expectEqualStrings("bob@example.org", bob2.getXtra("email").?);
    try std.testing.expectEqual(@as(i64, 1700000000), bob2.laston.?.timestamp);
    try std.testing.expectEqualStrings("chan owner info", bob2.getChanRecConst("#zigdrop").?.info.?);

    const hub2 = db2.getByHandle("Hub").?;
    try std.testing.expect(hub2.isBot());
    try std.testing.expectEqualStrings("2001:db8::1", hub2.botaddr.?.address);
    try std.testing.expectEqual(@as(u16, 3333), hub2.botaddr.?.telnet_port);
    try std.testing.expect(hub2.botaddr.?.ssl_bot);
    try std.testing.expect(!hub2.botaddr.?.ssl_relay);

    try std.testing.expectEqual(@as(usize, 1), db2.ignores.count());
    try std.testing.expectEqual(@as(usize, 1), cdb2.global_bans.count());
    const ch2 = cdb2.findByDname("#zigdrop").?;
    try std.testing.expect(ch2.bans.isSticky("*!*@192.0.2.0/24"));
    try std.testing.expectEqual(@as(usize, 1), ch2.exempts.count());
    try std.testing.expectEqual(@as(usize, 1), ch2.invites.count());
}
