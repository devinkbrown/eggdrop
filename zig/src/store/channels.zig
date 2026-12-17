// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop channel configuration, persistent mask lists (bans/exempts/invites),
//! CIDR trie acceleration, user-defined (`udef`) channel settings, and
//! dynamic channel file read/write parity (`src/mod/channels.mod/`).

const std = @import("std");
const rfc1459 = @import("../core/rfc1459.zig");
const cidr = @import("../core/cidr.zig");
const match = @import("../core/match.zig");
const misc = @import("../core/misc.zig");
const ignores = @import("ignores.zig");

pub const BAN_NAME = "*ban";
pub const EXEMPT_NAME = "*exempt";
pub const INVITE_NAME = "*invite";

pub const MaskKind = enum {
    ban,
    exempt,
    invite,

    pub fn linePrefix(self: MaskKind) u8 {
        return switch (self) {
            .ban => '-',
            .exempt => '%',
            .invite => '@',
        };
    }

    pub fn globalHeader(self: MaskKind) []const u8 {
        return switch (self) {
            .ban => BAN_NAME ++ " - -\n",
            .exempt => EXEMPT_NAME ++ " - -\n",
            .invite => INVITE_NAME ++ " - -\n",
        };
    }

    pub fn chanHeaderPrefix(self: MaskKind) []const u8 {
        return switch (self) {
            .ban => "::",
            .exempt => "&&",
            .invite => "$$",
        };
    }

    pub fn chanHeaderSuffix(self: MaskKind) []const u8 {
        return switch (self) {
            .ban => "bans",
            .exempt => "exempts",
            .invite => "invites",
        };
    }
};

pub const MaskRecord = struct {
    mask: []u8,
    user: []u8,
    desc: []u8,
    expire: i64 = 0,
    added: i64 = 0,
    lastactive: i64 = 0,
    perm: bool = false,
    sticky: bool = false,

    pub fn deinit(self: *MaskRecord, allocator: std.mem.Allocator) void {
        allocator.free(self.mask);
        allocator.free(self.user);
        allocator.free(self.desc);
        self.* = undefined;
    }

    pub fn clone(self: *const MaskRecord, allocator: std.mem.Allocator) !MaskRecord {
        const mask = try allocator.dupe(u8, self.mask);
        errdefer allocator.free(mask);
        const user = try allocator.dupe(u8, self.user);
        errdefer allocator.free(user);
        const desc = try allocator.dupe(u8, self.desc);
        return .{
            .mask = mask,
            .user = user,
            .desc = desc,
            .expire = self.expire,
            .added = self.added,
            .lastactive = self.lastactive,
            .perm = self.perm,
            .sticky = self.sticky,
        };
    }
};

fn extractMaskCidr(mask: []const u8) ?cidr.Cidr {
    const at = std.mem.lastIndexOfScalar(u8, mask, '@') orelse return null;
    const host = mask[at + 1 ..];
    if (std.mem.indexOfAny(u8, host, "*?") != null) return null;
    if (std.mem.indexOfScalar(u8, host, '/') != null) {
        return cidr.Cidr.parse(host);
    }
    const ip = cidr.IpAddr.parse(host) orelse return null;
    return .{
        .addr = ip,
        .prefix_len = switch (ip) {
            .v4 => 32,
            .v6 => 128,
        },
    };
}

fn extractHostIp(target: []const u8) ?cidr.IpAddr {
    const host = if (std.mem.lastIndexOfScalar(u8, target, '@')) |at| target[at + 1 ..] else target;
    return cidr.IpAddr.parse(host);
}

pub const MaskList = struct {
    allocator: std.mem.Allocator,
    items: std.ArrayList(MaskRecord) = .empty,
    /// Value stored is the record index inside `items`.
    ip_trie: cidr.CidrTrie(usize),

    pub fn init(allocator: std.mem.Allocator) MaskList {
        return .{
            .allocator = allocator,
            .ip_trie = cidr.CidrTrie(usize).init(allocator),
        };
    }

    pub fn deinit(self: *MaskList) void {
        self.clear();
        self.items.deinit(self.allocator);
        self.ip_trie.deinit();
    }

    pub fn clear(self: *MaskList) void {
        for (self.items.items) |*item| item.deinit(self.allocator);
        self.items.clearRetainingCapacity();
        self.ip_trie.clear();
    }

    pub fn count(self: *const MaskList) usize {
        return self.items.items.len;
    }

    fn rebuildTrie(self: *MaskList) !void {
        self.ip_trie.clear();
        for (self.items.items, 0..) |rec, idx| {
            if (extractMaskCidr(rec.mask)) |c| {
                try self.ip_trie.insert(c, idx);
            }
        }
    }

    pub fn equals(self: *const MaskList, mask: []const u8) ?*const MaskRecord {
        for (self.items.items) |*rec| {
            if (rfc1459.eql(rec.mask, mask)) return rec;
        }
        return null;
    }

    pub fn add(
        self: *MaskList,
        mask: []const u8,
        user: []const u8,
        desc: []const u8,
        expire: i64,
        added: i64,
        lastactive: i64,
        perm: bool,
        sticky: bool,
    ) !void {
        if (mask.len == 0) return error.InvalidMask;
        const eff_user = if (user.len > 0) user else "bot";
        const eff_desc = if (desc.len > 0) desc else "requested";

        for (self.items.items) |*rec| {
            if (rfc1459.eql(rec.mask, mask)) {
                const nu = try self.allocator.dupe(u8, eff_user);
                errdefer self.allocator.free(nu);
                const nd = try self.allocator.dupe(u8, eff_desc);
                self.allocator.free(rec.user);
                self.allocator.free(rec.desc);
                rec.user = nu;
                rec.desc = nd;
                rec.expire = expire;
                rec.added = added;
                rec.lastactive = lastactive;
                rec.perm = perm;
                rec.sticky = sticky;
                return;
            }
        }

        const om = try self.allocator.dupe(u8, mask);
        errdefer self.allocator.free(om);
        const ou = try self.allocator.dupe(u8, eff_user);
        errdefer self.allocator.free(ou);
        const od = try self.allocator.dupe(u8, eff_desc);
        errdefer self.allocator.free(od);

        const idx = self.items.items.len;
        try self.items.append(self.allocator, .{
            .mask = om,
            .user = ou,
            .desc = od,
            .expire = expire,
            .added = added,
            .lastactive = lastactive,
            .perm = perm,
            .sticky = sticky,
        });
        if (extractMaskCidr(mask)) |c| {
            try self.ip_trie.insert(c, idx);
        }
    }

    pub fn remove(self: *MaskList, mask: []const u8) bool {
        for (self.items.items, 0..) |*rec, idx| {
            if (rfc1459.eql(rec.mask, mask)) {
                var removed = self.items.orderedRemove(idx);
                removed.deinit(self.allocator);
                self.rebuildTrie() catch {};
                return true;
            }
        }
        return false;
    }

    pub fn setSticky(self: *MaskList, mask: []const u8, sticky: bool) bool {
        for (self.items.items) |*rec| {
            if (rfc1459.eql(rec.mask, mask)) {
                rec.sticky = sticky;
                return true;
            }
        }
        return false;
    }

    pub fn isSticky(self: *const MaskList, mask: []const u8) bool {
        if (self.equals(mask)) |rec| return rec.sticky;
        return false;
    }

    /// Check whether `target` (`nick!user@host`) matches any mask in this list.
    /// Uses CIDR trie for fast IP pre-check when `mask` user/nick are wild, then verifies full `addrMatch`.
    pub fn matches(self: *const MaskList, target: []const u8) bool {
        if (extractHostIp(target)) |ip| {
            if (self.ip_trie.longestPrefixMatch(ip)) |idx| {
                if (idx < self.items.items.len and match.addrMatch(self.items.items[idx].mask, target, false)) {
                    return true;
                }
            }
        }
        for (self.items.items) |rec| {
            if (match.addrMatch(rec.mask, target, false)) return true;
        }
        return false;
    }

    pub fn expireNow(self: *MaskList, now_unix: i64) usize {
        var removed: usize = 0;
        var i: usize = 0;
        while (i < self.items.items.len) {
            const rec = self.items.items[i];
            if (!rec.perm and rec.expire != 0 and rec.expire <= now_unix) {
                var old = self.items.orderedRemove(i);
                old.deinit(self.allocator);
                removed += 1;
            } else {
                i += 1;
            }
        }
        if (removed > 0) self.rebuildTrie() catch {};
        return removed;
    }

    /// Format entries to `#4v:` stream (`src/mod/channels.mod/userchan.c:write_bans`).
    pub fn writeV4Entries(
        self: *const MaskList,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(u8),
        kind: MaskKind,
        fallback_botnick: []const u8,
    ) !void {
        const prefix = kind.linePrefix();
        for (self.items.items) |rec| {
            const esc = try ignores.escapeColon(allocator, rec.mask);
            defer allocator.free(esc);
            const perm_str: []const u8 = if (rec.perm) "+" else "";
            const sticky_str: []const u8 = if (rec.sticky) "*" else "";
            const exp_u: u64 = if (rec.expire >= 0) @intCast(rec.expire) else 0;
            const add_u: u64 = if (rec.added >= 0) @intCast(rec.added) else 0;
            const last_u: u64 = if (rec.lastactive >= 0) @intCast(rec.lastactive) else 0;
            const who = if (rec.user.len > 0) rec.user else fallback_botnick;
            const desc = if (rec.desc.len > 0) rec.desc else "requested";
            try out.print(allocator, "{c} {s}:{s}{d}{s}:+{d}:{d}:{s}:{s}\n", .{
                prefix, esc, perm_str, exp_u, sticky_str, add_u, last_u, who, desc,
            });
        }
    }

    /// Parse `<escaped_mask>:[+]<expire>[*]:[+]<added>:<lastactive>:<user>:<desc>`.
    pub fn parseV4Entry(self: *MaskList, raw_body: []const u8) !void {
        var rest = misc.rmSpace(raw_body);
        if (rest.len == 0) return;

        const mask = (try ignores.nextColonField(self.allocator, &rest)) orelse return error.InvalidFormat;
        defer self.allocator.free(mask);

        const exp_str = (try ignores.nextColonField(self.allocator, &rest)) orelse return error.InvalidFormat;
        defer self.allocator.free(exp_str);

        const add_str = (try ignores.nextColonField(self.allocator, &rest)) orelse "";
        defer if (add_str.len > 0) self.allocator.free(add_str);

        const last_str = (try ignores.nextColonField(self.allocator, &rest)) orelse "";
        defer if (last_str.len > 0) self.allocator.free(last_str);

        const user = (try ignores.nextColonField(self.allocator, &rest)) orelse try self.allocator.dupe(u8, "");
        defer self.allocator.free(user);

        const desc = if (rest.len > 0) rest else "requested";

        var perm = false;
        var sticky = false;
        var exp_slice: []const u8 = exp_str;
        if (exp_slice.len > 0 and exp_slice[0] == '+') {
            perm = true;
            exp_slice = exp_slice[1..];
        }
        if (exp_slice.len > 0 and exp_slice[exp_slice.len - 1] == '*') {
            sticky = true;
            exp_slice = exp_slice[0 .. exp_slice.len - 1];
        }
        const expire: i64 = if (exp_slice.len > 0) std.fmt.parseInt(i64, exp_slice, 10) catch 0 else 0;

        var add_slice: []const u8 = add_str;
        if (add_slice.len > 0 and add_slice[0] == '+') add_slice = add_slice[1..];
        const added: i64 = if (add_slice.len > 0) std.fmt.parseInt(i64, add_slice, 10) catch 0 else 0;
        const lastactive: i64 = if (last_str.len > 0) std.fmt.parseInt(i64, last_str, 10) catch 0 else 0;

        try self.add(mask, user, desc, expire, added, lastactive, perm, sticky);
    }
};

// ---------------------------------------------------------------------------
// Channel flags, flood thresholds, udef values, ChannelRecord, ChannelDb
// ---------------------------------------------------------------------------

pub const ChannelFlags = struct {
    enforcebans: bool = false,
    dynamicbans: bool = true,
    userbans: bool = true,
    autoop: bool = false,
    autohalfop: bool = false,
    bitch: bool = false,
    greet: bool = false,
    protectops: bool = true,
    protecthalfops: bool = false,
    protectfriends: bool = false,
    dontkickops: bool = false,
    statuslog: bool = true,
    revenge: bool = false,
    revengebot: bool = true,
    autovoice: bool = false,
    secret: bool = false,
    shared: bool = false,
    cycle: bool = true,
    seen: bool = false,
    inactive: bool = false,
    dynamicexempts: bool = true,
    userexempts: bool = true,
    dynamicinvites: bool = true,
    userinvites: bool = true,
    nodesynch: bool = false,
    static_chan: bool = false,

    pub const ALL_FLAG_NAMES = [_][]const u8{
        "enforcebans",    "dynamicbans",    "userbans",     "autoop",
        "autohalfop",     "bitch",          "greet",        "protectops",
        "protecthalfops", "protectfriends", "dontkickops",  "statuslog",
        "revenge",        "revengebot",     "autovoice",    "secret",
        "shared",         "cycle",          "seen",         "inactive",
        "dynamicexempts", "userexempts",    "dynamicinvites", "userinvites",
        "nodesynch",      "static",
    };

    pub fn getByName(self: *const ChannelFlags, name: []const u8) ?bool {
        if (std.mem.eql(u8, name, "enforcebans")) return self.enforcebans;
        if (std.mem.eql(u8, name, "dynamicbans")) return self.dynamicbans;
        if (std.mem.eql(u8, name, "userbans")) return self.userbans;
        if (std.mem.eql(u8, name, "autoop")) return self.autoop;
        if (std.mem.eql(u8, name, "autohalfop")) return self.autohalfop;
        if (std.mem.eql(u8, name, "bitch")) return self.bitch;
        if (std.mem.eql(u8, name, "greet")) return self.greet;
        if (std.mem.eql(u8, name, "protectops")) return self.protectops;
        if (std.mem.eql(u8, name, "protecthalfops")) return self.protecthalfops;
        if (std.mem.eql(u8, name, "protectfriends")) return self.protectfriends;
        if (std.mem.eql(u8, name, "dontkickops")) return self.dontkickops;
        if (std.mem.eql(u8, name, "statuslog")) return self.statuslog;
        if (std.mem.eql(u8, name, "revenge")) return self.revenge;
        if (std.mem.eql(u8, name, "revengebot")) return self.revengebot;
        if (std.mem.eql(u8, name, "autovoice")) return self.autovoice;
        if (std.mem.eql(u8, name, "secret")) return self.secret;
        if (std.mem.eql(u8, name, "shared")) return self.shared;
        if (std.mem.eql(u8, name, "cycle")) return self.cycle;
        if (std.mem.eql(u8, name, "seen")) return self.seen;
        if (std.mem.eql(u8, name, "inactive")) return self.inactive;
        if (std.mem.eql(u8, name, "dynamicexempts")) return self.dynamicexempts;
        if (std.mem.eql(u8, name, "userexempts")) return self.userexempts;
        if (std.mem.eql(u8, name, "dynamicinvites")) return self.dynamicinvites;
        if (std.mem.eql(u8, name, "userinvites")) return self.userinvites;
        if (std.mem.eql(u8, name, "nodesynch")) return self.nodesynch;
        if (std.mem.eql(u8, name, "static")) return self.static_chan;
        return null;
    }

    pub fn setByName(self: *ChannelFlags, name: []const u8, val: bool) bool {
        if (std.mem.eql(u8, name, "enforcebans")) {
            self.enforcebans = val;
        } else if (std.mem.eql(u8, name, "dynamicbans")) {
            self.dynamicbans = val;
        } else if (std.mem.eql(u8, name, "userbans")) {
            self.userbans = val;
        } else if (std.mem.eql(u8, name, "autoop")) {
            self.autoop = val;
        } else if (std.mem.eql(u8, name, "autohalfop")) {
            self.autohalfop = val;
        } else if (std.mem.eql(u8, name, "bitch")) {
            self.bitch = val;
        } else if (std.mem.eql(u8, name, "greet")) {
            self.greet = val;
        } else if (std.mem.eql(u8, name, "protectops")) {
            self.protectops = val;
        } else if (std.mem.eql(u8, name, "protecthalfops")) {
            self.protecthalfops = val;
        } else if (std.mem.eql(u8, name, "protectfriends")) {
            self.protectfriends = val;
        } else if (std.mem.eql(u8, name, "dontkickops")) {
            self.dontkickops = val;
        } else if (std.mem.eql(u8, name, "statuslog")) {
            self.statuslog = val;
        } else if (std.mem.eql(u8, name, "revenge")) {
            self.revenge = val;
        } else if (std.mem.eql(u8, name, "revengebot")) {
            self.revengebot = val;
        } else if (std.mem.eql(u8, name, "autovoice")) {
            self.autovoice = val;
        } else if (std.mem.eql(u8, name, "secret")) {
            self.secret = val;
        } else if (std.mem.eql(u8, name, "shared")) {
            self.shared = val;
        } else if (std.mem.eql(u8, name, "cycle")) {
            self.cycle = val;
        } else if (std.mem.eql(u8, name, "seen")) {
            self.seen = val;
        } else if (std.mem.eql(u8, name, "inactive")) {
            self.inactive = val;
        } else if (std.mem.eql(u8, name, "dynamicexempts")) {
            self.dynamicexempts = val;
        } else if (std.mem.eql(u8, name, "userexempts")) {
            self.userexempts = val;
        } else if (std.mem.eql(u8, name, "dynamicinvites")) {
            self.dynamicinvites = val;
        } else if (std.mem.eql(u8, name, "userinvites")) {
            self.userinvites = val;
        } else if (std.mem.eql(u8, name, "nodesynch")) {
            self.nodesynch = val;
        } else if (std.mem.eql(u8, name, "static")) {
            self.static_chan = val;
        } else {
            return false;
        }
        return true;
    }
};

pub const FloodThreshold = struct {
    count: u16 = 0,
    seconds: u16 = 0,

    pub fn parse(spec: []const u8) !FloodThreshold {
        if (std.mem.indexOfScalar(u8, spec, ':')) |col| {
            const c = try std.fmt.parseUnsigned(u16, spec[0..col], 10);
            const s = try std.fmt.parseUnsigned(u16, spec[col + 1 ..], 10);
            return .{ .count = c, .seconds = s };
        }
        const c = try std.fmt.parseUnsigned(u16, spec, 10);
        return .{ .count = c, .seconds = 0 };
    }
};

pub const FloodSettings = struct {
    chan: FloodThreshold = .{ .count = 10, .seconds = 60 },
    ctcp: FloodThreshold = .{ .count = 3, .seconds = 60 },
    join: FloodThreshold = .{ .count = 5, .seconds = 60 },
    kick: FloodThreshold = .{ .count = 3, .seconds = 10 },
    deop: FloodThreshold = .{ .count = 3, .seconds = 10 },
    nick: FloodThreshold = .{ .count = 5, .seconds = 60 },
};

pub const UdefValue = union(enum) {
    flag: bool,
    int: i64,
    str: []u8,

    pub fn deinit(self: *UdefValue, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .str => |s| allocator.free(s),
            .flag, .int => {},
        }
        self.* = undefined;
    }
};

pub const ChannelRecord = struct {
    allocator: std.mem.Allocator,
    dname: []u8,
    name: []u8,
    chanmode: []u8,
    need_op: []u8,
    need_invite: []u8,
    need_key: []u8,
    need_unban: []u8,
    need_limit: []u8,

    idle_kick: u32 = 0,
    stopnethack_mode: u8 = 0,
    revenge_mode: u8 = 0,
    aop_min: u16 = 5,
    aop_max: u16 = 30,
    ban_type: u8 = 3,
    ban_time: u32 = 120,
    exempt_time: u32 = 60,
    invite_time: u32 = 60,
    msg_rate: u32 = 2,

    flags: ChannelFlags = .{},
    floods: FloodSettings = .{},

    bans: MaskList,
    exempts: MaskList,
    invites: MaskList,
    udef: std.StringHashMapUnmanaged(UdefValue) = .{},

    // IRCX settings
    ircx_ownerkey: []u8,
    ircx_create: bool = false,
    ircx_create_modes: []u8,

    // Transient reload marker matching CHAN_FLAGGED
    reload_flagged: bool = false,

    pub fn init(allocator: std.mem.Allocator, dname: []const u8) !ChannelRecord {
        const dn = try allocator.dupe(u8, dname);
        errdefer allocator.free(dn);
        const nm = try allocator.dupe(u8, dname);
        errdefer allocator.free(nm);
        const cm = try allocator.dupe(u8, "+nt");
        errdefer allocator.free(cm);

        return .{
            .allocator = allocator,
            .dname = dn,
            .name = nm,
            .chanmode = cm,
            .need_op = try allocator.dupe(u8, ""),
            .need_invite = try allocator.dupe(u8, ""),
            .need_key = try allocator.dupe(u8, ""),
            .need_unban = try allocator.dupe(u8, ""),
            .need_limit = try allocator.dupe(u8, ""),
            .bans = MaskList.init(allocator),
            .exempts = MaskList.init(allocator),
            .invites = MaskList.init(allocator),
            .ircx_ownerkey = try allocator.dupe(u8, ""),
            .ircx_create_modes = try allocator.dupe(u8, ""),
        };
    }

    pub fn deinit(self: *ChannelRecord) void {
        self.allocator.free(self.dname);
        self.allocator.free(self.name);
        self.allocator.free(self.chanmode);
        self.allocator.free(self.need_op);
        self.allocator.free(self.need_invite);
        self.allocator.free(self.need_key);
        self.allocator.free(self.need_unban);
        self.allocator.free(self.need_limit);
        self.allocator.free(self.ircx_ownerkey);
        self.allocator.free(self.ircx_create_modes);
        self.bans.deinit();
        self.exempts.deinit();
        self.invites.deinit();
        var it = self.udef.iterator();
        while (it.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(self.allocator);
        }
        self.udef.deinit(self.allocator);
    }

    fn setStrField(self: *ChannelRecord, field: *[]u8, val: []const u8) !void {
        const dup = try self.allocator.dupe(u8, val);
        self.allocator.free(field.*);
        field.* = dup;
    }

    pub fn setUdef(self: *ChannelRecord, name: []const u8, val: UdefValue) !void {
        if (self.udef.getPtr(name)) |existing| {
            existing.deinit(self.allocator);
            existing.* = val;
            return;
        }
        const key = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(key);
        try self.udef.put(self.allocator, key, val);
    }

    /// Apply tokenized `channel set` / `channel add` options (`+-flag`, `key val`, `udef-*`).
    pub fn applyTokens(self: *ChannelRecord, tokens: []const []const u8) !void {
        var i: usize = 0;
        while (i < tokens.len) {
            const tok = tokens[i];
            if (tok.len == 0) {
                i += 1;
                continue;
            }
            if ((tok[0] == '+' or tok[0] == '-') and tok.len > 1) {
                const enabled = tok[0] == '+';
                const rest = tok[1..];
                if (std.mem.startsWith(u8, rest, "udef-flag-")) {
                    try self.setUdef(rest["udef-flag-".len..], .{ .flag = enabled });
                    i += 1;
                    continue;
                }
                if (self.flags.setByName(rest, enabled)) {
                    i += 1;
                    continue;
                }
            }
            // Key/value option
            if (i + 1 < tokens.len) {
                const val = tokens[i + 1];
                if (std.mem.eql(u8, tok, "chanmode")) {
                    try self.setStrField(&self.chanmode, val);
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "idle-kick")) {
                    self.idle_kick = std.fmt.parseUnsigned(u32, val, 10) catch self.idle_kick;
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "stopnethack-mode")) {
                    self.stopnethack_mode = std.fmt.parseUnsigned(u8, val, 10) catch self.stopnethack_mode;
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "revenge-mode")) {
                    self.revenge_mode = std.fmt.parseUnsigned(u8, val, 10) catch self.revenge_mode;
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "need-op")) {
                    try self.setStrField(&self.need_op, val);
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "need-invite")) {
                    try self.setStrField(&self.need_invite, val);
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "need-key")) {
                    try self.setStrField(&self.need_key, val);
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "need-unban")) {
                    try self.setStrField(&self.need_unban, val);
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "need-limit")) {
                    try self.setStrField(&self.need_limit, val);
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "flood-chan")) {
                    self.floods.chan = FloodThreshold.parse(val) catch self.floods.chan;
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "flood-ctcp")) {
                    self.floods.ctcp = FloodThreshold.parse(val) catch self.floods.ctcp;
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "flood-join")) {
                    self.floods.join = FloodThreshold.parse(val) catch self.floods.join;
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "flood-kick")) {
                    self.floods.kick = FloodThreshold.parse(val) catch self.floods.kick;
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "flood-deop")) {
                    self.floods.deop = FloodThreshold.parse(val) catch self.floods.deop;
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "flood-nick")) {
                    self.floods.nick = FloodThreshold.parse(val) catch self.floods.nick;
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "aop-delay")) {
                    const ft = FloodThreshold.parse(val) catch null;
                    if (ft) |f| {
                        self.aop_min = f.count;
                        self.aop_max = f.seconds;
                    }
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "ban-type")) {
                    self.ban_type = std.fmt.parseUnsigned(u8, val, 10) catch self.ban_type;
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "ban-time")) {
                    self.ban_time = std.fmt.parseUnsigned(u32, val, 10) catch self.ban_time;
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "exempt-time")) {
                    self.exempt_time = std.fmt.parseUnsigned(u32, val, 10) catch self.exempt_time;
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "invite-time")) {
                    self.invite_time = std.fmt.parseUnsigned(u32, val, 10) catch self.invite_time;
                    i += 2;
                    continue;
                } else if (std.mem.eql(u8, tok, "msg-rate")) {
                    self.msg_rate = std.fmt.parseUnsigned(u32, val, 10) catch self.msg_rate;
                    i += 2;
                    continue;
                } else if (std.mem.startsWith(u8, tok, "udef-int-")) {
                    const n = std.fmt.parseInt(i64, val, 10) catch 0;
                    try self.setUdef(tok["udef-int-".len..], .{ .int = n });
                    i += 2;
                    continue;
                } else if (std.mem.startsWith(u8, tok, "udef-str-")) {
                    const s = try self.allocator.dupe(u8, val);
                    errdefer self.allocator.free(s);
                    try self.setUdef(tok["udef-str-".len..], .{ .str = s });
                    i += 2;
                    continue;
                }
            }
            i += 1;
        }
    }
};

/// Tokenize Tcl-like `{ ... }` / `"..."` arguments (`convert_element` reverse).
pub fn splitTclTokens(allocator: std.mem.Allocator, input: []const u8) !std.ArrayList([]u8) {
    var out: std.ArrayList([]u8) = .empty;
    errdefer {
        for (out.items) |it| allocator.free(it);
        out.deinit(allocator);
    }
    var i: usize = 0;
    while (i < input.len) {
        while (i < input.len and (input[i] == ' ' or input[i] == '\t' or input[i] == '\r' or input[i] == '\n')) : (i += 1) {}
        if (i >= input.len) break;

        if (input[i] == '{') {
            i += 1;
            const start = i;
            var depth: usize = 1;
            while (i < input.len and depth > 0) {
                if (input[i] == '\\' and i + 1 < input.len) {
                    i += 2;
                    continue;
                }
                if (input[i] == '{') depth += 1 else if (input[i] == '}') depth -= 1;
                if (depth > 0) i += 1;
            }
            const slice = input[start..i];
            if (i < input.len and input[i] == '}') i += 1;
            try out.append(allocator, try allocator.dupe(u8, slice));
        } else if (input[i] == '"') {
            i += 1;
            var buf: std.ArrayList(u8) = .empty;
            errdefer buf.deinit(allocator);
            while (i < input.len and input[i] != '"') {
                if (input[i] == '\\' and i + 1 < input.len) {
                    i += 1;
                }
                try buf.append(allocator, input[i]);
                i += 1;
            }
            if (i < input.len and input[i] == '"') i += 1;
            try out.append(allocator, try buf.toOwnedSlice(allocator));
        } else {
            const start = i;
            while (i < input.len and input[i] != ' ' and input[i] != '\t' and input[i] != '\r' and input[i] != '\n') : (i += 1) {}
            try out.append(allocator, try allocator.dupe(u8, input[start..i]));
        }
    }
    return out;
}

fn appendTclElement(allocator: std.mem.Allocator, out: *std.ArrayList(u8), s: []const u8) !void {
    if (s.len == 0) {
        try out.appendSlice(allocator, "{}");
        return;
    }
    const needs_braces = std.mem.indexOfAny(u8, s, " \t\r\n{}\"\\$;[]") != null;
    if (!needs_braces) {
        try out.appendSlice(allocator, s);
        return;
    }
    try out.append(allocator, '{');
    try out.appendSlice(allocator, s);
    try out.append(allocator, '}');
}

pub const ChannelDb = struct {
    allocator: std.mem.Allocator,
    channels: std.ArrayList(*ChannelRecord) = .empty,
    global_bans: MaskList,
    global_exempts: MaskList,
    global_invites: MaskList,

    pub fn init(allocator: std.mem.Allocator) ChannelDb {
        return .{
            .allocator = allocator,
            .global_bans = MaskList.init(allocator),
            .global_exempts = MaskList.init(allocator),
            .global_invites = MaskList.init(allocator),
        };
    }

    pub fn deinit(self: *ChannelDb) void {
        self.clearChannels();
        self.channels.deinit(self.allocator);
        self.global_bans.deinit();
        self.global_exempts.deinit();
        self.global_invites.deinit();
    }

    pub fn clearChannels(self: *ChannelDb) void {
        for (self.channels.items) |ch| {
            ch.deinit();
            self.allocator.destroy(ch);
        }
        self.channels.clearRetainingCapacity();
    }

    pub fn findByDname(self: *const ChannelDb, dname: []const u8) ?*ChannelRecord {
        for (self.channels.items) |ch| {
            if (rfc1459.eql(ch.dname, dname)) return ch;
        }
        return null;
    }

    pub fn addChannel(self: *ChannelDb, dname: []const u8) !*ChannelRecord {
        if (self.findByDname(dname)) |existing| {
            existing.reload_flagged = false;
            return existing;
        }
        const ch = try self.allocator.create(ChannelRecord);
        errdefer self.allocator.destroy(ch);
        ch.* = try ChannelRecord.init(self.allocator, dname);
        errdefer ch.deinit();
        try self.channels.append(self.allocator, ch);
        return ch;
    }

    pub fn removeChannel(self: *ChannelDb, dname: []const u8) bool {
        for (self.channels.items, 0..) |ch, idx| {
            if (rfc1459.eql(ch.dname, dname)) {
                _ = self.channels.orderedRemove(idx);
                ch.deinit();
                self.allocator.destroy(ch);
                return true;
            }
        }
        return false;
    }

    /// Write dynamic channel file matching `src/mod/channels.mod/channels.c:write_channels`.
    pub fn writeChanfile(self: *const ChannelDb, allocator: std.mem.Allocator, botnetnick: []const u8) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        try out.print(allocator, "#Dynamic Channel File for {s} (Zigdrop)\n", .{botnetnick});
        for (self.channels.items) |ch| {
            try out.appendSlice(allocator, "channel add ");
            try appendTclElement(allocator, &out, ch.dname);
            try out.appendSlice(allocator, " { chanmode ");
            try appendTclElement(allocator, &out, ch.chanmode);
            try out.print(allocator, " idle-kick {d} stopnethack-mode {d} revenge-mode {d}", .{
                ch.idle_kick, ch.stopnethack_mode, ch.revenge_mode,
            });
            inline for (.{
                .{ "need-op", ch.need_op },
                .{ "need-invite", ch.need_invite },
                .{ "need-key", ch.need_key },
                .{ "need-unban", ch.need_unban },
                .{ "need-limit", ch.need_limit },
            }) |pair| {
                try out.appendSlice(allocator, " " ++ pair[0] ++ " ");
                try appendTclElement(allocator, &out, pair[1]);
            }
            try out.print(
                allocator,
                " flood-chan {d}:{d} flood-ctcp {d}:{d} flood-join {d}:{d} flood-kick {d}:{d} flood-deop {d}:{d} flood-nick {d}:{d}" ++
                    " aop-delay {d}:{d} ban-type {d} ban-time {d} exempt-time {d} invite-time {d} msg-rate {d}",
                .{
                    ch.floods.chan.count,  ch.floods.chan.seconds,
                    ch.floods.ctcp.count,  ch.floods.ctcp.seconds,
                    ch.floods.join.count,  ch.floods.join.seconds,
                    ch.floods.kick.count,  ch.floods.kick.seconds,
                    ch.floods.deop.count,  ch.floods.deop.seconds,
                    ch.floods.nick.count,  ch.floods.nick.seconds,
                    ch.aop_min,            ch.aop_max,
                    ch.ban_type,           ch.ban_time,
                    ch.exempt_time,        ch.invite_time,
                    ch.msg_rate,
                },
            );
            const flag_pairs = .{
                .{ "enforcebans", ch.flags.enforcebans },
                .{ "dynamicbans", ch.flags.dynamicbans },
                .{ "userbans", ch.flags.userbans },
                .{ "autoop", ch.flags.autoop },
                .{ "autohalfop", ch.flags.autohalfop },
                .{ "bitch", ch.flags.bitch },
                .{ "greet", ch.flags.greet },
                .{ "protectops", ch.flags.protectops },
                .{ "protecthalfops", ch.flags.protecthalfops },
                .{ "protectfriends", ch.flags.protectfriends },
                .{ "dontkickops", ch.flags.dontkickops },
                .{ "statuslog", ch.flags.statuslog },
                .{ "revenge", ch.flags.revenge },
                .{ "revengebot", ch.flags.revengebot },
                .{ "autovoice", ch.flags.autovoice },
                .{ "secret", ch.flags.secret },
                .{ "shared", ch.flags.shared },
                .{ "cycle", ch.flags.cycle },
                .{ "seen", ch.flags.seen },
                .{ "inactive", ch.flags.inactive },
                .{ "dynamicexempts", ch.flags.dynamicexempts },
                .{ "userexempts", ch.flags.userexempts },
                .{ "dynamicinvites", ch.flags.dynamicinvites },
                .{ "userinvites", ch.flags.userinvites },
                .{ "nodesynch", ch.flags.nodesynch },
                .{ "static", ch.flags.static_chan },
            };
            inline for (flag_pairs) |fp| {
                const sign: u8 = if (fp[1]) '+' else '-';
                try out.print(allocator, " {c}{s}", .{ sign, fp[0] });
            }
            try out.appendSlice(allocator, " }\n");

            // udef settings
            var uit = ch.udef.iterator();
            while (uit.next()) |e| {
                switch (e.value_ptr.*) {
                    .flag => |b| {
                        try out.appendSlice(allocator, "channel set ");
                        try appendTclElement(allocator, &out, ch.dname);
                        try out.print(allocator, " {c}udef-flag-{s}\n", .{ @as(u8, if (b) '+' else '-'), e.key_ptr.* });
                    },
                    .int => |iv| {
                        try out.appendSlice(allocator, "channel set ");
                        try appendTclElement(allocator, &out, ch.dname);
                        try out.print(allocator, " udef-int-{s} {d}\n", .{ e.key_ptr.*, iv });
                    },
                    .str => |sv| {
                        try out.appendSlice(allocator, "channel set ");
                        try appendTclElement(allocator, &out, ch.dname);
                        try out.print(allocator, " udef-str-{s} ", .{e.key_ptr.*});
                        try appendTclElement(allocator, &out, sv);
                        try out.append(allocator, '\n');
                    },
                }
            }

            // IRCX
            if (ch.ircx_ownerkey.len > 0 or ch.ircx_create) {
                try out.appendSlice(allocator, "ircxautoowner ");
                try appendTclElement(allocator, &out, ch.dname);
                try out.append(allocator, ' ');
                try appendTclElement(allocator, &out, ch.ircx_ownerkey);
                try out.print(allocator, " {d} ", .{@as(u8, if (ch.ircx_create) 1 else 0)});
                try appendTclElement(allocator, &out, ch.ircx_create_modes);
                try out.append(allocator, '\n');
            }
        }
        return out.toOwnedSlice(allocator);
    }

    /// Parse native channel file (`channel add`, `channel set`, `ircxautoowner`).
    pub fn parseChanfile(self: *ChannelDb, content: []const u8, reload: bool) !void {
        if (reload) {
            for (self.channels.items) |ch| ch.reload_flagged = true;
        }
        var lines = std.mem.splitScalar(u8, content, '\n');
        while (lines.next()) |raw_line| {
            const line = misc.rmSpace(raw_line);
            if (line.len == 0 or line[0] == '#' or line[0] == ';') continue;

            var toks = try splitTclTokens(self.allocator, line);
            defer {
                for (toks.items) |t| self.allocator.free(t);
                toks.deinit(self.allocator);
            }
            if (toks.items.len < 2) continue;

            if (std.mem.eql(u8, toks.items[0], "channel") and std.mem.eql(u8, toks.items[1], "add") and toks.items.len >= 3) {
                const ch = try self.addChannel(toks.items[2]);
                if (toks.items.len >= 4) {
                    var inner = try splitTclTokens(self.allocator, toks.items[3]);
                    defer {
                        for (inner.items) |t| self.allocator.free(t);
                        inner.deinit(self.allocator);
                    }
                    try ch.applyTokens(inner.items);
                }
            } else if (std.mem.eql(u8, toks.items[0], "channel") and std.mem.eql(u8, toks.items[1], "set") and toks.items.len >= 4) {
                if (self.findByDname(toks.items[2])) |ch| {
                    try ch.applyTokens(toks.items[3..]);
                }
            } else if (std.mem.eql(u8, toks.items[0], "ircxautoowner") and toks.items.len >= 3) {
                if (self.findByDname(toks.items[1])) |ch| {
                    try ch.setStrField(&ch.ircx_ownerkey, toks.items[2]);
                    if (toks.items.len >= 4) {
                        ch.ircx_create = !std.mem.eql(u8, toks.items[3], "0");
                    }
                    if (toks.items.len >= 5) {
                        try ch.setStrField(&ch.ircx_create_modes, toks.items[4]);
                    }
                }
            }
        }
        if (reload) {
            var i: usize = 0;
            while (i < self.channels.items.len) {
                if (self.channels.items[i].reload_flagged) {
                    const ch = self.channels.orderedRemove(i);
                    ch.deinit();
                    self.allocator.destroy(ch);
                } else {
                    i += 1;
                }
            }
        }
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "MaskList CIDR trie + wildcard match, sticky, expire, and v4 roundtrip" {
    const a = std.testing.allocator;
    var ml = MaskList.init(a);
    defer ml.deinit();

    try ml.add("*!*@10.20.0.0/16", "op", "bad range", 1000, 100, 200, false, true);
    try ml.add("*!*@*.evil.org", "op", "evil domain", 0, 100, 250, true, false);

    try std.testing.expect(ml.isSticky("*!*@10.20.0.0/16"));
    try std.testing.expect(!ml.isSticky("*!*@*.evil.org"));
    try std.testing.expect(ml.matches("n!u@10.20.5.9"));
    try std.testing.expect(!ml.matches("n!u@10.21.5.9"));
    try std.testing.expect(ml.matches("n!u@sub.EVIL.org"));

    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    try ml.writeV4Entries(a, &buf, .ban, "ZigBot");

    var ml2 = MaskList.init(a);
    defer ml2.deinit();
    var lines = std.mem.splitScalar(u8, buf.items, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "- ")) {
            try ml2.parseV4Entry(line[2..]);
        }
    }
    try std.testing.expectEqual(@as(usize, 2), ml2.count());
    try std.testing.expect(ml2.isSticky("*!*@10.20.0.0/16"));
    try std.testing.expect(ml2.equals("*!*@*.evil.org").?.perm);
    try std.testing.expectEqual(@as(usize, 1), ml2.expireNow(1200));
    try std.testing.expectEqual(@as(usize, 1), ml2.count());
}

test "ChannelDb add, RFC1459 lookup, settings, udef, and chanfile roundtrip" {
    const a = std.testing.allocator;
    var db = ChannelDb.init(a);
    defer db.deinit();

    const ch = try db.addChannel("#Eggdrop");
    try ch.applyTokens(&.{
        "chanmode", "+nst",
        "idle-kick", "30",
        "flood-chan", "8:30",
        "+bitch", "-greet",
        "+udef-flag-myflag",
        "udef-int-score", "42",
        "udef-str-tag", "hello world",
    });
    try ch.setStrField(&ch.ircx_ownerkey, "secret-key");
    ch.ircx_create = true;
    try ch.setStrField(&ch.ircx_create_modes, "+tn");

    try std.testing.expect(db.findByDname("#eggdrop") != null);

    const rendered = try db.writeChanfile(a, "ZigBot");
    defer a.free(rendered);

    var db2 = ChannelDb.init(a);
    defer db2.deinit();
    try db2.parseChanfile(rendered, false);

    const ch2 = db2.findByDname("#eggdrop").?;
    try std.testing.expectEqualStrings("+nst", ch2.chanmode);
    try std.testing.expectEqual(@as(u32, 30), ch2.idle_kick);
    try std.testing.expectEqual(@as(u16, 8), ch2.floods.chan.count);
    try std.testing.expectEqual(@as(u16, 30), ch2.floods.chan.seconds);
    try std.testing.expect(ch2.flags.bitch);
    try std.testing.expect(!ch2.flags.greet);
    try std.testing.expect(ch2.udef.get("myflag").?.flag);
    try std.testing.expectEqual(@as(i64, 42), ch2.udef.get("score").?.int);
    try std.testing.expectEqualStrings("hello world", ch2.udef.get("tag").?.str);
    try std.testing.expectEqualStrings("secret-key", ch2.ircx_ownerkey);
    try std.testing.expect(ch2.ircx_create);
    try std.testing.expectEqualStrings("+tn", ch2.ircx_create_modes);
}
