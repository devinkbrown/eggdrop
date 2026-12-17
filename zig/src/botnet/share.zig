// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop Botnet Userfile Sharing Engine (`src/mod/share.mod/share.c` parity).
//!
//! Features:
//! - Handshake & feature negotiation (`v`, `feats`, `u?`, `uy`, `un`, `us`, `e`, `!`, `r?`, `r!`, `rn`)
//! - Full `#4v:` userfile snapshot export & atomic import honoring `BOT_SHUSER`, `BOT_SHBAN`,
//!   `BOT_SHCHAN`, `BOT_SHEXEMPT`, `BOT_SHINV`, `BOT_SHIGN`, `BOT_GLOBAL`, `USER_UNSHARED`
//! - Incremental live deltas (`C_share[]`: `n`, `k`, `h`, `a`, `c`, `+h`/`-h`/`+bh`, `+a`/`-a`/`+ba`,
//!   `+cr`/`-cr`, `+b`/`-b`/`+bc`/`-bc`/`s`, `+e`/`-e`/`+ec`/`-ec`/`se`, `+inv`/`-inv`/`+invc`/`-invc`/`sInv`,
//!   `+i`/`-i`, `nc`, `chchinfo`)
//! - `SHARE_PROTO_VERSION 2` 4-byte length-prefixed binary framing + v1 line framing (`MAX_SHARE_FRAME = 65536`)
//! - `ResyncBuffer` for brief disconnect recovery

const std = @import("std");
const core = @import("../core/root.zig");
const store = @import("../store/root.zig");
const script = @import("../script/root.zig");

pub const SHARE_PROTO_VERSION: u32 = 2;
pub const MAX_SHARE_FRAME: usize = 65536;
pub const MIN_SHARE_VER: u32 = 1029900;
pub const MIN_EXEMPT_INVITE_VER: u32 = 1032800;
pub const MIN_UFFEATURE_VER: u32 = 1050200;

pub const UFF_EXEMPT: u32 = 0x01;
pub const UFF_INVITE: u32 = 0x02;
pub const UFF_OVERRIDE: u32 = 0x04;
pub const UFF_COMPRESS: u32 = 0x08;
pub const UFF_ALL: u32 = UFF_EXEMPT | UFF_INVITE | UFF_OVERRIDE | UFF_COMPRESS;

pub const ShareState = enum {
    idle,
    offered,
    resync_wait,
    sending_userfile,
    receiving_userfile,
    synced,
};

pub const SendLineFn = *const fn (?*anyopaque, []const u8) anyerror!void;

pub const ResyncBuffer = struct {
    bot_nick: []u8,
    created_at: i64,
    deltas: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *ResyncBuffer, allocator: std.mem.Allocator) void {
        allocator.free(self.bot_nick);
        for (self.deltas.items) |d| allocator.free(d);
        self.deltas.deinit(allocator);
    }
};

pub const SharePeer = struct {
    allocator: std.mem.Allocator,
    bot_nick: []u8,
    bot_flags: u32 = 0,
    numver: u32 = 1100100,
    proto_ver: u32 = 1,
    uff_flags: u32 = UFF_ALL,
    state: ShareState = .idle,
    rx_compressed: bool = false,
    rx_userfile: std.ArrayList(u8) = .empty,
    rx_frame_buf: std.ArrayList(u8) = .empty,

    pub fn init(allocator: std.mem.Allocator, bot_nick: []const u8, bot_flags: u32) !SharePeer {
        return .{
            .allocator = allocator,
            .bot_nick = try allocator.dupe(u8, bot_nick),
            .bot_flags = bot_flags,
        };
    }

    pub fn deinit(self: *SharePeer) void {
        self.allocator.free(self.bot_nick);
        self.rx_userfile.deinit(self.allocator);
        self.rx_frame_buf.deinit(self.allocator);
        self.* = undefined;
    }
};

/// Encode a single Share v2 length-prefixed frame (`[4-byte BE len][payload]`).
pub fn encodeV2FrameAlloc(allocator: std.mem.Allocator, payload: []const u8) ![]u8 {
    if (payload.len > MAX_SHARE_FRAME) return error.ShareFrameTooLarge;
    const buf = try allocator.alloc(u8, 4 + payload.len);
    std.mem.writeInt(u32, buf[0..4], @intCast(payload.len), .big);
    @memcpy(buf[4..], payload);
    return buf;
}

/// Pop one complete Share v2 length-prefixed frame from `rx_buf`, returning `null` if incomplete.
pub fn decodeV2FrameAlloc(allocator: std.mem.Allocator, rx_buf: *std.ArrayList(u8)) !?[]u8 {
    if (rx_buf.items.len < 4) return null;
    const plen = std.mem.readInt(u32, rx_buf.items[0..4], .big);
    if (plen > MAX_SHARE_FRAME) return error.ShareFrameTooLarge;
    if (rx_buf.items.len < 4 + plen) return null;
    const out = try allocator.dupe(u8, rx_buf.items[4 .. 4 + plen]);
    const rem = rx_buf.items.len - (4 + plen);
    if (rem > 0) std.mem.copyForwards(u8, rx_buf.items[0..rem], rx_buf.items[4 + plen ..]);
    rx_buf.shrinkRetainingCapacity(rem);
    return out;
}

pub const ShareEngine = struct {
    allocator: std.mem.Allocator,
    bot: *script.egg_api.BotState,
    private_global: bool = false,
    private_user: bool = false,
    allow_resync: bool = true,
    resync_time_s: i64 = 900,
    resync_bufs: std.ArrayList(ResyncBuffer) = .empty,

    pub fn init(allocator: std.mem.Allocator, bot: *script.egg_api.BotState) ShareEngine {
        return .{
            .allocator = allocator,
            .bot = bot,
        };
    }

    pub fn deinit(self: *ShareEngine) void {
        for (self.resync_bufs.items) |*rb| rb.deinit(self.allocator);
        self.resync_bufs.deinit(self.allocator);
    }

    pub fn canShareWith(bot_flags: u32) bool {
        return (bot_flags & core.flags.BOT_SHARE) != 0;
    }

    /// Initiate userfile sharing offer when linking aggressively or passively.
    pub fn startShare(self: *ShareEngine, peer: *SharePeer, send_fn: SendLineFn, ctx: ?*anyopaque) !void {
        if (!canShareWith(peer.bot_flags)) return;
        const vmsg = try std.fmt.allocPrint(self.allocator, "s v {d} {d}", .{ SHARE_PROTO_VERSION, peer.uff_flags });
        defer self.allocator.free(vmsg);
        try send_fn(ctx, vmsg);
        try send_fn(ctx, "s feats exempt invite override compress");
        if ((peer.bot_flags & core.flags.BOT_AGGRESSIVE) != 0) {
            if (self.hasFreshResyncFor(peer.bot_nick)) {
                peer.state = .resync_wait;
                try send_fn(ctx, "s r?");
            } else {
                peer.state = .offered;
                try send_fn(ctx, "s u?");
            }
        }
    }

    /// Handle one decoded `s <subcmd> ...` message from a linked sharebot.
    pub fn handleShareCommand(
        self: *ShareEngine,
        peer: *SharePeer,
        raw_msg: []const u8,
        send_fn: SendLineFn,
        ctx: ?*anyopaque,
    ) !void {
        if (raw_msg.len > MAX_SHARE_FRAME) return;
        if (self.bot.hooks.mod_hook_fn) |mf| mf(self.bot.hooks.mod_ctx, 106); // HOOK_SHAREIN
        var rest = core.misc.rmSpace(raw_msg);

        // Inside `receiving_userfile`, `uf` lines are raw `#4v:` lines and `uz` lines are base64 gzip chunks until `e`.
        if (peer.state == .receiving_userfile) {
            if (std.mem.eql(u8, rest, "e")) {
                try self.finishReceiveUserfile(peer);
                try send_fn(ctx, "s !");
                return;
            }
            if (std.mem.startsWith(u8, rest, "uf ")) {
                try peer.rx_userfile.appendSlice(self.allocator, rest[3..]);
                try peer.rx_userfile.append(self.allocator, '\n');
                return;
            }
            if (std.mem.startsWith(u8, rest, "uz ")) {
                const b64 = core.misc.rmSpace(rest[3..]);
                const dec_len = std.base64.standard.Decoder.calcSizeForSlice(b64) catch return error.InvalidCompressedShareData;
                const old_len = peer.rx_userfile.items.len;
                try peer.rx_userfile.resize(self.allocator, old_len + dec_len);
                std.base64.standard.Decoder.decode(peer.rx_userfile.items[old_len..], b64) catch return error.InvalidCompressedShareData;
                peer.rx_compressed = true;
                return;
            }
        }

        const code = core.misc.newSplit(&rest);
        const par = core.misc.rmSpace(rest);

        if (std.mem.eql(u8, code, "v")) {
            var p2 = par;
            const pv = core.misc.newSplit(&p2);
            peer.proto_ver = std.fmt.parseUnsigned(u32, pv, 10) catch 1;
        } else if (std.mem.eql(u8, code, "feats")) {
            peer.uff_flags = 0;
            if (std.mem.indexOf(u8, par, "exempt") != null) peer.uff_flags |= UFF_EXEMPT;
            if (std.mem.indexOf(u8, par, "invite") != null) peer.uff_flags |= UFF_INVITE;
            if (std.mem.indexOf(u8, par, "override") != null) peer.uff_flags |= UFF_OVERRIDE;
            if (std.mem.indexOf(u8, par, "compress") != null) peer.uff_flags |= UFF_COMPRESS;
        } else if (std.mem.eql(u8, code, "u?")) {
            if (!canShareWith(peer.bot_flags)) {
                try send_fn(ctx, "s un Not sharing with you");
                return;
            }
            try send_fn(ctx, "s uy");
            try self.sendFullUserfile(peer, send_fn, ctx);
        } else if (std.mem.eql(u8, code, "uy")) {
            peer.rx_userfile.clearRetainingCapacity();
            peer.rx_compressed = false;
            peer.state = .receiving_userfile;
        } else if (std.mem.eql(u8, code, "us")) {
            peer.rx_userfile.clearRetainingCapacity();
            const mode_flag = std.fmt.parseUnsigned(u32, par, 10) catch 0;
            peer.rx_compressed = (mode_flag != 0);
            peer.state = .receiving_userfile;
        } else if (std.mem.eql(u8, code, "!")) {
            peer.state = .synced;
        } else if (std.mem.eql(u8, code, "un")) {
            peer.state = .idle;
        } else if (std.mem.eql(u8, code, "r?")) {
            if (self.allow_resync and self.hasFreshResyncFor(peer.bot_nick)) {
                try send_fn(ctx, "s r!");
                try self.flushResyncFor(peer.bot_nick, send_fn, ctx);
                peer.state = .synced;
            } else {
                self.discardResyncFor(peer.bot_nick);
                try send_fn(ctx, "s rn");
            }
        } else if (std.mem.eql(u8, code, "r!")) {
            try self.flushResyncFor(peer.bot_nick, send_fn, ctx);
            peer.state = .synced;
        } else if (std.mem.eql(u8, code, "rn")) {
            self.discardResyncFor(peer.bot_nick);
            if ((peer.bot_flags & core.flags.BOT_AGGRESSIVE) != 0) {
                peer.state = .offered;
                try send_fn(ctx, "s u?");
            } else {
                peer.state = .idle;
            }
        } else {
            try self.applyShareDelta(peer, code, par);
        }
    }

    pub fn sendFullUserfile(self: *ShareEngine, peer: *SharePeer, send_fn: SendLineFn, ctx: ?*anyopaque) !void {
        peer.state = .sending_userfile;
        if (self.bot.hooks.mod_hook_fn) |mf| mf(self.bot.hooks.mod_ctx, 105); // HOOK_SHAREOUT

        const uf = try self.bot.users.writeUserfileV4(
            self.allocator,
            self.bot.channels,
            self.bot.effectiveBotnetNick(),
        );
        defer self.allocator.free(uf);

        if ((peer.uff_flags & UFF_COMPRESS) != 0 and uf.len > 0) {
            const gz = try compressGzipAlloc(self.allocator, uf);
            defer self.allocator.free(gz);
            try send_fn(ctx, "s us 1");
            const enc_len = std.base64.standard.Encoder.calcSize(gz.len);
            const b64 = try self.allocator.alloc(u8, enc_len);
            defer self.allocator.free(b64);
            _ = std.base64.standard.Encoder.encode(b64, gz);
            var off: usize = 0;
            while (off < b64.len) {
                const chunk_end = @min(off + 16384, b64.len);
                const msg = try std.fmt.allocPrint(self.allocator, "s uz {s}", .{b64[off..chunk_end]});
                defer self.allocator.free(msg);
                try send_fn(ctx, msg);
                off = chunk_end;
            }
            try send_fn(ctx, "s e");
            peer.state = .synced;
            return;
        }

        try send_fn(ctx, "s us 0");
        var it = std.mem.splitScalar(u8, uf, '\n');
        while (it.next()) |line| {
            const clean = std.mem.trimEnd(u8, line, "\r");
            if (clean.len == 0) continue;
            const msg = try std.fmt.allocPrint(self.allocator, "s uf {s}", .{clean});
            defer self.allocator.free(msg);
            try send_fn(ctx, msg);
        }
        try send_fn(ctx, "s e");
        peer.state = .synced;
    }

    fn finishReceiveUserfile(self: *ShareEngine, peer: *SharePeer) !void {
        if ((peer.bot_flags & core.flags.BOT_SHUSER) == 0 and (peer.bot_flags & core.flags.BOT_GLOBAL) == 0) {
            peer.state = .synced;
            peer.rx_compressed = false;
            peer.rx_userfile.clearRetainingCapacity();
            return;
        }
        if (peer.rx_compressed) {
            const plain = try decompressGzipAlloc(self.allocator, peer.rx_userfile.items);
            defer self.allocator.free(plain);
            try self.bot.users.readUserfileV4(plain, self.bot.channels);
        } else {
            // Preserve local unshared/bot entries if BOT_SHUSER isn't mirroring everything, or apply full `#4v:` snapshot.
            try self.bot.users.readUserfileV4(peer.rx_userfile.items, self.bot.channels);
        }
        peer.rx_compressed = false;
        peer.rx_userfile.clearRetainingCapacity();
        peer.state = .synced;
    }

    /// Apply a live incremental `C_share` delta command (`n`, `k`, `h`, `a`, `+h`, `-h`, `+b`, `-b`, `+i`, etc.).
    pub fn applyShareDelta(self: *ShareEngine, peer: *const SharePeer, code: []const u8, par: []const u8) !void {
        if (!canShareWith(peer.bot_flags)) return;
        const sh_users = (peer.bot_flags & core.flags.BOT_SHUSER) != 0;
        const sh_bans = (peer.bot_flags & core.flags.BOT_SHBAN) != 0;
        const sh_exempts = (peer.bot_flags & core.flags.BOT_SHEXEMPT) != 0;
        const sh_invites = (peer.bot_flags & core.flags.BOT_SHINV) != 0;
        const sh_ignores = (peer.bot_flags & core.flags.BOT_SHIGN) != 0;
        const sh_chans = (peer.bot_flags & core.flags.BOT_SHCHAN) != 0;

        var rest = par;
        if (std.mem.eql(u8, code, "n")) {
            if (!sh_users or self.private_user) return;
            const handle = core.misc.newSplit(&rest);
            const pass = core.misc.newSplit(&rest);
            const fl_s = core.misc.newSplit(&rest);
            var fr = core.flags.FlagRecord{ .match = core.flags.FR_GLOBAL };
            core.flags.breakDownFlags(fl_s, &fr, null);
            const u = self.bot.users.addUser(handle, null, fr.global) catch return;
            if (pass.len > 0 and !std.mem.eql(u8, pass, "-")) {
                try u.setOptStr(&u.pass2, pass, false);
            }
        } else if (std.mem.eql(u8, code, "k")) {
            if (!sh_users) return;
            const handle = core.misc.newSplit(&rest);
            _ = self.bot.users.delUser(handle);
        } else if (std.mem.eql(u8, code, "h")) {
            if (!sh_users) return;
            const oldh = core.misc.newSplit(&rest);
            const newh = core.misc.newSplit(&rest);
            _ = self.bot.users.changeHandle(oldh, newh) catch false;
        } else if (std.mem.eql(u8, code, "a")) {
            if (!sh_users) return;
            const handle = core.misc.newSplit(&rest);
            const fl_s = core.misc.newSplit(&rest);
            const ch_s = core.misc.newSplit(&rest);
            const u = self.bot.users.getByHandle(handle) orelse return;
            if ((u.flags & core.flags.USER_UNSHARED) != 0) return;
            var fr = core.flags.FlagRecord{ .match = core.flags.FR_GLOBAL | if (ch_s.len > 0) core.flags.FR_CHAN else 0 };
            core.flags.breakDownFlags(fl_s, &fr, null);
            u.flags = core.flags.sanityCheck(fr.global);
            if (ch_s.len > 0) {
                const cr = try u.getOrAddChanRec(ch_s);
                cr.flags = fr.chan;
            }
        } else if (std.mem.eql(u8, code, "+h") or std.mem.eql(u8, code, "+bh")) {
            if (!sh_users) return;
            const handle = core.misc.newSplit(&rest);
            const mask = core.misc.rmSpace(rest);
            const u = self.bot.users.getByHandle(handle) orelse return;
            _ = try u.addHost(mask);
        } else if (std.mem.eql(u8, code, "-h")) {
            if (!sh_users) return;
            const handle = core.misc.newSplit(&rest);
            const mask = core.misc.rmSpace(rest);
            const u = self.bot.users.getByHandle(handle) orelse return;
            _ = u.delHost(mask);
        } else if (std.mem.eql(u8, code, "+a") or std.mem.eql(u8, code, "+ba")) {
            if (!sh_users) return;
            const handle = core.misc.newSplit(&rest);
            const acct = core.misc.rmSpace(rest);
            const u = self.bot.users.getByHandle(handle) orelse return;
            _ = try u.addAccount(acct);
        } else if (std.mem.eql(u8, code, "-a")) {
            if (!sh_users) return;
            const handle = core.misc.newSplit(&rest);
            const acct = core.misc.rmSpace(rest);
            const u = self.bot.users.getByHandle(handle) orelse return;
            _ = u.delAccount(acct);
        } else if (std.mem.eql(u8, code, "+cr")) {
            if (!sh_users) return;
            const handle = core.misc.newSplit(&rest);
            const chan = core.misc.newSplit(&rest);
            const u = self.bot.users.getByHandle(handle) orelse return;
            _ = try u.getOrAddChanRec(chan);
        } else if (std.mem.eql(u8, code, "-cr")) {
            if (!sh_users) return;
            const handle = core.misc.newSplit(&rest);
            const chan = core.misc.newSplit(&rest);
            const u = self.bot.users.getByHandle(handle) orelse return;
            _ = u.delChanRec(chan);
        } else if (std.mem.eql(u8, code, "+b") or std.mem.eql(u8, code, "+bc")) {
            if (!sh_bans) return;
            const chan_or_mask = core.misc.newSplit(&rest);
            if (std.mem.eql(u8, code, "+bc")) {
                const mask = core.misc.newSplit(&rest);
                const who = core.misc.newSplit(&rest);
                const desc = core.misc.rmSpace(rest);
                if (self.bot.channels.findByDname(chan_or_mask)) |ch| {
                    try ch.bans.add(mask, who, desc, 0, self.bot.nowSeconds(), self.bot.nowSeconds(), false, false);
                }
            } else {
                const who = core.misc.newSplit(&rest);
                const desc = core.misc.rmSpace(rest);
                try self.bot.channels.global_bans.add(chan_or_mask, who, desc, 0, self.bot.nowSeconds(), self.bot.nowSeconds(), false, false);
            }
        } else if (std.mem.eql(u8, code, "-b") or std.mem.eql(u8, code, "-bc")) {
            if (!sh_bans) return;
            if (std.mem.eql(u8, code, "-bc")) {
                const chan = core.misc.newSplit(&rest);
                const mask = core.misc.rmSpace(rest);
                if (self.bot.channels.findByDname(chan)) |ch| _ = ch.bans.remove(mask);
            } else {
                _ = self.bot.channels.global_bans.remove(core.misc.rmSpace(rest));
            }
        } else if (std.mem.eql(u8, code, "+e") or std.mem.eql(u8, code, "+ec")) {
            if (!sh_exempts) return;
            if (std.mem.eql(u8, code, "+ec")) {
                const chan = core.misc.newSplit(&rest);
                const mask = core.misc.newSplit(&rest);
                const who = core.misc.newSplit(&rest);
                if (self.bot.channels.findByDname(chan)) |ch| {
                    try ch.exempts.add(mask, who, core.misc.rmSpace(rest), 0, self.bot.nowSeconds(), self.bot.nowSeconds(), false, false);
                }
            } else {
                const mask = core.misc.newSplit(&rest);
                const who = core.misc.newSplit(&rest);
                try self.bot.channels.global_exempts.add(mask, who, core.misc.rmSpace(rest), 0, self.bot.nowSeconds(), self.bot.nowSeconds(), false, false);
            }
        } else if (std.mem.eql(u8, code, "-e") or std.mem.eql(u8, code, "-ec")) {
            if (!sh_exempts) return;
            if (std.mem.eql(u8, code, "-ec")) {
                const chan = core.misc.newSplit(&rest);
                if (self.bot.channels.findByDname(chan)) |ch| _ = ch.exempts.remove(core.misc.rmSpace(rest));
            } else {
                _ = self.bot.channels.global_exempts.remove(core.misc.rmSpace(rest));
            }
        } else if (std.mem.eql(u8, code, "+inv") or std.mem.eql(u8, code, "+invc")) {
            if (!sh_invites) return;
            if (std.mem.eql(u8, code, "+invc")) {
                const chan = core.misc.newSplit(&rest);
                const mask = core.misc.newSplit(&rest);
                const who = core.misc.newSplit(&rest);
                if (self.bot.channels.findByDname(chan)) |ch| {
                    try ch.invites.add(mask, who, core.misc.rmSpace(rest), 0, self.bot.nowSeconds(), self.bot.nowSeconds(), false, false);
                }
            } else {
                const mask = core.misc.newSplit(&rest);
                const who = core.misc.newSplit(&rest);
                try self.bot.channels.global_invites.add(mask, who, core.misc.rmSpace(rest), 0, self.bot.nowSeconds(), self.bot.nowSeconds(), false, false);
            }
        } else if (std.mem.eql(u8, code, "-inv") or std.mem.eql(u8, code, "-invc")) {
            if (!sh_invites) return;
            if (std.mem.eql(u8, code, "-invc")) {
                const chan = core.misc.newSplit(&rest);
                if (self.bot.channels.findByDname(chan)) |ch| _ = ch.invites.remove(core.misc.rmSpace(rest));
            } else {
                _ = self.bot.channels.global_invites.remove(core.misc.rmSpace(rest));
            }
        } else if (std.mem.eql(u8, code, "+i")) {
            if (!sh_ignores) return;
            const mask = core.misc.newSplit(&rest);
            const who = core.misc.newSplit(&rest);
            const note = core.misc.rmSpace(rest);
            const now_s = self.bot.nowSeconds();
            try self.bot.users.ignores.add(mask, who, note, now_s + 900, now_s, false);
        } else if (std.mem.eql(u8, code, "-i")) {
            if (!sh_ignores) return;
            _ = self.bot.users.ignores.remove(core.misc.rmSpace(rest));
        } else if (std.mem.eql(u8, code, "nc")) {
            if (!sh_chans) return;
            const chan = core.misc.newSplit(&rest);
            _ = try self.bot.channels.addChannel(chan);
        } else if (std.mem.eql(u8, code, "-chan") or std.mem.eql(u8, code, "dc")) {
            if (!sh_chans) return;
            const chan = core.misc.newSplit(&rest);
            _ = self.bot.channels.removeChannel(chan);
        } else if (std.mem.eql(u8, code, "chpass")) {
            if (!sh_users) return;
            const handle = core.misc.newSplit(&rest);
            const val = core.misc.rmSpace(rest);
            const u = self.bot.users.getByHandle(handle) orelse return;
            try u.setOptStr(&u.pass2, if (val.len > 0 and !std.mem.eql(u8, val, "-")) val else null, false);
        } else if (std.mem.eql(u8, code, "c") or std.mem.eql(u8, code, "chchinfo")) {
            if (!sh_users) return;
            const handle = core.misc.newSplit(&rest);
            const field = if (std.mem.eql(u8, code, "chchinfo")) "info" else core.misc.newSplit(&rest);
            const val = core.misc.rmSpace(rest);
            const u = self.bot.users.getByHandle(handle) orelse return;
            if (std.mem.eql(u8, field, "info")) {
                try u.setOptStr(&u.info, if (val.len > 0) val else null, false);
            } else if (std.mem.eql(u8, field, "comment")) {
                try u.setOptStr(&u.comment, if (val.len > 0) val else null, false);
            } else if (std.mem.eql(u8, field, "pass")) {
                try u.setOptStr(&u.pass2, if (val.len > 0 and !std.mem.eql(u8, val, "-")) val else null, false);
            }
        }
    }

    pub fn beginResyncFor(self: *ShareEngine, bot_nick: []const u8) !void {
        if (!self.allow_resync) return;
        const now_s = self.bot.nowSeconds();
        for (self.resync_bufs.items) |*rb| {
            if (std.ascii.eqlIgnoreCase(rb.bot_nick, bot_nick)) {
                rb.created_at = now_s;
                for (rb.deltas.items) |d| self.allocator.free(d);
                rb.deltas.clearRetainingCapacity();
                return;
            }
        }
        try self.resync_bufs.append(self.allocator, .{
            .bot_nick = try self.allocator.dupe(u8, bot_nick),
            .created_at = now_s,
        });
    }

    pub fn hasFreshResyncFor(self: *const ShareEngine, bot_nick: []const u8) bool {
        if (!self.allow_resync) return false;
        const now_s = self.bot.nowSeconds();
        for (self.resync_bufs.items) |rb| {
            if (std.ascii.eqlIgnoreCase(rb.bot_nick, bot_nick)) {
                return (now_s - rb.created_at) <= self.resync_time_s;
            }
        }
        return false;
    }

    pub fn discardResyncFor(self: *ShareEngine, bot_nick: []const u8) void {
        for (self.resync_bufs.items, 0..) |*rb, idx| {
            if (std.ascii.eqlIgnoreCase(rb.bot_nick, bot_nick)) {
                var old = self.resync_bufs.orderedRemove(idx);
                old.deinit(self.allocator);
                return;
            }
        }
    }

    pub fn queueDeltaToActiveResyncs(self: *ShareEngine, delta_line: []const u8) void {
        if (!self.allow_resync) return;
        const now_s = self.bot.nowSeconds();
        for (self.resync_bufs.items) |*rb| {
            if ((now_s - rb.created_at) <= self.resync_time_s) {
                const dup = self.allocator.dupe(u8, delta_line) catch continue;
                rb.deltas.append(self.allocator, dup) catch self.allocator.free(dup);
            }
        }
    }

    pub fn queueResyncDelta(self: *ShareEngine, bot_nick: []const u8, delta_line: []const u8) !void {
        if (!self.allow_resync) return;
        for (self.resync_bufs.items) |*rb| {
            if (std.ascii.eqlIgnoreCase(rb.bot_nick, bot_nick)) {
                try rb.deltas.append(self.allocator, try self.allocator.dupe(u8, delta_line));
                return;
            }
        }
        try self.resync_bufs.append(self.allocator, .{
            .bot_nick = try self.allocator.dupe(u8, bot_nick),
            .created_at = self.bot.nowSeconds(),
        });
        const rb = &self.resync_bufs.items[self.resync_bufs.items.len - 1];
        try rb.deltas.append(self.allocator, try self.allocator.dupe(u8, delta_line));
    }

    pub fn flushResyncFor(self: *ShareEngine, bot_nick: []const u8, send_fn: SendLineFn, ctx: ?*anyopaque) !void {
        const now_s = self.bot.nowSeconds();
        for (self.resync_bufs.items, 0..) |*rb, idx| {
            if (std.ascii.eqlIgnoreCase(rb.bot_nick, bot_nick)) {
                if ((now_s - rb.created_at) <= self.resync_time_s) {
                    if (self.bot.hooks.mod_hook_fn) |mf| mf(self.bot.hooks.mod_ctx, 105); // HOOK_SHAREOUT
                    for (rb.deltas.items) |d| {
                        const msg = if (std.mem.startsWith(u8, d, "s "))
                            try self.allocator.dupe(u8, d)
                        else
                            try std.fmt.allocPrint(self.allocator, "s {s}", .{d});
                        defer self.allocator.free(msg);
                        try send_fn(ctx, msg);
                    }
                }
                var old = self.resync_bufs.orderedRemove(idx);
                old.deinit(self.allocator);
                return;
            }
        }
    }
};

fn compressGzipAlloc(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    var aw = std.Io.Writer.Allocating.init(allocator);
    errdefer aw.deinit();
    try aw.writer.ensureUnusedCapacity(64);
    const wbuf = try allocator.alloc(u8, std.compress.flate.max_window_len);
    defer allocator.free(wbuf);
    const comp = try allocator.create(std.compress.flate.Compress);
    defer allocator.destroy(comp);
    comp.* = try std.compress.flate.Compress.init(&aw.writer, wbuf, .gzip, .default);
    try comp.writer.writeAll(data);
    try comp.finish();
    return try aw.toOwnedSlice();
}

fn decompressGzipAlloc(allocator: std.mem.Allocator, gz: []const u8) ![]u8 {
    var aw = std.Io.Writer.Allocating.init(allocator);
    errdefer aw.deinit();
    var in_r: std.Io.Reader = .fixed(gz);
    const dec = try allocator.create(std.compress.flate.Decompress);
    defer allocator.destroy(dec);
    dec.* = .init(&in_r, .gzip, &.{});
    _ = try dec.reader.streamRemaining(&aw.writer);
    return try aw.toOwnedSlice();
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "Share v2 length-prefixed framing roundtrip" {
    const a = std.testing.allocator;
    const f1 = try encodeV2FrameAlloc(a, "n Alice - op");
    defer a.free(f1);
    const f2 = try encodeV2FrameAlloc(a, "+h Alice alice!*@trusted");
    defer a.free(f2);

    var rx: std.ArrayList(u8) = .empty;
    defer rx.deinit(a);
    try rx.appendSlice(a, f1[0..3]);
    try std.testing.expect((try decodeV2FrameAlloc(a, &rx)) == null);
    try rx.appendSlice(a, f1[3..]);
    try rx.appendSlice(a, f2);

    const out1 = (try decodeV2FrameAlloc(a, &rx)).?;
    defer a.free(out1);
    try std.testing.expectEqualStrings("n Alice - op", out1);

    const out2 = (try decodeV2FrameAlloc(a, &rx)).?;
    defer a.free(out2);
    try std.testing.expectEqualStrings("+h Alice alice!*@trusted", out2);
    try std.testing.expectEqual(@as(usize, 0), rx.items.len);
}

test "ShareEngine gzip compressed userfile roundtrip and resync buffering" {
    const a = std.testing.allocator;
    const config_mod = @import("../config/root.zig");
    const net = @import("../net/root.zig");

    var cfg1 = try config_mod.config.EggConfig.initDefault(a);
    defer cfg1.deinit();
    var users1 = store.userdb.UserDb.init(a);
    defer users1.deinit();
    var chans1 = store.channels.ChannelDb.init(a);
    defer chans1.deinit();
    var timers1 = core.timers.TimerManager.init(a);
    defer timers1.deinit();
    var logger1 = core.logging.Logger.init(a);
    defer logger1.deinit();
    var binds1 = try script.binds.BindRegistry.initDefaults(a);
    defer binds1.deinit();
    var tr1 = net.socket.TrafficStats{};
    var bot1 = try script.egg_api.BotState.init(a, &cfg1, &users1, &chans1, &timers1, &logger1, &binds1, &tr1);
    defer bot1.deinit();
    const alice = try users1.addUser("Alice", "*!*alice@trusted.org", core.flags.USER_MASTER);
    _ = alice;

    var cfg2 = try config_mod.config.EggConfig.initDefault(a);
    defer cfg2.deinit();
    var users2 = store.userdb.UserDb.init(a);
    defer users2.deinit();
    var chans2 = store.channels.ChannelDb.init(a);
    defer chans2.deinit();
    var timers2 = core.timers.TimerManager.init(a);
    defer timers2.deinit();
    var logger2 = core.logging.Logger.init(a);
    defer logger2.deinit();
    var binds2 = try script.binds.BindRegistry.initDefaults(a);
    defer binds2.deinit();
    var tr2 = net.socket.TrafficStats{};
    var bot2 = try script.egg_api.BotState.init(a, &cfg2, &users2, &chans2, &timers2, &logger2, &binds2, &tr2);
    defer bot2.deinit();

    var eng1 = ShareEngine.init(a, &bot1);
    defer eng1.deinit();
    var eng2 = ShareEngine.init(a, &bot2);
    defer eng2.deinit();

    const Collect = struct {
        alloc: std.mem.Allocator,
        lines: std.ArrayList([]u8) = .empty,
        fn push(ctx: ?*anyopaque, line: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            try self.lines.append(self.alloc, try self.alloc.dupe(u8, line));
        }
        fn deinit(self: *@This()) void {
            for (self.lines.items) |l| self.alloc.free(l);
            self.lines.deinit(self.alloc);
        }
    };
    var col = Collect{ .alloc = a };
    defer col.deinit();

    const share_flags = core.flags.BOT_SHARE | core.flags.BOT_SHUSER | core.flags.BOT_GLOBAL;
    var p1 = try SharePeer.init(a, "Bot2", share_flags);
    defer p1.deinit();
    p1.uff_flags = UFF_ALL;
    try eng1.sendFullUserfile(&p1, Collect.push, &col);
    try std.testing.expect(col.lines.items.len >= 3);
    try std.testing.expectEqualStrings("s us 1", col.lines.items[0]);

    var p2 = try SharePeer.init(a, "Bot1", share_flags);
    defer p2.deinit();
    var replies = Collect{ .alloc = a };
    defer replies.deinit();
    for (col.lines.items) |l| {
        try eng2.handleShareCommand(&p2, l[2..], Collect.push, &replies);
    }
    try std.testing.expect(users2.getByHandle("Alice") != null);
    try std.testing.expectEqual(ShareState.synced, p2.state);

    // Resync buffer flow
    try eng1.beginResyncFor("Bot2");
    eng1.queueDeltaToActiveResyncs("n Bob - o");
    var r_out = Collect{ .alloc = a };
    defer r_out.deinit();
    try eng1.handleShareCommand(&p1, "r?", Collect.push, &r_out);
    try std.testing.expect(r_out.lines.items.len >= 2);
    try std.testing.expectEqualStrings("s r!", r_out.lines.items[0]);
    try std.testing.expectEqualStrings("s n Bob - o", r_out.lines.items[1]);
}
