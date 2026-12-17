// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! C-ABI Compatibility Layer for Third-Party Eggdrop Custom Modules
//! (`src/modules.c`, `src/mod/module.h`, `Function *global` table + `dlopen`).
//!
//! Allows existing `.so` modules compiled against Zigdrop's standalone C compat
//! SDK (`zig/compat/include/eggdrop/compat.h` or legacy `#include "src/mod/module.h"`)
//! to load cleanly, access `dcc[idx]`, register commands/hooks/Tcl vars, call
//! `dprintf`/`putlog`/`egg_eval`, and unload safely.

const std = @import("std");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const store = @import("../store/root.zig");
const script = @import("../script/root.zig");
const botnet = @import("../botnet/root.zig");
const reg = @import("registry.zig");

pub const GLOBAL_TABLE_LEN: usize = 343;
pub const EGG_API_VERSION: c_int = 1;
pub const EGG_CORE_MAJOR: c_int = 110;
pub const EGG_CORE_MINOR: c_int = 1;

pub const CBuiltinFn = *const fn (?*anyopaque, c_int, ?[*:0]u8) callconv(.c) c_int;
pub const CTclCmdFn = *const fn (?*anyopaque, ?*CTclInterp, c_int, ?[*]?[*:0]const u8) callconv(.c) c_int;
pub const CStartFn = *const fn (*const [GLOBAL_TABLE_LEN]?*const anyopaque) callconv(.c) ?[*:0]const u8;
pub const CHookFn = *const fn () callconv(.c) void;
pub const CTimerFn = *const fn () callconv(.c) c_int;
pub const CModuleFunc = ?*const anyopaque;

var empty_interp_str: [1:0]u8 = .{0};

pub const CTclInterp = extern struct {
    result: [*:0]u8 = @ptrCast(&empty_interp_str),
    freeProc: ?*const anyopaque = null,
    errorLine: c_int = 0,
    ctx: ?*CompatContext = null,
    allocator_ptr: ?*const std.mem.Allocator = null,
    owned_buf: ?[*]u8 = null,
    owned_len: usize = 0,
    owned_cap: usize = 0,

    pub fn init(allocator: *const std.mem.Allocator, ctx: ?*CompatContext) CTclInterp {
        return .{
            .ctx = ctx,
            .allocator_ptr = allocator,
        };
    }

    pub fn deinit(self: *CTclInterp) void {
        if (self.owned_buf) |bp| {
            if (self.allocator_ptr) |ap| {
                ap.free(bp[0..self.owned_cap]);
            }
        }
        self.owned_buf = null;
        self.owned_len = 0;
        self.owned_cap = 0;
        self.result = @ptrCast(&empty_interp_str);
    }

    pub fn setSlice(self: *CTclInterp, text: []const u8) void {
        self.owned_len = 0;
        self.appendSlice(text);
    }

    pub fn appendSlice(self: *CTclInterp, text: []const u8) void {
        const ap = self.allocator_ptr orelse return;
        const need = self.owned_len + text.len + 1;
        if (need > self.owned_cap) {
            const new_cap = @max(need, @max(self.owned_cap * 2, 128));
            const new_buf = ap.alloc(u8, new_cap) catch return;
            if (self.owned_buf) |old_bp| {
                if (self.owned_len > 0) @memcpy(new_buf[0..self.owned_len], old_bp[0..self.owned_len]);
                ap.free(old_bp[0..self.owned_cap]);
            }
            self.owned_buf = new_buf.ptr;
            self.owned_cap = new_cap;
        }
        const bp = self.owned_buf.?;
        if (text.len > 0) @memcpy(bp[self.owned_len .. self.owned_len + text.len], text);
        self.owned_len += text.len;
        bp[self.owned_len] = 0;
        self.result = @ptrCast(bp);
    }

    pub fn resultSlice(self: *const CTclInterp) []const u8 {
        return std.mem.span(self.result);
    }
};

pub const CompatTclCmd = struct {
    name: []u8,
    name_z: [*:0]u8,
    c_fn: CTclCmdFn,
    ctx: *CompatContext,

    pub fn deinit(self: *CompatTclCmd, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        const sp = std.mem.span(self.name_z);
        allocator.free(self.name_z[0 .. sp.len + 1]);
    }
};

export fn Tcl_SetResult(irp_ptr: ?*CTclInterp, res: ?[*:0]u8, free_proc: ?*const anyopaque) callconv(.c) void {
    const irp = irp_ptr orelse return;
    _ = free_proc;
    if (res) |rp| {
        irp.setSlice(std.mem.span(rp));
    } else {
        irp.setSlice("");
    }
}

export fn Tcl_ResetResult(irp_ptr: ?*CTclInterp) callconv(.c) void {
    const irp = irp_ptr orelse return;
    irp.setSlice("");
    irp.errorLine = 0;
}

export fn Tcl_GetStringResult(irp_ptr: ?*const CTclInterp) callconv(.c) [*:0]const u8 {
    const irp = irp_ptr orelse return @ptrCast(&empty_interp_str);
    return irp.result;
}

export fn Tcl_AppendResult(irp_ptr: ?*CTclInterp, ...) callconv(.c) void {
    const irp = irp_ptr orelse return;
    var va = @cVaStart();
    defer @cVaEnd(&va);
    while (true) {
        const seg = @cVaArg(&va, ?[*:0]const u8) orelse break;
        irp.appendSlice(std.mem.span(seg));
    }
}

export fn Tcl_AppendElement(irp_ptr: ?*CTclInterp, elem_ptr: ?[*:0]const u8) callconv(.c) void {
    const irp = irp_ptr orelse return;
    const elem = if (elem_ptr) |ep| std.mem.span(ep) else "";
    if (irp.resultSlice().len > 0) irp.appendSlice(" ");
    const needs_braces = elem.len == 0 or std.mem.indexOfAny(u8, elem, " \t\r\n\"$") != null;
    if (needs_braces) {
        irp.appendSlice("{");
        irp.appendSlice(elem);
        irp.appendSlice("}");
    } else {
        irp.appendSlice(elem);
    }
}

export fn Tcl_Eval(irp_ptr: ?*CTclInterp, code_ptr: ?[*:0]const u8) callconv(.c) c_int {
    const irp = irp_ptr orelse return 1;
    const ctx = irp.ctx orelse active_compat orelse return 1;
    const code = if (code_ptr) |p| std.mem.span(p) else return 1;
    const hook = ctx.mgr.bot.hooks.eval_script_fn orelse return 1;
    const out = hook(ctx.mgr.bot.hooks.ctx, ctx.allocator, code) catch |err| {
        irp.setSlice(@errorName(err));
        return 1;
    };
    defer ctx.allocator.free(out);
    irp.setSlice(out);
    return 0;
}

var c_tcl_var_buf: [1024]u8 = undefined;
export fn Tcl_SetVar(irp_ptr: ?*CTclInterp, name_ptr: ?[*:0]const u8, val_ptr: ?[*:0]const u8, _: c_int) callconv(.c) ?[*:0]const u8 {
    const ctx = (if (irp_ptr) |ip| ip.ctx else null) orelse active_compat orelse return null;
    const n = if (name_ptr) |p| std.mem.span(p) else return null;
    const v = if (val_ptr) |p| std.mem.span(p) else "";
    ctx.mgr.bot.setVar(n, v) catch return null;
    const len = @min(v.len, c_tcl_var_buf.len - 1);
    @memcpy(c_tcl_var_buf[0..len], v[0..len]);
    c_tcl_var_buf[len] = 0;
    return @ptrCast(&c_tcl_var_buf);
}

export fn Tcl_GetVar(irp_ptr: ?*CTclInterp, name_ptr: ?[*:0]const u8, _: c_int) callconv(.c) ?[*:0]const u8 {
    const ctx = (if (irp_ptr) |ip| ip.ctx else null) orelse active_compat orelse return null;
    const n = if (name_ptr) |p| std.mem.span(p) else return null;
    const v = ctx.mgr.bot.getVar(n) orelse return null;
    const len = @min(v.len, c_tcl_var_buf.len - 1);
    @memcpy(c_tcl_var_buf[0..len], v[0..len]);
    c_tcl_var_buf[len] = 0;
    return @ptrCast(&c_tcl_var_buf);
}

pub const CmdEntry = extern struct {
    name: ?[*:0]const u8,
    flags: ?[*:0]const u8,
    func: ?*const anyopaque,
    funcname: ?[*:0]const u8,
};

pub const TclIntEntry = extern struct {
    name: ?[*:0]const u8,
    val: ?*c_int,
    readonly: c_int,
};

pub const TclStringEntry = extern struct {
    name: ?[*:0]const u8,
    buf: ?[*:0]u8,
    length: c_int,
    flags: c_int,
};

pub const TclCmdEntry = extern struct {
    name: ?[*:0]const u8,
    func: ?*const anyopaque,
};

pub const FlagRecordC = extern struct {
    match: c_int,
    global: c_int,
    udef_global: c_int,
    bot: isize,
    chan: c_int,
    udef_chan: c_int,

    fn toZig(self: FlagRecordC) core.flags.FlagRecord {
        return .{
            .match = @bitCast(self.match),
            .global = @bitCast(self.global),
            .udef_global = @bitCast(self.udef_global),
            .bot = @truncate(@as(usize, @bitCast(self.bot))),
            .chan = @bitCast(self.chan),
            .udef_chan = @bitCast(self.udef_chan),
        };
    }

    fn fromZig(fr: core.flags.FlagRecord) FlagRecordC {
        return .{
            .match = @bitCast(fr.match),
            .global = @bitCast(fr.global),
            .udef_global = @bitCast(fr.udef_global),
            .bot = @intCast(fr.bot),
            .chan = @bitCast(fr.chan),
            .udef_chan = @bitCast(fr.udef_chan),
        };
    }
};

pub const ModuleEntryC = extern struct {
    name: ?[*:0]u8,
    major: c_int,
    minor: c_int,
    patch: c_int,
    hand: ?*anyopaque,
    funcs: ?[*]const ?*const anyopaque,
};

pub const EggdropApiC = extern struct {
    version: u32,
    count: u32,
    funcs: [*]const ?*const anyopaque,
};

pub const CompatBuiltin = struct {
    table: []u8,
    cmd_name: []u8,
    bind_proc: []u8,
    c_fn: CBuiltinFn,
    ctx: *CompatContext,

    pub fn deinit(self: *CompatBuiltin, allocator: std.mem.Allocator) void {
        allocator.free(self.table);
        allocator.free(self.cmd_name);
        allocator.free(self.bind_proc);
    }
};

pub const CompatHook = struct {
    hook_id: reg.HookId,
    c_fn: CHookFn,
};

pub const CompatContext = struct {
    allocator: std.mem.Allocator,
    mgr: *reg.ModuleManager,
    allocs: std.AutoHashMapUnmanaged(usize, usize) = .{},
    builtins: std.ArrayList(*CompatBuiltin) = .empty,
    tcl_cmds: std.ArrayList(*CompatTclCmd) = .empty,
    hooks: std.ArrayList(CompatHook) = .empty,
    dyn_tables: std.ArrayList([*:0]u8) = .empty,
    last_registered_table: ?[*]const ?*const anyopaque = null,
    last_registered_major: u16 = 1,
    last_registered_minor: u16 = 0,
    last_registered_name: ?[]u8 = null,

    pub fn init(allocator: std.mem.Allocator, mgr: *reg.ModuleManager) CompatContext {
        return .{
            .allocator = allocator,
            .mgr = mgr,
        };
    }

    pub fn deinit(self: *CompatContext) void {
        for (self.hooks.items) |h| {
            self.mgr.hooks.delHook(h.hook_id, cHookTrampoline);
        }
        self.hooks.deinit(self.allocator);

        for (self.tcl_cmds.items) |tc| {
            if (self.mgr.bot.hooks.rem_script_cmd_fn) |rf| {
                rf(self.mgr.bot.hooks.script_ctx orelse self.mgr.bot.hooks.ctx, tc.name);
            }
            tc.deinit(self.allocator);
            self.allocator.destroy(tc);
        }
        self.tcl_cmds.deinit(self.allocator);

        for (self.builtins.items) |b| {
            _ = self.mgr.bot.binds.unbind(b.table, b.cmd_name, b.bind_proc);
            b.deinit(self.allocator);
            self.allocator.destroy(b);
        }
        self.builtins.deinit(self.allocator);

        for (self.dyn_tables.items) |dt| {
            const sp = std.mem.span(dt);
            self.allocator.free(dt[0 .. sp.len + 1]);
        }
        self.dyn_tables.deinit(self.allocator);

        var it = self.allocs.iterator();
        while (it.next()) |e| {
            const ptr: [*]u8 = @ptrFromInt(e.key_ptr.*);
            self.allocator.free(ptr[0..e.value_ptr.*]);
        }
        self.allocs.deinit(self.allocator);
        if (self.last_registered_name) |n| self.allocator.free(n);
    }
};

var active_compat: ?*CompatContext = null;
var c_now: c_long = 0;

// Exact Eggdrop 1.10 LP64 ABI layout for `struct dcc_t` (`sizeof == 472`).
const DCC_T_SIZE: usize = 472;
const DCC_T_OFF_SOCK: usize = 0;
const DCC_T_OFF_PORT: usize = 48;
const DCC_T_OFF_NICK: usize = 64;
const DCC_T_NICK_CAP: usize = 33;
const DCC_T_OFF_HOST: usize = 97;
const DCC_T_HOST_CAP: usize = 324;
const DCC_SHADOW_MAX: usize = 64;

var c_dcc_storage: [DCC_SHADOW_MAX][DCC_T_SIZE]u8 = @splat(@splat(0));
var c_dcc_ptr: [*]u8 = @ptrCast(&c_dcc_storage);
var c_dcc_total: c_int = 0;
var c_dcc_idx_map: [DCC_SHADOW_MAX]i64 = @splat(-1);

// Global string slots (`origbotname`, `botuser`, `admin`, `userfile`, `ver`, `Version`, `botnetnick`, `botname`)
var c_origbotname: [64]u8 = @splat(0);
var c_botuser: [64]u8 = @splat(0);
var c_admin: [128]u8 = @splat(0);
var c_userfile: [256]u8 = @splat(0);
var c_ver: [64]u8 = @splat(0);
var c_Version: [128]u8 = @splat(0);
var c_botnetnick: [64]u8 = @splat(0);
var c_botname: [128]u8 = @splat(0);

// Bind table names + pointer-to-pointer holders (`#define H_dcc (*(p_tcl_bind_list *)(global[174]))`)
var tbl_dcc: [8]u8 = "dcc\x00\x00\x00\x00\x00".*;
var tbl_filt: [8]u8 = "filt\x00\x00\x00\x00".*;
var tbl_chon: [8]u8 = "chon\x00\x00\x00\x00".*;
var tbl_chof: [8]u8 = "chof\x00\x00\x00\x00".*;
var tbl_load: [8]u8 = "load\x00\x00\x00\x00".*;
var tbl_unld: [8]u8 = "unld\x00\x00\x00\x00".*;
var tbl_chat: [8]u8 = "chat\x00\x00\x00\x00".*;
var tbl_act: [8]u8 = "act\x00\x00\x00\x00\x00".*;
var tbl_bcst: [8]u8 = "bcst\x00\x00\x00\x00".*;
var tbl_bot: [8]u8 = "bot\x00\x00\x00\x00\x00".*;
var tbl_link: [8]u8 = "link\x00\x00\x00\x00".*;
var tbl_disc: [8]u8 = "disc\x00\x00\x00\x00".*;
var tbl_away: [8]u8 = "away\x00\x00\x00\x00".*;
var tbl_nkch: [8]u8 = "nkch\x00\x00\x00\x00".*;
var tbl_event: [8]u8 = "evnt\x00\x00\x00\x00".*;

var h_dcc_ptr: ?*const anyopaque = @ptrCast(&tbl_dcc);
var h_filt_ptr: ?*const anyopaque = @ptrCast(&tbl_filt);
var h_chon_ptr: ?*const anyopaque = @ptrCast(&tbl_chon);
var h_chof_ptr: ?*const anyopaque = @ptrCast(&tbl_chof);
var h_load_ptr: ?*const anyopaque = @ptrCast(&tbl_load);
var h_unld_ptr: ?*const anyopaque = @ptrCast(&tbl_unld);
var h_chat_ptr: ?*const anyopaque = @ptrCast(&tbl_chat);
var h_act_ptr: ?*const anyopaque = @ptrCast(&tbl_act);
var h_bcst_ptr: ?*const anyopaque = @ptrCast(&tbl_bcst);
var h_bot_ptr: ?*const anyopaque = @ptrCast(&tbl_bot);
var h_link_ptr: ?*const anyopaque = @ptrCast(&tbl_link);
var h_disc_ptr: ?*const anyopaque = @ptrCast(&tbl_disc);
var h_away_ptr: ?*const anyopaque = @ptrCast(&tbl_away);
var h_nkch_ptr: ?*const anyopaque = @ptrCast(&tbl_nkch);
var h_event_ptr: ?*const anyopaque = @ptrCast(&tbl_event);

fn writeCStr(buf: []u8, src: []const u8) void {
    const n = @min(src.len, buf.len - 1);
    @memcpy(buf[0..n], src[0..n]);
    buf[n] = 0;
}

fn syncGlobalStrings(ctx: *CompatContext) void {
    c_now = @intCast(ctx.mgr.bot.nowSeconds());
    const bot = ctx.mgr.bot;
    writeCStr(&c_origbotname, bot.config.bot.nick);
    writeCStr(&c_botuser, bot.config.bot.username);
    writeCStr(&c_admin, bot.config.bot.admin);
    writeCStr(&c_userfile, bot.config.paths.userfile);
    writeCStr(&c_ver, "1.10.1");
    writeCStr(&c_Version, "Eggdrop v1.10.1 (Zigdrop C-ABI)");
    writeCStr(&c_botnetnick, if (bot.config.bot.botnet_nick.len > 0) bot.config.bot.botnet_nick else bot.botnick);
    writeCStr(&c_botname, bot.botname_str);
}

fn syncDccShadow(ctx: *CompatContext, target_zig_idx: i64) c_int {
    syncGlobalStrings(ctx);
    var found_slot: ?c_int = null;
    if (ctx.mgr.dcc_mgr) |dm| {
        const count = @min(dm.entries.items.len, DCC_SHADOW_MAX);
        for (dm.entries.items[0..count], 0..) |entry, slot| {
            @memset(&c_dcc_storage[slot], 0);
            const sock_val: c_long = @intCast(entry.fd);
            @memcpy(c_dcc_storage[slot][DCC_T_OFF_SOCK .. DCC_T_OFF_SOCK + @sizeOf(c_long)], std.mem.asBytes(&sock_val));
            const port_val: c_uint = @intCast(entry.port);
            @memcpy(c_dcc_storage[slot][DCC_T_OFF_PORT .. DCC_T_OFF_PORT + @sizeOf(c_uint)], std.mem.asBytes(&port_val));
            writeCStr(c_dcc_storage[slot][DCC_T_OFF_NICK .. DCC_T_OFF_NICK + DCC_T_NICK_CAP], if (entry.nick.len > 0) entry.nick else "*");
            writeCStr(c_dcc_storage[slot][DCC_T_OFF_HOST .. DCC_T_OFF_HOST + DCC_T_HOST_CAP], if (entry.host.len > 0) entry.host else "localhost");
            c_dcc_idx_map[slot] = entry.idx;
            if (entry.idx == target_zig_idx) {
                found_slot = @intCast(slot);
            }
        }
        c_dcc_total = @intCast(count);
        if (found_slot) |s| return s;
        if (count < DCC_SHADOW_MAX) {
            @memset(&c_dcc_storage[count], 0);
            writeCStr(c_dcc_storage[count][DCC_T_OFF_NICK .. DCC_T_OFF_NICK + DCC_T_NICK_CAP], "*");
            writeCStr(c_dcc_storage[count][DCC_T_OFF_HOST .. DCC_T_OFF_HOST + DCC_T_HOST_CAP], "localhost");
            c_dcc_idx_map[count] = target_zig_idx;
            c_dcc_total = @intCast(count + 1);
            return @intCast(count);
        }
        return 0;
    }

    @memset(&c_dcc_storage[0], 0);
    writeCStr(c_dcc_storage[0][DCC_T_OFF_NICK .. DCC_T_OFF_NICK + DCC_T_NICK_CAP], "*");
    writeCStr(c_dcc_storage[0][DCC_T_OFF_HOST .. DCC_T_OFF_HOST + DCC_T_HOST_CAP], "localhost");
    c_dcc_idx_map[0] = target_zig_idx;
    c_dcc_total = 1;
    return 0;
}

fn handleToTableName(h: ?*const anyopaque) []const u8 {
    if (h == null) return "dcc";
    const cstr: [*:0]const u8 = @ptrCast(h.?);
    const s = std.mem.span(cstr);
    return if (s.len > 0) s else "dcc";
}

// ---------------------------------------------------------------------------
// C-ABI Shims
// ---------------------------------------------------------------------------

export fn c_mod_malloc(size: c_int, _: ?[*:0]const u8, _: ?[*:0]const u8, _: c_int) callconv(.c) ?*anyopaque {
    const ctx = active_compat orelse return null;
    if (size <= 0) return null;
    const n: usize = @intCast(size);
    const slice = ctx.allocator.alloc(u8, n) catch return null;
    ctx.allocs.put(ctx.allocator, @intFromPtr(slice.ptr), n) catch {
        ctx.allocator.free(slice);
        return null;
    };
    return slice.ptr;
}

export fn c_mod_free(ptr: ?*anyopaque, _: ?[*:0]const u8, _: ?[*:0]const u8, _: c_int) callconv(.c) void {
    const ctx = active_compat orelse return;
    const p = ptr orelse return;
    if (ctx.allocs.fetchRemove(@intFromPtr(p))) |kv| {
        const raw: [*]u8 = @ptrCast(p);
        ctx.allocator.free(raw[0..kv.value]);
    }
}

export fn c_mod_realloc(ptr: ?*anyopaque, size: c_int, file: ?[*:0]const u8, line: c_int) callconv(.c) ?*anyopaque {
    if (ptr == null) return c_mod_malloc(size, null, file, line);
    const ctx = active_compat orelse return null;
    const old_sz = ctx.allocs.get(@intFromPtr(ptr.?)) orelse 0;
    const new_ptr = c_mod_malloc(size, null, file, line) orelse return null;
    const copy_n = @min(old_sz, @as(usize, @intCast(@max(size, 0))));
    if (copy_n > 0) {
        const dst: [*]u8 = @ptrCast(new_ptr);
        const src: [*]const u8 = @ptrCast(ptr.?);
        @memcpy(dst[0..copy_n], src[0..copy_n]);
    }
    c_mod_free(ptr, null, file, line);
    return new_ptr;
}

export fn c_mod_strdup(s: ?[*:0]const u8, modname: ?[*:0]const u8, file: ?[*:0]const u8, line: c_int) callconv(.c) ?[*:0]u8 {
    const cs = s orelse return null;
    const sp = std.mem.span(cs);
    const p = c_mod_malloc(@intCast(sp.len + 1), modname, file, line) orelse return null;
    const dst: [*]u8 = @ptrCast(p);
    @memcpy(dst[0..sp.len], sp);
    dst[sp.len] = 0;
    return @ptrCast(dst);
}

export fn c_module_register(name_ptr: ?[*:0]const u8, funcs: ?[*]const ?*const anyopaque, major: c_int, minor: c_int) callconv(.c) c_int {
    const ctx = active_compat orelse return 0;
    const name = if (name_ptr) |np| std.mem.span(np) else return 0;
    if (ctx.last_registered_name) |old| ctx.allocator.free(old);
    ctx.last_registered_name = ctx.allocator.dupe(u8, name) catch null;
    ctx.last_registered_table = funcs;
    ctx.last_registered_major = @intCast(@max(major, 0));
    ctx.last_registered_minor = @intCast(@max(minor, 0));
    return 1;
}

var c_found_mod_entry: ModuleEntryC = .{ .name = null, .major = 0, .minor = 0, .patch = 0, .hand = null, .funcs = null };
var c_found_name_buf: [64]u8 = @splat(0);
var builtin_dummy_table: [4]?*const anyopaque = .{ null, null, null, null };

export fn c_module_find(name_ptr: ?[*:0]const u8, major: c_int, minor: c_int) callconv(.c) ?*ModuleEntryC {
    const ctx = active_compat orelse return null;
    const name = if (name_ptr) |p| std.mem.span(p) else return null;
    if (std.ascii.eqlIgnoreCase(name, "eggdrop")) {
        if (major == 0 or (EGG_CORE_MAJOR == major and EGG_CORE_MINOR >= minor) or EGG_CORE_MAJOR > major) {
            writeCStr(&c_found_name_buf, "eggdrop");
            c_found_mod_entry = .{
                .name = @ptrCast(&c_found_name_buf),
                .major = EGG_CORE_MAJOR,
                .minor = EGG_CORE_MINOR,
                .patch = 0,
                .hand = null,
                .funcs = &global_table,
            };
            return &c_found_mod_entry;
        }
        return null;
    }
    const m = ctx.mgr.findModule(name) orelse return null;
    if (major == 0 or (@as(c_int, m.major) == major and @as(c_int, m.minor) >= minor)) {
        writeCStr(&c_found_name_buf, m.name);
        c_found_mod_entry = .{
            .name = @ptrCast(&c_found_name_buf),
            .major = @intCast(m.major),
            .minor = @intCast(m.minor),
            .patch = @intCast(m.patch),
            .hand = null,
            .funcs = m.c_table orelse &builtin_dummy_table,
        };
        return &c_found_mod_entry;
    }
    return null;
}

export fn c_module_depend(modname_ptr: ?[*:0]const u8, dep_ptr: ?[*:0]const u8, major: c_int, minor: c_int) callconv(.c) ?[*]const ?*const anyopaque {
    const ctx = active_compat orelse return null;
    const mn = if (modname_ptr) |p| std.mem.span(p) else return null;
    const dn = if (dep_ptr) |p| std.mem.span(p) else return null;
    if (std.ascii.eqlIgnoreCase(dn, "eggdrop")) {
        if (EGG_CORE_MAJOR > major or (EGG_CORE_MAJOR == major and EGG_CORE_MINOR >= minor)) {
            return &global_table;
        }
        return null;
    }
    ctx.mgr.addDependency(mn, dn, @intCast(@max(major, 0)), @intCast(@max(minor, 0))) catch return null;
    const dep_mod = ctx.mgr.findModule(dn) orelse return null;
    return dep_mod.c_table orelse &builtin_dummy_table;
}

export fn c_module_rename(old_ptr: ?[*:0]const u8, new_ptr: ?[*:0]const u8) callconv(.c) c_int {
    const ctx = active_compat orelse return 0;
    const old_n = if (old_ptr) |p| std.mem.span(p) else return 0;
    const new_n = if (new_ptr) |p| std.mem.span(p) else return 0;
    if (old_n.len == 0 or new_n.len == 0) return 0;
    if (ctx.mgr.findModule(new_n) != null) return 0;
    const m = ctx.mgr.findModule(old_n) orelse return 0;
    const dup = ctx.mgr.allocator.dupe(u8, new_n) catch return 0;
    ctx.mgr.allocator.free(m.name);
    m.name = dup;
    return 1;
}

export fn c_module_undepend(modname_ptr: ?[*:0]const u8) callconv(.c) c_int {
    const ctx = active_compat orelse return 0;
    const mn = if (modname_ptr) |p| std.mem.span(p) else return 0;
    ctx.mgr.removeDependencies(mn);
    return 1;
}

export fn c_add_bind_table(name_ptr: ?[*:0]const u8, _: c_int, _: ?*const anyopaque) callconv(.c) ?*anyopaque {
    const ctx = active_compat orelse return null;
    const name = if (name_ptr) |p| std.mem.span(p) else return null;
    const copy = ctx.allocator.allocSentinel(u8, name.len, 0) catch return null;
    @memcpy(copy, name);
    ctx.dyn_tables.append(ctx.allocator, copy.ptr) catch {
        ctx.allocator.free(copy);
        return null;
    };
    return copy.ptr;
}

export fn c_del_bind_table(table_handle: ?*anyopaque) callconv(.c) void {
    const ctx = active_compat orelse return;
    const ptr: [*:0]u8 = @ptrCast(table_handle orelse return);
    for (ctx.dyn_tables.items, 0..) |dt, idx| {
        if (dt == ptr) {
            const sp = std.mem.span(dt);
            ctx.allocator.free(dt[0 .. sp.len + 1]);
            _ = ctx.dyn_tables.orderedRemove(idx);
            return;
        }
    }
}

export fn c_find_bind_table(name_ptr: ?[*:0]const u8) callconv(.c) ?*anyopaque {
    const ctx = active_compat orelse return null;
    const name = if (name_ptr) |p| std.mem.span(p) else return null;
    const known = [_]struct { n: []const u8, p: *const anyopaque }{
        .{ .n = "dcc", .p = &tbl_dcc },
        .{ .n = "filt", .p = &tbl_filt },
        .{ .n = "chon", .p = &tbl_chon },
        .{ .n = "chof", .p = &tbl_chof },
        .{ .n = "load", .p = &tbl_load },
        .{ .n = "unld", .p = &tbl_unld },
        .{ .n = "chat", .p = &tbl_chat },
        .{ .n = "act", .p = &tbl_act },
        .{ .n = "bcst", .p = &tbl_bcst },
        .{ .n = "bot", .p = &tbl_bot },
        .{ .n = "link", .p = &tbl_link },
        .{ .n = "disc", .p = &tbl_disc },
        .{ .n = "away", .p = &tbl_away },
        .{ .n = "nkch", .p = &tbl_nkch },
        .{ .n = "evnt", .p = &tbl_event },
    };
    for (known) |k| {
        if (std.ascii.eqlIgnoreCase(k.n, name)) return @constCast(k.p);
    }
    for (ctx.dyn_tables.items) |dt| {
        if (std.ascii.eqlIgnoreCase(std.mem.span(dt), name)) return dt;
    }
    return null;
}

export fn c_check_tcl_bind(table_handle: ?*const anyopaque, match_ptr: ?[*:0]const u8, atr_ptr: ?*const FlagRecordC, arg_ptr: ?[*:0]const u8, _: c_int) callconv(.c) c_int {
    const ctx = active_compat orelse return 0;
    const tname = handleToTableName(table_handle);
    const mstr = if (match_ptr) |p| std.mem.span(p) else "";
    const arg = if (arg_ptr) |p| std.mem.span(p) else "";
    const fr = if (atr_ptr) |a| a.toZig() else core.flags.FlagRecord{};
    const res = ctx.mgr.bot.binds.trigger(tname, mstr, &fr, .{}, &.{arg});
    return switch (res) {
        .nomatch => 0,
        .ok => 3,
        .executed => 4,
        .quit => 5,
        else => 3,
    };
}

fn cBuiltinTrampoline(ctx_ptr: ?*anyopaque, args: []const []const u8) script.binds.BindResult {
    const cb: *CompatBuiltin = @ptrCast(@alignCast(ctx_ptr.?));
    const zig_idx: i64 = if (args.len >= 2) (std.fmt.parseInt(i64, args[1], 10) catch 0) else 0;
    const par = if (args.len >= 3) args[2] else "";
    const pz = cb.ctx.allocator.allocSentinel(u8, par.len, 0) catch return .ok;
    defer cb.ctx.allocator.free(pz);
    @memcpy(pz, par);

    const prev = active_compat;
    active_compat = cb.ctx;
    defer active_compat = prev;

    const c_slot = syncDccShadow(cb.ctx, zig_idx);
    const rc = cb.c_fn(null, c_slot, pz.ptr);
    return if (rc != 0) .executed else .ok;
}

export fn c_add_builtins(table_handle: ?*const anyopaque, entries_ptr: ?[*]const CmdEntry) callconv(.c) c_int {
    const ctx = active_compat orelse return 0;
    const entries = entries_ptr orelse return 0;
    const tname = handleToTableName(table_handle);

    var i: usize = 0;
    while (entries[i].name != null) : (i += 1) {
        const cname = std.mem.span(entries[i].name.?);
        const cflags = if (entries[i].flags) |fp| std.mem.span(fp) else "-";
        const cfn: CBuiltinFn = @ptrCast(@alignCast(entries[i].func orelse continue));
        const pbuf = std.fmt.allocPrint(ctx.allocator, "*c:{s}:{s}", .{ tname, cname }) catch continue;

        const cb = ctx.allocator.create(CompatBuiltin) catch {
            ctx.allocator.free(pbuf);
            continue;
        };
        cb.* = .{
            .table = ctx.allocator.dupe(u8, tname) catch {
                ctx.allocator.free(pbuf);
                ctx.allocator.destroy(cb);
                continue;
            },
            .cmd_name = ctx.allocator.dupe(u8, cname) catch {
                ctx.allocator.free(cb.table);
                ctx.allocator.free(pbuf);
                ctx.allocator.destroy(cb);
                continue;
            },
            .bind_proc = pbuf,
            .c_fn = cfn,
            .ctx = ctx,
        };
        _ = ctx.mgr.bot.binds.bindNative(tname, cflags, cname, pbuf, cBuiltinTrampoline, cb) catch {
            cb.deinit(ctx.allocator);
            ctx.allocator.destroy(cb);
            continue;
        };
        ctx.builtins.append(ctx.allocator, cb) catch {};
    }
    return 1;
}

export fn c_rem_builtins(table_handle: ?*const anyopaque, entries_ptr: ?[*]const CmdEntry) callconv(.c) c_int {
    const ctx = active_compat orelse return 0;
    const entries = entries_ptr orelse return 0;
    const tname = handleToTableName(table_handle);

    var i: usize = 0;
    while (entries[i].name != null) : (i += 1) {
        const cname = std.mem.span(entries[i].name.?);
        var bi: usize = 0;
        while (bi < ctx.builtins.items.len) {
            const cb = ctx.builtins.items[bi];
            if (std.ascii.eqlIgnoreCase(cb.table, tname) and std.ascii.eqlIgnoreCase(cb.cmd_name, cname)) {
                _ = ctx.mgr.bot.binds.unbind(cb.table, cb.cmd_name, cb.bind_proc);
                _ = ctx.builtins.orderedRemove(bi);
                cb.deinit(ctx.allocator);
                ctx.allocator.destroy(cb);
            } else bi += 1;
        }
    }
    return 1;
}

fn cTclCmdTrampoline(
    cmd_ctx: ?*anyopaque,
    allocator: std.mem.Allocator,
    args: []const script.egg_api.EggValue,
) anyerror!script.egg_api.EggValue {
    const tc: *CompatTclCmd = @ptrCast(@alignCast(cmd_ctx.?));
    var argv = try allocator.alloc(?[*:0]const u8, args.len + 1);
    defer allocator.free(argv);
    var allocated = try allocator.alloc([]u8, args.len);
    defer {
        for (allocated) |s| {
            if (s.len > 0) allocator.free(s);
        }
        allocator.free(allocated);
    }
    @memset(allocated, &.{});

    argv[0] = tc.name_z;
    for (args, 0..) |arg, idx| {
        const str = try arg.toStringAlloc(allocator);
        defer allocator.free(str);
        const z = try allocator.allocSentinel(u8, str.len, 0);
        @memcpy(z[0..str.len], str);
        allocated[idx] = z[0 .. str.len + 1];
        argv[idx + 1] = z.ptr;
    }

    var irp = CTclInterp.init(&allocator, tc.ctx);
    defer irp.deinit();

    const prev = active_compat;
    active_compat = tc.ctx;
    defer active_compat = prev;

    const rc = tc.c_fn(null, &irp, @intCast(argv.len), argv.ptr);
    if (rc != 0) {
        return error.TclCommandFailed;
    }
    return script.egg_api.EggValue.cloneStr(allocator, irp.resultSlice());
}

export fn c_add_tcl_commands(entries_ptr: ?[*]const TclCmdEntry) callconv(.c) void {
    const ctx = active_compat orelse return;
    const entries = entries_ptr orelse return;
    const add_fn = ctx.mgr.bot.hooks.add_script_cmd_fn orelse return;

    var i: usize = 0;
    while (entries[i].name != null) : (i += 1) {
        const cname = std.mem.span(entries[i].name.?);
        const fn_ptr: CTclCmdFn = @ptrCast(@alignCast(entries[i].func orelse continue));

        const tc = ctx.allocator.create(CompatTclCmd) catch continue;
        const name_z = ctx.allocator.allocSentinel(u8, cname.len, 0) catch {
            ctx.allocator.destroy(tc);
            continue;
        };
        @memcpy(name_z[0..cname.len], cname);
        tc.* = .{
            .name = ctx.allocator.dupe(u8, cname) catch {
                ctx.allocator.free(name_z[0 .. cname.len + 1]);
                ctx.allocator.destroy(tc);
                continue;
            },
            .name_z = name_z.ptr,
            .c_fn = fn_ptr,
            .ctx = ctx,
        };
        ctx.tcl_cmds.append(ctx.allocator, tc) catch {
            tc.deinit(ctx.allocator);
            ctx.allocator.destroy(tc);
            continue;
        };
        add_fn(ctx.mgr.bot.hooks.script_ctx orelse ctx.mgr.bot.hooks.ctx, tc.name, cTclCmdTrampoline, tc) catch {};
    }
}

export fn c_rem_tcl_commands(entries_ptr: ?[*]const TclCmdEntry) callconv(.c) void {
    const ctx = active_compat orelse return;
    const entries = entries_ptr orelse return;

    var i: usize = 0;
    while (entries[i].name != null) : (i += 1) {
        const cname = std.mem.span(entries[i].name.?);
        var ti: usize = 0;
        while (ti < ctx.tcl_cmds.items.len) {
            const tc = ctx.tcl_cmds.items[ti];
            if (std.ascii.eqlIgnoreCase(tc.name, cname)) {
                if (ctx.mgr.bot.hooks.rem_script_cmd_fn) |rf| {
                    rf(ctx.mgr.bot.hooks.script_ctx orelse ctx.mgr.bot.hooks.ctx, tc.name);
                }
                _ = ctx.tcl_cmds.orderedRemove(ti);
                tc.deinit(ctx.allocator);
                ctx.allocator.destroy(tc);
            } else ti += 1;
        }
    }
}

export fn c_add_tcl_ints(entries_ptr: ?[*]const TclIntEntry) callconv(.c) void {
    const ctx = active_compat orelse return;
    const entries = entries_ptr orelse return;
    var i: usize = 0;
    while (entries[i].name != null) : (i += 1) {
        const vname = std.mem.span(entries[i].name.?);
        const val = if (entries[i].val) |vp| vp.* else 0;
        var buf: [32]u8 = undefined;
        const val_s = std.fmt.bufPrint(&buf, "{d}", .{val}) catch continue;
        ctx.mgr.bot.setVar(vname, val_s) catch {};
    }
}

export fn c_rem_tcl_ints(entries_ptr: ?[*]const TclIntEntry) callconv(.c) void {
    const ctx = active_compat orelse return;
    const entries = entries_ptr orelse return;
    var i: usize = 0;
    while (entries[i].name != null) : (i += 1) {
        const vname = std.mem.span(entries[i].name.?);
        if (ctx.mgr.bot.vars.fetchRemove(vname)) |kv| {
            ctx.mgr.bot.allocator.free(kv.key);
            ctx.mgr.bot.allocator.free(kv.value);
        }
    }
}

export fn c_add_tcl_strings(entries_ptr: ?[*]const TclStringEntry) callconv(.c) void {
    const ctx = active_compat orelse return;
    const entries = entries_ptr orelse return;
    var i: usize = 0;
    while (entries[i].name != null) : (i += 1) {
        const vname = std.mem.span(entries[i].name.?);
        const val_s = if (entries[i].buf) |bp| std.mem.span(bp) else "";
        ctx.mgr.bot.setVar(vname, val_s) catch {};
    }
}

export fn c_rem_tcl_strings(entries_ptr: ?[*]const TclStringEntry) callconv(.c) void {
    const ctx = active_compat orelse return;
    const entries = entries_ptr orelse return;
    var i: usize = 0;
    while (entries[i].name != null) : (i += 1) {
        const vname = std.mem.span(entries[i].name.?);
        if (ctx.mgr.bot.vars.fetchRemove(vname)) |kv| {
            ctx.mgr.bot.allocator.free(kv.key);
            ctx.mgr.bot.allocator.free(kv.value);
        }
    }
}

fn cHookTrampoline(ctx_ptr: ?*anyopaque) void {
    const cb: CHookFn = @ptrCast(@alignCast(ctx_ptr orelse return));
    cb();
}

export fn c_add_hook(hook_num: c_int, func_ptr: ?*const anyopaque) callconv(.c) void {
    const ctx = active_compat orelse return;
    const f: CHookFn = @ptrCast(@alignCast(func_ptr orelse return));
    if (hook_num < 0) return;
    const hid = std.enums.fromInt(reg.HookId, hook_num) orelse return;
    ctx.mgr.hooks.addHook(hid, cHookTrampoline, @ptrCast(@constCast(f))) catch return;
    ctx.hooks.append(ctx.allocator, .{ .hook_id = hid, .c_fn = f }) catch {};
}

export fn c_del_hook(hook_num: c_int, func_ptr: ?*const anyopaque) callconv(.c) void {
    const ctx = active_compat orelse return;
    const f: CHookFn = @ptrCast(@alignCast(func_ptr orelse return));
    if (hook_num < 0) return;
    const hid = std.enums.fromInt(reg.HookId, hook_num) orelse return;
    ctx.mgr.hooks.delHook(hid, cHookTrampoline);
    var i: usize = 0;
    while (i < ctx.hooks.items.len) {
        if (ctx.hooks.items[i].hook_id == hid and ctx.hooks.items[i].c_fn == f) {
            _ = ctx.hooks.orderedRemove(i);
        } else i += 1;
    }
}

export fn c_base64_to_int(s: ?[*:0]const u8) callconv(.c) c_int {
    const cs = s orelse return 0;
    return @intCast(botnet.protocol.base64ToInt(std.mem.span(cs)));
}

var b64_static: [16]u8 = undefined;
export fn c_int_to_base64(v: c_uint) callconv(.c) [*:0]u8 {
    const out = botnet.protocol.intToBase64(@intCast(v), &b64_static);
    b64_static[out.len] = 0;
    return @ptrCast(&b64_static);
}

var b10_static: [24]u8 = undefined;
export fn c_int_to_base10(v: c_int) callconv(.c) [*:0]u8 {
    const s = std.fmt.bufPrint(&b10_static, "{d}\x00", .{v}) catch "0\x00";
    _ = s;
    return @ptrCast(&b10_static);
}

export fn c_count_users(_: ?*anyopaque) callconv(.c) c_int {
    const ctx = active_compat orelse return 0;
    return @intCast(ctx.mgr.bot.users.count());
}

export fn c_deluser(handle_ptr: ?[*:0]const u8) callconv(.c) c_int {
    const ctx = active_compat orelse return 0;
    const h = if (handle_ptr) |p| std.mem.span(p) else return 0;
    return if (ctx.mgr.bot.users.delUser(h)) 1 else 0;
}

export fn c_adduser(_: ?*anyopaque, handle_ptr: ?[*:0]const u8, host_ptr: ?[*:0]const u8, pass_ptr: ?[*:0]const u8, flags_val: c_int) callconv(.c) ?*anyopaque {
    const ctx = active_compat orelse return null;
    const h = if (handle_ptr) |p| std.mem.span(p) else return null;
    const mask: ?[]const u8 = if (host_ptr) |hp| blk: {
        const sp = std.mem.span(hp);
        break :blk if (sp.len > 0 and !std.mem.eql(u8, sp, "-")) sp else null;
    } else null;
    const u = ctx.mgr.bot.users.addUser(h, mask, @bitCast(flags_val)) catch return null;
    if (pass_ptr) |pp| {
        const pw = std.mem.span(pp);
        if (pw.len > 0 and !std.mem.eql(u8, pw, "-")) {
            ctx.mgr.bot.users.setPassword(u, pw, .sha256, 1000) catch {};
        }
    }
    return @ptrCast(u);
}

export fn c_addhost_by_handle(handle_ptr: ?[*:0]const u8, host_ptr: ?[*:0]const u8) callconv(.c) void {
    const ctx = active_compat orelse return;
    const h = if (handle_ptr) |p| std.mem.span(p) else return;
    const mask = if (host_ptr) |p| std.mem.span(p) else return;
    const u = ctx.mgr.bot.users.getByHandle(h) orelse return;
    _ = u.addHost(mask) catch {};
}

export fn c_delhost_by_handle(handle_ptr: ?[*:0]const u8, host_ptr: ?[*:0]const u8) callconv(.c) c_int {
    const ctx = active_compat orelse return 0;
    const h = if (handle_ptr) |p| std.mem.span(p) else return 0;
    const mask = if (host_ptr) |p| std.mem.span(p) else return 0;
    const u = ctx.mgr.bot.users.getByHandle(h) orelse return 0;
    return if (u.delHost(mask)) 1 else 0;
}

export fn c_get_user_by_handle(_: ?*anyopaque, handle_ptr: ?[*:0]const u8) callconv(.c) ?*anyopaque {
    const ctx = active_compat orelse return null;
    const h = if (handle_ptr) |p| std.mem.span(p) else return null;
    const u = ctx.mgr.bot.users.getByHandle(h) orelse return null;
    return @ptrCast(u);
}

export fn c_get_user_by_host(host_ptr: ?[*:0]const u8) callconv(.c) ?*anyopaque {
    const ctx = active_compat orelse return null;
    const host = if (host_ptr) |p| std.mem.span(p) else return null;
    const u = ctx.mgr.bot.users.getByHost(host) orelse return null;
    return @ptrCast(u);
}

export fn c_change_handle(u_ptr: ?*anyopaque, newh_ptr: ?[*:0]const u8) callconv(.c) c_int {
    const ctx = active_compat orelse return 0;
    const u: *store.userdb.UserRec = @ptrCast(@alignCast(u_ptr orelse return 0));
    const nh = if (newh_ptr) |p| std.mem.span(p) else return 0;
    const ok = ctx.mgr.bot.users.changeHandle(u.handle, nh) catch return 0;
    return if (ok) 1 else 0;
}

export fn c_get_user_flagrec(u_ptr: ?*anyopaque, fr_ptr: ?*FlagRecordC, chname_ptr: ?[*:0]const u8) callconv(.c) void {
    const fr_out = fr_ptr orelse return;
    const u_opaque = u_ptr orelse {
        fr_out.* = FlagRecordC.fromZig(.{});
        return;
    };
    const u: *const store.userdb.UserRec = @ptrCast(@alignCast(u_opaque));
    const ch_opt: ?[]const u8 = if (chname_ptr) |cp| std.mem.span(cp) else null;
    var fr = u.getFlagRecord(ch_opt);
    fr.match = core.flags.FR_GLOBAL | if (ch_opt != null) core.flags.FR_CHAN else 0;
    fr_out.* = FlagRecordC.fromZig(fr);
}

export fn c_set_user_flagrec(u_ptr: ?*anyopaque, fr_ptr: ?*const FlagRecordC, chname_ptr: ?[*:0]const u8) callconv(.c) void {
    const u: *store.userdb.UserRec = @ptrCast(@alignCast(u_ptr orelse return));
    const fr_in = (fr_ptr orelse return).toZig();
    if ((fr_in.match & core.flags.FR_GLOBAL) != 0) {
        u.flags = core.flags.sanityCheck(fr_in.global);
    }
    if ((fr_in.match & core.flags.FR_CHAN) != 0) {
        if (chname_ptr) |cp| {
            const cr = u.getOrAddChanRec(std.mem.span(cp)) catch return;
            cr.flags = fr_in.chan;
        }
    }
}

export fn c_findchan(name_ptr: ?[*:0]const u8) callconv(.c) ?*anyopaque {
    const ctx = active_compat orelse return null;
    const n = if (name_ptr) |p| std.mem.span(p) else return null;
    for (ctx.mgr.bot.channels.channels.items) |ch| {
        if (core.rfc1459.eql(ch.name, n) or core.rfc1459.eql(ch.dname, n)) return @ptrCast(ch);
    }
    return null;
}

export fn c_findchan_by_dname(dname_ptr: ?[*:0]const u8) callconv(.c) ?*anyopaque {
    const ctx = active_compat orelse return null;
    const dn = if (dname_ptr) |p| std.mem.span(p) else return null;
    const ch = ctx.mgr.bot.channels.findByDname(dn) orelse return null;
    return @ptrCast(ch);
}

export fn c_u_addban(ch_ptr: ?*anyopaque, ban_ptr: ?[*:0]const u8, from_ptr: ?[*:0]const u8, note_ptr: ?[*:0]const u8, expire: c_long, flags_val: c_int) callconv(.c) c_int {
    const ctx = active_compat orelse return 0;
    const ch: *store.channels.ChannelRecord = @ptrCast(@alignCast(ch_ptr orelse return 0));
    const ban = if (ban_ptr) |p| std.mem.span(p) else return 0;
    const from = if (from_ptr) |p| std.mem.span(p) else ctx.mgr.bot.effectiveBotnetNick();
    const note = if (note_ptr) |p| std.mem.span(p) else "";
    const now_s = ctx.mgr.bot.nowSeconds();
    const sticky = (flags_val & 0x01) != 0;
    ch.bans.add(ban, from, note, @intCast(expire), now_s, now_s, sticky, false) catch return 0;
    return 1;
}

export fn c_u_delban(ch_ptr: ?*anyopaque, ban_ptr: ?[*:0]const u8, _: c_int) callconv(.c) c_int {
    const ch: *store.channels.ChannelRecord = @ptrCast(@alignCast(ch_ptr orelse return 0));
    const ban = if (ban_ptr) |p| std.mem.span(p) else return 0;
    return if (ch.bans.remove(ban)) 1 else 0;
}

export fn c_ischanban(ch_ptr: ?*anyopaque, ban_ptr: ?[*:0]const u8) callconv(.c) c_int {
    const ch: *store.channels.ChannelRecord = @ptrCast(@alignCast(ch_ptr orelse return 0));
    const ban = if (ban_ptr) |p| std.mem.span(p) else return 0;
    for (ch.bans.items.items) |rec| {
        if (core.rfc1459.eql(rec.mask, ban) or core.match.wildMatch(rec.mask, ban)) return 1;
    }
    return 0;
}

export fn c_tputs(sock_fd: c_int, buf_ptr: ?[*]const u8, len: c_uint) callconv(.c) void {
    if (sock_fd < 0 or buf_ptr == null or len == 0) return;
    const fd: std.posix.fd_t = @intCast(sock_fd);
    const slice = buf_ptr.?[0..@as(usize, len)];
    _ = std.posix.system.write(fd, slice.ptr, slice.len);
}

export fn c_killsock(sock_fd: c_int) callconv(.c) void {
    if (sock_fd < 0) return;
    net.socket.closeFd(@intCast(sock_fd));
}

export fn c_open_telnet(in_sock: c_int, host_ptr: ?[*:0]const u8, port: c_int) callconv(.c) c_int {
    _ = in_sock;
    const ctx = active_compat orelse return -1;
    const host = if (host_ptr) |p| std.mem.span(p) else return -1;
    if (port <= 0 or port > 65535) return -1;
    const ip = net.dns.resolveHostSync(ctx.allocator, host, ctx.mgr.bot.config.network.prefer_ipv6) catch return -1;
    const conn = net.socket.connectNonBlocking(ip, @intCast(port), null) catch return -1;
    if (!conn.connected) {
        var fds = [_]std.posix.pollfd{.{ .fd = conn.fd, .events = std.posix.POLL.OUT, .revents = 0 }};
        const rc = std.posix.poll(&fds, 3000) catch {
            net.socket.closeFd(conn.fd);
            return -1;
        };
        if (rc <= 0) {
            net.socket.closeFd(conn.fd);
            return -1;
        }
        net.socket.checkConnectComplete(conn.fd) catch {
            net.socket.closeFd(conn.fd);
            return -1;
        };
    }
    return @intCast(conn.fd);
}

fn cTimerTrampoline(ctx_ptr: ?*anyopaque, _: []const u8) void {
    const f: CTimerFn = @ptrCast(@alignCast(ctx_ptr orelse return));
    _ = f();
}

export fn c_timer_create_secs(secs: c_int, name_ptr: ?[*:0]const u8, func_ptr: ?*const anyopaque) callconv(.c) c_int {
    const ctx = active_compat orelse return 0;
    const f: CTimerFn = @ptrCast(@alignCast(func_ptr orelse return 0));
    const tname: ?[]const u8 = if (name_ptr) |p| std.mem.span(p) else null;
    const ticks: u64 = @intCast(@max(secs, 1));
    _ = ctx.mgr.bot.timers.add(.second, ticks, tname orelse "c_timer", 1, tname, ctx.mgr.bot.nowSeconds() * 1000, cTimerTrampoline, @ptrCast(@constCast(f))) catch return 0;
    return 1;
}

export fn c_timer_destroy(_: c_int, name_ptr: ?[*:0]const u8, _: ?*const anyopaque) callconv(.c) c_int {
    const ctx = active_compat orelse return 0;
    const tname = if (name_ptr) |p| std.mem.span(p) else return 0;
    return if (ctx.mgr.bot.timers.killUTimer(tname) or ctx.mgr.bot.timers.killTimer(tname)) 1 else 0;
}

var iptostr_buf: [64]u8 = @splat(0);
export fn c_iptostr(ip_net_order: u32) callconv(.c) [*:0]const u8 {
    const b = std.mem.asBytes(&ip_net_order);
    const s = std.fmt.bufPrint(&iptostr_buf, "{d}.{d}.{d}.{d}\x00", .{ b[0], b[1], b[2], b[3] }) catch "0.0.0.0\x00";
    _ = s;
    return @ptrCast(&iptostr_buf);
}

export fn c_my_htonl(v: u32) callconv(.c) u32 {
    return std.mem.nativeToBig(u32, v);
}

export fn c_maskaddr(in_ptr: ?[*:0]const u8, out_ptr: ?[*]u8, mask_type: c_int) callconv(.c) void {
    const out = out_ptr orelse return;
    const inp = if (in_ptr) |p| std.mem.span(p) else {
        out[0] = 0;
        return;
    };
    const alloc = if (active_compat) |ctx| ctx.allocator else std.heap.page_allocator;
    const m = core.misc.maskAddr(alloc, inp, @intCast(@max(mask_type, 0) & 0x1f)) catch {
        const n = @min(inp.len, 255);
        @memcpy(out[0..n], inp[0..n]);
        out[n] = 0;
        return;
    };
    defer alloc.free(m);
    const n = @min(m.len, 511);
    @memcpy(out[0..n], m[0..n]);
    out[n] = 0;
}

var c_chanset_head: ?*anyopaque = null;
var c_userlist_head: ?*anyopaque = null;
var c_max_dcc: c_int = @intCast(DCC_SHADOW_MAX);

export fn c_break_down_flags(str_ptr: ?[*:0]const u8, plus_ptr: ?*FlagRecordC, minus_ptr: ?*FlagRecordC) callconv(.c) void {
    const s = if (str_ptr) |p| std.mem.span(p) else "";
    const plus_c = plus_ptr orelse return;
    var p = plus_c.toZig();
    var m: core.flags.FlagRecord = if (minus_ptr) |mp| mp.toZig() else .{};
    core.flags.breakDownFlags(s, &p, if (minus_ptr != null) &m else null);
    plus_c.* = FlagRecordC.fromZig(p);
    if (minus_ptr) |mp| mp.* = FlagRecordC.fromZig(m);
}

export fn c_build_flags(buf_ptr: ?[*]u8, plus_ptr: ?*const FlagRecordC, minus_ptr: ?*const FlagRecordC) callconv(.c) void {
    const buf = buf_ptr orelse return;
    const plus_c = plus_ptr orelse return;
    const p = plus_c.toZig();
    const m = if (minus_ptr) |mp| mp.toZig() else core.flags.FlagRecord{};
    var tmp: [128]u8 = undefined;
    const out = core.flags.buildFlags(&tmp, &p, if (minus_ptr != null) &m else null);
    @memcpy(buf[0..out.len], out);
    buf[out.len] = 0;
}

export fn c_flagrec_eq(req_ptr: ?*const FlagRecordC, have_ptr: ?*const FlagRecordC) callconv(.c) c_int {
    const req = (req_ptr orelse return 0).toZig();
    const have = (have_ptr orelse return 0).toZig();
    return if (core.flags.flagrecEq(&req, &have)) 1 else 0;
}

export fn c_flagrec_ok(req_ptr: ?*const FlagRecordC, have_ptr: ?*const FlagRecordC) callconv(.c) c_int {
    const req = (req_ptr orelse return 0).toZig();
    const have = (have_ptr orelse return 0).toZig();
    return if (core.flags.flagrecOk(&req, &have, .{})) 1 else 0;
}

inline fn appendFmt(dst: []u8, comptime f: []const u8, args: anytype) usize {
    const res = std.fmt.bufPrint(dst, f, args) catch return 0;
    return res.len;
}

inline fn formatCVariadic(buf: []u8, fmt_ptr: ?[*:0]const u8, va: *std.builtin.VaList) []const u8 {
    const fmt = if (fmt_ptr) |fp| std.mem.span(fp) else return "";
    var out_i: usize = 0;
    var i: usize = 0;
    while (i < fmt.len and out_i < buf.len) {
        if (fmt[i] != '%') {
            buf[out_i] = fmt[i];
            out_i += 1;
            i += 1;
            continue;
        }
        i += 1;
        if (i >= fmt.len) break;
        if (fmt[i] == '%') {
            buf[out_i] = '%';
            out_i += 1;
            i += 1;
            continue;
        }
        // Skip optional flags (-, +, space, #, 0)
        while (i < fmt.len and std.mem.indexOfScalar(u8, "-+ #0", fmt[i]) != null) : (i += 1) {}
        // Optional width / precision (digits or '.')
        while (i < fmt.len and ((fmt[i] >= '0' and fmt[i] <= '9') or fmt[i] == '.')) : (i += 1) {}
        // Optional length modifier (l, ll, z, h, j)
        var long_count: u8 = 0;
        var is_size_t = false;
        while (i < fmt.len) {
            if (fmt[i] == 'l') {
                long_count +|= 1;
                i += 1;
            } else if (fmt[i] == 'z') {
                is_size_t = true;
                i += 1;
            } else if (fmt[i] == 'h' or fmt[i] == 'j') {
                i += 1;
            } else break;
        }
        if (i >= fmt.len) break;

        switch (fmt[i]) {
            's' => {
                const sp = @cVaArg(va, ?[*:0]const u8);
                const sl = if (sp) |p| std.mem.span(p) else "(null)";
                const n = @min(sl.len, buf.len - out_i);
                @memcpy(buf[out_i .. out_i + n], sl[0..n]);
                out_i += n;
            },
            'd', 'i' => {
                if (is_size_t) {
                    out_i += appendFmt(buf[out_i..], "{d}", .{@cVaArg(va, isize)});
                } else if (long_count >= 2) {
                    out_i += appendFmt(buf[out_i..], "{d}", .{@cVaArg(va, c_longlong)});
                } else if (long_count == 1) {
                    out_i += appendFmt(buf[out_i..], "{d}", .{@cVaArg(va, c_long)});
                } else {
                    out_i += appendFmt(buf[out_i..], "{d}", .{@cVaArg(va, c_int)});
                }
            },
            'u' => {
                if (is_size_t) {
                    out_i += appendFmt(buf[out_i..], "{d}", .{@cVaArg(va, usize)});
                } else if (long_count >= 2) {
                    out_i += appendFmt(buf[out_i..], "{d}", .{@cVaArg(va, c_ulonglong)});
                } else if (long_count == 1) {
                    out_i += appendFmt(buf[out_i..], "{d}", .{@cVaArg(va, c_ulong)});
                } else {
                    out_i += appendFmt(buf[out_i..], "{d}", .{@cVaArg(va, c_uint)});
                }
            },
            'x', 'X' => {
                if (long_count >= 1 or is_size_t) {
                    out_i += appendFmt(buf[out_i..], "{x}", .{@cVaArg(va, usize)});
                } else {
                    out_i += appendFmt(buf[out_i..], "{x}", .{@cVaArg(va, c_uint)});
                }
            },
            'p' => {
                out_i += appendFmt(buf[out_i..], "0x{x}", .{@cVaArg(va, usize)});
            },
            'f', 'F', 'g', 'G' => {
                out_i += appendFmt(buf[out_i..], "{d:.2}", .{@cVaArg(va, f64)});
            },
            'c' => {
                const v = @cVaArg(va, c_int);
                buf[out_i] = @truncate(@as(u32, @bitCast(v)));
                out_i += 1;
            },
            else => {
                buf[out_i] = fmt[i];
                out_i += 1;
            },
        }
        i += 1;
    }
    return buf[0..out_i];
}

export fn c_simple_sprintf(out_ptr: ?[*]u8, fmt_ptr: ?[*:0]const u8, ...) callconv(.c) c_int {
    const out = out_ptr orelse return 0;
    var va = @cVaStart();
    defer @cVaEnd(&va);
    var buf: [2048]u8 = undefined;
    const msg = formatCVariadic(&buf, fmt_ptr, &va);
    @memcpy(out[0..msg.len], msg);
    out[msg.len] = 0;
    return @intCast(msg.len);
}

const DP_STDOUT: c_int = 0x7FF1;
const DP_LOG: c_int = 0x7FF2;
const DP_SERVER: c_int = 0x7FF3;
const DP_HELP: c_int = 0x7FF4;
const DP_STDERR: c_int = 0x7FF5;
const DP_MODE: c_int = 0x7FF6;
const DP_MODE_NEXT: c_int = 0x7FF7;
const DP_SERVER_NEXT: c_int = 0x7FF8;
const DP_HELP_NEXT: c_int = 0x7FF9;

export fn c_dprintf(idx: c_int, fmt_ptr: ?[*:0]const u8, ...) callconv(.c) void {
    const ctx = active_compat orelse return;
    var va = @cVaStart();
    defer @cVaEnd(&va);
    var buf: [4096]u8 = undefined;
    const msg = std.mem.trimEnd(u8, formatCVariadic(&buf, fmt_ptr, &va), "\r\n");

    switch (idx) {
        DP_SERVER, DP_SERVER_NEXT => ctx.mgr.bot.enqueueLine(.server, msg) catch {},
        DP_HELP, DP_HELP_NEXT => ctx.mgr.bot.enqueueLine(.help, msg) catch {},
        DP_MODE, DP_MODE_NEXT => ctx.mgr.bot.enqueueLine(.mode, msg) catch {},
        DP_LOG, DP_STDOUT, DP_STDERR => ctx.mgr.bot.logger.putLogRaw(core.flags.LOG_MISC, "*", msg),
        else => {
            if (idx < 0) {
                ctx.mgr.bot.enqueueLine(.server, msg) catch {};
                return;
            }
            const real_idx: i64 = if (@as(usize, @intCast(idx)) < DCC_SHADOW_MAX and c_dcc_idx_map[@intCast(idx)] >= 0)
                c_dcc_idx_map[@intCast(idx)]
            else
                idx;
            if (ctx.mgr.dcc_mgr) |dm| {
                dm.sendIdx(real_idx, msg) catch {};
            } else {
                const rec = std.fmt.allocPrint(ctx.mgr.bot.allocator, "{d}:{s}", .{ real_idx, msg }) catch return;
                ctx.mgr.bot.dcc_out_log.append(ctx.mgr.bot.allocator, rec) catch ctx.mgr.bot.allocator.free(rec);
            }
        },
    }
}

export fn c_shareout(_: ?*anyopaque, fmt_ptr: ?[*:0]const u8, ...) callconv(.c) void {
    const ctx = active_compat orelse return;
    var va = @cVaStart();
    defer @cVaEnd(&va);
    var buf: [2048]u8 = undefined;
    const msg = std.mem.trimEnd(u8, formatCVariadic(&buf, fmt_ptr, &va), "\r\n");
    if (ctx.mgr.bot.hooks.botnet_call_fn) |bf| {
        const sarg = script.egg_api.EggValue{ .string = @constCast(msg) };
        var r = bf(ctx.mgr.bot.hooks.botnet_ctx, ctx.mgr.allocator, "shareout", &.{sarg}) catch script.egg_api.EggValue.none;
        r.deinit(ctx.mgr.allocator);
    }
    ctx.mgr.hooks.callHook(.shareout);
}

var shareout_fn_ptr: ?*const anyopaque = @ptrCast(&c_shareout);

export fn c_chanout_but(exclude_idx: c_int, chan: c_int, fmt_ptr: ?[*:0]const u8, ...) callconv(.c) void {
    const ctx = active_compat orelse return;
    var va = @cVaStart();
    defer @cVaEnd(&va);
    var buf: [2048]u8 = undefined;
    const msg = std.mem.trimEnd(u8, formatCVariadic(&buf, fmt_ptr, &va), "\r\n");
    if (ctx.mgr.dcc_mgr) |dm| {
        dm.broadcastPartyline(@intCast(chan), if (exclude_idx >= 0) @as(?i64, @intCast(exclude_idx)) else null, msg) catch {};
    } else {
        ctx.mgr.bot.logger.putLogRaw(core.flags.LOG_MISC, "*", msg);
    }
}

export fn c_chatout(fmt_ptr: ?[*:0]const u8, ...) callconv(.c) void {
    const ctx = active_compat orelse return;
    var va = @cVaStart();
    defer @cVaEnd(&va);
    var buf: [2048]u8 = undefined;
    const msg = std.mem.trimEnd(u8, formatCVariadic(&buf, fmt_ptr, &va), "\r\n");
    if (ctx.mgr.dcc_mgr) |dm| {
        dm.broadcastPartyline(0, null, msg) catch {};
    } else {
        ctx.mgr.bot.logger.putLogRaw(core.flags.LOG_MISC, "*", msg);
    }
}

export fn c_putlog(level: c_int, ch_ptr: ?[*:0]const u8, fmt_ptr: ?[*:0]const u8, ...) callconv(.c) void {
    const ctx = active_compat orelse return;
    var va = @cVaStart();
    defer @cVaEnd(&va);
    var buf: [4096]u8 = undefined;
    const msg = formatCVariadic(&buf, fmt_ptr, &va);
    const ch = if (ch_ptr) |p| std.mem.span(p) else "*";
    ctx.mgr.bot.logger.putLogRaw(@intCast(@max(level, 0)), ch, msg);
}

export fn c_check_tcl_event(ev_ptr: ?[*:0]const u8) callconv(.c) void {
    const ctx = active_compat orelse return;
    const ev = if (ev_ptr) |p| std.mem.span(p) else return;
    const fr = core.flags.FlagRecord{};
    _ = ctx.mgr.bot.binds.trigger("evnt", ev, &fr, .{}, &.{ev});
}

export fn c_newsplit(rest_ptr: ?*?[*]u8) callconv(.c) [*]u8 {
    const rp = rest_ptr orelse return @constCast("");
    const start = rp.* orelse return @constCast("");
    var s: [*]u8 = start;
    while (s[0] == ' ') : (s += 1) {}
    const word_start = s;
    while (s[0] != 0 and s[0] != ' ') : (s += 1) {}
    if (s[0] == ' ') {
        s[0] = 0;
        s += 1;
    }
    rp.* = s;
    return word_start;
}

export fn c_splitnick(rest_ptr: ?*?[*]u8) callconv(.c) [*]u8 {
    const rp = rest_ptr orelse return @constCast("");
    const start = rp.* orelse return @constCast("");
    var s: [*]u8 = start;
    while (s[0] != 0 and s[0] != '!') : (s += 1) {}
    if (s[0] == '!') {
        s[0] = 0;
        rp.* = s + 1;
        return start;
    }
    return @constCast("");
}

export fn c_splitc(first_ptr: ?[*]u8, rest_ptr: ?[*]u8, delim: c_int) callconv(.c) void {
    const first = first_ptr orelse return;
    const rest = rest_ptr orelse {
        first[0] = 0;
        return;
    };
    const rest_sp = std.mem.span(@as([*:0]u8, @ptrCast(rest)));
    var slice: []const u8 = rest_sp;
    const head = core.misc.splitC(&slice, @truncate(@as(u32, @bitCast(delim))));
    @memcpy(first[0..head.len], head);
    first[head.len] = 0;
    if (head.len > 0 or (rest_sp.len > 0 and rest_sp[0] == @as(u8, @truncate(@as(u32, @bitCast(delim)))))) {
        std.mem.copyForwards(u8, rest[0..slice.len], slice);
        rest[slice.len] = 0;
    }
}

export fn c_wild_match(mask_ptr: ?[*:0]const u8, str_ptr: ?[*:0]const u8) callconv(.c) c_int {
    const m = if (mask_ptr) |p| std.mem.span(p) else return 0;
    const s = if (str_ptr) |p| std.mem.span(p) else return 0;
    return if (core.match.wildMatch(m, s)) 1 else 0;
}

export fn c_rmspace(s_ptr: ?[*]u8) callconv(.c) void {
    const s = s_ptr orelse return;
    const orig = std.mem.span(@as([*:0]u8, @ptrCast(s)));
    const trimmed = core.misc.rmSpace(orig);
    std.mem.copyForwards(u8, s[0..trimmed.len], trimmed);
    s[trimmed.len] = 0;
}

export fn c_rfc_casecmp(a_ptr: ?[*:0]const u8, b_ptr: ?[*:0]const u8) callconv(.c) c_int {
    const a = if (a_ptr) |p| std.mem.span(p) else "";
    const b = if (b_ptr) |p| std.mem.span(p) else "";
    return @intCast(core.rfc1459.caseCmp(a, b));
}

export fn c_rfc_ncasecmp(a_ptr: ?[*:0]const u8, b_ptr: ?[*:0]const u8, n_ptr: ?*c_int) callconv(.c) c_int {
    const a = if (a_ptr) |p| std.mem.span(p) else "";
    const b = if (b_ptr) |p| std.mem.span(p) else "";
    const n: usize = if (n_ptr) |np| @intCast(@max(np.*, 0)) else a.len;
    return @intCast(core.rfc1459.nCaseCmp(a, b, n));
}

var rfc_casecmp_fn_ptr: ?*const anyopaque = @ptrCast(&c_rfc_casecmp);
var rfc_ncasecmp_fn_ptr: ?*const anyopaque = @ptrCast(&c_rfc_ncasecmp);

export fn c_notcl_setvar(name_ptr: ?[*:0]const u8, val_ptr: ?[*:0]const u8) callconv(.c) c_int {
    const ctx = active_compat orelse return -1;
    const n = if (name_ptr) |p| std.mem.span(p) else return -1;
    const v = if (val_ptr) |p| std.mem.span(p) else "";
    ctx.mgr.bot.setVar(n, v) catch return -1;
    return 0;
}

var getvar_buf: [1024]u8 = undefined;
export fn c_notcl_getvar(name_ptr: ?[*:0]const u8, buf_ptr: ?[*]u8, bufsz: usize) callconv(.c) ?[*:0]const u8 {
    const ctx = active_compat orelse return null;
    const n = if (name_ptr) |p| std.mem.span(p) else return null;
    const v = ctx.mgr.bot.getVar(n) orelse return null;
    if (buf_ptr != null and bufsz > 0 and bufsz <= 65536 and @intFromPtr(buf_ptr.?) >= 4096) {
        const len = @min(v.len, bufsz - 1);
        @memcpy(buf_ptr.?[0..len], v[0..len]);
        buf_ptr.?[len] = 0;
        return @ptrCast(buf_ptr.?);
    }
    const len = @min(v.len, getvar_buf.len - 1);
    @memcpy(getvar_buf[0..len], v[0..len]);
    getvar_buf[len] = 0;
    return @ptrCast(&getvar_buf);
}

export fn c_egg_eval(code_ptr: ?[*:0]const u8) callconv(.c) c_int {
    const ctx = active_compat orelse return -1;
    const code = if (code_ptr) |p| std.mem.span(p) else return -1;
    const hook = ctx.mgr.bot.hooks.eval_script_fn orelse return -1;
    const out = hook(ctx.mgr.bot.hooks.ctx, ctx.allocator, code) catch return -1;
    ctx.allocator.free(out);
    return 0;
}

export fn c_egg_eval_log(code_ptr: ?[*:0]const u8, label_ptr: ?[*:0]const u8) callconv(.c) c_int {
    const rc = c_egg_eval(code_ptr);
    if (rc != 0) {
        if (active_compat) |ctx| {
            const lbl = if (label_ptr) |p| std.mem.span(p) else "egg_eval";
            ctx.mgr.bot.logger.putLog(core.flags.LOG_MISC, "*", "{s}: script eval failed", .{lbl});
        }
    }
    return rc;
}

var global_table: [GLOBAL_TABLE_LEN]?*const anyopaque = buildGlobalTable();
var eggdrop_api: EggdropApiC = .{
    .version = EGG_API_VERSION,
    .count = GLOBAL_TABLE_LEN,
    .funcs = &global_table,
};

fn buildGlobalTable() [GLOBAL_TABLE_LEN]?*const anyopaque {
    var t: [GLOBAL_TABLE_LEN]?*const anyopaque = @splat(null);
    t[0] = @ptrCast(&c_mod_malloc);
    t[1] = @ptrCast(&c_mod_free);
    t[3] = @ptrCast(&c_module_rename);
    t[4] = @ptrCast(&c_module_register);
    t[5] = @ptrCast(&c_module_find);
    t[6] = @ptrCast(&c_module_depend);
    t[7] = @ptrCast(&c_module_undepend);
    t[8] = @ptrCast(&c_add_bind_table);
    t[9] = @ptrCast(&c_del_bind_table);
    t[10] = @ptrCast(&c_find_bind_table);
    t[11] = @ptrCast(&c_check_tcl_bind);
    t[12] = @ptrCast(&c_add_builtins);
    t[13] = @ptrCast(&c_rem_builtins);
    t[14] = @ptrCast(&c_add_tcl_commands);
    t[15] = @ptrCast(&c_rem_tcl_commands);
    t[16] = @ptrCast(&c_add_tcl_ints);
    t[17] = @ptrCast(&c_rem_tcl_ints);
    t[18] = @ptrCast(&c_add_tcl_strings);
    t[19] = @ptrCast(&c_rem_tcl_strings);
    t[20] = @ptrCast(&c_base64_to_int);
    t[21] = @ptrCast(&c_int_to_base64);
    t[22] = @ptrCast(&c_int_to_base10);
    t[23] = @ptrCast(&c_simple_sprintf);
    t[46] = @ptrCast(&c_adduser);
    t[51] = @ptrCast(&c_deluser);
    t[52] = @ptrCast(&c_addhost_by_handle);
    t[53] = @ptrCast(&c_delhost_by_handle);
    t[56] = @ptrCast(&c_get_user_by_handle);
    t[57] = @ptrCast(&c_get_user_by_host);
    t[60] = @ptrCast(&c_change_handle);
    t[62] = @ptrCast(&c_count_users);
    t[64] = @ptrCast(&c_break_down_flags);
    t[65] = @ptrCast(&c_build_flags);
    t[66] = @ptrCast(&c_flagrec_eq);
    t[67] = @ptrCast(&c_flagrec_ok);
    t[68] = @ptrCast(&shareout_fn_ptr);
    t[69] = @ptrCast(&c_dprintf);
    t[70] = @ptrCast(&c_chatout);
    t[71] = @ptrCast(&c_chanout_but);
    t[74] = @ptrCast(&c_get_user_flagrec);
    t[75] = @ptrCast(&c_set_user_flagrec);
    t[88] = @ptrCast(&c_check_tcl_event);
    t[92] = @ptrCast(&c_dcc_ptr);
    t[93] = @ptrCast(&c_chanset_head);
    t[94] = @ptrCast(&c_userlist_head);
    t[100] = @ptrCast(&c_max_dcc);
    t[111] = @ptrCast(&c_dcc_total);
    t[115] = @ptrCast(&c_origbotname);
    t[116] = @ptrCast(&c_botuser);
    t[117] = @ptrCast(&c_admin);
    t[118] = @ptrCast(&c_userfile);
    t[119] = @ptrCast(&c_ver);
    t[122] = @ptrCast(&c_Version);
    t[123] = @ptrCast(&c_botnetnick);
    t[125] = @ptrCast(&c_tputs);
    t[126] = @ptrCast(&c_killsock);
    t[129] = @ptrCast(&c_now);
    t[137] = @ptrCast(&c_newsplit);
    t[138] = @ptrCast(&c_splitnick);
    t[139] = @ptrCast(&c_splitc);
    t[140] = @ptrCast(&c_open_telnet);
    t[141] = @ptrCast(&c_timer_create_secs);
    t[142] = @ptrCast(&c_timer_destroy);
    t[143] = @ptrCast(&c_iptostr);
    t[144] = @ptrCast(&c_my_htonl);
    t[153] = @ptrCast(&c_wild_match);
    t[154] = @ptrCast(&c_maskaddr);
    t[162] = @ptrCast(&c_rmspace);
    t[172] = @ptrCast(&c_add_hook);
    t[173] = @ptrCast(&c_del_hook);
    t[174] = @ptrCast(&h_dcc_ptr);
    t[175] = @ptrCast(&h_filt_ptr);
    t[176] = @ptrCast(&h_chon_ptr);
    t[177] = @ptrCast(&h_chof_ptr);
    t[178] = @ptrCast(&h_load_ptr);
    t[179] = @ptrCast(&h_unld_ptr);
    t[180] = @ptrCast(&h_chat_ptr);
    t[181] = @ptrCast(&h_act_ptr);
    t[182] = @ptrCast(&h_bcst_ptr);
    t[183] = @ptrCast(&h_bot_ptr);
    t[184] = @ptrCast(&h_link_ptr);
    t[185] = @ptrCast(&h_disc_ptr);
    t[186] = @ptrCast(&h_away_ptr);
    t[187] = @ptrCast(&h_nkch_ptr);
    t[189] = @ptrCast(&c_u_addban);
    t[190] = @ptrCast(&c_u_delban);
    t[191] = @ptrCast(&c_ischanban);
    t[197] = @ptrCast(&c_putlog);
    t[205] = @ptrCast(&c_findchan);
    t[206] = @ptrCast(&c_findchan_by_dname);
    t[211] = @ptrCast(&c_botname);
    t[218] = @ptrCast(&rfc_casecmp_fn_ptr);
    t[219] = @ptrCast(&rfc_ncasecmp_fn_ptr);
    t[224] = @ptrCast(&h_event_ptr);
    t[230] = @ptrCast(&c_mod_realloc);
    t[329] = @ptrCast(&c_mod_strdup);
    t[338] = @ptrCast(&c_notcl_setvar);
    t[339] = @ptrCast(&c_notcl_getvar);
    t[340] = @ptrCast(&c_egg_eval);
    t[341] = @ptrCast(&c_egg_eval_log);
    return t;
}

fn ensureCompatContext(mgr: *reg.ModuleManager) !*CompatContext {
    if (mgr.compat_state) |cs| return cs;
    const cs = try mgr.allocator.create(CompatContext);
    cs.* = CompatContext.init(mgr.allocator, mgr);
    mgr.compat_state = cs;
    // Patch slot 335 at runtime so it points cleanly to `eggdrop_api`.
    global_table[335] = @ptrCast(&eggdrop_api);
    return cs;
}

fn resolveCModulePathAlloc(allocator: std.mem.Allocator, mod_path: []const u8, path_or_name: []const u8) ![]u8 {
    if (std.mem.indexOfScalar(u8, path_or_name, '/') != null) {
        return allocator.dupe(u8, path_or_name);
    }
    const so_name = if (std.mem.endsWith(u8, path_or_name, ".so"))
        try allocator.dupe(u8, path_or_name)
    else
        try std.fmt.allocPrint(allocator, "{s}.so", .{path_or_name});
    defer allocator.free(so_name);

    const candidates = [_][]u8{
        try std.fmt.allocPrint(allocator, "{s}/{s}", .{ mod_path, so_name }),
        try std.fmt.allocPrint(allocator, "{s}/lib{s}", .{ mod_path, so_name }),
        try std.fmt.allocPrint(allocator, "zig-out/modules/{s}", .{so_name}),
        try std.fmt.allocPrint(allocator, "modules/{s}", .{so_name}),
    };
    defer for (candidates) |c| allocator.free(c);

    for (candidates) |cand| {
        if (std.Io.Dir.cwd().access(std.Options.debug_io, cand, .{})) |_| {
            return allocator.dupe(u8, cand);
        } else |_| {}
    }
    return allocator.dupe(u8, so_name);
}

/// Load a dynamically compiled C Eggdrop `.so` module (`dlopen` + `<name>_start(&global)`).
pub fn loadDynamicCModule(mgr: *reg.ModuleManager, path_or_name: []const u8) !*reg.ModuleInfo {
    const ctx = try ensureCompatContext(mgr);
    syncGlobalStrings(ctx);
    _ = syncDccShadow(ctx, 0);

    const open_path = try resolveCModulePathAlloc(mgr.allocator, mgr.bot.config.paths.mod_path, path_or_name);
    defer mgr.allocator.free(open_path);

    var lib = std.DynLib.open(open_path) catch return error.ModuleNotFound;
    errdefer lib.close();

    const base = reg.stripSoSuffix(if (std.mem.lastIndexOfScalar(u8, open_path, '/')) |p| open_path[p + 1 ..] else open_path);
    const start_sym = try std.fmt.allocPrint(mgr.allocator, "{s}_start\x00", .{base});
    defer mgr.allocator.free(start_sym);
    const start_fn = lib.lookup(CStartFn, start_sym[0 .. start_sym.len - 1 :0]) orelse return error.MissingModuleEntry;

    if (ctx.last_registered_name) |n| {
        ctx.allocator.free(n);
        ctx.last_registered_name = null;
    }
    ctx.last_registered_table = null;

    const prev = active_compat;
    active_compat = ctx;
    defer active_compat = prev;

    if (start_fn(&global_table)) |_| {
        return error.ModuleStartFailed;
    }

    const mod_name = ctx.last_registered_name orelse base;
    const info = try mgr.allocator.create(reg.ModuleInfo);
    errdefer mgr.allocator.destroy(info);
    info.* = .{
        .name = try mgr.allocator.dupe(u8, mod_name),
        .major = ctx.last_registered_major,
        .minor = ctx.last_registered_minor,
        .kind = .dynamic_c_abi,
        .c_table = ctx.last_registered_table,
        .dynlib = lib,
    };
    return info;
}

pub fn invokeCModuleClose(mgr: *reg.ModuleManager, info: *reg.ModuleInfo) void {
    const table = info.c_table orelse return;
    const ctx = mgr.compat_state orelse return;
    const prev = active_compat;
    active_compat = ctx;
    defer active_compat = prev;

    if (table[1]) |close_ptr| { // MODCALL_CLOSE = 1
        const close_fn: *const fn () callconv(.c) ?[*:0]const u8 = @ptrCast(@alignCast(close_ptr));
        _ = close_fn();
    }
}

pub fn invokeCModuleReport(mgr: *reg.ModuleManager, info: *reg.ModuleInfo, details: bool) void {
    const table = info.c_table orelse return;
    const ctx = mgr.compat_state orelse return;
    const prev = active_compat;
    active_compat = ctx;
    defer active_compat = prev;

    if (table[3]) |rep_ptr| { // MODCALL_REPORT = 3
        const rep_fn: *const fn (c_int, c_int) callconv(.c) void = @ptrCast(@alignCast(rep_ptr));
        rep_fn(-1, if (details) 1 else 0);
    }
}

test "C-ABI c_add_tcl_commands, CTclInterp shim, and UserDB/Channel/Timer global slots" {
    const a = std.testing.allocator;
    const cfg_mod = @import("../config/root.zig");
    var cfg = try cfg_mod.config.EggConfig.initDefault(a);
    defer cfg.deinit();
    var users = store.userdb.UserDb.init(a);
    defer users.deinit();
    var chans = store.channels.ChannelDb.init(a);
    defer chans.deinit();
    var timers = core.timers.TimerManager.init(a);
    defer timers.deinit();
    var logger = core.logging.Logger.init(a);
    defer logger.deinit();
    var binds = try script.binds.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try script.egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();
    const tcl_eng = try script.tcl_egg.TclEngine.init(a, &bot);
    defer tcl_eng.deinit();

    var mod_mgr = reg.ModuleManager.init(a, &bot, null);
    defer mod_mgr.deinit();

    const ctx = try ensureCompatContext(&mod_mgr);
    const prev = active_compat;
    active_compat = ctx;
    defer active_compat = prev;

    const TestCSide = struct {
        var timer_hits: u32 = 0;

        fn cGreet(_: ?*anyopaque, irp: ?*CTclInterp, argc: c_int, argv: ?[*]?[*:0]const u8) callconv(.c) c_int {
            Tcl_ResetResult(irp);
            _ = Tcl_SetVar(irp, "c_last_argc", if (argc >= 2) argv.?[1].? else "none", 0);
            _ = Tcl_Eval(irp, "expr {20 + 22}");
            const eval_res = Tcl_GetStringResult(irp);
            var saved: [32]u8 = undefined;
            const es = std.mem.span(eval_res);
            @memcpy(saved[0..es.len], es);
            saved[es.len] = 0;
            Tcl_SetResult(irp, @constCast("hi"), null);
            Tcl_AppendResult(irp, ":", @as([*:0]const u8, @ptrCast(&saved)), @as(?[*:0]const u8, null));
            Tcl_AppendElement(irp, Tcl_GetVar(irp, "c_last_argc", 0));
            return 0;
        }

        fn cTimerCb() callconv(.c) c_int {
            timer_hits += 1;
            return 0;
        }
    };

    const cmds = [_]TclCmdEntry{
        .{ .name = "cgreet", .func = @ptrCast(&TestCSide.cGreet) },
        .{ .name = null, .func = null },
    };
    const add_fn: *const fn (?[*]const TclCmdEntry) callconv(.c) void = @ptrCast(@alignCast(global_table[14].?));
    const rem_fn: *const fn (?[*]const TclCmdEntry) callconv(.c) void = @ptrCast(@alignCast(global_table[15].?));
    add_fn(&cmds);

    const out = try tcl_eng.eval("cgreet Alice");
    defer a.free(out);
    try std.testing.expectEqualStrings("hi:42 Alice", out);
    try std.testing.expectEqualStrings("Alice", bot.getVar("c_last_argc").?);

    rem_fn(&cmds);
    try std.testing.expectError(error.TclError, tcl_eng.eval("cgreet Alice"));

    // UserDB + Channel + Timer global[] slots
    const f_adduser: *const fn (?*anyopaque, ?[*:0]const u8, ?[*:0]const u8, ?[*:0]const u8, c_int) callconv(.c) ?*anyopaque = @ptrCast(@alignCast(global_table[46].?));
    const f_get_h: *const fn (?*anyopaque, ?[*:0]const u8) callconv(.c) ?*anyopaque = @ptrCast(@alignCast(global_table[56].?));
    const f_ch_h: *const fn (?*anyopaque, ?[*:0]const u8) callconv(.c) c_int = @ptrCast(@alignCast(global_table[60].?));
    const f_get_fr: *const fn (?*anyopaque, ?*FlagRecordC, ?[*:0]const u8) callconv(.c) void = @ptrCast(@alignCast(global_table[74].?));
    const f_set_fr: *const fn (?*anyopaque, ?*const FlagRecordC, ?[*:0]const u8) callconv(.c) void = @ptrCast(@alignCast(global_table[75].?));

    const u_p = f_adduser(null, "Bob", "*!*bob@host.org", "pw", @bitCast(@as(u32, core.flags.USER_OP)));
    try std.testing.expect(u_p != null);
    try std.testing.expectEqual(@as(c_int, 1), f_ch_h(u_p, "Bobby"));
    try std.testing.expect(f_get_h(null, "Bobby") != null);

    var fr: FlagRecordC = undefined;
    f_get_fr(u_p, &fr, null);
    fr.global |= @bitCast(@as(u32, core.flags.USER_MASTER));
    f_set_fr(u_p, &fr, null);
    try std.testing.expect((users.getByHandle("Bobby").?.flags & core.flags.USER_MASTER) != 0);

    _ = try chans.addChannel("#compat");
    const f_findchan: *const fn (?[*:0]const u8) callconv(.c) ?*anyopaque = @ptrCast(@alignCast(global_table[205].?));
    const f_u_addban: *const fn (?*anyopaque, ?[*:0]const u8, ?[*:0]const u8, ?[*:0]const u8, c_long, c_int) callconv(.c) c_int = @ptrCast(@alignCast(global_table[189].?));
    const f_ischanban: *const fn (?*anyopaque, ?[*:0]const u8) callconv(.c) c_int = @ptrCast(@alignCast(global_table[191].?));
    const f_u_delban: *const fn (?*anyopaque, ?[*:0]const u8, c_int) callconv(.c) c_int = @ptrCast(@alignCast(global_table[190].?));

    const ch_p = f_findchan("#compat");
    try std.testing.expect(ch_p != null);
    try std.testing.expectEqual(@as(c_int, 1), f_u_addban(ch_p, "*!*troll@*", "Bobby", "spam", 0, 0));
    try std.testing.expectEqual(@as(c_int, 1), f_ischanban(ch_p, "*!*troll@*"));
    try std.testing.expectEqual(@as(c_int, 1), f_u_delban(ch_p, "*!*troll@*", 0));
    try std.testing.expectEqual(@as(c_int, 0), f_ischanban(ch_p, "*!*troll@*"));

    const f_tcreate: *const fn (c_int, ?[*:0]const u8, ?*const anyopaque) callconv(.c) c_int = @ptrCast(@alignCast(global_table[141].?));
    const f_tdestroy: *const fn (c_int, ?[*:0]const u8, ?*const anyopaque) callconv(.c) c_int = @ptrCast(@alignCast(global_table[142].?));
    try std.testing.expectEqual(@as(c_int, 1), f_tcreate(1, "ctimer1", @ptrCast(&TestCSide.cTimerCb)));
    _ = try timers.fireDue(bot.nowSeconds() * 1000 + 5000, null, null);
    try std.testing.expectEqual(@as(u32, 1), TestCSide.timer_hits);
    try std.testing.expectEqual(@as(c_int, 0), f_tdestroy(0, "ctimer1", null));
}

test "C-ABI compat slots 3 (module_rename), 68 (shareout), and 71 (chanout_but)" {
    const a = std.testing.allocator;
    var cfg = try @import("../config/root.zig").config.EggConfig.initDefault(a);
    defer cfg.deinit();
    var users = store.userdb.UserDb.init(a);
    defer users.deinit();
    var chans = store.channels.ChannelDb.init(a);
    defer chans.deinit();
    var timers = core.timers.TimerManager.init(a);
    defer timers.deinit();
    var logger = core.logging.Logger.init(a);
    defer logger.deinit();
    var binds = try script.binds.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try script.egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();

    var dm = @import("../dcc/root.zig").dcc.DccManager.init(a, &bot, null);
    defer dm.deinit();

    var mgr = reg.ModuleManager.init(a, &bot, &dm);
    defer mgr.deinit();
    try mgr.registerBuiltin("dummy", struct {
        fn start(_: *reg.ModuleManager) !reg.ModuleInitResult {
            return .{ .major = 1, .minor = 0 };
        }
    }.start);
    try mgr.loadModule("dummy");

    const ShareProbe = struct {
        var calls: usize = 0;
        var last_arg: [128]u8 = undefined;
        var last_len: usize = 0;
        fn hook(_: ?*anyopaque) void {
            calls += 1;
        }
        fn bnCall(_: ?*anyopaque, _: std.mem.Allocator, name: []const u8, args: []const script.egg_api.EggValue) anyerror!script.egg_api.EggValue {
            if (std.mem.eql(u8, name, "shareout") and args.len > 0) {
                const s = args[0].string;
                const n = @min(s.len, last_arg.len);
                @memcpy(last_arg[0..n], s[0..n]);
                last_len = n;
            }
            return .none;
        }
    };
    ShareProbe.calls = 0;
    ShareProbe.last_len = 0;
    try mgr.hooks.addHook(.shareout, ShareProbe.hook, null);
    bot.hooks.botnet_call_fn = ShareProbe.bnCall;

    _ = try ensureCompatContext(&mgr);
    active_compat = mgr.compat_state;
    defer active_compat = null;

    // Slot 3: module_rename
    const f_rename: *const fn (?[*:0]const u8, ?[*:0]const u8) callconv(.c) c_int = @ptrCast(@alignCast(global_table[3].?));
    try std.testing.expectEqual(@as(c_int, 1), f_rename("dummy", "renamed_mod"));
    try std.testing.expect(mgr.findModule("renamed_mod") != null);
    try std.testing.expect(mgr.findModule("dummy") == null);

    // Slot 68: *(shareoutfunc *)(global[68])
    const ShareoutFn = *const fn (?*anyopaque, ?[*:0]const u8, ...) callconv(.c) void;
    const f_shareout_ptr: *const ShareoutFn = @ptrCast(@alignCast(global_table[68].?));
    f_shareout_ptr.*(null, "n %s - %s\n", @as([*:0]const u8, "Alice"), @as([*:0]const u8, "o"));
    try std.testing.expectEqual(@as(usize, 1), ShareProbe.calls);
    try std.testing.expectEqualStrings("n Alice - o", ShareProbe.last_arg[0..ShareProbe.last_len]);

    // Slot 71: chanout_but(exclude_idx, chan, fmt, ...)
    const s1 = try dm.addVirtualSession("One", "localhost", 0);
    s1.echo = false;
    const s2 = try dm.addVirtualSession("Two", "localhost", 0);
    s1.out_capture.clearRetainingCapacity();
    s2.out_capture.clearRetainingCapacity();
    const f_chanout: *const fn (c_int, c_int, ?[*:0]const u8, ...) callconv(.c) void = @ptrCast(@alignCast(global_table[71].?));
    f_chanout(@intCast(s1.idx), 0, "hello %s\n", @as([*:0]const u8, "chan"));
    try std.testing.expectEqual(@as(usize, 0), s1.out_capture.items.len);
    try std.testing.expect(std.mem.indexOf(u8, s2.out_capture.items, "hello chan") != null);
}
