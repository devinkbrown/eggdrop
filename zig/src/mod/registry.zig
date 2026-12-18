// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop Module Registry, Hook Bus, and Dependency Graph
//! (`src/modules.c`, `src/mod/modvals.h` parity).
//! Supports both pure-Zig shipping modules and dynamically loaded third-party C `.so` modules.

const std = @import("std");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const script = @import("../script/root.zig");
const dcc = @import("../dcc/root.zig");
const compat = @import("compat.zig");

pub const HookId = enum(u32) {
    read_userfile = 3,
    rehash = 4,
    minutely = 5,
    daily = 6,
    hourly = 7,
    userfile = 8,
    secondly = 9,
    pre_rehash = 10,
    idle = 11,
    five_minutely = 12,
    loaded = 13,
    backup = 14,
    die = 15,
    pre_select = 16,
    post_select = 17,

    shareout = 105,
    sharein = 106,
    encrypt_pass = 107,
    qserv = 108,
    add_mode = 109,
    match_noterej = 110,
    rfc_casecmp = 111,
    dns_hostbyip = 112,
    dns_ipbyhost = 113,
    encrypt_string = 114,
    decrypt_string = 115,
    encrypt_pass2 = 116,
    verify_pass2 = 117,
    dcc_telnet_hostresolved = 118,
    webui_frame = 119,
    webui_unframe = 120,
    log = 121,
};

pub const HookFn = *const fn (?*anyopaque) void;

pub const HookEntry = struct {
    hook: HookId,
    func: HookFn,
    ctx: ?*anyopaque = null,
};

pub const HookBus = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayList(HookEntry) = .empty,

    pub fn init(allocator: std.mem.Allocator) HookBus {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *HookBus) void {
        self.entries.deinit(self.allocator);
    }

    pub fn addHook(self: *HookBus, hook: HookId, func: HookFn, ctx: ?*anyopaque) !void {
        for (self.entries.items) |e| {
            if (e.hook == hook and e.func == func and e.ctx == ctx) return;
        }
        try self.entries.append(self.allocator, .{
            .hook = hook,
            .func = func,
            .ctx = ctx,
        });
    }

    pub fn delHook(self: *HookBus, hook: HookId, func: HookFn) void {
        var i: usize = 0;
        while (i < self.entries.items.len) {
            if (self.entries.items[i].hook == hook and self.entries.items[i].func == func) {
                _ = self.entries.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }

    pub fn callHook(self: *const HookBus, hook: HookId) void {
        for (self.entries.items) |e| {
            if (e.hook == hook) e.func(e.ctx);
        }
    }
};

pub const ModuleKind = enum {
    builtin_zig,
    dynamic_c_abi,
};

pub const ModuleDep = struct {
    mod_name: []u8,
    dep_name: []u8,
    min_major: u16,
    min_minor: u16,

    pub fn deinit(self: *ModuleDep, allocator: std.mem.Allocator) void {
        allocator.free(self.mod_name);
        allocator.free(self.dep_name);
    }
};

pub const CloseFn = *const fn (*ModuleManager, *ModuleInfo) void;
pub const ReportFn = *const fn (*ModuleManager, *ModuleInfo, std.mem.Allocator, *std.ArrayList(u8), bool) anyerror!void;
pub const ExpmemFn = *const fn (*ModuleManager, *ModuleInfo) usize;
pub const BuiltinStartFn = *const fn (*ModuleManager) anyerror!ModuleInitResult;

pub const ModuleInitResult = struct {
    major: u16 = 1,
    minor: u16 = 0,
    patch: u16 = 0,
    close_fn: ?CloseFn = null,
    report_fn: ?ReportFn = null,
    expmem_fn: ?ExpmemFn = null,
    ctx: ?*anyopaque = null,
};

pub const ModuleInfo = struct {
    name: []u8,
    major: u16 = 1,
    minor: u16 = 0,
    patch: u16 = 0,
    kind: ModuleKind = .builtin_zig,
    close_fn: ?CloseFn = null,
    report_fn: ?ReportFn = null,
    expmem_fn: ?ExpmemFn = null,
    ctx: ?*anyopaque = null,

    // C-ABI dynamic module state
    c_table: ?[*]const ?*const anyopaque = null,
    dynlib: ?std.DynLib = null,

    pub fn deinit(self: *ModuleInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        if (self.dynlib) |*dl| dl.close();
        self.* = undefined;
    }
};

pub const BuiltinFactory = struct {
    name: []const u8,
    start_fn: BuiltinStartFn,
};

pub const ModuleManager = struct {
    allocator: std.mem.Allocator,
    bot: *script.egg_api.BotState,
    dcc_mgr: ?*dcc.dcc.DccManager = null,
    worker_pool: ?*net.worker_pool.WorkerPool = null,
    hooks: HookBus,

    builtins: std.ArrayList(BuiltinFactory) = .empty,
    modules: std.ArrayList(*ModuleInfo) = .empty,
    deps: std.ArrayList(ModuleDep) = .empty,
    compat_state: ?*compat.CompatContext = null,

    pub fn init(allocator: std.mem.Allocator, bot: *script.egg_api.BotState, dcc_mgr: ?*dcc.dcc.DccManager) ModuleManager {
        return .{
            .allocator = allocator,
            .bot = bot,
            .dcc_mgr = dcc_mgr,
            .hooks = HookBus.init(allocator),
        };
    }

    pub fn deinit(self: *ModuleManager) void {
        if (self.bot.hooks.mod_ctx == @as(?*anyopaque, self)) {
            self.bot.hooks.load_module_fn = null;
            self.bot.hooks.unload_module_fn = null;
            self.bot.hooks.mod_hook_fn = null;
            self.bot.hooks.mod_ctx = null;
        }
        // Unload loaded modules in reverse order so dependencies tear down cleanly.
        while (self.modules.items.len > 0) {
            const m = self.modules.pop().?;
            if (m.kind == .dynamic_c_abi) {
                compat.invokeCModuleClose(self, m);
            } else if (m.close_fn) |cf| {
                cf(self, m);
            }
            m.deinit(self.allocator);
            self.allocator.destroy(m);
        }
        self.modules.deinit(self.allocator);
        for (self.deps.items) |*d| d.deinit(self.allocator);
        self.deps.deinit(self.allocator);
        self.builtins.deinit(self.allocator);
        self.hooks.deinit();
        if (self.compat_state) |cs| {
            cs.deinit();
            self.allocator.destroy(cs);
            self.compat_state = null;
        }
    }

    pub fn installModuleHooks(self: *ModuleManager) void {
        self.bot.hooks.mod_ctx = self;
        self.bot.hooks.load_module_fn = hookLoadModule;
        self.bot.hooks.unload_module_fn = hookUnloadModule;
        self.bot.hooks.mod_hook_fn = hookModDispatch;
    }

    fn hookModDispatch(ctx: ?*anyopaque, raw_id: u8) void {
        const self: *ModuleManager = @ptrCast(@alignCast(ctx.?));
        const hid = std.enums.fromInt(HookId, raw_id) orelse return;
        self.hooks.callHook(hid);
    }

    fn hookLoadModule(ctx: ?*anyopaque, name: []const u8) anyerror!void {
        const self: *ModuleManager = @ptrCast(@alignCast(ctx.?));
        try self.loadModule(name);
    }

    fn hookUnloadModule(ctx: ?*anyopaque, name: []const u8) anyerror!void {
        const self: *ModuleManager = @ptrCast(@alignCast(ctx.?));
        try self.unloadModule(name);
    }

    pub fn registerBuiltin(self: *ModuleManager, name: []const u8, start_fn: BuiltinStartFn) !void {
        for (self.builtins.items) |b| {
            if (std.ascii.eqlIgnoreCase(b.name, name)) return;
        }
        try self.builtins.append(self.allocator, .{
            .name = name,
            .start_fn = start_fn,
        });
    }

    pub fn findModule(self: *const ModuleManager, name: []const u8) ?*ModuleInfo {
        for (self.modules.items) |m| {
            if (std.ascii.eqlIgnoreCase(m.name, name)) return m;
        }
        return null;
    }

    pub fn isLoaded(self: *const ModuleManager, name: []const u8) bool {
        return self.findModule(name) != null;
    }

    pub fn addDependency(self: *ModuleManager, mod_name: []const u8, dep_name: []const u8, min_major: u16, min_minor: u16) !void {
        if (!self.isLoaded(dep_name)) {
            try self.loadModule(dep_name);
        }
        const dep_m = self.findModule(dep_name) orelse return error.MissingDependency;
        if (dep_m.major < min_major or (dep_m.major == min_major and dep_m.minor < min_minor)) {
            return error.IncompatibleDependencyVersion;
        }
        try self.deps.append(self.allocator, .{
            .mod_name = try self.allocator.dupe(u8, mod_name),
            .dep_name = try self.allocator.dupe(u8, dep_name),
            .min_major = min_major,
            .min_minor = min_minor,
        });
    }

    pub fn removeDependencies(self: *ModuleManager, mod_name: []const u8) void {
        var i: usize = 0;
        while (i < self.deps.items.len) {
            if (std.ascii.eqlIgnoreCase(self.deps.items[i].mod_name, mod_name)) {
                var old = self.deps.orderedRemove(i);
                old.deinit(self.allocator);
            } else {
                i += 1;
            }
        }
    }

    fn syncBotLoadedModules(self: *ModuleManager, name: []const u8, adding: bool) !void {
        if (adding) {
            for (self.bot.loaded_modules.items) |m| {
                if (std.ascii.eqlIgnoreCase(m, name)) return;
            }
            try self.bot.loaded_modules.append(self.bot.allocator, try self.bot.allocator.dupe(u8, name));
        } else {
            var i: usize = 0;
            while (i < self.bot.loaded_modules.items.len) {
                if (std.ascii.eqlIgnoreCase(self.bot.loaded_modules.items[i], name)) {
                    self.bot.allocator.free(self.bot.loaded_modules.orderedRemove(i));
                } else {
                    i += 1;
                }
            }
        }
    }

    pub fn loadModule(self: *ModuleManager, raw_name: []const u8) !void {
        const canonical = stripSoSuffix(basenameOf(raw_name));
        if (self.isLoaded(canonical) or self.isLoaded(raw_name)) return;

        // 1. Prefer pure-Zig built-in Eggdrop module when available and not given an explicit `.so` path.
        const is_explicit_so = std.mem.endsWith(u8, raw_name, ".so") or std.mem.indexOfScalar(u8, raw_name, '/') != null;
        if (!is_explicit_so) {
            for (self.builtins.items) |b| {
                if (std.ascii.eqlIgnoreCase(b.name, canonical)) {
                    const res = try b.start_fn(self);
                    const info = try self.allocator.create(ModuleInfo);
                    errdefer self.allocator.destroy(info);
                    info.* = .{
                        .name = try self.allocator.dupe(u8, b.name),
                        .major = res.major,
                        .minor = res.minor,
                        .patch = res.patch,
                        .kind = .builtin_zig,
                        .close_fn = res.close_fn,
                        .report_fn = res.report_fn,
                        .expmem_fn = res.expmem_fn,
                        .ctx = res.ctx,
                    };
                    try self.modules.append(self.allocator, info);
                    try self.syncBotLoadedModules(b.name, true);
                    const fr = core.flags.FlagRecord{};
                    _ = self.bot.binds.trigger("load", b.name, &fr, .{}, &.{b.name});
                    self.hooks.callHook(.loaded);
                    return;
                }
            }
        }

        // 2. Fallback: third-party C `.so` compatibility loader (`dlopen` + `Function *global`).
        const info = try compat.loadDynamicCModule(self, raw_name);
        try self.modules.append(self.allocator, info);
        try self.syncBotLoadedModules(info.name, true);
        const fr = core.flags.FlagRecord{};
        _ = self.bot.binds.trigger("load", info.name, &fr, .{}, &.{info.name});
        self.hooks.callHook(.loaded);
    }

    pub fn unloadModule(self: *ModuleManager, raw_name: []const u8) !void {
        const name = stripSoSuffix(basenameOf(raw_name));
        for (self.deps.items) |d| {
            if (std.ascii.eqlIgnoreCase(d.dep_name, name)) {
                return error.ModuleHasDependents;
            }
        }

        for (self.modules.items, 0..) |m, idx| {
            if (!std.ascii.eqlIgnoreCase(m.name, name) and !std.ascii.eqlIgnoreCase(m.name, raw_name)) continue;

            if (m.kind == .dynamic_c_abi) {
                compat.invokeCModuleClose(self, m);
            } else if (m.close_fn) |cf| {
                cf(self, m);
            }
            const real_name = try self.allocator.dupe(u8, m.name);
            defer self.allocator.free(real_name);

            self.removeDependencies(real_name);
            _ = self.modules.orderedRemove(idx);
            m.deinit(self.allocator);
            self.allocator.destroy(m);

            try self.syncBotLoadedModules(real_name, false);
            const fr = core.flags.FlagRecord{};
            _ = self.bot.binds.trigger("unld", real_name, &fr, .{}, &.{real_name});
            return;
        }
        return error.ModuleNotLoaded;
    }

    pub fn reportAllAlloc(self: *ModuleManager, allocator: std.mem.Allocator, details: bool) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        for (self.modules.items) |m| {
            try out.print(allocator, "Module: {s} (v{d}.{d}.{d}) [{s}]\n", .{
                m.name,
                m.major,
                m.minor,
                m.patch,
                if (m.kind == .builtin_zig) "zig" else "c-abi",
            });
            if (m.kind == .dynamic_c_abi) {
                compat.invokeCModuleReport(self, m, details);
            } else if (m.report_fn) |rf| {
                try rf(self, m, allocator, &out, details);
            }
        }
        return out.toOwnedSlice(allocator);
    }
};

fn basenameOf(path: []const u8) []const u8 {
    if (std.mem.lastIndexOfScalar(u8, path, '/')) |pos| {
        return path[pos + 1 ..];
    }
    return path;
}

pub fn stripSoSuffix(name: []const u8) []const u8 {
    var s = name;
    if (std.mem.endsWith(u8, s, ".so")) s = s[0 .. s.len - 3];
    if (std.mem.startsWith(u8, s, "lib") and s.len > 3) return s[3..];
    return s;
}
