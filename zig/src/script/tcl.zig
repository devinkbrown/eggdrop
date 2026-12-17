// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Clean-room pure-Zig Tcl 9.1 interpreter (with configurable Tcl 8.x compatibility
//! layer in `tcl_compat.zig`) implementing Tcl's 12 Dodekalogue rules, lexical
//! procs/frames, `global`/`upvar`/`uplevel`/`namespace`/`rename`/`const`/`try`/`apply`,
//! full `expr`, `list`/`lseq`/`lpop`/`lremove`/`ledit`/`lmap`/`lfilter`/`string`/`unicode`/
//! `dict`/`array`/`regexp`/`regsub`/`format`/`info`/`clock`/`file`/`chan`/`encoding`/`package`,
//! and bounded execution budgets (`max_steps`, `max_depth`) for script sandboxing.

const std = @import("std");
const platform = @import("../substrate/platform.zig");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const store_backend = @import("../store/backend.zig");
pub const compat_mod = @import("tcl_compat.zig");
pub const CompatMode = compat_mod.CompatMode;

pub const Allocator = std.mem.Allocator;

pub const ControlFlow = enum(u8) {
    ok = 0,
    err = 1,
    ret = 2,
    brk = 3,
    cont = 4,
};

pub const EvalError = error{
    TclError,
    ReturnSignal,
    BreakSignal,
    ContinueSignal,
    StepBudgetExceeded,
    RecursionLimitExceeded,
    OutOfMemory,
};

pub const CmdFn = *const fn (interp: *Interp, ctx: ?*anyopaque, args: []const []const u8) EvalError![]u8;

pub const ProcDef = struct {
    params: std.ArrayList(Param) = .empty,
    body: []u8,
    ns: []u8,
    compat_flags: ?compat_mod.CompatFlags = null,

    pub const Param = struct {
        name: []u8,
        default: ?[]u8 = null,
    };

    pub fn deinit(self: *ProcDef, allocator: Allocator) void {
        for (self.params.items) |p| {
            allocator.free(p.name);
            if (p.default) |d| allocator.free(d);
        }
        self.params.deinit(allocator);
        allocator.free(self.body);
        allocator.free(self.ns);
    }
};

pub const CommandEntry = union(enum) {
    native: struct {
        func: CmdFn,
        ctx: ?*anyopaque = null,
    },
    proc: ProcDef,

    pub fn deinit(self: *CommandEntry, allocator: Allocator) void {
        switch (self.*) {
            .proc => |*p| p.deinit(allocator),
            .native => {},
        }
    }
};

pub const VarValue = union(enum) {
    scalar: []u8,
    array: std.StringHashMapUnmanaged([]u8),
    link: struct {
        frame_idx: usize,
        var_name: []u8,
    },

    pub fn deinit(self: *VarValue, allocator: Allocator) void {
        switch (self.*) {
            .scalar => |s| allocator.free(s),
            .array => |*arr| {
                var it = arr.iterator();
                while (it.next()) |e| {
                    allocator.free(e.key_ptr.*);
                    allocator.free(e.value_ptr.*);
                }
                arr.deinit(allocator);
            },
            .link => |lnk| allocator.free(lnk.var_name),
        }
    }
};

pub const Frame = struct {
    vars: std.StringHashMapUnmanaged(VarValue) = .{},
    consts: std.StringHashMapUnmanaged(void) = .{},
    array_defaults: std.StringHashMapUnmanaged([]u8) = .{},
    ns: []u8,

    pub fn deinit(self: *Frame, allocator: Allocator) void {
        var it = self.vars.iterator();
        while (it.next()) |e| {
            allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(allocator);
        }
        self.vars.deinit(allocator);

        var cit = self.consts.iterator();
        while (cit.next()) |e| allocator.free(e.key_ptr.*);
        self.consts.deinit(allocator);

        var dit = self.array_defaults.iterator();
        while (dit.next()) |e| {
            allocator.free(e.key_ptr.*);
            allocator.free(e.value_ptr.*);
        }
        self.array_defaults.deinit(allocator);

        allocator.free(self.ns);
    }
};

pub const TclChannel = struct {
    fd: std.posix.fd_t,
    eof: bool = false,
    writable: bool = false,
    binary: bool = false,
    nonblocking: bool = false,
    profile: compat_mod.EncodingProfile = .tcl8,
    encoding: []u8,
    is_socket: bool = false,
    is_server: bool = false,
    local_port: u16 = 0,
    server_cmd: ?[]u8 = null,
    readable_cmd: ?[]u8 = null,
    writable_cmd: ?[]u8 = null,
    tls: ?*net.tls_stream.TlsStream = null,
    tls_ctx: ?*net.tls_stream.TlsContext = null,
};

pub const AfterEvent = struct {
    id: []u8,
    fire_at_ms: i64,
    is_idle: bool,
    script: []u8,

    fn deinit(self: *AfterEvent, allocator: Allocator) void {
        allocator.free(self.id);
        allocator.free(self.script);
    }
};

pub const HttpToken = struct {
    status: []u8,
    code: []u8,
    ncode: []u8,
    body: []u8,
    meta: []u8,

    fn deinit(self: *HttpToken, allocator: Allocator) void {
        allocator.free(self.status);
        allocator.free(self.code);
        allocator.free(self.ncode);
        allocator.free(self.body);
        allocator.free(self.meta);
    }
};

pub const VarTrace = struct {
    var_name: []u8,
    cmd_prefix: []u8,
    ops: []u8,
    active: bool = false,

    fn deinit(self: *VarTrace, allocator: Allocator) void {
        allocator.free(self.var_name);
        allocator.free(self.cmd_prefix);
        allocator.free(self.ops);
    }
};

pub const Interp = struct {
    allocator: Allocator,
    frames: std.ArrayList(Frame) = .empty,
    commands: std.StringHashMapUnmanaged(*CommandEntry) = .{},
    namespaces: std.StringHashMapUnmanaged(void) = .{},
    packages: std.StringHashMapUnmanaged([]u8) = .{},
    channels: std.StringHashMapUnmanaged(TclChannel) = .{},
    var_traces: std.ArrayList(VarTrace) = .empty,
    after_events: std.ArrayList(AfterEvent) = .empty,
    http_tokens: std.StringHashMapUnmanaged(HttpToken) = .{},
    http_useragent: []u8,
    compat: compat_mod.CompatState = .{},
    next_chan_id: u32 = 1,
    next_sock_id: u32 = 1,
    next_after_id: u32 = 1,
    next_http_id: u32 = 1,
    trace_depth: u8 = 0,
    vwait_touched: ?[]const u8 = null,
    vwait_hit: bool = false,
    result: []u8,
    error_info: []u8,
    error_code: []u8,
    current_script: []u8,
    stdout_buf: std.ArrayList(u8) = .empty,

    return_code: ControlFlow = .ok,
    steps: u64 = 0,
    max_steps: u64 = 5_000_000,
    max_depth: usize = 128,
    prng_state: u64 = 0x9e3779b97f4a7c15,

    /// Optional hook to resolve Eggdrop globals/etc.
    stdout_fn: ?*const fn (ctx: ?*anyopaque, line: []const u8) void = null,
    stdout_ctx: ?*anyopaque = null,

    pub fn init(allocator: Allocator) !Interp {
        var interp = Interp{
            .allocator = allocator,
            .http_useragent = try allocator.dupe(u8, "Zigdrop-http/2.9"),
            .result = try allocator.dupe(u8, ""),
            .error_info = try allocator.dupe(u8, ""),
            .error_code = try allocator.dupe(u8, "NONE"),
            .current_script = try allocator.dupe(u8, ""),
        };
        errdefer interp.deinit();

        try interp.frames.append(allocator, .{ .ns = try allocator.dupe(u8, "::") });
        try interp.namespaces.put(allocator, try allocator.dupe(u8, "::"), {});
        try interp.setGlobalVar("tcl_version", compat_mod.TCL_VERSION);
        try interp.setGlobalVar("tcl_patchLevel", compat_mod.TCL_PATCH_LEVEL);
        try interp.setGlobalVar("errorCode", "NONE");
        try interp.registerBuiltins();
        return interp;
    }

    pub fn deinit(self: *Interp) void {
        for (self.frames.items) |*f| f.deinit(self.allocator);
        self.frames.deinit(self.allocator);

        var cit = self.commands.iterator();
        while (cit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.*.deinit(self.allocator);
            self.allocator.destroy(e.value_ptr.*);
        }
        self.commands.deinit(self.allocator);

        var nit = self.namespaces.iterator();
        while (nit.next()) |e| self.allocator.free(e.key_ptr.*);
        self.namespaces.deinit(self.allocator);

        var pit = self.packages.iterator();
        while (pit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            self.allocator.free(e.value_ptr.*);
        }
        self.packages.deinit(self.allocator);

        var chit = self.channels.iterator();
        while (chit.next()) |e| {
            freeTclChannel(self.allocator, e.value_ptr);
            self.allocator.free(e.key_ptr.*);
        }
        self.channels.deinit(self.allocator);

        for (self.var_traces.items) |*vt| vt.deinit(self.allocator);
        self.var_traces.deinit(self.allocator);

        for (self.after_events.items) |*ae| ae.deinit(self.allocator);
        self.after_events.deinit(self.allocator);

        var hit = self.http_tokens.iterator();
        while (hit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(self.allocator);
        }
        self.http_tokens.deinit(self.allocator);
        self.allocator.free(self.http_useragent);

        self.compat.deinit(self.allocator);

        self.allocator.free(self.result);
        self.allocator.free(self.error_info);
        self.allocator.free(self.error_code);
        self.allocator.free(self.current_script);
        self.stdout_buf.deinit(self.allocator);
    }

    pub fn setCompatMode(self: *Interp, mode: CompatMode) !void {
        self.compat.setMode(mode);
        try self.syncVersionGlobals();
    }

    fn syncVersionGlobals(self: *Interp) !void {
        self.setGlobalVar("tcl_version", self.compat.effectiveVersion()) catch {};
        self.setGlobalVar("tcl_patchLevel", self.compat.effectivePatchLevel()) catch {};
    }

    pub fn setErrorCode(self: *Interp, code: []const u8) !void {
        const dup = try self.allocator.dupe(u8, code);
        self.allocator.free(self.error_code);
        self.error_code = dup;
        self.setGlobalVar("errorCode", code) catch {};
    }

    pub fn setResult(self: *Interp, val: []const u8) !void {
        const dup = try self.allocator.dupe(u8, val);
        self.allocator.free(self.result);
        self.result = dup;
    }

    pub fn fail(self: *Interp, comptime fmt: []const u8, args: anytype) EvalError {
        const msg = std.fmt.allocPrint(self.allocator, fmt, args) catch return error.OutOfMemory;
        self.allocator.free(self.error_info);
        self.error_info = msg;
        const r = self.allocator.dupe(u8, msg) catch return error.OutOfMemory;
        self.allocator.free(self.result);
        self.result = r;
        self.return_code = .err;
        return error.TclError;
    }

    pub fn registerCommand(self: *Interp, name: []const u8, func: CmdFn, ctx: ?*anyopaque) !void {
        const entry = try self.allocator.create(CommandEntry);
        errdefer self.allocator.destroy(entry);
        entry.* = .{ .native = .{ .func = func, .ctx = ctx } };
        try self.putCommandEntry(name, entry);
    }

    pub fn unregisterCommand(self: *Interp, raw_name: []const u8) void {
        const name = normalizeCmdName(raw_name);
        if (self.commands.fetchRemove(name)) |kv| {
            self.allocator.free(kv.key);
            kv.value.deinit(self.allocator);
            self.allocator.destroy(kv.value);
        }
    }

    fn putCommandEntry(self: *Interp, raw_name: []const u8, entry: *CommandEntry) !void {
        const name = normalizeCmdName(raw_name);
        if (self.commands.getPtr(name)) |slot| {
            slot.*.deinit(self.allocator);
            self.allocator.destroy(slot.*);
            slot.* = entry;
        } else {
            const k = try self.allocator.dupe(u8, name);
            errdefer self.allocator.free(k);
            try self.commands.put(self.allocator, k, entry);
        }
    }

    fn normalizeCmdName(name: []const u8) []const u8 {
        return std.mem.trimStart(u8, name, ":");
    }

    // ---- Variable Resolution & Storage ----

    fn parseArrayRef(name: []const u8) ?struct { arr: []const u8, elem: []const u8 } {
        const open = std.mem.indexOfScalar(u8, name, '(') orelse return null;
        if (name.len == 0 or name[name.len - 1] != ')') return null;
        return .{ .arr = name[0..open], .elem = name[open + 1 .. name.len - 1] };
    }

    fn resolveVarLocation(self: *const Interp, start_frame: usize, name: []const u8) struct { frame_idx: usize, key: []const u8, in_ns_missed: bool } {
        var f = start_frame;
        var cur_name = name;

        if (std.mem.indexOf(u8, cur_name, "::") != null) {
            return .{ .frame_idx = 0, .key = std.mem.trimStart(u8, cur_name, ":"), .in_ns_missed = false };
        }

        var hops: usize = 0;
        while (hops < 32) : (hops += 1) {
            const fns = std.mem.trimStart(u8, self.frames.items[f].ns, ":");
            if (fns.len > 0 and f == 0) {
                var ns_buf: [512]u8 = undefined;
                if (std.fmt.bufPrint(&ns_buf, "{s}::{s}", .{ fns, cur_name })) |ns_key| {
                    if (self.frames.items[0].vars.getKey(ns_key)) |owned_k| {
                        return .{ .frame_idx = 0, .key = owned_k, .in_ns_missed = false };
                    }
                } else |_| {}
                if (!self.compat.activeFlags().global_ns_fallback) {
                    return .{ .frame_idx = 0, .key = cur_name, .in_ns_missed = true };
                }
            }
            if (self.frames.items[f].vars.getPtr(cur_name)) |vv| {
                if (vv.* == .link) {
                    f = vv.link.frame_idx;
                    cur_name = vv.link.var_name;
                    continue;
                }
                break;
            }
            if (fns.len > 0 and f != 0) {
                var ns_buf: [512]u8 = undefined;
                if (std.fmt.bufPrint(&ns_buf, "{s}::{s}", .{ fns, cur_name })) |ns_key| {
                    if (self.frames.items[0].vars.getKey(ns_key)) |owned_k| {
                        return .{ .frame_idx = 0, .key = owned_k, .in_ns_missed = false };
                    }
                } else |_| {}
            }
            break;
        }
        return .{ .frame_idx = f, .key = cur_name, .in_ns_missed = false };
    }

    pub fn setGlobalVar(self: *Interp, name: []const u8, val: []const u8) EvalError!void {
        try self.setVarInFrame(0, name, val);
    }

    pub fn setVar(self: *Interp, name: []const u8, val: []const u8) EvalError!void {
        try self.setVarInFrame(self.frames.items.len - 1, name, val);
    }

    pub fn setVarInFrame(self: *Interp, start_frame: usize, name: []const u8, val: []const u8) EvalError!void {
        if (parseArrayRef(name)) |aref| {
            const loc = self.resolveVarLocation(start_frame, aref.arr);
            const ns_alloc: ?[]u8 = if (loc.in_ns_missed) blk: {
                const fns = std.mem.trimStart(u8, self.frames.items[start_frame].ns, ":");
                break :blk try std.fmt.allocPrint(self.allocator, "{s}::{s}", .{ fns, loc.key });
            } else null;
            defer if (ns_alloc) |s| self.allocator.free(s);
            const eff_key = ns_alloc orelse loc.key;

            const frame = &self.frames.items[loc.frame_idx];
            if (frame.consts.contains(eff_key)) {
                return self.fail("can't set \"{s}\": variable is constant", .{name});
            }
            const gop = try frame.vars.getOrPut(self.allocator, eff_key);
            if (!gop.found_existing) {
                errdefer _ = frame.vars.remove(eff_key);
                gop.key_ptr.* = try self.allocator.dupe(u8, eff_key);
                gop.value_ptr.* = .{ .array = .{} };
            } else if (gop.value_ptr.* != .array) {
                gop.value_ptr.deinit(self.allocator);
                gop.value_ptr.* = .{ .array = .{} };
            }
            const elem_gop = try gop.value_ptr.array.getOrPut(self.allocator, aref.elem);
            if (!elem_gop.found_existing) {
                const kdup = try self.allocator.dupe(u8, aref.elem);
                errdefer self.allocator.free(kdup);
                const vdup = try self.allocator.dupe(u8, val);
                elem_gop.key_ptr.* = kdup;
                elem_gop.value_ptr.* = vdup;
            } else {
                const vdup = try self.allocator.dupe(u8, val);
                self.allocator.free(elem_gop.value_ptr.*);
                elem_gop.value_ptr.* = vdup;
            }
            if (self.vwait_touched) |vw| {
                const vw_t = std.mem.trimStart(u8, vw, ":");
                const nm_t = std.mem.trimStart(u8, name, ":");
                if (std.mem.eql(u8, vw_t, nm_t) or std.mem.eql(u8, vw_t, std.mem.trimStart(u8, aref.arr, ":"))) self.vwait_hit = true;
            }
            try self.fireVarTraces(name, 'w', "write");
            return;
        }

        const loc = self.resolveVarLocation(start_frame, name);
        const ns_alloc: ?[]u8 = if (loc.in_ns_missed) blk: {
            const fns = std.mem.trimStart(u8, self.frames.items[start_frame].ns, ":");
            break :blk try std.fmt.allocPrint(self.allocator, "{s}::{s}", .{ fns, loc.key });
        } else null;
        defer if (ns_alloc) |s| self.allocator.free(s);
        const eff_key = ns_alloc orelse loc.key;

        const frame = &self.frames.items[loc.frame_idx];
        if (frame.consts.contains(eff_key)) {
            return self.fail("can't set \"{s}\": variable is constant", .{name});
        }
        if (frame.vars.getPtr(eff_key)) |vv| {
            switch (vv.*) {
                .scalar => |old| {
                    const dup = try self.allocator.dupe(u8, val);
                    self.allocator.free(old);
                    vv.* = .{ .scalar = dup };
                },
                .array => {
                    const dup = try self.allocator.dupe(u8, val);
                    vv.deinit(self.allocator);
                    vv.* = .{ .scalar = dup };
                },
                .link => unreachable,
            }
        } else {
            const kdup = try self.allocator.dupe(u8, eff_key);
            errdefer self.allocator.free(kdup);
            const vdup = try self.allocator.dupe(u8, val);
            errdefer self.allocator.free(vdup);
            try frame.vars.put(self.allocator, kdup, .{ .scalar = vdup });
        }
        if (self.vwait_touched) |vw| {
            if (std.mem.eql(u8, std.mem.trimStart(u8, vw, ":"), std.mem.trimStart(u8, name, ":"))) self.vwait_hit = true;
        }
        try self.fireVarTraces(name, 'w', "write");
    }

    pub fn getVar(self: *const Interp, name: []const u8) ?[]const u8 {
        return self.getVarInFrame(self.frames.items.len - 1, name);
    }

    pub fn readVar(self: *Interp, name: []const u8) EvalError!?[]const u8 {
        try self.fireVarTraces(name, 'r', "read");
        return self.getVar(name);
    }

    fn traceMatchesOp(ops: []const u8, op_char: u8, op_word: []const u8) bool {
        var it = std.mem.tokenizeAny(u8, ops, " \t\r\n");
        while (it.next()) |tok| {
            if (std.mem.eql(u8, tok, op_word)) return true;
            if (std.mem.eql(u8, tok, "read") or std.mem.eql(u8, tok, "write") or std.mem.eql(u8, tok, "unset")) continue;
            var all_chars = true;
            for (tok) |ch| {
                if (ch != 'r' and ch != 'w' and ch != 'u' and ch != 'a') {
                    all_chars = false;
                    break;
                }
            }
            if (all_chars and std.mem.indexOfScalar(u8, tok, op_char) != null) return true;
        }
        return false;
    }

    pub fn fireVarTraces(self: *Interp, raw_name: []const u8, op_char: u8, op_word: []const u8) EvalError!void {
        if (self.var_traces.items.len == 0 or self.trace_depth >= 16) return;
        const trimmed = std.mem.trimStart(u8, raw_name, ":");
        var name1 = trimmed;
        var name2: []const u8 = "";
        if (parseArrayRef(trimmed)) |aref| {
            name1 = std.mem.trimStart(u8, aref.arr, ":");
            name2 = aref.elem;
        }

        var matched_cmds: std.ArrayList([]u8) = .empty;
        defer freeStringList(self.allocator, &matched_cmds);
        for (self.var_traces.items) |vt| {
            if ((std.mem.eql(u8, vt.var_name, trimmed) or std.mem.eql(u8, vt.var_name, name1)) and
                traceMatchesOp(vt.ops, op_char, op_word))
            {
                try matched_cmds.append(self.allocator, try self.allocator.dupe(u8, vt.cmd_prefix));
            }
        }
        if (matched_cmds.items.len == 0) return;

        self.trace_depth += 1;
        defer self.trace_depth -= 1;

        for (matched_cmds.items) |prefix| {
            const trace_args = try formatList(self.allocator, &.{ name1, name2, op_word });
            defer self.allocator.free(trace_args);
            const cmd_line = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ prefix, trace_args });
            defer self.allocator.free(cmd_line);
            const r = try self.eval(cmd_line);
            self.allocator.free(r);
        }
    }

    pub fn stepEvents(self: *Interp, now_ms: i64) !usize {
        var fired: usize = 0;

        // 1. Fire due `after` and `after idle` timers (snapshot matching ones before eval)
        var due: std.ArrayList([]u8) = .empty;
        defer freeStringList(self.allocator, &due);
        var ai: usize = 0;
        while (ai < self.after_events.items.len) {
            const ev = &self.after_events.items[ai];
            if (ev.is_idle or ev.fire_at_ms <= now_ms) {
                const removed = self.after_events.orderedRemove(ai);
                self.allocator.free(removed.id);
                try due.append(self.allocator, removed.script);
            } else {
                ai += 1;
            }
        }
        for (due.items) |scr| {
            const r = try self.eval(scr);
            self.allocator.free(r);
            fired += 1;
        }

        // 2. Poll sockets (`-server` accept & `fileevent readable`/`writable`)
        var watch_ids: std.ArrayList([]u8) = .empty;
        defer freeStringList(self.allocator, &watch_ids);
        var poll_fds: std.ArrayList(std.posix.pollfd) = .empty;
        defer poll_fds.deinit(self.allocator);

        var chit = self.channels.iterator();
        while (chit.next()) |e| {
            const ch = e.value_ptr;
            if (!ch.is_socket or ch.fd < 0) continue;
            var evs: i16 = 0;
            if (ch.is_server and ch.server_cmd != null) evs |= std.posix.POLL.IN;
            if (ch.readable_cmd != null and !ch.eof) evs |= std.posix.POLL.IN;
            if (ch.writable_cmd != null) evs |= std.posix.POLL.OUT;
            if (evs != 0) {
                try watch_ids.append(self.allocator, try self.allocator.dupe(u8, e.key_ptr.*));
                try poll_fds.append(self.allocator, .{ .fd = ch.fd, .events = evs, .revents = 0 });
            }
        }

        if (poll_fds.items.len > 0) {
            const prc = std.posix.poll(poll_fds.items, 0) catch 0;
            if (prc > 0) {
                for (watch_ids.items, poll_fds.items) |cid, pfd| {
                    if (pfd.revents == 0) continue;
                    const ch_ptr = self.channels.getPtr(cid) orelse continue;

                    if (ch_ptr.is_server and (pfd.revents & std.posix.POLL.IN) != 0) {
                        if (ch_ptr.server_cmd) |scmd| {
                            const srv_cmd = try self.allocator.dupe(u8, scmd);
                            defer self.allocator.free(srv_cmd);
                            var ls = net.socket.ListenerSocket{ .fd = ch_ptr.fd, .port = ch_ptr.local_port };
                            while (ls.accept() catch null) |acc| {
                                const new_cid = try std.fmt.allocPrint(self.allocator, "sock{d}", .{self.next_sock_id});
                                self.next_sock_id += 1;
                                errdefer self.allocator.free(new_cid);
                                const enc = try self.allocator.dupe(u8, "utf-8");
                                errdefer self.allocator.free(enc);
                                try self.channels.put(self.allocator, new_cid, .{
                                    .fd = acc.fd,
                                    .writable = true,
                                    .encoding = enc,
                                    .profile = self.compat.defaultProfile(),
                                    .is_socket = true,
                                    .local_port = acc.peer.port,
                                });
                                var ipbuf: [64]u8 = undefined;
                                const ip_s = acc.peer.ip.format(&ipbuf) catch "127.0.0.1";
                                var pbuf: [16]u8 = undefined;
                                const port_s = std.fmt.bufPrint(&pbuf, "{d}", .{acc.peer.port}) catch "0";
                                const cb_args = try formatList(self.allocator, &.{ new_cid, ip_s, port_s });
                                defer self.allocator.free(cb_args);
                                const call_line = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ srv_cmd, cb_args });
                                defer self.allocator.free(call_line);
                                const r = try self.eval(call_line);
                                self.allocator.free(r);
                                fired += 1;
                            }
                        }
                        continue;
                    }

                    if ((pfd.revents & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR)) != 0) {
                        if (ch_ptr.readable_cmd) |rcmd| {
                            const cmd_cp = try self.allocator.dupe(u8, rcmd);
                            defer self.allocator.free(cmd_cp);
                            const r = try self.eval(cmd_cp);
                            self.allocator.free(r);
                            fired += 1;
                        }
                    }
                    // Channel could have been closed by readable callback
                    const ch_after = self.channels.getPtr(cid) orelse continue;
                    if ((pfd.revents & std.posix.POLL.OUT) != 0) {
                        if (ch_after.writable_cmd) |wcmd| {
                            const cmd_cp = try self.allocator.dupe(u8, wcmd);
                            defer self.allocator.free(cmd_cp);
                            const r = try self.eval(cmd_cp);
                            self.allocator.free(r);
                            fired += 1;
                        }
                    }
                }
            }
        }
        return fired;
    }

    pub fn getVarInFrame(self: *const Interp, start_frame: usize, name: []const u8) ?[]const u8 {
        if (parseArrayRef(name)) |aref| {
            const loc = self.resolveVarLocation(start_frame, aref.arr);
            if (loc.in_ns_missed) return null;
            const frame = &self.frames.items[loc.frame_idx];
            const vv = frame.vars.getPtr(loc.key) orelse {
                return frame.array_defaults.get(loc.key);
            };
            if (vv.* != .array) return null;
            return vv.array.get(aref.elem) orelse frame.array_defaults.get(loc.key);
        }
        const loc = self.resolveVarLocation(start_frame, name);
        if (loc.in_ns_missed) return null;
        const frame = &self.frames.items[loc.frame_idx];
        const vv = frame.vars.getPtr(loc.key) orelse return null;
        return switch (vv.*) {
            .scalar => |s| s,
            else => null,
        };
    }

    pub fn unsetVar(self: *Interp, start_frame: usize, name: []const u8) EvalError!bool {
        if (parseArrayRef(name)) |aref| {
            const loc = self.resolveVarLocation(start_frame, aref.arr);
            if (loc.in_ns_missed) return false;
            const frame = &self.frames.items[loc.frame_idx];
            if (frame.consts.contains(loc.key)) {
                return self.fail("can't unset \"{s}\": variable is constant", .{name});
            }
            const vv = frame.vars.getPtr(loc.key) orelse return false;
            if (vv.* != .array) return false;
            if (vv.array.fetchRemove(aref.elem)) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value);
                if (self.vwait_touched) |vw| {
                    if (std.mem.eql(u8, std.mem.trimStart(u8, vw, ":"), std.mem.trimStart(u8, name, ":"))) self.vwait_hit = true;
                }
                try self.fireVarTraces(name, 'u', "unset");
                return true;
            }
            return false;
        }
        const loc = self.resolveVarLocation(start_frame, name);
        if (loc.in_ns_missed) return false;
        const frame = &self.frames.items[loc.frame_idx];
        if (frame.consts.contains(loc.key)) {
            return self.fail("can't unset \"{s}\": variable is constant", .{name});
        }
        if (frame.vars.fetchRemove(loc.key)) |kv| {
            self.allocator.free(kv.key);
            var vv = kv.value;
            vv.deinit(self.allocator);
            if (self.vwait_touched) |vw| {
                if (std.mem.eql(u8, std.mem.trimStart(u8, vw, ":"), std.mem.trimStart(u8, name, ":"))) self.vwait_hit = true;
            }
            try self.fireVarTraces(name, 'u', "unset");
            return true;
        }
        return false;
    }

    // ---- Core Evaluator (Tcl 12 Rules) ----

    pub fn eval(self: *Interp, script: []const u8) EvalError![]u8 {
        self.steps += 1;
        if (self.steps > self.max_steps) return error.StepBudgetExceeded;
        if (self.frames.items.len > self.max_depth) return error.RecursionLimitExceeded;

        self.return_code = .ok;
        var pos: usize = 0;
        var last_res = try self.allocator.dupe(u8, "");
        errdefer self.allocator.free(last_res);

        while (pos < script.len) {
            // Skip command separators (spaces, tabs, newlines, semicolons, and comments)
            while (pos < script.len) {
                const c = script[pos];
                if (c == ' ' or c == '\t' or c == '\r' or c == '\n' or c == ';') {
                    pos += 1;
                } else if (c == '\\' and pos + 1 < script.len and (script[pos + 1] == '\n' or (script[pos + 1] == '\r' and pos + 2 < script.len and script[pos + 2] == '\n'))) {
                    pos += if (script[pos + 1] == '\r') 3 else 2;
                } else if (c == '#') {
                    while (pos < script.len and script[pos] != '\n') {
                        if (script[pos] == '\\' and pos + 1 < script.len) {
                            pos += 2;
                            if (pos < script.len and script[pos - 1] == '\r' and script[pos] == '\n') pos += 1;
                        } else {
                            pos += 1;
                        }
                    }
                } else {
                    break;
                }
            }
            if (pos >= script.len) break;

            var words: std.ArrayList([]u8) = .empty;
            defer {
                for (words.items) |w| self.allocator.free(w);
                words.deinit(self.allocator);
            }

            // Parse words up to command end (`\n`, `;`, or EOF)
            while (pos < script.len) {
                // Skip inline horizontal whitespace & backslash-newline continuation
                while (pos < script.len) {
                    const c = script[pos];
                    if (c == ' ' or c == '\t' or c == '\r') {
                        pos += 1;
                    } else if (c == '\\' and pos + 1 < script.len and (script[pos + 1] == '\n' or (script[pos + 1] == '\r' and pos + 2 < script.len and script[pos + 2] == '\n'))) {
                        pos += if (script[pos + 1] == '\r') 3 else 2;
                    } else {
                        break;
                    }
                }
                if (pos >= script.len or script[pos] == '\n' or script[pos] == ';') {
                    if (pos < script.len) pos += 1;
                    break;
                }

                // `{*}` argument expansion
                var expand = false;
                if (pos + 3 <= script.len and std.mem.eql(u8, script[pos..][0..3], "{*}")) {
                    if (pos + 3 < script.len and !isSpaceOrSep(script[pos + 3])) {
                        expand = true;
                        pos += 3;
                    }
                }

                const word = try self.parseAndSubstWord(script, &pos);
                if (expand) {
                    defer self.allocator.free(word);
                    var sub_items = try splitList(self.allocator, word);
                    defer sub_items.deinit(self.allocator);
                    for (sub_items.items) |si| {
                        try words.append(self.allocator, si);
                    }
                } else {
                    try words.append(self.allocator, word);
                }
            }

            if (words.items.len == 0) continue;

            var arg_slices: std.ArrayList([]const u8) = .empty;
            defer arg_slices.deinit(interp_alloc: { break :interp_alloc self.allocator; });
            for (words.items) |w| try arg_slices.append(self.allocator, w);

            const res = try self.invoke(arg_slices.items);

            self.allocator.free(last_res);
            last_res = res;

            if (self.return_code != .ok) {
                break;
            }
        }
        try self.setResult(last_res);
        return last_res;
    }

    fn isSpaceOrSep(c: u8) bool {
        return c == ' ' or c == '\t' or c == '\r' or c == '\n' or c == ';';
    }

    fn parseAndSubstWord(self: *Interp, script: []const u8, pos: *usize) EvalError![]u8 {
        if (script[pos.*] == '{') {
            pos.* += 1;
            const start = pos.*;
            var depth: usize = 1;
            while (pos.* < script.len and depth > 0) {
                const c = script[pos.*];
                if (c == '\\' and pos.* + 1 < script.len) {
                    pos.* += 2;
                    continue;
                }
                if (c == '{') depth += 1 else if (c == '}') depth -= 1;
                if (depth > 0) pos.* += 1;
            }
            const raw = script[start..pos.*];
            if (pos.* < script.len and script[pos.*] == '}') pos.* += 1;
            // In Tcl, `\<newline><ws>` inside braces still collapses to single space.
            return collapseBackslashNewlines(self.allocator, raw);
        }

        if (script[pos.*] == '"') {
            pos.* += 1;
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(self.allocator);
            while (pos.* < script.len and script[pos.*] != '"') {
                try self.substStep(script, pos, &out, true);
            }
            if (pos.* < script.len and script[pos.*] == '"') pos.* += 1;
            return out.toOwnedSlice(self.allocator);
        }

        // Bare word
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.allocator);
        while (pos.* < script.len) {
            const c = script[pos.*];
            if (c == ' ' or c == '\t' or c == '\r' or c == '\n' or c == ';') break;
            if (c == '\\' and pos.* + 1 < script.len and (script[pos.* + 1] == '\n' or (script[pos.* + 1] == '\r' and pos.* + 2 < script.len and script[pos.* + 2] == '\n'))) {
                break; // backslash-newline terminates bare word just like whitespace
            }
            try self.substStep(script, pos, &out, false);
        }
        return out.toOwnedSlice(self.allocator);
    }

    fn substStep(self: *Interp, src: []const u8, pos: *usize, out: *std.ArrayList(u8), in_quotes: bool) EvalError!void {
        const c = src[pos.*];
        if (c == '\\') {
            try decodeTclBackslash(self.allocator, src, pos, out);
            return;
        }
        if (c == '[') {
            pos.* += 1;
            const cmd_body = scanBracketed(src, pos);
            const res = try self.eval(cmd_body);
            defer self.allocator.free(res);
            try out.appendSlice(self.allocator, res);
            return;
        }
        if (c == '$') {
            if (try self.readVarSubst(src, pos, in_quotes)) |val| {
                try out.appendSlice(self.allocator, val);
                return;
            }
            try out.append(self.allocator, '$');
            return;
        }
        try out.append(self.allocator, c);
        pos.* += 1;
    }

    pub fn substString(self: *Interp, text: []const u8) EvalError![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.allocator);
        var pos: usize = 0;
        while (pos < text.len) {
            try self.substStep(text, &pos, &out, true);
        }
        return out.toOwnedSlice(self.allocator);
    }

    fn readVarSubst(self: *Interp, src: []const u8, pos: *usize, in_quotes: bool) EvalError!?[]const u8 {
        _ = in_quotes;
        pos.* += 1; // skip '$'
        if (pos.* >= src.len) return null;

        if (src[pos.*] == '{') {
            pos.* += 1;
            const start = pos.*;
            while (pos.* < src.len and src[pos.*] != '}') : (pos.* += 1) {}
            const vname = src[start..pos.*];
            if (pos.* < src.len and src[pos.*] == '}') pos.* += 1;
            return (try self.readVar(vname)) orelse return self.fail("can't read \"{s}\": no such variable", .{vname});
        }

        const start = pos.*;
        while (pos.* < src.len) {
            const ch = src[pos.*];
            if (std.ascii.isAlphanumeric(ch) or ch == '_') {
                pos.* += 1;
            } else if (ch == ':' and pos.* + 1 < src.len and src[pos.* + 1] == ':') {
                pos.* += 2;
            } else {
                break;
            }
        }
        if (pos.* == start) return null;
        const base = src[start..pos.*];

        if (pos.* < src.len and src[pos.*] == '(') {
            pos.* += 1;
            var key_buf: std.ArrayList(u8) = .empty;
            defer key_buf.deinit(self.allocator);
            var depth: usize = 1;
            while (pos.* < src.len and depth > 0) {
                if (src[pos.*] == ')' and depth == 1) {
                    pos.* += 1;
                    break;
                }
                if (src[pos.*] == '(') depth += 1 else if (src[pos.*] == ')') depth -= 1;
                try self.substStep(src, pos, &key_buf, true);
            }
            const full = try std.fmt.allocPrint(self.allocator, "{s}({s})", .{ base, key_buf.items });
            defer self.allocator.free(full);
            return (try self.readVar(full)) orelse return self.fail("can't read \"{s}\": no such variable", .{full});
        }

        return (try self.readVar(base)) orelse return self.fail("can't read \"{s}\": no such variable", .{base});
    }

    pub fn invoke(self: *Interp, args: []const []const u8) EvalError![]u8 {
        if (args.len == 0) return self.allocator.dupe(u8, "");
        self.steps += 1;
        if (self.steps > self.max_steps) return error.StepBudgetExceeded;
        if (self.frames.items.len > self.max_depth) return error.RecursionLimitExceeded;

        const cur_ns = self.frames.items[self.frames.items.len - 1].ns;
        const cmd_name = normalizeCmdName(args[0]);
        var entry_opt: ?*CommandEntry = null;
        if (!std.mem.eql(u8, cur_ns, "::") and std.mem.indexOf(u8, args[0], "::") == null) {
            var qbuf: [256]u8 = undefined;
            const ns_trim = std.mem.trimStart(u8, cur_ns, ":");
            if (std.fmt.bufPrint(&qbuf, "{s}::{s}", .{ ns_trim, cmd_name })) |qname| {
                entry_opt = self.commands.get(qname);
            } else |_| {}
        }
        const entry = entry_opt orelse self.commands.get(cmd_name) orelse {
            return self.fail("invalid command name \"{s}\"", .{args[0]});
        };
        switch (entry.*) {
            .native => |n| {
                const res = try n.func(self, n.ctx, args);
                try self.setResult(res);
                return res;
            },
            .proc => |*p| {
                return self.callProc(p, args);
            },
        }
    }

    fn callProc(self: *Interp, p: *const ProcDef, args: []const []const u8) EvalError![]u8 {
        const prev_ver_emu = self.compat.activeFlags().emulate_tcl8_version;
        const pushed_compat = p.compat_flags != null;
        if (p.compat_flags) |cf| {
            try self.compat.pushScope(self.allocator, cf);
            if (cf.emulate_tcl8_version != prev_ver_emu) {
                self.syncVersionGlobals() catch {};
            }
        }
        defer if (pushed_compat) {
            const cur_ver_emu = self.compat.activeFlags().emulate_tcl8_version;
            self.compat.popScope();
            if (cur_ver_emu != self.compat.activeFlags().emulate_tcl8_version) {
                self.syncVersionGlobals() catch {};
            }
        };

        try self.frames.append(self.allocator, .{ .ns = try self.allocator.dupe(u8, p.ns) });
        defer {
            var old = self.frames.pop().?;
            old.deinit(self.allocator);
        }

        const params = p.params.items;
        const provided = args[1..];
        const has_args = params.len > 0 and std.mem.eql(u8, params[params.len - 1].name, "args");
        const fixed_count = if (has_args) params.len - 1 else params.len;

        if (!has_args and provided.len > fixed_count) {
            return self.fail("wrong # args: should be \"{s} ...\"", .{args[0]});
        }

        for (params[0..fixed_count], 0..) |param, idx| {
            if (idx < provided.len) {
                try self.setVar(param.name, provided[idx]);
            } else if (param.default) |def| {
                try self.setVar(param.name, def);
            } else {
                return self.fail("wrong # args: no value given for parameter \"{s}\" to \"{s}\"", .{ param.name, args[0] });
            }
        }
        if (has_args) {
            const rest_slice = if (provided.len > fixed_count) provided[fixed_count..] else &.{};
            const list_str = try formatList(self.allocator, rest_slice);
            defer self.allocator.free(list_str);
            try self.setVar("args", list_str);
        }

        const res = self.eval(p.body) catch |err| switch (err) {
            error.ReturnSignal => {
                self.return_code = .ok;
                return self.allocator.dupe(u8, self.result);
            },
            else => return err,
        };
        if (self.return_code == .ret) {
            self.return_code = .ok;
        }
        return res;
    }

    // ---- List / Scanning Utilities ----

    pub fn splitListAlloc(self: *const Interp, s: []const u8) !std.ArrayList([]u8) {
        return splitList(self.allocator, s);
    }

    // ---- Register Tcl 9.1 Builtins + Tcl 8.x Compat Layer ----

    fn registerBuiltins(self: *Interp) !void {
        const BuiltinSpec = struct { name: []const u8, func: CmdFn };
        const builtins = [_]BuiltinSpec{
            .{ .name = "set", .func = cmdSet },
            .{ .name = "const", .func = cmdConst },
            .{ .name = "unset", .func = cmdUnset },
            .{ .name = "append", .func = cmdAppend },
            .{ .name = "incr", .func = cmdIncr },
            .{ .name = "proc", .func = cmdProc },
            .{ .name = "apply", .func = cmdApply },
            .{ .name = "tailcall", .func = cmdTailcall },
            .{ .name = "return", .func = cmdReturn },
            .{ .name = "global", .func = cmdGlobal },
            .{ .name = "upvar", .func = cmdUpvar },
            .{ .name = "uplevel", .func = cmdUplevel },
            .{ .name = "variable", .func = cmdVariable },
            .{ .name = "namespace", .func = cmdNamespace },
            .{ .name = "rename", .func = cmdRename },
            .{ .name = "if", .func = cmdIf },
            .{ .name = "while", .func = cmdWhile },
            .{ .name = "for", .func = cmdFor },
            .{ .name = "foreach", .func = cmdForeach },
            .{ .name = "lmap", .func = cmdLmap },
            .{ .name = "lfilter", .func = cmdLfilter },
            .{ .name = "switch", .func = cmdSwitch },
            .{ .name = "case", .func = cmdCase },
            .{ .name = "break", .func = cmdBreak },
            .{ .name = "continue", .func = cmdContinue },
            .{ .name = "catch", .func = cmdCatch },
            .{ .name = "try", .func = cmdTry },
            .{ .name = "throw", .func = cmdThrow },
            .{ .name = "error", .func = cmdError },
            .{ .name = "eval", .func = cmdEval },
            .{ .name = "source", .func = cmdSource },
            .{ .name = "expr", .func = cmdExpr },
            .{ .name = "subst", .func = cmdSubst },
            .{ .name = "list", .func = cmdList },
            .{ .name = "llength", .func = cmdLlength },
            .{ .name = "lindex", .func = cmdLindex },
            .{ .name = "lrange", .func = cmdLrange },
            .{ .name = "lappend", .func = cmdLappend },
            .{ .name = "linsert", .func = cmdLinsert },
            .{ .name = "lreplace", .func = cmdLreplace },
            .{ .name = "lsearch", .func = cmdLsearch },
            .{ .name = "lsort", .func = cmdLsort },
            .{ .name = "lreverse", .func = cmdLreverse },
            .{ .name = "lrepeat", .func = cmdLrepeat },
            .{ .name = "lassign", .func = cmdLassign },
            .{ .name = "lseq", .func = cmdLseq },
            .{ .name = "lpop", .func = cmdLpop },
            .{ .name = "lremove", .func = cmdLremove },
            .{ .name = "ledit", .func = cmdLedit },
            .{ .name = "join", .func = cmdJoin },
            .{ .name = "split", .func = cmdSplit },
            .{ .name = "concat", .func = cmdConcat },
            .{ .name = "string", .func = cmdString },
            .{ .name = "unicode", .func = cmdUnicode },
            .{ .name = "format", .func = cmdFormat },
            .{ .name = "scan", .func = cmdScan },
            .{ .name = "regexp", .func = cmdRegexp },
            .{ .name = "regsub", .func = cmdRegsub },
            .{ .name = "array", .func = cmdArray },
            .{ .name = "dict", .func = cmdDict },
            .{ .name = "info", .func = cmdInfo },
            .{ .name = "clock", .func = cmdClock },
            .{ .name = "tcl::timer", .func = cmdTclTimer },
            .{ .name = "timerate", .func = cmdTimerate },
            .{ .name = "file", .func = cmdFile },
            .{ .name = "readFile", .func = cmdReadFile },
            .{ .name = "writeFile", .func = cmdWriteFile },
            .{ .name = "package", .func = cmdPackage },
            .{ .name = "puts", .func = cmdPuts },
            .{ .name = "open", .func = cmdOpen },
            .{ .name = "close", .func = cmdClose },
            .{ .name = "gets", .func = cmdGets },
            .{ .name = "read", .func = cmdRead },
            .{ .name = "eof", .func = cmdEof },
            .{ .name = "flush", .func = cmdFlush },
            .{ .name = "fconfigure", .func = cmdFconfigure },
            .{ .name = "chan", .func = cmdChan },
            .{ .name = "encoding", .func = cmdEncoding },
            .{ .name = "trace", .func = cmdTrace },
            .{ .name = "time", .func = cmdTime },
            .{ .name = "pid", .func = cmdPid },
            .{ .name = "pwd", .func = cmdPwd },
            .{ .name = "cd", .func = cmdCd },
            .{ .name = "glob", .func = cmdGlob },
            .{ .name = "seek", .func = cmdSeek },
            .{ .name = "tell", .func = cmdTell },
            .{ .name = "binary", .func = cmdBinary },
            .{ .name = "after", .func = cmdAfter },
            .{ .name = "exec", .func = cmdExec },
            .{ .name = "socket", .func = cmdSocket },
            .{ .name = "fileevent", .func = cmdFileevent },
            .{ .name = "vwait", .func = cmdVwait },
            .{ .name = "tcl::compat", .func = cmdTclCompat },
        };
        for (builtins) |b| {
            try self.registerCommand(b.name, b.func, null);
        }
    }
};

// ---------------------------------------------------------------------------
// Parsing / String / List / Index Helpers
// ---------------------------------------------------------------------------

fn collapseBackslashNewlines(allocator: Allocator, s: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] == '\\' and i + 1 < s.len and (s[i + 1] == '\n' or (s[i + 1] == '\r' and i + 2 < s.len and s[i + 2] == '\n'))) {
            i += if (s[i + 1] == '\r') 3 else 2;
            while (i < s.len and (s[i] == ' ' or s[i] == '\t')) : (i += 1) {}
            try out.append(allocator, ' ');
        } else {
            try out.append(allocator, s[i]);
            i += 1;
        }
    }
    return out.toOwnedSlice(allocator);
}

fn scanBracketed(src: []const u8, pos: *usize) []const u8 {
    const start = pos.*;
    var depth: usize = 1;
    var in_quote = false;
    while (pos.* < src.len and depth > 0) {
        const c = src[pos.*];
        if (c == '\\' and pos.* + 1 < src.len) {
            pos.* += 2;
            continue;
        }
        if (c == '"') {
            in_quote = !in_quote;
        } else if (!in_quote) {
            if (c == '{') {
                pos.* += 1;
                var bd: usize = 1;
                while (pos.* < src.len and bd > 0) {
                    if (src[pos.*] == '\\' and pos.* + 1 < src.len) {
                        pos.* += 2;
                        continue;
                    }
                    if (src[pos.*] == '{') bd += 1 else if (src[pos.*] == '}') bd -= 1;
                    pos.* += 1;
                }
                continue;
            }
            if (c == '[') depth += 1 else if (c == ']') depth -= 1;
        }
        if (depth > 0) pos.* += 1;
    }
    const slice = src[start..pos.*];
    if (pos.* < src.len and src[pos.*] == ']') pos.* += 1;
    return slice;
}

fn decodeTclBackslash(allocator: Allocator, src: []const u8, pos: *usize, out: *std.ArrayList(u8)) !void {
    pos.* += 1; // skip '\'
    if (pos.* >= src.len) {
        try out.append(allocator, '\\');
        return;
    }
    const c = src[pos.*];
    switch (c) {
        'a' => {
            try out.append(allocator, 0x07);
            pos.* += 1;
        },
        'b' => {
            try out.append(allocator, 0x08);
            pos.* += 1;
        },
        'f' => {
            try out.append(allocator, 0x0c);
            pos.* += 1;
        },
        'n' => {
            try out.append(allocator, '\n');
            pos.* += 1;
        },
        'r' => {
            try out.append(allocator, '\r');
            pos.* += 1;
        },
        't' => {
            try out.append(allocator, '\t');
            pos.* += 1;
        },
        'v' => {
            try out.append(allocator, 0x0b);
            pos.* += 1;
        },
        '\n' => {
            pos.* += 1;
            while (pos.* < src.len and (src[pos.*] == ' ' or src[pos.*] == '\t')) : (pos.* += 1) {}
            try out.append(allocator, ' ');
        },
        '\r' => {
            pos.* += 1;
            if (pos.* < src.len and src[pos.*] == '\n') pos.* += 1;
            while (pos.* < src.len and (src[pos.*] == ' ' or src[pos.*] == '\t')) : (pos.* += 1) {}
            try out.append(allocator, ' ');
        },
        '0'...'7' => {
            var val: u8 = 0;
            var k: usize = 0;
            while (k < 3 and pos.* < src.len and src[pos.*] >= '0' and src[pos.*] <= '7') : (k += 1) {
                val = val *% 8 +% (src[pos.*] - '0');
                pos.* += 1;
            }
            try out.append(allocator, val);
        },
        'x' => {
            pos.* += 1;
            var val: u8 = 0;
            var k: usize = 0;
            while (k < 2 and pos.* < src.len and std.ascii.isHex(src[pos.*])) : (k += 1) {
                val = val * 16 + (std.fmt.charToDigit(src[pos.*], 16) catch 0);
                pos.* += 1;
            }
            if (k == 0) try out.append(allocator, 'x') else try out.append(allocator, val);
        },
        'u' => {
            pos.* += 1;
            var cp: u21 = 0;
            var k: usize = 0;
            while (k < 4 and pos.* < src.len and std.ascii.isHex(src[pos.*])) : (k += 1) {
                cp = cp * 16 + (std.fmt.charToDigit(src[pos.*], 16) catch 0);
                pos.* += 1;
            }
            if (k == 0) {
                try out.append(allocator, 'u');
            } else {
                var ubuf: [4]u8 = undefined;
                const ulen = std.unicode.utf8Encode(cp, &ubuf) catch 0;
                if (ulen > 0) try out.appendSlice(allocator, ubuf[0..ulen]);
            }
        },
        else => {
            try out.append(allocator, c);
            pos.* += 1;
        },
    }
}

pub fn splitList(allocator: Allocator, s: []const u8) !std.ArrayList([]u8) {
    var out: std.ArrayList([]u8) = .empty;
    errdefer {
        for (out.items) |it| allocator.free(it);
        out.deinit(allocator);
    }

    var i: usize = 0;
    while (i < s.len) {
        while (i < s.len and isTclSpace(s[i])) : (i += 1) {}
        if (i >= s.len) break;

        if (s[i] == '{') {
            i += 1;
            const start = i;
            var depth: usize = 1;
            while (i < s.len and depth > 0) {
                if (s[i] == '\\' and i + 1 < s.len) {
                    i += 2;
                    continue;
                }
                if (s[i] == '{') depth += 1 else if (s[i] == '}') depth -= 1;
                if (depth > 0) i += 1;
            }
            try out.append(allocator, try allocator.dupe(u8, s[start..i]));
            if (i < s.len and s[i] == '}') i += 1;
        } else if (s[i] == '"') {
            i += 1;
            var elem: std.ArrayList(u8) = .empty;
            errdefer elem.deinit(allocator);
            while (i < s.len and s[i] != '"') {
                if (s[i] == '\\') {
                    try decodeTclBackslash(allocator, s, &i, &elem);
                } else {
                    try elem.append(allocator, s[i]);
                    i += 1;
                }
            }
            if (i < s.len and s[i] == '"') i += 1;
            try out.append(allocator, try elem.toOwnedSlice(allocator));
        } else {
            var elem: std.ArrayList(u8) = .empty;
            errdefer elem.deinit(allocator);
            while (i < s.len and !isTclSpace(s[i])) {
                if (s[i] == '\\') {
                    try decodeTclBackslash(allocator, s, &i, &elem);
                } else {
                    try elem.append(allocator, s[i]);
                    i += 1;
                }
            }
            try out.append(allocator, try elem.toOwnedSlice(allocator));
        }
    }
    return out;
}

pub fn formatList(allocator: Allocator, items: []const []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (items, 0..) |item, idx| {
        if (idx > 0) try out.append(allocator, ' ');
        try appendListElem(&out, allocator, item);
    }
    return out.toOwnedSlice(allocator);
}

fn appendListElem(out: *std.ArrayList(u8), allocator: Allocator, elem: []const u8) !void {
    if (elem.len == 0) {
        try out.appendSlice(allocator, "{}");
        return;
    }
    var needs_braces = isTclSpace(elem[0]) or elem[0] == '"' or elem[0] == '{' or elem[0] == '#';
    var brace_bal: i32 = 0;
    for (elem) |c| {
        if (isTclSpace(c) or c == '\\' or c == '$' or c == ';' or c == '[' or c == ']' or c == '"') {
            needs_braces = true;
        }
        if (c == '{') brace_bal += 1 else if (c == '}') brace_bal -= 1;
        if (brace_bal < 0) needs_braces = true;
    }
    if (!needs_braces) {
        try out.appendSlice(allocator, elem);
        return;
    }
    if (brace_bal == 0 and elem[elem.len - 1] != '\\') {
        try out.append(allocator, '{');
        try out.appendSlice(allocator, elem);
        try out.append(allocator, '}');
        return;
    }
    for (elem) |c| {
        if (isTclSpace(c) or c == '\\' or c == '{' or c == '}' or c == '"' or c == '$' or c == ';' or c == '[') {
            try out.append(allocator, '\\');
        }
        try out.append(allocator, c);
    }
}

fn isTclSpace(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\n' or c == '\r' or c == 0x0b or c == 0x0c;
}

fn parseTclIndex(spec: []const u8, len: usize) ?isize {
    const s = std.mem.trim(u8, spec, " \t");
    if (std.mem.eql(u8, s, "end")) return @as(isize, @intCast(len)) - 1;
    if (std.mem.startsWith(u8, s, "end-")) {
        const off = std.fmt.parseInt(isize, s[4..], 10) catch return null;
        return @as(isize, @intCast(len)) - 1 - off;
    }
    if (std.mem.startsWith(u8, s, "end+")) {
        const off = std.fmt.parseInt(isize, s[4..], 10) catch return null;
        return @as(isize, @intCast(len)) - 1 + off;
    }
    if (std.mem.indexOfScalar(u8, s, '+')) |plus| {
        const a = std.fmt.parseInt(isize, s[0..plus], 10) catch return null;
        const b = std.fmt.parseInt(isize, s[plus + 1 ..], 10) catch return null;
        return a + b;
    }
    if (std.mem.indexOfScalar(u8, s[1..], '-')) |minus_off| {
        const minus = minus_off + 1;
        const a = std.fmt.parseInt(isize, s[0..minus], 10) catch return null;
        const b = std.fmt.parseInt(isize, s[minus + 1 ..], 10) catch return null;
        return a - b;
    }
    return std.fmt.parseInt(isize, s, 10) catch null;
}

fn freeStringList(allocator: Allocator, list: *std.ArrayList([]u8)) void {
    for (list.items) |it| allocator.free(it);
    list.deinit(allocator);
}

// ---------------------------------------------------------------------------
// Variable, Frame, and Namespace Builtins
// ---------------------------------------------------------------------------

fn cmdSet(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len == 2) {
        const v = (try interp.readVar(args[1])) orelse return interp.fail("can't read \"{s}\": no such variable", .{args[1]});
        return interp.allocator.dupe(u8, v);
    }
    if (args.len == 3) {
        try interp.setVar(args[1], args[2]);
        return interp.allocator.dupe(u8, args[2]);
    }
    return interp.fail("wrong # args: should be \"set varName ?newValue?\"", .{});
}

fn cmdConst(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 3) return interp.fail("wrong # args: should be \"const varName value\"", .{});
    const cur_idx = interp.frames.items.len - 1;
    if (Interp.parseArrayRef(args[1]) != null) {
        return interp.fail("can't create constant array element \"{s}\"", .{args[1]});
    }
    const loc = interp.resolveVarLocation(cur_idx, args[1]);
    const ns_alloc: ?[]u8 = if (loc.in_ns_missed) blk: {
        const fns = std.mem.trimStart(u8, interp.frames.items[cur_idx].ns, ":");
        break :blk try std.fmt.allocPrint(interp.allocator, "{s}::{s}", .{ fns, loc.key });
    } else null;
    defer if (ns_alloc) |s| interp.allocator.free(s);
    const eff_key = ns_alloc orelse loc.key;

    if (interp.frames.items[loc.frame_idx].vars.contains(eff_key)) {
        return interp.fail("can't define \"{s}\" as a constant: variable already exists", .{args[1]});
    }
    try interp.setVarInFrame(cur_idx, args[1], args[2]);
    const frame = &interp.frames.items[loc.frame_idx];
    if (!frame.consts.contains(eff_key)) {
        try frame.consts.put(interp.allocator, try interp.allocator.dupe(u8, eff_key), {});
    }
    return interp.allocator.dupe(u8, args[2]);
}

fn cmdUnset(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var nocomplain = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "-nocomplain")) {
            nocomplain = true;
        } else if (std.mem.eql(u8, args[i], "--")) {
            i += 1;
            break;
        } else {
            break;
        }
    }
    while (i < args.len) : (i += 1) {
        const removed = try interp.unsetVar(interp.frames.items.len - 1, args[i]);
        if (!removed and !nocomplain) {
            return interp.fail("can't unset \"{s}\": no such variable", .{args[i]});
        }
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdAppend(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"append varName ?value ...?\"", .{});
    const cur = interp.getVar(args[1]) orelse "";
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(interp.allocator);
    try buf.appendSlice(interp.allocator, cur);
    for (args[2..]) |part| try buf.appendSlice(interp.allocator, part);
    try interp.setVar(args[1], buf.items);
    return interp.allocator.dupe(u8, buf.items);
}

fn cmdIncr(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2 or args.len > 3) return interp.fail("wrong # args: should be \"incr varName ?increment?\"", .{});
    const leg_oct = interp.compat.activeFlags().legacy_octal;
    const delta: i64 = if (args.len == 3)
        (compat_mod.parseTclInt(args[2], leg_oct) orelse return interp.fail("expected integer but got \"{s}\"", .{args[2]}))
    else
        1;
    const cur_val: i64 = if (interp.getVar(args[1])) |s|
        (compat_mod.parseTclInt(s, leg_oct) orelse return interp.fail("expected integer but got \"{s}\"", .{s}))
    else
        0;
    const new_val = cur_val +% delta;
    const s = try std.fmt.allocPrint(interp.allocator, "{d}", .{new_val});
    errdefer interp.allocator.free(s);
    try interp.setVar(args[1], s);
    return s;
}

fn cmdProc(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 4) return interp.fail("wrong # args: should be \"proc name args body\"", .{});
    var plist = try splitList(interp.allocator, args[2]);
    defer freeStringList(interp.allocator, &plist);

    const cur_ns = interp.frames.items[interp.frames.items.len - 1].ns;
    const entry = try interp.allocator.create(CommandEntry);
    errdefer interp.allocator.destroy(entry);
    entry.* = .{ .proc = .{
        .body = try interp.allocator.dupe(u8, args[3]),
        .ns = try interp.allocator.dupe(u8, cur_ns),
        .compat_flags = if (interp.compat.scopes.items.len > 0 or interp.compat.mode != .auto)
            interp.compat.activeFlags()
        else
            null,
    } };
    errdefer entry.deinit(interp.allocator);

    for (plist.items) |raw_param| {
        var parts = try splitList(interp.allocator, raw_param);
        defer freeStringList(interp.allocator, &parts);
        if (parts.items.len == 0) continue;
        try entry.proc.params.append(interp.allocator, .{
            .name = try interp.allocator.dupe(u8, parts.items[0]),
            .default = if (parts.items.len >= 2) try interp.allocator.dupe(u8, parts.items[1]) else null,
        });
    }
    if (!std.mem.eql(u8, cur_ns, "::") and std.mem.indexOf(u8, args[1], "::") == null) {
        const qn = try std.fmt.allocPrint(interp.allocator, "{s}::{s}", .{ std.mem.trimStart(u8, cur_ns, ":"), args[1] });
        defer interp.allocator.free(qn);
        try interp.putCommandEntry(qn, entry);
    } else {
        try interp.putCommandEntry(args[1], entry);
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdApply(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"apply lambdaExpr ?arg ...?\"", .{});
    var lam = try splitList(interp.allocator, args[1]);
    defer freeStringList(interp.allocator, &lam);
    if (lam.items.len < 2 or lam.items.len > 3) {
        return interp.fail("can't interpret \"{s}\" as a lambda expression", .{args[1]});
    }
    const ns_spec = if (lam.items.len == 3) lam.items[2] else "::";
    const abs_ns = if (std.mem.startsWith(u8, ns_spec, "::"))
        try interp.allocator.dupe(u8, ns_spec)
    else
        try std.fmt.allocPrint(interp.allocator, "::{s}", .{ns_spec});

    var pdef = ProcDef{
        .body = try interp.allocator.dupe(u8, lam.items[1]),
        .ns = abs_ns,
    };
    defer pdef.deinit(interp.allocator);

    var plist = try splitList(interp.allocator, lam.items[0]);
    defer freeStringList(interp.allocator, &plist);
    for (plist.items) |raw_param| {
        var parts = try splitList(interp.allocator, raw_param);
        defer freeStringList(interp.allocator, &parts);
        if (parts.items.len == 0) continue;
        try pdef.params.append(interp.allocator, .{
            .name = try interp.allocator.dupe(u8, parts.items[0]),
            .default = if (parts.items.len >= 2) try interp.allocator.dupe(u8, parts.items[1]) else null,
        });
    }
    return interp.callProc(&pdef, args[1..]);
}

fn cmdTailcall(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"tailcall command ?arg ...?\"", .{});
    const res = try interp.invoke(args[1..]);
    defer interp.allocator.free(res);
    try interp.setResult(res);
    interp.return_code = .ret;
    return error.ReturnSignal;
}

fn cmdReturn(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var val: []const u8 = "";
    var code: ControlFlow = .ret;
    var err_code_opt: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len) {
        if (std.mem.eql(u8, args[i], "-code") and i + 1 < args.len) {
            const c = tryCodeNumber(args[i + 1]) orelse {
                return interp.fail("bad completion code \"{s}\": must be ok, error, return, break, or continue", .{args[i + 1]});
            };
            code = switch (c) {
                0, 2 => .ret,
                1 => .err,
                3 => .brk,
                4 => .cont,
                else => .ret,
            };
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-errorcode") and i + 1 < args.len) {
            err_code_opt = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, args[i], "-level") and i + 1 < args.len) {
            i += 2;
        } else {
            val = args[i];
            i += 1;
        }
    }
    if (err_code_opt) |ec| {
        try interp.setErrorCode(ec);
    }
    return switch (code) {
        .err => blk: {
            const msg = try interp.allocator.dupe(u8, val);
            interp.allocator.free(interp.error_info);
            interp.error_info = msg;
            try interp.setResult(val);
            interp.return_code = .err;
            break :blk error.TclError;
        },
        .brk => blk: {
            try interp.setResult(val);
            interp.return_code = .brk;
            break :blk error.BreakSignal;
        },
        .cont => blk: {
            try interp.setResult(val);
            interp.return_code = .cont;
            break :blk error.ContinueSignal;
        },
        else => blk: {
            try interp.setResult(val);
            interp.return_code = .ret;
            break :blk error.ReturnSignal;
        },
    };
}

fn linkVarIntoCurrentFrame(interp: *Interp, target_frame: usize, target_name: []const u8, local_name: []const u8) !void {
    const cur_idx = interp.frames.items.len - 1;
    if (cur_idx == target_frame and std.mem.eql(u8, target_name, local_name)) return;
    const loc = interp.resolveVarLocation(target_frame, target_name);
    const frame = &interp.frames.items[cur_idx];
    if (frame.vars.fetchRemove(local_name)) |old| {
        interp.allocator.free(old.key);
        var ov = old.value;
        ov.deinit(interp.allocator);
    }
    const kdup = try interp.allocator.dupe(u8, local_name);
    errdefer interp.allocator.free(kdup);
    const vdup = try interp.allocator.dupe(u8, loc.key);
    errdefer interp.allocator.free(vdup);
    try frame.vars.put(interp.allocator, kdup, .{ .link = .{
        .frame_idx = loc.frame_idx,
        .var_name = vdup,
    } });
}

fn cmdGlobal(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (interp.frames.items.len <= 1) return interp.allocator.dupe(u8, "");
    for (args[1..]) |vname| {
        try linkVarIntoCurrentFrame(interp, 0, vname, vname);
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdUpvar(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 3) return interp.fail("wrong # args: should be \"upvar ?level? otherVar localVar ...\"", .{});
    const cur = interp.frames.items.len - 1;
    var i: usize = 1;
    var target_frame: usize = if (cur > 0) cur - 1 else 0;
    if ((args.len - 1) % 2 == 1) {
        const lvl = args[1];
        i += 1;
        if (lvl.len > 0 and lvl[0] == '#') {
            const abs = std.fmt.parseUnsigned(usize, lvl[1..], 10) catch return interp.fail("bad level \"{s}\"", .{lvl});
            if (abs > cur) return interp.fail("bad level \"{s}\"", .{lvl});
            target_frame = abs;
        } else {
            const rel = std.fmt.parseUnsigned(usize, lvl, 10) catch return interp.fail("bad level \"{s}\"", .{lvl});
            if (rel > cur) return interp.fail("bad level \"{s}\"", .{lvl});
            target_frame = cur - rel;
        }
    }
    while (i + 1 < args.len) : (i += 2) {
        try linkVarIntoCurrentFrame(interp, target_frame, args[i], args[i + 1]);
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdUplevel(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"uplevel ?level? command ?arg ...?\"", .{});
    var i: usize = 1;
    const cur = interp.frames.items.len - 1;
    var levels_up: usize = if (cur > 0) 1 else 0;
    const maybe_lvl = args[1];
    if (maybe_lvl.len > 0 and (std.ascii.isDigit(maybe_lvl[0]) or maybe_lvl[0] == '#')) {
        if (maybe_lvl[0] == '#') {
            const abs = std.fmt.parseUnsigned(usize, maybe_lvl[1..], 10) catch cur;
            levels_up = cur - @min(abs, cur);
        } else {
            levels_up = @min(std.fmt.parseUnsigned(usize, maybe_lvl, 10) catch 1, cur);
        }
        i += 1;
    }
    const script = try joinSpace(interp.allocator, args[i..]);
    defer interp.allocator.free(script);

    // Temporarily pop `levels_up` frames while evaluating in the caller frame, then restore them.
    var saved: std.ArrayList(Frame) = .empty;
    defer saved.deinit(interp.allocator);
    for (0..levels_up) |_| {
        try saved.append(interp.allocator, interp.frames.pop().?);
    }
    defer {
        while (saved.items.len > 0) {
            interp.frames.append(interp.allocator, saved.pop().?) catch {};
        }
    }
    return interp.eval(script);
}

fn resolveNsAbs(allocator: Allocator, cur_ns: []const u8, spec: []const u8) ![]u8 {
    if (std.mem.startsWith(u8, spec, "::")) {
        return allocator.dupe(u8, if (spec.len == 2) "::" else std.mem.trimEnd(u8, spec, ":"));
    }
    if (std.mem.eql(u8, cur_ns, "::")) {
        return std.fmt.allocPrint(allocator, "::{s}", .{spec});
    }
    return std.fmt.allocPrint(allocator, "{s}::{s}", .{ cur_ns, spec });
}

fn cmdVariable(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    const ns_trim = std.mem.trimStart(u8, interp.frames.items[interp.frames.items.len - 1].ns, ":");
    var i: usize = 1;
    while (i < args.len) {
        const vname = args[i];
        const fq = if (std.mem.startsWith(u8, vname, "::") or ns_trim.len == 0)
            try interp.allocator.dupe(u8, std.mem.trimStart(u8, vname, ":"))
        else
            try std.fmt.allocPrint(interp.allocator, "{s}::{s}", .{ ns_trim, vname });
        defer interp.allocator.free(fq);
        if (i + 1 < args.len) {
            try interp.setGlobalVar(fq, args[i + 1]);
            i += 2;
        } else {
            if (interp.getVar(fq) == null and !interp.frames.items[0].vars.contains(fq)) {
                try interp.setGlobalVar(fq, "");
            }
            i += 1;
        }
        if (interp.frames.items.len > 1) {
            try linkVarIntoCurrentFrame(interp, 0, fq, vname);
        }
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdNamespace(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"namespace subcommand ?arg ...?\"", .{});
    const sub = args[1];
    if (std.mem.eql(u8, sub, "current")) {
        return interp.allocator.dupe(u8, interp.frames.items[interp.frames.items.len - 1].ns);
    } else if (std.mem.eql(u8, sub, "exists")) {
        if (args.len < 3) return interp.allocator.dupe(u8, "0");
        const abs = try resolveNsAbs(interp.allocator, interp.frames.items[interp.frames.items.len - 1].ns, args[2]);
        defer interp.allocator.free(abs);
        return interp.allocator.dupe(u8, if (interp.namespaces.contains(abs)) "1" else "0");
    } else if (std.mem.eql(u8, sub, "eval")) {
        if (args.len < 4) return interp.fail("wrong # args: should be \"namespace eval name arg ?arg ...?\"", .{});
        const frame_idx = interp.frames.items.len - 1;
        const abs_ns = try resolveNsAbs(interp.allocator, interp.frames.items[frame_idx].ns, args[2]);
        if (!interp.namespaces.contains(abs_ns)) {
            try interp.namespaces.put(interp.allocator, try interp.allocator.dupe(u8, abs_ns), {});
        }
        const script = try joinSpace(interp.allocator, args[3..]);
        defer interp.allocator.free(script);
        const prev_ns = interp.frames.items[frame_idx].ns;
        interp.frames.items[frame_idx].ns = abs_ns;
        defer {
            interp.allocator.free(interp.frames.items[frame_idx].ns);
            interp.frames.items[frame_idx].ns = prev_ns;
        }
        return interp.eval(script);
    } else if (std.mem.eql(u8, sub, "children")) {
        var list: std.ArrayList([]const u8) = .empty;
        defer list.deinit(interp.allocator);
        var nit = interp.namespaces.iterator();
        while (nit.next()) |e| {
            if (!std.mem.eql(u8, e.key_ptr.*, "::")) try list.append(interp.allocator, e.key_ptr.*);
        }
        return formatList(interp.allocator, list.items);
    } else if (std.mem.eql(u8, sub, "delete")) {
        for (args[2..]) |ns_name| {
            const abs = try resolveNsAbs(interp.allocator, interp.frames.items[interp.frames.items.len - 1].ns, ns_name);
            defer interp.allocator.free(abs);
            if (interp.namespaces.fetchRemove(abs)) |kv| interp.allocator.free(kv.key);
        }
        return interp.allocator.dupe(u8, "");
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdRename(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 3) return interp.fail("wrong # args: should be \"rename oldName newName\"", .{});
    const old_n = Interp.normalizeCmdName(args[1]);
    const kv = interp.commands.fetchRemove(old_n) orelse {
        return interp.fail("can't rename \"{s}\": command doesn't exist", .{args[1]});
    };
    interp.allocator.free(kv.key);
    if (args[2].len == 0) {
        kv.value.deinit(interp.allocator);
        interp.allocator.destroy(kv.value);
    } else {
        try interp.putCommandEntry(args[2], kv.value);
    }
    return interp.allocator.dupe(u8, "");
}

// ---------------------------------------------------------------------------
// Control Flow Builtins
// ---------------------------------------------------------------------------

fn cmdIf(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var i: usize = 1;
    while (i < args.len) {
        const cond_expr = args[i];
        i += 1;
        if (i < args.len and std.mem.eql(u8, args[i], "then")) i += 1;
        if (i >= args.len) return interp.fail("wrong # args: no script after \"if\" test", .{});
        const body = args[i];
        i += 1;

        if (try evalExprBool(interp, cond_expr)) {
            return interp.eval(body);
        }

        if (i >= args.len) break;
        if (std.mem.eql(u8, args[i], "elseif")) {
            i += 1;
            continue;
        }
        if (std.mem.eql(u8, args[i], "else")) {
            i += 1;
            if (i >= args.len) return interp.fail("wrong # args: no script after \"else\"", .{});
            return interp.eval(args[i]);
        }
        // Optional bare else body
        return interp.eval(args[i]);
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdWhile(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 3) return interp.fail("wrong # args: should be \"while test command\"", .{});
    while (try evalExprBool(interp, args[1])) {
        const res = interp.eval(args[2]) catch |err| switch (err) {
            error.BreakSignal => break,
            error.ContinueSignal => {
                interp.return_code = .ok;
                continue;
            },
            else => return err,
        };
        interp.allocator.free(res);
        if (interp.return_code == .brk) {
            interp.return_code = .ok;
            break;
        }
        if (interp.return_code == .cont) {
            interp.return_code = .ok;
            continue;
        }
        if (interp.return_code == .ret) break;
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdFor(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 5) return interp.fail("wrong # args: should be \"for start test next command\"", .{});
    const init_r = try interp.eval(args[1]);
    interp.allocator.free(init_r);
    while (try evalExprBool(interp, args[2])) {
        const r = interp.eval(args[4]) catch |err| switch (err) {
            error.BreakSignal => break,
            error.ContinueSignal => {
                interp.return_code = .ok;
                const nr = try interp.eval(args[3]);
                interp.allocator.free(nr);
                continue;
            },
            else => return err,
        };
        interp.allocator.free(r);
        if (interp.return_code == .brk) {
            interp.return_code = .ok;
            break;
        }
        if (interp.return_code == .cont) {
            interp.return_code = .ok;
        } else if (interp.return_code == .ret) {
            break;
        }
        const nr = try interp.eval(args[3]);
        interp.allocator.free(nr);
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdForeach(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    return foreachCollectImpl(interp, args, false);
}

fn foreachCollectImpl(interp: *Interp, args: []const []const u8, collect: bool) EvalError![]u8 {
    if (args.len < 4 or (args.len % 2) != 0) {
        return interp.fail("wrong # args: should be \"{s} varList list ?varList list ...? command\"", .{args[0]});
    }
    const pair_count = (args.len - 2) / 2;
    const body = args[args.len - 1];

    const PairState = struct {
        var_names: std.ArrayList([]u8),
        elems: std.ArrayList([]u8),
        pos: usize = 0,
    };
    var pairs = try interp.allocator.alloc(PairState, pair_count);
    var init_done: usize = 0;
    defer {
        for (pairs[0..init_done]) |*ps| {
            freeStringList(interp.allocator, &ps.var_names);
            freeStringList(interp.allocator, &ps.elems);
        }
        interp.allocator.free(pairs);
    }

    var any_remaining = false;
    for (0..pair_count) |pi| {
        var vn = try splitList(interp.allocator, args[1 + pi * 2]);
        errdefer freeStringList(interp.allocator, &vn);
        const el = try splitList(interp.allocator, args[2 + pi * 2]);
        if (el.items.len > 0 and vn.items.len > 0) any_remaining = true;
        pairs[pi] = .{ .var_names = vn, .elems = el };
        init_done += 1;
    }

    var results: std.ArrayList([]u8) = .empty;
    defer freeStringList(interp.allocator, &results);

    while (any_remaining) {
        any_remaining = false;
        for (pairs) |*ps| {
            for (ps.var_names.items) |vname| {
                const v = if (ps.pos < ps.elems.items.len) blk: {
                    const s = ps.elems.items[ps.pos];
                    ps.pos += 1;
                    break :blk s;
                } else "";
                try interp.setVar(vname, v);
            }
            if (ps.pos < ps.elems.items.len) any_remaining = true;
        }
        const r = interp.eval(body) catch |err| switch (err) {
            error.BreakSignal => break,
            error.ContinueSignal => {
                interp.return_code = .ok;
                continue;
            },
            else => return err,
        };
        if (interp.return_code == .brk) {
            interp.allocator.free(r);
            interp.return_code = .ok;
            break;
        }
        if (interp.return_code == .cont) {
            interp.allocator.free(r);
            interp.return_code = .ok;
            continue;
        }
        if (collect) {
            try results.append(interp.allocator, r);
        } else {
            interp.allocator.free(r);
        }
        if (interp.return_code == .ret) break;
    }
    if (!collect) return interp.allocator.dupe(u8, "");
    var views: std.ArrayList([]const u8) = .empty;
    defer views.deinit(interp.allocator);
    for (results.items) |it| try views.append(interp.allocator, it);
    return formatList(interp.allocator, views.items);
}

fn cmdLmap(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    return foreachCollectImpl(interp, args, true);
}

fn cmdLfilter(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 4 and args.len != 5) {
        return interp.fail("wrong # args: should be \"lfilter varName list ?-expr? script\"", .{});
    }
    const is_expr = args.len == 5 and std.mem.eql(u8, args[3], "-expr");
    if (args.len == 5 and !is_expr) {
        return interp.fail("wrong # args: should be \"lfilter varName list ?-expr? script\"", .{});
    }
    const vname = args[1];
    var elems = try splitList(interp.allocator, args[2]);
    defer freeStringList(interp.allocator, &elems);
    const body = args[args.len - 1];

    var kept: std.ArrayList([]const u8) = .empty;
    defer kept.deinit(interp.allocator);

    for (elems.items) |el| {
        try interp.setVar(vname, el);
        var keep = false;
        if (is_expr) {
            keep = try evalExprBool(interp, body);
        } else {
            const r = interp.eval(body) catch |err| switch (err) {
                error.BreakSignal => break,
                error.ContinueSignal => {
                    interp.return_code = .ok;
                    continue;
                },
                else => return err,
            };
            defer interp.allocator.free(r);
            if (interp.return_code == .brk) {
                interp.return_code = .ok;
                break;
            }
            if (interp.return_code == .cont) {
                interp.return_code = .ok;
                continue;
            }
            const ev = ExprVal{ .str = try interp.allocator.dupe(u8, r) };
            defer interp.allocator.free(ev.str);
            keep = ev.toBool(interp.compat.activeFlags().legacy_octal);
        }
        if (keep) try kept.append(interp.allocator, el);
    }
    return formatList(interp.allocator, kept.items);
}

fn cmdCase(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (!interp.compat.activeFlags().legacy_commands) {
        return interp.fail("invalid command name \"case\" (removed in Tcl 9; use \"switch\" or enable Tcl 8 compat)", .{});
    }
    if (args.len < 3) return interp.fail("wrong # args: should be \"case string ?in? patList body ... ?default body?\"", .{});
    const target = args[1];
    var i: usize = 2;
    if (std.mem.eql(u8, args[i], "in")) {
        i += 1;
    }
    if (i >= args.len) return interp.fail("wrong # args: should be \"case string ?in? patList body ...\"", .{});

    var kv_storage: std.ArrayList([]u8) = .empty;
    defer freeStringList(interp.allocator, &kv_storage);
    var flat_pairs: std.ArrayList([]const u8) = .empty;
    defer flat_pairs.deinit(interp.allocator);

    if (args.len - i == 1) {
        kv_storage = try splitList(interp.allocator, args[i]);
        for (kv_storage.items) |it| try flat_pairs.append(interp.allocator, it);
    } else {
        for (args[i..]) |it| try flat_pairs.append(interp.allocator, it);
    }

    var pi: usize = 0;
    while (pi + 1 < flat_pairs.items.len) : (pi += 2) {
        const pat_spec = flat_pairs.items[pi];
        const body = flat_pairs.items[pi + 1];
        const is_default = std.mem.eql(u8, pat_spec, "default") and (pi + 2 >= flat_pairs.items.len);
        if (is_default) return interp.eval(body);

        var pats = try splitList(interp.allocator, pat_spec);
        defer freeStringList(interp.allocator, &pats);
        for (pats.items) |p| {
            if (globMatchCase(p, target)) return interp.eval(body);
        }
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdSwitch(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var mode: enum { exact, glob, regexp } = .exact;
    var nocase = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "-exact")) {
            mode = .exact;
        } else if (std.mem.eql(u8, args[i], "-glob")) {
            mode = .glob;
        } else if (std.mem.eql(u8, args[i], "-regexp")) {
            mode = .regexp;
        } else if (std.mem.eql(u8, args[i], "-nocase")) {
            nocase = true;
        } else if (std.mem.eql(u8, args[i], "--")) {
            i += 1;
            break;
        } else {
            break;
        }
    }
    if (i + 1 >= args.len) return interp.fail("wrong # args: should be \"switch ?switches? string pattern body ...\"", .{});
    const target = args[i];
    i += 1;

    var kv_storage: std.ArrayList([]u8) = .empty;
    defer freeStringList(interp.allocator, &kv_storage);
    var flat_pairs: std.ArrayList([]const u8) = .empty;
    defer flat_pairs.deinit(interp.allocator);

    if (args.len - i == 1) {
        kv_storage = try splitList(interp.allocator, args[i]);
        for (kv_storage.items) |it| try flat_pairs.append(interp.allocator, it);
    } else {
        for (args[i..]) |it| try flat_pairs.append(interp.allocator, it);
    }

    var fallthrough = false;
    var pi: usize = 0;
    while (pi + 1 < flat_pairs.items.len) : (pi += 2) {
        const pat = flat_pairs.items[pi];
        const body = flat_pairs.items[pi + 1];
        const is_default = std.mem.eql(u8, pat, "default") and (pi + 2 >= flat_pairs.items.len);

        const matched = fallthrough or is_default or switch (mode) {
            .exact => if (nocase) std.ascii.eqlIgnoreCase(pat, target) else std.mem.eql(u8, pat, target),
            .glob => if (nocase) core.match.wildMatch(pat, target) else globMatchCase(pat, target),
            .regexp => regexFind(pat, target, nocase) != null,
        };
        if (matched) {
            if (std.mem.eql(u8, body, "-")) {
                fallthrough = true;
                continue;
            }
            return interp.eval(body);
        }
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdBreak(interp: *Interp, _: ?*anyopaque, _: []const []const u8) EvalError![]u8 {
    interp.return_code = .brk;
    return error.BreakSignal;
}

fn cmdContinue(interp: *Interp, _: ?*anyopaque, _: []const []const u8) EvalError![]u8 {
    interp.return_code = .cont;
    return error.ContinueSignal;
}

fn cmdCatch(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2 or args.len > 3) return interp.fail("wrong # args: should be \"catch script ?resultVarName?\"", .{});
    var code: u8 = 0;
    const saved_res = interp.eval(args[1]) catch |err| blk: {
        code = switch (err) {
            error.ReturnSignal => 2,
            error.BreakSignal => 3,
            error.ContinueSignal => 4,
            else => 1,
        };
        break :blk try interp.allocator.dupe(u8, interp.result);
    };
    defer interp.allocator.free(saved_res);
    interp.return_code = .ok;
    if (args.len == 3) {
        try interp.setVar(args[2], saved_res);
    }
    return std.fmt.allocPrint(interp.allocator, "{d}", .{code});
}

fn tryCodeNumber(code_str: []const u8) ?u8 {
    if (std.mem.eql(u8, code_str, "ok") or std.mem.eql(u8, code_str, "0")) return 0;
    if (std.mem.eql(u8, code_str, "error") or std.mem.eql(u8, code_str, "1")) return 1;
    if (std.mem.eql(u8, code_str, "return") or std.mem.eql(u8, code_str, "2")) return 2;
    if (std.mem.eql(u8, code_str, "break") or std.mem.eql(u8, code_str, "3")) return 3;
    if (std.mem.eql(u8, code_str, "continue") or std.mem.eql(u8, code_str, "4")) return 4;
    return null;
}

fn cmdTry(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"try body ?handler ...? ?finally script?\"", .{});
    const body = args[1];

    var i: usize = 2;
    var finally_script: ?[]const u8 = null;
    if (args.len >= 4 and std.mem.eql(u8, args[args.len - 2], "finally")) {
        finally_script = args[args.len - 1];
    }
    const handlers_end = if (finally_script != null) args.len - 2 else args.len;

    var code: u8 = 0;
    const res = interp.eval(body) catch |err| blk: {
        code = switch (err) {
            error.ReturnSignal => 2,
            error.BreakSignal => 3,
            error.ContinueSignal => 4,
            error.TclError => 1,
            else => {
                if (finally_script) |fs| {
                    const fr = interp.eval(fs) catch null;
                    if (fr) |s| interp.allocator.free(s);
                }
                return err;
            },
        };
        break :blk try interp.allocator.dupe(u8, interp.result);
    };
    interp.return_code = .ok;

    var matched = false;
    var out_res: []u8 = res;
    var out_err: ?EvalError = if (code == 1) error.TclError else if (code == 2) error.ReturnSignal else if (code == 3) error.BreakSignal else if (code == 4) error.ContinueSignal else null;

    while (i < handlers_end) {
        const kw = args[i];
        if (std.mem.eql(u8, kw, "on")) {
            if (i + 3 >= handlers_end) {
                interp.allocator.free(out_res);
                return interp.fail("wrong # args to try \"on\" handler", .{});
            }
            const want_code = tryCodeNumber(args[i + 1]) orelse {
                interp.allocator.free(out_res);
                return interp.fail("bad code \"{s}\" in try on handler", .{args[i + 1]});
            };
            const vlist = args[i + 2];
            const hscript = args[i + 3];
            i += 4;
            if (!matched and want_code == code) {
                matched = true;
                var vnames = try splitList(interp.allocator, vlist);
                defer freeStringList(interp.allocator, &vnames);
                if (vnames.items.len >= 1) try interp.setVar(vnames.items[0], out_res);
                interp.allocator.free(out_res);
                out_err = null;
                out_res = interp.eval(hscript) catch |herr| blk: {
                    out_err = herr;
                    break :blk try interp.allocator.dupe(u8, interp.result);
                };
            }
        } else if (std.mem.eql(u8, kw, "trap")) {
            if (i + 3 >= handlers_end) {
                interp.allocator.free(out_res);
                return interp.fail("wrong # args to try \"trap\" handler", .{});
            }
            const pat = args[i + 1];
            const vlist = args[i + 2];
            const hscript = args[i + 3];
            i += 4;
            if (!matched and code == 1 and (std.mem.eql(u8, pat, "*") or std.mem.eql(u8, pat, interp.error_code) or std.mem.startsWith(u8, interp.error_code, pat) or globMatchCase(pat, interp.error_code))) {
                matched = true;
                var vnames = try splitList(interp.allocator, vlist);
                defer freeStringList(interp.allocator, &vnames);
                if (vnames.items.len >= 1) try interp.setVar(vnames.items[0], out_res);
                interp.allocator.free(out_res);
                out_err = null;
                out_res = interp.eval(hscript) catch |herr| blk: {
                    out_err = herr;
                    break :blk try interp.allocator.dupe(u8, interp.result);
                };
            }
        } else {
            interp.allocator.free(out_res);
            return interp.fail("bad handler \"{s}\" in try", .{kw});
        }
    }

    if (finally_script) |fs| {
        const fr = interp.eval(fs) catch |ferr| {
            interp.allocator.free(out_res);
            return ferr;
        };
        interp.allocator.free(fr);
    }

    if (out_err) |e| {
        interp.allocator.free(out_res);
        return e;
    }
    return out_res;
}

fn cmdThrow(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 3) return interp.fail("wrong # args: should be \"throw type message\"", .{});
    try interp.setErrorCode(args[1]);
    return interp.fail("{s}", .{args[2]});
}

fn cmdError(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"error message ?info? ?code?\"", .{});
    if (args.len >= 4) try interp.setErrorCode(args[3]);
    return interp.fail("{s}", .{args[1]});
}

fn cmdEval(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"eval arg ?arg ...?\"", .{});
    const script = try joinSpace(interp.allocator, args[1..]);
    defer interp.allocator.free(script);
    return interp.eval(script);
}

fn cmdSubst(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"subst ?options? string\"", .{});
    return interp.substString(args[args.len - 1]);
}

fn cmdSource(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var profile_override: ?compat_mod.EncodingProfile = null;
    var compat_override: ?CompatMode = null;
    var idx: usize = 1;
    while (idx + 1 < args.len and std.mem.startsWith(u8, args[idx], "-")) {
        if (std.mem.eql(u8, args[idx], "-encoding")) {
            idx += 2;
        } else if (std.mem.eql(u8, args[idx], "-profile")) {
            profile_override = compat_mod.EncodingProfile.parse(args[idx + 1]) orelse {
                return interp.fail("bad encoding profile \"{s}\": must be strict, replace, or tcl8", .{args[idx + 1]});
            };
            idx += 2;
        } else if (std.mem.eql(u8, args[idx], "-compat")) {
            compat_override = compat_mod.parseCompatMode(args[idx + 1]) orelse {
                return interp.fail("bad compat mode \"{s}\": must be auto, tcl8, or tcl9_strict", .{args[idx + 1]});
            };
            idx += 2;
        } else {
            return interp.fail("bad option \"{s}\": must be -encoding, -profile, or -compat", .{args[idx]});
        }
    }
    if (idx != args.len - 1) return interp.fail("wrong # args: should be \"source ?-encoding encoding? ?-profile profile? ?-compat mode? fileName\"", .{});

    const raw_path = args[idx];
    const resolved_path = if (interp.compat.activeFlags().tilde_expand)
        try compat_mod.expandTildeAlloc(interp.allocator, raw_path)
    else
        try interp.allocator.dupe(u8, raw_path);
    defer interp.allocator.free(resolved_path);

    const raw_content = store_backend.readFileAlloc(interp.allocator, resolved_path, 16 * 1024 * 1024) catch |err| {
        return interp.fail("couldn't read file \"{s}\": {s}", .{ resolved_path, @errorName(err) });
    };
    defer interp.allocator.free(raw_content);

    var eff_mode: CompatMode = interp.compat.mode;
    var eff_profile: compat_mod.EncodingProfile = profile_override orelse interp.compat.defaultProfile();
    if (compat_override) |cm| {
        eff_mode = cm;
        if (profile_override == null) {
            eff_profile = if (cm == .tcl9_strict) .strict else .tcl8;
        }
        try interp.compat.recordDetection(interp.allocator, raw_path, cm, "explicit -compat");
    } else if (interp.compat.mode == .auto) {
        const det = compat_mod.detectScriptCompat(raw_content);
        eff_mode = det.mode;
        if (profile_override == null) {
            eff_profile = det.encoding_profile;
        }
        try interp.compat.recordDetection(interp.allocator, raw_path, det.mode, det.reason);
    } else {
        try interp.compat.recordDetection(interp.allocator, raw_path, eff_mode, "pinned mode");
    }

    const scope_flags = compat_mod.CompatFlags.forMode(eff_mode);
    try interp.compat.pushScope(interp.allocator, scope_flags);
    defer {
        interp.compat.popScope();
        interp.syncVersionGlobals() catch {};
    }
    try interp.syncVersionGlobals();

    const content = compat_mod.applyEncodingProfile(interp.allocator, raw_content, eff_profile) catch {
        return interp.fail("error reading \"{s}\": invalid UTF-8 sequence under -profile strict", .{resolved_path});
    };
    defer interp.allocator.free(content);

    const prev_script = interp.current_script;
    interp.current_script = try interp.allocator.dupe(u8, raw_path);
    defer {
        interp.allocator.free(interp.current_script);
        interp.current_script = prev_script;
    }
    return interp.eval(content) catch |err| switch (err) {
        error.ReturnSignal => {
            interp.return_code = .ok;
            return interp.allocator.dupe(u8, interp.result);
        },
        else => return err,
    };
}

// ---------------------------------------------------------------------------
// Expr Evaluator
// ---------------------------------------------------------------------------

const ExprVal = union(enum) {
    int: i64,
    float: f64,
    str: []u8,

    fn deinit(self: *ExprVal, allocator: Allocator) void {
        switch (self.*) {
            .str => |s| allocator.free(s),
            .int, .float => {},
        }
    }

    fn clone(self: *const ExprVal, allocator: Allocator) !ExprVal {
        return switch (self.*) {
            .int => |n| .{ .int = n },
            .float => |f| .{ .float = f },
            .str => |s| .{ .str = try allocator.dupe(u8, s) },
        };
    }

    fn toBool(self: *const ExprVal, legacy_octal: bool) bool {
        return switch (self.*) {
            .int => |n| n != 0,
            .float => |f| f != 0.0,
            .str => |s| {
                const t = std.mem.trim(u8, s, " \t\n\r");
                if (std.ascii.eqlIgnoreCase(t, "true") or std.ascii.eqlIgnoreCase(t, "yes") or std.ascii.eqlIgnoreCase(t, "on")) return true;
                if (std.ascii.eqlIgnoreCase(t, "false") or std.ascii.eqlIgnoreCase(t, "no") or std.ascii.eqlIgnoreCase(t, "off") or t.len == 0) return false;
                if (compat_mod.parseTclInt(t, legacy_octal)) |n| return n != 0;
                if (compat_mod.parseTclFloat(t)) |f| return f != 0.0;
                return true;
            },
        };
    }

    pub const NumVal = union(enum) { i: i64, f: f64 };

    fn asNum(self: *const ExprVal, legacy_octal: bool) ?NumVal {
        return switch (self.*) {
            .int => |n| .{ .i = n },
            .float => |f| .{ .f = f },
            .str => |s| {
                const t = std.mem.trim(u8, s, " \t\n\r");
                if (t.len == 0) return null;
                if (compat_mod.parseTclInt(t, legacy_octal)) |n| return .{ .i = n };
                if (compat_mod.parseTclFloat(t)) |f| return .{ .f = f };
                return null;
            },
        };
    }

    fn toStringAlloc(self: *const ExprVal, allocator: Allocator, legacy_precision: ?u8) ![]u8 {
        return switch (self.*) {
            .int => |n| std.fmt.allocPrint(allocator, "{d}", .{n}),
            .float => |f| blk: {
                if (legacy_precision) |prec| {
                    if (prec >= 1 and prec <= 16 and std.math.isFinite(f)) {
                        const scale = std.math.pow(f64, 10.0, @as(f64, @floatFromInt(prec)));
                        const rounded = @round(f * scale) / scale;
                        break :blk std.fmt.allocPrint(allocator, "{d}", .{rounded});
                    }
                }
                break :blk std.fmt.allocPrint(allocator, "{d}", .{f});
            },
            .str => |s| allocator.dupe(u8, s),
        };
    }
};

fn legacyFloatPrecision(interp: *const Interp) ?u8 {
    if (!interp.compat.activeFlags().legacy_commands) return null;
    const raw = interp.getVarInFrame(0, "tcl_precision") orelse return null;
    const p = std.fmt.parseInt(u8, std.mem.trim(u8, raw, " \t"), 10) catch return null;
    if (p == 0 or p > 17) return null;
    return p;
}

const ExprParser = struct {
    interp: *Interp,
    src: []const u8,
    pos: usize = 0,
    eval_enabled: bool = true,

    fn legacyOctal(self: *const ExprParser) bool {
        return self.interp.compat.activeFlags().legacy_octal;
    }

    fn valBool(self: *const ExprParser, v: *const ExprVal) bool {
        return v.toBool(self.legacyOctal());
    }

    fn valNum(self: *const ExprParser, v: *const ExprVal) ?ExprVal.NumVal {
        return v.asNum(self.legacyOctal());
    }

    fn valStr(self: *const ExprParser, v: *const ExprVal) ![]u8 {
        return v.toStringAlloc(self.interp.allocator, legacyFloatPrecision(self.interp));
    }

    fn skipWs(self: *ExprParser) void {
        while (self.pos < self.src.len) {
            const c = self.src[self.pos];
            if (isTclSpace(c)) {
                self.pos += 1;
            } else if (c == '\\' and self.pos + 1 < self.src.len and self.src[self.pos + 1] == '\n') {
                self.pos += 2;
            } else {
                break;
            }
        }
    }

    fn peek(self: *ExprParser, lit: []const u8) bool {
        self.skipWs();
        return std.mem.startsWith(u8, self.src[self.pos..], lit);
    }

    fn consume(self: *ExprParser, lit: []const u8) bool {
        if (!self.peek(lit)) return false;
        self.pos += lit.len;
        return true;
    }

    fn parseTernary(self: *ExprParser) EvalError!ExprVal {
        var cond = try self.parseOr();
        if (self.consume("?")) {
            const is_true = self.eval_enabled and self.valBool(&cond);
            cond.deinit(self.interp.allocator);
            const prev_en = self.eval_enabled;
            self.eval_enabled = prev_en and is_true;
            var tval = self.parseTernary() catch |e| {
                self.eval_enabled = prev_en;
                return e;
            };
            self.eval_enabled = prev_en;
            if (!self.consume(":")) {
                tval.deinit(self.interp.allocator);
                return self.interp.fail("syntax error in expression: missing ':'", .{});
            }
            self.eval_enabled = prev_en and !is_true;
            var fval = self.parseTernary() catch |e| {
                self.eval_enabled = prev_en;
                tval.deinit(self.interp.allocator);
                return e;
            };
            self.eval_enabled = prev_en;
            if (is_true) {
                fval.deinit(self.interp.allocator);
                return tval;
            }
            tval.deinit(self.interp.allocator);
            return fval;
        }
        return cond;
    }

    fn parseOr(self: *ExprParser) EvalError!ExprVal {
        var lhs = try self.parseAnd();
        while (self.consume("||")) {
            const lb = self.eval_enabled and self.valBool(&lhs);
            const prev_en = self.eval_enabled;
            if (lb) self.eval_enabled = false;
            var rhs = self.parseAnd() catch |e| {
                self.eval_enabled = prev_en;
                lhs.deinit(self.interp.allocator);
                return e;
            };
            self.eval_enabled = prev_en;
            const rb = if (lb) false else (self.eval_enabled and self.valBool(&rhs));
            lhs.deinit(self.interp.allocator);
            rhs.deinit(self.interp.allocator);
            lhs = .{ .int = if (lb or rb) 1 else 0 };
        }
        return lhs;
    }

    fn parseAnd(self: *ExprParser) EvalError!ExprVal {
        var lhs = try self.parseBitOr();
        while (self.consume("&&")) {
            const lb = self.eval_enabled and self.valBool(&lhs);
            const prev_en = self.eval_enabled;
            if (!lb) self.eval_enabled = false;
            var rhs = self.parseBitOr() catch |e| {
                self.eval_enabled = prev_en;
                lhs.deinit(self.interp.allocator);
                return e;
            };
            self.eval_enabled = prev_en;
            const rb = if (!lb) false else (self.eval_enabled and self.valBool(&rhs));
            lhs.deinit(self.interp.allocator);
            rhs.deinit(self.interp.allocator);
            lhs = .{ .int = if (lb and rb) 1 else 0 };
        }
        return lhs;
    }

    fn parseBitOr(self: *ExprParser) EvalError!ExprVal {
        var lhs = try self.parseBitXor();
        while (true) {
            self.skipWs();
            if (self.pos < self.src.len and self.src[self.pos] == '|' and (self.pos + 1 >= self.src.len or self.src[self.pos + 1] != '|')) {
                self.pos += 1;
                var rhs = try self.parseBitXor();
                defer rhs.deinit(self.interp.allocator);
                const ln = self.valNum(&lhs) orelse return self.interp.fail("expected integer operand for '|'", .{});
                const rn = self.valNum(&rhs) orelse return self.interp.fail("expected integer operand for '|'", .{});
                lhs.deinit(self.interp.allocator);
                lhs = .{ .int = @as(i64, switch (ln) {
                    .i => |v| v,
                    .f => |v| @intFromFloat(v),
                }) | @as(i64, switch (rn) {
                    .i => |v| v,
                    .f => |v| @intFromFloat(v),
                }) };
            } else break;
        }
        return lhs;
    }

    fn parseBitXor(self: *ExprParser) EvalError!ExprVal {
        var lhs = try self.parseBitAnd();
        while (self.consume("^")) {
            var rhs = try self.parseBitAnd();
            defer rhs.deinit(self.interp.allocator);
            const ln = self.valNum(&lhs) orelse return self.interp.fail("expected integer operand for '^'", .{});
            const rn = self.valNum(&rhs) orelse return self.interp.fail("expected integer operand for '^'", .{});
            lhs.deinit(self.interp.allocator);
            lhs = .{ .int = @as(i64, switch (ln) {
                .i => |v| v,
                .f => |v| @intFromFloat(v),
            }) ^ @as(i64, switch (rn) {
                .i => |v| v,
                .f => |v| @intFromFloat(v),
            }) };
        }
        return lhs;
    }

    fn parseBitAnd(self: *ExprParser) EvalError!ExprVal {
        var lhs = try self.parseEq();
        while (true) {
            self.skipWs();
            if (self.pos < self.src.len and self.src[self.pos] == '&' and (self.pos + 1 >= self.src.len or self.src[self.pos + 1] != '&')) {
                self.pos += 1;
                var rhs = try self.parseEq();
                defer rhs.deinit(self.interp.allocator);
                const ln = self.valNum(&lhs) orelse return self.interp.fail("expected integer operand for '&'", .{});
                const rn = self.valNum(&rhs) orelse return self.interp.fail("expected integer operand for '&'", .{});
                lhs.deinit(self.interp.allocator);
                lhs = .{ .int = @as(i64, switch (ln) {
                    .i => |v| v,
                    .f => |v| @intFromFloat(v),
                }) & @as(i64, switch (rn) {
                    .i => |v| v,
                    .f => |v| @intFromFloat(v),
                }) };
            } else break;
        }
        return lhs;
    }

    fn consumeWordOp(self: *ExprParser, op: []const u8) bool {
        self.skipWs();
        if (!std.mem.startsWith(u8, self.src[self.pos..], op)) return false;
        const end = self.pos + op.len;
        if (end < self.src.len and (std.ascii.isAlphanumeric(self.src[end]) or self.src[end] == '_')) return false;
        self.pos = end;
        return true;
    }

    fn parseEq(self: *ExprParser) EvalError!ExprVal {
        var lhs = try self.parseRel();
        while (true) {
            const Op = enum { eq, ne, seq, sne, in_list, not_in };
            const op: Op = if (self.consume("=="))
                .eq
            else if (self.consume("!="))
                .ne
            else if (self.consumeWordOp("eq"))
                .seq
            else if (self.consumeWordOp("ne"))
                .sne
            else if (self.consumeWordOp("in"))
                .in_list
            else if (self.consumeWordOp("ni"))
                .not_in
            else
                break;

            var rhs = try self.parseRel();
            defer rhs.deinit(self.interp.allocator);

            const res_bool: bool = switch (op) {
                .eq, .ne => blk: {
                    const equal = if (self.valNum(&lhs)) |ln| if (self.valNum(&rhs)) |rn| switch (ln) {
                        .i => |a| switch (rn) {
                            .i => |b| a == b,
                            .f => |b| @as(f64, @floatFromInt(a)) == b,
                        },
                        .f => |a| switch (rn) {
                            .i => |b| a == @as(f64, @floatFromInt(b)),
                            .f => |b| a == b,
                        },
                    } else false else false;
                    const eq_final = if (self.valNum(&lhs) != null and self.valNum(&rhs) != null) equal else strEq: {
                        const ls = try self.valStr(&lhs);
                        defer self.interp.allocator.free(ls);
                        const rs = try self.valStr(&rhs);
                        defer self.interp.allocator.free(rs);
                        break :strEq std.mem.eql(u8, ls, rs);
                    };
                    break :blk if (op == .eq) eq_final else !eq_final;
                },
                .seq, .sne => blk: {
                    const ls = try self.valStr(&lhs);
                    defer self.interp.allocator.free(ls);
                    const rs = try self.valStr(&rhs);
                    defer self.interp.allocator.free(rs);
                    const e = std.mem.eql(u8, ls, rs);
                    break :blk if (op == .seq) e else !e;
                },
                .in_list, .not_in => blk: {
                    const ls = try self.valStr(&lhs);
                    defer self.interp.allocator.free(ls);
                    const rs = try self.valStr(&rhs);
                    defer self.interp.allocator.free(rs);
                    var items = try splitList(self.interp.allocator, rs);
                    defer freeStringList(self.interp.allocator, &items);
                    var found = false;
                    for (items.items) |it| {
                        if (std.mem.eql(u8, it, ls)) {
                            found = true;
                            break;
                        }
                    }
                    break :blk if (op == .in_list) found else !found;
                },
            };
            lhs.deinit(self.interp.allocator);
            lhs = .{ .int = if (res_bool) 1 else 0 };
        }
        return lhs;
    }

    fn parseRel(self: *ExprParser) EvalError!ExprVal {
        var lhs = try self.parseShift();
        while (true) {
            const Op = enum { lt, le, gt, ge };
            self.skipWs();
            const op: Op = if (self.peek("<=") and !self.peek("<<")) blk: {
                self.pos += 2;
                break :blk .le;
            } else if (self.peek(">=") and !self.peek(">>")) blk: {
                self.pos += 2;
                break :blk .ge;
            } else if (self.peek("<") and !self.peek("<<")) blk: {
                self.pos += 1;
                break :blk .lt;
            } else if (self.peek(">") and !self.peek(">>")) blk: {
                self.pos += 1;
                break :blk .gt;
            } else break;

            var rhs = try self.parseShift();
            defer rhs.deinit(self.interp.allocator);
            const b = blk: {
                if (self.valNum(&lhs)) |ln| {
                    if (self.valNum(&rhs)) |rn| {
                        const ord: std.math.Order = switch (ln) {
                            .i => |a| switch (rn) {
                                .i => |b| std.math.order(a, b),
                                .f => |b| std.math.order(@as(f64, @floatFromInt(a)), b),
                            },
                            .f => |a| switch (rn) {
                                .i => |b| std.math.order(a, @as(f64, @floatFromInt(b))),
                                .f => |b| std.math.order(a, b),
                            },
                        };
                        break :blk switch (op) {
                            .lt => ord == .lt,
                            .le => ord != .gt,
                            .gt => ord == .gt,
                            .ge => ord != .lt,
                        };
                    }
                }
                const ls = try self.valStr(&lhs);
                defer self.interp.allocator.free(ls);
                const rs = try self.valStr(&rhs);
                defer self.interp.allocator.free(rs);
                const ord = std.mem.order(u8, ls, rs);
                break :blk switch (op) {
                    .lt => ord == .lt,
                    .le => ord != .gt,
                    .gt => ord == .gt,
                    .ge => ord != .lt,
                };
            };
            lhs.deinit(self.interp.allocator);
            lhs = .{ .int = if (b) 1 else 0 };
        }
        return lhs;
    }

    fn parseShift(self: *ExprParser) EvalError!ExprVal {
        var lhs = try self.parseAdd();
        while (true) {
            const left = self.consume("<<");
            const right = if (!left) self.consume(">>") else false;
            if (!left and !right) break;
            var rhs = try self.parseAdd();
            defer rhs.deinit(self.interp.allocator);
            const ln = self.valNum(&lhs) orelse return self.interp.fail("expected integer operand for shift", .{});
            const rn = self.valNum(&rhs) orelse return self.interp.fail("expected integer operand for shift", .{});
            const li: i64 = switch (ln) {
                .i => |v| v,
                .f => |v| @intFromFloat(v),
            };
            const ri: u6 = @intCast(@min(@max(switch (rn) {
                .i => |v| v,
                .f => |v| @as(i64, @intFromFloat(v)),
            }, 0), 63));
            lhs.deinit(self.interp.allocator);
            lhs = .{ .int = if (left) (li << ri) else (li >> ri) };
        }
        return lhs;
    }

    fn parseAdd(self: *ExprParser) EvalError!ExprVal {
        var lhs = try self.parseMul();
        while (true) {
            const is_add = self.consume("+");
            const is_sub = if (!is_add) self.consume("-") else false;
            if (!is_add and !is_sub) break;
            var rhs = try self.parseMul();
            defer rhs.deinit(self.interp.allocator);
            const ln = self.valNum(&lhs) orelse return self.interp.fail("non-numeric operand in expr", .{});
            const rn = self.valNum(&rhs) orelse return self.interp.fail("non-numeric operand in expr", .{});
            lhs.deinit(self.interp.allocator);
            if (ln == .f or rn == .f) {
                const lf: f64 = if (ln == .f) ln.f else @floatFromInt(ln.i);
                const rf: f64 = if (rn == .f) rn.f else @floatFromInt(rn.i);
                lhs = .{ .float = if (is_add) lf + rf else lf - rf };
            } else {
                lhs = .{ .int = if (is_add) (ln.i +% rn.i) else (ln.i -% rn.i) };
            }
        }
        return lhs;
    }

    fn parseMul(self: *ExprParser) EvalError!ExprVal {
        var lhs = try self.parsePower();
        while (true) {
            const is_mul = self.consume("*");
            const is_div = if (!is_mul) self.consume("/") else false;
            const is_mod = if (!is_mul and !is_div) self.consume("%") else false;
            if (!is_mul and !is_div and !is_mod) break;
            var rhs = try self.parsePower();
            defer rhs.deinit(self.interp.allocator);
            if (!self.eval_enabled) {
                lhs.deinit(self.interp.allocator);
                lhs = .{ .int = 0 };
                continue;
            }
            const ln = self.valNum(&lhs) orelse return self.interp.fail("non-numeric operand in expr", .{});
            const rn = self.valNum(&rhs) orelse return self.interp.fail("non-numeric operand in expr", .{});
            lhs.deinit(self.interp.allocator);
            if (is_mod) {
                const li: i64 = if (ln == .i) ln.i else @intFromFloat(ln.f);
                const ri: i64 = if (rn == .i) rn.i else @intFromFloat(rn.f);
                if (ri == 0) return self.interp.fail("divide by zero", .{});
                lhs = .{ .int = @mod(li, ri) };
            } else if (ln == .f or rn == .f) {
                const lf: f64 = if (ln == .f) ln.f else @floatFromInt(ln.i);
                const rf: f64 = if (rn == .f) rn.f else @floatFromInt(rn.i);
                if (is_div and rf == 0.0) return self.interp.fail("divide by zero", .{});
                lhs = .{ .float = if (is_mul) lf * rf else lf / rf };
            } else {
                if (is_div and rn.i == 0) return self.interp.fail("divide by zero", .{});
                lhs = .{ .int = if (is_mul) (ln.i *% rn.i) else @divFloor(ln.i, rn.i) };
            }
        }
        return lhs;
    }

    fn parsePower(self: *ExprParser) EvalError!ExprVal {
        var base = try self.parseUnary();
        if (self.consume("**")) {
            var exp = try self.parsePower();
            defer exp.deinit(self.interp.allocator);
            const bn = self.valNum(&base) orelse return self.interp.fail("non-numeric operand for **", .{});
            const en = self.valNum(&exp) orelse return self.interp.fail("non-numeric operand for **", .{});
            base.deinit(self.interp.allocator);
            const bf: f64 = if (bn == .f) bn.f else @floatFromInt(bn.i);
            const ef: f64 = if (en == .f) en.f else @floatFromInt(en.i);
            if (bn == .i and en == .i and en.i >= 0 and en.i <= 62) {
                return .{ .int = std.math.powi(i64, bn.i, en.i) catch @intFromFloat(std.math.pow(f64, bf, ef)) };
            }
            return .{ .float = std.math.pow(f64, bf, ef) };
        }
        return base;
    }

    fn parseUnary(self: *ExprParser) EvalError!ExprVal {
        if (self.consume("!")) {
            var v = try self.parseUnary();
            const b = !self.valBool(&v);
            v.deinit(self.interp.allocator);
            return .{ .int = if (b) 1 else 0 };
        }
        if (self.consume("~")) {
            var v = try self.parseUnary();
            defer v.deinit(self.interp.allocator);
            const n = self.valNum(&v) orelse return self.interp.fail("expected integer for '~'", .{});
            return .{ .int = ~@as(i64, if (n == .i) n.i else @intFromFloat(n.f)) };
        }
        if (self.consume("-")) {
            var v = try self.parseUnary();
            defer v.deinit(self.interp.allocator);
            const n = self.valNum(&v) orelse return self.interp.fail("non-numeric operand for unary '-'", .{});
            return switch (n) {
                .i => |x| .{ .int = -%x },
                .f => |x| .{ .float = -x },
            };
        }
        if (self.consume("+")) {
            return self.parseUnary();
        }
        return self.parsePrimary();
    }

    fn parsePrimary(self: *ExprParser) EvalError!ExprVal {
        self.skipWs();
        if (self.pos >= self.src.len) return self.interp.fail("empty subexpression", .{});

        if (self.consume("(")) {
            const v = try self.parseTernary();
            if (!self.consume(")")) return self.interp.fail("missing ')' in expression", .{});
            return v;
        }
        if (self.src[self.pos] == '[') {
            self.pos += 1;
            const body = scanBracketed(self.src, &self.pos);
            if (!self.eval_enabled) return .{ .int = 0 };
            const res = try self.interp.eval(body);
            return parseScalarAsExprVal(self.interp.allocator, res, self.legacyOctal());
        }
        if (self.src[self.pos] == '$') {
            if (!self.eval_enabled) {
                self.pos += 1;
                if (self.pos < self.src.len and self.src[self.pos] == '{') {
                    self.pos += 1;
                    while (self.pos < self.src.len and self.src[self.pos] != '}') : (self.pos += 1) {}
                    if (self.pos < self.src.len) self.pos += 1;
                } else {
                    while (self.pos < self.src.len and (std.ascii.isAlphanumeric(self.src[self.pos]) or self.src[self.pos] == '_' or self.src[self.pos] == ':')) : (self.pos += 1) {}
                    if (self.pos < self.src.len and self.src[self.pos] == '(') {
                        self.pos += 1;
                        var ad: usize = 1;
                        while (self.pos < self.src.len and ad > 0) : (self.pos += 1) {
                            if (self.src[self.pos] == '(') ad += 1 else if (self.src[self.pos] == ')') ad -= 1;
                        }
                    }
                }
                return .{ .int = 0 };
            }
            const val = (try self.interp.readVarSubst(self.src, &self.pos, false)) orelse return self.interp.fail("invalid '$' in expression", .{});
            return parseScalarAsExprVal(self.interp.allocator, try self.interp.allocator.dupe(u8, val), self.legacyOctal());
        }
        if (self.src[self.pos] == '"' or self.src[self.pos] == '{') {
            if (!self.eval_enabled) {
                if (self.src[self.pos] == '{') {
                    self.pos += 1;
                    var bd: usize = 1;
                    while (self.pos < self.src.len and bd > 0) : (self.pos += 1) {
                        if (self.src[self.pos] == '\\' and self.pos + 1 < self.src.len) {
                            self.pos += 1;
                        } else if (self.src[self.pos] == '{') {
                            bd += 1;
                        } else if (self.src[self.pos] == '}') {
                            bd -= 1;
                        }
                    }
                } else {
                    self.pos += 1;
                    while (self.pos < self.src.len and self.src[self.pos] != '"') : (self.pos += 1) {
                        if (self.src[self.pos] == '\\' and self.pos + 1 < self.src.len) self.pos += 1;
                    }
                    if (self.pos < self.src.len) self.pos += 1;
                }
                return .{ .int = 0 };
            }
            const word = try self.interp.parseAndSubstWord(self.src, &self.pos);
            return .{ .str = word };
        }

        // Number or function/bareword
        const start = self.pos;
        if (std.ascii.isDigit(self.src[self.pos]) or self.src[self.pos] == '.') {
            while (self.pos < self.src.len) {
                const c = self.src[self.pos];
                if (std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or ((c == '+' or c == '-') and self.pos > start and (self.src[self.pos - 1] == 'e' or self.src[self.pos - 1] == 'E'))) {
                    self.pos += 1;
                } else break;
            }
            const tok = self.src[start..self.pos];
            if (compat_mod.parseTclInt(tok, self.legacyOctal())) |n| return .{ .int = n };
            if (compat_mod.parseTclFloat(tok)) |f| return .{ .float = f };
            return .{ .str = try self.interp.allocator.dupe(u8, tok) };
        }

        while (self.pos < self.src.len and (std.ascii.isAlphanumeric(self.src[self.pos]) or self.src[self.pos] == '_')) {
            self.pos += 1;
        }
        if (self.pos == start) return self.interp.fail("unexpected token '{s}' in expression", .{self.src[self.pos..]});
        const ident = self.src[start..self.pos];

        if (self.consume("(")) {
            var fn_args: std.ArrayList(ExprVal) = .empty;
            defer {
                for (fn_args.items) |*a| a.deinit(self.interp.allocator);
                fn_args.deinit(self.interp.allocator);
            }
            if (!self.consume(")")) {
                while (true) {
                    try fn_args.append(self.interp.allocator, try self.parseTernary());
                    if (self.consume(",")) continue;
                    if (!self.consume(")")) return self.interp.fail("missing ')' after math func args", .{});
                    break;
                }
            }
            return evalMathFunc(self.interp, ident, fn_args.items);
        }

        if (std.ascii.eqlIgnoreCase(ident, "true") or std.ascii.eqlIgnoreCase(ident, "yes") or std.ascii.eqlIgnoreCase(ident, "on")) return .{ .int = 1 };
        if (std.ascii.eqlIgnoreCase(ident, "false") or std.ascii.eqlIgnoreCase(ident, "no") or std.ascii.eqlIgnoreCase(ident, "off")) return .{ .int = 0 };
        return .{ .str = try self.interp.allocator.dupe(u8, ident) };
    }
};

fn parseScalarAsExprVal(allocator: Allocator, owned: []u8, legacy_octal: bool) ExprVal {
    const t = std.mem.trim(u8, owned, " \t\r\n");
    if (t.len > 0) {
        if (compat_mod.parseTclInt(t, legacy_octal)) |n| {
            allocator.free(owned);
            return .{ .int = n };
        }
        if (compat_mod.parseTclFloat(t)) |f| {
            allocator.free(owned);
            return .{ .float = f };
        }
    }
    return .{ .str = owned };
}

fn evalMathFunc(interp: *Interp, name: []const u8, args: []const ExprVal) EvalError!ExprVal {
    const leg_oct = interp.compat.activeFlags().legacy_octal;
    if (std.mem.eql(u8, name, "rand")) {
        interp.prng_state ^= interp.prng_state << 13;
        interp.prng_state ^= interp.prng_state >> 7;
        interp.prng_state ^= interp.prng_state << 17;
        const unit = @as(f64, @floatFromInt(interp.prng_state >> 11)) / @as(f64, @floatFromInt(@as(u64, 1) << 53));
        return .{ .float = unit };
    }
    if (args.len < 1) return interp.fail("too few arguments to math function \"{s}\"", .{name});
    if (std.mem.eql(u8, name, "srand")) {
        const n = args[0].asNum(leg_oct) orelse return interp.fail("expected number", .{});
        interp.prng_state = @bitCast(if (n == .i) n.i else @as(i64, @intFromFloat(n.f)));
        if (interp.prng_state == 0) interp.prng_state = 1;
        return evalMathFunc(interp, "rand", &.{});
    }
    if (std.mem.eql(u8, name, "bool")) {
        return .{ .int = if (args[0].toBool(leg_oct)) 1 else 0 };
    }
    const n0 = args[0].asNum(leg_oct) orelse return interp.fail("expected numeric arg for {s}", .{name});
    const f0: f64 = if (n0 == .f) n0.f else @floatFromInt(n0.i);

    if (std.mem.eql(u8, name, "int") or std.mem.eql(u8, name, "wide") or std.mem.eql(u8, name, "entier")) {
        return .{ .int = if (n0 == .i) n0.i else @intFromFloat(n0.f) };
    } else if (std.mem.eql(u8, name, "double")) {
        return .{ .float = f0 };
    } else if (std.mem.eql(u8, name, "abs")) {
        return if (n0 == .i) .{ .int = if (n0.i < 0) -n0.i else n0.i } else .{ .float = @abs(f0) };
    } else if (std.mem.eql(u8, name, "floor")) {
        return .{ .float = @floor(f0) };
    } else if (std.mem.eql(u8, name, "ceil")) {
        return .{ .float = @ceil(f0) };
    } else if (std.mem.eql(u8, name, "trunc")) {
        return .{ .float = @trunc(f0) };
    } else if (std.mem.eql(u8, name, "round")) {
        return .{ .int = @intFromFloat(@round(f0)) };
    } else if (std.mem.eql(u8, name, "sqrt")) {
        return .{ .float = @sqrt(f0) };
    } else if (std.mem.eql(u8, name, "cbrt")) {
        return .{ .float = std.math.cbrt(f0) };
    } else if (std.mem.eql(u8, name, "isqrt")) {
        if (f0 < 0.0) return interp.fail("domain error: argument not in valid range", .{});
        return .{ .int = @intFromFloat(@floor(@sqrt(f0))) };
    } else if (std.mem.eql(u8, name, "sin")) {
        return .{ .float = @sin(f0) };
    } else if (std.mem.eql(u8, name, "cos")) {
        return .{ .float = @cos(f0) };
    } else if (std.mem.eql(u8, name, "tan")) {
        return .{ .float = @tan(f0) };
    } else if (std.mem.eql(u8, name, "asin")) {
        return .{ .float = std.math.asin(f0) };
    } else if (std.mem.eql(u8, name, "acos")) {
        return .{ .float = std.math.acos(f0) };
    } else if (std.mem.eql(u8, name, "atan")) {
        return .{ .float = std.math.atan(f0) };
    } else if (std.mem.eql(u8, name, "sinh")) {
        return .{ .float = std.math.sinh(f0) };
    } else if (std.mem.eql(u8, name, "cosh")) {
        return .{ .float = std.math.cosh(f0) };
    } else if (std.mem.eql(u8, name, "tanh")) {
        return .{ .float = std.math.tanh(f0) };
    } else if (std.mem.eql(u8, name, "exp")) {
        return .{ .float = @exp(f0) };
    } else if (std.mem.eql(u8, name, "log")) {
        return .{ .float = @log(f0) };
    } else if (std.mem.eql(u8, name, "log10")) {
        return .{ .float = @log10(f0) };
    } else if (std.mem.eql(u8, name, "log2")) {
        return .{ .float = @log2(f0) };
    } else if (std.mem.eql(u8, name, "isnan")) {
        return .{ .int = if (std.math.isNan(f0)) 1 else 0 };
    } else if (std.mem.eql(u8, name, "isinf")) {
        return .{ .int = if (std.math.isInf(f0)) 1 else 0 };
    } else if (std.mem.eql(u8, name, "isfinite")) {
        return .{ .int = if (std.math.isFinite(f0)) 1 else 0 };
    } else if (std.mem.eql(u8, name, "atan2") or std.mem.eql(u8, name, "pow") or std.mem.eql(u8, name, "hypot") or std.mem.eql(u8, name, "fmod")) {
        if (args.len < 2) return interp.fail("too few arguments to math function \"{s}\"", .{name});
        const n1 = args[1].asNum(leg_oct) orelse return interp.fail("expected numeric arg for {s}", .{name});
        const f1: f64 = if (n1 == .f) n1.f else @floatFromInt(n1.i);
        if (std.mem.eql(u8, name, "atan2")) return .{ .float = std.math.atan2(f0, f1) };
        if (std.mem.eql(u8, name, "pow")) return .{ .float = std.math.pow(f64, f0, f1) };
        if (std.mem.eql(u8, name, "hypot")) return .{ .float = std.math.hypot(f0, f1) };
        return .{ .float = @mod(f0, f1) };
    } else if (std.mem.eql(u8, name, "min") or std.mem.eql(u8, name, "max")) {
        const want_min = std.mem.eql(u8, name, "min");
        var best = args[0];
        var bf: f64 = f0;
        for (args[1..]) |arg| {
            const an = arg.asNum(leg_oct) orelse return interp.fail("expected numeric arg", .{});
            const af: f64 = if (an == .f) an.f else @floatFromInt(an.i);
            if ((want_min and af < bf) or (!want_min and af > bf)) {
                bf = af;
                best = arg;
            }
        }
        return best.clone(interp.allocator);
    }
    return interp.fail("unknown math function \"{s}\"", .{name});
}

fn evalExprBool(interp: *Interp, expr_text: []const u8) EvalError!bool {
    var parser = ExprParser{ .interp = interp, .src = expr_text };
    var v = try parser.parseTernary();
    defer v.deinit(interp.allocator);
    return parser.valBool(&v);
}

fn cmdExpr(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"expr arg ?arg ...?\"", .{});
    const combined = try joinSpace(interp.allocator, args[1..]);
    defer interp.allocator.free(combined);
    var parser = ExprParser{ .interp = interp, .src = combined };
    var v = try parser.parseTernary();
    defer v.deinit(interp.allocator);
    return parser.valStr(&v);
}

fn joinSpace(allocator: Allocator, slices: []const []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (slices, 0..) |s, idx| {
        if (idx > 0) try out.append(allocator, ' ');
        try out.appendSlice(allocator, s);
    }
    return out.toOwnedSlice(allocator);
}

// ---------------------------------------------------------------------------
// List Builtins
// ---------------------------------------------------------------------------

fn cmdList(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    return formatList(interp.allocator, args[1..]);
}

fn cmdLlength(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args: should be \"llength list\"", .{});
    var items = try splitList(interp.allocator, args[1]);
    defer freeStringList(interp.allocator, &items);
    return std.fmt.allocPrint(interp.allocator, "{d}", .{items.items.len});
}

fn cmdLindex(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"lindex list ?index ...?\"", .{});
    var cur = try interp.allocator.dupe(u8, args[1]);
    for (args[2..]) |idx_arg| {
        var items = try splitList(interp.allocator, cur);
        defer freeStringList(interp.allocator, &items);
        interp.allocator.free(cur);
        const idx = parseTclIndex(idx_arg, items.items.len) orelse return interp.fail("bad index \"{s}\"", .{idx_arg});
        if (idx < 0 or idx >= @as(isize, @intCast(items.items.len))) {
            return interp.allocator.dupe(u8, "");
        }
        cur = try interp.allocator.dupe(u8, items.items[@intCast(idx)]);
    }
    return cur;
}

fn cmdLrange(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 4) return interp.fail("wrong # args: should be \"lrange list first last\"", .{});
    var items = try splitList(interp.allocator, args[1]);
    defer freeStringList(interp.allocator, &items);
    const n: isize = @intCast(items.items.len);
    var first = parseTclIndex(args[2], items.items.len) orelse return interp.fail("bad index", .{});
    var last = parseTclIndex(args[3], items.items.len) orelse return interp.fail("bad index", .{});
    if (first < 0) first = 0;
    if (last >= n) last = n - 1;
    if (first > last or items.items.len == 0) return interp.allocator.dupe(u8, "");
    const f_u: usize = @intCast(first);
    const l_u: usize = @intCast(last);
    var view: std.ArrayList([]const u8) = .empty;
    defer view.deinit(interp.allocator);
    for (items.items[f_u .. l_u + 1]) |it| try view.append(interp.allocator, it);
    return formatList(interp.allocator, view.items);
}

fn cmdLappend(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"lappend varName ?value ...?\"", .{});
    var items = if (interp.getVar(args[1])) |cur| try splitList(interp.allocator, cur) else std.ArrayList([]u8).empty;
    defer freeStringList(interp.allocator, &items);
    for (args[2..]) |v| try items.append(interp.allocator, try interp.allocator.dupe(u8, v));
    var views: std.ArrayList([]const u8) = .empty;
    defer views.deinit(interp.allocator);
    for (items.items) |it| try views.append(interp.allocator, it);
    const res = try formatList(interp.allocator, views.items);
    errdefer interp.allocator.free(res);
    try interp.setVar(args[1], res);
    return res;
}

fn cmdLinsert(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 3) return interp.fail("wrong # args: should be \"linsert list index ?element ...?\"", .{});
    var items = try splitList(interp.allocator, args[1]);
    defer freeStringList(interp.allocator, &items);
    const raw_idx = parseTclIndex(args[2], items.items.len) orelse return interp.fail("bad index", .{});
    const idx: usize = if (raw_idx < 0) 0 else @min(@as(usize, @intCast(raw_idx)), items.items.len);
    for (args[3..], 0..) |el, k| {
        try items.insert(interp.allocator, idx + k, try interp.allocator.dupe(u8, el));
    }
    var views: std.ArrayList([]const u8) = .empty;
    defer views.deinit(interp.allocator);
    for (items.items) |it| try views.append(interp.allocator, it);
    return formatList(interp.allocator, views.items);
}

fn cmdLreplace(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 4) return interp.fail("wrong # args: should be \"lreplace list first last ?element ...?\"", .{});
    var items = try splitList(interp.allocator, args[1]);
    defer freeStringList(interp.allocator, &items);
    const n: isize = @intCast(items.items.len);
    var first = parseTclIndex(args[2], items.items.len) orelse 0;
    var last = parseTclIndex(args[3], items.items.len) orelse -1;
    if (first < 0) first = 0;
    if (last >= n) last = n - 1;
    var views: std.ArrayList([]const u8) = .empty;
    defer views.deinit(interp.allocator);
    const f_u: usize = @intCast(@min(first, n));
    for (items.items[0..f_u]) |it| try views.append(interp.allocator, it);
    for (args[4..]) |it| try views.append(interp.allocator, it);
    if (last >= first and last + 1 < n) {
        const after: usize = @intCast(last + 1);
        for (items.items[after..]) |it| try views.append(interp.allocator, it);
    }
    return formatList(interp.allocator, views.items);
}

fn globMatchCase(pat: []const u8, s: []const u8) bool {
    var pi: usize = 0;
    var si: usize = 0;
    var star_pi: ?usize = null;
    var star_si: usize = 0;
    while (si < s.len) {
        if (pi < pat.len and (pat[pi] == '?' or pat[pi] == s[si])) {
            pi += 1;
            si += 1;
        } else if (pi < pat.len and pat[pi] == '*') {
            star_pi = pi;
            star_si = si;
            pi += 1;
        } else if (star_pi) |sp| {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while (pi < pat.len and pat[pi] == '*') : (pi += 1) {}
    return pi == pat.len;
}

fn cmdLsearch(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 3) return interp.fail("wrong # args: should be \"lsearch ?options? list pattern\"", .{});
    var mode: enum { exact, glob } = .glob;
    var nocase = false;
    var all = false;
    var inline_res = false;
    for (args[1 .. args.len - 2]) |opt| {
        if (std.mem.eql(u8, opt, "-exact")) mode = .exact else if (std.mem.eql(u8, opt, "-glob")) mode = .glob else if (std.mem.eql(u8, opt, "-nocase")) nocase = true else if (std.mem.eql(u8, opt, "-all")) all = true else if (std.mem.eql(u8, opt, "-inline")) inline_res = true;
    }
    const list_str = args[args.len - 2];
    const pat = args[args.len - 1];
    var items = try splitList(interp.allocator, list_str);
    defer freeStringList(interp.allocator, &items);

    var matches_out: std.ArrayList([]u8) = .empty;
    defer freeStringList(interp.allocator, &matches_out);

    for (items.items, 0..) |it, idx| {
        const hit = switch (mode) {
            .exact => if (nocase) std.ascii.eqlIgnoreCase(it, pat) else std.mem.eql(u8, it, pat),
            .glob => if (nocase) core.match.wildMatch(pat, it) else globMatchCase(pat, it),
        };
        if (hit) {
            if (!all) {
                return if (inline_res) interp.allocator.dupe(u8, it) else std.fmt.allocPrint(interp.allocator, "{d}", .{idx});
            }
            const entry = if (inline_res) try interp.allocator.dupe(u8, it) else try std.fmt.allocPrint(interp.allocator, "{d}", .{idx});
            try matches_out.append(interp.allocator, entry);
        }
    }
    if (!all) return interp.allocator.dupe(u8, if (inline_res) "" else "-1");
    var views: std.ArrayList([]const u8) = .empty;
    defer views.deinit(interp.allocator);
    for (matches_out.items) |it| try views.append(interp.allocator, it);
    return formatList(interp.allocator, views.items);
}

fn cmdLsort(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"lsort ?options? list\"", .{});
    var integer_mode = false;
    var decreasing = false;
    var nocase = false;
    var unique = false;
    var stride: usize = 1;
    var index_opt: ?[]const u8 = null;

    var i: usize = 1;
    while (i + 1 < args.len) : (i += 1) {
        const opt = args[i];
        if (std.mem.eql(u8, opt, "-integer") or std.mem.eql(u8, opt, "-real")) {
            integer_mode = true;
        } else if (std.mem.eql(u8, opt, "-decreasing")) {
            decreasing = true;
        } else if (std.mem.eql(u8, opt, "-nocase")) {
            nocase = true;
        } else if (std.mem.eql(u8, opt, "-unique")) {
            unique = true;
        } else if (std.mem.eql(u8, opt, "-stride") and i + 2 < args.len) {
            i += 1;
            stride = std.fmt.parseUnsigned(usize, args[i], 10) catch return interp.fail("expected positive integer for -stride", .{});
            if (stride == 0) return interp.fail("stride length must be at least 1", .{});
        } else if (std.mem.eql(u8, opt, "-index") and i + 2 < args.len) {
            i += 1;
            index_opt = args[i];
        }
    }
    var items = try splitList(interp.allocator, args[args.len - 1]);
    defer freeStringList(interp.allocator, &items);
    if (stride > 1 and (items.items.len % stride) != 0) {
        return interp.fail("list size must be a multiple of the stride length", .{});
    }

    const KeyHelper = struct {
        fn extractKey(alloc: Allocator, elem: []const u8, idx_spec: ?[]const u8) ![]u8 {
            const spec = idx_spec orelse return alloc.dupe(u8, elem);
            var sub = try splitList(alloc, elem);
            defer freeStringList(alloc, &sub);
            const idx = parseTclIndex(spec, sub.items.len) orelse return alloc.dupe(u8, "");
            if (idx < 0 or idx >= @as(isize, @intCast(sub.items.len))) return alloc.dupe(u8, "");
            return alloc.dupe(u8, sub.items[@intCast(idx)]);
        }
        fn cmpRaw(int_m: bool, dec: bool, nc: bool, ka: []const u8, kb: []const u8) bool {
            const ord: std.math.Order = if (int_m)
                std.math.order(std.fmt.parseFloat(f64, ka) catch 0, std.fmt.parseFloat(f64, kb) catch 0)
            else if (nc)
                std.ascii.orderIgnoreCase(ka, kb)
            else
                std.mem.order(u8, ka, kb);
            return if (dec) ord == .gt else ord == .lt;
        }
    };

    if (stride == 1 and index_opt == null) {
        const Ctx = struct { int_m: bool, dec: bool, nc: bool };
        std.mem.sort([]u8, items.items, Ctx{ .int_m = integer_mode, .dec = decreasing, .nc = nocase }, struct {
            fn cmp(c: Ctx, a: []u8, b: []u8) bool {
                return KeyHelper.cmpRaw(c.int_m, c.dec, c.nc, a, b);
            }
        }.cmp);
    } else {
        const groups = items.items.len / stride;
        var stride_offset: usize = 0;
        if (stride > 1) {
            if (index_opt) |spec| {
                const raw_off = parseTclIndex(spec, stride) orelse return interp.fail("bad index \"{s}\"", .{spec});
                if (raw_off < 0 or raw_off >= @as(isize, @intCast(stride))) {
                    return interp.fail("index \"{s}\" out of range for stride {d}", .{ spec, stride });
                }
                stride_offset = @intCast(raw_off);
            }
        }
        const Group = struct { start: usize, key: []u8 };
        var grp_list = try interp.allocator.alloc(Group, groups);
        var gdone: usize = 0;
        defer {
            for (grp_list[0..gdone]) |g| interp.allocator.free(g.key);
            interp.allocator.free(grp_list);
        }
        for (0..groups) |gi| {
            const base = gi * stride;
            grp_list[gi] = .{
                .start = base,
                .key = if (stride > 1)
                    try interp.allocator.dupe(u8, items.items[base + stride_offset])
                else
                    try KeyHelper.extractKey(interp.allocator, items.items[base], index_opt),
            };
            gdone += 1;
        }
        const Ctx = struct { int_m: bool, dec: bool, nc: bool };
        std.mem.sort(Group, grp_list, Ctx{ .int_m = integer_mode, .dec = decreasing, .nc = nocase }, struct {
            fn cmp(c: Ctx, a: Group, b: Group) bool {
                return KeyHelper.cmpRaw(c.int_m, c.dec, c.nc, a.key, b.key);
            }
        }.cmp);
        var sorted_views: std.ArrayList([]const u8) = .empty;
        defer sorted_views.deinit(interp.allocator);
        for (grp_list, 0..) |g, gi| {
            if (unique and gi > 0) {
                const prev = grp_list[gi - 1].key;
                const eq = if (nocase) std.ascii.eqlIgnoreCase(prev, g.key) else std.mem.eql(u8, prev, g.key);
                if (eq) continue;
            }
            for (0..stride) |off| {
                try sorted_views.append(interp.allocator, items.items[g.start + off]);
            }
        }
        return formatList(interp.allocator, sorted_views.items);
    }

    var views: std.ArrayList([]const u8) = .empty;
    defer views.deinit(interp.allocator);
    for (items.items) |it| {
        if (unique and views.items.len > 0) {
            const prev = views.items[views.items.len - 1];
            const eq = if (nocase) std.ascii.eqlIgnoreCase(prev, it) else std.mem.eql(u8, prev, it);
            if (eq) continue;
        }
        try views.append(interp.allocator, it);
    }
    return formatList(interp.allocator, views.items);
}

fn cmdLreverse(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args: should be \"lreverse list\"", .{});
    var items = try splitList(interp.allocator, args[1]);
    defer freeStringList(interp.allocator, &items);
    var views: std.ArrayList([]const u8) = .empty;
    defer views.deinit(interp.allocator);
    var i = items.items.len;
    while (i > 0) {
        i -= 1;
        try views.append(interp.allocator, items.items[i]);
    }
    return formatList(interp.allocator, views.items);
}

fn cmdLrepeat(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"lrepeat count ?value ...?\"", .{});
    const count = std.fmt.parseUnsigned(usize, args[1], 10) catch return interp.fail("bad count", .{});
    var views: std.ArrayList([]const u8) = .empty;
    defer views.deinit(interp.allocator);
    for (0..count) |_| {
        for (args[2..]) |v| try views.append(interp.allocator, v);
    }
    return formatList(interp.allocator, views.items);
}

fn cmdLassign(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"lassign list ?varName ...?\"", .{});
    var items = try splitList(interp.allocator, args[1]);
    defer freeStringList(interp.allocator, &items);
    var idx: usize = 0;
    for (args[2..]) |vname| {
        const val = if (idx < items.items.len) blk: {
            const s = items.items[idx];
            idx += 1;
            break :blk s;
        } else "";
        try interp.setVar(vname, val);
    }
    if (idx >= items.items.len) return interp.allocator.dupe(u8, "");
    var rem: std.ArrayList([]const u8) = .empty;
    defer rem.deinit(interp.allocator);
    for (items.items[idx..]) |it| try rem.append(interp.allocator, it);
    return formatList(interp.allocator, rem.items);
}

const SeqNum = union(enum) { i: i64, f: f64 };

fn parseSeqNum(interp: *Interp, tok: []const u8) EvalError!SeqNum {
    // Tcl 9.1 TIP #746: literal numbers only (no expression evaluation, no legacy octal)
    if (compat_mod.parseTclInt(tok, false)) |iv| return .{ .i = iv };
    if (compat_mod.parseTclFloat(tok)) |fv| return .{ .f = fv };
    return interp.fail("expected numeric value in lseq but got \"{s}\"", .{tok});
}

fn cmdLseq(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"lseq start ?..|to end|count len? ?by step?\"", .{});
    const budget: usize = @intCast(@min(interp.max_steps, 1_000_000));
    var out: std.ArrayList([]u8) = .empty;
    defer freeStringList(interp.allocator, &out);

    var start: SeqNum = .{ .i = 0 };
    var end_opt: ?SeqNum = null;
    var count_opt: ?usize = null;
    var step_opt: ?SeqNum = null;

    if (args.len == 2) {
        const cnt_n = try parseSeqNum(interp, args[1]);
        const c: isize = if (cnt_n == .i) @intCast(cnt_n.i) else @intFromFloat(cnt_n.f);
        if (c <= 0) return interp.allocator.dupe(u8, "");
        count_opt = @intCast(c);
        start = .{ .i = 0 };
    } else if (args.len >= 4 and (std.mem.eql(u8, args[2], "..") or std.mem.eql(u8, args[2], "to"))) {
        start = try parseSeqNum(interp, args[1]);
        end_opt = try parseSeqNum(interp, args[3]);
        if (args.len == 6 and std.mem.eql(u8, args[4], "by")) {
            step_opt = try parseSeqNum(interp, args[5]);
        } else if (args.len != 4) {
            return interp.fail("wrong # args for lseq range", .{});
        }
    } else if (args.len >= 4 and std.mem.eql(u8, args[2], "count")) {
        start = try parseSeqNum(interp, args[1]);
        const cnt_n = try parseSeqNum(interp, args[3]);
        const c: isize = if (cnt_n == .i) @intCast(cnt_n.i) else @intFromFloat(cnt_n.f);
        count_opt = if (c > 0) @intCast(c) else 0;
        if (args.len == 6 and std.mem.eql(u8, args[4], "by")) {
            step_opt = try parseSeqNum(interp, args[5]);
        } else if (args.len != 4) {
            return interp.fail("wrong # args for lseq count", .{});
        }
    } else if (args.len == 3 or args.len == 4) {
        start = try parseSeqNum(interp, args[1]);
        end_opt = try parseSeqNum(interp, args[2]);
        if (args.len == 4) step_opt = try parseSeqNum(interp, args[3]);
    } else {
        return interp.fail("wrong # args for lseq", .{});
    }

    const use_float = (start == .f) or (end_opt != null and end_opt.? == .f) or (step_opt != null and step_opt.? == .f);
    if (count_opt) |cnt| {
        if (cnt > budget) return error.StepBudgetExceeded;
        if (use_float) {
            var cur: f64 = if (start == .f) start.f else @floatFromInt(start.i);
            const st: f64 = if (step_opt) |sn| (if (sn == .f) sn.f else @floatFromInt(sn.i)) else 1.0;
            for (0..cnt) |_| {
                try out.append(interp.allocator, try std.fmt.allocPrint(interp.allocator, "{d}", .{cur}));
                cur += st;
            }
        } else {
            var cur: i64 = start.i;
            const st: i64 = if (step_opt) |sn| sn.i else 1;
            for (0..cnt) |_| {
                try out.append(interp.allocator, try std.fmt.allocPrint(interp.allocator, "{d}", .{cur}));
                cur +%= st;
            }
        }
    } else if (end_opt) |end_val| {
        if (use_float) {
            var cur: f64 = if (start == .f) start.f else @floatFromInt(start.i);
            const end_f: f64 = if (end_val == .f) end_val.f else @floatFromInt(end_val.i);
            const st: f64 = if (step_opt) |sn| (if (sn == .f) sn.f else @floatFromInt(sn.i)) else (if (cur <= end_f) 1.0 else -1.0);
            if (st == 0.0) return interp.fail("step cannot be zero in lseq", .{});
            var steps_taken: usize = 0;
            while ((st > 0 and cur <= end_f + 1e-12) or (st < 0 and cur >= end_f - 1e-12)) : (steps_taken += 1) {
                if (steps_taken >= budget) return error.StepBudgetExceeded;
                try out.append(interp.allocator, try std.fmt.allocPrint(interp.allocator, "{d}", .{cur}));
                cur += st;
            }
        } else {
            var cur: i64 = start.i;
            const end_i: i64 = end_val.i;
            const st: i64 = if (step_opt) |sn| sn.i else (if (cur <= end_i) 1 else -1);
            if (st == 0) return interp.fail("step cannot be zero in lseq", .{});
            var steps_taken: usize = 0;
            while ((st > 0 and cur <= end_i) or (st < 0 and cur >= end_i)) : (steps_taken += 1) {
                if (steps_taken >= budget) return error.StepBudgetExceeded;
                try out.append(interp.allocator, try std.fmt.allocPrint(interp.allocator, "{d}", .{cur}));
                cur += st;
            }
        }
    }

    var views: std.ArrayList([]const u8) = .empty;
    defer views.deinit(interp.allocator);
    for (out.items) |it| try views.append(interp.allocator, it);
    return formatList(interp.allocator, views.items);
}

fn lpopPopFromList(alloc: Allocator, list_str: []const u8, indices: []const []const u8) !struct { popped: []u8, updated: []u8 } {
    var items = try splitList(alloc, list_str);
    defer freeStringList(alloc, &items);
    if (items.items.len == 0) {
        return .{ .popped = try alloc.dupe(u8, ""), .updated = try alloc.dupe(u8, "") };
    }
    const idx_spec = if (indices.len > 0) indices[0] else "end";
    const raw_idx = parseTclIndex(idx_spec, items.items.len) orelse return error.TclError;
    if (raw_idx < 0 or raw_idx >= @as(isize, @intCast(items.items.len))) {
        var views: std.ArrayList([]const u8) = .empty;
        defer views.deinit(alloc);
        for (items.items) |it| try views.append(alloc, it);
        return .{ .popped = try alloc.dupe(u8, ""), .updated = try formatList(alloc, views.items) };
    }
    const u: usize = @intCast(raw_idx);
    var popped: []u8 = undefined;
    if (indices.len <= 1) {
        popped = items.orderedRemove(u);
    } else {
        const sub = try lpopPopFromList(alloc, items.items[u], indices[1..]);
        popped = sub.popped;
        alloc.free(items.items[u]);
        items.items[u] = sub.updated;
    }
    var views: std.ArrayList([]const u8) = .empty;
    defer views.deinit(alloc);
    for (items.items) |it| try views.append(alloc, it);
    const updated = formatList(alloc, views.items) catch |err| {
        alloc.free(popped);
        return err;
    };
    return .{ .popped = popped, .updated = updated };
}

fn cmdLpop(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"lpop listVar ?index ...?\"", .{});
    const cur = interp.getVar(args[1]) orelse return interp.fail("can't read \"{s}\": no such variable", .{args[1]});
    const res = lpopPopFromList(interp.allocator, cur, args[2..]) catch |err| switch (err) {
        error.TclError => return interp.fail("bad index in lpop", .{}),
        else => return error.OutOfMemory,
    };
    errdefer interp.allocator.free(res.popped);
    defer interp.allocator.free(res.updated);
    try interp.setVar(args[1], res.updated);
    return res.popped;
}

fn cmdLremove(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"lremove list ?index ...?\"", .{});
    var items = try splitList(interp.allocator, args[1]);
    defer freeStringList(interp.allocator, &items);
    if (args.len == 2 or items.items.len == 0) {
        var views: std.ArrayList([]const u8) = .empty;
        defer views.deinit(interp.allocator);
        for (items.items) |it| try views.append(interp.allocator, it);
        return formatList(interp.allocator, views.items);
    }

    const skip = try interp.allocator.alloc(bool, items.items.len);
    defer interp.allocator.free(skip);
    @memset(skip, false);
    for (args[2..]) |spec| {
        const idx = parseTclIndex(spec, items.items.len) orelse return interp.fail("bad index \"{s}\"", .{spec});
        if (idx >= 0 and idx < @as(isize, @intCast(items.items.len))) {
            skip[@intCast(idx)] = true;
        }
    }
    var views: std.ArrayList([]const u8) = .empty;
    defer views.deinit(interp.allocator);
    for (items.items, 0..) |it, idx| {
        if (!skip[idx]) try views.append(interp.allocator, it);
    }
    return formatList(interp.allocator, views.items);
}

fn cmdLedit(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 4) return interp.fail("wrong # args: should be \"ledit listVar first last ?element ...?\"", .{});
    const cur = interp.getVar(args[1]) orelse return interp.fail("can't read \"{s}\": no such variable", .{args[1]});
    var rep_args: std.ArrayList([]const u8) = .empty;
    defer rep_args.deinit(interp.allocator);
    try rep_args.append(interp.allocator, "lreplace");
    try rep_args.append(interp.allocator, cur);
    for (args[2..]) |a| try rep_args.append(interp.allocator, a);
    const updated = try cmdLreplace(interp, null, rep_args.items);
    errdefer interp.allocator.free(updated);
    try interp.setVar(args[1], updated);
    return updated;
}

fn cmdJoin(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2 or args.len > 3) return interp.fail("wrong # args: should be \"join list ?joinString?\"", .{});
    const sep = if (args.len == 3) args[2] else " ";
    var items = try splitList(interp.allocator, args[1]);
    defer freeStringList(interp.allocator, &items);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(interp.allocator);
    for (items.items, 0..) |it, idx| {
        if (idx > 0) try out.appendSlice(interp.allocator, sep);
        try out.appendSlice(interp.allocator, it);
    }
    return out.toOwnedSlice(interp.allocator);
}

fn cmdSplit(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2 or args.len > 3) return interp.fail("wrong # args: should be \"split string ?splitChars?\"", .{});
    const s = args[1];
    const chars = if (args.len == 3) args[2] else " \t\r\n";

    var views: std.ArrayList([]const u8) = .empty;
    defer views.deinit(interp.allocator);
    if (chars.len == 0) {
        for (0..s.len) |i| try views.append(interp.allocator, s[i .. i + 1]);
        return formatList(interp.allocator, views.items);
    }
    var it = std.mem.splitAny(u8, s, chars);
    while (it.next()) |part| try views.append(interp.allocator, part);
    return formatList(interp.allocator, views.items);
}

fn cmdConcat(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(interp.allocator);
    for (args[1..]) |arg| {
        const trimmed = std.mem.trim(u8, arg, " \t\r\n");
        if (trimmed.len == 0) continue;
        if (out.items.len > 0) try out.append(interp.allocator, ' ');
        try out.appendSlice(interp.allocator, trimmed);
    }
    return out.toOwnedSlice(interp.allocator);
}

// ---------------------------------------------------------------------------
// String / Format / Scan / Regexp Builtins
// ---------------------------------------------------------------------------

fn utf8CodepointCount(s: []const u8) usize {
    if (!compat_mod.isValidStrictUtf8(s)) return s.len;
    var count: usize = 0;
    var it = std.unicode.Utf8View.initUnchecked(s).iterator();
    while (it.nextCodepointSlice() != null) count += 1;
    return count;
}

fn utf8ByteOffsetOfIndex(s: []const u8, char_idx: usize) usize {
    if (!compat_mod.isValidStrictUtf8(s)) return @min(char_idx, s.len);
    var i: usize = 0;
    var byte_pos: usize = 0;
    var it = std.unicode.Utf8View.initUnchecked(s).iterator();
    while (i < char_idx) : (i += 1) {
        const sl = it.nextCodepointSlice() orelse break;
        byte_pos += sl.len;
    }
    return byte_pos;
}

fn utf8ByteRangeForChar(s: []const u8, char_idx: usize) ?struct { start: usize, end: usize } {
    if (!compat_mod.isValidStrictUtf8(s)) {
        if (char_idx >= s.len) return null;
        return .{ .start = char_idx, .end = char_idx + 1 };
    }
    var i: usize = 0;
    var byte_pos: usize = 0;
    var it = std.unicode.Utf8View.initUnchecked(s).iterator();
    while (it.nextCodepointSlice()) |sl| {
        if (i == char_idx) return .{ .start = byte_pos, .end = byte_pos + sl.len };
        byte_pos += sl.len;
        i += 1;
    }
    return null;
}

fn utf8ReverseAlloc(allocator: Allocator, s: []const u8) ![]u8 {
    if (!compat_mod.isValidStrictUtf8(s)) {
        const out = try allocator.dupe(u8, s);
        std.mem.reverse(u8, out);
        return out;
    }
    var slices: std.ArrayList([]const u8) = .empty;
    defer slices.deinit(allocator);
    var it = std.unicode.Utf8View.initUnchecked(s).iterator();
    while (it.nextCodepointSlice()) |sl| try slices.append(allocator, sl);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var idx = slices.items.len;
    while (idx > 0) {
        idx -= 1;
        try out.appendSlice(allocator, slices.items[idx]);
    }
    return out.toOwnedSlice(allocator);
}

fn cmdString(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"string subcommand ?arg ...?\"", .{});
    const sub = args[1];

    if (std.mem.eql(u8, sub, "length")) {
        if (args.len != 3) return interp.fail("wrong # args", .{});
        return std.fmt.allocPrint(interp.allocator, "{d}", .{utf8CodepointCount(args[2])});
    } else if (std.mem.eql(u8, sub, "bytelength")) {
        if (!interp.compat.activeFlags().legacy_commands) {
            return interp.fail("unknown or bad subcommand \"bytelength\": removed in Tcl 9", .{});
        }
        if (args.len != 3) return interp.fail("wrong # args", .{});
        return std.fmt.allocPrint(interp.allocator, "{d}", .{args[2].len});
    } else if (std.mem.eql(u8, sub, "cat")) {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(interp.allocator);
        for (args[2..]) |s| try out.appendSlice(interp.allocator, s);
        return out.toOwnedSlice(interp.allocator);
    } else if (std.mem.eql(u8, sub, "insert")) {
        if (args.len != 5) return interp.fail("wrong # args: should be \"string insert string index insertString\"", .{});
        const s = args[2];
        const clen = utf8CodepointCount(s);
        const raw_idx = parseTclIndex(args[3], clen) orelse return interp.fail("bad index \"{s}\"", .{args[3]});
        const cpos: usize = if (raw_idx < 0) 0 else @min(@as(usize, @intCast(raw_idx)), clen);
        const pos = utf8ByteOffsetOfIndex(s, cpos);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(interp.allocator);
        try out.appendSlice(interp.allocator, s[0..pos]);
        try out.appendSlice(interp.allocator, args[4]);
        try out.appendSlice(interp.allocator, s[pos..]);
        return out.toOwnedSlice(interp.allocator);
    } else if (std.mem.eql(u8, sub, "tolower") or std.mem.eql(u8, sub, "toupper") or std.mem.eql(u8, sub, "totitle")) {
        if (args.len < 3) return interp.fail("wrong # args", .{});
        const out = try interp.allocator.dupe(u8, args[2]);
        for (out, 0..) |*c, i| {
            c.* = if (std.mem.eql(u8, sub, "tolower"))
                std.ascii.toLower(c.*)
            else if (std.mem.eql(u8, sub, "toupper"))
                std.ascii.toUpper(c.*)
            else if (i == 0)
                std.ascii.toUpper(c.*)
            else
                std.ascii.toLower(c.*);
        }
        return out;
    } else if (std.mem.eql(u8, sub, "trim") or std.mem.eql(u8, sub, "trimleft") or std.mem.eql(u8, sub, "trimright")) {
        if (args.len < 3 or args.len > 4) return interp.fail("wrong # args", .{});
        const chars = if (args.len == 4) args[3] else " \t\r\n\x0b\x0c";
        const res = if (std.mem.eql(u8, sub, "trim"))
            std.mem.trim(u8, args[2], chars)
        else if (std.mem.eql(u8, sub, "trimleft"))
            std.mem.trimStart(u8, args[2], chars)
        else
            std.mem.trimEnd(u8, args[2], chars);
        return interp.allocator.dupe(u8, res);
    } else if (std.mem.eql(u8, sub, "index")) {
        if (args.len != 4) return interp.fail("wrong # args", .{});
        const clen = utf8CodepointCount(args[2]);
        const idx = parseTclIndex(args[3], clen) orelse return interp.fail("bad index", .{});
        if (idx < 0 or idx >= @as(isize, @intCast(clen))) return interp.allocator.dupe(u8, "");
        const br = utf8ByteRangeForChar(args[2], @intCast(idx)) orelse return interp.allocator.dupe(u8, "");
        return interp.allocator.dupe(u8, args[2][br.start..br.end]);
    } else if (std.mem.eql(u8, sub, "range")) {
        if (args.len != 5) return interp.fail("wrong # args", .{});
        const s = args[2];
        const clen = utf8CodepointCount(s);
        const n: isize = @intCast(clen);
        var f = parseTclIndex(args[3], clen) orelse 0;
        var l = parseTclIndex(args[4], clen) orelse -1;
        if (f < 0) f = 0;
        if (l >= n) l = n - 1;
        if (f > l or clen == 0) return interp.allocator.dupe(u8, "");
        const bstart = utf8ByteOffsetOfIndex(s, @intCast(f));
        const bend = utf8ByteOffsetOfIndex(s, @intCast(l + 1));
        return interp.allocator.dupe(u8, s[bstart..bend]);
    } else if (std.mem.eql(u8, sub, "equal") or std.mem.eql(u8, sub, "compare")) {
        var nocase = false;
        var idx: usize = 2;
        while (idx < args.len and std.mem.startsWith(u8, args[idx], "-")) : (idx += 1) {
            if (std.mem.eql(u8, args[idx], "-nocase")) nocase = true;
        }
        if (idx + 1 >= args.len) return interp.fail("wrong # args", .{});
        const s1 = args[idx];
        const s2 = args[idx + 1];
        if (std.mem.eql(u8, sub, "equal")) {
            const eq = if (nocase) std.ascii.eqlIgnoreCase(s1, s2) else std.mem.eql(u8, s1, s2);
            return interp.allocator.dupe(u8, if (eq) "1" else "0");
        }
        const ord = if (nocase) std.ascii.orderIgnoreCase(s1, s2) else std.mem.order(u8, s1, s2);
        return interp.allocator.dupe(u8, switch (ord) {
            .lt => "-1",
            .eq => "0",
            .gt => "1",
        });
    } else if (std.mem.eql(u8, sub, "match")) {
        var nocase = false;
        var idx: usize = 2;
        if (idx < args.len and std.mem.eql(u8, args[idx], "-nocase")) {
            nocase = true;
            idx += 1;
        }
        if (idx + 1 >= args.len) return interp.fail("wrong # args", .{});
        const m = if (nocase) core.match.wildMatch(args[idx], args[idx + 1]) else globMatchCase(args[idx], args[idx + 1]);
        return interp.allocator.dupe(u8, if (m) "1" else "0");
    } else if (std.mem.eql(u8, sub, "first") or std.mem.eql(u8, sub, "last")) {
        if (args.len < 4) return interp.fail("wrong # args", .{});
        const needle = args[2];
        const hay = args[3];
        if (std.mem.eql(u8, sub, "first")) {
            const start: usize = if (args.len >= 5) @intCast(@max(parseTclIndex(args[4], hay.len) orelse 0, 0)) else 0;
            const pos = std.mem.indexOfPos(u8, hay, start, needle);
            return std.fmt.allocPrint(interp.allocator, "{d}", .{if (pos) |p| @as(isize, @intCast(p)) else @as(isize, -1)});
        }
        const pos = std.mem.lastIndexOf(u8, hay, needle);
        return std.fmt.allocPrint(interp.allocator, "{d}", .{if (pos) |p| @as(isize, @intCast(p)) else @as(isize, -1)});
    } else if (std.mem.eql(u8, sub, "map")) {
        var nocase = false;
        var idx: usize = 2;
        if (idx < args.len and std.mem.eql(u8, args[idx], "-nocase")) {
            nocase = true;
            idx += 1;
        }
        if (idx + 1 >= args.len) return interp.fail("wrong # args", .{});
        var map_list = try splitList(interp.allocator, args[idx]);
        defer freeStringList(interp.allocator, &map_list);
        const input = args[idx + 1];
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(interp.allocator);
        var pos: usize = 0;
        while (pos < input.len) {
            var replaced = false;
            var mi: usize = 0;
            while (mi + 1 < map_list.items.len) : (mi += 2) {
                const k = map_list.items[mi];
                const v = map_list.items[mi + 1];
                if (k.len > 0 and pos + k.len <= input.len) {
                    const match_k = if (nocase) std.ascii.eqlIgnoreCase(input[pos .. pos + k.len], k) else std.mem.eql(u8, input[pos .. pos + k.len], k);
                    if (match_k) {
                        try out.appendSlice(interp.allocator, v);
                        pos += k.len;
                        replaced = true;
                        break;
                    }
                }
            }
            if (!replaced) {
                try out.append(interp.allocator, input[pos]);
                pos += 1;
            }
        }
        return out.toOwnedSlice(interp.allocator);
    } else if (std.mem.eql(u8, sub, "replace")) {
        if (args.len < 5) return interp.fail("wrong # args", .{});
        const s = args[2];
        const f: usize = @intCast(@max(parseTclIndex(args[3], s.len) orelse 0, 0));
        const l_raw = parseTclIndex(args[4], s.len) orelse -1;
        const rep = if (args.len >= 6) args[5] else "";
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(interp.allocator);
        try out.appendSlice(interp.allocator, s[0..@min(f, s.len)]);
        try out.appendSlice(interp.allocator, rep);
        if (l_raw >= 0 and @as(usize, @intCast(l_raw)) + 1 < s.len) {
            try out.appendSlice(interp.allocator, s[@as(usize, @intCast(l_raw)) + 1 ..]);
        }
        return out.toOwnedSlice(interp.allocator);
    } else if (std.mem.eql(u8, sub, "repeat")) {
        if (args.len != 4) return interp.fail("wrong # args", .{});
        const cnt = std.fmt.parseUnsigned(usize, args[3], 10) catch return interp.fail("bad count", .{});
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(interp.allocator);
        for (0..cnt) |_| try out.appendSlice(interp.allocator, args[2]);
        return out.toOwnedSlice(interp.allocator);
    } else if (std.mem.eql(u8, sub, "reverse")) {
        if (args.len != 3) return interp.fail("wrong # args", .{});
        return utf8ReverseAlloc(interp.allocator, args[2]);
    } else if (std.mem.eql(u8, sub, "is")) {
        if (args.len < 4) return interp.fail("wrong # args", .{});
        const cls = args[2];
        var strict = false;
        var failindex_var: ?[]const u8 = null;
        var si: usize = 3;
        while (si + 1 < args.len) : (si += 1) {
            if (std.mem.eql(u8, args[si], "-strict")) {
                strict = true;
            } else if (std.mem.eql(u8, args[si], "-failindex") and si + 2 < args.len) {
                si += 1;
                failindex_var = args[si];
            } else {
                break;
            }
        }
        const s = args[args.len - 1];
        const leg_oct = interp.compat.activeFlags().legacy_octal;
        var fail_idx: isize = -1;
        const ok: bool = if (s.len == 0)
            !strict
        else if (std.mem.eql(u8, cls, "integer") or std.mem.eql(u8, cls, "entier") or std.mem.eql(u8, cls, "wideinteger")) blk: {
            if (compat_mod.parseTclInt(s, leg_oct) != null) break :blk true;
            fail_idx = 0;
            break :blk false;
        } else if (std.mem.eql(u8, cls, "double")) blk: {
            if (compat_mod.parseTclFloat(s) != null) break :blk true;
            fail_idx = 0;
            break :blk false;
        } else if (std.mem.eql(u8, cls, "digit")) blk: {
            for (s, 0..) |c, ci| {
                if (!std.ascii.isDigit(c)) {
                    fail_idx = @intCast(ci);
                    break :blk false;
                }
            }
            break :blk true;
        } else if (std.mem.eql(u8, cls, "xdigit")) blk: {
            for (s, 0..) |c, ci| {
                if (!std.ascii.isHex(c)) {
                    fail_idx = @intCast(ci);
                    break :blk false;
                }
            }
            break :blk true;
        } else if (std.mem.eql(u8, cls, "alpha")) blk: {
            for (s, 0..) |c, ci| {
                if (!std.ascii.isAlphabetic(c)) {
                    fail_idx = @intCast(ci);
                    break :blk false;
                }
            }
            break :blk true;
        } else if (std.mem.eql(u8, cls, "alnum")) blk: {
            for (s, 0..) |c, ci| {
                if (!std.ascii.isAlphanumeric(c)) {
                    fail_idx = @intCast(ci);
                    break :blk false;
                }
            }
            break :blk true;
        } else if (std.mem.eql(u8, cls, "ascii")) blk: {
            for (s, 0..) |c, ci| {
                if (c >= 0x80) {
                    fail_idx = @intCast(ci);
                    break :blk false;
                }
            }
            break :blk true;
        } else if (std.mem.eql(u8, cls, "lower")) blk: {
            for (s, 0..) |c, ci| {
                if (!std.ascii.isLower(c)) {
                    fail_idx = @intCast(ci);
                    break :blk false;
                }
            }
            break :blk true;
        } else if (std.mem.eql(u8, cls, "upper")) blk: {
            for (s, 0..) |c, ci| {
                if (!std.ascii.isUpper(c)) {
                    fail_idx = @intCast(ci);
                    break :blk false;
                }
            }
            break :blk true;
        } else if (std.mem.eql(u8, cls, "space")) blk: {
            for (s, 0..) |c, ci| {
                if (!isTclSpace(c)) {
                    fail_idx = @intCast(ci);
                    break :blk false;
                }
            }
            break :blk true;
        } else if (std.mem.eql(u8, cls, "boolean") or std.mem.eql(u8, cls, "true") or std.mem.eql(u8, cls, "false")) blk: {
            const is_t = std.ascii.eqlIgnoreCase(s, "true") or std.ascii.eqlIgnoreCase(s, "yes") or std.ascii.eqlIgnoreCase(s, "on") or std.mem.eql(u8, s, "1");
            const is_f = std.ascii.eqlIgnoreCase(s, "false") or std.ascii.eqlIgnoreCase(s, "no") or std.ascii.eqlIgnoreCase(s, "off") or std.mem.eql(u8, s, "0");
            const res_b = if (std.mem.eql(u8, cls, "true")) is_t else if (std.mem.eql(u8, cls, "false")) is_f else (is_t or is_f);
            if (!res_b) fail_idx = 0;
            break :blk res_b;
        } else if (std.mem.eql(u8, cls, "list")) blk: {
            if (splitList(interp.allocator, s)) |*lst_const| {
                var lst = lst_const.*;
                freeStringList(interp.allocator, &lst);
                break :blk true;
            } else |_| {
                fail_idx = 0;
                break :blk false;
            }
        } else if (std.mem.eql(u8, cls, "dict")) blk: {
            if (splitList(interp.allocator, s)) |*lst_const| {
                var lst = lst_const.*;
                const is_even = (lst.items.len % 2) == 0;
                freeStringList(interp.allocator, &lst);
                if (!is_even) fail_idx = @intCast(s.len);
                break :blk is_even;
            } else |_| {
                fail_idx = 0;
                break :blk false;
            }
        } else if (std.mem.eql(u8, cls, "unicode")) blk: {
            const v = compat_mod.isValidStrictUtf8(s);
            if (!v) fail_idx = 0;
            break :blk v;
        } else true;

        if (!ok) {
            if (failindex_var) |fv| {
                const fs = try std.fmt.allocPrint(interp.allocator, "{d}", .{fail_idx});
                defer interp.allocator.free(fs);
                try interp.setVar(fv, fs);
            }
        }
        return interp.allocator.dupe(u8, if (ok) "1" else "0");
    }
    return interp.fail("unknown or bad subcommand \"{s}\"", .{sub});
}

fn cmdUnicode(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    // Tcl 9.1 TIP #726: unicode isvalid|normalize|codepoints|fromcodepoints
    if (args.len < 3) return interp.fail("wrong # args: should be \"unicode subcommand ?arg ...?\"", .{});
    const sub = args[1];
    if (std.mem.eql(u8, sub, "isvalid")) {
        return interp.allocator.dupe(u8, if (compat_mod.isValidStrictUtf8(args[2])) "1" else "0");
    } else if (std.mem.eql(u8, sub, "codepoints")) {
        if (!compat_mod.isValidStrictUtf8(args[2])) return interp.fail("invalid UTF-8 string", .{});
        var cps: std.ArrayList([]u8) = .empty;
        defer freeStringList(interp.allocator, &cps);
        var it = std.unicode.Utf8View.initUnchecked(args[2]).iterator();
        while (it.nextCodepoint()) |cp| {
            try cps.append(interp.allocator, try std.fmt.allocPrint(interp.allocator, "{d}", .{cp}));
        }
        var views: std.ArrayList([]const u8) = .empty;
        defer views.deinit(interp.allocator);
        for (cps.items) |it_s| try views.append(interp.allocator, it_s);
        return formatList(interp.allocator, views.items);
    } else if (std.mem.eql(u8, sub, "fromcodepoints")) {
        var items = try splitList(interp.allocator, args[2]);
        defer freeStringList(interp.allocator, &items);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(interp.allocator);
        for (items.items) |tok| {
            const cp_i = compat_mod.parseTclInt(tok, false) orelse return interp.fail("expected codepoint integer but got \"{s}\"", .{tok});
            if (cp_i < 0 or cp_i > 0x10FFFF or (cp_i >= 0xD800 and cp_i <= 0xDFFF)) {
                return interp.fail("invalid Unicode scalar value {d}", .{cp_i});
            }
            var ubuf: [4]u8 = undefined;
            const n = std.unicode.utf8Encode(@intCast(cp_i), &ubuf) catch return interp.fail("invalid codepoint", .{});
            try out.appendSlice(interp.allocator, ubuf[0..n]);
        }
        return out.toOwnedSlice(interp.allocator);
    } else if (std.mem.eql(u8, sub, "normalize")) {
        var form: []const u8 = "NFC";
        var s_idx: usize = 2;
        if (args.len >= 5 and std.mem.eql(u8, args[2], "-form")) {
            form = args[3];
            s_idx = 4;
        } else if (args.len >= 4 and (std.mem.eql(u8, args[2], "NFC") or std.mem.eql(u8, args[2], "NFD") or std.mem.eql(u8, args[2], "NFKC") or std.mem.eql(u8, args[2], "NFKD"))) {
            form = args[2];
            s_idx = 3;
        }
        if (s_idx >= args.len) return interp.fail("wrong # args", .{});
        const src = args[s_idx];
        if (!compat_mod.isValidStrictUtf8(src)) return interp.fail("invalid UTF-8 string", .{});

        const Pair = struct { composed: u21, base: u8, comb: u21 };
        const pairs = [_]Pair{
            .{ .composed = 0x00C0, .base = 'A', .comb = 0x0300 },
            .{ .composed = 0x00C1, .base = 'A', .comb = 0x0301 },
            .{ .composed = 0x00C2, .base = 'A', .comb = 0x0302 },
            .{ .composed = 0x00C3, .base = 'A', .comb = 0x0303 },
            .{ .composed = 0x00C4, .base = 'A', .comb = 0x0308 },
            .{ .composed = 0x00C5, .base = 'A', .comb = 0x030A },
            .{ .composed = 0x00C7, .base = 'C', .comb = 0x0327 },
            .{ .composed = 0x00C8, .base = 'E', .comb = 0x0300 },
            .{ .composed = 0x00C9, .base = 'E', .comb = 0x0301 },
            .{ .composed = 0x00CA, .base = 'E', .comb = 0x0302 },
            .{ .composed = 0x00CB, .base = 'E', .comb = 0x0308 },
            .{ .composed = 0x00D1, .base = 'N', .comb = 0x0303 },
            .{ .composed = 0x00D6, .base = 'O', .comb = 0x0308 },
            .{ .composed = 0x00DC, .base = 'U', .comb = 0x0308 },
            .{ .composed = 0x00E0, .base = 'a', .comb = 0x0300 },
            .{ .composed = 0x00E1, .base = 'a', .comb = 0x0301 },
            .{ .composed = 0x00E2, .base = 'a', .comb = 0x0302 },
            .{ .composed = 0x00E3, .base = 'a', .comb = 0x0303 },
            .{ .composed = 0x00E4, .base = 'a', .comb = 0x0308 },
            .{ .composed = 0x00E5, .base = 'a', .comb = 0x030A },
            .{ .composed = 0x00E7, .base = 'c', .comb = 0x0327 },
            .{ .composed = 0x00E8, .base = 'e', .comb = 0x0300 },
            .{ .composed = 0x00E9, .base = 'e', .comb = 0x0301 },
            .{ .composed = 0x00EA, .base = 'e', .comb = 0x0302 },
            .{ .composed = 0x00EB, .base = 'e', .comb = 0x0308 },
            .{ .composed = 0x00EC, .base = 'i', .comb = 0x0300 },
            .{ .composed = 0x00ED, .base = 'i', .comb = 0x0301 },
            .{ .composed = 0x00F1, .base = 'n', .comb = 0x0303 },
            .{ .composed = 0x00F2, .base = 'o', .comb = 0x0300 },
            .{ .composed = 0x00F3, .base = 'o', .comb = 0x0301 },
            .{ .composed = 0x00F6, .base = 'o', .comb = 0x0308 },
            .{ .composed = 0x00F9, .base = 'u', .comb = 0x0300 },
            .{ .composed = 0x00FA, .base = 'u', .comb = 0x0301 },
            .{ .composed = 0x00FC, .base = 'u', .comb = 0x0308 },
        };

        const want_nfd = std.ascii.eqlIgnoreCase(form, "NFD") or std.ascii.eqlIgnoreCase(form, "NFKD");
        const want_nfc = std.ascii.eqlIgnoreCase(form, "NFC") or std.ascii.eqlIgnoreCase(form, "NFKC");
        if (!want_nfd and !want_nfc) return interp.fail("bad normalization form \"{s}\": must be NFC, NFD, NFKC, or NFKD", .{form});

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(interp.allocator);
        var cps: std.ArrayList(u21) = .empty;
        defer cps.deinit(interp.allocator);
        var vit = std.unicode.Utf8View.initUnchecked(src).iterator();
        while (vit.nextCodepoint()) |cp| try cps.append(interp.allocator, cp);

        var idx: usize = 0;
        while (idx < cps.items.len) {
            const cp = cps.items[idx];
            if (want_nfd) {
                var decomposed = false;
                for (pairs) |p| {
                    if (p.composed == cp) {
                        var ubuf: [4]u8 = undefined;
                        try out.append(interp.allocator, p.base);
                        const n = std.unicode.utf8Encode(p.comb, &ubuf) catch 0;
                        try out.appendSlice(interp.allocator, ubuf[0..n]);
                        decomposed = true;
                        break;
                    }
                }
                if (!decomposed) {
                    var ubuf: [4]u8 = undefined;
                    const n = std.unicode.utf8Encode(cp, &ubuf) catch 0;
                    try out.appendSlice(interp.allocator, ubuf[0..n]);
                }
                idx += 1;
            } else {
                var composed = false;
                if (idx + 1 < cps.items.len and cp < 128) {
                    for (pairs) |p| {
                        if (p.base == @as(u8, @intCast(cp)) and p.comb == cps.items[idx + 1]) {
                            var ubuf: [4]u8 = undefined;
                            const n = std.unicode.utf8Encode(p.composed, &ubuf) catch 0;
                            try out.appendSlice(interp.allocator, ubuf[0..n]);
                            composed = true;
                            idx += 2;
                            break;
                        }
                    }
                }
                if (!composed) {
                    var ubuf: [4]u8 = undefined;
                    const n = std.unicode.utf8Encode(cp, &ubuf) catch 0;
                    try out.appendSlice(interp.allocator, ubuf[0..n]);
                    idx += 1;
                }
            }
        }
        return out.toOwnedSlice(interp.allocator);
    }
    return interp.fail("unknown or bad subcommand \"{s}\": must be isvalid, normalize, codepoints, or fromcodepoints", .{sub});
}

fn cmdFormat(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"format formatString ?arg ...?\"", .{});
    const fmt_s = args[1];
    var ai: usize = 2;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(interp.allocator);

    var i: usize = 0;
    while (i < fmt_s.len) {
        if (fmt_s[i] == '%') {
            i += 1;
            if (i < fmt_s.len and fmt_s[i] == '%') {
                try out.append(interp.allocator, '%');
                i += 1;
                continue;
            }
            var zero_pad = false;
            if (i < fmt_s.len and fmt_s[i] == '0') {
                zero_pad = true;
                i += 1;
            }
            var width: usize = 0;
            while (i < fmt_s.len and std.ascii.isDigit(fmt_s[i])) : (i += 1) {
                width = width * 10 + (fmt_s[i] - '0');
            }
            if (i < fmt_s.len and fmt_s[i] == '.') {
                i += 1;
                while (i < fmt_s.len and std.ascii.isDigit(fmt_s[i])) : (i += 1) {}
            }
            if (i >= fmt_s.len) break;
            const conv = fmt_s[i];
            i += 1;
            const arg = if (ai < args.len) blk: {
                const a = args[ai];
                ai += 1;
                break :blk a;
            } else "";
            const rendered = switch (conv) {
                's' => try interp.allocator.dupe(u8, arg),
                'd', 'i', 'u' => blk: {
                    const n = std.fmt.parseInt(i64, arg, 0) catch 0;
                    break :blk try std.fmt.allocPrint(interp.allocator, "{d}", .{n});
                },
                'x', 'X' => blk: {
                    const n = std.fmt.parseInt(u64, arg, 0) catch 0;
                    break :blk if (conv == 'x')
                        try std.fmt.allocPrint(interp.allocator, "{x}", .{n})
                    else
                        try std.fmt.allocPrint(interp.allocator, "{X}", .{n});
                },
                'c' => blk: {
                    const n: u8 = @truncate(std.fmt.parseUnsigned(u32, arg, 0) catch 0);
                    break :blk try interp.allocator.dupe(u8, &.{n});
                },
                'f', 'g' => blk: {
                    const f = std.fmt.parseFloat(f64, arg) catch 0.0;
                    break :blk try std.fmt.allocPrint(interp.allocator, "{d}", .{f});
                },
                else => try interp.allocator.dupe(u8, arg),
            };
            defer interp.allocator.free(rendered);
            if (width > rendered.len) {
                const pad_ch: u8 = if (zero_pad) '0' else ' ';
                for (0..(width - rendered.len)) |_| try out.append(interp.allocator, pad_ch);
            }
            try out.appendSlice(interp.allocator, rendered);
        } else {
            try out.append(interp.allocator, fmt_s[i]);
            i += 1;
        }
    }
    return out.toOwnedSlice(interp.allocator);
}

fn cmdScan(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 3) return interp.fail("wrong # args", .{});
    var it = std.mem.tokenizeAny(u8, args[1], " \t\r\n");
    var count: usize = 0;
    for (args[3..]) |vname| {
        const tok = it.next() orelse break;
        try interp.setVar(vname, tok);
        count += 1;
    }
    return std.fmt.allocPrint(interp.allocator, "{d}", .{count});
}

// Practical NFA/backtracking regex engine covering Eggdrop scripts (`[^0-9]`, `^$`, `*+?`, `(a|b)`, `\d\w\s`).
const RegexSpan = struct { start: usize, end: usize };

fn regexFind(pat: []const u8, text: []const u8, nocase: bool) ?RegexSpan {
    if (pat.len > 0 and pat[0] == '^') {
        if (regexMatchHere(pat[1..], text, 0, nocase)) |end| return .{ .start = 0, .end = end };
        return null;
    }
    var pos: usize = 0;
    while (pos <= text.len) : (pos += 1) {
        if (regexMatchHere(pat, text, pos, nocase)) |end| return .{ .start = pos, .end = end };
    }
    return null;
}

fn regexMatchHere(pat: []const u8, text: []const u8, start_pos: usize, nocase: bool) ?usize {
    // Handle top-level alternation `a|b`
    if (findTopLevelAlt(pat)) |bar| {
        if (regexMatchHere(pat[0..bar], text, start_pos, nocase)) |e1| return e1;
        return regexMatchHere(pat[bar + 1 ..], text, start_pos, nocase);
    }

    var pi: usize = 0;
    var si: usize = start_pos;

    while (pi < pat.len) {
        if (pat[pi] == '$' and pi + 1 == pat.len) {
            return if (si == text.len) si else null;
        }
        const atom_start = pi;
        var atom_end = pi + 1;
        if (pat[pi] == '\\' and pi + 1 < pat.len) {
            atom_end = pi + 2;
        } else if (pat[pi] == '[') {
            atom_end = pi + 1;
            if (atom_end < pat.len and pat[atom_end] == '^') atom_end += 1;
            if (atom_end < pat.len and pat[atom_end] == ']') atom_end += 1;
            while (atom_end < pat.len and pat[atom_end] != ']') : (atom_end += 1) {}
            if (atom_end < pat.len) atom_end += 1;
        } else if (pat[pi] == '(') {
            var d: usize = 1;
            atom_end = pi + 1;
            while (atom_end < pat.len and d > 0) : (atom_end += 1) {
                if (pat[atom_end] == '\\' and atom_end + 1 < pat.len) {
                    atom_end += 1;
                } else if (pat[atom_end] == '(') {
                    d += 1;
                } else if (pat[atom_end] == ')') {
                    d -= 1;
                }
            }
            const inner = pat[pi + 1 .. atom_end - @as(usize, if (d == 0) 1 else 0)];
            pi = atom_end;
            // Check quantifier
            if (pi < pat.len and (pat[pi] == '*' or pat[pi] == '+' or pat[pi] == '?')) {
                const q = pat[pi];
                pi += 1;
                if (q == '?') {
                    if (regexMatchHere(inner, text, si, nocase)) |e1| {
                        if (regexMatchHere(pat[pi..], text, e1, nocase)) |e2| return e2;
                    }
                    return regexMatchHere(pat[pi..], text, si, nocase);
                }
                if (q == '*') {
                    if (regexMatchHere(inner, text, si, nocase)) |e1| {
                        if (e1 > si) {
                            if (regexMatchHere(pat[atom_start..], text, e1, nocase)) |e2| return e2;
                        }
                    }
                    return regexMatchHere(pat[pi..], text, si, nocase);
                }
                // '+'
                if (regexMatchHere(inner, text, si, nocase)) |e1| {
                    if (e1 > si) {
                        if (regexMatchHere(inner, text, e1, nocase)) |e_more| {
                            if (e_more > e1) {
                                if (regexMatchHere(pat[atom_start..], text, e_more, nocase)) |ef| return ef;
                            }
                        }
                    }
                    return regexMatchHere(pat[pi..], text, e1, nocase);
                }
                return null;
            }
            si = regexMatchHere(inner, text, si, nocase) orelse return null;
            continue;
        }

        const atom = pat[atom_start..atom_end];
        pi = atom_end;
        const quant: u8 = if (pi < pat.len and (pat[pi] == '*' or pat[pi] == '+' or pat[pi] == '?')) blk: {
            const c = pat[pi];
            pi += 1;
            break :blk c;
        } else 0;

        switch (quant) {
            0 => {
                if (si >= text.len or !regexAtomMatchesChar(atom, text[si], nocase)) return null;
                si += 1;
            },
            '?' => {
                if (si < text.len and regexAtomMatchesChar(atom, text[si], nocase)) {
                    if (regexMatchHere(pat[pi..], text, si + 1, nocase)) |ef| return ef;
                }
                return regexMatchHere(pat[pi..], text, si, nocase);
            },
            '*' => {
                var max_si = si;
                while (max_si < text.len and regexAtomMatchesChar(atom, text[max_si], nocase)) : (max_si += 1) {}
                var cur = max_si;
                while (true) {
                    if (regexMatchHere(pat[pi..], text, cur, nocase)) |ef| return ef;
                    if (cur == si) break;
                    cur -= 1;
                }
                return null;
            },
            '+' => {
                if (si >= text.len or !regexAtomMatchesChar(atom, text[si], nocase)) return null;
                var max_si = si + 1;
                while (max_si < text.len and regexAtomMatchesChar(atom, text[max_si], nocase)) : (max_si += 1) {}
                var cur = max_si;
                while (cur > si) : (cur -= 1) {
                    if (regexMatchHere(pat[pi..], text, cur, nocase)) |ef| return ef;
                }
                return null;
            },
            else => unreachable,
        }
    }
    return si;
}

fn findTopLevelAlt(pat: []const u8) ?usize {
    var depth: usize = 0;
    var in_cls = false;
    var i: usize = 0;
    while (i < pat.len) : (i += 1) {
        if (pat[i] == '\\' and i + 1 < pat.len) {
            i += 1;
            continue;
        }
        if (in_cls) {
            if (pat[i] == ']') in_cls = false;
        } else {
            if (pat[i] == '[') in_cls = true else if (pat[i] == '(') depth += 1 else if (pat[i] == ')' and depth > 0) depth -= 1 else if (pat[i] == '|' and depth == 0) return i;
        }
    }
    return null;
}

fn regexAtomMatchesChar(atom: []const u8, ch: u8, nocase: bool) bool {
    if (std.mem.eql(u8, atom, ".")) return ch != '\n';
    if (atom.len == 2 and atom[0] == '\\') {
        return switch (atom[1]) {
            'd' => std.ascii.isDigit(ch),
            'D' => !std.ascii.isDigit(ch),
            'w' => std.ascii.isAlphanumeric(ch) or ch == '_',
            'W' => !(std.ascii.isAlphanumeric(ch) or ch == '_'),
            's' => isTclSpace(ch),
            'S' => !isTclSpace(ch),
            else => |lit| if (nocase) std.ascii.toLower(lit) == std.ascii.toLower(ch) else lit == ch,
        };
    }
    if (atom[0] == '[' and atom.len >= 2) {
        var inner = atom[1 .. atom.len - 1];
        var neg = false;
        if (inner.len > 0 and inner[0] == '^') {
            neg = true;
            inner = inner[1..];
        }
        var in_set = false;
        var i: usize = 0;
        while (i < inner.len) {
            if (i + 2 < inner.len and inner[i + 1] == '-') {
                const lo = inner[i];
                const hi = inner[i + 2];
                const c = if (nocase) std.ascii.toLower(ch) else ch;
                const l = if (nocase) std.ascii.toLower(lo) else lo;
                const h = if (nocase) std.ascii.toLower(hi) else hi;
                if (c >= l and c <= h) {
                    in_set = true;
                    break;
                }
                i += 3;
            } else {
                const c = inner[i];
                if (if (nocase) std.ascii.toLower(c) == std.ascii.toLower(ch) else c == ch) {
                    in_set = true;
                    break;
                }
                i += 1;
            }
        }
        return if (neg) !in_set else in_set;
    }
    return if (nocase) std.ascii.toLower(atom[0]) == std.ascii.toLower(ch) else atom[0] == ch;
}

fn cmdRegexp(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var nocase = false;
    var i: usize = 1;
    while (i < args.len and std.mem.startsWith(u8, args[i], "-")) : (i += 1) {
        if (std.mem.eql(u8, args[i], "-nocase")) nocase = true else if (std.mem.eql(u8, args[i], "--")) {
            i += 1;
            break;
        }
    }
    if (i + 1 >= args.len) return interp.fail("wrong # args", .{});
    const pat = args[i];
    const str = args[i + 1];
    if (regexFind(pat, str, nocase)) |sp| {
        if (i + 2 < args.len) try interp.setVar(args[i + 2], str[sp.start..sp.end]);
        return interp.allocator.dupe(u8, "1");
    }
    return interp.allocator.dupe(u8, "0");
}

fn cmdRegsub(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var all = false;
    var nocase = false;
    var i: usize = 1;
    while (i < args.len and std.mem.startsWith(u8, args[i], "-")) : (i += 1) {
        if (std.mem.eql(u8, args[i], "-all")) all = true else if (std.mem.eql(u8, args[i], "-nocase")) nocase = true else if (std.mem.eql(u8, args[i], "--")) {
            i += 1;
            break;
        }
    }
    if (i + 2 >= args.len) return interp.fail("wrong # args", .{});
    const pat = args[i];
    const str = args[i + 1];
    const sub = args[i + 2];

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(interp.allocator);
    var pos: usize = 0;
    var reps: usize = 0;
    while (pos <= str.len) {
        const sp_opt = regexFind(pat, str[pos..], nocase);
        if (sp_opt) |sp| {
            try out.appendSlice(interp.allocator, str[pos .. pos + sp.start]);
            try out.appendSlice(interp.allocator, sub);
            reps += 1;
            const adv = if (sp.end > 0) sp.end else 1;
            pos += adv;
            if (!all or sp.end == 0 and pos > str.len) {
                if (sp.end == 0) {} else {}
                break;
            }
        } else {
            break;
        }
    }
    if (pos < str.len) try out.appendSlice(interp.allocator, str[pos..]);
    if (i + 3 < args.len) {
        try interp.setVar(args[i + 3], out.items);
        return std.fmt.allocPrint(interp.allocator, "{d}", .{reps});
    }
    return interp.allocator.dupe(u8, out.items);
}

// ---------------------------------------------------------------------------
// Array, Dict, Info, Clock, File, Package, Puts, Time
// ---------------------------------------------------------------------------

fn cmdArray(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 3) return interp.fail("wrong # args", .{});
    const sub = args[1];
    if (std.mem.eql(u8, sub, "default")) {
        if (args.len < 4) return interp.fail("wrong # args: should be \"array default option arrayName ?arg?\"", .{});
        const dsub = args[2];
        const arr_name = args[3];
        const loc = interp.resolveVarLocation(interp.frames.items.len - 1, arr_name);
        const frame = &interp.frames.items[loc.frame_idx];
        if (std.mem.eql(u8, dsub, "exists")) {
            return interp.allocator.dupe(u8, if (frame.array_defaults.contains(loc.key)) "1" else "0");
        } else if (std.mem.eql(u8, dsub, "get")) {
            const val = frame.array_defaults.get(loc.key) orelse return interp.fail("\"{s}\" has no default value", .{arr_name});
            return interp.allocator.dupe(u8, val);
        } else if (std.mem.eql(u8, dsub, "set")) {
            if (args.len != 5) return interp.fail("wrong # args: should be \"array default set arrayName value\"", .{});
            if (frame.array_defaults.fetchRemove(loc.key)) |old| {
                interp.allocator.free(old.key);
                interp.allocator.free(old.value);
            }
            try frame.array_defaults.put(interp.allocator, try interp.allocator.dupe(u8, loc.key), try interp.allocator.dupe(u8, args[4]));
            return interp.allocator.dupe(u8, args[4]);
        } else if (std.mem.eql(u8, dsub, "unset")) {
            if (frame.array_defaults.fetchRemove(loc.key)) |old| {
                interp.allocator.free(old.key);
                interp.allocator.free(old.value);
            }
            return interp.allocator.dupe(u8, "");
        }
        return interp.fail("unknown array default option \"{s}\"", .{dsub});
    }

    const arr_name = args[2];
    const loc = interp.resolveVarLocation(interp.frames.items.len - 1, arr_name);
    const frame = &interp.frames.items[loc.frame_idx];

    if (std.mem.eql(u8, sub, "exists")) {
        const vv = frame.vars.getPtr(loc.key) orelse return interp.allocator.dupe(u8, "0");
        return interp.allocator.dupe(u8, if (vv.* == .array) "1" else "0");
    } else if (std.mem.eql(u8, sub, "unset")) {
        if (args.len >= 4) {
            if (frame.vars.getPtr(loc.key)) |vv| {
                if (vv.* == .array) {
                    var to_del: std.ArrayList([]const u8) = .empty;
                    defer to_del.deinit(interp.allocator);
                    var it = vv.array.iterator();
                    while (it.next()) |e| {
                        if (globMatchCase(args[3], e.key_ptr.*)) try to_del.append(interp.allocator, e.key_ptr.*);
                    }
                    for (to_del.items) |k| {
                        if (vv.array.fetchRemove(k)) |kv| {
                            interp.allocator.free(kv.key);
                            interp.allocator.free(kv.value);
                        }
                    }
                }
            }
        } else {
            _ = try interp.unsetVar(interp.frames.items.len - 1, arr_name);
        }
        return interp.allocator.dupe(u8, "");
    } else if (std.mem.eql(u8, sub, "set")) {
        if (args.len != 4) return interp.fail("wrong # args", .{});
        var items = try splitList(interp.allocator, args[3]);
        defer freeStringList(interp.allocator, &items);
        var i: usize = 0;
        while (i + 1 < items.items.len) : (i += 2) {
            const k = try std.fmt.allocPrint(interp.allocator, "{s}({s})", .{ arr_name, items.items[i] });
            defer interp.allocator.free(k);
            try interp.setVar(k, items.items[i + 1]);
        }
        return interp.allocator.dupe(u8, "");
    } else if (std.mem.eql(u8, sub, "size")) {
        const vv = frame.vars.getPtr(loc.key) orelse return interp.allocator.dupe(u8, "0");
        if (vv.* != .array) return interp.allocator.dupe(u8, "0");
        return std.fmt.allocPrint(interp.allocator, "{d}", .{vv.array.count()});
    } else if (std.mem.eql(u8, sub, "names") or std.mem.eql(u8, sub, "get")) {
        const pat = if (args.len >= 4) args[3] else "*";
        const vv = frame.vars.getPtr(loc.key) orelse return interp.allocator.dupe(u8, "");
        if (vv.* != .array) return interp.allocator.dupe(u8, "");
        var out: std.ArrayList([]const u8) = .empty;
        defer out.deinit(interp.allocator);
        var it = vv.array.iterator();
        while (it.next()) |e| {
            if (globMatchCase(pat, e.key_ptr.*)) {
                try out.append(interp.allocator, e.key_ptr.*);
                if (std.mem.eql(u8, sub, "get")) try out.append(interp.allocator, e.value_ptr.*);
            }
        }
        return formatList(interp.allocator, out.items);
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdDict(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args", .{});
    const sub = args[1];

    if (std.mem.eql(u8, sub, "create")) {
        return formatList(interp.allocator, args[2..]);
    } else if (std.mem.eql(u8, sub, "get") or std.mem.eql(u8, sub, "exists")) {
        if (args.len < 3) return interp.fail("wrong # args", .{});
        var cur = try interp.allocator.dupe(u8, args[2]);
        for (args[3..]) |key| {
            var items = try splitList(interp.allocator, cur);
            defer freeStringList(interp.allocator, &items);
            interp.allocator.free(cur);
            cur = try interp.allocator.dupe(u8, "");
            var found = false;
            var i: usize = 0;
            while (i + 1 < items.items.len) : (i += 2) {
                if (std.mem.eql(u8, items.items[i], key)) {
                    interp.allocator.free(cur);
                    cur = try interp.allocator.dupe(u8, items.items[i + 1]);
                    found = true;
                }
            }
            if (!found) {
                interp.allocator.free(cur);
                if (std.mem.eql(u8, sub, "exists")) return interp.allocator.dupe(u8, "0");
                return interp.fail("key \"{s}\" not known in dictionary", .{key});
            }
        }
        if (std.mem.eql(u8, sub, "exists")) {
            interp.allocator.free(cur);
            return interp.allocator.dupe(u8, "1");
        }
        return cur;
    } else if (std.mem.eql(u8, sub, "getdef") or std.mem.eql(u8, sub, "getwithdefault")) {
        if (args.len < 5) return interp.fail("wrong # args: should be \"dict getdef dictionary ?key ...? key default\"", .{});
        const def_val = args[args.len - 1];
        var cur = try interp.allocator.dupe(u8, args[2]);
        for (args[3 .. args.len - 1]) |key| {
            var items = try splitList(interp.allocator, cur);
            defer freeStringList(interp.allocator, &items);
            interp.allocator.free(cur);
            cur = try interp.allocator.dupe(u8, "");
            var found = false;
            var i: usize = 0;
            while (i + 1 < items.items.len) : (i += 2) {
                if (std.mem.eql(u8, items.items[i], key)) {
                    interp.allocator.free(cur);
                    cur = try interp.allocator.dupe(u8, items.items[i + 1]);
                    found = true;
                }
            }
            if (!found) {
                interp.allocator.free(cur);
                return interp.allocator.dupe(u8, def_val);
            }
        }
        return cur;
    } else if (std.mem.eql(u8, sub, "set") or std.mem.eql(u8, sub, "incr") or std.mem.eql(u8, sub, "append") or std.mem.eql(u8, sub, "lappend")) {
        if (args.len < 4) return interp.fail("wrong # args", .{});
        const vname = args[2];
        const key = args[3];
        var items = if (interp.getVar(vname)) |cur| try splitList(interp.allocator, cur) else std.ArrayList([]u8).empty;
        defer freeStringList(interp.allocator, &items);

        var found_idx: ?usize = null;
        var i: usize = 0;
        while (i + 1 < items.items.len) : (i += 2) {
            if (std.mem.eql(u8, items.items[i], key)) found_idx = i + 1;
        }

        const new_val: []u8 = if (std.mem.eql(u8, sub, "set")) blk: {
            if (args.len < 5) return interp.fail("wrong # args", .{});
            break :blk try interp.allocator.dupe(u8, args[args.len - 1]);
        } else if (std.mem.eql(u8, sub, "incr")) blk: {
            const delta: i64 = if (args.len >= 5) (compat_mod.parseTclInt(args[4], interp.compat.activeFlags().legacy_octal) orelse return interp.fail("expected integer", .{})) else 1;
            const cur_i: i64 = if (found_idx) |fi| (compat_mod.parseTclInt(items.items[fi], interp.compat.activeFlags().legacy_octal) orelse return interp.fail("expected integer", .{})) else 0;
            break :blk try std.fmt.allocPrint(interp.allocator, "{d}", .{cur_i +% delta});
        } else if (std.mem.eql(u8, sub, "append")) blk: {
            var buf: std.ArrayList(u8) = .empty;
            defer buf.deinit(interp.allocator);
            if (found_idx) |fi| try buf.appendSlice(interp.allocator, items.items[fi]);
            for (args[4..]) |part| try buf.appendSlice(interp.allocator, part);
            break :blk try buf.toOwnedSlice(interp.allocator);
        } else blk: {
            var sub_items = if (found_idx) |fi| try splitList(interp.allocator, items.items[fi]) else std.ArrayList([]u8).empty;
            defer freeStringList(interp.allocator, &sub_items);
            for (args[4..]) |part| try sub_items.append(interp.allocator, try interp.allocator.dupe(u8, part));
            var sv: std.ArrayList([]const u8) = .empty;
            defer sv.deinit(interp.allocator);
            for (sub_items.items) |it| try sv.append(interp.allocator, it);
            break :blk try formatList(interp.allocator, sv.items);
        };

        if (found_idx) |fi| {
            interp.allocator.free(items.items[fi]);
            items.items[fi] = new_val;
        } else {
            errdefer interp.allocator.free(new_val);
            try items.append(interp.allocator, try interp.allocator.dupe(u8, key));
            try items.append(interp.allocator, new_val);
        }
        var views: std.ArrayList([]const u8) = .empty;
        defer views.deinit(interp.allocator);
        for (items.items) |it| try views.append(interp.allocator, it);
        const s = try formatList(interp.allocator, views.items);
        errdefer interp.allocator.free(s);
        try interp.setVar(vname, s);
        return s;
    } else if (std.mem.eql(u8, sub, "remove") or std.mem.eql(u8, sub, "replace") or std.mem.eql(u8, sub, "unset") or std.mem.eql(u8, sub, "merge")) {
        if (std.mem.eql(u8, sub, "merge")) {
            var merged_k: std.ArrayList([]u8) = .empty;
            var merged_v: std.ArrayList([]u8) = .empty;
            defer freeStringList(interp.allocator, &merged_k);
            defer freeStringList(interp.allocator, &merged_v);
            for (args[2..]) |dstr| {
                var items = try splitList(interp.allocator, dstr);
                defer freeStringList(interp.allocator, &items);
                var i: usize = 0;
                while (i + 1 < items.items.len) : (i += 2) {
                    var updated = false;
                    for (merged_k.items, 0..) |ek, mi| {
                        if (std.mem.eql(u8, ek, items.items[i])) {
                            interp.allocator.free(merged_v.items[mi]);
                            merged_v.items[mi] = try interp.allocator.dupe(u8, items.items[i + 1]);
                            updated = true;
                            break;
                        }
                    }
                    if (!updated) {
                        try merged_k.append(interp.allocator, try interp.allocator.dupe(u8, items.items[i]));
                        try merged_v.append(interp.allocator, try interp.allocator.dupe(u8, items.items[i + 1]));
                    }
                }
            }
            var out_v: std.ArrayList([]const u8) = .empty;
            defer out_v.deinit(interp.allocator);
            for (merged_k.items, 0..) |ek, mi| {
                try out_v.append(interp.allocator, ek);
                try out_v.append(interp.allocator, merged_v.items[mi]);
            }
            return formatList(interp.allocator, out_v.items);
        }
        if (args.len < 3) return interp.fail("wrong # args", .{});
        const is_unset = std.mem.eql(u8, sub, "unset");
        const src_dict = if (is_unset) (interp.getVar(args[2]) orelse "") else args[2];
        var items = try splitList(interp.allocator, src_dict);
        defer freeStringList(interp.allocator, &items);
        if (std.mem.eql(u8, sub, "replace")) {
            var pi: usize = 3;
            while (pi + 1 < args.len) : (pi += 2) {
                var updated = false;
                var i: usize = 0;
                while (i + 1 < items.items.len) : (i += 2) {
                    if (std.mem.eql(u8, items.items[i], args[pi])) {
                        interp.allocator.free(items.items[i + 1]);
                        items.items[i + 1] = try interp.allocator.dupe(u8, args[pi + 1]);
                        updated = true;
                    }
                }
                if (!updated) {
                    try items.append(interp.allocator, try interp.allocator.dupe(u8, args[pi]));
                    try items.append(interp.allocator, try interp.allocator.dupe(u8, args[pi + 1]));
                }
            }
            var views: std.ArrayList([]const u8) = .empty;
            defer views.deinit(interp.allocator);
            for (items.items) |it| try views.append(interp.allocator, it);
            return formatList(interp.allocator, views.items);
        }
        var views: std.ArrayList([]const u8) = .empty;
        defer views.deinit(interp.allocator);
        var i: usize = 0;
        while (i + 1 < items.items.len) : (i += 2) {
            var rm = false;
            for (args[3..]) |rk| {
                if (std.mem.eql(u8, items.items[i], rk)) {
                    rm = true;
                    break;
                }
            }
            if (!rm) {
                try views.append(interp.allocator, items.items[i]);
                try views.append(interp.allocator, items.items[i + 1]);
            }
        }
        const s = try formatList(interp.allocator, views.items);
        if (is_unset) {
            errdefer interp.allocator.free(s);
            try interp.setVar(args[2], s);
        }
        return s;
    } else if (std.mem.eql(u8, sub, "keys") or std.mem.eql(u8, sub, "values") or std.mem.eql(u8, sub, "size")) {
        if (args.len < 3) return interp.fail("wrong # args", .{});
        var items = try splitList(interp.allocator, args[2]);
        defer freeStringList(interp.allocator, &items);
        if (std.mem.eql(u8, sub, "size")) {
            return std.fmt.allocPrint(interp.allocator, "{d}", .{items.items.len / 2});
        }
        const want_val = std.mem.eql(u8, sub, "values");
        var out: std.ArrayList([]const u8) = .empty;
        defer out.deinit(interp.allocator);
        var i: usize = 0;
        while (i + 1 < items.items.len) : (i += 2) {
            try out.append(interp.allocator, items.items[if (want_val) i + 1 else i]);
        }
        return formatList(interp.allocator, out.items);
    } else if (std.mem.eql(u8, sub, "for")) {
        if (args.len != 5) return interp.fail("wrong # args", .{});
        var vars = try splitList(interp.allocator, args[2]);
        defer freeStringList(interp.allocator, &vars);
        var items = try splitList(interp.allocator, args[3]);
        defer freeStringList(interp.allocator, &items);
        var i: usize = 0;
        while (i + 1 < items.items.len) : (i += 2) {
            if (vars.items.len >= 1) try interp.setVar(vars.items[0], items.items[i]);
            if (vars.items.len >= 2) try interp.setVar(vars.items[1], items.items[i + 1]);
            const r = try interp.eval(args[4]);
            interp.allocator.free(r);
        }
        return interp.allocator.dupe(u8, "");
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdInfo(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args", .{});
    const sub = args[1];
    if (std.mem.eql(u8, sub, "exists")) {
        if (args.len != 3) return interp.fail("wrong # args", .{});
        return interp.allocator.dupe(u8, if (interp.getVar(args[2]) != null) "1" else "0");
    } else if (std.mem.eql(u8, sub, "commands") or std.mem.eql(u8, sub, "procs")) {
        const pat = if (args.len >= 3) args[2] else "*";
        const procs_only = std.mem.eql(u8, sub, "procs");
        var out: std.ArrayList([]const u8) = .empty;
        defer out.deinit(interp.allocator);
        var cit = interp.commands.iterator();
        while (cit.next()) |e| {
            if (procs_only and e.value_ptr.*.* != .proc) continue;
            if (globMatchCase(pat, e.key_ptr.*)) try out.append(interp.allocator, e.key_ptr.*);
        }
        return formatList(interp.allocator, out.items);
    } else if (std.mem.eql(u8, sub, "commandtype")) {
        if (args.len != 3) return interp.fail("wrong # args: should be \"info commandtype commandName\"", .{});
        const cname = Interp.normalizeCmdName(args[2]);
        const entry = interp.commands.get(cname) orelse return interp.fail("unknown command \"{s}\"", .{args[2]});
        return interp.allocator.dupe(u8, switch (entry.*) {
            .native => "native",
            .proc => "proc",
        });
    } else if (std.mem.eql(u8, sub, "consts")) {
        const pat = if (args.len >= 3) args[2] else "*";
        const fidx = interp.frames.items.len - 1;
        var out: std.ArrayList([]const u8) = .empty;
        defer out.deinit(interp.allocator);
        var cit = interp.frames.items[fidx].consts.iterator();
        while (cit.next()) |e| {
            if (globMatchCase(pat, e.key_ptr.*)) try out.append(interp.allocator, e.key_ptr.*);
        }
        return formatList(interp.allocator, out.items);
    } else if (std.mem.eql(u8, sub, "globals") or std.mem.eql(u8, sub, "locals") or std.mem.eql(u8, sub, "vars")) {
        const pat = if (args.len >= 3) args[2] else "*";
        const fidx: usize = if (std.mem.eql(u8, sub, "globals")) 0 else interp.frames.items.len - 1;
        var out: std.ArrayList([]const u8) = .empty;
        defer out.deinit(interp.allocator);
        var vit = interp.frames.items[fidx].vars.iterator();
        while (vit.next()) |e| {
            if (std.mem.eql(u8, sub, "locals") and e.value_ptr.* == .link) continue;
            if (globMatchCase(pat, e.key_ptr.*)) try out.append(interp.allocator, e.key_ptr.*);
        }
        return formatList(interp.allocator, out.items);
    } else if (std.mem.eql(u8, sub, "level")) {
        return std.fmt.allocPrint(interp.allocator, "{d}", .{interp.frames.items.len - 1});
    } else if (std.mem.eql(u8, sub, "tclversion")) {
        return interp.allocator.dupe(u8, interp.compat.effectiveVersion());
    } else if (std.mem.eql(u8, sub, "patchlevel")) {
        return interp.allocator.dupe(u8, interp.compat.effectivePatchLevel());
    } else if (std.mem.eql(u8, sub, "script")) {
        return interp.allocator.dupe(u8, interp.current_script);
    }
    return interp.allocator.dupe(u8, "");
}

fn addClockWeekdays(ts: i64, count: i64) i64 {
    var rem = count;
    var cur = ts;
    const step: i64 = if (count >= 0) 86400 else -86400;
    while (rem != 0) {
        cur += step;
        const days = @divFloor(cur, 86400);
        // 1970-01-01 was Thursday (4); Sunday=0, Saturday=6
        const wd = @mod(days + 4, 7);
        if (wd != 0 and wd != 6) {
            rem += if (count > 0) @as(i64, -1) else @as(i64, 1);
        }
    }
    return cur;
}

fn cmdClock(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args", .{});
    const sub = args[1];
    if (std.mem.eql(u8, sub, "seconds")) {
        return std.fmt.allocPrint(interp.allocator, "{d}", .{@divTrunc(platform.realtimeMillis(), 1000)});
    } else if (std.mem.eql(u8, sub, "milliseconds") or std.mem.eql(u8, sub, "clicks")) {
        return std.fmt.allocPrint(interp.allocator, "{d}", .{platform.realtimeMillis()});
    } else if (std.mem.eql(u8, sub, "microseconds")) {
        return std.fmt.allocPrint(interp.allocator, "{d}", .{platform.realtimeMillis() * 1000});
    } else if (std.mem.eql(u8, sub, "monotonic")) {
        return std.fmt.allocPrint(interp.allocator, "{d}", .{platform.monotonicMicros()});
    } else if (std.mem.eql(u8, sub, "add")) {
        if (args.len < 3) return interp.fail("wrong # args: should be \"clock add timeVal ?count unit ...?\"", .{});
        var ts = compat_mod.parseTclInt(args[2], false) orelse return interp.fail("expected integer timeVal", .{});
        var i: usize = 3;
        while (i + 1 < args.len and !std.mem.startsWith(u8, args[i], "-")) : (i += 2) {
            const cnt = compat_mod.parseTclInt(args[i], false) orelse return interp.fail("expected integer count", .{});
            const unit = args[i + 1];
            if (std.mem.startsWith(u8, unit, "second")) {
                ts += cnt;
            } else if (std.mem.startsWith(u8, unit, "minute")) {
                ts += cnt * 60;
            } else if (std.mem.startsWith(u8, unit, "hour")) {
                ts += cnt * 3600;
            } else if (std.mem.startsWith(u8, unit, "day")) {
                ts += cnt * 86400;
            } else if (std.mem.startsWith(u8, unit, "week") and !std.mem.startsWith(u8, unit, "weekday")) {
                ts += cnt * 7 * 86400;
            } else if (std.mem.startsWith(u8, unit, "weekday")) {
                ts = addClockWeekdays(ts, cnt);
            } else {
                return interp.fail("unknown time unit \"{s}\"", .{unit});
            }
        }
        return std.fmt.allocPrint(interp.allocator, "{d}", .{ts});
    } else if (std.mem.eql(u8, sub, "format")) {
        if (args.len < 3) return interp.fail("wrong # args", .{});
        const ts = std.fmt.parseInt(i64, args[2], 10) catch 0;
        var fmt_opt: ?[]const u8 = null;
        var fi: usize = 3;
        while (fi < args.len) : (fi += 1) {
            if (std.mem.eql(u8, args[fi], "-format") and fi + 1 < args.len) {
                fmt_opt = args[fi + 1];
                fi += 1;
            } else if (std.mem.eql(u8, args[fi], "-gmt") and fi + 1 < args.len) {
                fi += 1;
            }
        }
        var buf: [128]u8 = undefined;
        if (fmt_opt) |fmt_s| {
            return interp.allocator.dupe(u8, core.misc.formatStrftimeUtc(&buf, fmt_s, ts, 0));
        }
        return interp.allocator.dupe(u8, core.misc.formatCtimeUtc(&buf, ts));
    } else if (std.mem.eql(u8, sub, "scan")) {
        if (args.len < 3) return interp.fail("wrong # args: should be \"clock scan string ?-base seconds? ?-format fmt? ?-gmt bool?\"", .{});
        const input = args[2];
        var base_ts: i64 = @divTrunc(platform.realtimeMillis(), 1000);
        var si: usize = 3;
        while (si < args.len) : (si += 1) {
            if (std.mem.eql(u8, args[si], "-base") and si + 1 < args.len) {
                base_ts = compat_mod.parseTclInt(args[si + 1], false) orelse return interp.fail("expected integer for -base", .{});
                si += 1;
            } else if ((std.mem.eql(u8, args[si], "-format") or std.mem.eql(u8, args[si], "-gmt") or std.mem.eql(u8, args[si], "-timezone")) and si + 1 < args.len) {
                si += 1;
            }
        }
        const parsed = parseClockScan(input, base_ts) orelse return interp.fail("unable to convert date-time string \"{s}\"", .{input});
        return std.fmt.allocPrint(interp.allocator, "{d}", .{parsed});
    }
    return interp.allocator.dupe(u8, "");
}

fn daysFromCivil(y_in: i64, m: i64, d: i64) i64 {
    const y = y_in - @as(i64, if (m <= 2) 1 else 0);
    const era = @divFloor(if (y >= 0) y else y - 399, 400);
    const yoe = y - era * 400;
    const doy = @divFloor(153 * (m + @as(i64, if (m > 2) -3 else 9)) + 2, 5) + d - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    return era * 146097 + doe - 719468;
}

fn parseMonthAbbr(s: []const u8) ?i64 {
    const names = [_][]const u8{ "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec" };
    if (s.len < 3) return null;
    for (names, 1..) |nm, idx| {
        if (std.ascii.eqlIgnoreCase(s[0..3], nm)) return @intCast(idx);
    }
    return null;
}

fn parseClockScan(raw_in: []const u8, base_ts: i64) ?i64 {
    const s = core.misc.rmSpace(raw_in);
    if (s.len == 0) return null;
    if (std.ascii.eqlIgnoreCase(s, "now")) return base_ts;
    if (std.ascii.eqlIgnoreCase(s, "today")) return @divFloor(base_ts, 86400) * 86400;
    if (std.ascii.eqlIgnoreCase(s, "tomorrow")) return @divFloor(base_ts, 86400) * 86400 + 86400;
    if (std.ascii.eqlIgnoreCase(s, "yesterday")) return @divFloor(base_ts, 86400) * 86400 - 86400;

    // ISO 8601: `YYYY-MM-DD`, `YYYY-MM-DD HH:MM:SS`, `YYYY-MM-DDTHH:MM:SSZ`
    if (s.len >= 10 and s[4] == '-' and s[7] == '-') {
        const y = std.fmt.parseInt(i64, s[0..4], 10) catch return null;
        const m = std.fmt.parseInt(i64, s[5..7], 10) catch return null;
        const d = std.fmt.parseInt(i64, s[8..10], 10) catch return null;
        if (m < 1 or m > 12 or d < 1 or d > 31) return null;
        var hh: i64 = 0;
        var mm: i64 = 0;
        var ss: i64 = 0;
        if (s.len >= 19 and (s[10] == ' ' or s[10] == 'T') and s[13] == ':' and s[16] == ':') {
            hh = std.fmt.parseInt(i64, s[11..13], 10) catch return null;
            mm = std.fmt.parseInt(i64, s[14..16], 10) catch return null;
            ss = std.fmt.parseInt(i64, s[17..19], 10) catch return null;
        }
        return daysFromCivil(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss;
    }

    // `MM/DD/YYYY`
    if (s.len >= 10 and s[2] == '/' and s[5] == '/') {
        const m = std.fmt.parseInt(i64, s[0..2], 10) catch return null;
        const d = std.fmt.parseInt(i64, s[3..5], 10) catch return null;
        const y = std.fmt.parseInt(i64, s[6..10], 10) catch return null;
        if (m < 1 or m > 12 or d < 1 or d > 31) return null;
        return daysFromCivil(y, m, d) * 86400;
    }

    // Relative offsets: `[+-]N units [ago]`
    var it = std.mem.tokenizeScalar(u8, s, ' ');
    const tok1 = it.next() orelse return null;
    if (it.next()) |tok2| {
        if (std.fmt.parseInt(i64, tok1, 10)) |num| {
            const mult: i64 = if (std.ascii.startsWithIgnoreCase(tok2, "second"))
                1
            else if (std.ascii.startsWithIgnoreCase(tok2, "minute"))
                60
            else if (std.ascii.startsWithIgnoreCase(tok2, "hour"))
                3600
            else if (std.ascii.startsWithIgnoreCase(tok2, "day"))
                86400
            else if (std.ascii.startsWithIgnoreCase(tok2, "week"))
                7 * 86400
            else
                0;
            if (mult > 0) {
                const is_ago = if (it.next()) |t3| std.ascii.eqlIgnoreCase(t3, "ago") else false;
                return base_ts + (if (is_ago) -num else num) * mult;
            }
        } else |_| {}
        // `DD Mon YYYY`
        if (parseMonthAbbr(tok2)) |mon| {
            if (it.next()) |yr_s| {
                const d = std.fmt.parseInt(i64, tok1, 10) catch return null;
                const y = std.fmt.parseInt(i64, yr_s, 10) catch return null;
                return daysFromCivil(y, mon, d) * 86400;
            }
        }
    }
    return null;
}

fn cmdTclTimer(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    // Tcl 9.1 monotonic microsecond timer (`tcl::timer` preserves Eggdrop's `timer`!)
    if (args.len < 2) return std.fmt.allocPrint(interp.allocator, "{d}", .{platform.monotonicMicros()});
    if (std.mem.eql(u8, args[1], "now") or std.mem.eql(u8, args[1], "rate")) {
        return std.fmt.allocPrint(interp.allocator, "{d}", .{platform.monotonicMicros()});
    } else if (std.mem.eql(u8, args[1], "elapsed") and args.len >= 3) {
        const t0 = compat_mod.parseTclInt(args[2], false) orelse return interp.fail("expected integer start time", .{});
        return std.fmt.allocPrint(interp.allocator, "{d}", .{@max(platform.monotonicMicros() - t0, 0)});
    }
    return interp.fail("wrong # args: should be \"tcl::timer now|elapsed ?start?\"", .{});
}

fn cmdTimerate(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"timerate script ?time?\"", .{});
    const budget_ms: i64 = if (args.len >= 3) @min(@max(compat_mod.parseTclInt(args[2], false) orelse 50, 1), 200) else 25;
    const t0_us = platform.monotonicMicros();
    const deadline_us = t0_us + budget_ms * 1000;
    var count: usize = 0;
    while (count == 0 or (platform.monotonicMicros() < deadline_us and count < 10_000)) {
        const r = try interp.eval(args[1]);
        interp.allocator.free(r);
        count += 1;
        if (interp.steps + 10 >= interp.max_steps) break;
    }
    const elapsed_us = @max(platform.monotonicMicros() - t0_us, 1);
    const per_iter = @divTrunc(elapsed_us, @as(i64, @intCast(@max(count, 1))));
    return std.fmt.allocPrint(interp.allocator, "{d} µs/# {d} #", .{ per_iter, count });
}

fn resolveTclPath(interp: *Interp, raw: []const u8) Allocator.Error![]u8 {
    if (interp.compat.activeFlags().tilde_expand) {
        return compat_mod.expandTildeAlloc(interp.allocator, raw);
    }
    return interp.allocator.dupe(u8, raw);
}

fn statIsDirectory(path: []const u8) bool {
    const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0) catch return false;
    _ = std.posix.system.close(fd);
    return true;
}

fn fileByteSize(path: []const u8) ?u64 {
    const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch return null;
    defer _ = std.posix.system.close(fd);
    const rc = std.posix.system.lseek(fd, 0, 2); // SEEK_END = 2
    if (std.posix.errno(rc) != .SUCCESS) return null;
    return @intCast(rc);
}

fn cmdFile(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args", .{});
    const sub = args[1];

    if (std.mem.eql(u8, sub, "home")) {
        if (args.len == 2) {
            return compat_mod.expandTildeAlloc(interp.allocator, "~");
        }
        const user_tilde = try std.fmt.allocPrint(interp.allocator, "~{s}", .{args[2]});
        defer interp.allocator.free(user_tilde);
        return compat_mod.expandTildeAlloc(interp.allocator, user_tilde);
    } else if (std.mem.eql(u8, sub, "tildeexpand")) {
        if (args.len != 3) return interp.fail("wrong # args: should be \"file tildeexpand path\"", .{});
        return compat_mod.expandTildeAlloc(interp.allocator, args[2]);
    } else if (std.mem.eql(u8, sub, "tempdir")) {
        const tmp_root = (try compat_mod.getEnvAlloc(interp.allocator, "TMPDIR")) orelse try interp.allocator.dupe(u8, "/tmp");
        defer interp.allocator.free(tmp_root);
        const prefix = if (args.len >= 3) args[2] else "tcl";
        const nonce = platform.monotonicMicros() ^ @as(i64, @bitCast(interp.prng_state));
        const dir_path = try std.fmt.allocPrint(interp.allocator, "{s}/{s}_{x}", .{ std.mem.trimEnd(u8, tmp_root, "/"), prefix, @as(u64, @bitCast(nonce)) });
        errdefer interp.allocator.free(dir_path);
        const dz = try interp.allocator.allocSentinel(u8, dir_path.len, 0);
        defer interp.allocator.free(dz);
        @memcpy(dz, dir_path);
        const rc = std.posix.system.mkdirat(std.posix.AT.FDCWD, dz.ptr, 0o700);
        switch (std.posix.errno(rc)) {
            .SUCCESS, .EXIST => {},
            else => return interp.fail("couldn't create tempdir \"{s}\"", .{dir_path}),
        }
        return dir_path;
    }

    if (args.len < 3) return interp.fail("wrong # args", .{});
    const raw_p = args[2];
    const p = try resolveTclPath(interp, raw_p);
    defer interp.allocator.free(p);

    if (std.mem.eql(u8, sub, "exists")) {
        return interp.allocator.dupe(u8, if (store_backend.fileExists(p) or statIsDirectory(p)) "1" else "0");
    } else if (std.mem.eql(u8, sub, "isfile")) {
        return interp.allocator.dupe(u8, if (store_backend.fileExists(p) and !statIsDirectory(p)) "1" else "0");
    } else if (std.mem.eql(u8, sub, "isdirectory")) {
        return interp.allocator.dupe(u8, if (statIsDirectory(p)) "1" else "0");
    } else if (std.mem.eql(u8, sub, "size")) {
        const sz = fileByteSize(p) orelse return interp.fail("could not read \"{s}\": no such file", .{p});
        return std.fmt.allocPrint(interp.allocator, "{d}", .{sz});
    } else if (std.mem.eql(u8, sub, "dirname")) {
        return interp.allocator.dupe(u8, std.fs.path.dirname(p) orelse ".");
    } else if (std.mem.eql(u8, sub, "tail")) {
        return interp.allocator.dupe(u8, std.fs.path.basename(p));
    } else if (std.mem.eql(u8, sub, "extension")) {
        return interp.allocator.dupe(u8, std.fs.path.extension(p));
    } else if (std.mem.eql(u8, sub, "rootname")) {
        const ext = std.fs.path.extension(p);
        return interp.allocator.dupe(u8, p[0 .. p.len - ext.len]);
    } else if (std.mem.eql(u8, sub, "join")) {
        return std.fs.path.join(interp.allocator, args[2..]);
    } else if (std.mem.eql(u8, sub, "normalize")) {
        return interp.allocator.dupe(u8, p);
    } else if (std.mem.eql(u8, sub, "split")) {
        var parts: std.ArrayList([]const u8) = .empty;
        defer parts.deinit(interp.allocator);
        if (std.mem.startsWith(u8, p, "/")) try parts.append(interp.allocator, "/");
        var it = std.mem.tokenizeScalar(u8, p, '/');
        while (it.next()) |seg| try parts.append(interp.allocator, seg);
        return formatList(interp.allocator, parts.items);
    } else if (std.mem.eql(u8, sub, "mkdir")) {
        for (args[2..]) |dir_raw| {
            const dp = try resolveTclPath(interp, dir_raw);
            defer interp.allocator.free(dp);
            const dz = try interp.allocator.allocSentinel(u8, dp.len, 0);
            defer interp.allocator.free(dz);
            @memcpy(dz, dp);
            const rc = std.posix.system.mkdirat(std.posix.AT.FDCWD, dz.ptr, 0o755);
            switch (std.posix.errno(rc)) {
                .SUCCESS, .EXIST => {},
                else => return interp.fail("can't create directory \"{s}\"", .{dp}),
            }
        }
        return interp.allocator.dupe(u8, "");
    } else if (std.mem.eql(u8, sub, "delete")) {
        var di: usize = 2;
        while (di < args.len and (std.mem.eql(u8, args[di], "-force") or std.mem.eql(u8, args[di], "--"))) : (di += 1) {
            if (std.mem.eql(u8, args[di], "--")) {
                di += 1;
                break;
            }
        }
        for (args[di..]) |del_raw| {
            const dp = try resolveTclPath(interp, del_raw);
            defer interp.allocator.free(dp);
            const dz = try interp.allocator.allocSentinel(u8, dp.len, 0);
            defer interp.allocator.free(dz);
            @memcpy(dz, dp);
            const rc = std.posix.system.unlinkat(std.posix.AT.FDCWD, dz.ptr, 0);
            if (std.posix.errno(rc) != .SUCCESS) {
                _ = std.posix.system.unlinkat(std.posix.AT.FDCWD, dz.ptr, std.posix.AT.REMOVEDIR);
            }
        }
        return interp.allocator.dupe(u8, "");
    }
    return interp.allocator.dupe(u8, "0");
}

fn cmdReadFile(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    // Tcl 9.1 stdlib: readFile filename ?text|binary?
    if (args.len < 2 or args.len > 3) return interp.fail("wrong # args: should be \"readFile fileName ?encoding?\"", .{});
    const path = try resolveTclPath(interp, args[1]);
    defer interp.allocator.free(path);
    const raw = store_backend.readFileAlloc(interp.allocator, path, 16 * 1024 * 1024) catch |err| {
        return interp.fail("couldn't read \"{s}\": {s}", .{ path, @errorName(err) });
    };
    defer interp.allocator.free(raw);
    const is_bin = args.len == 3 and (std.mem.eql(u8, args[2], "binary") or std.mem.eql(u8, args[2], "iso8859-1"));
    if (is_bin) return interp.allocator.dupe(u8, raw);
    return compat_mod.applyEncodingProfile(interp.allocator, raw, interp.compat.defaultProfile()) catch {
        return interp.fail("error reading \"{s}\": invalid UTF-8 sequence under -profile strict", .{path});
    };
}

fn cmdWriteFile(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    // Tcl 9.1 stdlib: writeFile filename ?text|binary? data
    if (args.len != 3 and args.len != 4) return interp.fail("wrong # args: should be \"writeFile fileName ?encoding? data\"", .{});
    const path = try resolveTclPath(interp, args[1]);
    defer interp.allocator.free(path);
    const data = args[args.len - 1];
    store_backend.atomicWriteFile(interp.allocator, path, data, 0o644) catch |err| {
        return interp.fail("couldn't write \"{s}\": {s}", .{ path, @errorName(err) });
    };
    return interp.allocator.dupe(u8, "");
}

fn cmdPackage(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args", .{});
    const sub = args[1];
    if (std.mem.eql(u8, sub, "provide") and args.len >= 3) {
        const ver = if (args.len >= 4) args[3] else "1.0";
        const kdup = try interp.allocator.dupe(u8, args[2]);
        errdefer interp.allocator.free(kdup);
        const vdup = try interp.allocator.dupe(u8, ver);
        if (interp.packages.fetchRemove(args[2])) |old| {
            interp.allocator.free(old.key);
            interp.allocator.free(old.value);
        }
        try interp.packages.put(interp.allocator, kdup, vdup);
        return interp.allocator.dupe(u8, ver);
    } else if (std.mem.eql(u8, sub, "names")) {
        var out: std.ArrayList([]const u8) = .empty;
        defer out.deinit(interp.allocator);
        try out.append(interp.allocator, "Tcl");
        var pit = interp.packages.iterator();
        while (pit.next()) |e| try out.append(interp.allocator, e.key_ptr.*);
        return formatList(interp.allocator, out.items);
    } else if (std.mem.eql(u8, sub, "require") and args.len >= 3) {
        var idx: usize = 2;
        var exact = false;
        if (std.mem.eql(u8, args[idx], "-exact")) {
            exact = true;
            idx += 1;
        }
        if (idx >= args.len) return interp.fail("wrong # args", .{});
        const pkg = args[idx];
        const reqs = args[idx + 1 ..];
        if (std.mem.eql(u8, pkg, "Tcl")) {
            const eff_ver = interp.compat.effectivePatchLevel();
            if (reqs.len == 0 or compat_mod.versionSatisfies(eff_ver, reqs, exact)) {
                return interp.allocator.dupe(u8, eff_ver);
            }
            if (interp.compat.activeFlags().package_tcl8_shim and
                compat_mod.isLegacyTcl8Req(reqs) and
                compat_mod.versionSatisfies(compat_mod.TCL8_PATCH_LEVEL, reqs, exact))
            {
                try interp.compat.activateTcl8InCurrentScope(interp.allocator, interp.current_script);
                try interp.compat.recordDetection(interp.allocator, interp.current_script, .tcl8, "runtime package require Tcl 8.x");
                try interp.syncVersionGlobals();
                return interp.allocator.dupe(u8, compat_mod.TCL8_PATCH_LEVEL);
            }
            return interp.fail("version conflict for package \"Tcl\": have {s}, need {s}", .{ eff_ver, reqs[0] });
        }
        if (interp.packages.get(pkg)) |v| {
            if (reqs.len > 0 and !compat_mod.versionSatisfies(v, reqs, exact)) {
                return interp.fail("version conflict for package \"{s}\": have {s}, need {s}", .{ pkg, v, reqs[0] });
            }
            return interp.allocator.dupe(u8, v);
        }
        if (try loadBuiltinPackage(interp, pkg, reqs, exact)) |ver| {
            return ver;
        }
        return interp.fail("can't find package {s}", .{pkg});
    } else if (std.mem.eql(u8, sub, "vsatisfies") and args.len >= 4) {
        return interp.allocator.dupe(u8, if (compat_mod.versionSatisfies(args[2], args[3..], false)) "1" else "0");
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdPuts(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var no_nl = false;
    var i: usize = 1;
    if (i < args.len and std.mem.eql(u8, args[i], "-nonewline")) {
        no_nl = true;
        i += 1;
    }
    if (i + 2 == args.len - 1 and std.mem.eql(u8, args[args.len - 1], "nonewline")) {
        if (!interp.compat.activeFlags().legacy_commands) {
            return interp.fail("bad argument \"nonewline\": removed in Tcl 9 (use -nonewline)", .{});
        }
        no_nl = true;
    }
    const eff_end = if (no_nl and args.len > i + 1 and std.mem.eql(u8, args[args.len - 1], "nonewline")) args.len - 1 else args.len;
    if (i + 1 < eff_end) {
        const chan_id = args[i];
        const msg = args[i + 1];
        if (!std.mem.eql(u8, chan_id, "stdout") and !std.mem.eql(u8, chan_id, "stderr")) {
            const ch = interp.channels.getPtr(chan_id) orelse return interp.fail("can not find channel named \"{s}\"", .{chan_id});
            if (!ch.writable) return interp.fail("channel \"{s}\" wasn't opened for writing", .{chan_id});
            chanWriteAll(ch, msg) catch |err| return interp.fail("error writing \"{s}\": {s}", .{ chan_id, @errorName(err) });
            if (!no_nl) chanWriteAll(ch, "\n") catch |err| return interp.fail("error writing \"{s}\": {s}", .{ chan_id, @errorName(err) });
            return interp.allocator.dupe(u8, "");
        }
        try interp.stdout_buf.appendSlice(interp.allocator, msg);
        if (!no_nl) try interp.stdout_buf.append(interp.allocator, '\n');
        if (interp.stdout_fn) |f| f(interp.stdout_ctx, msg);
        return interp.allocator.dupe(u8, "");
    }
    const msg = if (i < eff_end) args[i] else "";
    try interp.stdout_buf.appendSlice(interp.allocator, msg);
    if (!no_nl) try interp.stdout_buf.append(interp.allocator, '\n');
    if (interp.stdout_fn) |f| f(interp.stdout_ctx, msg);
    return interp.allocator.dupe(u8, "");
}

fn freeTclChannel(allocator: Allocator, ch: *TclChannel) void {
    if (ch.tls) |t| {
        if (ch.fd >= 0) t.closeNotify(ch.fd) catch {};
        t.deinit();
        allocator.destroy(t);
        ch.tls = null;
    }
    if (ch.tls_ctx) |tc| {
        tc.deinit();
        allocator.destroy(tc);
        ch.tls_ctx = null;
    }
    if (ch.fd >= 0) {
        _ = std.posix.system.close(ch.fd);
        ch.fd = -1;
    }
    allocator.free(ch.encoding);
    if (ch.server_cmd) |s| allocator.free(s);
    if (ch.readable_cmd) |s| allocator.free(s);
    if (ch.writable_cmd) |s| allocator.free(s);
}

fn chanWriteAll(ch: *TclChannel, data: []const u8) !void {
    if (ch.tls) |t| {
        var off: usize = 0;
        while (off < data.len) {
            const nw = try t.writePlaintext(ch.fd, data[off..]);
            if (nw > 0) {
                off += nw;
            } else {
                var pfd = [_]std.posix.pollfd{.{ .fd = ch.fd, .events = std.posix.POLL.OUT, .revents = 0 }};
                _ = try std.posix.poll(&pfd, 200);
            }
        }
        _ = t.flush(ch.fd) catch {};
        return;
    }
    var off: usize = 0;
    while (off < data.len) {
        const rc = std.posix.system.write(ch.fd, data[off..].ptr, data.len - off);
        switch (std.posix.errno(rc)) {
            .SUCCESS => {
                const n: usize = @intCast(rc);
                if (n == 0) return error.WriteFailed;
                off += n;
            },
            .INTR => continue,
            .AGAIN => {
                if (ch.nonblocking) break;
                var pfd = [_]std.posix.pollfd{.{ .fd = ch.fd, .events = std.posix.POLL.OUT, .revents = 0 }};
                _ = std.posix.poll(&pfd, 200) catch return error.WriteFailed;
            },
            else => return error.WriteFailed,
        }
    }
}

fn chanReadSome(ch: *TclChannel, buf: []u8) !?usize {
    if (ch.tls) |t| {
        for (0..40) |_| {
            switch (try t.readPlaintext(ch.fd, buf)) {
                .data => |n| return n,
                .eof => {
                    ch.eof = true;
                    return 0;
                },
                .would_block => {
                    if (ch.nonblocking) return null;
                    var pfd = [_]std.posix.pollfd{.{ .fd = ch.fd, .events = std.posix.POLL.IN, .revents = 0 }};
                    const pr = try std.posix.poll(&pfd, 50);
                    if (pr == 0) return null;
                },
            }
        }
        return null;
    }
    while (true) {
        if (std.posix.read(ch.fd, buf)) |n| {
            if (n == 0) ch.eof = true;
            return n;
        } else |err| switch (err) {
            error.WouldBlock => {
                if (!ch.is_socket or ch.nonblocking) return null;
                var pfd = [_]std.posix.pollfd{.{ .fd = ch.fd, .events = std.posix.POLL.IN, .revents = 0 }};
                const pr = std.posix.poll(&pfd, 250) catch return null;
                if (pr <= 0) return null;
            },
            else => return err,
        }
    }
}

fn writeFdAll(fd: std.posix.fd_t, data: []const u8) !void {
    var off: usize = 0;
    while (off < data.len) {
        const rc = std.posix.system.write(fd, data[off..].ptr, data.len - off);
        switch (std.posix.errno(rc)) {
            .SUCCESS => {
                const n: usize = @intCast(rc);
                if (n == 0) return error.WriteFailed;
                off += n;
            },
            .INTR => continue,
            else => return error.WriteFailed,
        }
    }
}

fn cmdOpen(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2 or args.len > 4) return interp.fail("wrong # args: should be \"open fileName ?access? ?permissions?\"", .{});
    const path = try resolveTclPath(interp, args[1]);
    defer interp.allocator.free(path);
    const mode = if (args.len >= 3) args[2] else "r";
    const perm_i = if (args.len == 4) (compat_mod.parseTclInt(args[3], true) orelse 0o644) else 0o644;
    const perm: std.posix.mode_t = @intCast(@max(perm_i, 0));

    var flags: std.posix.O = .{ .CLOEXEC = true };
    var writable = false;
    var is_bin = false;
    var base_mode = mode;
    if (std.mem.endsWith(u8, mode, "b")) {
        is_bin = true;
        base_mode = mode[0 .. mode.len - 1];
    }
    if (std.mem.eql(u8, base_mode, "r")) {
        flags.ACCMODE = .RDONLY;
    } else if (std.mem.eql(u8, base_mode, "r+")) {
        flags.ACCMODE = .RDWR;
        writable = true;
    } else if (std.mem.eql(u8, base_mode, "w")) {
        flags.ACCMODE = .WRONLY;
        flags.CREAT = true;
        flags.TRUNC = true;
        writable = true;
    } else if (std.mem.eql(u8, base_mode, "w+")) {
        flags.ACCMODE = .RDWR;
        flags.CREAT = true;
        flags.TRUNC = true;
        writable = true;
    } else if (std.mem.eql(u8, base_mode, "a")) {
        flags.ACCMODE = .WRONLY;
        flags.CREAT = true;
        flags.APPEND = true;
        writable = true;
    } else if (std.mem.eql(u8, base_mode, "a+")) {
        flags.ACCMODE = .RDWR;
        flags.CREAT = true;
        flags.APPEND = true;
        writable = true;
    } else {
        flags.ACCMODE = .RDONLY;
    }

    const fd = std.posix.openat(std.posix.AT.FDCWD, path, flags, perm) catch |err| {
        return interp.fail("couldn't open \"{s}\": {s}", .{ path, @errorName(err) });
    };
    const cid = try std.fmt.allocPrint(interp.allocator, "file{d}", .{interp.next_chan_id});
    interp.next_chan_id += 1;
    errdefer interp.allocator.free(cid);
    const enc = try interp.allocator.dupe(u8, if (is_bin) "binary" else "utf-8");
    errdefer interp.allocator.free(enc);

    try interp.channels.put(interp.allocator, cid, .{
        .fd = fd,
        .eof = false,
        .writable = writable,
        .binary = is_bin,
        .profile = if (is_bin) .tcl8 else interp.compat.defaultProfile(),
        .encoding = enc,
    });
    return interp.allocator.dupe(u8, cid);
}

fn cmdClose(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2 or args.len > 3) return interp.fail("wrong # args: should be \"close channelId ?direction?\"", .{});
    var kv = interp.channels.fetchRemove(args[1]) orelse return interp.fail("can not find channel named \"{s}\"", .{args[1]});
    freeTclChannel(interp.allocator, &kv.value);
    interp.allocator.free(kv.key);
    return interp.allocator.dupe(u8, "");
}

fn cmdGets(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2 or args.len > 3) return interp.fail("wrong # args: should be \"gets channelId ?varName?\"", .{});
    const ch = interp.channels.getPtr(args[1]) orelse return interp.fail("can not find channel named \"{s}\"", .{args[1]});

    var line: std.ArrayList(u8) = .empty;
    defer line.deinit(interp.allocator);
    var byte: [1]u8 = undefined;
    var got_any = false;
    while (true) {
        const n_opt = chanReadSome(ch, &byte) catch |err| return interp.fail("error reading \"{s}\": {s}", .{ args[1], @errorName(err) });
        const n = n_opt orelse break;
        if (n == 0) break;
        got_any = true;
        if (byte[0] == '\n') break;
        try line.append(interp.allocator, byte[0]);
    }
    if (line.items.len > 0 and line.items[line.items.len - 1] == '\r') {
        line.items.len -= 1;
    }
    const decoded = compat_mod.applyEncodingProfile(interp.allocator, line.items, if (ch.binary) .tcl8 else ch.profile) catch {
        return interp.fail("error reading \"{s}\": invalid UTF-8 sequence under -profile strict", .{args[1]});
    };
    defer interp.allocator.free(decoded);

    if (args.len == 3) {
        try interp.setVar(args[2], decoded);
        if (!got_any and decoded.len == 0) {
            return interp.allocator.dupe(u8, "-1");
        }
        return std.fmt.allocPrint(interp.allocator, "{d}", .{decoded.len});
    }
    return interp.allocator.dupe(u8, decoded);
}

fn cmdRead(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var no_nl = false;
    var i: usize = 1;
    if (i < args.len and std.mem.eql(u8, args[i], "-nonewline")) {
        no_nl = true;
        i += 1;
    }
    if (i >= args.len) return interp.fail("wrong # args: should be \"read ?-nonewline? channelId ?numBytes?\"", .{});
    const ch = interp.channels.getPtr(args[i]) orelse return interp.fail("can not find channel named \"{s}\"", .{args[i]});
    var max_bytes: usize = 16 * 1024 * 1024;
    if (i + 1 < args.len) {
        if (std.mem.eql(u8, args[i + 1], "nonewline")) {
            if (!interp.compat.activeFlags().legacy_commands) {
                return interp.fail("bad argument \"nonewline\": removed in Tcl 9 (use read -nonewline)", .{});
            }
            no_nl = true;
        } else {
            max_bytes = std.fmt.parseUnsigned(usize, args[i + 1], 10) catch std.math.maxInt(usize);
        }
    }

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(interp.allocator);
    var buf: [4096]u8 = undefined;
    while (out.items.len < max_bytes) {
        const want = @min(buf.len, max_bytes - out.items.len);
        const n_opt = chanReadSome(ch, buf[0..want]) catch |err| return interp.fail("error reading \"{s}\": {s}", .{ args[i], @errorName(err) });
        const n = n_opt orelse break;
        if (n == 0) break;
        try out.appendSlice(interp.allocator, buf[0..n]);
        if (ch.nonblocking) break;
    }
    if (no_nl and out.items.len > 0 and out.items[out.items.len - 1] == '\n') {
        out.items.len -= 1;
    }
    return compat_mod.applyEncodingProfile(interp.allocator, out.items, if (ch.binary) .tcl8 else ch.profile) catch {
        return interp.fail("error reading \"{s}\": invalid UTF-8 sequence under -profile strict", .{args[i]});
    };
}

fn cmdEof(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args: should be \"eof channelId\"", .{});
    const ch = interp.channels.getPtr(args[1]) orelse return interp.fail("can not find channel named \"{s}\"", .{args[1]});
    return interp.allocator.dupe(u8, if (ch.eof) "1" else "0");
}

fn cmdFlush(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args: should be \"flush channelId\"", .{});
    if (!std.mem.eql(u8, args[1], "stdout") and !std.mem.eql(u8, args[1], "stderr") and !interp.channels.contains(args[1])) {
        return interp.fail("can not find channel named \"{s}\"", .{args[1]});
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdFconfigure(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"fconfigure channelId ?optionName? ?value? ...\"", .{});
    const chan_id = args[1];
    const ch = interp.channels.getPtr(chan_id) orelse {
        if (std.mem.eql(u8, chan_id, "stdout") or std.mem.eql(u8, chan_id, "stderr") or std.mem.eql(u8, chan_id, "stdin")) {
            return interp.allocator.dupe(u8, if (args.len == 3 and std.mem.eql(u8, args[2], "-profile")) interp.compat.defaultProfile().name() else "");
        }
        return interp.fail("can not find channel named \"{s}\"", .{chan_id});
    };
    if (args.len == 3) {
        const opt = args[2];
        if (std.mem.eql(u8, opt, "-profile")) return interp.allocator.dupe(u8, ch.profile.name());
        if (std.mem.eql(u8, opt, "-encoding")) return interp.allocator.dupe(u8, ch.encoding);
        if (std.mem.eql(u8, opt, "-translation")) return interp.allocator.dupe(u8, if (ch.binary) "binary" else "auto");
        if (std.mem.eql(u8, opt, "-buffering")) return interp.allocator.dupe(u8, "full");
        if (std.mem.eql(u8, opt, "-blocking")) return interp.allocator.dupe(u8, if (ch.nonblocking) "0" else "1");
        if (std.mem.eql(u8, opt, "-sockname")) {
            return std.fmt.allocPrint(interp.allocator, "127.0.0.1 127.0.0.1 {d}", .{ch.local_port});
        }
        return interp.fail("bad option \"{s}\"", .{opt});
    }
    var i: usize = 2;
    while (i + 1 < args.len) : (i += 2) {
        const opt = args[i];
        const val = args[i + 1];
        if (std.mem.eql(u8, opt, "-profile")) {
            ch.profile = compat_mod.EncodingProfile.parse(val) orelse return interp.fail("bad value for -profile: must be strict, replace, or tcl8", .{});
        } else if (std.mem.eql(u8, opt, "-blocking")) {
            ch.nonblocking = std.mem.eql(u8, val, "0") or std.ascii.eqlIgnoreCase(val, "false");
        } else if (std.mem.eql(u8, opt, "-encoding")) {
            const dup = try interp.allocator.dupe(u8, val);
            interp.allocator.free(ch.encoding);
            ch.encoding = dup;
            if (std.mem.eql(u8, val, "binary") or std.mem.eql(u8, val, "iso8859-1")) {
                ch.binary = true;
                ch.profile = .tcl8;
            } else {
                ch.binary = false;
            }
        } else if (std.mem.eql(u8, opt, "-translation")) {
            if (std.mem.eql(u8, val, "binary")) {
                ch.binary = true;
                const dup = try interp.allocator.dupe(u8, "binary");
                interp.allocator.free(ch.encoding);
                ch.encoding = dup;
                ch.profile = .tcl8;
            }
        }
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdChan(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"chan subcommand ?arg ...?\"", .{});
    const sub = args[1];
    if (std.mem.eql(u8, sub, "names")) {
        var out: std.ArrayList([]const u8) = .empty;
        defer out.deinit(interp.allocator);
        try out.appendSlice(interp.allocator, &.{ "stdin", "stdout", "stderr" });
        var it = interp.channels.iterator();
        while (it.next()) |e| try out.append(interp.allocator, e.key_ptr.*);
        return formatList(interp.allocator, out.items);
    } else if (std.mem.eql(u8, sub, "isbinary")) {
        if (args.len != 3) return interp.fail("wrong # args: should be \"chan isbinary channelId\"", .{});
        const ch = interp.channels.getPtr(args[2]) orelse return interp.fail("can not find channel named \"{s}\"", .{args[2]});
        return interp.allocator.dupe(u8, if (ch.binary) "1" else "0");
    } else if (std.mem.eql(u8, sub, "configure")) {
        var fwd: std.ArrayList([]const u8) = .empty;
        defer fwd.deinit(interp.allocator);
        try fwd.append(interp.allocator, "fconfigure");
        for (args[2..]) |a| try fwd.append(interp.allocator, a);
        return cmdFconfigure(interp, null, fwd.items);
    } else if (std.mem.eql(u8, sub, "gets")) {
        return cmdGets(interp, null, args[1..]);
    } else if (std.mem.eql(u8, sub, "read")) {
        return cmdRead(interp, null, args[1..]);
    } else if (std.mem.eql(u8, sub, "puts")) {
        return cmdPuts(interp, null, args[1..]);
    } else if (std.mem.eql(u8, sub, "close")) {
        return cmdClose(interp, null, args[1..]);
    } else if (std.mem.eql(u8, sub, "eof")) {
        return cmdEof(interp, null, args[1..]);
    } else if (std.mem.eql(u8, sub, "flush")) {
        return cmdFlush(interp, null, args[1..]);
    }
    return interp.fail("unknown or bad subcommand \"{s}\"", .{sub});
}

fn cmdEncoding(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"encoding subcommand ?arg ...?\"", .{});
    const sub = args[1];
    if (std.mem.eql(u8, sub, "profiles")) {
        return interp.allocator.dupe(u8, "strict tcl8 replace");
    } else if (std.mem.eql(u8, sub, "system")) {
        return interp.allocator.dupe(u8, "utf-8");
    } else if (std.mem.eql(u8, sub, "names")) {
        return interp.allocator.dupe(u8, "utf-8 utf-16 utf-32 ascii iso8859-1 binary");
    } else if (std.mem.eql(u8, sub, "convertfrom") or std.mem.eql(u8, sub, "convertto")) {
        const is_from = std.mem.eql(u8, sub, "convertfrom");
        var prof: compat_mod.EncodingProfile = interp.compat.defaultProfile();
        var i: usize = 2;
        if (i + 1 < args.len and std.mem.eql(u8, args[i], "-profile")) {
            prof = compat_mod.EncodingProfile.parse(args[i + 1]) orelse return interp.fail("bad profile \"{s}\"", .{args[i + 1]});
            i += 2;
        }
        if (i >= args.len) return interp.fail("wrong # args", .{});
        const enc = if (i + 2 == args.len) args[i] else "utf-8";
        const data = args[args.len - 1];

        if (std.mem.eql(u8, enc, "binary")) {
            return interp.allocator.dupe(u8, data);
        } else if (std.mem.eql(u8, enc, "utf-8")) {
            return compat_mod.applyEncodingProfile(interp.allocator, data, prof) catch {
                return interp.fail("invalid UTF-8 sequence under -profile strict", .{});
            };
        } else if (std.mem.eql(u8, enc, "iso8859-1") or std.mem.eql(u8, enc, "latin1")) {
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(interp.allocator);
            if (is_from) {
                for (data) |b| {
                    var ubuf: [4]u8 = undefined;
                    const n = std.unicode.utf8Encode(@as(u21, b), &ubuf) catch 0;
                    try out.appendSlice(interp.allocator, ubuf[0..n]);
                }
            } else {
                const validated = compat_mod.applyEncodingProfile(interp.allocator, data, if (prof == .strict) .strict else .replace) catch {
                    return interp.fail("invalid UTF-8 sequence under -profile strict", .{});
                };
                defer interp.allocator.free(validated);
                var vit = std.unicode.Utf8View.initUnchecked(validated).iterator();
                while (vit.nextCodepoint()) |cp| {
                    if (cp <= 0xFF) {
                        try out.append(interp.allocator, @intCast(cp));
                    } else if (prof == .strict) {
                        return interp.fail("unexpected character outside iso8859-1 under -profile strict", .{});
                    } else {
                        try out.append(interp.allocator, '?');
                    }
                }
            }
            return out.toOwnedSlice(interp.allocator);
        } else if (std.mem.eql(u8, enc, "ascii")) {
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(interp.allocator);
            if (is_from) {
                for (data) |b| {
                    if (b < 0x80) {
                        try out.append(interp.allocator, b);
                    } else if (prof == .strict) {
                        return interp.fail("invalid ASCII byte under -profile strict", .{});
                    } else if (prof == .replace) {
                        try out.appendSlice(interp.allocator, "\xef\xbf\xbd");
                    } else {
                        try out.append(interp.allocator, b);
                    }
                }
            } else {
                const validated = compat_mod.applyEncodingProfile(interp.allocator, data, if (prof == .strict) .strict else .replace) catch {
                    return interp.fail("invalid UTF-8 sequence under -profile strict", .{});
                };
                defer interp.allocator.free(validated);
                var vit = std.unicode.Utf8View.initUnchecked(validated).iterator();
                while (vit.nextCodepoint()) |cp| {
                    if (cp < 0x80) {
                        try out.append(interp.allocator, @intCast(cp));
                    } else if (prof == .strict) {
                        return interp.fail("character outside ascii range under -profile strict", .{});
                    } else {
                        try out.append(interp.allocator, '?');
                    }
                }
            }
            return out.toOwnedSlice(interp.allocator);
        }
        return interp.fail("unknown encoding \"{s}\"", .{enc});
    }
    return interp.fail("unknown or bad subcommand \"{s}\"", .{sub});
}

fn cmdTrace(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"trace option ?arg ...?\"", .{});
    const sub = args[1];
    if (std.mem.eql(u8, sub, "variable") or std.mem.eql(u8, sub, "vdelete") or std.mem.eql(u8, sub, "vinfo")) {
        if (!interp.compat.activeFlags().legacy_commands) {
            return interp.fail("bad option \"{s}\": removed in Tcl 9 (use trace add|remove|info)", .{sub});
        }
    }
    if (std.mem.eql(u8, sub, "variable") and args.len >= 5) {
        try interp.var_traces.append(interp.allocator, .{
            .var_name = try interp.allocator.dupe(u8, std.mem.trimStart(u8, args[2], ":")),
            .ops = try interp.allocator.dupe(u8, args[3]),
            .cmd_prefix = try interp.allocator.dupe(u8, args[4]),
        });
        return interp.allocator.dupe(u8, "");
    } else if (std.mem.eql(u8, sub, "add") and args.len >= 6) {
        if (std.mem.eql(u8, args[2], "variable")) {
            try interp.var_traces.append(interp.allocator, .{
                .var_name = try interp.allocator.dupe(u8, std.mem.trimStart(u8, args[3], ":")),
                .ops = try interp.allocator.dupe(u8, args[4]),
                .cmd_prefix = try interp.allocator.dupe(u8, args[5]),
            });
        }
        return interp.allocator.dupe(u8, "");
    } else if ((std.mem.eql(u8, sub, "vdelete") or std.mem.eql(u8, sub, "remove")) and args.len >= 4) {
        const is_rm = std.mem.eql(u8, sub, "remove");
        const target = std.mem.trimStart(u8, if (is_rm and args.len >= 5) args[3] else args[2], ":");
        const ops_opt: ?[]const u8 = if (is_rm and args.len >= 6) args[4] else if (!is_rm and args.len >= 4) args[3] else null;
        const cmd_opt: ?[]const u8 = if (is_rm and args.len >= 6) args[5] else if (!is_rm and args.len >= 5) args[4] else null;
        var i: usize = 0;
        while (i < interp.var_traces.items.len) {
            const vt = interp.var_traces.items[i];
            const match_name = std.mem.eql(u8, vt.var_name, target);
            const match_cmd = if (cmd_opt) |c| std.mem.eql(u8, vt.cmd_prefix, c) else true;
            const match_ops = if (ops_opt) |o| std.mem.eql(u8, vt.ops, o) else true;
            if (match_name and match_cmd and match_ops) {
                var old = interp.var_traces.orderedRemove(i);
                old.deinit(interp.allocator);
            } else i += 1;
        }
        return interp.allocator.dupe(u8, "");
    } else if ((std.mem.eql(u8, sub, "info") or std.mem.eql(u8, sub, "vinfo")) and args.len >= 3) {
        const target = std.mem.trimStart(u8, if (std.mem.eql(u8, sub, "info") and args.len >= 4) args[3] else args[2], ":");
        var out: std.ArrayList([]const u8) = .empty;
        defer out.deinit(interp.allocator);
        for (interp.var_traces.items) |vt| {
            if (std.mem.eql(u8, vt.var_name, target)) {
                try out.append(interp.allocator, vt.cmd_prefix);
            }
        }
        return formatList(interp.allocator, out.items);
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdTime(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2 or args.len > 3) return interp.fail("wrong # args", .{});
    const iters: usize = if (args.len == 3) std.fmt.parseUnsigned(usize, args[2], 10) catch 1 else 1;
    const t0 = platform.monotonicMicros();
    for (0..iters) |_| {
        const r = try interp.eval(args[1]);
        interp.allocator.free(r);
    }
    const dt_us = @max(platform.monotonicMicros() - t0, 0);
    return std.fmt.allocPrint(interp.allocator, "{d} microseconds per iteration", .{@divTrunc(dt_us, @as(i64, @intCast(@max(iters, 1))))});
}

fn setCompatFlagByName(flags: *compat_mod.CompatFlags, name: []const u8, val: bool) bool {
    if (std.mem.eql(u8, name, "octal") or std.mem.eql(u8, name, "legacy_octal")) {
        flags.legacy_octal = val;
    } else if (std.mem.eql(u8, name, "tilde") or std.mem.eql(u8, name, "tilde_expand")) {
        flags.tilde_expand = val;
    } else if (std.mem.eql(u8, name, "io") or std.mem.eql(u8, name, "permissive_io")) {
        flags.permissive_io_encoding = val;
    } else if (std.mem.eql(u8, name, "commands") or std.mem.eql(u8, name, "legacy_commands")) {
        flags.legacy_commands = val;
    } else if (std.mem.eql(u8, name, "package") or std.mem.eql(u8, name, "package_tcl8_shim")) {
        flags.package_tcl8_shim = val;
    } else if (std.mem.eql(u8, name, "ns_fallback") or std.mem.eql(u8, name, "global_ns_fallback")) {
        flags.global_ns_fallback = val;
    } else if (std.mem.eql(u8, name, "version") or std.mem.eql(u8, name, "emulate_tcl8_version")) {
        flags.emulate_tcl8_version = val;
    } else {
        return false;
    }
    return true;
}

fn cmdTclCompat(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"tcl::compat subcommand ?arg ...?\"", .{});
    const sub = args[1];

    if (std.mem.eql(u8, sub, "mode")) {
        if (args.len == 2) return interp.allocator.dupe(u8, @tagName(interp.compat.mode));
        const m = compat_mod.parseCompatMode(args[2]) orelse return interp.fail("bad compat mode \"{s}\": must be auto, tcl9_strict, or tcl8", .{args[2]});
        try interp.setCompatMode(m);
        return interp.allocator.dupe(u8, @tagName(interp.compat.mode));
    } else if (std.mem.eql(u8, sub, "version")) {
        return interp.allocator.dupe(u8, compat_mod.TCL_PATCH_LEVEL);
    } else if (std.mem.eql(u8, sub, "active")) {
        return interp.allocator.dupe(u8, if (interp.compat.activeFlags().anyActive()) "1" else "0");
    } else if (std.mem.eql(u8, sub, "scripts")) {
        var views: std.ArrayList([]const u8) = .empty;
        defer views.deinit(interp.allocator);
        for (interp.compat.legacy_scripts.items) |s| try views.append(interp.allocator, s);
        return formatList(interp.allocator, views.items);
    } else if (std.mem.eql(u8, sub, "enable") or std.mem.eql(u8, sub, "disable")) {
        if (args.len != 3) return interp.fail("wrong # args: should be \"tcl::compat {s} feature\"", .{sub});
        const enable = std.mem.eql(u8, sub, "enable");
        if (!setCompatFlagByName(interp.compat.activeFlagsPtr(), args[2], enable)) {
            return interp.fail("unknown compat feature \"{s}\": must be octal, tilde, io, commands, package, ns_fallback, or version", .{args[2]});
        }
        try interp.syncVersionGlobals();
        return interp.allocator.dupe(u8, if (enable) "1" else "0");
    } else if (std.mem.eql(u8, sub, "eval")) {
        var target_mode: CompatMode = .tcl8;
        var si: usize = 2;
        if (si + 1 < args.len and (std.mem.eql(u8, args[si], "-version") or std.mem.eql(u8, args[si], "-mode"))) {
            target_mode = compat_mod.parseCompatMode(args[si + 1]) orelse return interp.fail("bad compat version \"{s}\"", .{args[si + 1]});
            si += 2;
        }
        if (si >= args.len) return interp.fail("wrong # args: should be \"tcl::compat eval ?-version 8.6|9.1? script\"", .{});
        const script = try joinSpace(interp.allocator, args[si..]);
        defer interp.allocator.free(script);

        try interp.compat.pushScope(interp.allocator, compat_mod.CompatFlags.forMode(target_mode));
        defer {
            interp.compat.popScope();
            interp.syncVersionGlobals() catch {};
        }
        try interp.syncVersionGlobals();
        return interp.eval(script);
    } else if (std.mem.eql(u8, sub, "source")) {
        var target_mode: CompatMode = .tcl8;
        var si: usize = 2;
        if (si + 1 < args.len and (std.mem.eql(u8, args[si], "-version") or std.mem.eql(u8, args[si], "-mode"))) {
            target_mode = compat_mod.parseCompatMode(args[si + 1]) orelse return interp.fail("bad compat version \"{s}\"", .{args[si + 1]});
            si += 2;
        }
        if (si != args.len - 1) return interp.fail("wrong # args: should be \"tcl::compat source ?-version 8.6|9.1? fileName\"", .{});
        return interp.invoke(&.{ "source", "-compat", @tagName(target_mode), args[si] });
    } else if (std.mem.eql(u8, sub, "detect")) {
        if (args.len < 3) return interp.fail("wrong # args: should be \"tcl::compat detect ?-file? scriptOrPath\"", .{});
        var is_file = false;
        var target = args[2];
        if (std.mem.eql(u8, args[2], "-file")) {
            if (args.len != 4) return interp.fail("wrong # args: should be \"tcl::compat detect -file path\"", .{});
            is_file = true;
            target = args[3];
        }
        const raw_bytes = if (is_file) blk: {
            const rp = try resolveTclPath(interp, target);
            defer interp.allocator.free(rp);
            break :blk store_backend.readFileAlloc(interp.allocator, rp, 16 * 1024 * 1024) catch |err| {
                return interp.fail("couldn't read file \"{s}\": {s}", .{ rp, @errorName(err) });
            };
        } else try interp.allocator.dupe(u8, target);
        defer interp.allocator.free(raw_bytes);

        const det = compat_mod.detectScriptCompat(raw_bytes);
        const s9 = try std.fmt.allocPrint(interp.allocator, "{d}", .{det.tcl9_score});
        defer interp.allocator.free(s9);
        const s8 = try std.fmt.allocPrint(interp.allocator, "{d}", .{det.tcl8_score});
        defer interp.allocator.free(s8);
        return formatList(interp.allocator, &.{
            "mode",             @tagName(det.mode),
            "reason",           det.reason,
            "encoding_profile", det.encoding_profile.name(),
            "confidence",       det.confidence,
            "tcl9_score",       s9,
            "tcl8_score",       s8,
            "non_utf8",         if (det.non_utf8) "1" else "0",
        });
    } else if (std.mem.eql(u8, sub, "detected")) {
        var flat: std.ArrayList([]const u8) = .empty;
        var owned_vals: std.ArrayList([]u8) = .empty;
        defer flat.deinit(interp.allocator);
        defer freeStringList(interp.allocator, &owned_vals);
        for (interp.compat.detected_scripts.items) |e| {
            const info_dict = try formatList(interp.allocator, &.{ "mode", @tagName(e.mode), "reason", e.reason });
            try owned_vals.append(interp.allocator, info_dict);
            try flat.append(interp.allocator, e.path);
            try flat.append(interp.allocator, info_dict);
        }
        return formatList(interp.allocator, flat.items);
    } else if (std.mem.eql(u8, sub, "status")) {
        const fl = interp.compat.activeFlags();
        var views: std.ArrayList([]const u8) = .empty;
        defer views.deinit(interp.allocator);
        for (interp.compat.legacy_scripts.items) |s| try views.append(interp.allocator, s);
        const leg_list = try formatList(interp.allocator, views.items);
        defer interp.allocator.free(leg_list);
        const det_cnt = try std.fmt.allocPrint(interp.allocator, "{d}", .{interp.compat.detected_scripts.items.len});
        defer interp.allocator.free(det_cnt);

        return formatList(interp.allocator, &.{
            "mode",               @tagName(interp.compat.mode),
            "native_version",     compat_mod.TCL_PATCH_LEVEL,
            "effective_version",  interp.compat.effectivePatchLevel(),
            "legacy_octal",       if (fl.legacy_octal) "1" else "0",
            "tilde_expand",       if (fl.tilde_expand) "1" else "0",
            "permissive_io",      if (fl.permissive_io_encoding) "1" else "0",
            "legacy_commands",    if (fl.legacy_commands) "1" else "0",
            "package_tcl8_shim",  if (fl.package_tcl8_shim) "1" else "0",
            "global_ns_fallback", if (fl.global_ns_fallback) "1" else "0",
            "legacy_scripts",     leg_list,
            "detected_count",     det_cnt,
        });
    }
    return interp.fail("unknown or bad subcommand \"{s}\": must be mode, version, active, status, eval, source, detect, detected, enable, disable, or scripts", .{sub});
}

// ---------------------------------------------------------------------------
// Extended Tcl System, Binary, Exec, Socket, Event Loop, and Packages
// ---------------------------------------------------------------------------

fn cmdPid(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len > 2) return interp.fail("wrong # args: should be \"pid ?fileId?\"", .{});
    if (args.len == 2) return interp.allocator.dupe(u8, "");
    return std.fmt.allocPrint(interp.allocator, "{d}", .{platform.currentPid()});
}

fn cmdPwd(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 1) return interp.fail("wrong # args: should be \"pwd\"", .{});
    var buf: [4096]u8 = undefined;
    const rc = std.os.linux.getcwd(&buf, buf.len);
    if (std.os.linux.errno(rc) != .SUCCESS) return interp.fail("error getting working directory name", .{});
    return interp.allocator.dupe(u8, std.mem.sliceTo(&buf, 0));
}

fn cmdCd(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len > 2) return interp.fail("wrong # args: should be \"cd ?dirName?\"", .{});
    const raw = if (args.len == 2) args[1] else "~";
    const resolved = if (std.mem.startsWith(u8, raw, "~"))
        try compat_mod.expandTildeAlloc(interp.allocator, raw)
    else
        try interp.allocator.dupe(u8, raw);
    defer interp.allocator.free(resolved);

    const pz = try interp.allocator.allocSentinel(u8, resolved.len, 0);
    defer interp.allocator.free(pz);
    @memcpy(pz[0..resolved.len], resolved);
    if (std.os.linux.errno(std.os.linux.chdir(pz.ptr)) != .SUCCESS) {
        return interp.fail("couldn't change working directory to \"{s}\"", .{resolved});
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdGlob(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var nocomplain = false;
    var tails = false;
    var dir_opt: ?[]const u8 = null;
    var types_opt: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--")) {
            i += 1;
            break;
        } else if (std.mem.eql(u8, a, "-nocomplain")) {
            nocomplain = true;
        } else if (std.mem.eql(u8, a, "-tails")) {
            tails = true;
        } else if (std.mem.eql(u8, a, "-directory") and i + 1 < args.len) {
            i += 1;
            dir_opt = args[i];
        } else if (std.mem.eql(u8, a, "-types") and i + 1 < args.len) {
            i += 1;
            types_opt = args[i];
        } else if (std.mem.eql(u8, a, "-join") or std.mem.eql(u8, a, "-path")) {
            // Skip modifier flag without aborting pattern scan
        } else if (a.len > 0 and a[0] == '-') {
            return interp.fail("bad option \"{s}\"", .{a});
        } else break;
    }

    var want_f = true;
    var want_d = true;
    if (types_opt) |ts| {
        want_f = std.mem.indexOfScalar(u8, ts, 'f') != null;
        want_d = std.mem.indexOfScalar(u8, ts, 'd') != null;
    }

    var results: std.ArrayList([]u8) = .empty;
    defer freeStringList(interp.allocator, &results);

    for (args[i..]) |raw_pat| {
        const expanded = try resolveTclPath(interp, raw_pat);
        defer interp.allocator.free(expanded);

        var scan_dir: []const u8 = ".";
        var pat_base: []const u8 = expanded;
        if (dir_opt) |d| {
            scan_dir = d;
            pat_base = expanded;
        } else if (std.mem.lastIndexOfScalar(u8, expanded, '/')) |slash| {
            scan_dir = if (slash == 0) "/" else expanded[0..slash];
            pat_base = expanded[slash + 1 ..];
        }

        const dir_fd = std.posix.openat(std.posix.AT.FDCWD, scan_dir, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0) catch continue;
        defer _ = std.posix.system.close(dir_fd);

        var dent_buf: [4096]u8 align(@alignOf(std.os.linux.dirent64)) = undefined;
        while (true) {
            const nread = std.os.linux.getdents64(dir_fd, &dent_buf, dent_buf.len);
            if (std.os.linux.errno(nread) != .SUCCESS or nread == 0) break;
            var pos: usize = 0;
            while (pos < nread) {
                const d: *const std.os.linux.dirent64 = @ptrCast(@alignCast(&dent_buf[pos]));
                const name_ptr: [*:0]const u8 = @ptrCast(&d.name);
                const name = std.mem.span(name_ptr);
                pos += d.reclen;

                if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
                if (name.len > 0 and name[0] == '.' and (pat_base.len == 0 or pat_base[0] != '.')) continue;
                if (!core.match.wildMatch(pat_base, name)) continue;

                const full = if (std.mem.eql(u8, scan_dir, "."))
                    try interp.allocator.dupe(u8, name)
                else if (std.mem.eql(u8, scan_dir, "/"))
                    try std.fmt.allocPrint(interp.allocator, "/{s}", .{name})
                else
                    try std.fmt.allocPrint(interp.allocator, "{s}/{s}", .{ std.mem.trimEnd(u8, scan_dir, "/"), name });
                errdefer interp.allocator.free(full);

                const is_dir = statIsDirectory(full);
                if ((is_dir and !want_d) or (!is_dir and !want_f)) {
                    interp.allocator.free(full);
                    continue;
                }
                if (tails) {
                    interp.allocator.free(full);
                    try results.append(interp.allocator, try interp.allocator.dupe(u8, name));
                } else {
                    try results.append(interp.allocator, full);
                }
            }
        }
    }

    if (results.items.len == 0 and !nocomplain) {
        return interp.fail("no files matched glob pattern(s)", .{});
    }
    var views = try interp.allocator.alloc([]const u8, results.items.len);
    defer interp.allocator.free(views);
    for (results.items, 0..) |s, idx| views[idx] = s;
    return formatList(interp.allocator, views);
}

fn cmdSeek(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 3 or args.len > 4) return interp.fail("wrong # args: should be \"seek channelId offset ?origin?\"", .{});
    const ch = interp.channels.getPtr(args[1]) orelse return interp.fail("can not find channel named \"{s}\"", .{args[1]});
    const off = compat_mod.parseTclInt(args[2], false) orelse return interp.fail("expected integer offset", .{});
    const rc = if (args.len < 4 or std.mem.eql(u8, args[3], "start"))
        std.posix.system.lseek(ch.fd, off, 0)
    else if (std.mem.eql(u8, args[3], "current"))
        std.posix.system.lseek(ch.fd, off, 1)
    else if (std.mem.eql(u8, args[3], "end"))
        std.posix.system.lseek(ch.fd, off, 2)
    else
        return interp.fail("bad origin \"{s}\": must be start, current, or end", .{args[3]});
    if (std.posix.errno(rc) != .SUCCESS) return interp.fail("seek failed on \"{s}\"", .{args[1]});
    ch.eof = false;
    return interp.allocator.dupe(u8, "");
}

fn cmdTell(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args: should be \"tell channelId\"", .{});
    const ch = interp.channels.getPtr(args[1]) orelse return interp.fail("can not find channel named \"{s}\"", .{args[1]});
    const rc = std.posix.system.lseek(ch.fd, 0, 1); // SEEK_CUR
    if (std.posix.errno(rc) != .SUCCESS) return interp.fail("tell failed on \"{s}\"", .{args[1]});
    return std.fmt.allocPrint(interp.allocator, "{d}", .{rc});
}

fn hexNibble(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => 10 + (ch - 'a'),
        'A'...'F' => 10 + (ch - 'A'),
        else => null,
    };
}

fn cmdBinary(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"binary option ?arg ...?\"", .{});
    const sub = args[1];

    if (std.mem.eql(u8, sub, "encode") and args.len >= 4) {
        if (std.mem.eql(u8, args[2], "hex")) {
            const data = args[3];
            const hex_digits = "0123456789abcdef";
            const out = try interp.allocator.alloc(u8, data.len * 2);
            for (data, 0..) |b, idx| {
                out[idx * 2] = hex_digits[(b >> 4) & 0xF];
                out[idx * 2 + 1] = hex_digits[b & 0xF];
            }
            return out;
        } else if (std.mem.eql(u8, args[2], "base64")) {
            const data = args[3];
            const enc_len = std.base64.standard.Encoder.calcSize(data.len);
            const out = try interp.allocator.alloc(u8, enc_len);
            _ = std.base64.standard.Encoder.encode(out, data);
            return out;
        }
        return interp.fail("unknown encoding \"{s}\": must be base64 or hex", .{args[2]});
    } else if (std.mem.eql(u8, sub, "decode") and args.len >= 4) {
        if (std.mem.eql(u8, args[2], "hex")) {
            const src = args[3];
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(interp.allocator);
            var hi: ?u8 = null;
            for (src) |ch| {
                if (ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n') continue;
                const nib = hexNibble(ch) orelse return interp.fail("invalid hex digit", .{});
                if (hi) |h| {
                    try out.append(interp.allocator, (h << 4) | nib);
                    hi = null;
                } else {
                    hi = nib;
                }
            }
            if (hi) |h| try out.append(interp.allocator, h << 4);
            return out.toOwnedSlice(interp.allocator);
        } else if (std.mem.eql(u8, args[2], "base64")) {
            var clean: std.ArrayList(u8) = .empty;
            defer clean.deinit(interp.allocator);
            for (args[3]) |c| {
                if (c != ' ' and c != '\t' and c != '\r' and c != '\n') try clean.append(interp.allocator, c);
            }
            const dec_len = std.base64.standard.Decoder.calcSizeForSlice(clean.items) catch return interp.fail("invalid base64 data", .{});
            const out = try interp.allocator.alloc(u8, dec_len);
            errdefer interp.allocator.free(out);
            std.base64.standard.Decoder.decode(out, clean.items) catch return interp.fail("invalid base64 data", .{});
            return out;
        }
        return interp.fail("unknown encoding \"{s}\": must be base64 or hex", .{args[2]});
    } else if (std.mem.eql(u8, sub, "format") and args.len >= 3) {
        const fmt = args[2];
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(interp.allocator);
        var fi: usize = 0;
        var ai: usize = 3;
        while (fi < fmt.len) {
            const spec = fmt[fi];
            if (spec == ' ' or spec == '\t') {
                fi += 1;
                continue;
            }
            fi += 1;
            var star = false;
            var count: usize = 1;
            var has_count = false;
            if (fi < fmt.len and fmt[fi] == '*') {
                star = true;
                has_count = true;
                fi += 1;
            } else {
                const cs = fi;
                while (fi < fmt.len and std.ascii.isDigit(fmt[fi])) : (fi += 1) {}
                if (fi > cs) {
                    count = std.fmt.parseUnsigned(usize, fmt[cs..fi], 10) catch 1;
                    has_count = true;
                }
            }
            if (spec == 'x') {
                for (0..count) |_| try out.append(interp.allocator, 0);
                continue;
            }
            if (spec == '@') {
                if (count < out.items.len) {
                    out.items.len = count;
                } else while (out.items.len < count) try out.append(interp.allocator, 0);
                continue;
            }
            if (ai >= args.len) return interp.fail("not enough arguments for all format specifiers", .{});
            const arg = args[ai];
            ai += 1;
            switch (spec) {
                'a', 'A' => {
                    const pad: u8 = if (spec == 'A') ' ' else 0;
                    const n = if (star) arg.len else count;
                    for (0..n) |k| try out.append(interp.allocator, if (k < arg.len) arg[k] else pad);
                },
                'H', 'h' => {
                    const nibs = if (star) arg.len else count;
                    var pos: usize = 0;
                    while (pos < nibs) : (pos += 2) {
                        const n1 = if (pos < arg.len) (hexNibble(arg[pos]) orelse 0) else 0;
                        const n2 = if (pos + 1 < arg.len and pos + 1 < nibs) (hexNibble(arg[pos + 1]) orelse 0) else 0;
                        const byte: u8 = if (spec == 'H') ((n1 << 4) | n2) else ((n2 << 4) | n1);
                        try out.append(interp.allocator, byte);
                    }
                },
                'c', 's', 'S', 'i', 'I', 'w', 'W' => {
                    if (has_count or star) {
                        var items = try splitList(interp.allocator, arg);
                        defer freeStringList(interp.allocator, &items);
                        const lim = if (star) items.items.len else count;
                        for (0..lim) |k| {
                            const iv: i64 = if (k < items.items.len) (compat_mod.parseTclInt(items.items[k], false) orelse 0) else 0;
                            try appendBinaryInt(interp.allocator, &out, spec, iv);
                        }
                    } else {
                        const iv = compat_mod.parseTclInt(arg, false) orelse 0;
                        try appendBinaryInt(interp.allocator, &out, spec, iv);
                    }
                },
                'b', 'B' => {
                    const nbits = if (star) arg.len else count;
                    var bi: usize = 0;
                    while (bi < nbits) : (bi += 8) {
                        var byte: u8 = 0;
                        for (0..8) |bit| {
                            if (bi + bit < arg.len and bi + bit < nbits and arg[bi + bit] == '1') {
                                if (spec == 'B') byte |= @as(u8, 1) << @intCast(7 - bit) else byte |= @as(u8, 1) << @intCast(bit);
                            }
                        }
                        try out.append(interp.allocator, byte);
                    }
                },
                else => {},
            }
        }
        return out.toOwnedSlice(interp.allocator);
    } else if (std.mem.eql(u8, sub, "scan") and args.len >= 4) {
        const data = args[2];
        const fmt = args[3];
        var di: usize = 0;
        var fi: usize = 0;
        var ai: usize = 4;
        var matched: usize = 0;
        while (fi < fmt.len) {
            const spec = fmt[fi];
            if (spec == ' ' or spec == '\t') {
                fi += 1;
                continue;
            }
            fi += 1;
            var star = false;
            var count: usize = 1;
            var has_count = false;
            if (fi < fmt.len and fmt[fi] == '*') {
                star = true;
                has_count = true;
                fi += 1;
            } else {
                const cs = fi;
                while (fi < fmt.len and std.ascii.isDigit(fmt[fi])) : (fi += 1) {}
                if (fi > cs) {
                    count = std.fmt.parseUnsigned(usize, fmt[cs..fi], 10) catch 1;
                    has_count = true;
                }
            }
            if (spec == 'x') {
                di = @min(data.len, di + count);
                continue;
            }
            if (spec == '@') {
                di = @min(data.len, count);
                continue;
            }
            if (ai >= args.len) break;
            const var_name = args[ai];
            ai += 1;
            switch (spec) {
                'a', 'A' => {
                    const take = if (star) (data.len - di) else count;
                    if (di + take > data.len and !star) break;
                    var sl = data[di .. di + @min(take, data.len - di)];
                    di += sl.len;
                    if (spec == 'A') sl = std.mem.trimEnd(u8, sl, " \x00");
                    try interp.setVar(var_name, sl);
                    matched += 1;
                },
                'H', 'h' => {
                    const nibs = if (star) (data.len - di) * 2 else count;
                    const hex_digits = "0123456789abcdef";
                    var hs: std.ArrayList(u8) = .empty;
                    defer hs.deinit(interp.allocator);
                    var k: usize = 0;
                    while (k < nibs and di < data.len) : (di += 1) {
                        const b = data[di];
                        const first = if (spec == 'H') (b >> 4) & 0xF else b & 0xF;
                        const second = if (spec == 'H') b & 0xF else (b >> 4) & 0xF;
                        try hs.append(interp.allocator, hex_digits[first]);
                        k += 1;
                        if (k < nibs) {
                            try hs.append(interp.allocator, hex_digits[second]);
                            k += 1;
                        }
                    }
                    try interp.setVar(var_name, hs.items);
                    matched += 1;
                },
                'c', 's', 'S', 'i', 'I', 'w', 'W' => {
                    const sz = binarySpecSize(spec);
                    const n_elems = if (star) @divFloor(data.len - di, sz) else count;
                    if (!has_count) {
                        if (di + sz > data.len) break;
                        const val = readBinaryInt(spec, data[di .. di + sz]);
                        di += sz;
                        const vs = try std.fmt.allocPrint(interp.allocator, "{d}", .{val});
                        defer interp.allocator.free(vs);
                        try interp.setVar(var_name, vs);
                        matched += 1;
                    } else {
                        if (di + n_elems * sz > data.len) break;
                        var lst: std.ArrayList([]u8) = .empty;
                        defer freeStringList(interp.allocator, &lst);
                        for (0..n_elems) |_| {
                            const val = readBinaryInt(spec, data[di .. di + sz]);
                            di += sz;
                            try lst.append(interp.allocator, try std.fmt.allocPrint(interp.allocator, "{d}", .{val}));
                        }
                        const views = try interp.allocator.alloc([]const u8, lst.items.len);
                        defer interp.allocator.free(views);
                        for (lst.items, 0..) |s, k| views[k] = s;
                        const joined = try formatList(interp.allocator, views);
                        defer interp.allocator.free(joined);
                        try interp.setVar(var_name, joined);
                        matched += 1;
                    }
                },
                else => break,
            }
        }
        return std.fmt.allocPrint(interp.allocator, "{d}", .{matched});
    }
    return interp.fail("bad option \"{s}\"", .{sub});
}

fn binarySpecSize(spec: u8) usize {
    return switch (spec) {
        'c' => 1,
        's', 'S' => 2,
        'i', 'I' => 4,
        'w', 'W' => 8,
        else => 1,
    };
}

fn appendBinaryInt(allocator: Allocator, out: *std.ArrayList(u8), spec: u8, val: i64) !void {
    switch (spec) {
        'c' => try out.append(allocator, @truncate(@as(u64, @bitCast(val)))),
        's' => {
            var b: [2]u8 = undefined;
            std.mem.writeInt(i16, &b, @truncate(val), .little);
            try out.appendSlice(allocator, &b);
        },
        'S' => {
            var b: [2]u8 = undefined;
            std.mem.writeInt(i16, &b, @truncate(val), .big);
            try out.appendSlice(allocator, &b);
        },
        'i' => {
            var b: [4]u8 = undefined;
            std.mem.writeInt(i32, &b, @truncate(val), .little);
            try out.appendSlice(allocator, &b);
        },
        'I' => {
            var b: [4]u8 = undefined;
            std.mem.writeInt(i32, &b, @truncate(val), .big);
            try out.appendSlice(allocator, &b);
        },
        'w' => {
            var b: [8]u8 = undefined;
            std.mem.writeInt(i64, &b, val, .little);
            try out.appendSlice(allocator, &b);
        },
        'W' => {
            var b: [8]u8 = undefined;
            std.mem.writeInt(i64, &b, val, .big);
            try out.appendSlice(allocator, &b);
        },
        else => {},
    }
}

fn readBinaryInt(spec: u8, slice: []const u8) i64 {
    return switch (spec) {
        'c' => @as(i8, @bitCast(slice[0])),
        's' => std.mem.readInt(i16, slice[0..2], .little),
        'S' => std.mem.readInt(i16, slice[0..2], .big),
        'i' => std.mem.readInt(i32, slice[0..4], .little),
        'I' => std.mem.readInt(i32, slice[0..4], .big),
        'w' => std.mem.readInt(i64, slice[0..8], .little),
        'W' => std.mem.readInt(i64, slice[0..8], .big),
        else => 0,
    };
}

fn cmdAfter(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"after option ?arg ...?\"", .{});
    const a1 = args[1];

    if (std.mem.eql(u8, a1, "cancel")) {
        if (args.len < 3) return interp.fail("wrong # args: should be \"after cancel id|command\"", .{});
        const target = args[2];
        var i: usize = 0;
        while (i < interp.after_events.items.len) {
            if (std.mem.eql(u8, interp.after_events.items[i].id, target) or
                std.mem.eql(u8, interp.after_events.items[i].script, target))
            {
                var rem = interp.after_events.orderedRemove(i);
                rem.deinit(interp.allocator);
            } else i += 1;
        }
        return interp.allocator.dupe(u8, "");
    } else if (std.mem.eql(u8, a1, "info")) {
        if (args.len == 2) {
            var ids = try interp.allocator.alloc([]const u8, interp.after_events.items.len);
            defer interp.allocator.free(ids);
            for (interp.after_events.items, 0..) |ae, idx| ids[idx] = ae.id;
            return formatList(interp.allocator, ids);
        }
        for (interp.after_events.items) |ae| {
            if (std.mem.eql(u8, ae.id, args[2])) {
                return formatList(interp.allocator, &.{ ae.script, if (ae.is_idle) "idle" else "timer" });
            }
        }
        return interp.fail("event \"{s}\" doesn't exist", .{args[2]});
    } else if (std.mem.eql(u8, a1, "idle")) {
        if (args.len < 3) return interp.fail("wrong # args: should be \"after idle script ?script ...?\"", .{});
        const scr = try joinSpace(interp.allocator, args[2..]);
        const id = try std.fmt.allocPrint(interp.allocator, "after#{d}", .{interp.next_after_id});
        interp.next_after_id += 1;
        try interp.after_events.append(interp.allocator, .{
            .id = id,
            .fire_at_ms = 0,
            .is_idle = true,
            .script = scr,
        });
        return interp.allocator.dupe(u8, id);
    }

    const ms = compat_mod.parseTclInt(a1, false) orelse return interp.fail("bad argument \"{s}\": must be cancel, idle, info, or an integer", .{a1});
    if (args.len == 2) {
        if (ms > 0) net.socket.sleepMs(@intCast(@min(ms, 5000)));
        return interp.allocator.dupe(u8, "");
    }
    const scr = try joinSpace(interp.allocator, args[2..]);
    const id = try std.fmt.allocPrint(interp.allocator, "after#{d}", .{interp.next_after_id});
    interp.next_after_id += 1;
    try interp.after_events.append(interp.allocator, .{
        .id = id,
        .fire_at_ms = platform.realtimeMillis() + @max(ms, 0),
        .is_idle = false,
        .script = scr,
    });
    return interp.allocator.dupe(u8, id);
}

fn cmdExec(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var ignore_stderr = false;
    var keep_nl = false;
    var merge_err = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--")) {
            i += 1;
            break;
        } else if (std.mem.eql(u8, args[i], "-ignorestderr")) {
            ignore_stderr = true;
        } else if (std.mem.eql(u8, args[i], "-keepnewline")) {
            keep_nl = true;
        } else break;
    }
    if (i >= args.len) return interp.fail("wrong # args: should be \"exec ?switches? arg ?arg ...?\"", .{});

    var cmd_args: std.ArrayList([]const u8) = .empty;
    defer cmd_args.deinit(interp.allocator);
    var out_path: ?[]const u8 = null;
    var out_append = false;
    var in_path: ?[]const u8 = null;

    var j = i;
    while (j < args.len) : (j += 1) {
        const tok = args[j];
        if (std.mem.eql(u8, tok, "2>@1") or std.mem.eql(u8, tok, ">&@1")) {
            merge_err = true;
        } else if ((std.mem.eql(u8, tok, ">") or std.mem.eql(u8, tok, ">>")) and j + 1 < args.len) {
            out_append = std.mem.eql(u8, tok, ">>");
            j += 1;
            out_path = args[j];
        } else if (std.mem.eql(u8, tok, "<") and j + 1 < args.len) {
            j += 1;
            in_path = args[j];
        } else {
            try cmd_args.append(interp.allocator, tok);
        }
    }
    if (cmd_args.items.len == 0) return interp.fail("couldn't execute \"\": no such file or directory", .{});

    var z_strs = try interp.allocator.alloc([:0]u8, cmd_args.items.len);
    var argv_c = try interp.allocator.allocSentinel(?[*:0]const u8, cmd_args.items.len, null);
    defer {
        for (z_strs) |z| interp.allocator.free(z);
        interp.allocator.free(z_strs);
        interp.allocator.free(argv_c);
    }
    for (cmd_args.items, 0..) |tok, k| {
        const zs = try interp.allocator.allocSentinel(u8, tok.len, 0);
        @memcpy(zs[0..tok.len], tok);
        z_strs[k] = zs;
        argv_c[k] = zs.ptr;
    }

    var out_pipe: [2]std.posix.fd_t = undefined;
    if (std.posix.errno(std.posix.system.pipe(&out_pipe)) != .SUCCESS) return interp.fail("pipe failed", .{});
    defer _ = std.posix.system.close(out_pipe[0]);

    var err_pipe: [2]std.posix.fd_t = undefined;
    if (std.posix.errno(std.posix.system.pipe(&err_pipe)) != .SUCCESS) {
        _ = std.posix.system.close(out_pipe[1]);
        return interp.fail("pipe failed", .{});
    }
    defer _ = std.posix.system.close(err_pipe[0]);

    const pid_rc = std.os.linux.fork();
    if (std.os.linux.errno(pid_rc) != .SUCCESS) {
        _ = std.posix.system.close(out_pipe[1]);
        _ = std.posix.system.close(err_pipe[1]);
        return interp.fail("fork failed", .{});
    }
    if (pid_rc == 0) {
        _ = std.posix.system.close(out_pipe[0]);
        _ = std.posix.system.close(err_pipe[0]);
        if (in_path) |ip| {
            const infd = std.posix.openat(std.posix.AT.FDCWD, ip, .{ .ACCMODE = .RDONLY }, 0) catch {
                std.os.linux.exit(127);
            };
            _ = std.os.linux.dup2(infd, std.posix.STDIN_FILENO);
            _ = std.posix.system.close(infd);
        }
        if (out_path) |op| {
            const fl: std.posix.O = .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = !out_append, .APPEND = out_append };
            const ofd = std.posix.openat(std.posix.AT.FDCWD, op, fl, 0o644) catch {
                std.os.linux.exit(127);
            };
            _ = std.os.linux.dup2(ofd, std.posix.STDOUT_FILENO);
            _ = std.posix.system.close(ofd);
        } else {
            _ = std.os.linux.dup2(out_pipe[1], std.posix.STDOUT_FILENO);
        }
        if (merge_err) {
            _ = std.os.linux.dup2(std.posix.STDOUT_FILENO, std.posix.STDERR_FILENO);
        } else {
            _ = std.os.linux.dup2(err_pipe[1], std.posix.STDERR_FILENO);
        }
        _ = std.posix.system.close(out_pipe[1]);
        _ = std.posix.system.close(err_pipe[1]);
        const child_env = [_:null]?[*:0]const u8{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"};
        if (std.mem.indexOfScalar(u8, cmd_args.items[0], '/') != null) {
            _ = std.os.linux.execve(argv_c[0].?, argv_c.ptr, &child_env);
        } else {
            const search_dirs = [_][]const u8{ "/usr/local/bin", "/usr/bin", "/bin" };
            var pbuf: [512]u8 = undefined;
            for (search_dirs) |dir| {
                const candidate = std.fmt.bufPrint(&pbuf, "{s}/{s}\x00", .{ dir, cmd_args.items[0] }) catch continue;
                _ = std.os.linux.execve(@ptrCast(candidate.ptr), argv_c.ptr, &child_env);
            }
        }
        std.os.linux.exit(127);
    }

    _ = std.posix.system.close(out_pipe[1]);
    _ = std.posix.system.close(err_pipe[1]);

    var stdout_cap: std.ArrayList(u8) = .empty;
    defer stdout_cap.deinit(interp.allocator);
    var stderr_cap: std.ArrayList(u8) = .empty;
    defer stderr_cap.deinit(interp.allocator);

    var rbuf: [4096]u8 = undefined;
    while (true) {
        const n = std.posix.read(out_pipe[0], &rbuf) catch break;
        if (n == 0) break;
        try stdout_cap.appendSlice(interp.allocator, rbuf[0..n]);
    }
    while (true) {
        const n = std.posix.read(err_pipe[0], &rbuf) catch break;
        if (n == 0) break;
        try stderr_cap.appendSlice(interp.allocator, rbuf[0..n]);
    }

    var status: i32 = 0;
    _ = std.os.linux.wait4(@intCast(pid_rc), &status, 0, null);
    const exited_ok = (status & 0x7f) == 0 and ((status >> 8) & 0xff) == 0;
    if (!exited_ok) {
        const msg = if (stderr_cap.items.len > 0) std.mem.trimEnd(u8, stderr_cap.items, "\r\n") else "child process exited abnormally";
        return interp.fail("{s}", .{msg});
    }
    if (!ignore_stderr and stderr_cap.items.len > 0 and stdout_cap.items.len == 0) {
        return interp.fail("{s}", .{std.mem.trimEnd(u8, stderr_cap.items, "\r\n")});
    }
    var res = stdout_cap.items;
    if (!keep_nl and res.len > 0 and res[res.len - 1] == '\n') res = res[0 .. res.len - 1];
    return interp.allocator.dupe(u8, res);
}

fn cmdSocket(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var async_mode = false;
    var server_cmd: ?[]const u8 = null;
    var myaddr: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "-async")) {
            async_mode = true;
        } else if (std.mem.eql(u8, a, "-server") and i + 1 < args.len) {
            i += 1;
            server_cmd = args[i];
        } else if (std.mem.eql(u8, a, "-myaddr") and i + 1 < args.len) {
            i += 1;
            myaddr = args[i];
        } else if (std.mem.eql(u8, a, "-myport") and i + 1 < args.len) {
            i += 1;
        } else break;
    }

    if (server_cmd) |scmd| {
        if (i >= args.len) return interp.fail("wrong # args: should be \"socket -server command ?options? port\"", .{});
        const port_i = compat_mod.parseTclInt(args[i], false) orelse return interp.fail("expected integer port", .{});
        const bind_ip = core.cidr.IpAddr.parse(myaddr orelse "127.0.0.1") orelse core.cidr.IpAddr.parse("0.0.0.0").?;
        var ls = net.socket.ListenerSocket.bindAndListen(bind_ip, @intCast(@max(port_i, 0)), 16) catch |err| {
            return interp.fail("couldn't open socket: {s}", .{@errorName(err)});
        };
        const cid = try std.fmt.allocPrint(interp.allocator, "sock{d}", .{interp.next_sock_id});
        interp.next_sock_id += 1;
        errdefer {
            ls.deinit();
            interp.allocator.free(cid);
        }
        const enc = try interp.allocator.dupe(u8, "utf-8");
        errdefer interp.allocator.free(enc);
        const sc_dup = try interp.allocator.dupe(u8, scmd);
        errdefer interp.allocator.free(sc_dup);
        try interp.channels.put(interp.allocator, cid, .{
            .fd = ls.fd,
            .writable = false,
            .encoding = enc,
            .profile = interp.compat.defaultProfile(),
            .is_socket = true,
            .is_server = true,
            .local_port = ls.port,
            .server_cmd = sc_dup,
        });
        return interp.allocator.dupe(u8, cid);
    }

    if (i + 1 >= args.len) return interp.fail("wrong # args: should be \"socket ?options? host port\"", .{});
    const host = args[i];
    const port_i = compat_mod.parseTclInt(args[i + 1], false) orelse return interp.fail("expected integer port", .{});
    if (port_i <= 0 or port_i > 65535) return interp.fail("bad port number \"{s}\"", .{args[i + 1]});
    const ip = net.dns.resolveHostSync(interp.allocator, host, false) catch |err| {
        return interp.fail("couldn't open socket: {s}", .{@errorName(err)});
    };
    const conn = net.socket.connectNonBlocking(ip, @intCast(port_i), null) catch |err| {
        return interp.fail("couldn't open socket: {s}", .{@errorName(err)});
    };
    errdefer net.socket.closeFd(conn.fd);
    if (!conn.connected and !async_mode) {
        var fds = [_]std.posix.pollfd{.{ .fd = conn.fd, .events = std.posix.POLL.OUT, .revents = 0 }};
        const rc = std.posix.poll(&fds, 3000) catch 0;
        if (rc <= 0) return interp.fail("couldn't open socket: connection timed out", .{});
        net.socket.checkConnectComplete(conn.fd) catch |err| {
            return interp.fail("couldn't open socket: {s}", .{@errorName(err)});
        };
    }
    const cid = try std.fmt.allocPrint(interp.allocator, "sock{d}", .{interp.next_sock_id});
    interp.next_sock_id += 1;
    errdefer interp.allocator.free(cid);
    const enc = try interp.allocator.dupe(u8, "utf-8");
    errdefer interp.allocator.free(enc);
    try interp.channels.put(interp.allocator, cid, .{
        .fd = conn.fd,
        .writable = true,
        .encoding = enc,
        .profile = interp.compat.defaultProfile(),
        .is_socket = true,
        .local_port = @intCast(port_i),
    });
    return interp.allocator.dupe(u8, cid);
}

fn cmdFileevent(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 3 or args.len > 4) return interp.fail("wrong # args: should be \"fileevent channelId event ?script?\"", .{});
    const ch = interp.channels.getPtr(args[1]) orelse return interp.fail("can not find channel named \"{s}\"", .{args[1]});
    const is_read = if (std.mem.eql(u8, args[2], "readable")) true else if (std.mem.eql(u8, args[2], "writable")) false else return interp.fail("bad event name \"{s}\": must be readable or writable", .{args[2]});
    if (args.len == 3) {
        const cur = if (is_read) ch.readable_cmd else ch.writable_cmd;
        return interp.allocator.dupe(u8, cur orelse "");
    }
    const slot = if (is_read) &ch.readable_cmd else &ch.writable_cmd;
    if (slot.*) |old| {
        interp.allocator.free(old);
        slot.* = null;
    }
    if (args[3].len > 0) {
        slot.* = try interp.allocator.dupe(u8, args[3]);
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdVwait(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args: should be \"vwait name\"", .{});
    const prev_var = interp.vwait_touched;
    const prev_hit = interp.vwait_hit;
    interp.vwait_touched = args[1];
    interp.vwait_hit = false;
    defer {
        interp.vwait_touched = prev_var;
        interp.vwait_hit = prev_hit;
    }

    var idle_iters: usize = 0;
    for (0..2000) |_| {
        const n_fired = try interp.stepEvents(platform.realtimeMillis());
        if (interp.vwait_hit) break;
        if (n_fired == 0) {
            idle_iters += 1;
            const has_pending_timers = interp.after_events.items.len > 0;
            if (!has_pending_timers and idle_iters > 250) break;
            net.socket.sleepMs(2);
        } else {
            idle_iters = 0;
        }
    }
    return interp.allocator.dupe(u8, "");
}

fn ensureNsRegistered(interp: *Interp, ns: []const u8) !void {
    if (!interp.namespaces.contains(ns)) {
        try interp.namespaces.put(interp.allocator, try interp.allocator.dupe(u8, ns), {});
    }
}

fn loadBuiltinPackage(interp: *Interp, pkg: []const u8, reqs: []const []const u8, exact: bool) EvalError!?[]u8 {
    if (std.mem.eql(u8, pkg, "base64")) {
        const ver = "2.4";
        if (reqs.len > 0 and !compat_mod.versionSatisfies(ver, reqs, exact)) {
            return interp.fail("version conflict for package \"base64\": have {s}, need {s}", .{ ver, reqs[0] });
        }
        try ensureNsRegistered(interp, "::base64");
        try interp.registerCommand("::base64::encode", cmdBase64Encode, null);
        try interp.registerCommand("::base64::decode", cmdBase64Decode, null);
        try interp.packages.put(interp.allocator, try interp.allocator.dupe(u8, "base64"), try interp.allocator.dupe(u8, ver));
        return try interp.allocator.dupe(u8, ver);
    } else if (std.mem.eql(u8, pkg, "json")) {
        const ver = "1.3";
        if (reqs.len > 0 and !compat_mod.versionSatisfies(ver, reqs, exact)) {
            return interp.fail("version conflict for package \"json\": have {s}, need {s}", .{ ver, reqs[0] });
        }
        try ensureNsRegistered(interp, "::json");
        try interp.registerCommand("::json::json2dict", cmdJson2Dict, null);
        try interp.registerCommand("::json::dict2json", cmdDict2Json, null);
        try interp.packages.put(interp.allocator, try interp.allocator.dupe(u8, "json"), try interp.allocator.dupe(u8, ver));
        return try interp.allocator.dupe(u8, ver);
    } else if (std.mem.eql(u8, pkg, "tls")) {
        const ver = "1.7";
        if (reqs.len > 0 and !compat_mod.versionSatisfies(ver, reqs, exact)) {
            return interp.fail("version conflict for package \"tls\": have {s}, need {s}", .{ ver, reqs[0] });
        }
        try ensureNsRegistered(interp, "::tls");
        try interp.registerCommand("::tls::socket", cmdTlsSocket, null);
        try interp.registerCommand("::tls::import", cmdTlsImport, null);
        try interp.registerCommand("::tls::status", cmdTlsStatus, null);
        try interp.packages.put(interp.allocator, try interp.allocator.dupe(u8, "tls"), try interp.allocator.dupe(u8, ver));
        return try interp.allocator.dupe(u8, ver);
    } else if (std.mem.eql(u8, pkg, "http")) {
        const ver = "2.9";
        if (reqs.len > 0 and !compat_mod.versionSatisfies(ver, reqs, exact)) {
            return interp.fail("version conflict for package \"http\": have {s}, need {s}", .{ ver, reqs[0] });
        }
        try ensureNsRegistered(interp, "::http");
        try interp.registerCommand("::http::geturl", cmdHttpGeturl, null);
        try interp.registerCommand("::http::data", cmdHttpData, null);
        try interp.registerCommand("::http::status", cmdHttpStatus, null);
        try interp.registerCommand("::http::ncode", cmdHttpNcode, null);
        try interp.registerCommand("::http::code", cmdHttpCode, null);
        try interp.registerCommand("::http::meta", cmdHttpMeta, null);
        try interp.registerCommand("::http::size", cmdHttpSize, null);
        try interp.registerCommand("::http::cleanup", cmdHttpCleanup, null);
        try interp.registerCommand("::http::formatQuery", cmdHttpFormatQuery, null);
        try interp.registerCommand("::http::config", cmdHttpConfig, null);
        try interp.registerCommand("::http::register", cmdHttpRegister, null);
        try interp.packages.put(interp.allocator, try interp.allocator.dupe(u8, "http"), try interp.allocator.dupe(u8, ver));
        return try interp.allocator.dupe(u8, ver);
    }
    return null;
}

fn cmdBase64Encode(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"::base64::encode string\"", .{});
    const data = args[args.len - 1];
    const enc_len = std.base64.standard.Encoder.calcSize(data.len);
    const out = try interp.allocator.alloc(u8, enc_len);
    _ = std.base64.standard.Encoder.encode(out, data);
    return out;
}

fn cmdBase64Decode(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args: should be \"::base64::decode string\"", .{});
    var clean: std.ArrayList(u8) = .empty;
    defer clean.deinit(interp.allocator);
    for (args[1]) |c| {
        if (c != ' ' and c != '\t' and c != '\r' and c != '\n') try clean.append(interp.allocator, c);
    }
    const dec_len = std.base64.standard.Decoder.calcSizeForSlice(clean.items) catch return interp.fail("invalid base64 input", .{});
    const out = try interp.allocator.alloc(u8, dec_len);
    errdefer interp.allocator.free(out);
    std.base64.standard.Decoder.decode(out, clean.items) catch return interp.fail("invalid base64 input", .{});
    return out;
}

fn jsonValueToTclAlloc(allocator: Allocator, v: std.json.Value) ![]u8 {
    return switch (v) {
        .null => allocator.dupe(u8, "null"),
        .bool => |b| allocator.dupe(u8, if (b) "true" else "false"),
        .integer => |n| std.fmt.allocPrint(allocator, "{d}", .{n}),
        .float => |f| std.fmt.allocPrint(allocator, "{d}", .{f}),
        .number_string => |s| allocator.dupe(u8, s),
        .string => |s| allocator.dupe(u8, s),
        .array => |arr| blk: {
            var strs = try allocator.alloc([]u8, arr.items.len);
            defer {
                for (strs) |s| allocator.free(s);
                allocator.free(strs);
            }
            @memset(strs, &.{});
            for (arr.items, 0..) |item, idx| {
                strs[idx] = try jsonValueToTclAlloc(allocator, item);
            }
            const views = try allocator.alloc([]const u8, arr.items.len);
            defer allocator.free(views);
            for (strs, 0..) |s, idx| views[idx] = s;
            break :blk formatList(allocator, views);
        },
        .object => |obj| blk: {
            var strs: std.ArrayList([]u8) = .empty;
            defer freeStringList(allocator, &strs);
            var it = obj.iterator();
            while (it.next()) |kv| {
                try strs.append(allocator, try allocator.dupe(u8, kv.key_ptr.*));
                try strs.append(allocator, try jsonValueToTclAlloc(allocator, kv.value_ptr.*));
            }
            const views = try allocator.alloc([]const u8, strs.items.len);
            defer allocator.free(views);
            for (strs.items, 0..) |s, idx| views[idx] = s;
            break :blk formatList(allocator, views);
        },
    };
}

fn appendJsonStr(allocator: Allocator, out: *std.ArrayList(u8), s: []const u8) !void {
    try out.append(allocator, '"');
    for (s) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            else => {
                if (ch < 0x20) {
                    try out.print(allocator, "\\u00{x:0>2}", .{ch});
                } else {
                    try out.append(allocator, ch);
                }
            },
        }
    }
    try out.append(allocator, '"');
}

fn cmdJson2Dict(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args: should be \"::json::json2dict json\"", .{});
    const parsed = std.json.parseFromSlice(std.json.Value, interp.allocator, args[1], .{}) catch |err| {
        return interp.fail("invalid JSON: {s}", .{@errorName(err)});
    };
    defer parsed.deinit();
    return jsonValueToTclAlloc(interp.allocator, parsed.value);
}

fn cmdDict2Json(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args: should be \"::json::dict2json dictVal\"", .{});
    var items = try splitList(interp.allocator, args[1]);
    defer freeStringList(interp.allocator, &items);
    if ((items.items.len % 2) != 0) return interp.fail("missing value to go with key", .{});
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(interp.allocator);
    try out.append(interp.allocator, '{');
    var idx: usize = 0;
    while (idx + 1 < items.items.len) : (idx += 2) {
        if (idx > 0) try out.append(interp.allocator, ',');
        try appendJsonStr(interp.allocator, &out, items.items[idx]);
        try out.append(interp.allocator, ':');
        try appendJsonStr(interp.allocator, &out, items.items[idx + 1]);
    }
    try out.append(interp.allocator, '}');
    return out.toOwnedSlice(interp.allocator);
}

fn upgradeChanToTls(
    interp: *Interp,
    ch: *TclChannel,
    cafile: ?[]const u8,
    cadir: ?[]const u8,
    require_verify: bool,
    servername: ?[]const u8,
) !void {
    const tctx = try interp.allocator.create(net.tls_stream.TlsContext);
    errdefer {
        tctx.deinit();
        interp.allocator.destroy(tctx);
    }
    tctx.* = net.tls_stream.TlsContext.init(interp.allocator);
    if (cafile) |cf| try tctx.loadCaFile(cf);
    if (cadir) |cd| try tctx.loadCaPath(cd);
    tctx.verify_mode = if (require_verify) .verify_peer else .none;

    const ts = try interp.allocator.create(net.tls_stream.TlsStream);
    errdefer {
        ts.deinit();
        interp.allocator.destroy(ts);
    }
    ts.* = try net.tls_stream.TlsStream.initClient(interp.allocator, tctx, .{
        .server_name = servername orelse "localhost",
        .verify_mode = tctx.verify_mode,
    });
    for (0..200) |_| {
        const st = try ts.stepHandshake(ch.fd);
        if (st == .established) break;
        const ev: i16 = if (ts.hasPendingWrite()) (std.posix.POLL.IN | std.posix.POLL.OUT) else std.posix.POLL.IN;
        var pfd = [_]std.posix.pollfd{.{ .fd = ch.fd, .events = ev, .revents = 0 }};
        _ = std.posix.poll(&pfd, 25) catch 0;
    }
    if (!ts.handshakeDone()) return error.TlsHandshakeTimeout;
    ch.tls_ctx = tctx;
    ch.tls = ts;
}

fn cmdTlsSocket(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var cafile: ?[]const u8 = null;
    var cadir: ?[]const u8 = null;
    var require_verify = false;
    var servername: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "-cafile") and i + 1 < args.len) {
            i += 1;
            cafile = args[i];
        } else if (std.mem.eql(u8, a, "-cadir") and i + 1 < args.len) {
            i += 1;
            cadir = args[i];
        } else if (std.mem.eql(u8, a, "-require") and i + 1 < args.len) {
            i += 1;
            require_verify = !std.mem.eql(u8, args[i], "0") and !std.ascii.eqlIgnoreCase(args[i], "false");
        } else if (std.mem.eql(u8, a, "-servername") and i + 1 < args.len) {
            i += 1;
            servername = args[i];
        } else if (a.len > 0 and a[0] == '-' and i + 1 < args.len and !std.mem.eql(u8, a, "-async")) {
            i += 1;
        } else if (std.mem.eql(u8, a, "-async")) {
            continue;
        } else break;
    }
    if (i + 1 >= args.len) return interp.fail("wrong # args: should be \"::tls::socket ?options? host port\"", .{});
    const host = args[i];
    const port_i = compat_mod.parseTclInt(args[i + 1], false) orelse return interp.fail("expected integer port", .{});
    const sock_id = try cmdSocket(interp, null, &.{ "socket", host, args[i + 1] });
    errdefer {
        if (interp.channels.fetchRemove(sock_id)) |kv_rm| {
            var kv = kv_rm;
            freeTclChannel(interp.allocator, &kv.value);
            interp.allocator.free(kv.key);
        }
        interp.allocator.free(sock_id);
    }
    const ch = interp.channels.getPtr(sock_id).?;
    _ = port_i;
    upgradeChanToTls(interp, ch, cafile, cadir, require_verify, servername orelse host) catch |err| {
        return interp.fail("TLS handshake failed: {s}", .{@errorName(err)});
    };
    return sock_id;
}

fn cmdTlsImport(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"::tls::import channel ?options?\"", .{});
    const ch = interp.channels.getPtr(args[1]) orelse return interp.fail("can not find channel named \"{s}\"", .{args[1]});
    var cafile: ?[]const u8 = null;
    var cadir: ?[]const u8 = null;
    var require_verify = false;
    var servername: ?[]const u8 = null;
    var i: usize = 2;
    while (i + 1 < args.len) : (i += 2) {
        if (std.mem.eql(u8, args[i], "-cafile")) cafile = args[i + 1] else if (std.mem.eql(u8, args[i], "-cadir")) cadir = args[i + 1] else if (std.mem.eql(u8, args[i], "-require")) require_verify = !std.mem.eql(u8, args[i + 1], "0") else if (std.mem.eql(u8, args[i], "-servername")) servername = args[i + 1];
    }
    if (ch.tls == null) {
        upgradeChanToTls(interp, ch, cafile, cadir, require_verify, servername) catch |err| {
            return interp.fail("TLS import failed: {s}", .{@errorName(err)});
        };
    }
    return interp.allocator.dupe(u8, args[1]);
}

fn cmdTlsStatus(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args: should be \"::tls::status channel\"", .{});
    const ch = interp.channels.getPtr(args[1]) orelse return interp.fail("can not find channel named \"{s}\"", .{args[1]});
    if (ch.tls == null) return formatList(interp.allocator, &.{ "tls", "0" });
    return formatList(interp.allocator, &.{ "tls", "1", "state", "established", "engine", "ArmorTLS" });
}

fn cmdHttpConfig(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len <= 1) {
        return formatList(interp.allocator, &.{ "-useragent", interp.http_useragent });
    }
    var i: usize = 1;
    while (i + 1 < args.len) : (i += 2) {
        if (std.mem.eql(u8, args[i], "-useragent")) {
            const dup = try interp.allocator.dupe(u8, args[i + 1]);
            interp.allocator.free(interp.http_useragent);
            interp.http_useragent = dup;
        }
    }
    return interp.allocator.dupe(u8, interp.http_useragent);
}

fn cmdHttpRegister(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 4) return interp.fail("wrong # args: should be \"::http::register proto port command\"", .{});
    return interp.allocator.dupe(u8, args[2]);
}

fn cmdHttpFormatQuery(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(interp.allocator);
    var i: usize = 1;
    while (i + 1 < args.len) : (i += 2) {
        if (i > 1) try out.append(interp.allocator, '&');
        try appendUrlEncoded(interp.allocator, &out, args[i]);
        try out.append(interp.allocator, '=');
        try appendUrlEncoded(interp.allocator, &out, args[i + 1]);
    }
    return out.toOwnedSlice(interp.allocator);
}

fn appendUrlEncoded(allocator: Allocator, out: *std.ArrayList(u8), s: []const u8) !void {
    for (s) |ch| {
        if (std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_' or ch == '.' or ch == '~') {
            try out.append(allocator, ch);
        } else if (ch == ' ') {
            try out.append(allocator, '+');
        } else {
            try out.print(allocator, "%{X:0>2}", .{ch});
        }
    }
}

fn decodeChunkedBodyAlloc(allocator: Allocator, raw: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var pos: usize = 0;
    while (pos < raw.len) {
        const crlf = std.mem.indexOfPos(u8, raw, pos, "\r\n") orelse break;
        var sz_str = raw[pos..crlf];
        if (std.mem.indexOfScalar(u8, sz_str, ';')) |semi| sz_str = sz_str[0..semi];
        sz_str = core.misc.rmSpace(sz_str);
        const chunk_sz = std.fmt.parseUnsigned(usize, sz_str, 16) catch break;
        pos = crlf + 2;
        if (chunk_sz == 0 or pos + chunk_sz > raw.len) break;
        try out.appendSlice(allocator, raw[pos .. pos + chunk_sz]);
        pos += chunk_sz;
        if (pos + 2 <= raw.len and raw[pos] == '\r' and raw[pos + 1] == '\n') pos += 2;
    }
    return out.toOwnedSlice(allocator);
}

fn cmdHttpGeturl(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"::http::geturl url ?options?\"", .{});
    const url = args[1];
    var method_opt: ?[]const u8 = null;
    var query_opt: ?[]const u8 = null;
    var headers_opt: ?[]const u8 = null;
    var cafile_opt: ?[]const u8 = null;
    var timeout_ms: i32 = 10_000;

    var i: usize = 2;
    while (i + 1 < args.len) : (i += 2) {
        const opt = args[i];
        const val = args[i + 1];
        if (std.mem.eql(u8, opt, "-method")) {
            method_opt = val;
        } else if (std.mem.eql(u8, opt, "-query")) {
            query_opt = val;
        } else if (std.mem.eql(u8, opt, "-headers")) {
            headers_opt = val;
        } else if (std.mem.eql(u8, opt, "-cafile")) {
            cafile_opt = val;
        } else if (std.mem.eql(u8, opt, "-timeout")) {
            timeout_ms = @intCast(@max(compat_mod.parseTclInt(val, false) orelse 10_000, 100));
        }
    }

    var is_tls = false;
    var rest = url;
    if (std.ascii.startsWithIgnoreCase(url, "https://")) {
        is_tls = true;
        rest = url[8..];
    } else if (std.ascii.startsWithIgnoreCase(url, "http://")) {
        rest = url[7..];
    } else {
        return interp.fail("unsupported URL \"{s}\"", .{url});
    }

    const slash_idx = std.mem.indexOfScalar(u8, rest, '/');
    const authority = if (slash_idx) |si| rest[0..si] else rest;
    const req_path = if (slash_idx) |si| rest[si..] else "/";

    var host = authority;
    var port: u16 = if (is_tls) 443 else 80;
    if (std.mem.lastIndexOfScalar(u8, authority, ':')) |col| {
        if (authority[0] != '[' or std.mem.indexOfScalar(u8, authority, ']').? < col) {
            host = authority[0..col];
            port = std.fmt.parseUnsigned(u16, authority[col + 1 ..], 10) catch port;
        }
    }
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') host = host[1 .. host.len - 1];

    const ip = net.dns.resolveHostSync(interp.allocator, host, false) catch |err| {
        return interp.fail("http connect failed: {s}", .{@errorName(err)});
    };
    const conn = net.socket.connectNonBlocking(ip, port, null) catch |err| {
        return interp.fail("http connect failed: {s}", .{@errorName(err)});
    };
    var fd_open = true;
    defer if (fd_open) net.socket.closeFd(conn.fd);

    if (!conn.connected) {
        var pfd = [_]std.posix.pollfd{.{ .fd = conn.fd, .events = std.posix.POLL.OUT, .revents = 0 }};
        const rc = std.posix.poll(&pfd, timeout_ms) catch 0;
        if (rc <= 0) return interp.fail("http connect timed out", .{});
        net.socket.checkConnectComplete(conn.fd) catch |err| {
            return interp.fail("http connect failed: {s}", .{@errorName(err)});
        };
    }

    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(interp.allocator);
    const method = method_opt orelse if (query_opt != null) "POST" else "GET";
    try req.print(interp.allocator, "{s} {s} HTTP/1.1\r\nHost: {s}\r\nUser-Agent: {s}\r\nConnection: close\r\n", .{
        method, req_path, authority, interp.http_useragent,
    });
    if (headers_opt) |hs| {
        var hitems = try splitList(interp.allocator, hs);
        defer freeStringList(interp.allocator, &hitems);
        var hi: usize = 0;
        while (hi + 1 < hitems.items.len) : (hi += 2) {
            try req.print(interp.allocator, "{s}: {s}\r\n", .{ hitems.items[hi], hitems.items[hi + 1] });
        }
    }
    if (query_opt) |qbody| {
        try req.print(interp.allocator, "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {d}\r\n\r\n{s}", .{ qbody.len, qbody });
    } else {
        try req.appendSlice(interp.allocator, "\r\n");
    }

    var resp_buf: std.ArrayList(u8) = .empty;
    defer resp_buf.deinit(interp.allocator);

    if (is_tls) {
        var tctx = net.tls_stream.TlsContext.init(interp.allocator);
        defer tctx.deinit();
        if (cafile_opt) |cf| {
            tctx.loadCaFile(cf) catch |err| return interp.fail("tls cafile error: {s}", .{@errorName(err)});
            tctx.verify_mode = .verify_peer;
        } else {
            tctx.verify_mode = .none;
        }
        var ts = net.tls_stream.TlsStream.initClient(interp.allocator, &tctx, .{
            .server_name = host,
            .verify_mode = tctx.verify_mode,
        }) catch |err| return interp.fail("http tls init failed: {s}", .{@errorName(err)});
        defer {
            ts.closeNotify(conn.fd) catch {};
            ts.deinit();
        }
        const deadline = platform.realtimeMillis() + timeout_ms;
        while (!ts.handshakeDone() and platform.realtimeMillis() < deadline) {
            const st = ts.stepHandshake(conn.fd) catch |err| return interp.fail("http tls handshake failed: {s}", .{@errorName(err)});
            if (st == .established) break;
            const ev: i16 = if (ts.hasPendingWrite()) (std.posix.POLL.IN | std.posix.POLL.OUT) else std.posix.POLL.IN;
            var pfd = [_]std.posix.pollfd{.{ .fd = conn.fd, .events = ev, .revents = 0 }};
            _ = std.posix.poll(&pfd, 25) catch 0;
        }
        if (!ts.handshakeDone()) return interp.fail("http tls handshake timed out", .{});

        var woff: usize = 0;
        while (woff < req.items.len) {
            const nw = ts.writePlaintext(conn.fd, req.items[woff..]) catch |err| return interp.fail("http tls write failed: {s}", .{@errorName(err)});
            if (nw > 0) woff += nw else {
                var pfd = [_]std.posix.pollfd{.{ .fd = conn.fd, .events = std.posix.POLL.OUT, .revents = 0 }};
                _ = std.posix.poll(&pfd, 50) catch 0;
            }
        }
        _ = ts.flush(conn.fd) catch {};

        var chunk: [4096]u8 = undefined;
        while (platform.realtimeMillis() < deadline) {
            switch (ts.readPlaintext(conn.fd, &chunk) catch break) {
                .data => |n| try resp_buf.appendSlice(interp.allocator, chunk[0..n]),
                .eof => break,
                .would_block => {
                    var pfd = [_]std.posix.pollfd{.{ .fd = conn.fd, .events = std.posix.POLL.IN, .revents = 0 }};
                    if ((std.posix.poll(&pfd, 50) catch 0) < 0) break;
                },
            }
        }
    } else {
        var woff: usize = 0;
        while (woff < req.items.len) {
            const rc = std.posix.system.write(conn.fd, req.items[woff..].ptr, req.items.len - woff);
            switch (std.posix.errno(rc)) {
                .SUCCESS => woff += @intCast(rc),
                .AGAIN, .INTR => {
                    var pfd = [_]std.posix.pollfd{.{ .fd = conn.fd, .events = std.posix.POLL.OUT, .revents = 0 }};
                    _ = std.posix.poll(&pfd, 50) catch 0;
                },
                else => return interp.fail("http write failed", .{}),
            }
        }
        const deadline = platform.realtimeMillis() + timeout_ms;
        var chunk: [4096]u8 = undefined;
        while (platform.realtimeMillis() < deadline) {
            if (std.posix.read(conn.fd, &chunk)) |n| {
                if (n == 0) break;
                try resp_buf.appendSlice(interp.allocator, chunk[0..n]);
            } else |err| switch (err) {
                error.WouldBlock => {
                    var pfd = [_]std.posix.pollfd{.{ .fd = conn.fd, .events = std.posix.POLL.IN, .revents = 0 }};
                    if ((std.posix.poll(&pfd, 50) catch 0) < 0) break;
                },
                else => break,
            }
        }
    }
    net.socket.closeFd(conn.fd);
    fd_open = false;

    const raw_resp = resp_buf.items;
    var hdr_end: usize = raw_resp.len;
    var body_start: usize = raw_resp.len;
    if (std.mem.indexOf(u8, raw_resp, "\r\n\r\n")) |p| {
        hdr_end = p;
        body_start = p + 4;
    } else if (std.mem.indexOf(u8, raw_resp, "\n\n")) |p| {
        hdr_end = p;
        body_start = p + 2;
    }

    const hdr_block = raw_resp[0..hdr_end];
    const body_raw = if (body_start <= raw_resp.len) raw_resp[body_start..] else "";

    var status_line: []const u8 = "";
    var ncode_s: []const u8 = "000";
    var is_chunked = false;
    var meta_items: std.ArrayList([]u8) = .empty;
    defer freeStringList(interp.allocator, &meta_items);

    var lines = std.mem.splitScalar(u8, hdr_block, '\n');
    if (lines.next()) |first_ln| {
        status_line = std.mem.trimEnd(u8, first_ln, "\r");
        var sp = std.mem.tokenizeScalar(u8, status_line, ' ');
        _ = sp.next();
        if (sp.next()) |c| ncode_s = c;
    }
    while (lines.next()) |ln| {
        const clean = std.mem.trimEnd(u8, ln, "\r");
        if (std.mem.indexOfScalar(u8, clean, ':')) |col| {
            const hk = core.misc.rmSpace(clean[0..col]);
            const hv = core.misc.rmSpace(clean[col + 1 ..]);
            try meta_items.append(interp.allocator, try interp.allocator.dupe(u8, hk));
            try meta_items.append(interp.allocator, try interp.allocator.dupe(u8, hv));
            if (std.ascii.eqlIgnoreCase(hk, "Transfer-Encoding") and std.ascii.eqlIgnoreCase(hv, "chunked")) {
                is_chunked = true;
            }
        }
    }

    const meta_views = try interp.allocator.alloc([]const u8, meta_items.items.len);
    defer interp.allocator.free(meta_views);
    for (meta_items.items, 0..) |m, k| meta_views[k] = m;

    const final_body = if (is_chunked) try decodeChunkedBodyAlloc(interp.allocator, body_raw) else try interp.allocator.dupe(u8, body_raw);
    errdefer interp.allocator.free(final_body);

    const token_id = try std.fmt.allocPrint(interp.allocator, "::http::{d}", .{interp.next_http_id});
    interp.next_http_id += 1;
    errdefer interp.allocator.free(token_id);

    try interp.http_tokens.put(interp.allocator, token_id, .{
        .status = try interp.allocator.dupe(u8, if (raw_resp.len > 0) "ok" else "eof"),
        .code = try interp.allocator.dupe(u8, status_line),
        .ncode = try interp.allocator.dupe(u8, ncode_s),
        .body = final_body,
        .meta = try formatList(interp.allocator, meta_views),
    });
    return interp.allocator.dupe(u8, token_id);
}

fn findHttpToken(interp: *Interp, tok: []const u8) EvalError!*HttpToken {
    return interp.http_tokens.getPtr(tok) orelse interp.fail("invalid http token \"{s}\"", .{tok});
}

fn cmdHttpData(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args", .{});
    const t = try findHttpToken(interp, args[1]);
    return interp.allocator.dupe(u8, t.body);
}

fn cmdHttpStatus(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args", .{});
    const t = try findHttpToken(interp, args[1]);
    return interp.allocator.dupe(u8, t.status);
}

fn cmdHttpNcode(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args", .{});
    const t = try findHttpToken(interp, args[1]);
    return interp.allocator.dupe(u8, t.ncode);
}

fn cmdHttpCode(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args", .{});
    const t = try findHttpToken(interp, args[1]);
    return interp.allocator.dupe(u8, t.code);
}

fn cmdHttpMeta(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args", .{});
    const t = try findHttpToken(interp, args[1]);
    return interp.allocator.dupe(u8, t.meta);
}

fn cmdHttpSize(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args", .{});
    const t = try findHttpToken(interp, args[1]);
    return std.fmt.allocPrint(interp.allocator, "{d}", .{t.body.len});
}

fn cmdHttpCleanup(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args", .{});
    if (interp.http_tokens.fetchRemove(args[1])) |kv| {
        interp.allocator.free(kv.key);
        var val = kv.value;
        val.deinit(interp.allocator);
    }
    return interp.allocator.dupe(u8, "");
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "Tcl Dodekalogue parser, procs, defaults/args, global/upvar/uplevel, namespaces, and rename" {
    const a = std.testing.allocator;
    var interp = try Interp.init(a);
    defer interp.deinit();

    const script =
        \\set x 10
        \\proc add_k {a {k 5}} {
        \\  global x
        \\  expr {$a + $k + $x}
        \\}
        \\proc sum_all {args} {
        \\  set total 0
        \\  foreach n $args { set total [expr {$total + $n}] }
        \\  return $total
        \\}
        \\proc bump {varName} {
        \\  upvar 1 $varName target
        \\  incr target 7
        \\}
        \\namespace eval ::mybot {
        \\  variable greeting "hello"
        \\}
        \\set counter 3
        \\bump counter
        \\list [add_k 2] [add_k 2 8] [sum_all 1 2 3 4] $counter $::mybot::greeting
    ;
    const res = try interp.eval(script);
    defer a.free(res);
    try std.testing.expectEqualStrings("17 20 10 10 hello", res);

    // Rename & catch
    const res2 = try interp.eval("rename add_k my_add; catch {add_k 1} err; list [my_add 1] [info exists err]");
    defer a.free(res2);
    try std.testing.expectEqualStrings("16 1", res2);
}

test "Tcl lists, strings, dicts, arrays, switch, regexp/regsub, and step budget" {
    const a = std.testing.allocator;
    var interp = try Interp.init(a);
    defer interp.deinit();

    const script =
        \\set lst [list a "hello world" {c d} e]
        \\set r1 [lrange $lst 1 end-1]
        \\set joined [join $r1 "|"]
        \\set chars [llength [split "abc" ""]]
        \\set mapped [string map {foo bar} "foo baz foo"]
        \\set trimmed [string trim "\001ACTION waves\001" \001]
        \\set d [dict create k1 v1 k2 v2]
        \\dict set d k3 v3
        \\set arr(foo) 42
        \\set arr(bar) 99
        \\regsub -all {[^0-9]} "a1b2c3" "" digits
        \\set sw [switch -glob -- "foobar" { *bar {set s matched} default {set s no} }]
        \\list $joined $chars $mapped $trimmed [dict get $d k3] [array size arr] $digits $sw
    ;
    const res = try interp.eval(script);
    defer a.free(res);
    try std.testing.expectEqualStrings("{hello world|c d} 3 {bar baz bar} {ACTION waves} v3 2 123 matched", res);

    // Step budget prevents infinite loops cleanly
    interp.max_steps = 200;
    try std.testing.expectError(error.StepBudgetExceeded, interp.eval("while {1} { incr i }"));
}

test "Tcl 9.1 new commands, subcommands, Unicode, const, lseq/lfilter/lpop/lremove/ledit, try/apply" {
    const a = std.testing.allocator;
    var interp = try Interp.init(a);
    defer interp.deinit();

    const script =
        \\const PI_APPROX 3.14
        \\set err_const [catch {set PI_APPROX 4} msg]
        \\set err_unset [catch {unset PI_APPROX} umsg]
        \\set s1 [lseq 5]
        \\set s2 [lseq 1 to 7 by 2]
        \\set s3 [lseq 10 .. 4 by -3]
        \\set s4 [lseq 100 count 3 by 10]
        \\set work {a {x y z} b c}
        \\set popped [lpop work 1 1]
        \\set edited [ledit work 0 0 A1 A2]
        \\set rem [lremove {zero one two three four} 1 3]
        \\set filt [lfilter n [lseq 1 6] -expr {$n % 2 == 0}]
        \\set mapped [lmap n {1 2 3} {expr {$n * 10}}]
        \\set strided [lsort -stride 2 -index 0 -integer {10 ten 2 two 5 five}]
        \\set d [dict create a 1 b 2]
        \\set gd [dict getdef $d missing fallback]
        \\array default set cfg_arr "default_v"
        \\set cfg_arr(host) "irc.libera.chat"
        \\set adef $cfg_arr(nonexistent)
        \\set ins [string insert "abde" 2 "c"]
        \\set isd [list [string is dict {k 1 m 2}] [string is dict {k 1 m}] [string is unicode "hello"]]
        \\set dec [unicode normalize -form NFD "\u00e9"]
        \\set rec [unicode normalize -form NFC $dec]
        \\set cps [unicode codepoints "Hi"]
        \\set fcps [unicode fromcodepoints $cps]
        \\set lam [apply {{x {y 2}} {expr {$x * $y}}} 6]
        \\set try_r [try {throw {MY ERR} boom} trap {MY ERR} {e} {set _ $e} finally {set fin_ran 1}]
        \\set nums [expr {1_000_000 + 0o10 + 0d08 + 010 + isqrt(81)}]
        \\set math_r [list [expr {int(round(hypot(3, 4)))}] [expr {int(pow(2, 5))}] [expr {int(log2(16))}]]
        \\list [info tclversion] [info patchlevel] [info consts] [info commandtype lseq] [info commandtype set] $err_const $err_unset $s1 $s2 $s3 $s4 $popped $work $rem $filt $mapped $strided $gd $adef $ins $isd [string length $dec] [string bytelength $dec] $rec $cps $fcps $lam $try_r $fin_ran $nums $math_r
    ;
    const res = try interp.eval(script);
    defer a.free(res);
    try std.testing.expectEqualStrings(
        "9.1 9.1.0 PI_APPROX native native 1 1 {0 1 2 3 4} {1 3 5 7} {10 7 4} {100 110 120} y {A1 A2 {x z} b c} {zero two four} {2 4 6} {10 20 30} {2 two 5 five 10 ten} fallback default_v abcde {1 0 1} 2 3 \xc3\xa9 {72 105} Hi 12 boom 1 1000035 {5 32 4}",
        res,
    );

    // readFile / writeFile + file tempdir + file delete
    const rw_res = try interp.eval(
        \\set td [file tempdir zigdrop_t9]
        \\set fp [file join $td hello.txt]
        \\writeFile $fp "line1\nline2"
        \\set rd [readFile $fp]
        \\set sz [file size $fp]
        \\set isd [list [file isdirectory $td] [file isfile $fp]]
        \\file delete $fp $td
        \\list $rd $sz $isd [file exists $td]
    );
    defer a.free(rw_res);
    try std.testing.expectEqualStrings("{line1\nline2} 11 {1 1} 0", rw_res);

    // Monotonic clock & tcl::timer + clock add weekdays (2026-12-18 is Friday + 1 weekday = Monday 2026-12-21 = +3 days = +259200s)
    const clk_res = try interp.eval(
        \\set t0 [tcl::timer now]
        \\set t1 [tcl::timer elapsed $t0]
        \\set m0 [clock monotonic]
        \\set mon [clock add 1797552000 1 weekdays]
        \\list [expr {$t1 >= 0}] [expr {$m0 > 0}] $mon [encoding profiles]
    );
    defer a.free(clk_res);
    try std.testing.expectEqualStrings("1 1 1797811200 {strict tcl8 replace}", clk_res);
}

test "Tcl 8.x compatibility layer across auto, tcl9_strict, tcl8, encoding profiles, and scoped source" {
    const a = std.testing.allocator;
    var interp = try Interp.init(a);
    defer interp.deinit();

    // Create temp Tcl 8 legacy script & invalid UTF-8 test file
    const tmp_dir = try interp.eval("file tempdir zigdrop_compat_t");
    defer {
        const dz = a.allocSentinel(u8, tmp_dir.len, 0) catch null;
        if (dz) |s| {
            _ = std.posix.system.unlinkat(std.posix.AT.FDCWD, s.ptr, std.posix.AT.REMOVEDIR);
            a.free(s);
        }
        a.free(tmp_dir);
    }
    const leg_path = try std.fmt.allocPrint(a, "{s}/legacy8.tcl", .{tmp_dir});
    defer a.free(leg_path);
    const bin_path = try std.fmt.allocPrint(a, "{s}/bad_utf8.txt", .{tmp_dir});
    defer a.free(bin_path);

    const legacy_script =
        \\package require Tcl 8.5
        \\set oct [expr {010}]
        \\set bl [string bytelength "abcd"]
        \\set cval [case foo in {f* {set _ matched_case} default {set _ nope}}]
        \\set legacy_ver [info tclversion]
    ;
    try store_backend.atomicWriteFile(a, leg_path, legacy_script, 0o600);
    defer store_backend.deleteFileIfExists(a, leg_path);
    try store_backend.atomicWriteFile(a, bin_path, "abc\xff\xfe", 0o600);
    defer store_backend.deleteFileIfExists(a, bin_path);

    // 1. Default `auto` mode: top-level is Tcl 9.1 (`010 == 10`), sourcing a Tcl 8 script
    // activates Tcl 8 quirks strictly inside that script's scope, leaving outer Tcl 9.1 intact.
    const auto_cmd = try std.fmt.allocPrint(a,
        \\set outer_before [list [info tclversion] [expr {{010}}]]
        \\source "{s}"
        \\set inner [list $legacy_ver $oct $bl $cval]
        \\set outer_after [list [info tclversion] $::tcl_version [expr {{010}}]]
        \\set inline8 [tcl::compat eval -version 8.6 {{expr {{010}}}}]
        \\set compat_hits [tcl::compat scripts]
        \\list $outer_before $inner $outer_after $inline8 [expr {{[llength $compat_hits] >= 1}}]
    , .{leg_path});
    defer a.free(auto_cmd);
    const auto_res = try interp.eval(auto_cmd);
    defer a.free(auto_res);
    try std.testing.expectEqualStrings("{9.1 10} {8.6 8 4 matched_case} {9.1 9.1 10} 8 1", auto_res);

    // 2. Encoding profiles: `auto`/`tcl8` pass raw bytes; `tcl9_strict` raises TclError; `-profile replace` substitutes U+FFFD.
    const io_perm = try std.fmt.allocPrint(a,
        \\set rf_ok [readFile "{s}"]
        \\set ch [open "{s}" r]
        \\fconfigure $ch -profile replace
        \\set rep [read $ch]
        \\close $ch
        \\list [string length $rf_ok] $rep
    , .{ bin_path, bin_path });
    defer a.free(io_perm);
    const io_perm_res = try interp.eval(io_perm);
    defer a.free(io_perm_res);
    try std.testing.expectEqualStrings("5 abc\xef\xbf\xbd\xef\xbf\xbd", io_perm_res);

    // 3. `tcl9_strict` mode disables all Tcl 8 shims cleanly
    try interp.setCompatMode(.tcl9_strict);
    const strict_check = try std.fmt.allocPrint(a,
        \\set r_p8 [catch {{package require Tcl 8.5}}]
        \\set r_p9 [package require Tcl 8.5-]
        \\set r_case [catch {{case x in {{* {{set _ 1}}}}}}]
        \\set r_byte [catch {{string bytelength abc}}]
        \\set r_trace [catch {{trace variable g w noop}}]
        \\set r_ns [namespace eval ::iso_ns {{set inner 1}}]
        \\set g_var "top_val"
        \\set r_ns_miss [catch {{namespace eval ::iso_ns {{set g_var}}}}]
        \\set r_utf8 [catch {{readFile "{s}"}}]
        \\set r_oct [expr {{010}}]
        \\list $r_p8 $r_p9 $r_case $r_byte $r_trace $r_ns_miss $r_utf8 $r_oct
    , .{bin_path});
    defer a.free(strict_check);
    const strict_res = try interp.eval(strict_check);
    defer a.free(strict_res);
    try std.testing.expectEqualStrings("1 9.1.0 1 1 1 1 1 10", strict_res);

    // 4. `tcl8` mode enables full global Tcl 8.6 emulation
    try interp.setCompatMode(.tcl8);
    const tcl8_res = try interp.eval(
        \\list [info tclversion] [info patchlevel] [package require Tcl 8.6] [expr {010}] [case hi {h* {list ok}}] [string bytelength "xyz"]
    );
    defer a.free(tcl8_res);
    try std.testing.expectEqualStrings("8.6 8.6.18 8.6.18 8 ok 3", tcl8_res);
}

test "Auto-detection in source, UTF-8 string ops, lsort -stride -index, return -code, and encoding convert" {
    const a = std.testing.allocator;
    var interp = try Interp.init(a);
    defer interp.deinit();

    // 1. UTF-8 string length vs bytelength, index, range, insert, reverse + lsort -stride -index + return -code + encoding convert
    const polish_res = try interp.eval(
        \\set word "caf\u00e9"
        \\set ulen [string length $word]
        \\set blen [string bytelength $word]
        \\set ch [string index $word 3]
        \\set rng [string range $word 1 3]
        \\set ins [string insert $word 3 "!"]
        \\set rev [string reverse $word]
        \\set sorted [lsort -stride 2 -index 1 -integer {ten 10 two 2 five 5}]
        \\set r_trap [try {proc f {} {return -code error -errorcode MY_CODE "boom"}; f} trap MY_CODE {e} {set _ $e}]
        \\set e_from [encoding convertfrom iso8859-1 "\xe9"]
        \\set e_to [encoding convertto iso8859-1 "\xc3\xa9"]
        \\set e_asc_strict [catch {encoding convertto -profile strict ascii "\xc3\xa9"}]
        \\set e_asc_rep [encoding convertto -profile replace ascii "\xc3\xa9"]
        \\list $ulen $blen $ch $rng $ins $rev $sorted $r_trap $e_from $e_to $e_asc_strict $e_asc_rep
    );
    defer a.free(polish_res);
    try std.testing.expectEqualStrings("4 5 \xc3\xa9 af\xc3\xa9 caf!\xc3\xa9 \xc3\xa9fac {two 2 five 5 ten 10} boom \xc3\xa9 \xe9 1 ?", polish_res);

    // 2. Automatic per-script detection during `source` in `auto` mode
    const tmp_dir = try interp.eval("file tempdir zigdrop_autodet_t");
    defer {
        const dz = a.allocSentinel(u8, tmp_dir.len, 0) catch null;
        if (dz) |s| {
            _ = std.posix.system.unlinkat(std.posix.AT.FDCWD, s.ptr, std.posix.AT.REMOVEDIR);
            a.free(s);
        }
        a.free(tmp_dir);
    }
    const p9 = try std.fmt.allocPrint(a, "{s}/modern9.tcl", .{tmp_dir});
    defer a.free(p9);
    const p8_implicit = try std.fmt.allocPrint(a, "{s}/implicit8.tcl", .{tmp_dir});
    defer a.free(p8_implicit);
    const p8_latin1 = try std.fmt.allocPrint(a, "{s}/latin1_8.tcl", .{tmp_dir});
    defer a.free(p8_latin1);

    try store_backend.atomicWriteFile(a, p9, "const C9 42\nset m9_d [expr {0d08 + 1_000}]\nset m9_oct [expr [string cat \"0\" \"10\"]]\nset m9_case [catch {eval [string cat \"ca\" \"se a {a {set _ 1}}\"]}]\n", 0o600);
    defer store_backend.deleteFileIfExists(a, p9);
    try store_backend.atomicWriteFile(a, p8_implicit, "trace variable g_tr w tr_cb\nset i8_oct [expr {010}]\nset i8_ver [info tclversion]\n", 0o600);
    defer store_backend.deleteFileIfExists(a, p8_implicit);
    try store_backend.atomicWriteFile(a, p8_latin1, "set latin_word \"caf\xe9\"\n", 0o600);
    defer store_backend.deleteFileIfExists(a, p8_latin1);

    const det_script = try std.fmt.allocPrint(a,
        \\source "{s}"
        \\source "{s}"
        \\source "{s}"
        \\set dmap [tcl::compat detected]
        \\set m9_mode [dict get [dict get $dmap "{s}"] mode]
        \\set i8_mode [dict get [dict get $dmap "{s}"] mode]
        \\set l8_mode [dict get [dict get $dmap "{s}"] mode]
        \\set inline_d [dict get [tcl::compat detect "lseq 1 5\nconst X 1"] mode]
        \\list $m9_oct $m9_case $i8_oct $i8_ver $m9_mode $i8_mode $l8_mode $inline_d [info tclversion]
    , .{ p9, p8_implicit, p8_latin1, p9, p8_implicit, p8_latin1 });
    defer a.free(det_script);

    const det_res = try interp.eval(det_script);
    defer a.free(det_res);
    try std.testing.expectEqualStrings("10 1 8 8.6 tcl9_strict tcl8 tcl8 tcl9_strict 9.1", det_res);

    // 3. Lexical per-proc compat isolation + header pragma support
    const p8_procs = try std.fmt.allocPrint(a, "{s}/procs8.tcl", .{tmp_dir});
    defer a.free(p8_procs);
    const p9_procs = try std.fmt.allocPrint(a, "{s}/procs9.tcl", .{tmp_dir});
    defer a.free(p9_procs);
    const p_pragma = try std.fmt.allocPrint(a, "{s}/pragma8.tcl", .{tmp_dir});
    defer a.free(p_pragma);

    try store_backend.atomicWriteFile(a, p8_procs, "trace variable _x w _cb\nproc oct8 {} { expr {010} }\nproc blen8 {s} { string bytelength $s }\n", 0o600);
    defer store_backend.deleteFileIfExists(a, p8_procs);
    try store_backend.atomicWriteFile(a, p9_procs, "const P9_K 7\nproc dec9 {} { expr [string cat \"0\" \"10\"] }\n", 0o600);
    defer store_backend.deleteFileIfExists(a, p9_procs);
    try store_backend.atomicWriteFile(a, p_pragma, "# tcl-compat: tcl8\nset pr_oct [expr {010}]\nset pr_ver [info tclversion]\n", 0o600);
    defer store_backend.deleteFileIfExists(a, p_pragma);

    const lex_cmd = try std.fmt.allocPrint(a,
        \\source "{s}"
        \\source "{s}"
        \\source "{s}"
        \\set top_oct [oct8]
        \\set in_strict [tcl::compat eval -version 9.1 {{blen8 "abc"}}]
        \\set in_tcl8 [tcl::compat eval -version 8.6 {{dec9}}]
        \\set pr_det [dict get [dict get [tcl::compat detected] "{s}"] reason]
        \\set conf9 [dict get [tcl::compat detect "const X 1"] confidence]
        \\list $top_oct $in_strict $in_tcl8 $pr_oct $pr_ver $pr_det $conf9 [info tclversion]
    , .{ p8_procs, p9_procs, p_pragma, p_pragma });
    defer a.free(lex_cmd);

    const lex_res = try interp.eval(lex_cmd);
    defer a.free(lex_res);
    try std.testing.expectEqualStrings("8 3 10 8 8.6 {file pragma} high 9.1", lex_res);
}

test "Tcl pid, pwd/cd, glob, seek/tell, binary, exec, trace, and clock scan" {
    const a = std.testing.allocator;
    var interp = try Interp.init(a);
    defer interp.deinit();

    // Save cwd and clean temp dir in .zig-cache
    const orig_pwd = try interp.eval("pwd");
    defer a.free(orig_pwd);
    const dir_path = ".zig-cache/tcl_ext_test";
    const f1_path = ".zig-cache/tcl_ext_test/alpha.txt";
    const f2_path = ".zig-cache/tcl_ext_test/beta.dat";
    const dz = try a.allocSentinel(u8, dir_path.len, 0);
    defer a.free(dz);
    @memcpy(dz[0..dir_path.len], dir_path);
    _ = std.os.linux.mkdir(dz.ptr, 0o755);
    defer {
        store_backend.deleteFileIfExists(a, f1_path);
        store_backend.deleteFileIfExists(a, f2_path);
        _ = std.os.linux.rmdir(dz.ptr);
    }
    try store_backend.atomicWriteFile(a, f1_path, "abcdef", 0o600);
    try store_backend.atomicWriteFile(a, f2_path, "123456", 0o600);

    const sys_script = try std.fmt.allocPrint(a,
        \\set p [pid]
        \\set g [lsort [glob -directory "{s}" -tails *.txt]]
        \\set g_none [glob -nocomplain -directory "{s}" *.nonexistent]
        \\cd "{s}"
        \\set inner_pwd [pwd]
        \\cd "{s}"
        \\set fd [open "{s}" r+]
        \\seek $fd 2 start
        \\set c1 [read $fd 2]
        \\set pos [tell $fd]
        \\close $fd
        \\set bf [binary format a4Si "ABCD" 0x1234 99]
        \\set hex [binary encode hex $bf]
        \\set dec [binary decode hex $hex]
        \\set n [binary scan $dec a4Si s_a s_S s_i]
        \\set b64e [binary encode base64 "zigdrop"]
        \\set b64d [binary decode base64 $b64e]
        \\set ex [exec echo hello_exec]
        \\list [expr {{$p > 0}}] $g [llength $g_none] [string match "*tcl_ext_test" $inner_pwd] $c1 $pos $n $s_a $s_S $s_i $b64d $ex
    , .{ dir_path, dir_path, dir_path, orig_pwd, f1_path });
    defer a.free(sys_script);

    const sys_res = try interp.eval(sys_script);
    defer a.free(sys_res);
    try std.testing.expectEqualStrings("1 alpha.txt 0 1 cd 4 3 ABCD 4660 99 zigdrop hello_exec", sys_res);

    // Real variable traces (read / write / unset)
    const tr_res = try interp.eval(
        \\set trace_log {}
        \\proc on_tr {name1 name2 op} {
        \\  global trace_log
        \\  lappend trace_log "${name1}:${op}"
        \\}
        \\trace add variable tvar {read write unset} on_tr
        \\set tvar 10
        \\set x $tvar
        \\unset tvar
        \\set trace_log
    );
    defer a.free(tr_res);
    try std.testing.expectEqualStrings("tvar:write tvar:read tvar:unset", tr_res);

    // Enhanced clock scan + clock format -format
    const clk_res = try interp.eval(
        \\set t1 [clock scan "2026-12-17 12:30:00" -gmt 1]
        \\set f1 [clock format $t1 -format "%Y-%m-%d %H:%M" -gmt 1]
        \\set t2 [clock scan "+2 hours" -base $t1]
        \\set t3 [clock scan "17 Dec 2026"]
        \\list $f1 [expr {$t2 - $t1}] [clock format $t3 -format "%Y-%m-%d" -gmt 1]
    );
    defer a.free(clk_res);
    try std.testing.expectEqualStrings("{2026-12-17 12:30} 7200 2026-12-17", clk_res);
}

test "Tcl socket -server, fileevent, after, vwait, and packages base64/json/http/tls" {
    const a = std.testing.allocator;
    var interp = try Interp.init(a);
    defer interp.deinit();

    // 1. Packages base64 & json
    const pkg_res = try interp.eval(
        \\package require base64
        \\package require json
        \\set enc [::base64::encode "Hello Zig!"]
        \\set dec [::base64::decode $enc]
        \\set j [::json::dict2json {bot zigdrop ver 1.10}]
        \\set d [::json::json2dict $j]
        \\list $dec [dict get $d bot] [dict get $d ver]
    );
    defer a.free(pkg_res);
    try std.testing.expectEqualStrings("{Hello Zig!} zigdrop 1.10", pkg_res);

    // 2. Async socket -server + client + fileevent + after + vwait
    const ev_res = try interp.eval(
        \\set done 0
        \\set got ""
        \\proc on_read {chan} {
        \\  global got done
        \\  if {[gets $chan line] >= 0} {
        \\    set got $line
        \\    puts $chan "PONG:$line"
        \\    close $chan
        \\    set done 1
        \\  }
        \\}
        \\proc on_acc {chan addr port} {
        \\  fconfigure $chan -blocking 0
        \\  fileevent $chan readable [list on_read $chan]
        \\}
        \\set srv [socket -server on_acc -myaddr 127.0.0.1 0]
        \\set sp [lindex [fconfigure $srv -sockname] 2]
        \\set cli [socket 127.0.0.1 $sp]
        \\puts $cli "PING42"
        \\after 10 { }
        \\vwait done
        \\set reply [gets $cli]
        \\close $cli
        \\close $srv
        \\list $got $reply
    );
    defer a.free(ev_res);
    try std.testing.expectEqualStrings("PING42 PONG:PING42", ev_res);

    // 3. Loopback HTTP & HTTPS (ArmorTLS) test for `package require http` and `package require tls`
    const x509_ss = @import("../proto/x509_selfsign.zig");
    const pem_mod = @import("../proto/pem.zig");
    const ed_p8 = @import("../proto/ed25519_pkcs8.zig");
    const Ed25519 = std.crypto.sign.Ed25519;

    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x44));
    var cert_buf: [1024]u8 = undefined;
    const cert_der = try x509_ss.buildSelfSigned(&cert_buf, .{
        .common_name = "127.0.0.1",
        .dns_names = &.{"127.0.0.1"},
        .not_before = 1_704_067_200,
        .not_after = 1_924_991_999,
        .serial = &.{0x44},
        .key_pair = kp,
        .is_ca = true,
    });
    var cert_pem_buf: [2048]u8 = undefined;
    const cert_pem = try pem_mod.encode(&cert_pem_buf, "CERTIFICATE", cert_der);
    var sk_der_buf: [64]u8 = undefined;
    const sk_der = try ed_p8.encode(&sk_der_buf, kp.secret_key.seed());
    var key_pem_buf: [256]u8 = undefined;
    const key_pem = try pem_mod.encode(&key_pem_buf, "PRIVATE KEY", sk_der);

    var srv_tls_ctx = net.tls_stream.TlsContext.init(a);
    defer srv_tls_ctx.deinit();
    try srv_tls_ctx.loadCertAndKeyFromMemory(cert_pem, key_pem);

    var ls_http = try net.socket.ListenerSocket.bindAndListen(core.cidr.IpAddr.parse("127.0.0.1").?, 0, 4);
    defer ls_http.deinit();
    var ls_https = try net.socket.ListenerSocket.bindAndListen(core.cidr.IpAddr.parse("127.0.0.1").?, 0, 4);
    defer ls_https.deinit();

    const Servers = struct {
        fn runHttp(l: *net.socket.ListenerSocket) void {
            var acc_fd: std.posix.fd_t = -1;
            for (0..100) |_| {
                if (l.accept() catch null) |acc| {
                    acc_fd = acc.fd;
                    break;
                }
                net.socket.sleepMs(5);
            }
            if (acc_fd < 0) return;
            defer net.socket.closeFd(acc_fd);
            var buf: [1024]u8 = undefined;
            for (0..40) |_| {
                if (std.posix.read(acc_fd, &buf) catch null) |n| {
                    if (n > 0) break;
                }
                net.socket.sleepMs(5);
            }
            const resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"ok\":true,\"proto\":\"http\"}";
            _ = std.posix.system.write(acc_fd, resp.ptr, resp.len);
        }

        fn runHttps(alloc: Allocator, l: *net.socket.ListenerSocket, tctx: *const net.tls_stream.TlsContext) void {
            var acc_fd: std.posix.fd_t = -1;
            for (0..100) |_| {
                if (l.accept() catch null) |acc| {
                    acc_fd = acc.fd;
                    break;
                }
                net.socket.sleepMs(5);
            }
            if (acc_fd < 0) return;
            defer net.socket.closeFd(acc_fd);
            var ts = net.tls_stream.TlsStream.initServer(alloc, tctx, .{}) catch return;
            defer ts.deinit();
            for (0..100) |_| {
                if ((ts.stepHandshake(acc_fd) catch return) == .established) break;
                net.socket.sleepMs(5);
            }
            if (!ts.handshakeDone()) return;
            var buf: [1024]u8 = undefined;
            for (0..40) |_| {
                switch (ts.readPlaintext(acc_fd, &buf) catch return) {
                    .data => break,
                    .would_block => net.socket.sleepMs(5),
                    .eof => return,
                }
            }
            const resp = "HTTP/1.1 201 Created\r\nConnection: close\r\n\r\nTLS_OK";
            _ = ts.writePlaintext(acc_fd, resp) catch {};
            _ = ts.flush(acc_fd) catch {};
        }
    };

    const th_http = try std.Thread.spawn(.{}, Servers.runHttp, .{&ls_http});
    const th_https = try std.Thread.spawn(.{}, Servers.runHttps, .{ a, &ls_https, &srv_tls_ctx });

    const http_script = try std.fmt.allocPrint(a,
        \\package require http
        \\package require tls
        \\set t1 [::http::geturl "http://127.0.0.1:{d}/status" -timeout 3000]
        \\set b1 [::http::data $t1]
        \\set c1 [::http::ncode $t1]
        \\::http::cleanup $t1
        \\set t2 [::http::geturl "https://127.0.0.1:{d}/secure" -timeout 3000]
        \\set b2 [::http::data $t2]
        \\set c2 [::http::ncode $t2]
        \\::http::cleanup $t2
        \\list $c1 [dict get [::json::json2dict $b1] proto] $c2 $b2
    , .{ ls_http.port, ls_https.port });
    defer a.free(http_script);

    const h_res = try interp.eval(http_script);
    defer a.free(h_res);
    th_http.join();
    th_https.join();
    try std.testing.expectEqualStrings("200 http 201 TLS_OK", h_res);
}
