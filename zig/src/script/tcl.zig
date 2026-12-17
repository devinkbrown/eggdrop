// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Clean-room pure-Zig Tcl 8.6 interpreter implementing Tcl's 12 Dodekalogue rules,
//! lexical procs/frames, `global`/`upvar`/`uplevel`/`namespace`/`rename`, full `expr`,
//! `list`/`string`/`dict`/`array`/`regexp`/`regsub`/`format`/`info`/`clock`/`file`/`package`,
//! and bounded execution budgets (`max_steps`, `max_depth`) for script sandboxing.

const std = @import("std");
const platform = @import("../substrate/platform.zig");
const core = @import("../core/root.zig");
const store_backend = @import("../store/backend.zig");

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
    ns: []u8,

    pub fn deinit(self: *Frame, allocator: Allocator) void {
        var it = self.vars.iterator();
        while (it.next()) |e| {
            allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(allocator);
        }
        self.vars.deinit(allocator);
        allocator.free(self.ns);
    }
};

pub const TclChannel = struct {
    fd: std.posix.fd_t,
    eof: bool = false,
    writable: bool = false,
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
    next_chan_id: u32 = 1,
    result: []u8,
    error_info: []u8,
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
            .result = try allocator.dupe(u8, ""),
            .error_info = try allocator.dupe(u8, ""),
            .current_script = try allocator.dupe(u8, ""),
        };
        errdefer interp.deinit();

        try interp.frames.append(allocator, .{ .ns = try allocator.dupe(u8, "::") });
        try interp.namespaces.put(allocator, try allocator.dupe(u8, "::"), {});
        try interp.setGlobalVar("tcl_version", "8.6");
        try interp.setGlobalVar("tcl_patchLevel", "8.6.14");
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
            _ = std.posix.system.close(e.value_ptr.fd);
            self.allocator.free(e.key_ptr.*);
        }
        self.channels.deinit(self.allocator);

        for (self.var_traces.items) |*vt| vt.deinit(self.allocator);
        self.var_traces.deinit(self.allocator);

        self.allocator.free(self.result);
        self.allocator.free(self.error_info);
        self.allocator.free(self.current_script);
        self.stdout_buf.deinit(self.allocator);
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
        if (std.mem.startsWith(u8, name, "::") and std.mem.indexOf(u8, name[2..], "::") == null) {
            return name[2..];
        }
        return name;
    }

    // ---- Variable Resolution & Storage ----

    fn parseArrayRef(name: []const u8) ?struct { arr: []const u8, elem: []const u8 } {
        const open = std.mem.indexOfScalar(u8, name, '(') orelse return null;
        if (name.len == 0 or name[name.len - 1] != ')') return null;
        return .{ .arr = name[0..open], .elem = name[open + 1 .. name.len - 1] };
    }

    fn resolveVarLocation(self: *const Interp, start_frame: usize, name: []const u8) struct { frame_idx: usize, key: []const u8 } {
        var f = start_frame;
        var cur_name = name;

        if (std.mem.indexOf(u8, cur_name, "::") != null) {
            return .{ .frame_idx = 0, .key = std.mem.trimStart(u8, cur_name, ":") };
        }

        var hops: usize = 0;
        while (hops < 32) : (hops += 1) {
            if (self.frames.items[f].vars.getPtr(cur_name)) |vv| {
                if (vv.* == .link) {
                    f = vv.link.frame_idx;
                    cur_name = vv.link.var_name;
                    continue;
                }
                break;
            }
            const fns = std.mem.trimStart(u8, self.frames.items[f].ns, ":");
            if (fns.len > 0 and std.mem.indexOf(u8, cur_name, "::") == null) {
                var ns_buf: [512]u8 = undefined;
                if (std.fmt.bufPrint(&ns_buf, "{s}::{s}", .{ fns, cur_name })) |ns_key| {
                    if (self.frames.items[0].vars.getKey(ns_key)) |owned_k| {
                        return .{ .frame_idx = 0, .key = owned_k };
                    }
                } else |_| {}
            }
            break;
        }
        return .{ .frame_idx = f, .key = cur_name };
    }

    pub fn setGlobalVar(self: *Interp, name: []const u8, val: []const u8) !void {
        try self.setVarInFrame(0, name, val);
    }

    pub fn setVar(self: *Interp, name: []const u8, val: []const u8) !void {
        try self.setVarInFrame(self.frames.items.len - 1, name, val);
    }

    pub fn setVarInFrame(self: *Interp, start_frame: usize, name: []const u8, val: []const u8) !void {
        if (parseArrayRef(name)) |aref| {
            const loc = self.resolveVarLocation(start_frame, aref.arr);
            const frame = &self.frames.items[loc.frame_idx];
            const gop = try frame.vars.getOrPut(self.allocator, loc.key);
            if (!gop.found_existing) {
                errdefer _ = frame.vars.remove(loc.key);
                gop.key_ptr.* = try self.allocator.dupe(u8, loc.key);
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
            return;
        }

        const loc = self.resolveVarLocation(start_frame, name);
        const frame = &self.frames.items[loc.frame_idx];
        if (frame.vars.getPtr(loc.key)) |vv| {
            switch (vv.*) {
                .scalar => |old| {
                    const dup = try self.allocator.dupe(u8, val);
                    self.allocator.free(old);
                    vv.* = .{ .scalar = dup };
                },
                .array => {
                    // In Tcl setting a whole array as scalar errors cleanly unless unset
                    const dup = try self.allocator.dupe(u8, val);
                    vv.deinit(self.allocator);
                    vv.* = .{ .scalar = dup };
                },
                .link => unreachable,
            }
        } else {
            const kdup = try self.allocator.dupe(u8, loc.key);
            errdefer self.allocator.free(kdup);
            const vdup = try self.allocator.dupe(u8, val);
            errdefer self.allocator.free(vdup);
            try frame.vars.put(self.allocator, kdup, .{ .scalar = vdup });
        }
    }

    pub fn getVar(self: *const Interp, name: []const u8) ?[]const u8 {
        return self.getVarInFrame(self.frames.items.len - 1, name);
    }

    pub fn getVarInFrame(self: *const Interp, start_frame: usize, name: []const u8) ?[]const u8 {
        if (parseArrayRef(name)) |aref| {
            const loc = self.resolveVarLocation(start_frame, aref.arr);
            const frame = &self.frames.items[loc.frame_idx];
            const vv = frame.vars.getPtr(loc.key) orelse return null;
            if (vv.* != .array) return null;
            return vv.array.get(aref.elem);
        }
        const loc = self.resolveVarLocation(start_frame, name);
        const frame = &self.frames.items[loc.frame_idx];
        const vv = frame.vars.getPtr(loc.key) orelse return null;
        return switch (vv.*) {
            .scalar => |s| s,
            else => null,
        };
    }

    pub fn unsetVar(self: *Interp, start_frame: usize, name: []const u8) bool {
        if (parseArrayRef(name)) |aref| {
            const loc = self.resolveVarLocation(start_frame, aref.arr);
            const frame = &self.frames.items[loc.frame_idx];
            const vv = frame.vars.getPtr(loc.key) orelse return false;
            if (vv.* != .array) return false;
            if (vv.array.fetchRemove(aref.elem)) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.value);
                return true;
            }
            return false;
        }
        const loc = self.resolveVarLocation(start_frame, name);
        const frame = &self.frames.items[loc.frame_idx];
        if (frame.vars.fetchRemove(loc.key)) |kv| {
            self.allocator.free(kv.key);
            var vv = kv.value;
            vv.deinit(self.allocator);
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
            return self.getVar(vname) orelse return self.fail("can't read \"{s}\": no such variable", .{vname});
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
            return self.getVar(full) orelse return self.fail("can't read \"{s}\": no such variable", .{full});
        }

        return self.getVar(base) orelse return self.fail("can't read \"{s}\": no such variable", .{base});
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

    // ---- Register Standard Tcl 8.6 Builtins ----

    fn registerBuiltins(self: *Interp) !void {
        const BuiltinSpec = struct { name: []const u8, func: CmdFn };
        const builtins = [_]BuiltinSpec{
            .{ .name = "set", .func = cmdSet },
            .{ .name = "unset", .func = cmdUnset },
            .{ .name = "append", .func = cmdAppend },
            .{ .name = "incr", .func = cmdIncr },
            .{ .name = "proc", .func = cmdProc },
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
            .{ .name = "switch", .func = cmdSwitch },
            .{ .name = "break", .func = cmdBreak },
            .{ .name = "continue", .func = cmdContinue },
            .{ .name = "catch", .func = cmdCatch },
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
            .{ .name = "join", .func = cmdJoin },
            .{ .name = "split", .func = cmdSplit },
            .{ .name = "concat", .func = cmdConcat },
            .{ .name = "string", .func = cmdString },
            .{ .name = "format", .func = cmdFormat },
            .{ .name = "scan", .func = cmdScan },
            .{ .name = "regexp", .func = cmdRegexp },
            .{ .name = "regsub", .func = cmdRegsub },
            .{ .name = "array", .func = cmdArray },
            .{ .name = "dict", .func = cmdDict },
            .{ .name = "info", .func = cmdInfo },
            .{ .name = "clock", .func = cmdClock },
            .{ .name = "file", .func = cmdFile },
            .{ .name = "package", .func = cmdPackage },
            .{ .name = "puts", .func = cmdPuts },
            .{ .name = "open", .func = cmdOpen },
            .{ .name = "close", .func = cmdClose },
            .{ .name = "gets", .func = cmdGets },
            .{ .name = "read", .func = cmdRead },
            .{ .name = "eof", .func = cmdEof },
            .{ .name = "flush", .func = cmdFlush },
            .{ .name = "fconfigure", .func = cmdFconfigure },
            .{ .name = "trace", .func = cmdTrace },
            .{ .name = "time", .func = cmdTime },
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
        const v = interp.getVar(args[1]) orelse return interp.fail("can't read \"{s}\": no such variable", .{args[1]});
        return interp.allocator.dupe(u8, v);
    }
    if (args.len == 3) {
        try interp.setVar(args[1], args[2]);
        return interp.allocator.dupe(u8, args[2]);
    }
    return interp.fail("wrong # args: should be \"set varName ?newValue?\"", .{});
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
        if (!interp.unsetVar(interp.frames.items.len - 1, args[i]) and !nocomplain) {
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
    const delta: i64 = if (args.len == 3)
        (std.fmt.parseInt(i64, args[2], 10) catch return interp.fail("expected integer but got \"{s}\"", .{args[2]}))
    else
        1;
    const cur_val: i64 = if (interp.getVar(args[1])) |s|
        (std.fmt.parseInt(i64, std.mem.trim(u8, s, " \t"), 10) catch return interp.fail("expected integer but got \"{s}\"", .{s}))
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

fn cmdReturn(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    var val: []const u8 = "";
    var i: usize = 1;
    while (i < args.len) {
        if (std.mem.eql(u8, args[i], "-code") and i + 1 < args.len) {
            i += 2;
        } else {
            val = args[i];
            break;
        }
    }
    try interp.setResult(val);
    interp.return_code = .ret;
    return error.ReturnSignal;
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
        const frame = &interp.frames.items[interp.frames.items.len - 1];
        const abs_ns = try resolveNsAbs(interp.allocator, frame.ns, args[2]);
        if (!interp.namespaces.contains(abs_ns)) {
            try interp.namespaces.put(interp.allocator, try interp.allocator.dupe(u8, abs_ns), {});
        }
        const script = try joinSpace(interp.allocator, args[3..]);
        defer interp.allocator.free(script);
        const prev_ns = frame.ns;
        frame.ns = abs_ns;
        defer {
            interp.allocator.free(frame.ns);
            frame.ns = prev_ns;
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
    if (args.len < 4 or (args.len % 2) != 0) {
        return interp.fail("wrong # args: should be \"foreach varList list ?varList list ...? command\"", .{});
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
        interp.allocator.free(r);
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

fn cmdError(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"error message ?info? ?code?\"", .{});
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
    if (args.len != 2) return interp.fail("wrong # args: should be \"source fileName\"", .{});
    const content = store_backend.readFileAlloc(interp.allocator, args[1], 16 * 1024 * 1024) catch |err| {
        return interp.fail("couldn't read file \"{s}\": {s}", .{ args[1], @errorName(err) });
    };
    defer interp.allocator.free(content);
    const prev_script = interp.current_script;
    interp.current_script = try interp.allocator.dupe(u8, args[1]);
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

    fn toBool(self: *const ExprVal) bool {
        return switch (self.*) {
            .int => |n| n != 0,
            .float => |f| f != 0.0,
            .str => |s| {
                const t = std.mem.trim(u8, s, " \t\n\r");
                if (std.ascii.eqlIgnoreCase(t, "true") or std.ascii.eqlIgnoreCase(t, "yes") or std.ascii.eqlIgnoreCase(t, "on")) return true;
                if (std.ascii.eqlIgnoreCase(t, "false") or std.ascii.eqlIgnoreCase(t, "no") or std.ascii.eqlIgnoreCase(t, "off") or t.len == 0) return false;
                if (std.fmt.parseInt(i64, t, 0)) |n| return n != 0 else |_| {}
                if (std.fmt.parseFloat(f64, t)) |f| return f != 0.0 else |_| {}
                return true;
            },
        };
    }

    fn asNum(self: *const ExprVal) ?union(enum) { i: i64, f: f64 } {
        return switch (self.*) {
            .int => |n| .{ .i = n },
            .float => |f| .{ .f = f },
            .str => |s| {
                const t = std.mem.trim(u8, s, " \t\n\r");
                if (t.len == 0) return null;
                if (std.fmt.parseInt(i64, t, 0)) |n| return .{ .i = n } else |_| {}
                if (std.fmt.parseFloat(f64, t)) |f| return .{ .f = f } else |_| {}
                return null;
            },
        };
    }

    fn toStringAlloc(self: *const ExprVal, allocator: Allocator) ![]u8 {
        return switch (self.*) {
            .int => |n| std.fmt.allocPrint(allocator, "{d}", .{n}),
            .float => |f| std.fmt.allocPrint(allocator, "{d}", .{f}),
            .str => |s| allocator.dupe(u8, s),
        };
    }
};

const ExprParser = struct {
    interp: *Interp,
    src: []const u8,
    pos: usize = 0,
    eval_enabled: bool = true,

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
            const is_true = self.eval_enabled and cond.toBool();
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
            const lb = self.eval_enabled and lhs.toBool();
            const prev_en = self.eval_enabled;
            if (lb) self.eval_enabled = false;
            var rhs = self.parseAnd() catch |e| {
                self.eval_enabled = prev_en;
                lhs.deinit(self.interp.allocator);
                return e;
            };
            self.eval_enabled = prev_en;
            const rb = if (lb) false else (self.eval_enabled and rhs.toBool());
            lhs.deinit(self.interp.allocator);
            rhs.deinit(self.interp.allocator);
            lhs = .{ .int = if (lb or rb) 1 else 0 };
        }
        return lhs;
    }

    fn parseAnd(self: *ExprParser) EvalError!ExprVal {
        var lhs = try self.parseBitOr();
        while (self.consume("&&")) {
            const lb = self.eval_enabled and lhs.toBool();
            const prev_en = self.eval_enabled;
            if (!lb) self.eval_enabled = false;
            var rhs = self.parseBitOr() catch |e| {
                self.eval_enabled = prev_en;
                lhs.deinit(self.interp.allocator);
                return e;
            };
            self.eval_enabled = prev_en;
            const rb = if (!lb) false else (self.eval_enabled and rhs.toBool());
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
                const ln = lhs.asNum() orelse return self.interp.fail("expected integer operand for '|'", .{});
                const rn = rhs.asNum() orelse return self.interp.fail("expected integer operand for '|'", .{});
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
            const ln = lhs.asNum() orelse return self.interp.fail("expected integer operand for '^'", .{});
            const rn = rhs.asNum() orelse return self.interp.fail("expected integer operand for '^'", .{});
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
                const ln = lhs.asNum() orelse return self.interp.fail("expected integer operand for '&'", .{});
                const rn = rhs.asNum() orelse return self.interp.fail("expected integer operand for '&'", .{});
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
                    const equal = if (lhs.asNum()) |ln| if (rhs.asNum()) |rn| switch (ln) {
                        .i => |a| switch (rn) {
                            .i => |b| a == b,
                            .f => |b| @as(f64, @floatFromInt(a)) == b,
                        },
                        .f => |a| switch (rn) {
                            .i => |b| a == @as(f64, @floatFromInt(b)),
                            .f => |b| a == b,
                        },
                    } else false else false;
                    const eq_final = if (lhs.asNum() != null and rhs.asNum() != null) equal else strEq: {
                        const ls = try lhs.toStringAlloc(self.interp.allocator);
                        defer self.interp.allocator.free(ls);
                        const rs = try rhs.toStringAlloc(self.interp.allocator);
                        defer self.interp.allocator.free(rs);
                        break :strEq std.mem.eql(u8, ls, rs);
                    };
                    break :blk if (op == .eq) eq_final else !eq_final;
                },
                .seq, .sne => blk: {
                    const ls = try lhs.toStringAlloc(self.interp.allocator);
                    defer self.interp.allocator.free(ls);
                    const rs = try rhs.toStringAlloc(self.interp.allocator);
                    defer self.interp.allocator.free(rs);
                    const e = std.mem.eql(u8, ls, rs);
                    break :blk if (op == .seq) e else !e;
                },
                .in_list, .not_in => blk: {
                    const ls = try lhs.toStringAlloc(self.interp.allocator);
                    defer self.interp.allocator.free(ls);
                    const rs = try rhs.toStringAlloc(self.interp.allocator);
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
                if (lhs.asNum()) |ln| {
                    if (rhs.asNum()) |rn| {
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
                const ls = try lhs.toStringAlloc(self.interp.allocator);
                defer self.interp.allocator.free(ls);
                const rs = try rhs.toStringAlloc(self.interp.allocator);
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
            const ln = lhs.asNum() orelse return self.interp.fail("expected integer operand for shift", .{});
            const rn = rhs.asNum() orelse return self.interp.fail("expected integer operand for shift", .{});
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
            const ln = lhs.asNum() orelse return self.interp.fail("non-numeric operand in expr", .{});
            const rn = rhs.asNum() orelse return self.interp.fail("non-numeric operand in expr", .{});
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
            const ln = lhs.asNum() orelse return self.interp.fail("non-numeric operand in expr", .{});
            const rn = rhs.asNum() orelse return self.interp.fail("non-numeric operand in expr", .{});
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
            const bn = base.asNum() orelse return self.interp.fail("non-numeric operand for **", .{});
            const en = exp.asNum() orelse return self.interp.fail("non-numeric operand for **", .{});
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
            const b = !v.toBool();
            v.deinit(self.interp.allocator);
            return .{ .int = if (b) 1 else 0 };
        }
        if (self.consume("~")) {
            var v = try self.parseUnary();
            defer v.deinit(self.interp.allocator);
            const n = v.asNum() orelse return self.interp.fail("expected integer for '~'", .{});
            return .{ .int = ~@as(i64, if (n == .i) n.i else @intFromFloat(n.f)) };
        }
        if (self.consume("-")) {
            var v = try self.parseUnary();
            defer v.deinit(self.interp.allocator);
            const n = v.asNum() orelse return self.interp.fail("non-numeric operand for unary '-'", .{});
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
            return parseScalarAsExprVal(self.interp.allocator, res);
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
            return parseScalarAsExprVal(self.interp.allocator, try self.interp.allocator.dupe(u8, val));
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
                if (std.ascii.isAlphanumeric(c) or c == '.' or ((c == '+' or c == '-') and self.pos > start and (self.src[self.pos - 1] == 'e' or self.src[self.pos - 1] == 'E'))) {
                    self.pos += 1;
                } else break;
            }
            const tok = self.src[start..self.pos];
            if (std.fmt.parseInt(i64, tok, 0)) |n| return .{ .int = n } else |_| {}
            if (std.fmt.parseFloat(f64, tok)) |f| return .{ .float = f } else |_| {}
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

fn parseScalarAsExprVal(allocator: Allocator, owned: []u8) ExprVal {
    const t = std.mem.trim(u8, owned, " \t\r\n");
    if (t.len > 0) {
        if (std.fmt.parseInt(i64, t, 0)) |n| {
            allocator.free(owned);
            return .{ .int = n };
        } else |_| {}
        if (std.fmt.parseFloat(f64, t)) |f| {
            allocator.free(owned);
            return .{ .float = f };
        } else |_| {}
    }
    return .{ .str = owned };
}

fn evalMathFunc(interp: *Interp, name: []const u8, args: []const ExprVal) EvalError!ExprVal {
    if (std.mem.eql(u8, name, "rand")) {
        interp.prng_state ^= interp.prng_state << 13;
        interp.prng_state ^= interp.prng_state >> 7;
        interp.prng_state ^= interp.prng_state << 17;
        const unit = @as(f64, @floatFromInt(interp.prng_state >> 11)) / @as(f64, @floatFromInt(@as(u64, 1) << 53));
        return .{ .float = unit };
    }
    if (args.len < 1) return interp.fail("too few arguments to math function \"{s}\"", .{name});
    if (std.mem.eql(u8, name, "srand")) {
        const n = args[0].asNum() orelse return interp.fail("expected number", .{});
        interp.prng_state = @bitCast(if (n == .i) n.i else @as(i64, @intFromFloat(n.f)));
        if (interp.prng_state == 0) interp.prng_state = 1;
        return evalMathFunc(interp, "rand", &.{});
    }
    const n0 = args[0].asNum() orelse return interp.fail("expected numeric arg for {s}", .{name});
    const f0: f64 = if (n0 == .f) n0.f else @floatFromInt(n0.i);

    if (std.mem.eql(u8, name, "int") or std.mem.eql(u8, name, "wide")) {
        return .{ .int = if (n0 == .i) n0.i else @intFromFloat(n0.f) };
    } else if (std.mem.eql(u8, name, "double")) {
        return .{ .float = f0 };
    } else if (std.mem.eql(u8, name, "abs")) {
        return if (n0 == .i) .{ .int = if (n0.i < 0) -n0.i else n0.i } else .{ .float = @abs(f0) };
    } else if (std.mem.eql(u8, name, "floor")) {
        return .{ .float = @floor(f0) };
    } else if (std.mem.eql(u8, name, "ceil")) {
        return .{ .float = @ceil(f0) };
    } else if (std.mem.eql(u8, name, "round")) {
        return .{ .int = @intFromFloat(@round(f0)) };
    } else if (std.mem.eql(u8, name, "sqrt")) {
        return .{ .float = @sqrt(f0) };
    } else if (std.mem.eql(u8, name, "min") or std.mem.eql(u8, name, "max")) {
        const want_min = std.mem.eql(u8, name, "min");
        var best = args[0];
        var bf: f64 = f0;
        for (args[1..]) |arg| {
            const an = arg.asNum() orelse return interp.fail("expected numeric arg", .{});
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
    return v.toBool();
}

fn cmdExpr(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"expr arg ?arg ...?\"", .{});
    const combined = try joinSpace(interp.allocator, args[1..]);
    defer interp.allocator.free(combined);
    var parser = ExprParser{ .interp = interp, .src = combined };
    var v = try parser.parseTernary();
    defer v.deinit(interp.allocator);
    return v.toStringAlloc(interp.allocator);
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
    for (args[1 .. args.len - 1]) |opt| {
        if (std.mem.eql(u8, opt, "-integer") or std.mem.eql(u8, opt, "-real")) integer_mode = true else if (std.mem.eql(u8, opt, "-decreasing")) decreasing = true else if (std.mem.eql(u8, opt, "-nocase")) nocase = true else if (std.mem.eql(u8, opt, "-unique")) unique = true;
    }
    var items = try splitList(interp.allocator, args[args.len - 1]);
    defer freeStringList(interp.allocator, &items);

    const Ctx = struct { int_m: bool, dec: bool, nc: bool };
    std.mem.sort([]u8, items.items, Ctx{ .int_m = integer_mode, .dec = decreasing, .nc = nocase }, struct {
        fn cmp(c: Ctx, a: []u8, b: []u8) bool {
            const ord: std.math.Order = if (c.int_m)
                std.math.order(std.fmt.parseFloat(f64, a) catch 0, std.fmt.parseFloat(f64, b) catch 0)
            else if (c.nc)
                std.ascii.orderIgnoreCase(a, b)
            else
                std.mem.order(u8, a, b);
            return if (c.dec) ord == .gt else ord == .lt;
        }
    }.cmp);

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

fn cmdString(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"string subcommand ?arg ...?\"", .{});
    const sub = args[1];

    if (std.mem.eql(u8, sub, "length") or std.mem.eql(u8, sub, "bytelength")) {
        if (args.len != 3) return interp.fail("wrong # args", .{});
        return std.fmt.allocPrint(interp.allocator, "{d}", .{args[2].len});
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
        const idx = parseTclIndex(args[3], args[2].len) orelse return interp.fail("bad index", .{});
        if (idx < 0 or idx >= @as(isize, @intCast(args[2].len))) return interp.allocator.dupe(u8, "");
        const u: usize = @intCast(idx);
        return interp.allocator.dupe(u8, args[2][u .. u + 1]);
    } else if (std.mem.eql(u8, sub, "range")) {
        if (args.len != 5) return interp.fail("wrong # args", .{});
        const s = args[2];
        const n: isize = @intCast(s.len);
        var f = parseTclIndex(args[3], s.len) orelse 0;
        var l = parseTclIndex(args[4], s.len) orelse -1;
        if (f < 0) f = 0;
        if (l >= n) l = n - 1;
        if (f > l or s.len == 0) return interp.allocator.dupe(u8, "");
        return interp.allocator.dupe(u8, s[@intCast(f) .. @intCast(l + 1)]);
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
        const out = try interp.allocator.dupe(u8, args[2]);
        std.mem.reverse(u8, out);
        return out;
    } else if (std.mem.eql(u8, sub, "is")) {
        if (args.len < 4) return interp.fail("wrong # args", .{});
        const cls = args[2];
        const s = args[args.len - 1];
        const ok: bool = if (std.mem.eql(u8, cls, "integer") or std.mem.eql(u8, cls, "digit")) blk: {
            if (s.len == 0) break :blk true;
            _ = std.fmt.parseInt(i64, s, 10) catch break :blk false;
            break :blk true;
        } else if (std.mem.eql(u8, cls, "alpha")) blk: {
            for (s) |c| {
                if (!std.ascii.isAlphabetic(c)) break :blk false;
            }
            break :blk true;
        } else if (std.mem.eql(u8, cls, "alnum")) blk: {
            for (s) |c| {
                if (!std.ascii.isAlphanumeric(c)) break :blk false;
            }
            break :blk true;
        } else if (std.mem.eql(u8, cls, "boolean"))
            (std.ascii.eqlIgnoreCase(s, "true") or std.ascii.eqlIgnoreCase(s, "false") or std.mem.eql(u8, s, "1") or std.mem.eql(u8, s, "0"))
        else
            true;
        return interp.allocator.dupe(u8, if (ok) "1" else "0");
    }
    return interp.fail("unknown or bad subcommand \"{s}\"", .{sub});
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
            _ = interp.unsetVar(interp.frames.items.len - 1, arr_name);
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
    } else if (std.mem.eql(u8, sub, "set")) {
        if (args.len < 5) return interp.fail("wrong # args", .{});
        const vname = args[2];
        const key = args[3];
        const val = args[args.len - 1];
        var items = if (interp.getVar(vname)) |cur| try splitList(interp.allocator, cur) else std.ArrayList([]u8).empty;
        defer freeStringList(interp.allocator, &items);
        var updated = false;
        var i: usize = 0;
        while (i + 1 < items.items.len) : (i += 2) {
            if (std.mem.eql(u8, items.items[i], key)) {
                interp.allocator.free(items.items[i + 1]);
                items.items[i + 1] = try interp.allocator.dupe(u8, val);
                updated = true;
            }
        }
        if (!updated) {
            try items.append(interp.allocator, try interp.allocator.dupe(u8, key));
            try items.append(interp.allocator, try interp.allocator.dupe(u8, val));
        }
        var views: std.ArrayList([]const u8) = .empty;
        defer views.deinit(interp.allocator);
        for (items.items) |it| try views.append(interp.allocator, it);
        const s = try formatList(interp.allocator, views.items);
        errdefer interp.allocator.free(s);
        try interp.setVar(vname, s);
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
    } else if (std.mem.eql(u8, sub, "globals") or std.mem.eql(u8, sub, "locals") or std.mem.eql(u8, sub, "vars")) {
        const pat = if (args.len >= 3) args[2] else "*";
        const fidx: usize = if (std.mem.eql(u8, sub, "globals")) 0 else interp.frames.items.len - 1;
        var out: std.ArrayList([]const u8) = .empty;
        defer out.deinit(interp.allocator);
        var vit = interp.frames.items[fidx].vars.iterator();
        while (vit.next()) |e| {
            if (globMatchCase(pat, e.key_ptr.*)) try out.append(interp.allocator, e.key_ptr.*);
        }
        return formatList(interp.allocator, out.items);
    } else if (std.mem.eql(u8, sub, "level")) {
        return std.fmt.allocPrint(interp.allocator, "{d}", .{interp.frames.items.len - 1});
    } else if (std.mem.eql(u8, sub, "tclversion")) {
        return interp.allocator.dupe(u8, "8.6");
    } else if (std.mem.eql(u8, sub, "patchlevel")) {
        return interp.allocator.dupe(u8, "8.6.14");
    } else if (std.mem.eql(u8, sub, "script")) {
        return interp.allocator.dupe(u8, interp.current_script);
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdClock(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args", .{});
    const sub = args[1];
    if (std.mem.eql(u8, sub, "seconds")) {
        return std.fmt.allocPrint(interp.allocator, "{d}", .{@divTrunc(platform.realtimeMillis(), 1000)});
    } else if (std.mem.eql(u8, sub, "milliseconds") or std.mem.eql(u8, sub, "clicks")) {
        return std.fmt.allocPrint(interp.allocator, "{d}", .{platform.realtimeMillis()});
    } else if (std.mem.eql(u8, sub, "format")) {
        if (args.len < 3) return interp.fail("wrong # args", .{});
        const ts = std.fmt.parseInt(i64, args[2], 10) catch 0;
        var buf: [64]u8 = undefined;
        return interp.allocator.dupe(u8, core.misc.formatCtimeUtc(&buf, ts));
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdFile(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 3) return interp.fail("wrong # args", .{});
    const sub = args[1];
    const p = args[2];
    if (std.mem.eql(u8, sub, "exists") or std.mem.eql(u8, sub, "isfile")) {
        return interp.allocator.dupe(u8, if (store_backend.fileExists(p)) "1" else "0");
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
    }
    return interp.allocator.dupe(u8, "0");
}

fn cmpDottedVersions(a: []const u8, b: []const u8) std.math.Order {
    var ia = std.mem.splitScalar(u8, a, '.');
    var ib = std.mem.splitScalar(u8, b, '.');
    while (true) {
        const pa = ia.next();
        const pb = ib.next();
        if (pa == null and pb == null) return .eq;
        const na = if (pa) |s| (std.fmt.parseInt(u64, s, 10) catch 0) else 0;
        const nb = if (pb) |s| (std.fmt.parseInt(u64, s, 10) catch 0) else 0;
        if (na < nb) return .lt;
        if (na > nb) return .gt;
    }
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
    } else if (std.mem.eql(u8, sub, "require") and args.len >= 3) {
        var idx: usize = 2;
        if (std.mem.eql(u8, args[idx], "-exact")) idx += 1;
        if (idx >= args.len) return interp.fail("wrong # args", .{});
        const pkg = args[idx];
        const min_ver: ?[]const u8 = if (idx + 1 < args.len) args[idx + 1] else null;
        if (std.mem.eql(u8, pkg, "Tcl")) {
            if (min_ver) |mv| {
                if (cmpDottedVersions("8.6.14", mv) == .lt) {
                    return interp.fail("version conflict for package \"Tcl\": have 8.6.14, need {s}", .{mv});
                }
            }
            return interp.allocator.dupe(u8, "8.6.14");
        }
        if (interp.packages.get(pkg)) |v| {
            if (min_ver) |mv| {
                if (cmpDottedVersions(v, mv) == .lt) {
                    return interp.fail("version conflict for package \"{s}\": have {s}, need {s}", .{ pkg, v, mv });
                }
            }
            return interp.allocator.dupe(u8, v);
        }
        return interp.fail("can't find package {s}", .{pkg});
    } else if (std.mem.eql(u8, sub, "vsatisfies") and args.len >= 4) {
        return interp.allocator.dupe(u8, if (cmpDottedVersions(args[2], args[3]) != .lt) "1" else "0");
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
    if (i + 1 < args.len) {
        const chan_id = args[i];
        const msg = args[i + 1];
        if (!std.mem.eql(u8, chan_id, "stdout") and !std.mem.eql(u8, chan_id, "stderr")) {
            const ch = interp.channels.getPtr(chan_id) orelse return interp.fail("can not find channel named \"{s}\"", .{chan_id});
            if (!ch.writable) return interp.fail("channel \"{s}\" wasn't opened for writing", .{chan_id});
            writeFdAll(ch.fd, msg) catch |err| return interp.fail("error writing \"{s}\": {s}", .{ chan_id, @errorName(err) });
            if (!no_nl) writeFdAll(ch.fd, "\n") catch |err| return interp.fail("error writing \"{s}\": {s}", .{ chan_id, @errorName(err) });
            return interp.allocator.dupe(u8, "");
        }
        try interp.stdout_buf.appendSlice(interp.allocator, msg);
        if (!no_nl) try interp.stdout_buf.append(interp.allocator, '\n');
        if (interp.stdout_fn) |f| f(interp.stdout_ctx, msg);
        return interp.allocator.dupe(u8, "");
    }
    const msg = if (i < args.len) args[i] else "";
    try interp.stdout_buf.appendSlice(interp.allocator, msg);
    if (!no_nl) try interp.stdout_buf.append(interp.allocator, '\n');
    if (interp.stdout_fn) |f| f(interp.stdout_ctx, msg);
    return interp.allocator.dupe(u8, "");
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
    const path = args[1];
    const mode = if (args.len >= 3) args[2] else "r";
    const perm: std.posix.mode_t = if (args.len == 4) (std.fmt.parseInt(std.posix.mode_t, args[3], 0) catch 0o644) else 0o644;

    var flags: std.posix.O = .{ .CLOEXEC = true };
    var writable = false;
    if (std.mem.eql(u8, mode, "r")) {
        flags.ACCMODE = .RDONLY;
    } else if (std.mem.eql(u8, mode, "r+")) {
        flags.ACCMODE = .RDWR;
        writable = true;
    } else if (std.mem.eql(u8, mode, "w")) {
        flags.ACCMODE = .WRONLY;
        flags.CREAT = true;
        flags.TRUNC = true;
        writable = true;
    } else if (std.mem.eql(u8, mode, "w+")) {
        flags.ACCMODE = .RDWR;
        flags.CREAT = true;
        flags.TRUNC = true;
        writable = true;
    } else if (std.mem.eql(u8, mode, "a")) {
        flags.ACCMODE = .WRONLY;
        flags.CREAT = true;
        flags.APPEND = true;
        writable = true;
    } else if (std.mem.eql(u8, mode, "a+")) {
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

    try interp.channels.put(interp.allocator, cid, .{
        .fd = fd,
        .eof = false,
        .writable = writable,
    });
    return interp.allocator.dupe(u8, cid);
}

fn cmdClose(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2 or args.len > 3) return interp.fail("wrong # args: should be \"close channelId ?direction?\"", .{});
    const kv = interp.channels.fetchRemove(args[1]) orelse return interp.fail("can not find channel named \"{s}\"", .{args[1]});
    _ = std.posix.system.close(kv.value.fd);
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
        const n = std.posix.read(ch.fd, &byte) catch |err| return interp.fail("error reading \"{s}\": {s}", .{ args[1], @errorName(err) });
        if (n == 0) {
            ch.eof = true;
            break;
        }
        got_any = true;
        if (byte[0] == '\n') break;
        try line.append(interp.allocator, byte[0]);
    }
    if (line.items.len > 0 and line.items[line.items.len - 1] == '\r') {
        line.items.len -= 1;
    }
    if (args.len == 3) {
        try interp.setVar(args[2], line.items);
        if (!got_any and line.items.len == 0) {
            return interp.allocator.dupe(u8, "-1");
        }
        return std.fmt.allocPrint(interp.allocator, "{d}", .{line.items.len});
    }
    return interp.allocator.dupe(u8, line.items);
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
    const max_bytes: usize = if (i + 1 < args.len) (std.fmt.parseUnsigned(usize, args[i + 1], 10) catch std.math.maxInt(usize)) else (16 * 1024 * 1024);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(interp.allocator);
    var buf: [4096]u8 = undefined;
    while (out.items.len < max_bytes) {
        const want = @min(buf.len, max_bytes - out.items.len);
        const n = std.posix.read(ch.fd, buf[0..want]) catch |err| return interp.fail("error reading \"{s}\": {s}", .{ args[i], @errorName(err) });
        if (n == 0) {
            ch.eof = true;
            break;
        }
        try out.appendSlice(interp.allocator, buf[0..n]);
    }
    if (no_nl and out.items.len > 0 and out.items[out.items.len - 1] == '\n') {
        out.items.len -= 1;
    }
    return out.toOwnedSlice(interp.allocator);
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
    return interp.allocator.dupe(u8, "");
}

fn cmdTrace(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"trace option ?arg ...?\"", .{});
    const sub = args[1];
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
        const target = std.mem.trimStart(u8, if (std.mem.eql(u8, sub, "remove") and args.len >= 5) args[3] else args[2], ":");
        var i: usize = 0;
        while (i < interp.var_traces.items.len) {
            if (std.mem.eql(u8, interp.var_traces.items[i].var_name, target)) {
                var old = interp.var_traces.orderedRemove(i);
                old.deinit(interp.allocator);
            } else i += 1;
        }
        return interp.allocator.dupe(u8, "");
    }
    return interp.allocator.dupe(u8, "");
}

fn cmdTime(interp: *Interp, _: ?*anyopaque, args: []const []const u8) EvalError![]u8 {
    if (args.len < 2 or args.len > 3) return interp.fail("wrong # args", .{});
    const iters: usize = if (args.len == 3) std.fmt.parseUnsigned(usize, args[2], 10) catch 1 else 1;
    const t0 = platform.realtimeMillis();
    for (0..iters) |_| {
        const r = try interp.eval(args[1]);
        interp.allocator.free(r);
    }
    const dt_us = @max((platform.realtimeMillis() - t0) * 1000, 0);
    return std.fmt.allocPrint(interp.allocator, "{d} microseconds per iteration", .{@divTrunc(dt_us, @as(i64, @intCast(@max(iters, 1))))});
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
