// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Embedded CPython 3.14 engine + `eggdrop` module (all 247 commands from
//! `pycmds.c:MyPyMethods`) + `eggdrop.tcl` cross-bridge + Tcl `pysource`/`pyeval`
//! (`tclpython.c` parity).
//!
//! When built with `-Denable-python=false` (default pure-Zig `test-core`), exposes a
//! lightweight compile-clean stub with zero C library linkage. When built with
//! `-Denable-python=true` (`test-python`), embeds real CPython 3.14 via `@cImport`.

const std = @import("std");
const build_options = @import("build_options");
const core = @import("../core/root.zig");
const store = @import("../store/root.zig");
const binds_mod = @import("binds.zig");
const egg_api = @import("egg_api.zig");
const tcl = @import("tcl.zig");
const tcl_egg = @import("tcl_egg.zig");

pub const is_enabled: bool = build_options.enable_python;

pub const PythonEngine = if (is_enabled) CPythonEngine else StubPythonEngine;

const StubPythonEngine = struct {
    allocator: std.mem.Allocator,
    bot: *egg_api.BotState,
    tcl_engine: ?*tcl_egg.TclEngine = null,

    pub fn init(allocator: std.mem.Allocator, bot: *egg_api.BotState, tcl_eng: ?*tcl_egg.TclEngine) !*StubPythonEngine {
        const self = try allocator.create(StubPythonEngine);
        self.* = .{ .allocator = allocator, .bot = bot, .tcl_engine = tcl_eng };
        return self;
    }

    pub fn deinit(self: *StubPythonEngine) void {
        self.allocator.destroy(self);
    }

    pub fn eval(_: *StubPythonEngine, _: []const u8) ![]u8 {
        return error.PythonDisabled;
    }

    pub fn sourceFile(_: *StubPythonEngine, _: []const u8) !void {
        return error.PythonDisabled;
    }
};

// ---------------------------------------------------------------------------
// Real CPython 3.14 Engine (enabled when `build_options.enable_python == true`)
// ---------------------------------------------------------------------------

const c = if (is_enabled) @import("python_c") else struct {};

var g_py_initialized: bool = false;
var g_active_engine: ?*CPythonEngine = null;
var g_py_none: if (is_enabled) *c.PyObject else void = undefined;
var g_py_error_cls: if (is_enabled) ?*c.PyObject else void = if (is_enabled) null else {};
var g_py_bind_cls: if (is_enabled) ?*c.PyObject else void = if (is_enabled) null else {};
var g_py_globals: if (is_enabled) ?*c.PyObject else void = if (is_enabled) null else {};

const CPythonEngine = struct {
    allocator: std.mem.Allocator,
    bot: *egg_api.BotState,
    tcl_engine: ?*tcl_egg.TclEngine,
    callbacks: std.AutoHashMapUnmanaged(u64, *c.PyObject) = .{},
    next_cb_id: u64 = 1,

    pub fn init(allocator: std.mem.Allocator, bot: *egg_api.BotState, tcl_eng: ?*tcl_egg.TclEngine) !*CPythonEngine {
        const self = try allocator.create(CPythonEngine);
        errdefer allocator.destroy(self);
        self.* = .{
            .allocator = allocator,
            .bot = bot,
            .tcl_engine = tcl_eng,
        };

        g_active_engine = self;
        errdefer if (g_active_engine == self) {
            g_active_engine = null;
        };

        try ensureCPythonBooted();

        bot.binds.python_dispatcher = dispatchPythonBind;
        bot.binds.python_ctx = self;

        if (tcl_eng) |te| {
            try te.interp.registerCommand("pysource", tclPySource, self);
            try te.interp.registerCommand("pyeval", tclPyEval, self);
        }

        return self;
    }

    pub fn deinit(self: *CPythonEngine) void {
        if (self.bot.binds.python_ctx == @as(?*anyopaque, self)) {
            self.bot.binds.python_dispatcher = null;
            self.bot.binds.python_ctx = null;
        }
        var it = self.callbacks.iterator();
        while (it.next()) |e| {
            c.Py_DecRef(e.value_ptr.*);
        }
        self.callbacks.deinit(self.allocator);
        if (g_active_engine == self) g_active_engine = null;
        self.allocator.destroy(self);
    }

    pub fn eval(self: *CPythonEngine, code: []const u8) ![]u8 {
        g_active_engine = self;
        const cz = try allocZ(self.allocator, code);
        defer self.allocator.free(cz);

        c.PyErr_Clear();
        const globals = g_py_globals orelse return error.PythonNotReady;
        // Try expression first for eval semantics; fall back to Py_file_input statements.
        var res_obj = c.PyRun_StringFlags(cz.ptr, c.Py_eval_input, globals, globals, null);
        if (res_obj == null and c.PyErr_Occurred() != null) {
            const exc = c.PyErr_GetRaisedException();
            const is_syntax = c.PyErr_GivenExceptionMatches(exc, c.PyExc_SyntaxError) != 0;
            if (exc) |e| c.Py_DecRef(e);
            if (is_syntax) {
                res_obj = c.PyRun_StringFlags(cz.ptr, c.Py_file_input, globals, globals, null);
            } else {
                c.PyErr_Clear();
                return error.PythonException;
            }
        }
        if (res_obj == null or c.PyErr_Occurred() != null) {
            c.PyErr_Clear();
            return error.PythonException;
        }
        defer c.Py_DecRef(res_obj.?);

        if (res_obj.? == g_py_none) return self.allocator.dupe(u8, "");
        const s_obj = c.PyObject_Str(res_obj.?) orelse return error.PythonException;
        defer c.Py_DecRef(s_obj);
        var slen: c.Py_ssize_t = 0;
        const utf8 = c.PyUnicode_AsUTF8AndSize(s_obj, &slen) orelse return error.PythonException;
        return self.allocator.dupe(u8, utf8[0..@intCast(slen)]);
    }

    pub fn sourceFile(self: *CPythonEngine, path: []const u8) !void {
        const content = try store.backend.readFileAlloc(self.allocator, path, 16 * 1024 * 1024);
        defer self.allocator.free(content);
        const cz = try allocZ(self.allocator, content);
        defer self.allocator.free(cz);

        g_active_engine = self;
        c.PyErr_Clear();
        const globals = g_py_globals orelse return error.PythonNotReady;
        const res = c.PyRun_StringFlags(cz.ptr, c.Py_file_input, globals, globals, null);
        if (res) |r| c.Py_DecRef(r);
        if (c.PyErr_Occurred() != null) {
            c.PyErr_Print();
            return error.PythonException;
        }
    }

    fn dispatchPythonBind(ctx: ?*anyopaque, cb_id: u64, args: []const []const u8) binds_mod.BindResult {
        const self: *CPythonEngine = @ptrCast(@alignCast(ctx.?));
        const prev = g_active_engine;
        g_active_engine = self;
        defer g_active_engine = prev;

        const fn_obj = self.callbacks.get(cb_id) orelse return .nomatch;
        const tuple = c.PyTuple_New(@intCast(args.len)) orelse return .ok;
        defer c.Py_DecRef(tuple);

        for (args, 0..) |a, idx| {
            const pystr = c.PyUnicode_FromStringAndSize(a.ptr, @intCast(a.len)) orelse return .ok;
            _ = c.PyTuple_SetItem(tuple, @intCast(idx), pystr); // steals ref
        }

        const res = c.PyObject_CallObject(fn_obj, tuple);
        if (res == null or c.PyErr_Occurred() != null) {
            if (c.PyErr_Occurred() != null) {
                const exc = c.PyErr_GetRaisedException();
                if (exc) |e| {
                    if (c.PyObject_Str(e)) |s_obj| {
                        var slen: c.Py_ssize_t = 0;
                        if (c.PyUnicode_AsUTF8AndSize(s_obj, &slen)) |msg| {
                            self.bot.logger.putLog(core.flags.LOG_MISC, "*", "Python bind error: {s}", .{msg[0..@intCast(slen)]});
                        }
                        c.Py_DecRef(s_obj);
                    }
                    c.Py_DecRef(e);
                }
            }
            return .ok;
        }
        defer c.Py_DecRef(res.?);
        if (res.? == g_py_none) return .ok;
        const truth = c.PyObject_IsTrue(res.?);
        return if (truth > 0) .executed else .ok;
    }
};

fn allocZ(allocator: std.mem.Allocator, s: []const u8) ![:0]u8 {
    const buf = try allocator.allocSentinel(u8, s.len, 0);
    @memcpy(buf, s);
    return buf;
}

// ---------------------------------------------------------------------------
// CPython Boot & Module Definitions
// ---------------------------------------------------------------------------

var g_eggdrop_mod_def: if (is_enabled) c.PyModuleDef else u8 = undefined;
var g_methods_table: if (is_enabled) [egg_api.ALL_COMMAND_NAMES.len + 4]c.PyMethodDef else u8 = undefined;
var g_tcl_mod_def: if (is_enabled) c.PyModuleDef else u8 = undefined;
var g_tcl_methods_table: if (is_enabled) [5]c.PyMethodDef else u8 = undefined;

fn makeCommandWrapper(comptime cmd_name: [:0]const u8) *const fn (?*c.PyObject, ?*c.PyObject) callconv(.c) ?*c.PyObject {
    return struct {
        fn handler(_: ?*c.PyObject, args: ?*c.PyObject) callconv(.c) ?*c.PyObject {
            return pyEggDispatch(cmd_name, args);
        }
    }.handler;
}

fn buildMethodTables() void {
    @setEvalBranchQuota(20_000);
    inline for (egg_api.ALL_COMMAND_NAMES, 0..) |cname, idx| {
        g_methods_table[idx] = .{
            .ml_name = cname.ptr,
            .ml_meth = if (std.mem.eql(u8, cname, "bind"))
                @ptrCast(&pyBindFn)
            else if (std.mem.eql(u8, cname, "parse_tcl_list"))
                @ptrCast(&pyParseTclList)
            else if (std.mem.eql(u8, cname, "parse_tcl_dict"))
                @ptrCast(&pyParseTclDict)
            else if (std.mem.eql(u8, cname, "eval"))
                @ptrCast(&pyEvalEgg)
            else if (std.mem.eql(u8, cname, "__displayhook__"))
                @ptrCast(&pyDisplayHook)
            else
                @ptrCast(makeCommandWrapper(cname)),
            .ml_flags = if (std.mem.eql(u8, cname, "__displayhook__")) c.METH_O else c.METH_VARARGS,
            .ml_doc = null,
        };
    }
    var tail: usize = egg_api.ALL_COMMAND_NAMES.len;
    g_methods_table[tail] = .{
        .ml_name = "_unbind_id",
        .ml_meth = @ptrCast(&pyUnbindById),
        .ml_flags = c.METH_VARARGS,
        .ml_doc = null,
    };
    tail += 1;
    g_methods_table[tail] = .{
        .ml_name = "_eval_tcl",
        .ml_meth = @ptrCast(&pyTclInvoke),
        .ml_flags = c.METH_VARARGS,
        .ml_doc = null,
    };
    tail += 1;
    g_methods_table[tail] = .{
        .ml_name = "_dir_tcl",
        .ml_meth = @ptrCast(&pyTclDir),
        .ml_flags = c.METH_NOARGS,
        .ml_doc = null,
    };
    tail += 1;
    g_methods_table[tail] = std.mem.zeroes(c.PyMethodDef);

    g_tcl_methods_table[0] = .{ .ml_name = "_call", .ml_meth = @ptrCast(&pyTclInvoke), .ml_flags = c.METH_VARARGS, .ml_doc = null };
    g_tcl_methods_table[1] = .{ .ml_name = "_dir", .ml_meth = @ptrCast(&pyTclDir), .ml_flags = c.METH_NOARGS, .ml_doc = null };
    g_tcl_methods_table[2] = std.mem.zeroes(c.PyMethodDef);
    g_tcl_methods_table[3] = std.mem.zeroes(c.PyMethodDef);
    g_tcl_methods_table[4] = std.mem.zeroes(c.PyMethodDef);
}

fn PyInit_eggdrop() callconv(.c) ?*c.PyObject {
    g_eggdrop_mod_def = std.mem.zeroes(c.PyModuleDef);
    g_eggdrop_mod_def.m_name = "eggdrop";
    g_eggdrop_mod_def.m_size = -1;
    g_eggdrop_mod_def.m_methods = &g_methods_table;

    const mod = c.PyModule_Create2(&g_eggdrop_mod_def, c.PYTHON_API_VERSION) orelse return null;

    g_py_error_cls = c.PyErr_NewException("eggdrop.error", null, null);
    if (g_py_error_cls) |err_cls| {
        c.Py_IncRef(err_cls);
        _ = c.PyModule_AddObject(mod, "error", err_cls);
    }

    g_tcl_mod_def = std.mem.zeroes(c.PyModuleDef);
    g_tcl_mod_def.m_name = "eggdrop.tcl";
    g_tcl_mod_def.m_size = -1;
    g_tcl_mod_def.m_methods = &g_tcl_methods_table;
    if (c.PyModule_Create2(&g_tcl_mod_def, c.PYTHON_API_VERSION)) |tcl_mod| {
        c.Py_IncRef(tcl_mod);
        _ = c.PyModule_AddObject(mod, "tcl", tcl_mod);
        const mod_dict = c.PyImport_GetModuleDict();
        _ = c.PyDict_SetItemString(mod_dict, "eggdrop.tcl", tcl_mod);
    }
    return mod;
}

fn ensureCPythonBooted() !void {
    if (g_py_initialized) return;
    buildMethodTables();

    var preconfig: c.PyPreConfig = undefined;
    c.PyPreConfig_InitPythonConfig(&preconfig);
    preconfig.utf8_mode = 1;
    if (c.PyStatus_Exception(c.Py_PreInitialize(&preconfig)) != 0) {
        return error.PythonPreInitFailed;
    }

    var config: c.PyConfig = undefined;
    c.PyConfig_InitPythonConfig(&config);
    defer c.PyConfig_Clear(&config);
    config.install_signal_handlers = 0;
    config.parse_argv = 0;

    if (c.PyImport_AppendInittab("eggdrop", &PyInit_eggdrop) == -1) {
        return error.PythonInittabFailed;
    }
    if (c.PyStatus_Exception(c.Py_InitializeFromConfig(&config)) != 0) {
        return error.PythonInitFailed;
    }

    const main_mod = c.PyImport_AddModule("__main__") orelse return error.PythonInitFailed;
    g_py_globals = c.PyModule_GetDict(main_mod);

    // Grab permanent Py_None reference safely without relying on _Py_NoneStruct C macro layout
    const none_eval = c.PyRun_StringFlags("None", c.Py_eval_input, g_py_globals.?, g_py_globals.?, null) orelse return error.PythonInitFailed;
    g_py_none = none_eval; // kept alive for process lifetime

    // Wire PythonBind class and PEP 562 `eggdrop.tcl.__getattr__` / `__dir__`
    const bootstrap_py =
        \\import sys, eggdrop
        \\class _PythonBind:
        \\    def __init__(self, bind_id, bind_type, flags, mask):
        \\        self._id = bind_id
        \\        self.bind_type = bind_type
        \\        self.flags = flags
        \\        self.mask = mask
        \\    def unbind(self):
        \\        return eggdrop._unbind_id(self._id)
        \\eggdrop.PythonBind = _PythonBind
        \\def _tcl_getattr(name):
        \\    def _caller(*args):
        \\        return eggdrop.tcl._call(name, *args)
        \\    _caller.__name__ = name
        \\    return _caller
        \\def _tcl_dir():
        \\    return eggdrop.tcl._dir()
        \\eggdrop.tcl.__getattr__ = _tcl_getattr
        \\eggdrop.tcl.__dir__ = _tcl_dir
        \\sys.displayhook = eggdrop.__displayhook__
    ;
    const boot_res = c.PyRun_StringFlags(bootstrap_py.ptr, c.Py_file_input, g_py_globals.?, g_py_globals.?, null) orelse {
        c.PyErr_Print();
        return error.PythonInitFailed;
    };
    c.Py_DecRef(boot_res);

    const egg_mod = c.PyImport_ImportModule("eggdrop") orelse return error.PythonInitFailed;
    defer c.Py_DecRef(egg_mod);
    g_py_bind_cls = c.PyObject_GetAttrString(egg_mod, "PythonBind");
    g_py_initialized = true;
}

// ---------------------------------------------------------------------------
// Python <-> EggValue Conversion & Trampolines
// ---------------------------------------------------------------------------

fn pyObjToEggValue(allocator: std.mem.Allocator, obj: *c.PyObject) !egg_api.EggValue {
    if (obj == g_py_none) return .none;
    if (c.PyBool_Check(obj) != 0) {
        return .{ .boolean = c.PyObject_IsTrue(obj) != 0 };
    }
    if (c.PyLong_Check(obj) != 0) {
        const val = c.PyLong_AsLongLong(obj);
        if (c.PyErr_Occurred() != null) return error.PythonArgOverflow;
        return .{ .integer = @intCast(val) };
    }
    if (c.PyFloat_Check(obj) != 0) {
        return .{ .float = c.PyFloat_AsDouble(obj) };
    }
    if (c.PyUnicode_Check(obj) != 0) {
        var slen: c.Py_ssize_t = 0;
        const ptr = c.PyUnicode_AsUTF8AndSize(obj, &slen) orelse return error.PythonUnicodeError;
        return .{ .string = try allocator.dupe(u8, ptr[0..@intCast(slen)]) };
    }
    if (c.PyList_Check(obj) != 0 or c.PyTuple_Check(obj) != 0) {
        const len_s = c.PySequence_Size(obj);
        if (len_s < 0) return error.PythonTypeError;
        const len: usize = @intCast(len_s);
        const out = try allocator.alloc(egg_api.EggValue, len);
        var done: usize = 0;
        errdefer {
            for (out[0..done]) |*el| el.deinit(allocator);
            allocator.free(out);
        }
        for (0..len) |i| {
            const elem = c.PySequence_GetItem(obj, @intCast(i)) orelse return error.PythonTypeError;
            defer c.Py_DecRef(elem);
            out[i] = try pyObjToEggValue(allocator, elem);
            done += 1;
        }
        return .{ .list = out };
    }
    const s_obj = c.PyObject_Str(obj) orelse return error.PythonTypeError;
    defer c.Py_DecRef(s_obj);
    var slen: c.Py_ssize_t = 0;
    const ptr = c.PyUnicode_AsUTF8AndSize(s_obj, &slen) orelse return error.PythonUnicodeError;
    return .{ .string = try allocator.dupe(u8, ptr[0..@intCast(slen)]) };
}

fn eggValueToPyObj(val: *const egg_api.EggValue) ?*c.PyObject {
    switch (val.*) {
        .none => {
            c.Py_IncRef(g_py_none);
            return g_py_none;
        },
        .boolean => |b| return c.PyBool_FromLong(if (b) 1 else 0),
        .integer => |n| return c.PyLong_FromLongLong(n),
        .float => |f| return c.PyFloat_FromDouble(f),
        .string => |s| return c.PyUnicode_FromStringAndSize(s.ptr, @intCast(s.len)),
        .list => |items| {
            const list = c.PyList_New(@intCast(items.len)) orelse return null;
            for (items, 0..) |*it, i| {
                const sub = eggValueToPyObj(it) orelse {
                    c.Py_DecRef(list);
                    return null;
                };
                _ = c.PyList_SetItem(list, @intCast(i), sub); // steals ref
            }
            return list;
        },
        .dict => |entries| {
            const dict = c.PyDict_New() orelse return null;
            for (entries) |*e| {
                const k = c.PyUnicode_FromStringAndSize(e.key.ptr, @intCast(e.key.len)) orelse {
                    c.Py_DecRef(dict);
                    return null;
                };
                const v = eggValueToPyObj(&e.val) orelse {
                    c.Py_DecRef(k);
                    c.Py_DecRef(dict);
                    return null;
                };
                _ = c.PyDict_SetItem(dict, k, v);
                c.Py_DecRef(k);
                c.Py_DecRef(v);
            }
            return dict;
        },
    }
}

fn pyEggDispatch(cmd_name: []const u8, args_opt: ?*c.PyObject) ?*c.PyObject {
    const eng = g_active_engine orelse {
        c.PyErr_SetString(c.PyExc_RuntimeError, "Zigdrop Python engine is not active");
        return null;
    };
    const a = eng.bot.allocator;

    const argc: usize = if (args_opt) |t| @intCast(c.PyTuple_Size(t)) else 0;
    const egg_args = a.alloc(egg_api.EggValue, argc) catch {
        _ = c.PyErr_NoMemory();
        return null;
    };
    var parsed: usize = 0;
    defer {
        for (egg_args[0..parsed]) |*ev| ev.deinit(a);
        a.free(egg_args);
    }

    for (0..argc) |i| {
        const item = c.PyTuple_GetItem(args_opt.?, @intCast(i)) orelse return null;
        egg_args[i] = pyObjToEggValue(a, item) catch {
            c.PyErr_SetString(c.PyExc_TypeError, "invalid argument for eggdrop command");
            return null;
        };
        parsed += 1;
    }

    var res = eng.bot.call(cmd_name, egg_args) catch |err| {
        var ebuf: [128]u8 = undefined;
        const msg = std.fmt.bufPrint(&ebuf, "eggdrop.{s}: {s}\x00", .{ cmd_name, @errorName(err) }) catch "eggdrop error\x00";
        c.PyErr_SetString(g_py_error_cls orelse c.PyExc_RuntimeError, msg.ptr);
        return null;
    };
    defer res.deinit(a);
    return eggValueToPyObj(&res);
}

fn pyBindFn(_: ?*c.PyObject, args_opt: ?*c.PyObject) callconv(.c) ?*c.PyObject {
    const eng = g_active_engine orelse {
        c.PyErr_SetString(c.PyExc_RuntimeError, "engine not active");
        return null;
    };
    const args = args_opt orelse {
        c.PyErr_SetString(c.PyExc_TypeError, "bind(type, flags, mask, callback) requires 4 arguments");
        return null;
    };
    if (c.PyTuple_Size(args) != 4) {
        c.PyErr_SetString(c.PyExc_TypeError, "bind(type, flags, mask, callback) requires 4 arguments");
        return null;
    }
    const t_obj = c.PyTuple_GetItem(args, 0).?;
    const f_obj = c.PyTuple_GetItem(args, 1).?;
    const m_obj = c.PyTuple_GetItem(args, 2).?;
    const cb_obj = c.PyTuple_GetItem(args, 3).?;

    if (c.PyCallable_Check(cb_obj) == 0) {
        c.PyErr_SetString(c.PyExc_TypeError, "bind callback must be callable");
        return null;
    }

    var t_len: c.Py_ssize_t = 0;
    var f_len: c.Py_ssize_t = 0;
    var m_len: c.Py_ssize_t = 0;
    const t_ptr = c.PyUnicode_AsUTF8AndSize(t_obj, &t_len) orelse return null;
    const f_ptr = c.PyUnicode_AsUTF8AndSize(f_obj, &f_len) orelse return null;
    const m_ptr = c.PyUnicode_AsUTF8AndSize(m_obj, &m_len) orelse return null;

    const cb_id = eng.next_cb_id;
    eng.next_cb_id += 1;
    c.Py_IncRef(cb_obj);
    eng.callbacks.put(eng.allocator, cb_id, cb_obj) catch {
        c.Py_DecRef(cb_obj);
        _ = c.PyErr_NoMemory();
        return null;
    };

    var pbuf: [64]u8 = undefined;
    const pname = std.fmt.bufPrint(&pbuf, "python:cb#{d}", .{cb_id}) catch "python:cb";
    const bind_id = eng.bot.binds.bind(
        t_ptr[0..@intCast(t_len)],
        f_ptr[0..@intCast(f_len)],
        m_ptr[0..@intCast(m_len)],
        pname,
        .{ .python = cb_id },
    ) catch {
        if (eng.callbacks.fetchRemove(cb_id)) |kv| c.Py_DecRef(kv.value);
        c.PyErr_SetString(g_py_error_cls orelse c.PyExc_RuntimeError, "unknown bind table");
        return null;
    };

    if (g_py_bind_cls) |cls| {
        const py_id = c.PyLong_FromUnsignedLongLong(bind_id) orelse return null;
        defer c.Py_DecRef(py_id);
        return c.PyObject_CallFunctionObjArgs(cls, py_id, t_obj, f_obj, m_obj, @as(?*c.PyObject, null));
    }
    return c.PyLong_FromUnsignedLongLong(bind_id);
}

fn pyUnbindById(_: ?*c.PyObject, args_opt: ?*c.PyObject) callconv(.c) ?*c.PyObject {
    const eng = g_active_engine orelse {
        c.PyErr_SetString(c.PyExc_RuntimeError, "engine not active");
        return null;
    };
    const args = args_opt orelse return null;
    if (c.PyTuple_Size(args) != 1) return null;
    const id_u = c.PyLong_AsUnsignedLongLong(c.PyTuple_GetItem(args, 0).?);
    const removed = eng.bot.binds.unbindById(@intCast(id_u));
    return c.PyBool_FromLong(if (removed) 1 else 0);
}

fn pyParseTclList(_: ?*c.PyObject, args_opt: ?*c.PyObject) callconv(.c) ?*c.PyObject {
    const eng = g_active_engine orelse return null;
    const args = args_opt orelse return null;
    if (c.PyTuple_Size(args) != 1) return null;
    var len: c.Py_ssize_t = 0;
    const s_ptr = c.PyUnicode_AsUTF8AndSize(c.PyTuple_GetItem(args, 0).?, &len) orelse return null;
    var items = tcl.splitList(eng.allocator, s_ptr[0..@intCast(len)]) catch {
        _ = c.PyErr_NoMemory();
        return null;
    };
    defer {
        for (items.items) |it| eng.allocator.free(it);
        items.deinit(eng.allocator);
    }
    const list = c.PyList_New(@intCast(items.items.len)) orelse return null;
    for (items.items, 0..) |it, idx| {
        const ps = c.PyUnicode_FromStringAndSize(it.ptr, @intCast(it.len)) orelse {
            c.Py_DecRef(list);
            return null;
        };
        _ = c.PyList_SetItem(list, @intCast(idx), ps);
    }
    return list;
}

fn pyParseTclDict(_: ?*c.PyObject, args_opt: ?*c.PyObject) callconv(.c) ?*c.PyObject {
    const eng = g_active_engine orelse return null;
    const args = args_opt orelse return null;
    if (c.PyTuple_Size(args) != 1) return null;
    var len: c.Py_ssize_t = 0;
    const s_ptr = c.PyUnicode_AsUTF8AndSize(c.PyTuple_GetItem(args, 0).?, &len) orelse return null;
    var items = tcl.splitList(eng.allocator, s_ptr[0..@intCast(len)]) catch {
        _ = c.PyErr_NoMemory();
        return null;
    };
    defer {
        for (items.items) |it| eng.allocator.free(it);
        items.deinit(eng.allocator);
    }
    const dict = c.PyDict_New() orelse return null;
    var i: usize = 0;
    while (i + 1 < items.items.len) : (i += 2) {
        const k = c.PyUnicode_FromStringAndSize(items.items[i].ptr, @intCast(items.items[i].len)) orelse {
            c.Py_DecRef(dict);
            return null;
        };
        const v = c.PyUnicode_FromStringAndSize(items.items[i + 1].ptr, @intCast(items.items[i + 1].len)) orelse {
            c.Py_DecRef(k);
            c.Py_DecRef(dict);
            return null;
        };
        _ = c.PyDict_SetItem(dict, k, v);
        c.Py_DecRef(k);
        c.Py_DecRef(v);
    }
    return dict;
}

fn pyEvalEgg(_: ?*c.PyObject, args_opt: ?*c.PyObject) callconv(.c) ?*c.PyObject {
    const eng = g_active_engine orelse return null;
    const args = args_opt orelse return null;
    if (c.PyTuple_Size(args) != 1) return null;
    var len: c.Py_ssize_t = 0;
    const ptr = c.PyUnicode_AsUTF8AndSize(c.PyTuple_GetItem(args, 0).?, &len) orelse return null;
    if (eng.tcl_engine) |te| {
        const res = te.eval(ptr[0..@intCast(len)]) catch {
            c.PyErr_SetString(g_py_error_cls orelse c.PyExc_RuntimeError, "Tcl eval failed");
            return null;
        };
        defer eng.allocator.free(res);
        return c.PyUnicode_FromStringAndSize(res.ptr, @intCast(res.len));
    }
    c.Py_IncRef(g_py_none);
    return g_py_none;
}

fn pyDisplayHook(_: ?*c.PyObject, obj_opt: ?*c.PyObject) callconv(.c) ?*c.PyObject {
    const eng = g_active_engine;
    if (obj_opt) |obj| {
        if (obj != g_py_none) {
            if (c.PyObject_Repr(obj)) |r| {
                defer c.Py_DecRef(r);
                var slen: c.Py_ssize_t = 0;
                if (c.PyUnicode_AsUTF8AndSize(r, &slen)) |ptr| {
                    if (eng) |e| {
                        e.bot.logger.putLogRaw(core.flags.LOG_MISC, "*", ptr[0..@intCast(slen)]);
                    }
                }
            }
        }
    }
    c.Py_IncRef(g_py_none);
    return g_py_none;
}

fn pyTclInvoke(_: ?*c.PyObject, args_opt: ?*c.PyObject) callconv(.c) ?*c.PyObject {
    const eng = g_active_engine orelse return null;
    const te = eng.tcl_engine orelse {
        c.PyErr_SetString(c.PyExc_RuntimeError, "Tcl interpreter not attached");
        return null;
    };
    const args = args_opt orelse return null;
    const argc: usize = @intCast(c.PyTuple_Size(args));
    if (argc < 1) {
        c.PyErr_SetString(c.PyExc_TypeError, "missing Tcl command name");
        return null;
    }

    var owned_args = eng.allocator.alloc([]u8, argc) catch {
        _ = c.PyErr_NoMemory();
        return null;
    };
    var done: usize = 0;
    defer {
        for (owned_args[0..done]) |s| eng.allocator.free(s);
        eng.allocator.free(owned_args);
    }

    for (0..argc) |i| {
        var ev = pyObjToEggValue(eng.allocator, c.PyTuple_GetItem(args, @intCast(i)).?) catch {
            c.PyErr_SetString(c.PyExc_TypeError, "cannot convert Python arg for Tcl");
            return null;
        };
        defer ev.deinit(eng.allocator);
        owned_args[i] = ev.toStringAlloc(eng.allocator) catch {
            _ = c.PyErr_NoMemory();
            return null;
        };
        done += 1;
    }

    var slice_args = eng.allocator.alloc([]const u8, argc) catch {
        _ = c.PyErr_NoMemory();
        return null;
    };
    defer eng.allocator.free(slice_args);
    for (owned_args, 0..) |s, i| slice_args[i] = s;

    const out = te.interp.invoke(slice_args) catch {
        var ebuf: [256]u8 = undefined;
        const msg = std.fmt.bufPrint(&ebuf, "Tcl error: {s}\x00", .{te.interp.result}) catch "Tcl error\x00";
        c.PyErr_SetString(g_py_error_cls orelse c.PyExc_RuntimeError, msg.ptr);
        return null;
    };
    defer eng.allocator.free(out);
    return c.PyUnicode_FromStringAndSize(out.ptr, @intCast(out.len));
}

fn pyTclDir(_: ?*c.PyObject, _: ?*c.PyObject) callconv(.c) ?*c.PyObject {
    const eng = g_active_engine orelse return null;
    const te = eng.tcl_engine orelse return c.PyList_New(0);
    const list = c.PyList_New(0) orelse return null;
    var cit = te.interp.commands.iterator();
    while (cit.next()) |e| {
        const ps = c.PyUnicode_FromStringAndSize(e.key_ptr.*.ptr, @intCast(e.key_ptr.*.len)) orelse continue;
        _ = c.PyList_Append(list, ps);
        c.Py_DecRef(ps);
    }
    return list;
}

fn tclPySource(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    if (args.len != 2) return interp.fail("wrong # args: should be \"pysource script\"", .{});
    const py_eng: *CPythonEngine = @ptrCast(@alignCast(ctx.?));
    py_eng.sourceFile(args[1]) catch |err| {
        return interp.fail("Error loading python {s}: {s}", .{ args[1], @errorName(err) });
    };
    return interp.allocator.dupe(u8, "");
}

fn tclPyEval(interp: *tcl.Interp, ctx: ?*anyopaque, args: []const []const u8) tcl.EvalError![]u8 {
    if (args.len < 2) return interp.fail("wrong # args: should be \"pyeval code\"", .{});
    const py_eng: *CPythonEngine = @ptrCast(@alignCast(ctx.?));
    return py_eng.eval(args[1]) catch |err| {
        return interp.fail("Python error: {s}", .{@errorName(err)});
    };
}

// ---------------------------------------------------------------------------
// Tests (executed when built with `zig build test-python`)
// ---------------------------------------------------------------------------

const config_mod = @import("../config/root.zig");
const net = @import("../net/root.zig");

test "CPython 3.14 embedded engine: all 247 eggdrop methods, bind/unbind, and bidirectional tclpython bridge" {
    if (!is_enabled) return;

    const a = std.testing.allocator;
    var cfg = try config_mod.config.EggConfig.initDefault(a);
    defer cfg.deinit();
    var users = store.userdb.UserDb.init(a);
    defer users.deinit();
    var chans = store.channels.ChannelDb.init(a);
    defer chans.deinit();
    var timers = core.timers.TimerManager.init(a);
    defer timers.deinit();
    var logger = core.logging.Logger.init(a);
    defer logger.deinit();
    var binds = try binds_mod.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();

    const tcl_eng = try tcl_egg.TclEngine.init(a, &bot);
    defer tcl_eng.deinit();

    const py_eng = try PythonEngine.init(a, &bot, tcl_eng);
    defer py_eng.deinit();

    // 1. Verify EVERY single command from `ALL_COMMAND_NAMES` exists as attribute on `eggdrop`
    for (egg_api.ALL_COMMAND_NAMES) |cname| {
        const expr = try std.fmt.allocPrint(a, "hasattr(__import__('eggdrop'), '{s}')", .{cname});
        defer a.free(expr);
        const r = try py_eng.eval(expr);
        defer a.free(r);
        try std.testing.expectEqualStrings("True", r);
    }

    // 2. Test user/flag/crypto/ban/queue + parse_tcl_list/parse_tcl_dict from Python
    const setup_py = try py_eng.eval(
        \\import eggdrop
        \\eggdrop.adduser("PyUser", "py!*@python.org")
        \\eggdrop.chattr("PyUser", "+mo")
        \\ok = eggdrop.matchattr("PyUser", "o")
        \\lst = eggdrop.parse_tcl_list('a "b c" {d e}')
        \\dct = eggdrop.parse_tcl_dict('host irc.test port 6697')
        \\mask = eggdrop.maskhost("nick!~user@192.168.1.99", 3)
        \\assert ok and lst == ['a', 'b c', 'd e'] and dct['port'] == '6697'
    );
    a.free(setup_py);
    const r_py = try py_eng.eval("mask");
    defer a.free(r_py);
    try std.testing.expectEqualStrings("*!*user@192.168.1.*", r_py);

    // 3. Test Python bind registration + trigger + putserv + PythonBind.unbind()
    const b_reg = try py_eng.eval(
        \\import eggdrop
        \\def on_pub(nick, uhost, hand, chan, text):
        \\    eggdrop.putserv(f"PRIVMSG {chan} :py says {text} to {nick}")
        \\    return 1
        \\b = eggdrop.bind("pub", "-", "!py", on_pub)
    );
    a.free(b_reg);
    const b_out = try py_eng.eval("b.mask");
    defer a.free(b_out);
    try std.testing.expectEqualStrings("!py", b_out);

    const no_flags = core.flags.FlagRecord{ .match = core.flags.FR_GLOBAL | core.flags.FR_CHAN };
    try std.testing.expectEqual(
        binds_mod.BindResult.executed,
        binds.trigger("pub", "!py", &no_flags, .{}, &.{ "Bob", "bob@host", "Bob", "#zig", "hello" }),
    );
    try std.testing.expectEqual(@as(usize, 1), bot.server_queue.items.len);
    try std.testing.expectEqualStrings("PRIVMSG #zig :py says hello to Bob", bot.server_queue.items[0]);

    const unb = try py_eng.eval("b.unbind()");
    defer a.free(unb);
    try std.testing.expectEqualStrings("True", unb);

    // 4. Test bidirectional cross-bridge:
    //    - Python calling Tcl proc via `eggdrop.tcl.<proc>()`
    //    - Tcl calling Python via `pyeval`
    const t_def = try tcl_eng.eval("proc tcl_add_mul {a b} { expr {($a + $b) * 10} }");
    a.free(t_def);

    const setup_bridge = try py_eng.eval("import eggdrop.tcl");
    a.free(setup_bridge);
    const py_calls_tcl = try py_eng.eval("eggdrop.tcl.tcl_add_mul(3, 4)");
    defer a.free(py_calls_tcl);
    try std.testing.expectEqualStrings("70", py_calls_tcl);

    const tcl_calls_py = try tcl_eng.eval("pyeval {sum([10, 20, 12])}");
    defer a.free(tcl_calls_py);
    try std.testing.expectEqualStrings("42", tcl_calls_py);
}
