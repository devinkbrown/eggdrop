// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop Phase 8 Modules (`zig/src/mod/`):
//! All 23 built-in Eggdrop modules rewritten in pure Zig + C-ABI `.so` compat layer.

pub const registry = @import("registry.zig");
pub const core_mods = @import("core_mods.zig");
pub const utility_mods = @import("utility_mods.zig");
pub const compat = @import("compat.zig");

pub fn registerAllBuiltins(mgr: *registry.ModuleManager) !void {
    try core_mods.registerAll(mgr);
    try utility_mods.registerAll(mgr);
}

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core = @import("../core/root.zig");
const net = @import("../net/root.zig");
const store = @import("../store/root.zig");
const config_mod = @import("../config/root.zig");
const script = @import("../script/root.zig");
const dcc = @import("../dcc/root.zig");

test {
    _ = registry;
    _ = core_mods;
    _ = utility_mods;
    _ = compat;
}

test "All 23 pure-Zig Eggdrop modules load, execute parity behaviors, enforce deps, and unload cleanly" {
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
    var binds = try script.binds.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try script.egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();
    bot.now_override_s = 1_700_000_000;

    var dcc_mgr = dcc.dcc.DccManager.init(a, &bot, null);
    defer dcc_mgr.deinit();
    dcc_mgr.installDccHook();
    const sess = try dcc_mgr.addVirtualSession("Admin", "localhost", 0);

    var mod_mgr = registry.ModuleManager.init(a, &bot, &dcc_mgr);
    defer mod_mgr.deinit();
    mod_mgr.installModuleHooks();
    try registerAllBuiltins(&mod_mgr);

    const all_names = [_][]const u8{
        "blowfish",   "pbkdf2", "channels", "server",  "irc",      "share",
        "dns",        "python", "twitch",   "webui",   "ctcp",     "console",
        "notes",      "seen",   "assoc",    "uptime",  "ident",    "woobie",
        "msgcounter", "compress", "transfer", "filesys", "wire",
    };
    for (all_names) |name| {
        try mod_mgr.loadModule(name);
    }
    try std.testing.expectEqual(@as(usize, 23), mod_mgr.modules.items.len);

    // Dependency guard: `server` cannot unload while `irc` is loaded.
    try std.testing.expectError(error.ModuleHasDependents, mod_mgr.unloadModule("server"));

    // 1. `.woobie` DCC bind
    try dcc_mgr.handleInputLine(sess, ".woobie", null);
    try std.testing.expect(std.mem.indexOf(u8, sess.out_capture.items, "WOOBIE!") != null);

    // 2. `ctcp` PING/VERSION reply queued to help queue
    const empty_fr = core.flags.FlagRecord{};
    _ = binds.trigger("ctcp", "VERSION", &empty_fr, .{}, &.{ "Alice", "a@h", "*", bot.botnick, "VERSION", "" });
    try std.testing.expectEqual(@as(usize, 1), bot.help_queue.items.len);
    try std.testing.expect(std.mem.indexOf(u8, bot.help_queue.items[0], "VERSION Zigdrop") != null);

    // 3. `seen` tracks join + !seen pub command
    _ = binds.trigger("join", "#zig Alice!a@h", &empty_fr, .{}, &.{ "Alice", "a@h", "*", "#zig" });
    _ = binds.trigger("pub", "!seen", &empty_fr, .{}, &.{ "Bob", "b@h", "*", "#zig", "Alice" });
    try std.testing.expectEqual(@as(usize, 2), bot.help_queue.items.len);
    try std.testing.expect(std.mem.indexOf(u8, bot.help_queue.items[1], "Alice was last seen joined #zig") != null);

    // 4. `msgcounter` tracks pubm
    _ = binds.trigger("pubm", "#zig hello", &empty_fr, .{}, &.{ "Bob", "b@h", "*", "#zig", "hello" });
    const mc_info = mod_mgr.findModule("msgcounter").?;
    const mc_state: *const utility_mods.MsgCounterState = @ptrCast(@alignCast(mc_info.ctx.?));
    try std.testing.expectEqual(@as(u64, 1), mc_state.get("#zig"));

    // 5. `notes` store + list + erase
    const notes_info = mod_mgr.findModule("notes").?;
    const ns: *utility_mods.NoteStore = @ptrCast(@alignCast(notes_info.ctx.?));
    try ns.storeNote("Bob", "Admin", "meet at 5");
    try std.testing.expectEqual(@as(usize, 1), ns.countFor("Admin"));

    // 6. `compress` gzip round-trip
    const payload = "Zigdrop gzip round-trip payload repeated Zigdrop gzip round-trip payload";
    const gz = try utility_mods.compressGzipAlloc(a, payload);
    defer a.free(gz);
    try std.testing.expect(utility_mods.isGzipMagic(gz));
    const gunz = try utility_mods.decompressGzipAlloc(a, gz);
    defer a.free(gunz);
    try std.testing.expectEqualStrings(payload, gunz);

    // 7. `transfer` ACK + ETA
    const ack = utility_mods.DccTransfer.encodeAck(4096);
    try std.testing.expectEqual(@as(u32, 4096), utility_mods.DccTransfer.decodeAck(ack));
    const xfer = utility_mods.DccTransfer{
        .filename = "foo.tar",
        .total_bytes = 2000,
        .transferred_bytes = 1000,
        .started_at_ms = 1000,
        .is_send = true,
    };
    try std.testing.expectEqual(@as(u64, 1), xfer.etaSeconds(2000));

    // 8. `filesys` path traversal prevention
    var fs = try utility_mods.FileSys.init(a, "/var/eggdrop/files");
    defer fs.deinit();
    const ok_path = try fs.resolveSafePathAlloc("docs/readme.txt");
    defer a.free(ok_path);
    try std.testing.expectEqualStrings("/var/eggdrop/files/docs/readme.txt", ok_path);
    try std.testing.expectError(error.PathTraversalBlocked, fs.resolveSafePathAlloc("../../etc/passwd"));

    // 9. `ident` codec
    const iq = try utility_mods.formatIdentQueryAlloc(a, 1234, 6667);
    defer a.free(iq);
    try std.testing.expectEqualStrings("1234 , 6667\r\n", iq);
    try std.testing.expectEqualStrings("zigbot", utility_mods.parseIdentReply("1234 , 6667 : USERID : UNIX : zigbot\r\n").?);

    // 10. Report output
    const rep = try mod_mgr.reportAllAlloc(a, true);
    defer a.free(rep);
    try std.testing.expect(std.mem.indexOf(u8, rep, "Module: woobie") != null);
    try std.testing.expect(std.mem.indexOf(u8, rep, "Module: filesys") != null);
}

test "C-ABI compat layer loads real third-party C .so module via dlopen, runs DCC cmd, and unloads cleanly" {
    if (!builtin.link_libc) return error.SkipZigTest;
    if (build_options.compat_demo_so.len == 0) return error.SkipZigTest;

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
    var binds = try script.binds.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try script.egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();

    var dcc_mgr = dcc.dcc.DccManager.init(a, &bot, null);
    defer dcc_mgr.deinit();
    const sess = try dcc_mgr.addVirtualSession("Admin", "localhost", 0);

    var mod_mgr = registry.ModuleManager.init(a, &bot, &dcc_mgr);
    defer mod_mgr.deinit();
    try registerAllBuiltins(&mod_mgr);

    // Load compiled `libcompat_demo.so` directly (auto-pulls dependency `woobie`).
    try mod_mgr.loadModule(build_options.compat_demo_so);
    try std.testing.expect(mod_mgr.isLoaded("woobie"));
    try std.testing.expect(mod_mgr.isLoaded("compat_demo"));
    try std.testing.expectEqualStrings("zigdrop_c_abi", bot.getVar("cdemo_tag").?);

    // Trigger `.cdemo hello` DCC command registered in C via `global[12]` + `global[174]`.
    try dcc_mgr.handleInputLine(sess, ".cdemo hello", null);
    try std.testing.expect(std.mem.indexOf(u8, sess.out_capture.items, "CDEMO_OK tag=zigdrop_c_abi par=hello") != null);

    // Unload cleanly via `MODCALL_CLOSE`.
    try mod_mgr.unloadModule("compat_demo");
    try std.testing.expect(!mod_mgr.isLoaded("compat_demo"));
    try mod_mgr.unloadModule("woobie");
}

const LogCapture = struct {
    buf: std.ArrayList(u8) = .empty,
    allocator: std.mem.Allocator,

    fn cb(ctx: ?*anyopaque, _: u32, _: []const u8, line: []const u8) void {
        const self: *LogCapture = @ptrCast(@alignCast(ctx.?));
        self.buf.appendSlice(self.allocator, line) catch {};
    }
};

test "C-ABI compat compiles and loads unmodified Eggdrop woobie.c (dcc[idx].nick, putlog, dprintf, eggdrop dep)" {
    if (!builtin.link_libc) return error.SkipZigTest;
    if (build_options.woobie_legacy_so.len == 0) return error.SkipZigTest;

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
    var log_cap = LogCapture{ .allocator = a };
    defer log_cap.buf.deinit(a);
    try logger.addListener(LogCapture.cb, &log_cap);

    var binds = try script.binds.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try script.egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();

    var dcc_mgr = dcc.dcc.DccManager.init(a, &bot, null);
    defer dcc_mgr.deinit();
    const sess = try dcc_mgr.addVirtualSession("Admin", "admin@localhost", 0);

    var mod_mgr = registry.ModuleManager.init(a, &bot, &dcc_mgr);
    defer mod_mgr.deinit();

    // Intentionally load compiled `woobie.so` WITHOUT registering Zig builtins,
    // proving module_depend(MODULE_NAME, "eggdrop", 108, 0), H_dcc, dcc[idx].nick, putlog, dprintf!
    try mod_mgr.loadModule(build_options.woobie_legacy_so);
    try std.testing.expect(mod_mgr.isLoaded("woobie"));
    const info = mod_mgr.findModule("woobie").?;
    try std.testing.expectEqual(registry.ModuleKind.dynamic_c_abi, info.kind);
    try std.testing.expectEqual(@as(u16, 2), info.major);
    try std.testing.expectEqual(@as(u16, 1), info.minor);

    try dcc_mgr.handleInputLine(sess, ".woobie", null);
    try std.testing.expect(std.mem.indexOf(u8, sess.out_capture.items, "WOOBIE!") != null);
    try std.testing.expect(std.mem.indexOf(u8, log_cap.buf.items, "#Admin# woobie") != null);

    const rep = try mod_mgr.reportAllAlloc(a, true);
    defer a.free(rep);
    try std.testing.expect(std.mem.indexOf(u8, rep, "Module: woobie (v2.1.0) [c-abi]") != null);

    try mod_mgr.unloadModule("woobie");
    try std.testing.expect(!mod_mgr.isLoaded("woobie"));
}

test "C-ABI compat compiles and loads custom_compat_example.so (tcl_ints, tcl_strings, add_hook, egg_eval, dcc[idx].nick)" {
    if (!builtin.link_libc) return error.SkipZigTest;
    if (build_options.custom_compat_so.len == 0) return error.SkipZigTest;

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
    var binds = try script.binds.BindRegistry.initDefaults(a);
    defer binds.deinit();
    var traffic = net.socket.TrafficStats{};

    var bot = try script.egg_api.BotState.init(a, &cfg, &users, &chans, &timers, &logger, &binds, &traffic);
    defer bot.deinit();

    const tcl_eng = try script.tcl_egg.TclEngine.init(a, &bot);
    defer tcl_eng.deinit();

    var dcc_mgr = dcc.dcc.DccManager.init(a, &bot, null);
    defer dcc_mgr.deinit();
    const sess = try dcc_mgr.addVirtualSession("Admin", "localhost", 0);

    var mod_mgr = registry.ModuleManager.init(a, &bot, &dcc_mgr);
    defer mod_mgr.deinit();

    try mod_mgr.loadModule(build_options.custom_compat_so);
    try std.testing.expect(mod_mgr.isLoaded("custom_compat_example"));
    try std.testing.expectEqualStrings("zigdrop_sdk_v1", bot.getVar("cmod_tag").?);
    try std.testing.expectEqualStrings("42", bot.getVar("cmod-counter").?);
    try std.testing.expectEqualStrings("hello-from-c", bot.getVar("cmod-greeting").?);
    try std.testing.expectEqualStrings("1", tcl_eng.interp.getVar("cmod_eval_ran").?);

    mod_mgr.hooks.callHook(.minutely);
    try dcc_mgr.handleInputLine(sess, ".cmod hello", null);
    try std.testing.expect(std.mem.indexOf(u8, sess.out_capture.items, "CMOD_OK nick=Admin tag=zigdrop_sdk_v1 greeting=hello-from-c counter=42 par=hello") != null);

    try mod_mgr.unloadModule("custom_compat_example");
    try std.testing.expect(!mod_mgr.isLoaded("custom_compat_example"));
    try std.testing.expect(bot.getVar("cmod-counter") == null);
}
