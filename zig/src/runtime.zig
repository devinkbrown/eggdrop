// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Unified Zigdrop Daemon Runtime Coordinator (`ZigdropRuntime`).
//! Wires every subsystem (Config, Storage, Core, Reactor, ArmorTLS,
//! Pure-Zig Tcl 9.1 w/ auto-detected Tcl 8.x compat, Optional CPython 3.14,
//! IRC/IRCv3/IRCX/SASL/Twitch, DCC/Partyline/Telnet, Botnet/Share, WebUI,
//! and all 23 Pure-Zig Modules + C-ABI Compat Layer) into a single
//! reactor-driven bot lifecycle.

const std = @import("std");
const build_options = @import("build_options");
const platform = @import("substrate/platform.zig");
const core = @import("core/root.zig");
const net = @import("net/root.zig");
const store = @import("store/root.zig");
const config = @import("config/root.zig");
const script = @import("script/root.zig");
const irc = @import("irc/root.zig");
const dcc = @import("dcc/root.zig");
const botnet = @import("botnet/root.zig");
const webui = @import("webui/root.zig");
const mod = @import("mod/root.zig");

pub const RuntimeOptions = struct {
    create_userfile: bool = false,
    foreground: bool = true,
    show_chan_stats: bool = false,
    terminal_mode: bool = false,
    enable_irc_autoconnect: bool = true,
    enable_listeners: bool = true,
    config_path: []const u8 = "",
    epoll_timeout_ms: i32 = 50,
};

pub const ZigdropRuntime = struct {
    allocator: std.mem.Allocator,
    opts: RuntimeOptions,

    cfg: config.config.EggConfig,
    users: store.userdb.UserDb,
    chans: store.channels.ChannelDb,
    timers: core.timers.TimerManager,
    logger: core.logging.Logger,
    binds: script.binds.BindRegistry,
    traffic: net.socket.TrafficStats,
    tls_ctx: net.tls_stream.TlsContext,
    reactor: net.reactor.Reactor,
    worker_pool: *net.worker_pool.WorkerPool,

    bot: script.egg_api.BotState,
    tcl_engine: *script.tcl_egg.TclEngine,
    py_engine: if (build_options.enable_python) ?*script.python.PythonEngine else ?*anyopaque = null,

    irc_client: irc.client.IrcClient,
    dcc_mgr: dcc.dcc.DccManager,
    botnet_eng: botnet.protocol.BotnetEngine,
    webui_srv: webui.webui.WebUiServer,
    mod_mgr: mod.registry.ModuleManager,

    last_second_s: i64 = 0,
    last_minute_s: i64 = 0,
    last_5min_s: i64 = 0,
    last_hour_s: i64 = 0,
    last_day_s: i64 = 0,
    last_log_rotate_day: i64 = 0,
    irc_reconnect_at_ms: i64 = 0,

    pub fn init(allocator: std.mem.Allocator, cfg_in: config.config.EggConfig, opts: RuntimeOptions) !*ZigdropRuntime {
        const self = try allocator.create(ZigdropRuntime);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .opts = opts,
            .cfg = cfg_in,
            .users = store.userdb.UserDb.init(allocator),
            .chans = store.channels.ChannelDb.init(allocator),
            .timers = core.timers.TimerManager.init(allocator),
            .logger = core.logging.Logger.init(allocator),
            .binds = try script.binds.BindRegistry.initDefaults(allocator),
            .traffic = .{},
            .tls_ctx = net.tls_stream.TlsContext.init(allocator),
            .reactor = try net.reactor.Reactor.init(allocator, @intCast(@min(@max(cfg_in.behaviour.max_socks, 32), 4096))),
            .worker_pool = undefined,
            .bot = undefined,
            .tcl_engine = undefined,
            .irc_client = undefined,
            .dcc_mgr = undefined,
            .botnet_eng = undefined,
            .webui_srv = undefined,
            .mod_mgr = undefined,
        };
        self.logger.use_stderr = opts.foreground;

        self.bot = try script.egg_api.BotState.init(
            allocator,
            &self.cfg,
            &self.users,
            &self.chans,
            &self.timers,
            &self.logger,
            &self.binds,
            &self.traffic,
        );
        self.worker_pool = try net.worker_pool.WorkerPool.init(allocator, self.cfg.behaviour.worker_threads, &self.reactor);

        self.tcl_engine = try script.tcl_egg.TclEngine.init(allocator, &self.bot);
        if (script.tcl_compat.parseCompatMode(self.cfg.tcl.compat_mode)) |cm| {
            self.tcl_engine.setCompatMode(cm) catch {};
        }
        if (comptime build_options.enable_python) {
            self.py_engine = script.python.PythonEngine.init(allocator, &self.bot, self.tcl_engine) catch null;
        }

        // Configure ArmorTLS context if certificates/trust anchors exist.
        if (self.cfg.ssl.certificate.len > 0 and self.cfg.ssl.privatekey.len > 0) {
            self.tls_ctx.loadCertAndKeyFiles(self.cfg.ssl.certificate, self.cfg.ssl.privatekey) catch {};
        }
        if (self.cfg.ssl.cafile.len > 0) {
            self.tls_ctx.loadCaFile(self.cfg.ssl.cafile) catch {};
        }
        if (self.cfg.ssl.capath.len > 0) {
            self.tls_ctx.loadCaPath(self.cfg.ssl.capath) catch {};
        }
        self.tls_ctx.protocols = self.cfg.ssl.protocols;
        self.tls_ctx.verify_flags = @truncate(self.cfg.ssl.verify_server);
        self.tls_ctx.verify_mode = if ((self.cfg.ssl.verify_server & 1) != 0) .verify_peer else .none;
        self.tls_ctx.max_depth = self.cfg.ssl.verify_depth;
        if (self.cfg.ssl.ciphers.len > 0) {
            self.tls_ctx.setCiphers(self.cfg.ssl.ciphers) catch {};
            if (!net.tls_stream.TlsContext.validateCipherSpec(self.cfg.ssl.ciphers)) {
                self.logger.putLog(core.flags.LOG_MISC, "*", "TLS warning: ssl-ciphers requests weak legacy algorithms; ArmorTLS enforces modern AEAD suites only.", .{});
            }
        }
        if (self.cfg.ssl.dhparam.len > 0) {
            self.tls_ctx.setDhparam(self.cfg.ssl.dhparam) catch {};
        }
        if (self.cfg.network.dns_dot_server.len > 0) {
            self.worker_pool.configureDot(
                self.cfg.network.dns_dot_server,
                self.cfg.network.dns_dot_port,
                self.cfg.network.dns_dot_servername,
                &self.tls_ctx,
            ) catch {};
        }
        self.tcl_engine.worker_pool = self.worker_pool;

        self.irc_client = try irc.client.IrcClient.init(allocator, &self.bot, .{
            .tls_ctx = &self.tls_ctx,
            .sasl = parseSaslFromConfig(&self.cfg),
            .msg_rate_override_s = self.cfg.irc.msg_rate,
        });
        self.irc_client.worker_pool = self.worker_pool;
        self.dcc_mgr = dcc.dcc.DccManager.init(allocator, &self.bot, &self.tls_ctx);
        self.dcc_mgr.worker_pool = self.worker_pool;
        self.botnet_eng = botnet.protocol.BotnetEngine.init(allocator, &self.bot, &self.tls_ctx);
        self.botnet_eng.worker_pool = self.worker_pool;
        self.webui_srv = webui.webui.WebUiServer.init(allocator, &self.bot, &self.tls_ctx);
        self.webui_srv.irc_client = &self.irc_client;
        self.webui_srv.botnet_engine = &self.botnet_eng;
        self.webui_srv.worker_pool = self.worker_pool;
        self.mod_mgr = mod.registry.ModuleManager.init(allocator, &self.bot, &self.dcc_mgr);
        self.mod_mgr.worker_pool = self.worker_pool;

        // Configure logging files, bind hooks, DCC console & WebUI live log forwarding.
        self.applyLoggerConfig();
        self.logger.setLogBindHook(onLogBind, self);
        try self.logger.addListener(onLogListener, self);

        // Wire BotState runtime hooks cleanly.
        self.bot.hooks.ctx = self;
        self.bot.hooks.eval_script_fn = hookEvalTcl;
        self.bot.hooks.die_fn = hookDie;
        self.bot.hooks.restart_fn = hookRestart;
        self.bot.hooks.rehash_fn = hookRehash;
        self.irc_client.installJumpHook();
        self.dcc_mgr.installDccHook();
        self.botnet_eng.installBotnetHook();
        self.botnet_eng.partyline_ctx = self;
        self.botnet_eng.partyline_out_fn = onBotnetPartylineOut;
        self.mod_mgr.installModuleHooks();

        // Load persistent state (userfile + chanfile).
        try self.loadPersistentState();
        self.bot.creating_userfile = opts.create_userfile and self.users.count() == 0;
        try self.tcl_engine.syncGlobals();

        // Register and load configured modules.
        try mod.registerAllBuiltins(&self.mod_mgr);
        for (self.cfg.modules.items) |mname| {
            self.mod_mgr.loadModule(mname) catch {};
        }

        // Evaluate configured Tcl/Python scripts and inline `.conf` Tcl snippets.
        for (self.cfg.scripts.items) |spath| {
            self.loadScriptFile(spath) catch {};
        }
        for (self.cfg.tcl.legacy_scripts.items) |lpath| {
            var already_loaded = false;
            for (self.cfg.scripts.items) |spath| {
                if (std.mem.eql(u8, spath, lpath)) {
                    already_loaded = true;
                    break;
                }
            }
            if (!already_loaded) {
                const res = self.tcl_engine.sourceFileWithCompat(lpath, .tcl8) catch continue;
                self.allocator.free(res);
            }
        }
        for (self.cfg.tcl_commands.items) |snippet| {
            const res = self.tcl_engine.eval(snippet) catch continue;
            self.allocator.free(res);
        }

        if (opts.enable_listeners) {
            self.openConfiguredListeners();
        }

        const now_s = self.bot.nowSeconds();
        self.last_second_s = now_s;
        self.last_minute_s = now_s;
        self.last_5min_s = now_s;
        self.last_log_rotate_day = @divFloor(now_s + self.logger.tz_offset_secs, 86400);
        self.last_hour_s = now_s;
        self.last_day_s = now_s;
        self.mod_mgr.hooks.callHook(.loaded);
        const init_fr = core.flags.FlagRecord{};
        _ = self.binds.trigger("evnt", "loaded", &init_fr, .{}, &.{"loaded"});
        return self;
    }

    pub fn deinit(self: *ZigdropRuntime) void {
        self.irc_client.dns_req_id +%= 1;
        self.tcl_engine.shutting_down = true;
        self.botnet_eng.shutting_down = true;
        self.dcc_mgr.shutting_down = true;
        self.worker_pool.deinit();

        self.saveState() catch {};

        self.webui_srv.deinit();
        self.botnet_eng.deinit();
        self.irc_client.deinit();
        self.dcc_mgr.deinit();
        self.mod_mgr.deinit();

        if (comptime build_options.enable_python) {
            if (self.py_engine) |pe| pe.deinit();
        }
        self.tcl_engine.deinit();
        self.bot.deinit();
        self.reactor.deinit();
        self.tls_ctx.deinit();
        self.binds.deinit();
        self.logger.deinit();
        self.timers.deinit();
        self.chans.deinit();
        self.users.deinit();
        self.cfg.deinit();
        self.allocator.destroy(self);
    }

    fn parseSaslFromConfig(cfg: *const config.config.EggConfig) ?irc.sasl.SaslCredentials {
        const enabled_s = cfg.extra_vars.get("sasl") orelse return null;
        if (std.mem.eql(u8, enabled_s, "0") or std.ascii.eqlIgnoreCase(enabled_s, "false") or enabled_s.len == 0) {
            return null;
        }
        const mech_s = cfg.extra_vars.get("sasl-mechanism") orelse "PLAIN";
        const mech = irc.sasl.Mechanism.fromName(mech_s) orelse .plain;
        const user = cfg.extra_vars.get("sasl-username") orelse cfg.bot.nick;
        const pass = cfg.extra_vars.get("sasl-password") orelse "";
        return .{
            .mechanism = mech,
            .username = user,
            .password = pass,
        };
    }

    fn applyLoggerConfig(self: *ZigdropRuntime) void {
        self.binds.exclusive_binds = self.cfg.behaviour.exclusive_binds;
        self.logger.max_logs = self.cfg.logging.max_logs;
        self.logger.keep_all_logs = self.cfg.logging.keep_all_logs;
        self.logger.raw_log = self.cfg.logging.raw_log;
        self.logger.show_timestamp = self.cfg.logging.log_time;
        self.logger.log_forever = self.cfg.logging.log_forever;
        self.logger.tz_offset_secs = core.misc.parseTimezoneOffsetSecs(self.cfg.bot.timezone);
        if (self.cfg.logging.timestamp_format.len > 0) {
            self.logger.setTimestampFormat(self.cfg.logging.timestamp_format);
        }

        for (self.logger.logs.items) |*l| {
            self.logger.allocator.free(l.channel);
            self.logger.allocator.free(l.filename);
            if (l.last_msg.len > 0) self.logger.allocator.free(l.last_msg);
        }
        self.logger.logs.clearRetainingCapacity();

        for (self.cfg.logging.entries.items) |entry| {
            var rest: []const u8 = core.misc.rmSpace(entry);
            const flags_s = core.misc.newSplit(&rest);
            const chan_s = core.misc.newSplit(&rest);
            const fname_s = core.misc.rmSpace(rest);
            if (flags_s.len == 0 or chan_s.len == 0 or fname_s.len == 0) continue;
            const mask = core.flags.logModes(flags_s, self.cfg.logging.raw_log);
            self.logger.addLogFile(mask, chan_s, fname_s, self.cfg.logging.max_logsize) catch {};
        }
    }

    fn formatLogFlags(mask: u32, buf: *[16]u8) []const u8 {
        const Map = struct { bit: u32, ch: u8 };
        const table = [_]Map{
            .{ .bit = core.flags.LOG_MSGS, .ch = 'm' },
            .{ .bit = core.flags.LOG_PUBLIC, .ch = 'p' },
            .{ .bit = core.flags.LOG_JOIN, .ch = 'j' },
            .{ .bit = core.flags.LOG_MODES, .ch = 'k' },
            .{ .bit = core.flags.LOG_CMDS, .ch = 'c' },
            .{ .bit = core.flags.LOG_MISC, .ch = 'o' },
            .{ .bit = core.flags.LOG_BOTS, .ch = 'b' },
            .{ .bit = core.flags.LOG_FILES, .ch = 'x' },
            .{ .bit = core.flags.LOG_SERV, .ch = 's' },
            .{ .bit = core.flags.LOG_DEBUG, .ch = 'd' },
            .{ .bit = core.flags.LOG_WALL, .ch = 'w' },
            .{ .bit = core.flags.LOG_RAW, .ch = 'r' },
        };
        var n: usize = 0;
        for (table) |m| {
            if ((mask & m.bit) != 0 and n < buf.len) {
                buf[n] = m.ch;
                n += 1;
            }
        }
        if (n == 0) {
            buf[0] = 'o';
            n = 1;
        }
        return buf[0..n];
    }

    fn onLogBind(ctx: ?*anyopaque, level: u32, channel: []const u8, raw_text: []const u8) void {
        const self: *ZigdropRuntime = @ptrCast(@alignCast(ctx.?));
        var lbuf: [16]u8 = undefined;
        const lstr = formatLogFlags(level, &lbuf);
        const empty_fr = core.flags.FlagRecord{};
        _ = self.binds.trigger("log", channel, &empty_fr, .{}, &.{ lstr, channel, raw_text });
        self.mod_mgr.hooks.callHook(.log);
    }

    fn onLogListener(ctx: ?*anyopaque, level: u32, channel: []const u8, formatted_line: []const u8) void {
        const self: *ZigdropRuntime = @ptrCast(@alignCast(ctx.?));
        self.dcc_mgr.onLogLine(level, channel, formatted_line);
        const clean = std.mem.trimEnd(u8, formatted_line, "\r\n");
        self.webui_srv.recordLog(level, channel, clean) catch {};
    }

    fn onBotnetPartylineOut(ctx: ?*anyopaque, chan: i32, text: []const u8) void {
        const self: *ZigdropRuntime = @ptrCast(@alignCast(ctx.?));
        self.dcc_mgr.broadcastPartyline(chan, null, text) catch {};
    }

    fn performRehash(self: *ZigdropRuntime) void {
        self.bot.rehash_requested = false;
        self.mod_mgr.hooks.callHook(.pre_rehash);

        if (self.opts.config_path.len > 0 and store.backend.fileExists(self.opts.config_path)) {
            if (config.config.loadFile(self.allocator, self.opts.config_path) catch null) |new_cfg_c| {
                var new_cfg = new_cfg_c;
                if (new_cfg.validate()) |_| {
                    self.cfg.deinit();
                    self.cfg = new_cfg;
                    self.applyLoggerConfig();
                    for (self.cfg.channels_list.items) |cname| {
                        _ = self.chans.addChannel(cname) catch {};
                    }
                    if (script.tcl_compat.parseCompatMode(self.cfg.tcl.compat_mode)) |cm| {
                        self.tcl_engine.setCompatMode(cm) catch {};
                    }
                } else |_| {
                    new_cfg.deinit();
                }
            }
        }

        self.tcl_engine.syncGlobals() catch {};
        for (self.cfg.scripts.items) |spath| {
            self.loadScriptFile(spath) catch {};
        }
        for (self.cfg.tcl_commands.items) |snippet| {
            if (self.tcl_engine.eval(snippet) catch null) |res| {
                self.allocator.free(res);
            }
        }
        self.saveState() catch {};
        self.mod_mgr.hooks.callHook(.rehash);
        const empty_fr = core.flags.FlagRecord{};
        _ = self.binds.trigger("evnt", "rehash", &empty_fr, .{}, &.{"rehash"});
    }

    fn performRestart(self: *ZigdropRuntime) void {
        self.bot.restart_requested = false;
        self.saveState() catch {};
        self.mod_mgr.hooks.callHook(.pre_rehash);
        self.tcl_engine.syncGlobals() catch {};
        for (self.cfg.scripts.items) |spath| {
            self.loadScriptFile(spath) catch {};
        }
        for (self.cfg.tcl_commands.items) |snippet| {
            if (self.tcl_engine.eval(snippet) catch null) |res| {
                self.allocator.free(res);
            }
        }
        self.mod_mgr.hooks.callHook(.rehash);
        const empty_fr = core.flags.FlagRecord{};
        _ = self.binds.trigger("evnt", "loaded", &empty_fr, .{}, &.{"loaded"});
    }

    fn hookEvalTcl(ctx: ?*anyopaque, allocator: std.mem.Allocator, code: []const u8) ![]u8 {
        const self: *ZigdropRuntime = @ptrCast(@alignCast(ctx.?));
        const res = try self.tcl_engine.eval(code);
        defer self.tcl_engine.allocator.free(res);
        return allocator.dupe(u8, res);
    }

    fn hookDie(ctx: ?*anyopaque, reason: []const u8) void {
        const self: *ZigdropRuntime = @ptrCast(@alignCast(ctx.?));
        if (self.bot.die_reason == null) {
            self.bot.die_reason = self.bot.allocator.dupe(u8, reason) catch null;
        }
        if (!self.bot.die_bind_fired) {
            self.bot.die_bind_fired = true;
            const empty_fr = core.flags.FlagRecord{};
            _ = self.binds.trigger("die", reason, &empty_fr, .{}, &.{reason});
        }
        self.mod_mgr.hooks.callHook(.die);
    }

    fn hookRestart(ctx: ?*anyopaque) void {
        const self: *ZigdropRuntime = @ptrCast(@alignCast(ctx.?));
        self.bot.restart_requested = true;
    }

    fn hookRehash(ctx: ?*anyopaque) void {
        const self: *ZigdropRuntime = @ptrCast(@alignCast(ctx.?));
        self.bot.rehash_requested = true;
    }

    fn loadPersistentState(self: *ZigdropRuntime) !void {
        if (self.cfg.paths.store_backend == .wal_kv and self.cfg.paths.wal_path.len > 0) {
            var wal = try store.backend.WalKvStore.open(self.allocator, self.cfg.paths.wal_path);
            defer wal.deinit();
            wal.loadUsers(&self.users, &self.chans) catch {};
            wal.loadChannels(&self.chans, false) catch {};
        } else {
            var ffs = try store.backend.FlatFileStore.init(
                self.allocator,
                self.cfg.paths.userfile,
                self.cfg.paths.chanfile,
            );
            defer ffs.deinit();
            ffs.file_mode = self.cfg.paths.userfile_perm;
            ffs.loadUsers(&self.users, &self.chans) catch {};
            ffs.loadChannels(&self.chans, false) catch {};
        }

        // Seed owner account(s) automatically if userfile didn't exist yet (matches modern fork).
        if (self.users.count() == 0 and self.cfg.bot.owner.len > 0) {
            var it = std.mem.tokenizeAny(u8, self.cfg.bot.owner, ", ");
            while (it.next()) |h| {
                const owner_flags = core.flags.USER_OWNER | core.flags.USER_MASTER | core.flags.USER_OP | core.flags.USER_BOTMAST | core.flags.USER_PARTY | core.flags.USER_JANITOR;
                _ = self.users.addUser(h, null, owner_flags) catch continue;
            }
        }

        for (self.cfg.channels_list.items) |cname| {
            _ = try self.chans.addChannel(cname);
        }
        for (self.cfg.chansets.items) |cs| {
            const ch = try self.chans.addChannel(cs.channel);
            if (cs.options.len > 0) {
                var toks = try store.channels.splitTclTokens(self.allocator, cs.options);
                defer {
                    for (toks.items) |t| self.allocator.free(t);
                    toks.deinit(self.allocator);
                }
                var slices: std.ArrayList([]const u8) = .empty;
                defer slices.deinit(self.allocator);
                for (toks.items) |t| try slices.append(self.allocator, t);
                try ch.applyTokens(slices.items);
            }
            if (cs.ircx_ownerkey.len > 0) {
                const kdup = try ch.allocator.dupe(u8, cs.ircx_ownerkey);
                ch.allocator.free(ch.ircx_ownerkey);
                ch.ircx_ownerkey = kdup;
            }
            ch.ircx_create = cs.ircx_create;
            if (cs.ircx_modes.len > 0) {
                const mdup = try ch.allocator.dupe(u8, cs.ircx_modes);
                ch.allocator.free(ch.ircx_create_modes);
                ch.ircx_create_modes = mdup;
            }
        }
        self.mod_mgr.hooks.callHook(.read_userfile);
    }

    pub fn saveState(self: *ZigdropRuntime) !void {
        if (self.cfg.logging.quiet_save == 0) {
            self.logger.putLog(core.flags.LOG_MISC, "*", "Writing user file...", .{});
        }
        if (self.cfg.paths.store_backend == .wal_kv and self.cfg.paths.wal_path.len > 0) {
            var wal = try store.backend.WalKvStore.open(self.allocator, self.cfg.paths.wal_path);
            defer wal.deinit();
            try wal.saveUsers(&self.users, &self.chans, self.bot.effectiveBotnetNick());
            try wal.saveChannels(&self.chans, self.bot.effectiveBotnetNick());
        } else {
            if (self.cfg.paths.userfile.len > 0) {
                var ffs = try store.backend.FlatFileStore.init(
                    self.allocator,
                    self.cfg.paths.userfile,
                    self.cfg.paths.chanfile,
                );
                defer ffs.deinit();
                ffs.file_mode = self.cfg.paths.userfile_perm;
                try ffs.saveUsers(&self.users, &self.chans, self.bot.effectiveBotnetNick());
                if (self.cfg.paths.chanfile.len > 0) {
                    try ffs.saveChannels(&self.chans, self.bot.effectiveBotnetNick());
                }
            }
        }
        self.mod_mgr.hooks.callHook(.userfile);
    }

    /// Serialize flat-file state on the main thread and offload atomic disk write + fsync + rename
    /// to `WorkerPool` so periodic hourly saves do not stall the reactor.
    pub fn saveStateAsync(self: *ZigdropRuntime) !void {
        if (self.cfg.paths.store_backend == .wal_kv and self.cfg.paths.wal_path.len > 0) {
            return self.saveState();
        }
        if (self.cfg.logging.quiet_save == 0) {
            self.logger.putLog(core.flags.LOG_MISC, "*", "Writing user file...", .{});
        }
        const botnick = self.bot.effectiveBotnetNick();
        if (self.cfg.paths.userfile.len > 0) {
            const ublob = try self.users.writeUserfileV4(self.allocator, &self.chans, botnick);
            defer self.allocator.free(ublob);
            try self.worker_pool.submitAtomicWrite(self.cfg.paths.userfile, ublob, self.cfg.paths.userfile_perm);
            self.users.clearAllDirtyFlags();
        }
        if (self.cfg.paths.chanfile.len > 0) {
            const cblob = try self.chans.writeChanfile(self.allocator, botnick);
            defer self.allocator.free(cblob);
            try self.worker_pool.submitAtomicWrite(self.cfg.paths.chanfile, cblob, self.cfg.paths.userfile_perm);
        }
        self.mod_mgr.hooks.callHook(.userfile);
    }

    fn loadScriptFile(self: *ZigdropRuntime, path: []const u8) !void {
        if (comptime build_options.enable_python) {
            if (std.mem.endsWith(u8, path, ".py")) {
                if (self.py_engine) |pe| {
                    try pe.sourceFile(path);
                    return;
                }
            }
        }
        for (self.cfg.tcl.legacy_scripts.items) |lpath| {
            if (std.mem.eql(u8, lpath, path)) {
                const out = try self.tcl_engine.sourceFileWithCompat(path, .tcl8);
                self.allocator.free(out);
                return;
            }
        }
        const out = try self.tcl_engine.sourceFile(path);
        self.allocator.free(out);
    }

    fn openConfiguredListeners(self: *ZigdropRuntime) void {
        for (self.cfg.network.listen.items) |lp| {
            const ip = if (lp.ip.len > 0)
                (core.cidr.IpAddr.parse(lp.ip) orelse core.cidr.IpAddr.parse("0.0.0.0").?)
            else
                core.cidr.IpAddr.parse("0.0.0.0").?;

            if (lp.mode == .webui) {
                continue;
            } else if (lp.mode == .bots) {
                _ = self.botnet_eng.listenBots(ip, lp.port) catch {};
            } else {
                const dm_mode: dcc.dcc.ListenMode = switch (lp.mode) {
                    .all => .all,
                    .users => .users,
                    .bots, .webui => .bots,
                };
                _ = self.dcc_mgr.addListener(ip, lp.port, lp.tls, dm_mode, &self.reactor) catch {};
            }
        }

        if (self.cfg.webui.enabled) {
            const wip = core.cidr.IpAddr.parse(self.cfg.webui.listen) orelse core.cidr.IpAddr.parse("127.0.0.1").?;
            self.webui_srv.use_tls = self.cfg.webui.tls;
            _ = self.webui_srv.listen(wip, self.cfg.webui.port) catch {};
        }
    }

    fn timerFireCb(ctx: ?*anyopaque, _: core.timers.TimerKind, _: []const u8, command: []const u8) void {
        const self: *ZigdropRuntime = @ptrCast(@alignCast(ctx.?));
        const out = self.tcl_engine.eval(command) catch return;
        self.allocator.free(out);
    }

    /// Perform one non-blocking reactor + worker completion + timers + subsystems cycle.
    pub fn tick(self: *ZigdropRuntime, now_ms: i64) !void {
        return self.tickWithTimeout(now_ms, 1);
    }

    pub fn tickWithTimeout(self: *ZigdropRuntime, now_ms: i64, poll_timeout_ms: i32) !void {
        self.mod_mgr.hooks.callHook(.pre_select);
        var evs_buf: [64]net.reactor.Event = undefined;
        const evs = self.reactor.poll(&evs_buf, poll_timeout_ms) catch &[_]net.reactor.Event{};
        _ = self.worker_pool.drainCompletions();
        self.mod_mgr.hooks.callHook(.post_select);
        if (evs.len == 0) self.mod_mgr.hooks.callHook(.idle);
        var irc_writable = false;
        for (evs) |ev| {
            if (ev.fd == self.irc_client.fd and ev.writable) irc_writable = true;
        }

        // Handle IRC connection / reconnect cycle if enabled.
        const reconnect_at = @max(self.irc_reconnect_at_ms, self.irc_client.reconnect_after_ms);
        if (self.opts.enable_irc_autoconnect and self.irc_client.conn_state == .disconnected and self.irc_client.servers.items.len > 0) {
            if (now_ms >= reconnect_at) {
                self.irc_client.connectNextServer(&self.reactor) catch {
                    self.irc_reconnect_at_ms = now_ms + @as(i64, @max(self.cfg.irc.server_cycle_wait, 5)) * 1000;
                };
            }
        }

        if (self.irc_client.fd >= 0) {
            self.irc_client.step(now_ms, irc_writable) catch {
                const fallback = now_ms + @as(i64, @max(self.cfg.irc.server_cycle_wait, 5)) * 1000;
                self.irc_reconnect_at_ms = @max(fallback, self.irc_client.reconnect_after_ms);
            };
        }

        try self.dcc_mgr.step(&self.reactor, now_ms);
        try self.botnet_eng.step(now_ms);
        try self.webui_srv.step();

        _ = try self.timers.fireDue(now_ms, self, timerFireCb);
        _ = self.tcl_engine.interp.stepEvents(now_ms) catch 0;

        // Keep Tcl `botnick` and `server` globals live.
        if (!std.mem.eql(u8, self.tcl_engine.interp.getVar("botnick") orelse "", self.bot.botnick)) {
            self.tcl_engine.interp.setGlobalVar("botnick", self.bot.botnick) catch {};
        }
        if (!std.mem.eql(u8, self.tcl_engine.interp.getVar("server") orelse "", self.bot.server_addr)) {
            self.tcl_engine.interp.setGlobalVar("server", self.bot.server_addr) catch {};
        }

        const now_s = @divTrunc(now_ms, 1000);
        if (now_s > self.last_second_s) {
            self.last_second_s = now_s;
            self.mod_mgr.hooks.callHook(.secondly);
        }
        if ((now_s - self.last_minute_s) >= 60) {
            self.last_minute_s = now_s;
            self.mod_mgr.hooks.callHook(.minutely);
            const dt = core.misc.splitUtcEpoch(now_s);
            var min_b: [4]u8 = undefined;
            var hour_b: [4]u8 = undefined;
            var day_b: [4]u8 = undefined;
            var mon0_b: [4]u8 = undefined;
            var mon1_b: [4]u8 = undefined;
            var year_b: [8]u8 = undefined;
            var wd_b: [4]u8 = undefined;
            const min_s = std.fmt.bufPrint(&min_b, "{d:0>2}", .{dt.min}) catch "00";
            const hour_s = std.fmt.bufPrint(&hour_b, "{d:0>2}", .{dt.hour}) catch "00";
            const day_s = std.fmt.bufPrint(&day_b, "{d:0>2}", .{dt.day}) catch "01";
            const mon0_s = std.fmt.bufPrint(&mon0_b, "{d:0>2}", .{@as(u8, dt.month - 1)}) catch "00";
            const mon1_s = std.fmt.bufPrint(&mon1_b, "{d}", .{dt.month}) catch "1";
            const year_s = std.fmt.bufPrint(&year_b, "{d:0>4}", .{@as(u32, @intCast(dt.year))}) catch "1970";
            const wd_s = std.fmt.bufPrint(&wd_b, "{d}", .{dt.weekday}) catch "0";

            var time_match_buf: [32]u8 = undefined;
            const time_match = std.fmt.bufPrint(&time_match_buf, "{s} {s} {s} {s} {s}", .{ min_s, hour_s, day_s, mon0_s, year_s }) catch "*";
            const empty_fr = core.flags.FlagRecord{};
            _ = self.binds.trigger("time", time_match, &empty_fr, .{}, &.{ min_s, hour_s, day_s, mon0_s, year_s });

            var min_u_b: [4]u8 = undefined;
            var hour_u_b: [4]u8 = undefined;
            var day_u_b: [4]u8 = undefined;
            const min_u = std.fmt.bufPrint(&min_u_b, "{d}", .{dt.min}) catch "0";
            const hour_u = std.fmt.bufPrint(&hour_u_b, "{d}", .{dt.hour}) catch "0";
            const day_u = std.fmt.bufPrint(&day_u_b, "{d}", .{dt.day}) catch "1";
            var cron_match_buf: [32]u8 = undefined;
            const cron_match = std.fmt.bufPrint(&cron_match_buf, "{s} {s} {s} {s} {s}", .{ min_u, hour_u, day_u, mon1_s, wd_s }) catch "*";
            _ = self.binds.trigger("cron", cron_match, &empty_fr, .{}, &.{ min_u, hour_u, day_u, mon1_s, wd_s });

            _ = self.users.ignores.expireNow(now_s);
            self.irc_client.tickMinute(now_s) catch {};
            self.irc_client.enforceIdleKick(now_s) catch {};
            if (self.cfg.irc.keep_nick and self.irc_client.conn_state == .online and !core.rfc1459.eql(self.bot.botnick, self.cfg.bot.nick)) {
                self.irc_client.sendFmt(.server, "NICK {s}", .{self.cfg.bot.nick}) catch {};
            }
            const local_s = now_s + self.logger.tz_offset_secs;
            const cur_day = @divFloor(local_s, 86400);
            const ldt = core.misc.splitUtcEpoch(local_s);
            const cur_hhmm: u32 = @as(u32, ldt.hour) * 100 + @as(u32, ldt.min);
            if (cur_day > self.last_log_rotate_day and cur_hhmm >= self.cfg.logging.switch_logfiles_at) {
                self.last_log_rotate_day = cur_day;
                self.logger.rotateLogs(now_s, self.cfg.logging.logfile_suffix, self.cfg.logging.keep_all_logs, self.cfg.logging.log_forever);
                _ = self.binds.trigger("evnt", "logfile", &empty_fr, .{}, &.{"logfile"});
            }
            self.logger.flushRepeats();
        }
        if ((now_s - self.last_5min_s) >= 300) {
            self.last_5min_s = now_s;
            self.mod_mgr.hooks.callHook(.five_minutely);
            for (self.chans.channels.items) |ch_rec| {
                if (!ch_rec.flags.statuslog) continue;
                if (self.irc_client.findChannel(ch_rec.dname)) |rt_ch| {
                    if (!rt_ch.joined) continue;
                    var op_cnt: usize = 0;
                    for (rt_ch.members.items) |m| {
                        if (m.op or m.owner) op_cnt += 1;
                    }
                    self.logger.putLog(core.flags.LOG_MISC, ch_rec.dname, "{s}: {d} members, {d} ops, mode {s}", .{
                        ch_rec.dname, rt_ch.members.items.len, op_cnt, rt_ch.mode_str,
                    });
                }
            }
        }
        if ((now_s - self.last_hour_s) >= 3600) {
            self.last_hour_s = now_s;
            self.mod_mgr.hooks.callHook(.hourly);
            if (self.cfg.behaviour.hourly_updates != 0) {
                self.saveStateAsync() catch {};
            }
        }
        if ((now_s - self.last_day_s) >= 86400) {
            self.last_day_s = now_s;
            self.mod_mgr.hooks.callHook(.daily);
            self.traffic.resetDaily();
            const empty_fr = core.flags.FlagRecord{};
            _ = self.binds.trigger("evnt", "logfile", &empty_fr, .{}, &.{"logfile"});
        }

        if (self.bot.rehash_requested) {
            self.performRehash();
        }
        if (self.bot.restart_requested) {
            self.performRestart();
        }
    }
};

// ---------------------------------------------------------------------------
// End-to-End Parity Test (`zig build test-e2e`)
// ---------------------------------------------------------------------------

test "E2E ZigdropRuntime boots from legacy .conf, runs IRC + DCC + WebUI + Tcl + Zig modules, saves state, and exits cleanly" {
    const a = std.testing.allocator;

    const e2e_userfile = ".zig-cache/e2e_test.user";
    const e2e_chanfile = ".zig-cache/e2e_test.chan";
    store.backend.deleteFileIfExists(a, e2e_userfile);
    store.backend.deleteFileIfExists(a, e2e_chanfile);
    defer store.backend.deleteFileIfExists(a, e2e_userfile);
    defer store.backend.deleteFileIfExists(a, e2e_chanfile);

    const conf_text =
        \\loadmodule channels
        \\loadmodule server
        \\loadmodule irc
        \\loadmodule ctcp
        \\loadmodule woobie
        \\loadmodule seen
        \\loadmodule notes
        \\set nick "E2EBot"
        \\set username "e2ebot"
        \\set realname "Zigdrop E2E"
        \\set owner "Admin"
        \\set userfile ".zig-cache/e2e_test.user"
        \\set chanfile ".zig-cache/e2e_test.chan"
        \\listen 127.0.0.1 0 all
        \\channel add #e2e
        \\bind pub - !e2e e2e_pub
        \\proc e2e_pub {nick uhost hand chan text} {
        \\  putserv "PRIVMSG $chan :e2e:$nick:$text"
        \\  return 1
        \\}
    ;

    var cfg = try config.config.loadConf(a, conf_text);
    a.free(cfg.webui.user);
    cfg.webui.user = try a.dupe(u8, "Admin");
    a.free(cfg.webui.password);
    cfg.webui.password = try a.dupe(u8, "e2epass");
    cfg.webui.enabled = true;
    cfg.webui.port = 0;

    // Bind WebUI listener on ephemeral port + runtime without autoconnecting IRC.
    const rt = try ZigdropRuntime.init(a, cfg, .{
        .create_userfile = true,
        .foreground = true,
        .enable_irc_autoconnect = false,
        .enable_listeners = true,
    });
    defer rt.deinit();

    // Set owner PBKDF2 password
    const owner = rt.users.getByHandle("Admin").?;
    try rt.users.setPassword(owner, "e2epass", .sha256, 128);

    // 1. Live loopback mock IRCd
    var irc_listener = try net.socket.ListenerSocket.bindAndListen(core.cidr.IpAddr.parse("127.0.0.1").?, 0, 8);
    defer irc_listener.deinit();
    try rt.irc_client.connectDirect(core.cidr.IpAddr.parse("127.0.0.1").?, "127.0.0.1", irc_listener.port, false, "", &rt.reactor);

    var irc_srv_fd: std.posix.fd_t = -1;
    for (0..50) |_| {
        if (try irc_listener.accept()) |acc| {
            irc_srv_fd = acc.fd;
            break;
        }
        net.socket.sleepMs(1);
    }
    try std.testing.expect(irc_srv_fd >= 0);
    defer net.socket.closeFd(irc_srv_fd);

    // 2. Live loopback DCC Telnet client
    const dcc_port = rt.dcc_mgr.entries.items[0].port;
    const dcc_fd = (try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, dcc_port, null)).fd;
    defer net.socket.closeFd(dcc_fd);

    // 3. Drive full E2E runtime loop: IRC 001 + !e2e + Telnet login + .woobie
    var irc_lb = net.socket.LineBuffer.init(a, 4096);
    defer irc_lb.deinit();
    var irc_buf: [2048]u8 = undefined;
    var dcc_accum: std.ArrayList(u8) = .empty;
    defer dcc_accum.deinit(a);
    var dcc_buf: [2048]u8 = undefined;

    var irc_stage: u8 = 0;
    var dcc_stage: u8 = 0;
    var got_irc_pub = false;

    for (0..120) |i| {
        const now_ms: i64 = 10_000 + @as(i64, @intCast(i)) * 50;
        try rt.tick(now_ms);

        // IRC mock server
        while (try net.socket.readNonBlocking(irc_srv_fd, &irc_buf)) |n| {
            if (n == 0) break;
            try irc_lb.push(irc_buf[0..n]);
        }
        while (try irc_lb.nextLine()) |line| {
            defer a.free(line);
            if (irc_stage == 0 and std.mem.eql(u8, line, "CAP LS 302")) {
                _ = try net.socket.writeNonBlocking(irc_srv_fd, ":e2e.irc CAP * LS :\r\n:e2e.irc 001 E2EBot :Welcome\r\n:e2e.irc 005 E2EBot WHOX :are supported\r\n");
                irc_stage = 1;
            } else if (irc_stage == 1 and std.mem.eql(u8, line, "JOIN #e2e")) {
                _ = try net.socket.writeNonBlocking(irc_srv_fd, ":Alice!a@h PRIVMSG #e2e :!e2e works\r\n");
                irc_stage = 2;
            } else if (irc_stage == 2 and std.mem.eql(u8, line, "PRIVMSG #e2e :e2e:Alice:works")) {
                got_irc_pub = true;
            }
        }

        // DCC Telnet client
        while (try net.socket.readNonBlocking(dcc_fd, &dcc_buf)) |n| {
            if (n == 0) break;
            try dcc_accum.appendSlice(a, dcc_buf[0..n]);
        }
        if (dcc_stage == 0 and std.mem.indexOf(u8, dcc_accum.items, "nickname.") != null) {
            _ = try net.socket.writeNonBlocking(dcc_fd, "Admin\r\n");
            dcc_stage = 1;
        } else if (dcc_stage == 1 and std.mem.indexOf(u8, dcc_accum.items, "password.") != null) {
            _ = try net.socket.writeNonBlocking(dcc_fd, "e2epass\r\n");
            dcc_stage = 2;
        } else if (dcc_stage == 2 and std.mem.indexOf(u8, dcc_accum.items, "joined the party line.") != null) {
            _ = try net.socket.writeNonBlocking(dcc_fd, ".woobie\r\n");
            dcc_stage = 3;
        }

        if (got_irc_pub and dcc_stage == 3 and std.mem.indexOf(u8, dcc_accum.items, "WOOBIE!") != null) {
            break;
        }
        net.socket.sleepMs(2);
    }

    try std.testing.expect(got_irc_pub);
    try std.testing.expect(std.mem.indexOf(u8, dcc_accum.items, "WOOBIE!") != null);

    // 4. WebUI GET /api/status loopback request
    const web_port = rt.webui_srv.listener.?.port;
    const wfd = (try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, web_port, null)).fd;
    defer net.socket.closeFd(wfd);
    // Basic Admin:e2epass -> QWRtaW46ZTJlcGFzcw==
    var b64_creds: [64]u8 = undefined;
    const creds_enc = std.base64.standard.Encoder.encode(&b64_creds, "Admin:e2epass");
    const http_req = try std.fmt.allocPrint(a, "GET /api/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {s}\r\n\r\n", .{creds_enc});
    defer a.free(http_req);
    _ = try net.socket.writeNonBlocking(wfd, http_req);
    for (0..15) |i| {
        try rt.tick(20_000 + @as(i64, @intCast(i)) * 10);
        net.socket.sleepMs(1);
    }
    var wresp: [1024]u8 = undefined;
    const wn = (try net.socket.readNonBlocking(wfd, &wresp)).?;
    try std.testing.expect(std.mem.indexOf(u8, wresp[0..wn], "\"botnick\":\"E2EBot\"") != null);

    // 5. Save userfile cleanly & verify on disk
    try rt.saveState();
    const saved = try store.backend.readFileAlloc(a, e2e_userfile, 65536);
    defer a.free(saved);
    try std.testing.expect(std.mem.startsWith(u8, saved, "#4v:"));
    try std.testing.expect(std.mem.indexOf(u8, saved, "Admin") != null);
}

test "runtime.ZigdropRuntime loads multiple real Tcl scripts + compiled legacy C .so modules together" {
    const a = std.testing.allocator;
    if (build_options.woobie_legacy_so.len == 0 or build_options.custom_compat_so.len == 0) return error.SkipZigTest;

    var cfg = try config.config.EggConfig.initDefault(a);
    a.free(cfg.paths.userfile);
    cfg.paths.userfile = try a.dupe(u8, ".zig-cache/multi_e2e.user");
    a.free(cfg.paths.chanfile);
    cfg.paths.chanfile = try a.dupe(u8, ".zig-cache/multi_e2e.chan");
    defer {
        std.Io.Dir.cwd().deleteFile(std.testing.io, ".zig-cache/multi_e2e.user") catch {};
        std.Io.Dir.cwd().deleteFile(std.testing.io, ".zig-cache/multi_e2e.chan") catch {};
    }
    try cfg.scripts.append(a, try a.dupe(u8, "../scripts/alltools.tcl"));
    try cfg.scripts.append(a, try a.dupe(u8, "../scripts/action.fix.tcl"));
    try cfg.scripts.append(a, try a.dupe(u8, "../scripts/eggheads/slowvoice.tcl"));
    try cfg.tcl_commands.append(a, try a.dupe(u8, "set e2e_multi_tcl_ok 1"));
    try cfg.modules.append(a, try a.dupe(u8, build_options.woobie_legacy_so));
    try cfg.modules.append(a, try a.dupe(u8, build_options.custom_compat_so));

    const rt = try ZigdropRuntime.init(a, cfg, .{
        .create_userfile = true,
        .foreground = false,
        .enable_irc_autoconnect = false,
        .enable_listeners = false,
    });
    defer rt.deinit();

    // Verify all multiple Tcl scripts + inline commands + both compiled legacy C .so modules loaded
    try std.testing.expect(rt.tcl_engine.interp.getVar("alltools_loaded") != null);
    try std.testing.expectEqualStrings("1", rt.tcl_engine.interp.getVar("e2e_multi_tcl_ok").?);
    try std.testing.expectEqualStrings("1", rt.tcl_engine.interp.getVar("cmod_eval_ran").?);
    try std.testing.expect(rt.mod_mgr.isLoaded("woobie"));
    try std.testing.expect(rt.mod_mgr.isLoaded("custom_compat_example"));

    // Run virtual DCC session exercising both `.woobie` and `.cmod`
    const sess = try rt.dcc_mgr.addVirtualSession("Admin", "localhost", 0);
    try rt.dcc_mgr.handleInputLine(sess, ".woobie", null);
    try rt.dcc_mgr.handleInputLine(sess, ".cmod multi", null);
    try std.testing.expect(std.mem.indexOf(u8, sess.out_capture.items, "WOOBIE!") != null);
    try std.testing.expect(std.mem.indexOf(u8, sess.out_capture.items, "CMOD_OK nick=Admin tag=zigdrop_sdk_v1 greeting=hello-from-c counter=42 par=multi") != null);
}

test "ZigdropRuntime time/cron binds, log->WebUI/DCC delivery, unified notes, rehash, and .tcl/.die hooks" {
    const a = std.testing.allocator;
    const ufile = ".zig-cache/parity_e2e.user";
    const cfile = ".zig-cache/parity_e2e.chan";
    store.backend.deleteFileIfExists(a, ufile);
    store.backend.deleteFileIfExists(a, cfile);
    defer store.backend.deleteFileIfExists(a, ufile);
    defer store.backend.deleteFileIfExists(a, cfile);

    const conf_text =
        \\loadmodule channels
        \\loadmodule irc
        \\loadmodule notes
        \\set nick "ParityBot"
        \\set owner "Admin"
        \\set userfile ".zig-cache/parity_e2e.user"
        \\set chanfile ".zig-cache/parity_e2e.chan"
        \\channel add #parity
        \\bind time - "* * * * *" on_time
        \\bind cron - "* * * * *" on_cron
        \\bind log - "*" on_log
        \\set got_time 0
        \\set got_cron 0
        \\set got_log 0
        \\proc on_time {m h d mo y} { global got_time; set got_time "$m:$h:$mo:$y" }
        \\proc on_cron {m h d mo wd} { global got_cron; set got_cron "$m:$h:$mo:$wd" }
        \\proc on_log {lvl ch txt} { global got_log; set got_log "$lvl:$ch" }
    ;
    const cfg = try config.config.loadConf(a, conf_text);
    const rt = try ZigdropRuntime.init(a, cfg, .{
        .create_userfile = true,
        .foreground = false,
        .enable_irc_autoconnect = false,
        .enable_listeners = false,
    });
    defer rt.deinit();

    // Advance clock >= 60s to trigger minutely time + cron binds cleanly
    rt.last_minute_s = 1_700_000_000;
    try rt.tick(1_700_000_065 * 1000);
    const tval = rt.tcl_engine.interp.getVar("got_time").?;
    const cval = rt.tcl_engine.interp.getVar("got_cron").?;
    try std.testing.expect(!std.mem.eql(u8, tval, "0"));
    try std.testing.expect(!std.mem.eql(u8, cval, "0"));

    // Virtual DCC session receives console logs, executes .tcl safely (irc_ctx isolated from hooks.ctx!), unified notes, and .die
    const sess = try rt.dcc_mgr.addVirtualSession("Admin", "localhost", 0);
    sess.console = core.flags.LOG_MISC;
    rt.logger.putLogRaw(core.flags.LOG_MISC, "*", "parity log check");
    try std.testing.expect(std.mem.indexOf(u8, sess.out_capture.items, "parity log check") != null);
    try std.testing.expect(rt.webui_srv.logs.items.len >= 1);
    try std.testing.expect(!std.mem.eql(u8, rt.tcl_engine.interp.getVar("got_log").?, "0"));

    // Unified notes: Tcl storenote -> DCC .notes read
    a.free(try rt.tcl_engine.eval("storenote Alice Admin {hello parity}"));
    try rt.dcc_mgr.handleInputLine(sess, ".notes read", null);
    try std.testing.expect(std.mem.indexOf(u8, sess.out_capture.items, "From Alice: hello parity") != null);

    // .tcl & .rehash & .die
    try rt.dcc_mgr.handleInputLine(sess, ".tcl expr 6 * 7", null);
    try std.testing.expect(std.mem.indexOf(u8, sess.out_capture.items, "Tcl: 42") != null);
    try rt.dcc_mgr.handleInputLine(sess, ".die test-done", null);
    try std.testing.expectEqualStrings("test-done", rt.bot.die_reason.?);
}

test "ZigdropRuntime lifecycle hooks (loaded/five_minutely/die/userfile/read_userfile/pre_select/post_select/idle), +statuslog, and max_logs" {
    const a = std.testing.allocator;
    const ufile = ".zig-cache/runtime_hooks_test.user";
    const cfile = ".zig-cache/runtime_hooks_test.chan";
    const l1 = ".zig-cache/rt_max1.log";
    const l2 = ".zig-cache/rt_max2.log";
    const l3 = ".zig-cache/rt_max3.log";
    for ([_][]const u8{ ufile, cfile, l1, l2, l3 }) |p| store.backend.deleteFileIfExists(a, p);
    defer for ([_][]const u8{ ufile, cfile, l1, l2, l3 }) |p| store.backend.deleteFileIfExists(a, p);

    const conf_text =
        \\loadmodule channels
        \\loadmodule irc
        \\set nick "HookBot"
        \\set owner "Admin"
        \\set max-logs 2
        \\set userfile ".zig-cache/runtime_hooks_test.user"
        \\set chanfile ".zig-cache/runtime_hooks_test.chan"
        \\channel add #status { +statuslog }
        \\bind evnt - loaded on_loaded
        \\set saw_loaded 0
        \\proc on_loaded {type} { global saw_loaded; set saw_loaded $type }
    ;
    const cfg = try config.config.loadConf(a, conf_text);
    const rt = try ZigdropRuntime.init(a, cfg, .{
        .create_userfile = true,
        .foreground = false,
        .enable_irc_autoconnect = false,
        .enable_listeners = false,
    });
    defer rt.deinit();

    // 1. evnt "loaded" fired during init()
    try std.testing.expectEqualStrings("loaded", rt.tcl_engine.interp.getVar("saw_loaded").?);

    // 2. max_logs=2 enforced on Logger (ignores additional logfiles once len == max_logs)
    try std.testing.expectEqual(@as(u32, 2), rt.logger.max_logs);
    const base_logs = rt.logger.logs.items.len;
    try rt.logger.addLogFile(core.flags.LOG_MISC, "*", l1, 0);
    try rt.logger.addLogFile(core.flags.LOG_MISC, "*", l2, 0);
    try rt.logger.addLogFile(core.flags.LOG_MISC, "*", l3, 0);
    try std.testing.expect(rt.logger.logs.items.len <= @max(@as(usize, 2), base_logs));

    // 3. Register lifecycle hooks and drive tick() + saveState() + hookDie()
    const HookCounters = struct {
        var pre_sel: usize = 0;
        var post_sel: usize = 0;
        var idle: usize = 0;
        var five_min: usize = 0;
        var userfile: usize = 0;
        var read_userfile: usize = 0;
        var die_cnt: usize = 0;
        fn onPreSel(_: ?*anyopaque) void { pre_sel += 1; }
        fn onPostSel(_: ?*anyopaque) void { post_sel += 1; }
        fn onIdle(_: ?*anyopaque) void { idle += 1; }
        fn on5Min(_: ?*anyopaque) void { five_min += 1; }
        fn onUf(_: ?*anyopaque) void { userfile += 1; }
        fn onReadUf(_: ?*anyopaque) void { read_userfile += 1; }
        fn onDie(_: ?*anyopaque) void { die_cnt += 1; }
    };
    HookCounters.pre_sel = 0;
    HookCounters.post_sel = 0;
    HookCounters.idle = 0;
    HookCounters.five_min = 0;
    HookCounters.userfile = 0;
    HookCounters.read_userfile = 0;
    HookCounters.die_cnt = 0;

    try rt.mod_mgr.hooks.addHook(.pre_select, HookCounters.onPreSel, null);
    try rt.mod_mgr.hooks.addHook(.post_select, HookCounters.onPostSel, null);
    try rt.mod_mgr.hooks.addHook(.idle, HookCounters.onIdle, null);
    try rt.mod_mgr.hooks.addHook(.five_minutely, HookCounters.on5Min, null);
    try rt.mod_mgr.hooks.addHook(.userfile, HookCounters.onUf, null);
    try rt.mod_mgr.hooks.addHook(.read_userfile, HookCounters.onReadUf, null);
    try rt.mod_mgr.hooks.addHook(.die, HookCounters.onDie, null);

    // Join #status so +statuslog logs status on 5-minute tick
    try rt.irc_client.handleLine(":HookBot!~h@bot JOIN #status", 1_700_000_000 * 1000);
    const sess = try rt.dcc_mgr.addVirtualSession("Admin", "localhost", 0);
    sess.console = core.flags.LOG_MISC;
    sess.out_capture.clearRetainingCapacity();

    rt.last_5min_s = 1_700_000_000;
    try rt.tick(1_700_000_310 * 1000);
    try std.testing.expect(HookCounters.pre_sel >= 1);
    try std.testing.expect(HookCounters.post_sel >= 1);
    try std.testing.expect(HookCounters.idle >= 1);
    try std.testing.expect(HookCounters.five_min >= 1);
    try std.testing.expect(std.mem.indexOf(u8, sess.out_capture.items, "#status: 1 members") != null);

    try rt.saveState();
    try std.testing.expect(HookCounters.userfile >= 1);
    try rt.loadPersistentState();
    try std.testing.expect(HookCounters.read_userfile >= 1);

    rt.bot.hooks.die_fn.?(rt.bot.hooks.ctx, "test-die");
    try std.testing.expect(HookCounters.die_cnt >= 1);
}

test "ZigdropRuntime TlsContext ciphers/dhparam config wiring and WebUI HOOK_WEBUI_FRAME/HOOK_WEBUI_UNFRAME" {
    const a = std.testing.allocator;
    const ufile = ".zig-cache/runtime_ssl_ws_test.user";
    const cfile = ".zig-cache/runtime_ssl_ws_test.chan";
    for ([_][]const u8{ ufile, cfile }) |p| store.backend.deleteFileIfExists(a, p);
    defer for ([_][]const u8{ ufile, cfile }) |p| store.backend.deleteFileIfExists(a, p);

    const conf_text =
        \\set nick "TlsWsBot"
        \\set owner "Admin"
        \\set ssl-ciphers "ECDHE-ECDSA-AES256-GCM-SHA384"
        \\set ssl-dhparam "/etc/ssl/dh2048.pem"
        \\set userfile ".zig-cache/runtime_ssl_ws_test.user"
        \\set chanfile ".zig-cache/runtime_ssl_ws_test.chan"
    ;
    const cfg = try config.config.loadConf(a, conf_text);
    const rt = try ZigdropRuntime.init(a, cfg, .{
        .create_userfile = true,
        .foreground = false,
        .enable_irc_autoconnect = false,
        .enable_listeners = false,
    });
    defer rt.deinit();

    // 1. TlsContext received ciphers & dhparam
    try std.testing.expectEqualStrings("ECDHE-ECDSA-AES256-GCM-SHA384", rt.tls_ctx.ciphers);
    try std.testing.expectEqualStrings("/etc/ssl/dh2048.pem", rt.tls_ctx.dhparam);

    // 2. HOOK_WEBUI_FRAME (119) + HOOK_WEBUI_UNFRAME (120) fire over live loopback WebSocket
    const WsProbe = struct {
        var frame_hits: usize = 0;
        var unframe_hits: usize = 0;
        fn onModHook(_: ?*anyopaque, hook_id: u8) void {
            if (hook_id == 119) frame_hits += 1;
            if (hook_id == 120) unframe_hits += 1;
        }
    };
    WsProbe.frame_hits = 0;
    WsProbe.unframe_hits = 0;
    rt.bot.hooks.mod_hook_fn = WsProbe.onModHook;

    const ws_tok = "wstok";
    try rt.webui_srv.tokens.put(a, try a.dupe(u8, ws_tok), try a.dupe(u8, "Admin"));
    const ws_port = try rt.webui_srv.listen(core.cidr.IpAddr.parse("127.0.0.1").?, 0);
    const wconn = try net.socket.connectNonBlocking(core.cidr.IpAddr.parse("127.0.0.1").?, ws_port, null);
    defer net.socket.closeFd(wconn.fd);
    net.socket.sleepMs(5);
    const hs_req = try std.fmt.allocPrint(
        a,
        "GET /ws?token={s} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        .{ws_tok},
    );
    defer a.free(hs_req);
    _ = try net.socket.writeNonBlocking(wconn.fd, hs_req);
    var rbuf: [1024]u8 = undefined;
    for (0..20) |_| {
        try rt.webui_srv.step();
        if (try net.socket.readNonBlocking(wconn.fd, &rbuf)) |n| {
            if (n > 0) break;
        }
        net.socket.sleepMs(3);
    }

    // Send unmasked WS text frame: {"type":"ping"} (len=15 -> 0x81 0x0f payload)
    const ws_ping = "\x81\x0f{\"type\":\"ping\"}";
    _ = try net.socket.writeNonBlocking(wconn.fd, ws_ping);
    for (0..20) |_| {
        try rt.webui_srv.step();
        if (WsProbe.unframe_hits >= 1 and WsProbe.frame_hits >= 1) break;
        net.socket.sleepMs(3);
    }
    try std.testing.expect(WsProbe.unframe_hits >= 1);
    try std.testing.expect(WsProbe.frame_hits >= 1);

    // 3. webui.tls propagates to webui_srv.use_tls in startListeners and reconnect_after_ms defers reconnect
    rt.cfg.webui.enabled = true;
    rt.cfg.webui.tls = true;
    rt.cfg.webui.port = 0;
    rt.openConfiguredListeners();
    try std.testing.expect(rt.webui_srv.use_tls);

    try rt.irc_client.servers.append(a, .{
        .host = try a.dupe(u8, "127.0.0.1"),
        .port = 1,
        .use_tls = false,
        .password = try a.dupe(u8, ""),
    });
    rt.opts.enable_irc_autoconnect = true;
    rt.irc_reconnect_at_ms = 0;
    rt.irc_client.reconnect_after_ms = 1_800_000_000_000;
    try rt.tick(1_700_001_000 * 1000);
    try std.testing.expectEqual(@import("irc/client.zig").ConnState.disconnected, rt.irc_client.conn_state);
}
