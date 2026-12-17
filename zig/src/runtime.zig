// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Unified Zigdrop Daemon Runtime Coordinator (`ZigdropRuntime`).
//! Wires every subsystem (Config, Storage, Core, Reactor, ArmorTLS, Pure-Zig Tcl 8.6,
//! Optional CPython 3.14, IRC/IRCv3/IRCX/SASL/Twitch, DCC/Partyline/Telnet,
//! Botnet/Share, WebUI, and all 23 Pure-Zig Modules + C-ABI Compat Layer)
//! into a single reactor-driven bot lifecycle.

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
    last_hour_s: i64 = 0,
    last_day_s: i64 = 0,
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

        self.tcl_engine = try script.tcl_egg.TclEngine.init(allocator, &self.bot);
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
        self.tls_ctx.protocols = self.cfg.ssl.protocols;
        self.tls_ctx.verify_mode = if (self.cfg.ssl.verify_server != 0) .verify_peer else .none;

        self.irc_client = try irc.client.IrcClient.init(allocator, &self.bot, .{
            .tls_ctx = &self.tls_ctx,
            .msg_rate_override_s = self.cfg.irc.msg_rate,
        });
        self.dcc_mgr = dcc.dcc.DccManager.init(allocator, &self.bot, &self.tls_ctx);
        self.botnet_eng = botnet.protocol.BotnetEngine.init(allocator, &self.bot, &self.tls_ctx);
        self.webui_srv = webui.webui.WebUiServer.init(allocator, &self.bot, &self.tls_ctx);
        self.webui_srv.irc_client = &self.irc_client;
        self.webui_srv.botnet_engine = &self.botnet_eng;
        self.mod_mgr = mod.registry.ModuleManager.init(allocator, &self.bot, &self.dcc_mgr);

        // Wire BotState runtime hooks cleanly.
        self.bot.hooks.ctx = self;
        self.bot.hooks.eval_script_fn = hookEvalTcl;
        self.bot.hooks.die_fn = hookDie;
        self.bot.hooks.restart_fn = hookRestart;
        self.bot.hooks.rehash_fn = hookRehash;
        self.irc_client.installJumpHook();
        self.dcc_mgr.installDccHook();
        self.mod_mgr.installModuleHooks();

        // Load persistent state (userfile + chanfile).
        try self.loadPersistentState();

        // Register and load configured modules.
        try mod.registerAllBuiltins(&self.mod_mgr);
        for (self.cfg.modules.items) |mname| {
            self.mod_mgr.loadModule(mname) catch {};
        }

        // Evaluate configured Tcl/Python scripts and inline `.conf` Tcl snippets.
        for (self.cfg.scripts.items) |spath| {
            self.loadScriptFile(spath) catch {};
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
        self.last_hour_s = now_s;
        self.last_day_s = now_s;
        return self;
    }

    pub fn deinit(self: *ZigdropRuntime) void {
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
    }

    pub fn saveState(self: *ZigdropRuntime) !void {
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
        const src = try store.backend.readFileAlloc(self.allocator, path, 4 * 1024 * 1024);
        defer self.allocator.free(src);
        const out = try self.tcl_engine.eval(src);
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
            _ = self.webui_srv.listen(wip, self.cfg.webui.port) catch {};
        }
    }

    fn timerFireCb(ctx: ?*anyopaque, _: core.timers.TimerKind, _: []const u8, command: []const u8) void {
        const self: *ZigdropRuntime = @ptrCast(@alignCast(ctx.?));
        const out = self.tcl_engine.eval(command) catch return;
        self.allocator.free(out);
    }

    /// Perform one non-blocking reactor + timers + subsystems cycle.
    pub fn tick(self: *ZigdropRuntime, now_ms: i64) !void {
        var evs_buf: [64]net.reactor.Event = undefined;
        const evs = self.reactor.poll(&evs_buf, 1) catch &[_]net.reactor.Event{};
        var irc_writable = false;
        for (evs) |ev| {
            if (ev.fd == self.irc_client.fd and ev.writable) irc_writable = true;
        }

        // Handle IRC connection / reconnect cycle if enabled.
        if (self.opts.enable_irc_autoconnect and self.irc_client.conn_state == .disconnected and self.irc_client.servers.items.len > 0) {
            if (now_ms >= self.irc_reconnect_at_ms) {
                self.irc_client.connectNextServer(&self.reactor) catch {
                    self.irc_reconnect_at_ms = now_ms + @as(i64, @max(self.cfg.irc.server_cycle_wait, 5)) * 1000;
                };
            }
        }

        if (self.irc_client.fd >= 0) {
            self.irc_client.step(now_ms, irc_writable) catch {
                self.irc_reconnect_at_ms = now_ms + @as(i64, @max(self.cfg.irc.server_cycle_wait, 5)) * 1000;
            };
        }

        try self.dcc_mgr.step(&self.reactor, now_ms);
        try self.botnet_eng.step(now_ms);
        try self.webui_srv.step();

        _ = try self.timers.fireDue(now_ms, self, timerFireCb);

        const now_s = @divTrunc(now_ms, 1000);
        if (now_s > self.last_second_s) {
            self.last_second_s = now_s;
            self.mod_mgr.hooks.callHook(.secondly);
        }
        if ((now_s - self.last_minute_s) >= 60) {
            self.last_minute_s = now_s;
            self.mod_mgr.hooks.callHook(.minutely);
            const empty_fr = core.flags.FlagRecord{};
            _ = self.binds.trigger("time", "*", &empty_fr, .{}, &.{"min"});
        }
        if ((now_s - self.last_hour_s) >= 3600) {
            self.last_hour_s = now_s;
            self.mod_mgr.hooks.callHook(.hourly);
        }
        if ((now_s - self.last_day_s) >= 86400) {
            self.last_day_s = now_s;
            self.mod_mgr.hooks.callHook(.daily);
            self.traffic.resetDaily();
        }

        if (self.bot.rehash_requested) {
            self.bot.rehash_requested = false;
            self.mod_mgr.hooks.callHook(.pre_rehash);
            self.mod_mgr.hooks.callHook(.rehash);
            const empty_fr = core.flags.FlagRecord{};
            _ = self.binds.trigger("evnt", "rehash", &empty_fr, .{}, &.{"rehash"});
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
