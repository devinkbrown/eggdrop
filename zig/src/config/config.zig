// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Unified Eggdrop configuration model (`EggConfig`):
//! - Parses `.toml` natively via `../proto/toml.zig`
//! - Loads legacy `.conf` directly (via `conf2toml` + direct parser)
//! - Auto-detects `.toml` vs `.conf` by filename extension or content
//! - Matches `eggdrop.toml`, `eggdrop-basic.toml`, and `src/configtoml.c` schema.

const std = @import("std");
const toml = @import("../proto/toml.zig");
const misc = @import("../core/misc.zig");
const tls_stream = @import("../net/tls_stream.zig");
const channels = @import("../store/channels.zig");
const backend = @import("../store/backend.zig");
const conf2toml = @import("conf2toml.zig");

pub const ServerEntry = struct {
    host: []u8,
    port: u16 = 6667,
    tls: bool = false,
    password: []u8,

    pub fn deinit(self: *ServerEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.host);
        std.crypto.secureZero(u8, self.password);
        allocator.free(self.password);
        self.* = undefined;
    }
};

pub const ListenPort = struct {
    ip: []u8,
    port: u16,
    tls: bool = false,
    mode: enum { all, users, bots, webui } = .all,
    mask: []u8,

    pub fn deinit(self: *ListenPort, allocator: std.mem.Allocator) void {
        allocator.free(self.ip);
        allocator.free(self.mask);
        self.* = undefined;
    }
};

pub const ChansetEntry = struct {
    channel: []u8,
    options: []u8,
    ircx_ownerkey: []u8,
    ircx_create: bool = false,
    ircx_modes: []u8,

    pub fn deinit(self: *ChansetEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.channel);
        allocator.free(self.options);
        allocator.free(self.ircx_ownerkey);
        allocator.free(self.ircx_modes);
        self.* = undefined;
    }
};

pub const BotConfig = struct {
    nick: []u8,
    altnick: []u8,
    realname: []u8,
    username: []u8,
    admin: []u8,
    network: []u8,
    owner: []u8,
    botnet_nick: []u8,
    pidfile: []u8,
    timezone: []u8,
    offset: []u8,
    default_flags: []u8,
    whois_fields: []u8,
    notify_newusers: []u8,
};

pub const PathsConfig = struct {
    userfile: []u8,
    chanfile: []u8,
    notefile: []u8,
    help_path: []u8,
    text_path: []u8,
    motd: []u8,
    telnet_banner: []u8,
    mod_path: []u8,
    userfile_perm: u16 = 0o600,
    store_backend: backend.BackendKind = .flat_file,
    wal_path: []u8,
};

pub const LoggingConfig = struct {
    max_logs: u32 = 5,
    max_logsize: u64 = 0,
    raw_log: bool = false,
    log_time: bool = true,
    timestamp_format: []u8,
    keep_all_logs: bool = false,
    logfile_suffix: []u8,
    switch_logfiles_at: u32 = 300,
    quiet_save: u8 = 0,
    log_forever: bool = false,
    entries: std.ArrayList([]u8) = .empty,
};

pub const NetworkConfig = struct {
    vhost4: []u8,
    vhost6: []u8,
    nat_ip: []u8,
    firewall: []u8,
    prefer_ipv6: bool = false,
    default_port: u16 = 6667,
    connect_timeout: u32 = 15,
    resolve_timeout: u32 = 15,
    reserved_portrange: []u8,
    dns_dot_server: []u8,
    dns_dot_port: u16 = 853,
    dns_dot_servername: []u8,
    listen: std.ArrayList(ListenPort) = .empty,
};

pub const SslConfig = struct {
    privatekey: []u8,
    certificate: []u8,
    capath: []u8,
    cafile: []u8,
    ciphers: []u8,
    dhparam: []u8,
    protocols: tls_stream.ProtocolVersion = .tls12_and_tls13,
    verify_depth: u8 = 9,
    cert_auth: u8 = 0,
    verify_server: u32 = 0,
    verify_dcc: u32 = 0,
    verify_bots: u32 = 0,
    verify_clients: u32 = 0,
};

pub const SecurityConfig = struct {
    must_be_owner: u8 = 1,
    stealth: bool = false,
    stealth_telnets: bool = false,
    stealth_prompt: []u8,
    require_p: bool = false,
    open_telnets: bool = false,
    protect_telnet: bool = true,
    dcc_sanitycheck: bool = true,
    dcc_flood_thr: u32 = 3,
    telnet_flood: []u8,
    paranoid_telnet_flood: bool = true,
    password_timeout: u32 = 180,
    cidr_support: bool = true,
    show_uname: bool = true,
};

pub const BehaviourConfig = struct {
    max_socks: u32 = 100,
    allow_dk_cmds: bool = true,
    dupwait_timeout: u32 = 5,
    check_stoned: u32 = 1,
    serverror_quit: bool = true,
    max_queue_msg: u32 = 300,
    trigger_on_ignore: bool = false,
    exclusive_binds: bool = false,
    double_mode: bool = true,
    double_server: bool = true,
    double_help: bool = true,
    optimize_kicks: u8 = 1,
    stack_limit: u32 = 4,
    hourly_updates: u8 = 0,
    ignore_time: u32 = 15,
    remote_boots: u8 = 2,
    share_unlinks: bool = true,
    wait_split: u32 = 600,
    wait_info: u32 = 180,
    ident_timeout: u32 = 5,
    worker_threads: u16 = 0,
    console_flags: []u8,
};

pub const IrcConfig = struct {
    net_type: []u8,
    nick_len: u8 = 9,
    ctcp_mode: u8 = 0,
    bounce_bans: bool = false,
    bounce_exempts: bool = false,
    bounce_invites: bool = false,
    bounce_modes: bool = false,
    use_exempts: bool = true,
    use_invites: bool = true,
    learn_users: bool = false,
    mode_buf_length: u32 = 200,
    opchars: []u8,
    no_chanrec_info: bool = false,
    prevent_mixing: bool = true,
    kick_method: u32 = 1,
    include_lk: bool = true,
    rfc_compliant: bool = true,
    check_mode_r: bool = false,
    msg_rate: u32 = 2,
    keep_nick: bool = true,
    server_cycle_wait: u32 = 60,
    server_timeout: u32 = 60,
    flood_msg: []u8,
    flood_ctcp: []u8,
};

pub const WebuiConfig = struct {
    enabled: bool = false,
    listen: []u8,
    port: u16 = 8080,
    tls: bool = false,
    user: []u8,
    password: []u8,
};

pub const CryptoConfig = struct {
    pbkdf2_method: []u8,
    pbkdf2_rounds: u32 = 16000,
    blowfish_use_mode: []u8,
    remove_pass: bool = true,
};

pub const TclConfig = struct {
    compat_mode: []u8,
    legacy_scripts: std.ArrayList([]u8) = .empty,
};

pub const EggConfig = struct {
    allocator: std.mem.Allocator,
    modules: std.ArrayList([]u8) = .empty,
    bot: BotConfig,
    servers: std.ArrayList(ServerEntry) = .empty,
    channels_list: std.ArrayList([]u8) = .empty,
    chansets: std.ArrayList(ChansetEntry) = .empty,
    paths: PathsConfig,
    logging: LoggingConfig,
    network: NetworkConfig,
    ssl: SslConfig,
    security: SecurityConfig,
    behaviour: BehaviourConfig,
    irc: IrcConfig,
    webui: WebuiConfig,
    crypto: CryptoConfig,
    tcl: TclConfig,
    scripts: std.ArrayList([]u8) = .empty,
    help_files: std.ArrayList([]u8) = .empty,
    tcl_commands: std.ArrayList([]u8) = .empty,
    extra_vars: std.StringHashMapUnmanaged([]u8) = .{},

    pub fn initDefault(allocator: std.mem.Allocator) !EggConfig {
        return .{
            .allocator = allocator,
            .bot = .{
                .nick = try allocator.dupe(u8, "Zigdrop"),
                .altnick = try allocator.dupe(u8, "Zigdr?p"),
                .realname = try allocator.dupe(u8, "Zigdrop IRC Bot"),
                .username = try allocator.dupe(u8, "zigdrop"),
                .admin = try allocator.dupe(u8, "Admin"),
                .network = try allocator.dupe(u8, "unknown"),
                .owner = try allocator.dupe(u8, ""),
                .botnet_nick = try allocator.dupe(u8, ""),
                .pidfile = try allocator.dupe(u8, ""),
                .timezone = try allocator.dupe(u8, "UTC"),
                .offset = try allocator.dupe(u8, "0"),
                .default_flags = try allocator.dupe(u8, "hp"),
                .whois_fields = try allocator.dupe(u8, "url birthday"),
                .notify_newusers = try allocator.dupe(u8, ""),
            },
            .paths = .{
                .userfile = try allocator.dupe(u8, "eggdrop.user"),
                .chanfile = try allocator.dupe(u8, "eggdrop.chan"),
                .notefile = try allocator.dupe(u8, "eggdrop.notes"),
                .help_path = try allocator.dupe(u8, "help/"),
                .text_path = try allocator.dupe(u8, "text/"),
                .motd = try allocator.dupe(u8, "text/motd"),
                .telnet_banner = try allocator.dupe(u8, "text/banner"),
                .mod_path = try allocator.dupe(u8, "modules/"),
                .wal_path = try allocator.dupe(u8, "eggdrop.wal"),
            },
            .logging = .{
                .timestamp_format = try allocator.dupe(u8, "[%H:%M:%S]"),
                .logfile_suffix = try allocator.dupe(u8, ".%Y%m%d"),
            },
            .network = .{
                .vhost4 = try allocator.dupe(u8, ""),
                .vhost6 = try allocator.dupe(u8, ""),
                .nat_ip = try allocator.dupe(u8, ""),
                .firewall = try allocator.dupe(u8, ""),
                .reserved_portrange = try allocator.dupe(u8, ""),
                .dns_dot_server = try allocator.dupe(u8, ""),
                .dns_dot_servername = try allocator.dupe(u8, ""),
            },
            .ssl = .{
                .privatekey = try allocator.dupe(u8, ""),
                .certificate = try allocator.dupe(u8, ""),
                .capath = try allocator.dupe(u8, ""),
                .cafile = try allocator.dupe(u8, ""),
                .ciphers = try allocator.dupe(u8, ""),
                .dhparam = try allocator.dupe(u8, ""),
            },
            .security = .{
                .stealth_prompt = try allocator.dupe(u8, "\n\nNickname.\n"),
                .telnet_flood = try allocator.dupe(u8, "16:60"),
            },
            .behaviour = .{
                .console_flags = try allocator.dupe(u8, "mkcobxs"),
            },
            .irc = .{
                .net_type = try allocator.dupe(u8, "EFnet"),
                .opchars = try allocator.dupe(u8, "@"),
                .flood_msg = try allocator.dupe(u8, "5:60"),
                .flood_ctcp = try allocator.dupe(u8, "3:60"),
            },
            .webui = .{
                .listen = try allocator.dupe(u8, "127.0.0.1"),
                .user = try allocator.dupe(u8, ""),
                .password = try allocator.dupe(u8, ""),
            },
            .crypto = .{
                .pbkdf2_method = try allocator.dupe(u8, "SHA256"),
                .blowfish_use_mode = try allocator.dupe(u8, "cbc"),
            },
            .tcl = .{
                .compat_mode = try allocator.dupe(u8, "auto"),
            },
        };
    }

    pub fn deinit(self: *EggConfig) void {
        inline for (.{ &self.modules, &self.channels_list, &self.logging.entries, &self.scripts, &self.help_files, &self.tcl_commands, &self.tcl.legacy_scripts }) |list| {
            for (list.items) |it| self.allocator.free(it);
            list.deinit(self.allocator);
        }
        for (self.servers.items) |*s| s.deinit(self.allocator);
        self.servers.deinit(self.allocator);
        for (self.network.listen.items) |*lp| lp.deinit(self.allocator);
        self.network.listen.deinit(self.allocator);
        for (self.chansets.items) |*cs| cs.deinit(self.allocator);
        self.chansets.deinit(self.allocator);

        var xit = self.extra_vars.iterator();
        while (xit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            self.allocator.free(e.value_ptr.*);
        }
        self.extra_vars.deinit(self.allocator);

        inline for (.{
            self.bot.nick,             self.bot.altnick,          self.bot.realname,        self.bot.username,
            self.bot.admin,            self.bot.network,          self.bot.owner,           self.bot.botnet_nick,
            self.bot.pidfile,          self.bot.timezone,         self.bot.offset,          self.bot.default_flags,
            self.bot.whois_fields,     self.bot.notify_newusers,  self.paths.userfile,      self.paths.chanfile,
            self.paths.notefile,       self.paths.help_path,      self.paths.text_path,     self.paths.motd,
            self.paths.telnet_banner,  self.paths.mod_path,       self.paths.wal_path,      self.logging.timestamp_format,
            self.logging.logfile_suffix, self.network.vhost4,     self.network.vhost6,      self.network.nat_ip,
            self.network.firewall,       self.network.reserved_portrange, self.network.dns_dot_server, self.network.dns_dot_servername,
            self.ssl.privatekey,       self.ssl.certificate,      self.ssl.capath,          self.ssl.cafile,
            self.ssl.ciphers,          self.ssl.dhparam,          self.security.stealth_prompt, self.security.telnet_flood,
            self.behaviour.console_flags, self.irc.net_type,      self.irc.opchars,         self.irc.flood_msg,
            self.irc.flood_ctcp,       self.webui.listen,         self.webui.user,          self.webui.password,
            self.crypto.pbkdf2_method, self.crypto.blowfish_use_mode, self.tcl.compat_mode,
        }) |ptr| {
            self.allocator.free(ptr);
        }
    }

    fn setStr(self: *EggConfig, slot: *[]u8, val: []const u8) !void {
        const dup = try self.allocator.dupe(u8, val);
        self.allocator.free(slot.*);
        slot.* = dup;
    }

    fn setExtra(self: *EggConfig, full_key: []const u8, val: []const u8) !void {
        if (self.extra_vars.getPtr(full_key)) |slot| {
            const dup = try self.allocator.dupe(u8, val);
            self.allocator.free(slot.*);
            slot.* = dup;
        } else {
            const kdup = try self.allocator.dupe(u8, full_key);
            errdefer self.allocator.free(kdup);
            const vdup = try self.allocator.dupe(u8, val);
            errdefer self.allocator.free(vdup);
            try self.extra_vars.put(self.allocator, kdup, vdup);
        }
    }

    pub fn validate(self: *const EggConfig) !void {
        if (misc.rmSpace(self.bot.nick).len == 0) return error.MissingBotNick;
        if (misc.rmSpace(self.paths.userfile).len == 0) return error.MissingUserfile;
        if (self.ssl.privatekey.len > 0 and self.ssl.certificate.len == 0) return error.MissingSslCertificate;
        if (self.ssl.certificate.len > 0 and self.ssl.privatekey.len == 0) return error.MissingSslPrivateKey;
        const cm = misc.rmSpace(self.tcl.compat_mode);
        if (cm.len > 0) {
            const valid_cm = std.ascii.eqlIgnoreCase(cm, "auto") or
                std.ascii.eqlIgnoreCase(cm, "tcl9") or
                std.ascii.eqlIgnoreCase(cm, "tcl9_strict") or
                std.ascii.eqlIgnoreCase(cm, "strict") or
                std.ascii.eqlIgnoreCase(cm, "tcl8") or
                std.ascii.eqlIgnoreCase(cm, "legacy") or
                std.mem.eql(u8, cm, "8") or
                std.mem.eql(u8, cm, "8.6") or
                std.mem.eql(u8, cm, "9") or
                std.mem.eql(u8, cm, "9.0") or
                std.mem.eql(u8, cm, "9.1");
            if (!valid_cm) return error.InvalidTclCompatMode;
        }
    }
};

/// Parse server specs (`host`, `host:port`, `host:+6697`, `host:+6697:pass`, `[2001:db8::1]:+6697:pass`, `2001:db8::1`).
pub fn parseServerSpec(allocator: std.mem.Allocator, spec_in: []const u8, default_port: u16) !ServerEntry {
    const spec = misc.rmSpace(spec_in);
    if (spec.len == 0) return error.InvalidServerSpec;

    var host: []const u8 = spec;
    var rest: []const u8 = "";

    if (spec[0] == '[') {
        const close_br = std.mem.indexOfScalar(u8, spec, ']') orelse return error.InvalidServerSpec;
        host = spec[1..close_br];
        if (close_br + 1 < spec.len and spec[close_br + 1] == ':') {
            rest = spec[close_br + 2 ..];
        }
    } else {
        // Count colons: 0 = host only, 1-2 = host:port[:pass], >=3 = bare IPv6 address with no port
        var colons: usize = 0;
        for (spec) |c| {
            if (c == ':') colons += 1;
        }
        if (colons == 1 or colons == 2) {
            const first_c = std.mem.indexOfScalar(u8, spec, ':').?;
            host = spec[0..first_c];
            rest = spec[first_c + 1 ..];
        }
    }

    var port: u16 = default_port;
    var tls = false;
    var pw: []const u8 = "";

    if (rest.len > 0) {
        const second_c = std.mem.indexOfScalar(u8, rest, ':');
        var port_str = if (second_c) |sc| rest[0..sc] else rest;
        if (second_c) |sc| pw = rest[sc + 1 ..];
        if (port_str.len > 0 and port_str[0] == '+') {
            tls = true;
            port_str = port_str[1..];
        }
        if (port_str.len > 0) {
            port = std.fmt.parseUnsigned(u16, port_str, 10) catch return error.InvalidServerPort;
        }
    }

    const hdup = try allocator.dupe(u8, host);
    errdefer allocator.free(hdup);
    const pdup = try allocator.dupe(u8, pw);
    return .{ .host = hdup, .port = port, .tls = tls, .password = pdup };
}

fn parseListenLine(allocator: std.mem.Allocator, line: []const u8) !?ListenPort {
    var toks = try channels.splitTclTokens(allocator, line);
    defer {
        for (toks.items) |t| allocator.free(t);
        toks.deinit(allocator);
    }
    var idx: usize = 0;
    if (toks.items.len > 0 and std.mem.eql(u8, toks.items[0], "listen")) idx += 1;
    if (idx + 1 >= toks.items.len) return null;

    // Optional IP before port: `listen [ip] [+]port type [mask]`
    var ip: []const u8 = "";
    var port_tok = toks.items[idx];
    const has_ip_sep = std.mem.indexOfAny(u8, port_tok, ".:") != null;
    const port_looks_num = !has_ip_sep and (port_tok.len > 0 and (std.ascii.isDigit(port_tok[0]) or port_tok[0] == '+'));
    if (!port_looks_num and idx + 2 < toks.items.len) {
        ip = port_tok;
        idx += 1;
        port_tok = toks.items[idx];
    }
    var tls = false;
    if (port_tok.len > 0 and port_tok[0] == '+') {
        tls = true;
        port_tok = port_tok[1..];
    }
    const port = std.fmt.parseUnsigned(u16, port_tok, 10) catch return null;
    const type_str = if (idx + 1 < toks.items.len) toks.items[idx + 1] else "all";
    const mask = if (idx + 2 < toks.items.len) toks.items[idx + 2] else "";

    const is_webui = std.ascii.eqlIgnoreCase(type_str, "webui");
    const idup = try allocator.dupe(u8, ip);
    errdefer allocator.free(idup);
    const mdup = try allocator.dupe(u8, mask);
    return .{
        .ip = idup,
        .port = port,
        .tls = tls,
        .mode = if (is_webui)
            .webui
        else if (std.ascii.eqlIgnoreCase(type_str, "users"))
            .users
        else if (std.ascii.eqlIgnoreCase(type_str, "bots"))
            .bots
        else
            .all,
        .mask = mdup,
    };
}

fn applyListenLine(cfg: *EggConfig, line: []const u8) !void {
    if (try parseListenLine(cfg.allocator, line)) |lp| {
        if (lp.mode == .webui) {
            cfg.webui.enabled = true;
            cfg.webui.port = lp.port;
            cfg.webui.tls = lp.tls;
            if (lp.ip.len > 0) {
                cfg.allocator.free(cfg.webui.listen);
                cfg.webui.listen = try cfg.allocator.dupe(u8, lp.ip);
            }
            var lp_mut = lp;
            lp_mut.deinit(cfg.allocator);
        } else {
            try cfg.network.listen.append(cfg.allocator, lp);
        }
    }
}

fn appendChansetOptions(allocator: std.mem.Allocator, out: *std.ArrayList(u8), tbl: *const toml.Value) !void {
    if (tbl.* != .table) return;
    if (tbl.getString("options")) |opts| {
        if (misc.rmSpace(opts).len > 0) try out.appendSlice(allocator, opts);
    }
    var it = tbl.table.iterator();
    while (it.next()) |kv| {
        const k = kv.key_ptr.*;
        if (std.mem.eql(u8, k, "channel") or
            std.mem.eql(u8, k, "options") or
            std.mem.eql(u8, k, "ircx_ownerkey") or
            std.mem.eql(u8, k, "ownerkey") or
            std.mem.eql(u8, k, "ircx_create") or
            std.mem.eql(u8, k, "ircx_modes") or
            std.mem.eql(u8, k, "ircx_create_modes"))
        {
            continue;
        }
        if (out.items.len > 0) try out.append(allocator, ' ');
        switch (kv.value_ptr.*) {
            .boolean => |b| {
                try out.append(allocator, if (b) '+' else '-');
                for (k) |c| try out.append(allocator, if (c == '_') '-' else c);
            },
            .string, .integer, .float => {
                for (k) |c| try out.append(allocator, if (c == '_') '-' else c);
                try out.append(allocator, ' ');
                const vs = try valueToStringAlloc(allocator, kv.value_ptr);
                defer allocator.free(vs);
                const needs_braces = vs.len == 0 or std.mem.indexOfAny(u8, vs, " \t") != null;
                if (needs_braces) try out.append(allocator, '{');
                try out.appendSlice(allocator, vs);
                if (needs_braces) try out.append(allocator, '}');
            },
            else => {},
        }
    }
}

fn valueToBool(v: *const toml.Value) ?bool {
    return switch (v.*) {
        .boolean => |b| b,
        .integer => |n| n != 0,
        .string => |s| if (std.ascii.eqlIgnoreCase(s, "true") or std.mem.eql(u8, s, "1") or std.ascii.eqlIgnoreCase(s, "yes"))
            true
        else if (std.ascii.eqlIgnoreCase(s, "false") or std.mem.eql(u8, s, "0") or std.ascii.eqlIgnoreCase(s, "no"))
            false
        else
            null,
        else => null,
    };
}

fn valueToInt(v: *const toml.Value) ?i64 {
    return switch (v.*) {
        .integer => |n| n,
        .boolean => |b| if (b) 1 else 0,
        .string => |s| std.fmt.parseInt(i64, s, 10) catch null,
        else => null,
    };
}

fn valueToStringAlloc(allocator: std.mem.Allocator, v: *const toml.Value) ![]u8 {
    return switch (v.*) {
        .string => |s| allocator.dupe(u8, s),
        .integer => |n| std.fmt.allocPrint(allocator, "{d}", .{n}),
        .float => |f| std.fmt.allocPrint(allocator, "{d}", .{f}),
        .boolean => |b| allocator.dupe(u8, if (b) "1" else "0"),
        else => allocator.dupe(u8, ""),
    };
}

fn readOptStr(cfg: *EggConfig, doc: *const toml.Document, path: []const u8, dest: *[]u8) !void {
    const v = doc.get(path) orelse return;
    const s = try valueToStringAlloc(cfg.allocator, v);
    cfg.allocator.free(dest.*);
    dest.* = s;
}

fn readOptBool(doc: *const toml.Document, path: []const u8, dest: *bool) void {
    const v = doc.get(path) orelse return;
    if (valueToBool(v)) |b| dest.* = b;
}

fn readOptU8(doc: *const toml.Document, path: []const u8, dest: *u8) void {
    const v = doc.get(path) orelse return;
    if (valueToInt(v)) |n| {
        if (n >= 0 and n <= std.math.maxInt(u8)) dest.* = @intCast(n);
    }
}

fn readOptU16(doc: *const toml.Document, path: []const u8, dest: *u16) void {
    const v = doc.get(path) orelse return;
    if (valueToInt(v)) |n| {
        if (n >= 0 and n <= std.math.maxInt(u16)) dest.* = @intCast(n);
    }
}

fn readOptU32(doc: *const toml.Document, path: []const u8, dest: *u32) void {
    const v = doc.get(path) orelse return;
    if (valueToInt(v)) |n| {
        if (n >= 0 and n <= std.math.maxInt(u32)) dest.* = @intCast(n);
    }
}

pub fn loadToml(allocator: std.mem.Allocator, text: []const u8) !EggConfig {
    var doc = try toml.parse(allocator, text);
    defer doc.deinit(allocator);

    var cfg = try EggConfig.initDefault(allocator);
    errdefer cfg.deinit();

    // [modules].load
    if (doc.getArray("modules.load")) |arr| {
        for (arr) |*item| {
            if (item.* == .string) try cfg.modules.append(allocator, try allocator.dupe(u8, item.string));
        }
    }

    // [bot]
    try readOptStr(&cfg, &doc, "bot.nick", &cfg.bot.nick);
    try readOptStr(&cfg, &doc, "bot.altnick", &cfg.bot.altnick);
    try readOptStr(&cfg, &doc, "bot.realname", &cfg.bot.realname);
    try readOptStr(&cfg, &doc, "bot.username", &cfg.bot.username);
    try readOptStr(&cfg, &doc, "bot.admin", &cfg.bot.admin);
    try readOptStr(&cfg, &doc, "bot.network", &cfg.bot.network);
    try readOptStr(&cfg, &doc, "bot.owner", &cfg.bot.owner);
    try readOptStr(&cfg, &doc, "bot.botnet_nick", &cfg.bot.botnet_nick);
    try readOptStr(&cfg, &doc, "bot.pidfile", &cfg.bot.pidfile);
    try readOptStr(&cfg, &doc, "bot.timezone", &cfg.bot.timezone);
    try readOptStr(&cfg, &doc, "bot.offset", &cfg.bot.offset);
    try readOptStr(&cfg, &doc, "bot.default_flags", &cfg.bot.default_flags);
    try readOptStr(&cfg, &doc, "bot.whois_fields", &cfg.bot.whois_fields);
    try readOptStr(&cfg, &doc, "bot.notify_newusers", &cfg.bot.notify_newusers);

    // [network] (read default_port before parsing [servers].list)
    try readOptStr(&cfg, &doc, "network.vhost4", &cfg.network.vhost4);
    try readOptStr(&cfg, &doc, "network.vhost6", &cfg.network.vhost6);
    try readOptStr(&cfg, &doc, "network.nat_ip", &cfg.network.nat_ip);
    try readOptStr(&cfg, &doc, "network.firewall", &cfg.network.firewall);
    readOptBool(&doc, "network.prefer_ipv6", &cfg.network.prefer_ipv6);
    readOptU16(&doc, "network.default_port", &cfg.network.default_port);
    readOptU32(&doc, "network.connect_timeout", &cfg.network.connect_timeout);
    readOptU32(&doc, "network.resolve_timeout", &cfg.network.resolve_timeout);
    try readOptStr(&cfg, &doc, "network.reserved_portrange", &cfg.network.reserved_portrange);
    try readOptStr(&cfg, &doc, "network.dns_dot_server", &cfg.network.dns_dot_server);
    readOptU16(&doc, "network.dns_dot_port", &cfg.network.dns_dot_port);
    try readOptStr(&cfg, &doc, "network.dns_dot_servername", &cfg.network.dns_dot_servername);
    if (doc.getArray("network.listen")) |arr| {
        for (arr) |*item| {
            if (item.* == .string) {
                try applyListenLine(&cfg, item.string);
            }
        }
    }

    // [servers].list
    if (doc.getArray("servers.list")) |arr| {
        for (arr) |*item| {
            if (item.* == .string) {
                try cfg.servers.append(allocator, try parseServerSpec(allocator, item.string, cfg.network.default_port));
            }
        }
    }

    // [channels].list & [[chanset]]
    if (doc.getArray("channels.list")) |arr| {
        for (arr) |*item| {
            if (item.* == .string) {
                try cfg.channels_list.append(allocator, try allocator.dupe(u8, item.string));
            }
        }
    }
    if (doc.getArray("chanset")) |arr| {
        for (arr) |*tbl| {
            if (tbl.* != .table) continue;
            const chan_name = tbl.getString("channel") orelse continue;
            var opts_buf: std.ArrayList(u8) = .empty;
            defer opts_buf.deinit(allocator);
            try appendChansetOptions(allocator, &opts_buf, tbl);
            const owner_key = tbl.getString("ircx_ownerkey") orelse tbl.getString("ownerkey") orelse "";
            const create_modes = tbl.getString("ircx_modes") orelse tbl.getString("ircx_create_modes") orelse "";
            var cs = ChansetEntry{
                .channel = try allocator.dupe(u8, chan_name),
                .options = try opts_buf.toOwnedSlice(allocator),
                .ircx_ownerkey = try allocator.dupe(u8, owner_key),
                .ircx_create = if (tbl.get("ircx_create")) |v| (valueToBool(v) orelse false) else false,
                .ircx_modes = try allocator.dupe(u8, create_modes),
            };
            errdefer cs.deinit(allocator);
            try cfg.chansets.append(allocator, cs);
        }
    }

    // [paths] & [storage]
    try readOptStr(&cfg, &doc, "paths.userfile", &cfg.paths.userfile);
    try readOptStr(&cfg, &doc, "paths.chanfile", &cfg.paths.chanfile);
    try readOptStr(&cfg, &doc, "paths.notefile", &cfg.paths.notefile);
    try readOptStr(&cfg, &doc, "paths.help_path", &cfg.paths.help_path);
    try readOptStr(&cfg, &doc, "paths.text_path", &cfg.paths.text_path);
    try readOptStr(&cfg, &doc, "paths.motd", &cfg.paths.motd);
    try readOptStr(&cfg, &doc, "paths.telnet_banner", &cfg.paths.telnet_banner);
    try readOptStr(&cfg, &doc, "paths.mod_path", &cfg.paths.mod_path);
    try readOptStr(&cfg, &doc, "storage.path", &cfg.paths.wal_path);
    try readOptStr(&cfg, &doc, "paths.store_path", &cfg.paths.wal_path);
    try readOptStr(&cfg, &doc, "paths.wal_path", &cfg.paths.wal_path);
    if (doc.get("paths.userfile_perm")) |uv| {
        switch (uv.*) {
            .integer => |n| {
                if (n >= 0 and n <= std.math.maxInt(u16)) cfg.paths.userfile_perm = @intCast(n);
            },
            .string => |s| {
                const tr = misc.rmSpace(s);
                const base: u8 = if (tr.len > 1 and tr[0] == '0') 8 else 10;
                if (std.fmt.parseUnsigned(u16, tr, base)) |perm| {
                    cfg.paths.userfile_perm = perm;
                } else |_| {}
            },
            else => {},
        }
    }
    if (doc.getString("paths.store_backend") orelse doc.getString("storage.backend")) |sb| {
        if (std.ascii.eqlIgnoreCase(sb, "wal_kv") or
            std.ascii.eqlIgnoreCase(sb, "wal") or
            std.ascii.eqlIgnoreCase(sb, "lmdb") or
            std.ascii.eqlIgnoreCase(sb, "kv"))
        {
            cfg.paths.store_backend = .wal_kv;
        } else {
            cfg.paths.store_backend = .flat_file;
        }
    }

    // [logging]
    readOptU32(&doc, "logging.max_logs", &cfg.logging.max_logs);
    if (doc.get("logging.max_logsize")) |v| {
        if (valueToInt(v)) |n| {
            if (n >= 0) cfg.logging.max_logsize = @intCast(n);
        }
    }
    readOptBool(&doc, "logging.raw_log", &cfg.logging.raw_log);
    readOptBool(&doc, "logging.log_time", &cfg.logging.log_time);
    try readOptStr(&cfg, &doc, "logging.timestamp_format", &cfg.logging.timestamp_format);
    readOptBool(&doc, "logging.keep_all_logs", &cfg.logging.keep_all_logs);
    try readOptStr(&cfg, &doc, "logging.logfile_suffix", &cfg.logging.logfile_suffix);
    readOptU32(&doc, "logging.switch_logfiles_at", &cfg.logging.switch_logfiles_at);
    readOptU8(&doc, "logging.quiet_save", &cfg.logging.quiet_save);
    readOptBool(&doc, "logging.log_forever", &cfg.logging.log_forever);
    if (doc.getArray("logging.entries")) |arr| {
        for (arr) |*item| {
            if (item.* == .string) try cfg.logging.entries.append(allocator, try allocator.dupe(u8, item.string));
        }
    }

    // [ssl]
    try readOptStr(&cfg, &doc, "ssl.privatekey", &cfg.ssl.privatekey);
    try readOptStr(&cfg, &doc, "ssl.ssl_privatekey", &cfg.ssl.privatekey);
    try readOptStr(&cfg, &doc, "ssl.certificate", &cfg.ssl.certificate);
    try readOptStr(&cfg, &doc, "ssl.ssl_certificate", &cfg.ssl.certificate);
    try readOptStr(&cfg, &doc, "ssl.capath", &cfg.ssl.capath);
    try readOptStr(&cfg, &doc, "ssl.ssl_capath", &cfg.ssl.capath);
    try readOptStr(&cfg, &doc, "ssl.cafile", &cfg.ssl.cafile);
    try readOptStr(&cfg, &doc, "ssl.ssl_cafile", &cfg.ssl.cafile);
    try readOptStr(&cfg, &doc, "ssl.ciphers", &cfg.ssl.ciphers);
    try readOptStr(&cfg, &doc, "ssl.ssl_ciphers", &cfg.ssl.ciphers);
    try readOptStr(&cfg, &doc, "ssl.dhparam", &cfg.ssl.dhparam);
    try readOptStr(&cfg, &doc, "ssl.ssl_dhparam", &cfg.ssl.dhparam);
    readOptU8(&doc, "ssl.ssl_chain_depth", &cfg.ssl.verify_depth);
    readOptU8(&doc, "ssl.ssl_verify_depth", &cfg.ssl.verify_depth);
    readOptU8(&doc, "ssl.ssl_cert_auth", &cfg.ssl.cert_auth);
    readOptU32(&doc, "ssl.verify_server", &cfg.ssl.verify_server);
    readOptU32(&doc, "ssl.ssl_verify_server", &cfg.ssl.verify_server);
    readOptU32(&doc, "ssl.ssl_verify_dcc", &cfg.ssl.verify_dcc);
    readOptU32(&doc, "ssl.ssl_verify_bots", &cfg.ssl.verify_bots);
    readOptU32(&doc, "ssl.ssl_verify_clients", &cfg.ssl.verify_clients);
    if (doc.getString("ssl.ssl_protocols") orelse doc.getString("ssl.protocols")) |ps| {
        if (std.mem.indexOf(u8, ps, "1.3") != null and std.mem.indexOf(u8, ps, "1.2") == null) {
            cfg.ssl.protocols = .tls13_only;
        } else if (std.mem.indexOf(u8, ps, "1.2") != null and std.mem.indexOf(u8, ps, "1.3") == null) {
            cfg.ssl.protocols = .tls12_only;
        } else {
            cfg.ssl.protocols = .tls12_and_tls13;
        }
    }

    // [security]
    readOptU8(&doc, "security.must_be_owner", &cfg.security.must_be_owner);
    readOptBool(&doc, "security.stealth", &cfg.security.stealth);
    readOptBool(&doc, "security.stealth_telnets", &cfg.security.stealth_telnets);
    try readOptStr(&cfg, &doc, "security.stealth_prompt", &cfg.security.stealth_prompt);
    readOptBool(&doc, "security.require_p", &cfg.security.require_p);
    readOptBool(&doc, "security.open_telnets", &cfg.security.open_telnets);
    readOptBool(&doc, "security.protect_telnet", &cfg.security.protect_telnet);
    readOptBool(&doc, "security.dcc_sanitycheck", &cfg.security.dcc_sanitycheck);
    readOptU32(&doc, "security.dcc_flood_thr", &cfg.security.dcc_flood_thr);
    try readOptStr(&cfg, &doc, "security.telnet_flood", &cfg.security.telnet_flood);
    readOptBool(&doc, "security.paranoid_telnet_flood", &cfg.security.paranoid_telnet_flood);
    readOptU32(&doc, "security.password_timeout", &cfg.security.password_timeout);
    readOptBool(&doc, "security.cidr_support", &cfg.security.cidr_support);
    readOptBool(&doc, "security.show_uname", &cfg.security.show_uname);

    // [behaviour]
    readOptU32(&doc, "behaviour.max_socks", &cfg.behaviour.max_socks);
    readOptBool(&doc, "behaviour.allow_dk_cmds", &cfg.behaviour.allow_dk_cmds);
    readOptU32(&doc, "behaviour.dupwait_timeout", &cfg.behaviour.dupwait_timeout);
    readOptU32(&doc, "behaviour.check_stoned", &cfg.behaviour.check_stoned);
    readOptBool(&doc, "behaviour.serverror_quit", &cfg.behaviour.serverror_quit);
    readOptU32(&doc, "behaviour.max_queue_msg", &cfg.behaviour.max_queue_msg);
    readOptBool(&doc, "behaviour.trigger_on_ignore", &cfg.behaviour.trigger_on_ignore);
    readOptBool(&doc, "behaviour.exclusive_binds", &cfg.behaviour.exclusive_binds);
    readOptBool(&doc, "behaviour.double_mode", &cfg.behaviour.double_mode);
    readOptBool(&doc, "behaviour.double_server", &cfg.behaviour.double_server);
    readOptBool(&doc, "behaviour.double_help", &cfg.behaviour.double_help);
    readOptU8(&doc, "behaviour.optimize_kicks", &cfg.behaviour.optimize_kicks);
    readOptU32(&doc, "behaviour.stack_limit", &cfg.behaviour.stack_limit);
    readOptU8(&doc, "behaviour.hourly_updates", &cfg.behaviour.hourly_updates);
    readOptU32(&doc, "behaviour.ignore_time", &cfg.behaviour.ignore_time);
    readOptU8(&doc, "behaviour.remote_boots", &cfg.behaviour.remote_boots);
    readOptBool(&doc, "behaviour.share_unlinks", &cfg.behaviour.share_unlinks);
    readOptU32(&doc, "behaviour.wait_split", &cfg.behaviour.wait_split);
    readOptU32(&doc, "behaviour.wait_info", &cfg.behaviour.wait_info);
    readOptU32(&doc, "behaviour.ident_timeout", &cfg.behaviour.ident_timeout);
    readOptU16(&doc, "behaviour.worker_threads", &cfg.behaviour.worker_threads);
    readOptU16(&doc, "runtime.worker_threads", &cfg.behaviour.worker_threads);
    try readOptStr(&cfg, &doc, "behaviour.console_flags", &cfg.behaviour.console_flags);

    // [irc] + [server]
    try readOptStr(&cfg, &doc, "irc.net_type", &cfg.irc.net_type);
    readOptU8(&doc, "irc.nick_len", &cfg.irc.nick_len);
    readOptU8(&doc, "irc.ctcp_mode", &cfg.irc.ctcp_mode);
    readOptBool(&doc, "irc.bounce_bans", &cfg.irc.bounce_bans);
    readOptBool(&doc, "irc.bounce_exempts", &cfg.irc.bounce_exempts);
    readOptBool(&doc, "irc.bounce_invites", &cfg.irc.bounce_invites);
    readOptBool(&doc, "irc.bounce_modes", &cfg.irc.bounce_modes);
    readOptBool(&doc, "irc.use_exempts", &cfg.irc.use_exempts);
    readOptBool(&doc, "irc.use_invites", &cfg.irc.use_invites);
    readOptBool(&doc, "irc.learn_users", &cfg.irc.learn_users);
    readOptU32(&doc, "irc.mode_buf_length", &cfg.irc.mode_buf_length);
    try readOptStr(&cfg, &doc, "irc.opchars", &cfg.irc.opchars);
    readOptBool(&doc, "irc.no_chanrec_info", &cfg.irc.no_chanrec_info);
    readOptBool(&doc, "irc.prevent_mixing", &cfg.irc.prevent_mixing);
    readOptU32(&doc, "irc.kick_method", &cfg.irc.kick_method);
    readOptBool(&doc, "irc.include_lk", &cfg.irc.include_lk);
    readOptBool(&doc, "irc.rfc_compliant", &cfg.irc.rfc_compliant);
    readOptBool(&doc, "irc.check_mode_r", &cfg.irc.check_mode_r);
    readOptU32(&doc, "irc.msg_rate", &cfg.irc.msg_rate);
    readOptU32(&doc, "server.msg_rate", &cfg.irc.msg_rate);
    readOptBool(&doc, "irc.keep_nick", &cfg.irc.keep_nick);
    readOptBool(&doc, "server.keep_nick", &cfg.irc.keep_nick);
    readOptU32(&doc, "irc.server_cycle_wait", &cfg.irc.server_cycle_wait);
    readOptU32(&doc, "server.server_cycle_wait", &cfg.irc.server_cycle_wait);
    readOptU32(&doc, "irc.server_timeout", &cfg.irc.server_timeout);
    readOptU32(&doc, "server.server_timeout", &cfg.irc.server_timeout);
    try readOptStr(&cfg, &doc, "irc.flood_msg", &cfg.irc.flood_msg);
    try readOptStr(&cfg, &doc, "server.flood_msg", &cfg.irc.flood_msg);
    try readOptStr(&cfg, &doc, "irc.flood_ctcp", &cfg.irc.flood_ctcp);
    try readOptStr(&cfg, &doc, "server.flood_ctcp", &cfg.irc.flood_ctcp);

    // [webui]
    readOptBool(&doc, "webui.enabled", &cfg.webui.enabled);
    try readOptStr(&cfg, &doc, "webui.listen", &cfg.webui.listen);
    readOptU16(&doc, "webui.port", &cfg.webui.port);
    readOptBool(&doc, "webui.tls", &cfg.webui.tls);
    try readOptStr(&cfg, &doc, "webui.user", &cfg.webui.user);
    try readOptStr(&cfg, &doc, "webui.token", &cfg.webui.password);
    try readOptStr(&cfg, &doc, "webui.webui_token", &cfg.webui.password);
    try readOptStr(&cfg, &doc, "webui.webui-token", &cfg.webui.password);
    try readOptStr(&cfg, &doc, "webui.password", &cfg.webui.password);

    // [crypto]
    try readOptStr(&cfg, &doc, "crypto.pbkdf2_method", &cfg.crypto.pbkdf2_method);
    readOptU32(&doc, "crypto.pbkdf2_rounds", &cfg.crypto.pbkdf2_rounds);
    try readOptStr(&cfg, &doc, "crypto.blowfish_use_mode", &cfg.crypto.blowfish_use_mode);
    readOptBool(&doc, "crypto.remove_pass", &cfg.crypto.remove_pass);

    // [scripts], [help], [tcl]
    try readOptStr(&cfg, &doc, "tcl.compat_mode", &cfg.tcl.compat_mode);
    try readOptStr(&cfg, &doc, "tcl.compat", &cfg.tcl.compat_mode);
    if (doc.getArray("tcl.legacy_scripts")) |arr| {
        for (arr) |*item| {
            if (item.* == .string) try cfg.tcl.legacy_scripts.append(allocator, try allocator.dupe(u8, item.string));
        }
    }
    if (doc.getArray("scripts.load")) |arr| {
        for (arr) |*item| {
            if (item.* == .string) try cfg.scripts.append(allocator, try allocator.dupe(u8, item.string));
        }
    }
    if (doc.getArray("help.load")) |arr| {
        for (arr) |*item| {
            if (item.* == .string) try cfg.help_files.append(allocator, try allocator.dupe(u8, item.string));
        }
    }
    if (doc.getArray("tcl.commands")) |arr| {
        for (arr) |*item| {
            if (item.* == .string) {
                try cfg.tcl_commands.append(allocator, try allocator.dupe(u8, item.string));
                if (std.mem.startsWith(u8, misc.rmSpace(item.string), "listen ")) {
                    try applyListenLine(&cfg, item.string);
                }
            }
        }
    }
    if (doc.getString("tcl.code")) |tcl_code| {
        if (misc.rmSpace(tcl_code).len > 0) {
            try cfg.tcl_commands.append(allocator, try allocator.dupe(u8, tcl_code));
        }
    }

    // Store all scalar keys in extra_vars so scripting (`set` / module configs) can query anything verbatim.
    if (doc.root == .table) {
        var sit = doc.root.table.iterator();
        while (sit.next()) |sec_entry| {
            if (sec_entry.value_ptr.* == .table) {
                var kit = sec_entry.value_ptr.table.iterator();
                while (kit.next()) |kv| {
                    if (kv.value_ptr.* != .table and kv.value_ptr.* != .array) {
                        const full_k = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ sec_entry.key_ptr.*, kv.key_ptr.* });
                        defer allocator.free(full_k);
                        const vs = try valueToStringAlloc(allocator, kv.value_ptr);
                        defer allocator.free(vs);
                        try cfg.setExtra(full_k, vs);
                    }
                }
            }
        }
    }

    return cfg;
}

pub fn loadConf(allocator: std.mem.Allocator, conf_text: []const u8) !EggConfig {
    var conv = try conf2toml.convert(allocator, conf_text, .{ .include_comments = false });
    defer conv.deinit();
    return loadToml(allocator, conv.toml);
}

pub fn looksLikeToml(hint_path: ?[]const u8, content: []const u8) bool {
    if (hint_path) |p| {
        if (std.ascii.endsWithIgnoreCase(p, ".toml")) return true;
        if (std.ascii.endsWithIgnoreCase(p, ".conf")) return false;
    }
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw| {
        const s = misc.rmSpace(raw);
        if (s.len == 0 or s[0] == '#') continue;
        if (s[0] == '[') return true;
        if (std.mem.startsWith(u8, s, "set ") or std.mem.startsWith(u8, s, "loadmodule ")) return false;
        if (std.mem.indexOfScalar(u8, s, '=') != null) return true;
        return false;
    }
    return false;
}

pub fn loadAuto(allocator: std.mem.Allocator, hint_path: ?[]const u8, content: []const u8) !EggConfig {
    if (looksLikeToml(hint_path, content)) {
        return loadToml(allocator, content);
    }
    return loadConf(allocator, content);
}

pub fn loadFile(allocator: std.mem.Allocator, path: []const u8) !EggConfig {
    const content = try backend.readFileAlloc(allocator, path, 16 * 1024 * 1024);
    defer allocator.free(content);
    return loadAuto(allocator, path, content);
}

// ---------------------------------------------------------------------------
// Tests (real repo .toml + .conf parity!)
// ---------------------------------------------------------------------------

test "parseServerSpec handles IPv4, IPv6, TLS +, and passwords" {
    const a = std.testing.allocator;
    {
        var s = try parseServerSpec(a, "irc.libera.chat:+6697:s3cr3t", 6667);
        defer s.deinit(a);
        try std.testing.expectEqualStrings("irc.libera.chat", s.host);
        try std.testing.expectEqual(@as(u16, 6697), s.port);
        try std.testing.expect(s.tls);
        try std.testing.expectEqualStrings("s3cr3t", s.password);
    }
    {
        var s = try parseServerSpec(a, "[2001:db8::1]:+7000", 6667);
        defer s.deinit(a);
        try std.testing.expectEqualStrings("2001:db8::1", s.host);
        try std.testing.expectEqual(@as(u16, 7000), s.port);
        try std.testing.expect(s.tls);
    }
    {
        var s = try parseServerSpec(a, "2001:db8:618:5c0:263::", 6667);
        defer s.deinit(a);
        try std.testing.expectEqualStrings("2001:db8:618:5c0:263::", s.host);
        try std.testing.expectEqual(@as(u16, 6667), s.port);
        try std.testing.expect(!s.tls);
    }
}

test "loadFile parses real shipped TOML configs (eggdrop-basic.toml, eggdrop.toml, eggdrop-libera-perf.toml, eggdrop-test.toml)" {
    const a = std.testing.allocator;
    for ([_][]const u8{
        "../eggdrop-basic.toml",
        "../eggdrop.toml",
        "../eggdrop-libera-perf.toml",
        "../eggdrop-test.toml",
    }) |path| {
        var cfg = loadFile(a, path) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer cfg.deinit();
        try cfg.validate();
        try std.testing.expect(cfg.modules.items.len > 0);
        try std.testing.expect(cfg.servers.items.len > 0);
    }
}

test "loadFile parses real legacy .conf files via native conf2toml conversion" {
    const a = std.testing.allocator;
    for ([_][]const u8{
        "../eggdrop-basic.conf",
        "../eggdrop.conf",
        "../eggdrop-test.conf",
    }) |path| {
        var cfg = loadFile(a, path) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer cfg.deinit();
        try cfg.validate();
        try std.testing.expect(cfg.modules.items.len > 0);
        try std.testing.expect(cfg.servers.items.len > 0);
    }

    // Check specific parity between eggdrop-basic.conf and eggdrop-basic.toml
    const conf_text = backend.readFileAlloc(a, "../eggdrop-basic.conf", 4 * 1024 * 1024) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    defer a.free(conf_text);
    var cfg_c = try loadConf(a, conf_text);
    defer cfg_c.deinit();

    try std.testing.expectEqualStrings("Lamestbot", cfg_c.bot.nick);
    try std.testing.expectEqualStrings("LamestBot.user", cfg_c.paths.userfile);
    try std.testing.expectEqual(@as(usize, 4), cfg_c.servers.items.len);
    try std.testing.expect(cfg_c.servers.items[3].tls);
    try std.testing.expectEqual(@as(u16, 7000), cfg_c.servers.items[3].port);
}

test "loadToml supports octal userfile_perm, structured [[chanset]], [irc]/[server], [storage], [ssl], [webui], and [tcl].code" {
    const a = std.testing.allocator;
    const raw =
        \\[bot]
        \\nick = "CompatBot"
        \\[servers]
        \\list = ["irc.example.net:+6697"]
        \\[paths]
        \\userfile_perm = "0640"
        \\[storage]
        \\backend = "lmdb"
        \\path = "compat.wal"
        \\[ssl]
        \\ssl_chain_depth = 7
        \\certificate = "bot.crt"
        \\[irc]
        \\msg_rate = 3
        \\keep_nick = 0
        \\server_timeout = 90
        \\flood_msg = "7:60"
        \\[webui]
        \\webui-token = "tok123"
        \\[[chanset]]
        \\channel = "#zig"
        \\chanmode = "+nts"
        \\cycle = false
        \\bitch = true
        \\idle_kick = 25
        \\flood_chan = "15:60"
        \\ownerkey = "k3y"
        \\ircx_create = true
        \\ircx_create_modes = "+mds"
        \\[tcl]
        \\compat_mode = "tcl9_strict"
        \\legacy_scripts = ["scripts/legacy8.tcl"]
        \\commands = ["listen +8443 webui"]
        \\code = "set compat_code_ok 1"
    ;
    var cfg = try loadToml(a, raw);
    defer cfg.deinit();
    try std.testing.expectEqualStrings("tcl9_strict", cfg.tcl.compat_mode);
    try std.testing.expectEqual(@as(usize, 1), cfg.tcl.legacy_scripts.items.len);
    try std.testing.expectEqualStrings("scripts/legacy8.tcl", cfg.tcl.legacy_scripts.items[0]);
    try cfg.setStr(&cfg.ssl.privatekey, "bot.key");
    try cfg.validate();
    try cfg.setStr(&cfg.tcl.compat_mode, "invalid_tcl_mode");
    try std.testing.expectError(error.InvalidTclCompatMode, cfg.validate());
    try std.testing.expectEqual(@as(u16, 0o640), cfg.paths.userfile_perm);
    try std.testing.expectEqual(backend.BackendKind.wal_kv, cfg.paths.store_backend);
    try std.testing.expectEqualStrings("compat.wal", cfg.paths.wal_path);
    try std.testing.expectEqual(@as(u8, 7), cfg.ssl.verify_depth);
    try std.testing.expectEqualStrings("bot.crt", cfg.ssl.certificate);
    try std.testing.expectEqual(@as(u32, 3), cfg.irc.msg_rate);
    try std.testing.expect(!cfg.irc.keep_nick);
    try std.testing.expectEqual(@as(u32, 90), cfg.irc.server_timeout);
    try std.testing.expectEqualStrings("7:60", cfg.irc.flood_msg);
    try std.testing.expect(cfg.webui.enabled);
    try std.testing.expect(cfg.webui.tls);
    try std.testing.expectEqual(@as(u16, 8443), cfg.webui.port);
    try std.testing.expectEqualStrings("tok123", cfg.webui.password);
    try std.testing.expectEqual(@as(usize, 0), cfg.network.listen.items.len);
    try std.testing.expectEqual(@as(usize, 2), cfg.tcl_commands.items.len);

    // Structured [[chanset]] options must apply cleanly to ChannelRecord
    try std.testing.expectEqual(@as(usize, 1), cfg.chansets.items.len);
    try std.testing.expectEqualStrings("k3y", cfg.chansets.items[0].ircx_ownerkey);
    try std.testing.expect(cfg.chansets.items[0].ircx_create);
    try std.testing.expectEqualStrings("+mds", cfg.chansets.items[0].ircx_modes);

    var ch = try channels.ChannelRecord.init(a, "#zig");
    defer ch.deinit();
    var toks = try channels.splitTclTokens(a, cfg.chansets.items[0].options);
    defer {
        for (toks.items) |t| a.free(t);
        toks.deinit(a);
    }
    var slices: std.ArrayList([]const u8) = .empty;
    defer slices.deinit(a);
    for (toks.items) |t| try slices.append(a, t);
    try ch.applyTokens(slices.items);
    try std.testing.expectEqualStrings("+nts", ch.chanmode);
    try std.testing.expect(!ch.flags.cycle);
    try std.testing.expect(ch.flags.bitch);
    try std.testing.expectEqual(@as(u32, 25), ch.idle_kick);
}
