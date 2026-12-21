// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Pure-Zig legacy Eggdrop `.conf` (Tcl-script config) -> `.toml` converter
//! (`scripts/conf2toml.py` parity + full `.conf` construct coverage).
//!
//! Converts `set`, `loadmodule`, `server add`, `set servers { ... }`,
//! `channel add` / `channel set`, `ircxautoowner`, `logfile`, `listen`,
//! `source`, `loadhelp`, and preserves arbitrary Tcl (`bind`, `unbind`,
//! `proc`, `setudef`, `pysource`, `if`, etc.) in `[tcl] commands = [...]`.
//! Every emitted TOML document is guaranteed to be valid TOML v1.0.0 with no
//! duplicate keys and clean string escaping parseable by `../proto/toml.zig`.

const std = @import("std");
const misc = @import("../core/misc.zig");
const channels = @import("../store/channels.zig");
const backend = @import("../store/backend.zig");

pub const ConvertOptions = struct {
    include_comments: bool = true,
};

pub const ConvertResult = struct {
    allocator: std.mem.Allocator,
    toml: []u8,
    warnings: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *ConvertResult) void {
        self.allocator.free(self.toml);
        for (self.warnings.items) |w| self.allocator.free(w);
        self.warnings.deinit(self.allocator);
    }
};

const VarMapping = struct {
    conf_name: []const u8,
    section: []const u8,
    toml_key: []const u8,
};

const VAR_MAP = [_]VarMapping{
    // [bot]
    .{ .conf_name = "nick", .section = "bot", .toml_key = "nick" },
    .{ .conf_name = "altnick", .section = "bot", .toml_key = "altnick" },
    .{ .conf_name = "realname", .section = "bot", .toml_key = "realname" },
    .{ .conf_name = "username", .section = "bot", .toml_key = "username" },
    .{ .conf_name = "admin", .section = "bot", .toml_key = "admin" },
    .{ .conf_name = "network", .section = "bot", .toml_key = "network" },
    .{ .conf_name = "owner", .section = "bot", .toml_key = "owner" },
    .{ .conf_name = "botnet-nick", .section = "bot", .toml_key = "botnet_nick" },
    .{ .conf_name = "pidfile", .section = "bot", .toml_key = "pidfile" },
    .{ .conf_name = "notify-newusers", .section = "bot", .toml_key = "notify_newusers" },
    .{ .conf_name = "default-flags", .section = "bot", .toml_key = "default_flags" },
    .{ .conf_name = "whois-fields", .section = "bot", .toml_key = "whois_fields" },
    .{ .conf_name = "timezone", .section = "bot", .toml_key = "timezone" },
    .{ .conf_name = "offset", .section = "bot", .toml_key = "offset" },

    // [paths]
    .{ .conf_name = "userfile", .section = "paths", .toml_key = "userfile" },
    .{ .conf_name = "chanfile", .section = "paths", .toml_key = "chanfile" },
    .{ .conf_name = "notefile", .section = "paths", .toml_key = "notefile" },
    .{ .conf_name = "help-path", .section = "paths", .toml_key = "help_path" },
    .{ .conf_name = "text-path", .section = "paths", .toml_key = "text_path" },
    .{ .conf_name = "motd", .section = "paths", .toml_key = "motd" },
    .{ .conf_name = "telnet-banner", .section = "paths", .toml_key = "telnet_banner" },
    .{ .conf_name = "mod-path", .section = "paths", .toml_key = "mod_path" },
    .{ .conf_name = "userfile-perm", .section = "paths", .toml_key = "userfile_perm" },

    // [logging]
    .{ .conf_name = "max-logs", .section = "logging", .toml_key = "max_logs" },
    .{ .conf_name = "max-logsize", .section = "logging", .toml_key = "max_logsize" },
    .{ .conf_name = "raw-log", .section = "logging", .toml_key = "raw_log" },
    .{ .conf_name = "log-time", .section = "logging", .toml_key = "log_time" },
    .{ .conf_name = "timestamp-format", .section = "logging", .toml_key = "timestamp_format" },
    .{ .conf_name = "keep-all-logs", .section = "logging", .toml_key = "keep_all_logs" },
    .{ .conf_name = "logfile-suffix", .section = "logging", .toml_key = "logfile_suffix" },
    .{ .conf_name = "switch-logfiles-at", .section = "logging", .toml_key = "switch_logfiles_at" },
    .{ .conf_name = "quiet-save", .section = "logging", .toml_key = "quiet_save" },
    .{ .conf_name = "log-forever", .section = "logging", .toml_key = "log_forever" },

    // [network]
    .{ .conf_name = "vhost4", .section = "network", .toml_key = "vhost4" },
    .{ .conf_name = "vhost6", .section = "network", .toml_key = "vhost6" },
    .{ .conf_name = "nat-ip", .section = "network", .toml_key = "nat_ip" },
    .{ .conf_name = "firewall", .section = "network", .toml_key = "firewall" },
    .{ .conf_name = "prefer-ipv6", .section = "network", .toml_key = "prefer_ipv6" },
    .{ .conf_name = "default-port", .section = "network", .toml_key = "default_port" },
    .{ .conf_name = "connect-timeout", .section = "network", .toml_key = "connect_timeout" },
    .{ .conf_name = "resolve-timeout", .section = "network", .toml_key = "resolve_timeout" },
    .{ .conf_name = "reserved-portrange", .section = "network", .toml_key = "reserved_portrange" },
    .{ .conf_name = "dns-dot-server", .section = "network", .toml_key = "dns_dot_server" },
    .{ .conf_name = "dns-dot-port", .section = "network", .toml_key = "dns_dot_port" },
    .{ .conf_name = "dns-dot-servername", .section = "network", .toml_key = "dns_dot_servername" },

    // [ssl]
    .{ .conf_name = "ssl-privatekey", .section = "ssl", .toml_key = "ssl_privatekey" },
    .{ .conf_name = "ssl-certificate", .section = "ssl", .toml_key = "ssl_certificate" },
    .{ .conf_name = "ssl-capath", .section = "ssl", .toml_key = "ssl_capath" },
    .{ .conf_name = "ssl-cafile", .section = "ssl", .toml_key = "ssl_cafile" },
    .{ .conf_name = "ssl-ciphers", .section = "ssl", .toml_key = "ssl_ciphers" },
    .{ .conf_name = "ssl-dhparam", .section = "ssl", .toml_key = "ssl_dhparam" },
    .{ .conf_name = "ssl-protocols", .section = "ssl", .toml_key = "ssl_protocols" },
    .{ .conf_name = "ssl-verify-depth", .section = "ssl", .toml_key = "ssl_verify_depth" },
    .{ .conf_name = "ssl-cert-auth", .section = "ssl", .toml_key = "ssl_cert_auth" },
    .{ .conf_name = "ssl-verify-server", .section = "ssl", .toml_key = "ssl_verify_server" },
    .{ .conf_name = "ssl-verify-dcc", .section = "ssl", .toml_key = "ssl_verify_dcc" },
    .{ .conf_name = "ssl-verify-bots", .section = "ssl", .toml_key = "ssl_verify_bots" },
    .{ .conf_name = "ssl-verify-clients", .section = "ssl", .toml_key = "ssl_verify_clients" },

    // [security]
    .{ .conf_name = "must-be-owner", .section = "security", .toml_key = "must_be_owner" },
    .{ .conf_name = "stealth-telnets", .section = "security", .toml_key = "stealth_telnets" },
    .{ .conf_name = "stealth-prompt", .section = "security", .toml_key = "stealth_prompt" },
    .{ .conf_name = "require-p", .section = "security", .toml_key = "require_p" },
    .{ .conf_name = "open-telnets", .section = "security", .toml_key = "open_telnets" },
    .{ .conf_name = "protect-telnet", .section = "security", .toml_key = "protect_telnet" },
    .{ .conf_name = "dcc-sanitycheck", .section = "security", .toml_key = "dcc_sanitycheck" },
    .{ .conf_name = "dcc-flood-thr", .section = "security", .toml_key = "dcc_flood_thr" },
    .{ .conf_name = "telnet-flood", .section = "security", .toml_key = "telnet_flood" },
    .{ .conf_name = "paranoid-telnet-flood", .section = "security", .toml_key = "paranoid_telnet_flood" },
    .{ .conf_name = "password-timeout", .section = "security", .toml_key = "password_timeout" },
    .{ .conf_name = "cidr-support", .section = "security", .toml_key = "cidr_support" },
    .{ .conf_name = "show-uname", .section = "security", .toml_key = "show_uname" },

    // [behaviour]
    .{ .conf_name = "max-socks", .section = "behaviour", .toml_key = "max_socks" },
    .{ .conf_name = "allow-dk-cmds", .section = "behaviour", .toml_key = "allow_dk_cmds" },
    .{ .conf_name = "dupwait-timeout", .section = "behaviour", .toml_key = "dupwait_timeout" },
    .{ .conf_name = "check-stoned", .section = "behaviour", .toml_key = "check_stoned" },
    .{ .conf_name = "serverror-quit", .section = "behaviour", .toml_key = "serverror_quit" },
    .{ .conf_name = "max-queue-msg", .section = "behaviour", .toml_key = "max_queue_msg" },
    .{ .conf_name = "trigger-on-ignore", .section = "behaviour", .toml_key = "trigger_on_ignore" },
    .{ .conf_name = "exclusive-binds", .section = "behaviour", .toml_key = "exclusive_binds" },
    .{ .conf_name = "double-mode", .section = "behaviour", .toml_key = "double_mode" },
    .{ .conf_name = "double-server", .section = "behaviour", .toml_key = "double_server" },
    .{ .conf_name = "double-help", .section = "behaviour", .toml_key = "double_help" },
    .{ .conf_name = "optimize-kicks", .section = "behaviour", .toml_key = "optimize_kicks" },
    .{ .conf_name = "stack-limit", .section = "behaviour", .toml_key = "stack_limit" },
    .{ .conf_name = "hourly-updates", .section = "behaviour", .toml_key = "hourly_updates" },
    .{ .conf_name = "ignore-time", .section = "behaviour", .toml_key = "ignore_time" },
    .{ .conf_name = "remote-boots", .section = "behaviour", .toml_key = "remote_boots" },
    .{ .conf_name = "share-unlinks", .section = "behaviour", .toml_key = "share_unlinks" },
    .{ .conf_name = "wait-split", .section = "behaviour", .toml_key = "wait_split" },
    .{ .conf_name = "wait-info", .section = "behaviour", .toml_key = "wait_info" },
    .{ .conf_name = "ident-timeout", .section = "behaviour", .toml_key = "ident_timeout" },
    .{ .conf_name = "worker-threads", .section = "behaviour", .toml_key = "worker_threads" },
    .{ .conf_name = "console", .section = "behaviour", .toml_key = "console_flags" },
    .{ .conf_name = "use-telnet-banner", .section = "behaviour", .toml_key = "use_telnet_banner" },
    .{ .conf_name = "force-expire", .section = "behaviour", .toml_key = "force_expire" },
    .{ .conf_name = "use-info", .section = "behaviour", .toml_key = "use_info" },
    .{ .conf_name = "allow-ps", .section = "behaviour", .toml_key = "allow_ps" },
    .{ .conf_name = "die-on-sighup", .section = "behaviour", .toml_key = "die_on_sighup" },
    .{ .conf_name = "die-on-sigterm", .section = "behaviour", .toml_key = "die_on_sigterm" },
    .{ .conf_name = "handlen", .section = "behaviour", .toml_key = "handlen" },

    // [server]
    .{ .conf_name = "quiet-reject", .section = "server", .toml_key = "quiet_reject" },
    .{ .conf_name = "lowercase-ctcp", .section = "server", .toml_key = "lowercase_ctcp" },
    .{ .conf_name = "answer-ctcp", .section = "server", .toml_key = "answer_ctcp" },
    .{ .conf_name = "flood-msg", .section = "server", .toml_key = "flood_msg" },
    .{ .conf_name = "flood-ctcp", .section = "server", .toml_key = "flood_ctcp" },
    .{ .conf_name = "server-cycle-wait", .section = "server", .toml_key = "server_cycle_wait" },
    .{ .conf_name = "server-timeout", .section = "server", .toml_key = "server_timeout" },
    .{ .conf_name = "msg-rate", .section = "server", .toml_key = "msg_rate" },
    .{ .conf_name = "keep-nick", .section = "server", .toml_key = "keep_nick" },
    .{ .conf_name = "account-notify", .section = "server", .toml_key = "account_notify" },
    .{ .conf_name = "extended-join", .section = "server", .toml_key = "extended_join" },
    .{ .conf_name = "server-online", .section = "server", .toml_key = "server_online" },
    .{ .conf_name = "servlimit", .section = "server", .toml_key = "servlimit" },

    // [irc]
    .{ .conf_name = "net-type", .section = "irc", .toml_key = "net_type" },
    .{ .conf_name = "nick-len", .section = "irc", .toml_key = "nick_len" },
    .{ .conf_name = "ctcp-mode", .section = "irc", .toml_key = "ctcp_mode" },
    .{ .conf_name = "bounce-bans", .section = "irc", .toml_key = "bounce_bans" },
    .{ .conf_name = "bounce-exempts", .section = "irc", .toml_key = "bounce_exempts" },
    .{ .conf_name = "bounce-invites", .section = "irc", .toml_key = "bounce_invites" },
    .{ .conf_name = "bounce-modes", .section = "irc", .toml_key = "bounce_modes" },
    .{ .conf_name = "use-exempts", .section = "irc", .toml_key = "use_exempts" },
    .{ .conf_name = "use-invites", .section = "irc", .toml_key = "use_invites" },
    .{ .conf_name = "learn-users", .section = "irc", .toml_key = "learn_users" },
    .{ .conf_name = "mode-buf-length", .section = "irc", .toml_key = "mode_buf_length" },
    .{ .conf_name = "opchars", .section = "irc", .toml_key = "opchars" },
    .{ .conf_name = "no-chanrec-info", .section = "irc", .toml_key = "no_chanrec_info" },
    .{ .conf_name = "prevent-mixing", .section = "irc", .toml_key = "prevent_mixing" },
    .{ .conf_name = "kick-method", .section = "irc", .toml_key = "kick_method" },
    .{ .conf_name = "include-lk", .section = "irc", .toml_key = "include_lk" },
    .{ .conf_name = "rfc-compliant", .section = "irc", .toml_key = "rfc_compliant" },
    .{ .conf_name = "check-mode-r", .section = "irc", .toml_key = "check_mode_r" },

    // [transfer]
    .{ .conf_name = "max-dloads", .section = "transfer", .toml_key = "max_dloads" },
    .{ .conf_name = "dcc-block", .section = "transfer", .toml_key = "dcc_block" },
    .{ .conf_name = "xfer-timeout", .section = "transfer", .toml_key = "xfer_timeout" },
    .{ .conf_name = "sharefail-unlink", .section = "transfer", .toml_key = "sharefail_unlink" },
    .{ .conf_name = "allow-resync", .section = "transfer", .toml_key = "allow_resync" },
    .{ .conf_name = "resync-time", .section = "transfer", .toml_key = "resync_time" },

    // [filesys]
    .{ .conf_name = "files-path", .section = "filesys", .toml_key = "files_path" },
    .{ .conf_name = "incoming-path", .section = "filesys", .toml_key = "incoming_path" },
    .{ .conf_name = "upload-to-pwd", .section = "filesys", .toml_key = "upload_to_pwd" },
    .{ .conf_name = "filedb-path", .section = "filesys", .toml_key = "filedb_path" },
    .{ .conf_name = "max-file-users", .section = "filesys", .toml_key = "max_file_users" },
    .{ .conf_name = "max-filesize", .section = "filesys", .toml_key = "max_filesize" },

    // [notes]
    .{ .conf_name = "max-notes", .section = "notes", .toml_key = "max_notes" },
    .{ .conf_name = "note-life", .section = "notes", .toml_key = "note_life" },
    .{ .conf_name = "allow-fwd", .section = "notes", .toml_key = "allow_fwd" },
    .{ .conf_name = "notify-users", .section = "notes", .toml_key = "notify_users" },
    .{ .conf_name = "notify-onjoin", .section = "notes", .toml_key = "notify_onjoin" },

    // [console]
    .{ .conf_name = "console-autosave", .section = "console", .toml_key = "console_autosave" },
    .{ .conf_name = "force-channel", .section = "console", .toml_key = "force_channel" },
    .{ .conf_name = "info-party", .section = "console", .toml_key = "info_party" },

    // [crypto]
    .{ .conf_name = "pbkdf2-method", .section = "crypto", .toml_key = "pbkdf2_method" },
    .{ .conf_name = "pbkdf2-rounds", .section = "crypto", .toml_key = "pbkdf2_rounds" },
    .{ .conf_name = "blowfish-use-mode", .section = "crypto", .toml_key = "blowfish_use_mode" },
    .{ .conf_name = "remove-pass", .section = "crypto", .toml_key = "remove_pass" },

    // [ident]
    .{ .conf_name = "ident-method", .section = "ident", .toml_key = "ident_method" },
    .{ .conf_name = "ident-port", .section = "ident", .toml_key = "ident_port" },

    // [share]
    .{ .conf_name = "private-global", .section = "share", .toml_key = "private_global" },
    .{ .conf_name = "private-globals", .section = "share", .toml_key = "private_globals" },
    .{ .conf_name = "private-user", .section = "share", .toml_key = "private_user" },
    .{ .conf_name = "override-bots", .section = "share", .toml_key = "override_bots" },
    .{ .conf_name = "share-compressed", .section = "share", .toml_key = "share_compressed" },
    .{ .conf_name = "compress-level", .section = "share", .toml_key = "compress_level" },
    .{ .conf_name = "share-greet", .section = "share", .toml_key = "share_greet" },

    // [channels]
    .{ .conf_name = "default-flood-chan", .section = "channels", .toml_key = "default_flood_chan" },
    .{ .conf_name = "default-flood-deop", .section = "channels", .toml_key = "default_flood_deop" },
    .{ .conf_name = "default-flood-kick", .section = "channels", .toml_key = "default_flood_kick" },
    .{ .conf_name = "default-flood-join", .section = "channels", .toml_key = "default_flood_join" },
    .{ .conf_name = "default-flood-ctcp", .section = "channels", .toml_key = "default_flood_ctcp" },
    .{ .conf_name = "default-flood-nick", .section = "channels", .toml_key = "default_flood_nick" },
    .{ .conf_name = "default-aop-delay", .section = "channels", .toml_key = "default_aop_delay" },
    .{ .conf_name = "default-idle-kick", .section = "channels", .toml_key = "default_idle_kick" },
    .{ .conf_name = "default-chanmode", .section = "channels", .toml_key = "default_chanmode" },
    .{ .conf_name = "default-stopnethack-mode", .section = "channels", .toml_key = "default_stopnethack_mode" },
    .{ .conf_name = "default-revenge-mode", .section = "channels", .toml_key = "default_revenge_mode" },
    .{ .conf_name = "default-ban-type", .section = "channels", .toml_key = "default_ban_type" },
    .{ .conf_name = "default-ban-time", .section = "channels", .toml_key = "default_ban_time" },
    .{ .conf_name = "default-exempt-time", .section = "channels", .toml_key = "default_exempt_time" },
    .{ .conf_name = "default-invite-time", .section = "channels", .toml_key = "default_invite_time" },
    .{ .conf_name = "default-chanset", .section = "channels", .toml_key = "default_chanset" },

    // [webui]
    .{ .conf_name = "webui-port", .section = "webui", .toml_key = "port" },
    .{ .conf_name = "webui-listen", .section = "webui", .toml_key = "listen" },
    .{ .conf_name = "webui-user", .section = "webui", .toml_key = "user" },
    .{ .conf_name = "webui-pass", .section = "webui", .toml_key = "password" },
    .{ .conf_name = "webui-tls", .section = "webui", .toml_key = "tls" },

    // [tcl]
    .{ .conf_name = "tcl-compat-mode", .section = "tcl", .toml_key = "compat_mode" },
};

const SECTION_ORDER = [_][]const u8{
    "modules", "bot",   "servers",  "channels", "paths",
    "logging", "network", "ssl",    "security", "behaviour",
    "server",  "irc",   "transfer", "filesys",  "notes",
    "console", "crypto", "ident",   "share",    "webui",
    "other",   "scripts", "help",   "tcl",
};

fn lookupVarMap(name: []const u8) ?struct { section: []const u8, toml_key: []const u8 } {
    for (VAR_MAP) |entry| {
        if (std.mem.eql(u8, entry.conf_name, name)) {
            return .{ .section = entry.section, .toml_key = entry.toml_key };
        }
    }
    return null;
}

fn sanitizeTomlKey(allocator: std.mem.Allocator, name: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (name) |c| {
        if (std.ascii.isAlphanumeric(c) or c == '_') {
            try out.append(allocator, c);
        } else {
            try out.append(allocator, '_');
        }
    }
    if (out.items.len == 0) try out.append(allocator, '_');
    return out.toOwnedSlice(allocator);
}

fn isValidBareKey(key: []const u8) bool {
    if (key.len == 0) return false;
    for (key) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '-') return false;
    }
    return true;
}

fn stripTclInlineComment(line: []const u8) []const u8 {
    var in_quote = false;
    var brace_depth: usize = 0;
    var i: usize = 0;
    while (i < line.len) : (i += 1) {
        const c = line[i];
        if (c == '\\' and i + 1 < line.len) {
            i += 1;
            continue;
        }
        if (c == '"') {
            in_quote = !in_quote;
        } else if (!in_quote) {
            if (c == '{') {
                brace_depth += 1;
            } else if (c == '}') {
                if (brace_depth > 0) brace_depth -= 1;
            } else if (c == ';' and brace_depth == 0) {
                return std.mem.trimEnd(u8, line[0..i], " \t");
            }
        }
    }
    return line;
}

fn netBraceDepth(line: []const u8) i32 {
    var depth: i32 = 0;
    var in_quote = false;
    var i: usize = 0;
    while (i < line.len) : (i += 1) {
        const c = line[i];
        if (c == '\\' and i + 1 < line.len) {
            i += 1;
            continue;
        }
        if (c == '"') {
            in_quote = !in_quote;
        } else if (!in_quote) {
            if (c == '{') depth += 1 else if (c == '}') depth -= 1;
        }
    }
    return depth;
}

pub fn tclUnquote(allocator: std.mem.Allocator, raw_in: []const u8) ![]u8 {
    const raw = misc.rmSpace(raw_in);
    if (raw.len >= 2 and raw[0] == '{' and raw[raw.len - 1] == '}') {
        return allocator.dupe(u8, raw[1 .. raw.len - 1]);
    }
    if (raw.len >= 2 and ((raw[0] == '"' and raw[raw.len - 1] == '"') or (raw[0] == '\'' and raw[raw.len - 1] == '\''))) {
        const inner = raw[1 .. raw.len - 1];
        if (raw[0] == '\'') return allocator.dupe(u8, inner);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var i: usize = 0;
        while (i < inner.len) : (i += 1) {
            if (inner[i] == '\\' and i + 1 < inner.len) {
                i += 1;
                switch (inner[i]) {
                    'n' => try out.append(allocator, '\n'),
                    'r' => try out.append(allocator, '\r'),
                    't' => try out.append(allocator, '\t'),
                    '\\' => try out.append(allocator, '\\'),
                    '"' => try out.append(allocator, '"'),
                    else => {
                        try out.append(allocator, '\\');
                        try out.append(allocator, inner[i]);
                    },
                }
            } else {
                try out.append(allocator, inner[i]);
            }
        }
        return out.toOwnedSlice(allocator);
    }
    return allocator.dupe(u8, raw);
}

fn formatTomlBasicString(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.append(allocator, '"');
    for (s) |c| {
        switch (c) {
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '"' => try out.appendSlice(allocator, "\\\""),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            0x08 => try out.appendSlice(allocator, "\\b"),
            0x0c => try out.appendSlice(allocator, "\\f"),
            else => {
                if (c < 0x20 or c == 0x7f) {
                    try out.print(allocator, "\\u{x:0>4}", .{@as(u16, c)});
                } else {
                    try out.append(allocator, c);
                }
            },
        }
    }
    try out.append(allocator, '"');
    return out.toOwnedSlice(allocator);
}

fn formatTomlScalar(allocator: std.mem.Allocator, raw: []const u8, force_string: bool) ![]u8 {
    const val = try tclUnquote(allocator, raw);
    defer allocator.free(val);

    if (!force_string) {
        if (std.ascii.eqlIgnoreCase(val, "true") or std.ascii.eqlIgnoreCase(val, "yes")) {
            return allocator.dupe(u8, "true");
        }
        if (std.ascii.eqlIgnoreCase(val, "false") or std.ascii.eqlIgnoreCase(val, "no")) {
            return allocator.dupe(u8, "false");
        }
        if (isTomlInt(val) or isTomlFloat(val)) {
            return allocator.dupe(u8, val);
        }
    }
    return formatTomlBasicString(allocator, val);
}

fn isTomlInt(s: []const u8) bool {
    if (s.len == 0) return false;
    var i: usize = 0;
    if (s[0] == '-') {
        if (s.len == 1) return false;
        i = 1;
    }
    if (s.len - i > 1 and s[i] == '0') return false; // leading zero invalid in TOML decimal int
    for (s[i..]) |c| {
        if (!std.ascii.isDigit(c)) return false;
    }
    _ = std.fmt.parseInt(i64, s, 10) catch return false;
    return true;
}

fn isTomlFloat(s: []const u8) bool {
    const dot = std.mem.indexOfScalar(u8, s, '.') orelse return false;
    if (dot == 0 or dot + 1 >= s.len) return false;
    return isTomlInt(s[0..dot]) and blk: {
        for (s[dot + 1 ..]) |c| {
            if (!std.ascii.isDigit(c)) break :blk false;
        }
        break :blk true;
    };
}

const KvPair = struct {
    key: []u8,
    toml_val: []u8,
};

const Converter = struct {
    allocator: std.mem.Allocator,
    no_comments: bool,
    modules: std.ArrayList([]u8) = .empty,
    servers: std.ArrayList([]u8) = .empty,
    channels_list: std.ArrayList([]u8) = .empty,
    chansets: std.ArrayList([]u8) = .empty, // serialized raw Tcl or parsed chanset lines
    log_entries: std.ArrayList([]u8) = .empty,
    listen_entries: std.ArrayList([]u8) = .empty,
    scripts: std.ArrayList([]u8) = .empty,
    help_files: std.ArrayList([]u8) = .empty,
    tcl_commands: std.ArrayList([]u8) = .empty,
    kv_sections: std.StringHashMapUnmanaged(std.ArrayList(KvPair)) = .{},
    warnings: std.ArrayList([]u8) = .empty,

    fn deinit(self: *Converter) void {
        for ([_]*std.ArrayList([]u8){
            &self.modules,
            &self.servers,
            &self.channels_list,
            &self.chansets,
            &self.log_entries,
            &self.listen_entries,
            &self.scripts,
            &self.help_files,
            &self.tcl_commands,
            &self.warnings,
        }) |list| {
            for (list.items) |it| self.allocator.free(it);
            list.deinit(self.allocator);
        }
        var it = self.kv_sections.iterator();
        while (it.next()) |e| {
            for (e.value_ptr.items) |kv| {
                self.allocator.free(kv.key);
                self.allocator.free(kv.toml_val);
            }
            e.value_ptr.deinit(self.allocator);
        }
        self.kv_sections.deinit(self.allocator);
    }

    fn addWarn(self: *Converter, lineno: usize, msg: []const u8) !void {
        const s = try std.fmt.allocPrint(self.allocator, "line {d}: {s}", .{ lineno, msg });
        try self.warnings.append(self.allocator, s);
    }

    /// Upsert (deduplicate last-write-wins so proto/toml.zig never sees DuplicateKey).
    fn setKv(self: *Converter, section: []const u8, key: []const u8, toml_val_owned: []u8) !void {
        errdefer self.allocator.free(toml_val_owned);
        const gop = try self.kv_sections.getOrPut(self.allocator, section);
        if (!gop.found_existing) {
            gop.value_ptr.* = .empty;
        }
        for (gop.value_ptr.items) |*kv| {
            if (std.mem.eql(u8, kv.key, key)) {
                self.allocator.free(kv.toml_val);
                kv.toml_val = toml_val_owned;
                return;
            }
        }
        const kdup = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(kdup);
        try gop.value_ptr.append(self.allocator, .{ .key = kdup, .toml_val = toml_val_owned });
    }

    fn formatServerEntry(self: *Converter, host: []const u8, port: []const u8, pw: []const u8) ![]u8 {
        const has_colon = std.mem.indexOfScalar(u8, host, ':') != null;
        const need_bracket = has_colon and host[0] != '[' and (port.len > 0 or pw.len > 0);
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.allocator);
        if (need_bracket) {
            try buf.append(self.allocator, '[');
            try buf.appendSlice(self.allocator, host);
            try buf.append(self.allocator, ']');
        } else {
            try buf.appendSlice(self.allocator, host);
        }
        if (port.len > 0) {
            try buf.append(self.allocator, ':');
            try buf.appendSlice(self.allocator, port);
            if (pw.len > 0) {
                try buf.append(self.allocator, ':');
                try buf.appendSlice(self.allocator, pw);
            }
        }
        return formatTomlBasicString(self.allocator, buf.items);
    }

    fn parse(self: *Converter, conf_text: []const u8) !void {
        var raw_lines: std.ArrayList([]const u8) = .empty;
        defer raw_lines.deinit(self.allocator);
        var lit = std.mem.splitScalar(u8, conf_text, '\n');
        while (lit.next()) |ln| {
            try raw_lines.append(self.allocator, std.mem.trimEnd(u8, ln, "\r"));
        }

        var idx: usize = 0;
        while (idx < raw_lines.items.len) {
            const start_lineno = idx + 1;
            var line_buf: std.ArrayList(u8) = .empty;
            defer line_buf.deinit(self.allocator);

            try line_buf.appendSlice(self.allocator, misc.rmSpace(raw_lines.items[idx]));
            idx += 1;

            if (line_buf.items.len == 0 or line_buf.items[0] == '#' or line_buf.items[0] == ';') {
                continue;
            }

            // Handle backslash continuation
            while (line_buf.items.len > 0 and line_buf.items[line_buf.items.len - 1] == '\\' and idx < raw_lines.items.len) {
                line_buf.shrinkRetainingCapacity(line_buf.items.len - 1);
                try line_buf.appendSlice(self.allocator, misc.rmSpace(raw_lines.items[idx]));
                idx += 1;
            }

            // Multi-line `{ ... }` Tcl blocks
            var depth = netBraceDepth(line_buf.items);
            while (depth > 0 and idx < raw_lines.items.len) {
                try line_buf.append(self.allocator, '\n');
                try line_buf.appendSlice(self.allocator, raw_lines.items[idx]);
                depth += netBraceDepth(raw_lines.items[idx]);
                idx += 1;
            }

            const logical = if (std.mem.indexOfScalar(u8, line_buf.items, '\n') == null)
                stripTclInlineComment(misc.rmSpace(line_buf.items))
            else
                misc.rmSpace(line_buf.items);

            if (logical.len == 0 or logical[0] == '#' or logical[0] == ';') continue;

            // Tokenize top-level words if possible
            var toks = try channels.splitTclTokens(self.allocator, logical);
            defer {
                for (toks.items) |t| self.allocator.free(t);
                toks.deinit(self.allocator);
            }
            if (toks.items.len == 0) continue;

            const cmd = toks.items[0];

            // Skip source-directory guard `if {[file exists ...]} { die ... }` and `die ...`
            if (std.mem.eql(u8, cmd, "die")) continue;
            if (std.mem.eql(u8, cmd, "if") and std.mem.indexOf(u8, logical, "die ") != null) continue;

            if (std.mem.eql(u8, cmd, "set") and toks.items.len >= 3) {
                const varname = toks.items[1];
                // Special legacy `set servers { ... }` list (strip # comments per line)
                if (std.mem.eql(u8, varname, "servers")) {
                    var line_it = std.mem.splitScalar(u8, toks.items[2], '\n');
                    while (line_it.next()) |sline_raw| {
                        const no_hash = if (std.mem.indexOfScalar(u8, sline_raw, '#')) |hp| sline_raw[0..hp] else sline_raw;
                        var sit = std.mem.tokenizeAny(u8, no_hash, " \t\r");
                        while (sit.next()) |s_entry| {
                            try self.servers.append(self.allocator, try formatTomlBasicString(self.allocator, s_entry));
                        }
                    }
                    continue;
                }
                const is_force_str = std.mem.eql(u8, varname, "nick") or
                    std.mem.eql(u8, varname, "altnick") or
                    std.mem.eql(u8, varname, "realname") or
                    std.mem.eql(u8, varname, "username") or
                    std.mem.eql(u8, varname, "admin") or
                    std.mem.eql(u8, varname, "network") or
                    std.mem.eql(u8, varname, "owner") or
                    std.mem.eql(u8, varname, "botnet-nick") or
                    std.mem.eql(u8, varname, "userfile") or
                    std.mem.eql(u8, varname, "chanfile") or
                    std.mem.eql(u8, varname, "notefile") or
                    std.mem.eql(u8, varname, "offset") or
                    std.mem.eql(u8, varname, "logfile-suffix");
                const toml_v = try formatTomlScalar(self.allocator, toks.items[2], is_force_str);
                if (lookupVarMap(varname)) |mapping| {
                    try self.setKv(mapping.section, mapping.toml_key, toml_v);
                } else {
                    const key = try sanitizeTomlKey(self.allocator, varname);
                    defer self.allocator.free(key);
                    try self.setKv("other", key, toml_v);
                    const warn = try std.fmt.allocPrint(self.allocator, "Unknown variable '{s}' -> [other].{s}", .{ varname, key });
                    defer self.allocator.free(warn);
                    try self.addWarn(start_lineno, warn);
                }
            } else if (std.mem.eql(u8, cmd, "loadmodule") and toks.items.len >= 2) {
                try self.modules.append(self.allocator, try formatTomlBasicString(self.allocator, toks.items[1]));
            } else if (std.mem.eql(u8, cmd, "server") and toks.items.len >= 3 and std.mem.eql(u8, toks.items[1], "add")) {
                const host = toks.items[2];
                const port = if (toks.items.len >= 4) toks.items[3] else "";
                const pw = if (toks.items.len >= 5) toks.items[4] else "";
                try self.servers.append(self.allocator, try self.formatServerEntry(host, port, pw));
            } else if (std.mem.eql(u8, cmd, "channel") and toks.items.len >= 3 and std.mem.eql(u8, toks.items[1], "add")) {
                try self.channels_list.append(self.allocator, try formatTomlBasicString(self.allocator, toks.items[2]));
                if (toks.items.len >= 4 and misc.rmSpace(toks.items[3]).len > 0) {
                    try self.tcl_commands.append(self.allocator, try formatTomlBasicString(self.allocator, logical));
                }
            } else if (std.mem.eql(u8, cmd, "logfile") and toks.items.len >= 4) {
                const entry = try std.fmt.allocPrint(self.allocator, "{s} {s} {s}", .{ toks.items[1], toks.items[2], toks.items[3] });
                defer self.allocator.free(entry);
                try self.log_entries.append(self.allocator, try formatTomlBasicString(self.allocator, entry));
            } else if (std.mem.eql(u8, cmd, "listen") and toks.items.len >= 3) {
                try self.listen_entries.append(self.allocator, try formatTomlBasicString(self.allocator, logical));
            } else if (std.mem.eql(u8, cmd, "source") and toks.items.len >= 2) {
                try self.scripts.append(self.allocator, try formatTomlBasicString(self.allocator, toks.items[1]));
            } else if (std.mem.eql(u8, cmd, "pysource") and toks.items.len >= 2) {
                try self.scripts.append(self.allocator, try formatTomlBasicString(self.allocator, toks.items[1]));
            } else if (std.mem.eql(u8, cmd, "loadhelp") and toks.items.len >= 2) {
                try self.help_files.append(self.allocator, try formatTomlBasicString(self.allocator, toks.items[1]));
            } else {
                // Any remaining Tcl (bind, unbind, proc, if, setudef, addlang, channel set, ...)
                try self.tcl_commands.append(self.allocator, try formatTomlBasicString(self.allocator, logical));
            }
        }
    }

    fn writeTomlArraySection(out: *std.ArrayList(u8), allocator: std.mem.Allocator, sec: []const u8, key: []const u8, items: []const []u8) !void {
        if (items.len == 0) return;
        try out.print(allocator, "[{s}]\n{s} = [\n", .{ sec, key });
        for (items) |it| {
            try out.print(allocator, "  {s},\n", .{it});
        }
        try out.appendSlice(allocator, "]\n\n");
    }

    fn render(self: *const Converter) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.allocator);

        if (!self.no_comments) {
            try out.appendSlice(self.allocator, "# Zigdrop TOML configuration file\n# Converted from legacy .conf by Zigdrop conf2toml\n\n");
        }

        for (SECTION_ORDER) |sec| {
            if (std.mem.eql(u8, sec, "modules")) {
                try writeTomlArraySection(&out, self.allocator, "modules", "load", self.modules.items);
                continue;
            }
            if (std.mem.eql(u8, sec, "servers")) {
                try writeTomlArraySection(&out, self.allocator, "servers", "list", self.servers.items);
                continue;
            }
            if (std.mem.eql(u8, sec, "channels")) {
                const kvs = self.kv_sections.get("channels");
                if (self.channels_list.items.len > 0 or (kvs != null and kvs.?.items.len > 0)) {
                    try out.appendSlice(self.allocator, "[channels]\n");
                    if (self.channels_list.items.len > 0) {
                        try out.appendSlice(self.allocator, "list = [\n");
                        for (self.channels_list.items) |c| {
                            try out.print(self.allocator, "  {s},\n", .{c});
                        }
                        try out.appendSlice(self.allocator, "]\n");
                    }
                    if (kvs) |list| {
                        for (list.items) |kv| {
                            try out.print(self.allocator, "{s} = {s}\n", .{ kv.key, kv.toml_val });
                        }
                    }
                    try out.append(self.allocator, '\n');
                }
                continue;
            }
            if (std.mem.eql(u8, sec, "logging")) {
                const kvs = self.kv_sections.get("logging");
                if (self.log_entries.items.len > 0 or (kvs != null and kvs.?.items.len > 0)) {
                    try out.appendSlice(self.allocator, "[logging]\n");
                    if (kvs) |list| {
                        for (list.items) |kv| {
                            try out.print(self.allocator, "{s} = {s}\n", .{ kv.key, kv.toml_val });
                        }
                    }
                    if (self.log_entries.items.len > 0) {
                        try out.appendSlice(self.allocator, "entries = [\n");
                        for (self.log_entries.items) |ent| {
                            try out.print(self.allocator, "  {s},\n", .{ent});
                        }
                        try out.appendSlice(self.allocator, "]\n");
                    }
                    try out.append(self.allocator, '\n');
                }
                continue;
            }
            if (std.mem.eql(u8, sec, "network")) {
                const kvs = self.kv_sections.get("network");
                if (self.listen_entries.items.len > 0 or (kvs != null and kvs.?.items.len > 0)) {
                    try out.appendSlice(self.allocator, "[network]\n");
                    if (kvs) |list| {
                        for (list.items) |kv| {
                            try out.print(self.allocator, "{s} = {s}\n", .{ kv.key, kv.toml_val });
                        }
                    }
                    if (self.listen_entries.items.len > 0) {
                        try out.appendSlice(self.allocator, "listen = [\n");
                        for (self.listen_entries.items) |ent| {
                            try out.print(self.allocator, "  {s},\n", .{ent});
                        }
                        try out.appendSlice(self.allocator, "]\n");
                    }
                    try out.append(self.allocator, '\n');
                }
                continue;
            }
            if (std.mem.eql(u8, sec, "scripts")) {
                try writeTomlArraySection(&out, self.allocator, "scripts", "load", self.scripts.items);
                continue;
            }
            if (std.mem.eql(u8, sec, "help")) {
                try writeTomlArraySection(&out, self.allocator, "help", "load", self.help_files.items);
                continue;
            }
            if (std.mem.eql(u8, sec, "tcl")) {
                const kvs = self.kv_sections.get("tcl");
                if ((kvs != null and kvs.?.items.len > 0) or self.tcl_commands.items.len > 0) {
                    try out.appendSlice(self.allocator, "[tcl]\n");
                    if (kvs) |list| {
                        for (list.items) |kv| {
                            if (isValidBareKey(kv.key)) {
                                try out.print(self.allocator, "{s} = {s}\n", .{ kv.key, kv.toml_val });
                            } else {
                                const qk = try formatTomlBasicString(self.allocator, kv.key);
                                defer self.allocator.free(qk);
                                try out.print(self.allocator, "{s} = {s}\n", .{ qk, kv.toml_val });
                            }
                        }
                    }
                    if (self.tcl_commands.items.len > 0) {
                        try out.appendSlice(self.allocator, "commands = [\n");
                        for (self.tcl_commands.items) |it| {
                            try out.print(self.allocator, "  {s},\n", .{it});
                        }
                        try out.appendSlice(self.allocator, "]\n");
                    }
                    try out.append(self.allocator, '\n');
                }
                continue;
            }

            if (self.kv_sections.get(sec)) |list| {
                if (list.items.len > 0) {
                    try out.print(self.allocator, "[{s}]\n", .{sec});
                    for (list.items) |kv| {
                        if (isValidBareKey(kv.key)) {
                            try out.print(self.allocator, "{s} = {s}\n", .{ kv.key, kv.toml_val });
                        } else {
                            const qk = try formatTomlBasicString(self.allocator, kv.key);
                            defer self.allocator.free(qk);
                            try out.print(self.allocator, "{s} = {s}\n", .{ qk, kv.toml_val });
                        }
                    }
                    try out.append(self.allocator, '\n');
                }
            }
        }
        return out.toOwnedSlice(self.allocator);
    }
};

pub fn convert(allocator: std.mem.Allocator, conf_text: []const u8, opts: ConvertOptions) !ConvertResult {
    var conv = Converter{
        .allocator = allocator,
        .no_comments = !opts.include_comments,
    };
    defer conv.deinit();

    try conv.parse(conf_text);
    const toml_text = try conv.render();
    errdefer allocator.free(toml_text);

    var warns: std.ArrayList([]u8) = .empty;
    errdefer {
        for (warns.items) |w| allocator.free(w);
        warns.deinit(allocator);
    }
    for (conv.warnings.items) |w| {
        try warns.append(allocator, try allocator.dupe(u8, w));
    }

    return .{
        .allocator = allocator,
        .toml = toml_text,
        .warnings = warns,
    };
}

pub fn convertFile(allocator: std.mem.Allocator, in_path: []const u8, out_path: []const u8, opts: ConvertOptions) !ConvertResult {
    const conf_text = try backend.readFileAlloc(allocator, in_path, 16 * 1024 * 1024);
    defer allocator.free(conf_text);
    var res = try convert(allocator, conf_text, opts);
    errdefer res.deinit();
    try backend.atomicWriteFile(allocator, out_path, res.toml, 0o644);
    return res;
}

// ---------------------------------------------------------------------------
// Tests (verifies conversion against real repo .conf files & proto/toml.zig)
// ---------------------------------------------------------------------------

const toml_parser = @import("../proto/toml.zig");

test "conf2toml converts unit directives including IPv6 servers, duplicate keys, and multiline Tcl" {
    const a = std.testing.allocator;
    const sample =
        \\#! /usr/bin/env eggdrop
        \\loadmodule pbkdf2
        \\loadmodule channels
        \\set nick "FirstNick"
        \\set nick "FinalNick"
        \\set max-logs 5 ;# trailing comment is Tcl-invalid without ; so ; comment
        \\set max-logs 8 ; inline comment
        \\server add 2001:db8::1 +6697 s3cr3t
        \\channel add #zigdrop { +bitch -greet }
        \\listen +5555 all
        \\logfile mco * "logs/eggdrop.log"
        \\source scripts/alltools.tcl
        \\pysource scripts/bot.py
        \\proc evnt:init {type} {
        \\  putquick "MODE $nick +i"
        \\}
    ;
    var res = try convert(a, sample, .{});
    defer res.deinit();

    var doc = try toml_parser.parse(a, res.toml);
    defer doc.deinit(a);

    try std.testing.expectEqualStrings("FinalNick", doc.getString("bot.nick").?);
    try std.testing.expectEqual(@as(i64, 8), doc.getInt("logging.max_logs").?);
    const srvs = doc.getArray("servers.list").?;
    try std.testing.expectEqualStrings("[2001:db8::1]:+6697:s3cr3t", srvs[0].string);
    const listen_arr = doc.getArray("network.listen").?;
    try std.testing.expectEqualStrings("listen +5555 all", listen_arr[0].string);
    const cmds = doc.getArray("tcl.commands").?;
    try std.testing.expectEqual(@as(usize, 2), cmds.len);
}

test "conf2toml converts real repo eggdrop-basic.conf, eggdrop.conf, and eggdrop-test.conf into valid TOML" {
    const a = std.testing.allocator;
    for ([_][]const u8{ "../eggdrop-basic.conf", "../eggdrop.conf", "../eggdrop-test.conf" }) |path| {
        const text = backend.readFileAlloc(a, path, 4 * 1024 * 1024) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer a.free(text);

        var res = try convert(a, text, .{});
        defer res.deinit();

        var doc = try toml_parser.parse(a, res.toml);
        defer doc.deinit(a);

        try std.testing.expect(doc.getString("bot.nick") != null);
        try std.testing.expect(doc.getArray("modules.load") != null);
    }
}

test "conf2toml strips comments in set servers and preserves integer 0/1 scalars cleanly" {
    const a = std.testing.allocator;
    const legacy =
        \\set nick "LegacyBot"
        \\set userfile "legacy.user"
        \\set max-logsize 0
        \\set kick-method 1
        \\set servers {
        \\  # commented.invalid:6667
        \\  irc.one.example:6667 # inline comment
        \\  irc.two.example:+6697
        \\}
    ;
    var res = try convert(a, legacy, .{});
    defer res.deinit();

    var doc = try toml_parser.parse(a, res.toml);
    defer doc.deinit(a);

    try std.testing.expectEqual(@as(i64, 0), doc.getInt("logging.max_logsize").?);
    try std.testing.expectEqual(@as(i64, 1), doc.getInt("irc.kick_method").?);
    const srvs = doc.getArray("servers.list").?;
    try std.testing.expectEqual(@as(usize, 2), srvs.len);
    try std.testing.expectEqualStrings("irc.one.example:6667", srvs[0].string);
    try std.testing.expectEqualStrings("irc.two.example:+6697", srvs[1].string);
}
