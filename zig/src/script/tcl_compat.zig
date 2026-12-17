// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Tcl 9.1 Semantics & Tcl 8.x Compatibility Layer
//!
//! Provides version policy, per-script compatibility scopes, numeric parsing
//! (Tcl 9.0 underscores + decimal leading zeros vs Tcl 8.x octal leading zeros),
//! tilde path expansion, strict/replace/tcl8 I/O encoding profiles, and TIP #268
//! `package vsatisfies` / `package require` version satisfaction.

const std = @import("std");
const builtin = @import("builtin");

pub const Allocator = std.mem.Allocator;

pub const TCL_VERSION = "9.1";
pub const TCL_PATCH_LEVEL = "9.1.0";
pub const TCL8_VERSION = "8.6";
pub const TCL8_PATCH_LEVEL = "8.6.18";

pub const CompatMode = enum {
    auto,
    tcl9_strict,
    tcl8,
};

pub fn parseCompatMode(s: []const u8) ?CompatMode {
    const trimmed = std.mem.trim(u8, s, " \t\r\n");
    if (std.ascii.eqlIgnoreCase(trimmed, "auto")) return .auto;
    if (std.ascii.eqlIgnoreCase(trimmed, "tcl9") or
        std.ascii.eqlIgnoreCase(trimmed, "tcl9_strict") or
        std.ascii.eqlIgnoreCase(trimmed, "strict") or
        std.mem.eql(u8, trimmed, "9") or
        std.mem.eql(u8, trimmed, "9.0") or
        std.mem.eql(u8, trimmed, "9.1"))
    {
        return .tcl9_strict;
    }
    if (std.ascii.eqlIgnoreCase(trimmed, "tcl8") or
        std.ascii.eqlIgnoreCase(trimmed, "legacy") or
        std.mem.eql(u8, trimmed, "8") or
        std.mem.eql(u8, trimmed, "8.6"))
    {
        return .tcl8;
    }
    return null;
}

pub const EncodingProfile = enum {
    strict,
    replace,
    tcl8,

    pub fn parse(s: []const u8) ?EncodingProfile {
        if (std.mem.eql(u8, s, "strict")) return .strict;
        if (std.mem.eql(u8, s, "replace")) return .replace;
        if (std.mem.eql(u8, s, "tcl8")) return .tcl8;
        return null;
    }

    pub fn name(self: EncodingProfile) []const u8 {
        return @tagName(self);
    }
};

pub const CompatFlags = struct {
    package_tcl8_shim: bool = true,
    legacy_octal: bool = false,
    tilde_expand: bool = true,
    permissive_io_encoding: bool = true,
    legacy_commands: bool = true,
    global_ns_fallback: bool = true,
    emulate_tcl8_version: bool = false,

    pub fn forMode(mode: CompatMode) CompatFlags {
        return switch (mode) {
            .auto => .{
                .package_tcl8_shim = true,
                .legacy_octal = false,
                .tilde_expand = true,
                .permissive_io_encoding = true,
                .legacy_commands = true,
                .global_ns_fallback = true,
                .emulate_tcl8_version = false,
            },
            .tcl9_strict => .{
                .package_tcl8_shim = false,
                .legacy_octal = false,
                .tilde_expand = false,
                .permissive_io_encoding = false,
                .legacy_commands = false,
                .global_ns_fallback = false,
                .emulate_tcl8_version = false,
            },
            .tcl8 => .{
                .package_tcl8_shim = true,
                .legacy_octal = true,
                .tilde_expand = true,
                .permissive_io_encoding = true,
                .legacy_commands = true,
                .global_ns_fallback = true,
                .emulate_tcl8_version = true,
            },
        };
    }

    pub fn anyActive(self: CompatFlags) bool {
        return self.package_tcl8_shim or
            self.legacy_octal or
            self.tilde_expand or
            self.permissive_io_encoding or
            self.legacy_commands or
            self.global_ns_fallback or
            self.emulate_tcl8_version;
    }
};

pub const DetectResult = struct {
    mode: CompatMode,
    reason: []const u8,
    encoding_profile: EncodingProfile,
    confidence: []const u8 = "default",
    tcl9_score: u32 = 0,
    tcl8_score: u32 = 0,
    non_utf8: bool = false,
};

pub const ScriptDetectEntry = struct {
    path: []u8,
    mode: CompatMode,
    reason: []const u8,
};

pub const CompatState = struct {
    mode: CompatMode = .auto,
    base_flags: CompatFlags = CompatFlags.forMode(.auto),
    scopes: std.ArrayList(CompatFlags) = .empty,
    legacy_scripts: std.ArrayList([]u8) = .empty,
    detected_scripts: std.ArrayList(ScriptDetectEntry) = .empty,

    pub fn deinit(self: *CompatState, allocator: Allocator) void {
        self.scopes.deinit(allocator);
        for (self.legacy_scripts.items) |s| allocator.free(s);
        self.legacy_scripts.deinit(allocator);
        for (self.detected_scripts.items) |e| allocator.free(e.path);
        self.detected_scripts.deinit(allocator);
    }

    pub fn recordDetection(self: *CompatState, allocator: Allocator, path: []const u8, mode: CompatMode, reason: []const u8) !void {
        const label = if (path.len > 0) path else "<eval>";
        if (mode == .tcl8) {
            var seen = false;
            for (self.legacy_scripts.items) |existing| {
                if (std.mem.eql(u8, existing, label)) {
                    seen = true;
                    break;
                }
            }
            if (!seen) try self.legacy_scripts.append(allocator, try allocator.dupe(u8, label));
        }
        for (self.detected_scripts.items) |*entry| {
            if (std.mem.eql(u8, entry.path, label)) {
                entry.mode = mode;
                entry.reason = reason;
                return;
            }
        }
        try self.detected_scripts.append(allocator, .{
            .path = try allocator.dupe(u8, label),
            .mode = mode,
            .reason = reason,
        });
    }

    pub fn setMode(self: *CompatState, mode: CompatMode) void {
        self.mode = mode;
        self.base_flags = CompatFlags.forMode(mode);
    }

    pub fn activeFlags(self: *const CompatState) CompatFlags {
        if (self.scopes.items.len > 0) {
            return self.scopes.items[self.scopes.items.len - 1];
        }
        return self.base_flags;
    }

    pub fn activeFlagsPtr(self: *CompatState) *CompatFlags {
        if (self.scopes.items.len > 0) {
            return &self.scopes.items[self.scopes.items.len - 1];
        }
        return &self.base_flags;
    }

    pub fn effectiveVersion(self: *const CompatState) []const u8 {
        return if (self.activeFlags().emulate_tcl8_version) TCL8_VERSION else TCL_VERSION;
    }

    pub fn effectivePatchLevel(self: *const CompatState) []const u8 {
        return if (self.activeFlags().emulate_tcl8_version) TCL8_PATCH_LEVEL else TCL_PATCH_LEVEL;
    }

    pub fn defaultProfile(self: *const CompatState) EncodingProfile {
        return if (self.activeFlags().permissive_io_encoding) .tcl8 else .strict;
    }

    pub fn pushScope(self: *CompatState, allocator: Allocator, flags: CompatFlags) !void {
        try self.scopes.append(allocator, flags);
    }

    pub fn popScope(self: *CompatState) void {
        if (self.scopes.items.len > 0) {
            _ = self.scopes.pop();
        }
    }

    pub fn activateTcl8InCurrentScope(self: *CompatState, allocator: Allocator, script_name: []const u8) !void {
        // When invoked inside an active scope (`source` or `tcl::compat eval`), restrict
        // Tcl 8.x quirks (`legacy_octal`, `emulate_tcl8_version`) to that scope so the
        // surrounding Tcl 9.1 interpreter stays clean. Outside a scope, enable shims safely.
        if (self.scopes.items.len > 0) {
            const top = &self.scopes.items[self.scopes.items.len - 1];
            top.legacy_octal = true;
            top.tilde_expand = true;
            top.permissive_io_encoding = true;
            top.legacy_commands = true;
            top.global_ns_fallback = true;
            top.emulate_tcl8_version = true;
        } else {
            self.base_flags.tilde_expand = true;
            self.base_flags.permissive_io_encoding = true;
            self.base_flags.legacy_commands = true;
            self.base_flags.global_ns_fallback = true;
        }

        const label = if (script_name.len > 0) script_name else "<eval>";
        for (self.legacy_scripts.items) |existing| {
            if (std.mem.eql(u8, existing, label)) return;
        }
        try self.legacy_scripts.append(allocator, try allocator.dupe(u8, label));
    }
};

// ---------------------------------------------------------------------------
// Tcl 9.1 Numeric Parsing (underscores + explicit 0d/0o/0b/0x prefixes)
// ---------------------------------------------------------------------------

fn stripValidUnderscores(out: []u8, digits: []const u8, radix: u8) ?[]const u8 {
    if (digits.len == 0) return null;
    if (digits[0] == '_' or digits[digits.len - 1] == '_') return null;
    var len: usize = 0;
    var prev_us = false;
    for (digits) |c| {
        if (c == '_') {
            if (prev_us) return null;
            prev_us = true;
            continue;
        }
        prev_us = false;
        if (!isDigitForRadix(c, radix)) return null;
        if (len >= out.len) return null;
        out[len] = c;
        len += 1;
    }
    if (len == 0) return null;
    return out[0..len];
}

fn isDigitForRadix(c: u8, radix: u8) bool {
    return switch (radix) {
        2 => c == '0' or c == '1',
        8 => c >= '0' and c <= '7',
        10 => c >= '0' and c <= '9',
        16 => (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f') or (c >= 'A' and c <= 'F'),
        else => false,
    };
}

pub fn parseTclInt(raw: []const u8, legacy_octal: bool) ?i64 {
    const t = std.mem.trim(u8, raw, " \t\r\n");
    if (t.len == 0) return null;

    var idx: usize = 0;
    var neg = false;
    if (t[idx] == '-') {
        neg = true;
        idx += 1;
    } else if (t[idx] == '+') {
        idx += 1;
    }
    if (idx >= t.len) return null;

    var rest = t[idx..];
    var radix: u8 = 10;
    if (rest.len >= 2 and rest[0] == '0') {
        switch (rest[1]) {
            'x', 'X' => {
                radix = 16;
                rest = rest[2..];
            },
            'b', 'B' => {
                radix = 2;
                rest = rest[2..];
            },
            'o', 'O' => {
                radix = 8;
                rest = rest[2..];
            },
            'd', 'D' => {
                radix = 10;
                rest = rest[2..];
            },
            else => {
                if (legacy_octal) radix = 8;
            },
        }
    }

    var buf: [256]u8 = undefined;
    const cleaned = stripValidUnderscores(&buf, rest, radix) orelse return null;
    const mag = std.fmt.parseInt(u64, cleaned, radix) catch return null;
    if (neg) {
        if (mag == (@as(u64, 1) << 63)) return std.math.minInt(i64);
        if (mag > (@as(u64, 1) << 63)) return null;
        return -@as(i64, @intCast(mag));
    }
    if (mag > @as(u64, std.math.maxInt(i64))) return null;
    return @intCast(mag);
}

pub fn parseTclFloat(raw: []const u8) ?f64 {
    const t = std.mem.trim(u8, raw, " \t\r\n");
    if (t.len == 0) return null;
    if (t[0] == '_' or t[t.len - 1] == '_') return null;

    var buf: [256]u8 = undefined;
    var len: usize = 0;
    var prev_us = false;
    for (t, 0..) |c, i| {
        if (c == '_') {
            if (prev_us or i == 0 or i + 1 >= t.len) return null;
            if (!std.ascii.isDigit(t[i - 1]) or !std.ascii.isDigit(t[i + 1])) return null;
            prev_us = true;
            continue;
        }
        prev_us = false;
        if (len >= buf.len) return null;
        buf[len] = c;
        len += 1;
    }
    if (len == 0) return null;
    // Reject bare integer-looking hex/binary/octal unless NaN/Inf/float
    if (std.mem.indexOfAny(u8, buf[0..len], "xXbBoOdD") != null and
        !std.ascii.eqlIgnoreCase(buf[0..len], "inf") and
        !std.ascii.eqlIgnoreCase(buf[0..len], "+inf") and
        !std.ascii.eqlIgnoreCase(buf[0..len], "-inf") and
        !std.ascii.eqlIgnoreCase(buf[0..len], "infinity") and
        !std.ascii.eqlIgnoreCase(buf[0..len], "nan"))
    {
        // Only allow exponent 'e'/'E' or hex/etc; std.fmt handles normal scientific floats
        if (std.mem.indexOfAny(u8, buf[0..len], "xXoObB") != null) return null;
    }
    return std.fmt.parseFloat(f64, buf[0..len]) catch null;
}

// ---------------------------------------------------------------------------
// Environment & Tilde Path Expansion
// ---------------------------------------------------------------------------

pub fn getEnvAlloc(allocator: Allocator, key: []const u8) !?[]u8 {
    if (comptime builtin.is_test) {
        if (comptime builtin.os.tag == .windows) return null;
        if (std.testing.environ.getPosix(key)) |v| {
            return try allocator.dupe(u8, v);
        }
        return null;
    }
    if (comptime builtin.link_libc) {
        const key_z = try allocator.allocSentinel(u8, key.len, 0);
        defer allocator.free(key_z);
        @memcpy(key_z, key);
        if (std.c.getenv(key_z.ptr)) |ptr| {
            return try allocator.dupe(u8, std.mem.span(ptr));
        }
        return null;
    }
    if (comptime builtin.os.tag == .linux) {
        const fd = std.posix.openat(std.posix.AT.FDCWD, "/proc/self/environ", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch return null;
        defer _ = std.posix.system.close(fd);
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        var buf: [4096]u8 = undefined;
        while (data.items.len < 512 * 1024) {
            const n = std.posix.read(fd, &buf) catch break;
            if (n == 0) break;
            try data.appendSlice(allocator, buf[0..n]);
        }
        var it = std.mem.splitScalar(u8, data.items, 0);
        while (it.next()) |entry| {
            if (entry.len > key.len and entry[key.len] == '=' and std.mem.eql(u8, entry[0..key.len], key)) {
                return try allocator.dupe(u8, entry[key.len + 1 ..]);
            }
        }
    }
    return null;
}

pub fn expandTildeAlloc(allocator: Allocator, path: []const u8) ![]u8 {
    if (path.len == 0 or path[0] != '~') return allocator.dupe(u8, path);

    if (path.len == 1 or path[1] == '/') {
        const home_opt = try getEnvAlloc(allocator, "HOME");
        defer if (home_opt) |h| allocator.free(h);
        const home = home_opt orelse "/";
        if (path.len == 1) return allocator.dupe(u8, home);
        const trimmed_home = std.mem.trimEnd(u8, home, "/");
        return std.fmt.allocPrint(allocator, "{s}/{s}", .{ trimmed_home, path[2..] });
    }

    const slash = std.mem.indexOfScalar(u8, path, '/');
    if (slash) |idx| {
        const user = path[1..idx];
        return std.fmt.allocPrint(allocator, "/home/{s}/{s}", .{ user, path[idx + 1 ..] });
    }
    return std.fmt.allocPrint(allocator, "/home/{s}", .{path[1..]});
}

// ---------------------------------------------------------------------------
// I/O Encoding Profiles (Tcl 9 strict vs replace vs Tcl 8 tcl8)
// ---------------------------------------------------------------------------

pub fn isValidStrictUtf8(bytes: []const u8) bool {
    var i: usize = 0;
    while (i < bytes.len) {
        const seq_len = std.unicode.utf8ByteSequenceLength(bytes[i]) catch return false;
        if (i + seq_len > bytes.len) return false;
        _ = std.unicode.utf8Decode(bytes[i .. i + seq_len]) catch return false;
        i += seq_len;
    }
    return true;
}

pub fn applyEncodingProfile(allocator: Allocator, bytes: []const u8, profile: EncodingProfile) ![]u8 {
    switch (profile) {
        .tcl8 => return allocator.dupe(u8, bytes),
        .strict => {
            if (!isValidStrictUtf8(bytes)) return error.InvalidUtf8;
            return allocator.dupe(u8, bytes);
        },
        .replace => {
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            var i: usize = 0;
            while (i < bytes.len) {
                const seq_len_opt: ?u3 = std.unicode.utf8ByteSequenceLength(bytes[i]) catch null;
                if (seq_len_opt) |seq_len| {
                    if (i + seq_len <= bytes.len) {
                        if (std.unicode.utf8Decode(bytes[i .. i + seq_len])) |_| {
                            try out.appendSlice(allocator, bytes[i .. i + seq_len]);
                            i += seq_len;
                            continue;
                        } else |_| {}
                    }
                }
                // Invalid byte -> U+FFFD
                try out.appendSlice(allocator, "\xef\xbf\xbd");
                i += 1;
            }
            return out.toOwnedSlice(allocator);
        },
    }
}

// ---------------------------------------------------------------------------
// Package Versioning (TIP #268 ranges + Tcl 8.x Compatibility Check)
// ---------------------------------------------------------------------------

pub fn cmpDottedVersions(a: []const u8, b: []const u8) std.math.Order {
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

pub fn majorVersion(v: []const u8) u64 {
    var it = std.mem.splitScalar(u8, v, '.');
    const first = it.next() orelse return 0;
    return std.fmt.parseInt(u64, first, 10) catch 0;
}

pub fn versionSatisfiesOne(version: []const u8, req: []const u8, exact: bool) bool {
    if (req.len == 0) return true;
    if (exact) return cmpDottedVersions(version, req) == .eq;

    if (std.mem.indexOfScalar(u8, req, '-')) |dash| {
        const min_part = req[0..dash];
        const max_part = req[dash + 1 ..];
        if (min_part.len > 0 and cmpDottedVersions(version, min_part) == .lt) {
            return false;
        }
        if (max_part.len == 0) {
            return true;
        }
        // TIP #268: upper bound is exclusive (`version < max_part`)
        return cmpDottedVersions(version, max_part) == .lt;
    }

    return cmpDottedVersions(version, req) != .lt and majorVersion(version) == majorVersion(req);
}

pub fn versionSatisfies(version: []const u8, reqs: []const []const u8, exact: bool) bool {
    if (reqs.len == 0) return true;
    for (reqs) |r| {
        if (versionSatisfiesOne(version, r, exact)) return true;
    }
    return false;
}

pub fn isLegacyTcl8Req(reqs: []const []const u8) bool {
    if (reqs.len == 0) return false;
    for (reqs) |r| {
        const dash = std.mem.indexOfScalar(u8, r, '-');
        const min_part = if (dash) |d| r[0..d] else r;
        if (majorVersion(min_part) == 8 and versionSatisfiesOne(TCL8_PATCH_LEVEL, r, false)) {
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// Static & Structural Tcl 8.x vs Tcl 9.1 Auto-Detector
// ---------------------------------------------------------------------------

fn trimCmdToken(tok: []const u8) []const u8 {
    return std.mem.trim(u8, tok, " \t\r\n[]{}\";");
}

fn hasUnderscoreNum(tok: []const u8) bool {
    if (tok.len < 3 or tok[0] < '0' or tok[0] > '9') return false;
    if (std.mem.indexOfScalar(u8, tok, '_') == null) return false;
    return parseTclInt(tok, false) != null or parseTclFloat(tok) != null;
}

fn isTcl9DecimalLeadingZero(tok: []const u8) bool {
    const t = std.mem.trim(u8, tok, " \t\r\n+-(){}[]");
    if (t.len < 2 or t[0] != '0') return false;
    if (!std.ascii.isDigit(t[1])) return false;
    var has_8_or_9 = false;
    for (t) |c| {
        if (c < '0' or c > '9') return false;
        if (c == '8' or c == '9') has_8_or_9 = true;
    }
    return has_8_or_9;
}

fn isLegacyZeroOctalToken(tok: []const u8) bool {
    const t = std.mem.trim(u8, tok, " \t\r\n+-(){}[]");
    if (t.len < 2 or t[0] != '0') return false;
    if (!std.ascii.isDigit(t[1])) return false;
    var has_nonzero = false;
    for (t) |c| {
        if (c < '0' or c > '7') return false;
        if (c != '0') has_nonzero = true;
    }
    return has_nonzero;
}

fn scanExprSegmentTokens(expr_seg: []const u8, tcl8_score: *u32, tcl9_score: *u32, tcl8_reason: *[]const u8, tcl9_reason: *[]const u8) void {
    var it = std.mem.tokenizeAny(u8, expr_seg, " \t\r\n+-*/%<>=!&|^~?:(),{}[]");
    while (it.next()) |tok| {
        if (tok.len >= 3 and tok[0] == '0' and (tok[1] == 'd' or tok[1] == 'D' or tok[1] == 'o' or tok[1] == 'O')) {
            if (tcl9_score.* == 0) tcl9_reason.* = "Tcl 9 numeric literal";
            tcl9_score.* += 2;
        } else if (hasUnderscoreNum(tok)) {
            if (tcl9_score.* == 0) tcl9_reason.* = "Tcl 9 numeric literal";
            tcl9_score.* += 2;
        } else if (isTcl9DecimalLeadingZero(tok)) {
            if (tcl9_score.* == 0) tcl9_reason.* = "Tcl 9 decimal leading zero";
            tcl9_score.* += 2;
        } else if (isLegacyZeroOctalToken(tok)) {
            if (tcl8_score.* == 0) tcl8_reason.* = "legacy octal literal";
            tcl8_score.* += 2;
        }
    }
}

const DetectCtx = struct {
    tcl8_score: u32 = 0,
    tcl9_score: u32 = 0,
    tcl8_reason: []const u8 = "Tcl 8.x constructs",
    tcl9_reason: []const u8 = "Tcl 9.1 features",
    explicit_tcl8: bool = false,
    explicit_tcl9: bool = false,
    polyfills: [32][]const u8 = undefined,
    polyfill_count: usize = 0,

    fn addPolyfill(self: *DetectCtx, raw_name: []const u8) void {
        const pname = std.mem.trimStart(u8, trimCmdToken(raw_name), ":");
        if (std.mem.eql(u8, pname, "lremove") or
            std.mem.eql(u8, pname, "lpop") or
            std.mem.eql(u8, pname, "ledit") or
            std.mem.eql(u8, pname, "lseq") or
            std.mem.eql(u8, pname, "lfilter") or
            std.mem.eql(u8, pname, "const") or
            std.mem.eql(u8, pname, "readFile") or
            std.mem.eql(u8, pname, "writeFile") or
            std.mem.eql(u8, pname, "unicode") or
            std.mem.eql(u8, pname, "try") or
            std.mem.eql(u8, pname, "throw") or
            std.mem.eql(u8, pname, "lmap"))
        {
            for (self.polyfills[0..self.polyfill_count]) |p| {
                if (std.mem.eql(u8, p, pname)) return;
            }
            if (self.polyfill_count < self.polyfills.len) {
                self.polyfills[self.polyfill_count] = pname;
                self.polyfill_count += 1;
            }
        }
    }

    fn isPolyfill(self: *const DetectCtx, cmd: []const u8) bool {
        for (self.polyfills[0..self.polyfill_count]) |pf| {
            if (std.mem.eql(u8, cmd, pf)) return true;
        }
        return false;
    }

    fn note8(self: *DetectCtx, pts: u32, reason: []const u8) void {
        if (self.tcl8_score == 0) self.tcl8_reason = reason;
        self.tcl8_score += pts;
    }

    fn note9(self: *DetectCtx, pts: u32, reason: []const u8) void {
        if (self.tcl9_score == 0) self.tcl9_reason = reason;
        self.tcl9_score += pts;
    }
};

fn isControlBlockCmd(cmd: []const u8) bool {
    return std.mem.eql(u8, cmd, "if") or
        std.mem.eql(u8, cmd, "elseif") or
        std.mem.eql(u8, cmd, "else") or
        std.mem.eql(u8, cmd, "while") or
        std.mem.eql(u8, cmd, "for") or
        std.mem.eql(u8, cmd, "foreach") or
        std.mem.eql(u8, cmd, "lmap") or
        std.mem.eql(u8, cmd, "lfilter") or
        std.mem.eql(u8, cmd, "proc") or
        std.mem.eql(u8, cmd, "namespace") or
        std.mem.eql(u8, cmd, "catch") or
        std.mem.eql(u8, cmd, "try") or
        std.mem.eql(u8, cmd, "switch") or
        std.mem.eql(u8, cmd, "case");
}

fn scoreCommandWords(ctx: *DetectCtx, words: []const []const u8, collect_only: bool) void {
    if (words.len == 0) return;
    const cmd = std.mem.trimStart(u8, trimCmdToken(words[0]), ":");

    if (std.mem.eql(u8, cmd, "proc") and words.len >= 3) {
        ctx.addPolyfill(words[1]);
        return;
    }
    if (collect_only) return;
    if (ctx.isPolyfill(cmd)) return;

    if (std.mem.eql(u8, cmd, "package") and words.len >= 4 and std.mem.eql(u8, trimCmdToken(words[1]), "require")) {
        var idx: usize = 2;
        if (std.mem.eql(u8, words[idx], "-exact")) idx += 1;
        if (idx + 1 < words.len and std.mem.eql(u8, trimCmdToken(words[idx]), "Tcl")) {
            const reqs = words[idx + 1 ..];
            var any_tcl9 = false;
            for (reqs) |r| {
                const rt = trimCmdToken(r);
                if (rt.len == 0) continue;
                if (majorVersion(rt) >= 9 or (std.mem.indexOfScalar(u8, rt, '-') != null and versionSatisfiesOne(TCL_PATCH_LEVEL, rt, false))) {
                    any_tcl9 = true;
                }
            }
            if (any_tcl9) {
                ctx.explicit_tcl9 = true;
                ctx.note9(5, "explicit Tcl 9 requirement");
            } else {
                var clean_reqs: [4][]const u8 = undefined;
                var n: usize = 0;
                for (reqs) |r| {
                    if (n >= clean_reqs.len) break;
                    clean_reqs[n] = trimCmdToken(r);
                    n += 1;
                }
                if (isLegacyTcl8Req(clean_reqs[0..n])) {
                    ctx.explicit_tcl8 = true;
                    ctx.note8(5, "package require Tcl 8.x");
                }
            }
        }
        return;
    }

    if (std.mem.eql(u8, cmd, "const") and words.len >= 3) {
        ctx.note9(3, "Tcl 9 const");
    } else if (std.mem.eql(u8, cmd, "lseq") or
        std.mem.eql(u8, cmd, "lpop") or
        std.mem.eql(u8, cmd, "lremove") or
        std.mem.eql(u8, cmd, "ledit") or
        std.mem.eql(u8, cmd, "lfilter"))
    {
        ctx.note9(3, "Tcl 9 list command");
    } else if (std.mem.eql(u8, cmd, "unicode") and words.len >= 2) {
        ctx.note9(3, "Tcl 9.1 unicode command");
    } else if ((std.mem.eql(u8, cmd, "readFile") or std.mem.eql(u8, cmd, "writeFile")) and words.len >= 2) {
        ctx.note9(3, "Tcl 9.1 readFile/writeFile");
    } else if (std.mem.eql(u8, cmd, "dict") and words.len >= 2) {
        const sub = trimCmdToken(words[1]);
        if (std.mem.eql(u8, sub, "getdef") or std.mem.eql(u8, sub, "getwithdefault")) {
            ctx.note9(3, "Tcl 9 dict getdef");
        }
    } else if (std.mem.eql(u8, cmd, "array") and words.len >= 2 and std.mem.eql(u8, trimCmdToken(words[1]), "default")) {
        ctx.note9(3, "Tcl 9 array default");
    } else if (std.mem.eql(u8, cmd, "file") and words.len >= 2) {
        const sub = trimCmdToken(words[1]);
        if (std.mem.eql(u8, sub, "home") or std.mem.eql(u8, sub, "tildeexpand") or std.mem.eql(u8, sub, "tempdir")) {
            ctx.note9(3, "Tcl 9 file subcommand");
        } else if ((std.mem.eql(u8, sub, "exists") or std.mem.eql(u8, sub, "isfile")) and words.len >= 3) {
            if (std.mem.startsWith(u8, trimCmdToken(words[2]), "~")) {
                ctx.note8(2, "tilde path expansion");
            }
        }
    } else if (std.mem.eql(u8, cmd, "chan") and words.len >= 2 and std.mem.eql(u8, trimCmdToken(words[1]), "isbinary")) {
        ctx.note9(3, "Tcl 9 chan/encoding");
    } else if (std.mem.eql(u8, cmd, "encoding") and words.len >= 2 and std.mem.eql(u8, trimCmdToken(words[1]), "profiles")) {
        ctx.note9(3, "Tcl 9 chan/encoding");
    } else if (std.mem.eql(u8, cmd, "info") and words.len >= 2) {
        const sub = trimCmdToken(words[1]);
        if (std.mem.eql(u8, sub, "consts") or std.mem.eql(u8, sub, "commandtype")) {
            ctx.note9(3, "Tcl 9 info subcommand");
        }
    } else if (std.mem.eql(u8, cmd, "clock") and words.len >= 2 and std.mem.eql(u8, trimCmdToken(words[1]), "monotonic")) {
        ctx.note9(3, "Tcl 9.1 monotonic timer");
    } else if (std.mem.eql(u8, cmd, "tcl::timer")) {
        ctx.note9(3, "Tcl 9.1 monotonic timer");
    } else if (std.mem.eql(u8, cmd, "string") and words.len >= 2) {
        const sub = trimCmdToken(words[1]);
        if (std.mem.eql(u8, sub, "bytelength")) {
            ctx.note8(3, "string bytelength");
        } else if (std.mem.eql(u8, sub, "is") and words.len >= 3) {
            const cls = trimCmdToken(words[2]);
            if (std.mem.eql(u8, cls, "wideinteger")) {
                ctx.note8(2, "string is wideinteger");
            } else if (std.mem.eql(u8, cls, "dict") or std.mem.eql(u8, cls, "unicode")) {
                ctx.note9(3, "Tcl 9 string subcommand");
            }
        } else if (std.mem.eql(u8, sub, "insert")) {
            ctx.note9(3, "Tcl 9 string subcommand");
        }
    } else if (std.mem.eql(u8, cmd, "trace") and words.len >= 2) {
        const sub = trimCmdToken(words[1]);
        if (std.mem.eql(u8, sub, "variable") or std.mem.eql(u8, sub, "vdelete") or std.mem.eql(u8, sub, "vinfo")) {
            ctx.note8(3, "legacy trace variable");
        }
    } else if (std.mem.eql(u8, cmd, "case") and words.len >= 3) {
        const w2 = trimCmdToken(words[2]);
        if (!std.mem.eql(u8, w2, "=") and (std.mem.eql(u8, w2, "in") or std.mem.startsWith(u8, words[2], "{") or words.len >= 4)) {
            ctx.note8(3, "legacy case command");
        }
    } else if ((std.mem.eql(u8, cmd, "read") or std.mem.eql(u8, cmd, "puts")) and words.len >= 3) {
        if (std.mem.eql(u8, trimCmdToken(words[words.len - 1]), "nonewline")) {
            ctx.note8(2, "legacy nonewline syntax");
        }
    } else if ((std.mem.eql(u8, cmd, "open") or std.mem.eql(u8, cmd, "source")) and words.len >= 2) {
        if (std.mem.startsWith(u8, trimCmdToken(words[1]), "~")) {
            ctx.note8(2, "tilde path expansion");
        }
    } else if (std.mem.eql(u8, cmd, "set") and words.len >= 3 and std.mem.eql(u8, trimCmdToken(words[1]), "tcl_precision")) {
        ctx.note8(2, "tcl_precision");
    } else if (std.mem.eql(u8, cmd, "expr") and words.len >= 2) {
        for (words[1..]) |arg| {
            scanExprSegmentTokens(arg, &ctx.tcl8_score, &ctx.tcl9_score, &ctx.tcl8_reason, &ctx.tcl9_reason);
        }
    }

    for (words) |w| {
        if (std.mem.indexOf(u8, w, "$tcl_precision") != null or std.mem.indexOf(u8, w, "${tcl_precision}") != null or std.mem.indexOf(u8, w, "$::tcl_precision") != null) {
            ctx.note8(2, "tcl_precision");
            break;
        }
    }
}

fn scanBracketSubstitutions(ctx: *DetectCtx, word: []const u8, depth: usize, collect_only: bool) void {
    if (depth >= 12) return;
    var i: usize = 0;
    while (i < word.len) {
        if (word[i] == '\\' and i + 1 < word.len) {
            i += 2;
        } else if (word[i] == '[') {
            const start = i + 1;
            var bd: usize = 1;
            i += 1;
            while (i < word.len and bd > 0) : (i += 1) {
                if (word[i] == '\\' and i + 1 < word.len) {
                    i += 1;
                } else if (word[i] == '[') {
                    bd += 1;
                } else if (word[i] == ']') {
                    bd -= 1;
                }
            }
            const inner_end = if (bd == 0 and i > 0) i - 1 else word.len;
            if (inner_end > start) {
                scanScriptBlock(ctx, word[start..inner_end], depth + 1, collect_only);
            }
        } else {
            i += 1;
        }
    }
}

fn scanScriptBlock(ctx: *DetectCtx, src: []const u8, depth: usize, collect_only: bool) void {
    if (depth >= 12) return;
    var pos: usize = 0;

    while (pos < src.len) {
        // Skip command separators & comments
        while (pos < src.len) {
            const c = src[pos];
            if (c == ' ' or c == '\t' or c == '\r' or c == '\n' or c == ';') {
                pos += 1;
            } else if (c == '\\' and pos + 1 < src.len and (src[pos + 1] == '\n' or (src[pos + 1] == '\r' and pos + 2 < src.len and src[pos + 2] == '\n'))) {
                pos += if (src[pos + 1] == '\r') 3 else 2;
            } else if (c == '#') {
                while (pos < src.len and src[pos] != '\n') : (pos += 1) {
                    if (src[pos] == '\\' and pos + 1 < src.len and src[pos + 1] == '\n') pos += 1;
                }
            } else break;
        }
        if (pos >= src.len) break;

        var words_buf: [24][]const u8 = undefined;
        var nw: usize = 0;

        while (pos < src.len) {
            while (pos < src.len and (src[pos] == ' ' or src[pos] == '\t')) : (pos += 1) {}
            if (pos < src.len and src[pos] == '\\' and pos + 1 < src.len and (src[pos + 1] == '\n' or (src[pos + 1] == '\r' and pos + 2 < src.len and src[pos + 2] == '\n'))) {
                pos += if (src[pos + 1] == '\r') 3 else 2;
                continue;
            }
            if (pos >= src.len or src[pos] == '\n' or src[pos] == '\r' or src[pos] == ';') {
                if (pos < src.len) pos += 1;
                break;
            }

            const w_start = pos;
            if (src[pos] == '{') {
                var bd: usize = 1;
                pos += 1;
                while (pos < src.len and bd > 0) : (pos += 1) {
                    if (src[pos] == '\\' and pos + 1 < src.len) {
                        pos += 1;
                    } else if (src[pos] == '{') {
                        bd += 1;
                    } else if (src[pos] == '}') {
                        bd -= 1;
                    }
                }
            } else if (src[pos] == '"') {
                pos += 1;
                while (pos < src.len and src[pos] != '"') : (pos += 1) {
                    if (src[pos] == '\\' and pos + 1 < src.len) pos += 1;
                }
                if (pos < src.len and src[pos] == '"') pos += 1;
            } else {
                var bd: usize = 0;
                while (pos < src.len) {
                    const c = src[pos];
                    if (c == '\\' and pos + 1 < src.len) {
                        pos += 2;
                        continue;
                    }
                    if (c == '[') {
                        bd += 1;
                    } else if (c == ']' and bd > 0) {
                        bd -= 1;
                    } else if (bd == 0 and (c == ' ' or c == '\t' or c == '\r' or c == '\n' or c == ';')) {
                        break;
                    }
                    pos += 1;
                }
            }
            const word = src[w_start..pos];
            if (nw < words_buf.len) {
                words_buf[nw] = word;
                nw += 1;
            }
        }

        if (nw == 0) continue;
        const words = words_buf[0..nw];
        scoreCommandWords(ctx, words, collect_only);

        const cmd = std.mem.trimStart(u8, trimCmdToken(words[0]), ":");
        const has_braced_bodies = isControlBlockCmd(cmd);
        for (words, 0..) |w, wi| {
            // Quoted or unbraced words can contain `[cmd ...]` substitutions.
            if (w.len > 0 and w[0] != '{') {
                scanBracketSubstitutions(ctx, w, depth + 1, collect_only);
            } else if (w.len >= 2 and w[0] == '{' and w[w.len - 1] == '}') {
                const inner = w[1 .. w.len - 1];
                if (std.mem.eql(u8, cmd, "expr")) {
                    scanBracketSubstitutions(ctx, inner, depth + 1, collect_only);
                } else if (has_braced_bodies and wi > 0) {
                    // In `if`/`while`/`for`/`expr` conditions vs bodies, avoid scanning pure `expr` conditions as command blocks.
                    if (std.mem.eql(u8, cmd, "if") or std.mem.eql(u8, cmd, "elseif") or std.mem.eql(u8, cmd, "while")) {
                        if (wi == 1) {
                            if (!collect_only) {
                                scanExprSegmentTokens(inner, &ctx.tcl8_score, &ctx.tcl9_score, &ctx.tcl8_reason, &ctx.tcl9_reason);
                            }
                            scanBracketSubstitutions(ctx, inner, depth + 1, collect_only);
                            continue;
                        }
                    }
                    scanScriptBlock(ctx, inner, depth + 1, collect_only);
                }
            }
        }
    }
}

fn checkHeaderPragma(raw_bytes: []const u8) ?CompatMode {
    var lines = std.mem.splitScalar(u8, raw_bytes, '\n');
    var checked: usize = 0;
    while (lines.next()) |line| {
        const t = std.mem.trim(u8, line, " \t\r");
        if (t.len == 0) continue;
        checked += 1;
        if (checked > 10 or t[0] != '#') break;
        const after_hash = std.mem.trimStart(u8, t[1..], " \t");
        const prefix1 = "tcl-compat:";
        const prefix2 = "zigdrop-compat:";
        if (after_hash.len > prefix1.len and std.ascii.eqlIgnoreCase(after_hash[0..prefix1.len], prefix1)) {
            if (parseCompatMode(after_hash[prefix1.len..])) |m| return m;
        }
        if (after_hash.len > prefix2.len and std.ascii.eqlIgnoreCase(after_hash[0..prefix2.len], prefix2)) {
            if (parseCompatMode(after_hash[prefix2.len..])) |m| return m;
        }
    }
    return null;
}

pub fn detectScriptCompat(raw_bytes: []const u8) DetectResult {
    const non_utf8 = !isValidStrictUtf8(raw_bytes);

    if (checkHeaderPragma(raw_bytes)) |pragma_mode| {
        return .{
            .mode = pragma_mode,
            .reason = "file pragma",
            .encoding_profile = if (non_utf8 or pragma_mode != .tcl9_strict) .tcl8 else .strict,
            .confidence = "high",
            .non_utf8 = non_utf8,
        };
    }

    var ctx: DetectCtx = .{};
    if (non_utf8) {
        ctx.note8(2, "non-utf8 encoding");
    }

    // Two-pass analysis: discover user polyfill procs (even forward-referenced), then score script cleanly.
    scanScriptBlock(&ctx, raw_bytes, 0, true);
    scanScriptBlock(&ctx, raw_bytes, 0, false);

    if (ctx.explicit_tcl8 and !ctx.explicit_tcl9) {
        return .{
            .mode = .tcl8,
            .reason = ctx.tcl8_reason,
            .encoding_profile = .tcl8,
            .confidence = "high",
            .tcl9_score = ctx.tcl9_score,
            .tcl8_score = ctx.tcl8_score,
            .non_utf8 = non_utf8,
        };
    }
    if (ctx.explicit_tcl9 and !ctx.explicit_tcl8) {
        return .{
            .mode = .tcl9_strict,
            .reason = ctx.tcl9_reason,
            .encoding_profile = if (non_utf8) .tcl8 else .strict,
            .confidence = "high",
            .tcl9_score = ctx.tcl9_score,
            .tcl8_score = ctx.tcl8_score,
            .non_utf8 = non_utf8,
        };
    }
    if (ctx.tcl9_score > 0 and ctx.tcl8_score == 0) {
        return .{
            .mode = .tcl9_strict,
            .reason = ctx.tcl9_reason,
            .encoding_profile = if (non_utf8) .tcl8 else .strict,
            .confidence = if (ctx.tcl9_score >= 3) "high" else "medium",
            .tcl9_score = ctx.tcl9_score,
            .tcl8_score = ctx.tcl8_score,
            .non_utf8 = non_utf8,
        };
    }
    if (ctx.tcl8_score > 0 and ctx.tcl9_score == 0) {
        return .{
            .mode = .tcl8,
            .reason = ctx.tcl8_reason,
            .encoding_profile = .tcl8,
            .confidence = if (ctx.tcl8_score >= 3) "high" else "medium",
            .tcl9_score = ctx.tcl9_score,
            .tcl8_score = ctx.tcl8_score,
            .non_utf8 = non_utf8,
        };
    }
    if (ctx.tcl9_score > 0 and ctx.tcl8_score > 0) {
        return .{
            .mode = .auto,
            .reason = "hybrid Tcl 8/9 constructs",
            .encoding_profile = .tcl8,
            .confidence = "medium",
            .tcl9_score = ctx.tcl9_score,
            .tcl8_score = ctx.tcl8_score,
            .non_utf8 = non_utf8,
        };
    }
    return .{
        .mode = .auto,
        .reason = "portable Tcl (auto)",
        .encoding_profile = .tcl8,
        .confidence = "default",
        .tcl9_score = 0,
        .tcl8_score = 0,
        .non_utf8 = non_utf8,
    };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "Tcl 9.1 numeric parsing vs Tcl 8.x legacy octal" {
    // Tcl 9.1: leading zero is decimal; 0o/0b/0x/0d + underscores supported
    try std.testing.expectEqual(@as(?i64, 10), parseTclInt("010", false));
    try std.testing.expectEqual(@as(?i64, 8), parseTclInt("08", false));
    try std.testing.expectEqual(@as(?i64, 9), parseTclInt("09", false));
    try std.testing.expectEqual(@as(?i64, 8), parseTclInt("0o10", false));
    try std.testing.expectEqual(@as(?i64, 493), parseTclInt("0o755", false));
    try std.testing.expectEqual(@as(?i64, 1_000_000), parseTclInt("1_000_000", false));
    try std.testing.expectEqual(@as(?i64, 65535), parseTclInt("0xFF_FF", false));
    try std.testing.expectEqual(@as(?i64, 0b1010_0101), parseTclInt("0b1010_0101", false));
    try std.testing.expectEqual(@as(?i64, 8), parseTclInt("0d08", false));
    try std.testing.expect(parseTclInt("1__0", false) == null);
    try std.testing.expect(parseTclInt("_10", false) == null);
    try std.testing.expect(parseTclInt("10_", false) == null);

    // Tcl 8.x compat: leading zero is octal
    try std.testing.expectEqual(@as(?i64, 8), parseTclInt("010", true));
    try std.testing.expect(parseTclInt("08", true) == null);
    try std.testing.expectEqual(@as(?i64, 42), parseTclInt("42", true));

    // Float underscores
    try std.testing.expectEqual(@as(?f64, 1234.56), parseTclFloat("1_234.5_6"));
    try std.testing.expect(parseTclFloat("1_.5") == null);
}

test "TIP #268 package vsatisfies and legacy Tcl 8 detection" {
    try std.testing.expect(versionSatisfies("9.1.0", &.{"9.0"}, false));
    try std.testing.expect(versionSatisfies("9.1.0", &.{"9.1"}, false));
    try std.testing.expect(!versionSatisfies("9.1.0", &.{"9.2"}, false));
    try std.testing.expect(!versionSatisfies("9.1.0", &.{"8.5"}, false));
    try std.testing.expect(versionSatisfies("9.1.0", &.{"8.5-"}, false));
    try std.testing.expect(versionSatisfies("9.1.0", &.{ "8.5", "9.0" }, false));
    try std.testing.expect(versionSatisfies("8.6.18", &.{"8.5-9.0"}, false));
    try std.testing.expect(!versionSatisfies("9.1.0", &.{"8.5-9.0"}, false));

    try std.testing.expect(isLegacyTcl8Req(&.{"8.5"}));
    try std.testing.expect(isLegacyTcl8Req(&.{"8.4"}));
    try std.testing.expect(!isLegacyTcl8Req(&.{"9.0"}));
    try std.testing.expect(!isLegacyTcl8Req(&.{"8.9"}));
}

test "Encoding profiles strict, replace, and tcl8" {
    const a = std.testing.allocator;
    const bad = "ok-\xff\xfe-end";

    try std.testing.expectError(error.InvalidUtf8, applyEncodingProfile(a, bad, .strict));

    const rep = try applyEncodingProfile(a, bad, .replace);
    defer a.free(rep);
    try std.testing.expectEqualStrings("ok-\xef\xbf\xbd\xef\xbf\xbd-end", rep);

    const legacy = try applyEncodingProfile(a, bad, .tcl8);
    defer a.free(legacy);
    try std.testing.expectEqualStrings(bad, legacy);
}

test "Auto-detector classifies Tcl 9.1, Tcl 8.x, hybrid, non-UTF-8, comments, and portable scripts" {
    // 1. Pure Tcl 9.1 script -> tcl9_strict + strict profile
    const d9 = detectScriptCompat("const MAX 10\nset xs [lseq 1 to 5]\nunicode isvalid hello\n");
    try std.testing.expectEqual(CompatMode.tcl9_strict, d9.mode);
    try std.testing.expectEqual(EncodingProfile.strict, d9.encoding_profile);
    try std.testing.expect(d9.tcl9_score > 0 and d9.tcl8_score == 0);

    // 2. Explicit package require Tcl 8.5 -> tcl8
    const d8p = detectScriptCompat("package require Tcl 8.5\nset x 1\n");
    try std.testing.expectEqual(CompatMode.tcl8, d8p.mode);
    try std.testing.expectEqualStrings("package require Tcl 8.x", d8p.reason);

    // 3. Implicit Tcl 8.x without package require (trace variable + legacy octal in expr) -> tcl8
    const d8t = detectScriptCompat("trace variable myvar w on_write\nset mask [expr {010 + 1}]\n");
    try std.testing.expectEqual(CompatMode.tcl8, d8t.mode);
    try std.testing.expectEqual(EncodingProfile.tcl8, d8t.encoding_profile);

    // 4. Non-UTF-8 bytes -> auto-detected as tcl8
    const d8b = detectScriptCompat("set title \"caf\xe9\"\n");
    try std.testing.expectEqual(CompatMode.tcl8, d8b.mode);
    try std.testing.expect(d8b.non_utf8);

    // 5. Hybrid script -> auto
    const dhyb = detectScriptCompat("set s [lseq 3]\nset n [string bytelength abc]\n");
    try std.testing.expectEqual(CompatMode.auto, dhyb.mode);

    // 6. Comments mentioning case/const must NOT trigger false detection -> portable auto
    const dcomm = detectScriptCompat("# in this case const does not apply\nset ok 1\n");
    try std.testing.expectEqual(CompatMode.auto, dcomm.mode);
    try std.testing.expectEqual(@as(u32, 0), dcomm.tcl8_score);
    try std.testing.expectEqual(@as(u32, 0), dcomm.tcl9_score);
    try std.testing.expectEqualStrings("default", dcomm.confidence);

    // 7. Variable names with underscores ($var1_2) and expr {00} must NOT false-trigger
    const dvar = detectScriptCompat("expr {$var1_2 + $foo_bar + 00}\n");
    try std.testing.expectEqual(@as(u32, 0), dvar.tcl9_score);
    try std.testing.expectEqual(@as(u32, 0), dvar.tcl8_score);

    // 8. Forward-referenced polyfill proc must NOT false-trigger Tcl 9
    const dpoly = detectScriptCompat("proc helper {} { lremove a b }\nproc lremove {x y} { return $x }\n");
    try std.testing.expectEqual(@as(u32, 0), dpoly.tcl9_score);

    // 9. Nested blocks & substitutions (`if {$ok} { trace variable ... }` and `[expr {[string bytelength $s] + 1}]`) + quote safety
    const dnest = detectScriptCompat("if {$ok} { trace variable foo w bar }\n");
    try std.testing.expectEqual(CompatMode.tcl8, dnest.mode);
    const dsub = detectScriptCompat("set n [expr {[string bytelength $s] + 1}]\n");
    try std.testing.expectEqual(CompatMode.tcl8, dsub.mode);
    const dquot = detectScriptCompat("putlog \"hello; case a in b\"\n");
    try std.testing.expectEqual(@as(u32, 0), dquot.tcl8_score);

    // 10. Tcl 9 decimal leading zero (08/09) vs Tcl 8 octal (0755)
    const d08 = detectScriptCompat("expr {08 + 09}\n");
    try std.testing.expectEqual(CompatMode.tcl9_strict, d08.mode);
    try std.testing.expectEqualStrings("Tcl 9 decimal leading zero", d08.reason);
    const d07 = detectScriptCompat("expr {0755}\n");
    try std.testing.expectEqual(CompatMode.tcl8, d07.mode);
    try std.testing.expectEqualStrings("legacy octal literal", d07.reason);

    // 11. Header pragmas override heuristics cleanly with high confidence
    const dpr8 = detectScriptCompat("# tcl-compat: tcl8\nconst X 1\n");
    try std.testing.expectEqual(CompatMode.tcl8, dpr8.mode);
    try std.testing.expectEqualStrings("file pragma", dpr8.reason);
    try std.testing.expectEqualStrings("high", dpr8.confidence);
    const dpr9 = detectScriptCompat("# zigdrop-compat: tcl9_strict\nset ok 1\n");
    try std.testing.expectEqual(CompatMode.tcl9_strict, dpr9.mode);
    try std.testing.expectEqualStrings("high", dpr9.confidence);
}

test "CompatState scope stack isolates Tcl 8 activation" {
    const a = std.testing.allocator;
    var cs: CompatState = .{};
    defer cs.deinit(a);

    try std.testing.expectEqual(CompatMode.auto, cs.mode);
    try std.testing.expect(!cs.activeFlags().legacy_octal);
    try std.testing.expectEqualStrings("9.1.0", cs.effectivePatchLevel());

    try cs.pushScope(a, cs.activeFlags());
    try cs.activateTcl8InCurrentScope(a, "old_script.tcl");
    try std.testing.expect(cs.activeFlags().legacy_octal);
    try std.testing.expectEqualStrings("8.6.18", cs.effectivePatchLevel());
    cs.popScope();

    try std.testing.expect(!cs.activeFlags().legacy_octal);
    try std.testing.expectEqualStrings("9.1.0", cs.effectivePatchLevel());
    try std.testing.expectEqual(@as(usize, 1), cs.legacy_scripts.items.len);
}
