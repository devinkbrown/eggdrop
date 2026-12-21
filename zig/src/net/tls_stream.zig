// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! ArmorTLS non-blocking stream & context layer over `socket.zig`, replacing
//! `opssl` and `src/tls.c` + `opssl_backend.c` with 100% pure Zig.

const std = @import("std");
const socket = @import("socket.zig");
const tls_client = @import("../crypto/tls_client.zig");
const tls_server = @import("../crypto/tls_server.zig");
const tls12 = @import("../crypto/tls12.zig");
const tls12_client = @import("../crypto/tls12_client.zig");
const tls12_server = @import("../crypto/tls12_server.zig");
const ecdsa_p256 = @import("../crypto/ecdsa_p256.zig");
const rsa_sign = @import("../crypto/rsa_sign.zig");
const x509 = @import("../crypto/x509.zig");
const x509_verify = @import("../crypto/x509_verify.zig");
const pem = @import("../proto/pem.zig");
const ed25519_pkcs8 = @import("../proto/ed25519_pkcs8.zig");
const ec_pkcs = @import("../proto/ec_pkcs.zig");
const rsa_pkcs = @import("../proto/rsa_pkcs.zig");
const certfp = @import("../proto/certfp.zig");
const platform = @import("../substrate/platform.zig");

const Ed25519 = std.crypto.sign.Ed25519;

pub const ProtocolVersion = enum {
    tls13_only,
    tls12_only,
    tls12_and_tls13,
};

pub const VerifyMode = enum {
    none,
    verify_peer,
    certfp_pin,
};

pub const SSL_VERIFY_ENABLE: u8 = 1;
pub const SSL_VERIFY_ALLOW_SELF_SIGNED: u8 = 2;
pub const SSL_VERIFY_SKIP_HOSTNAME: u8 = 4;
pub const SSL_VERIFY_ALLOW_EXPIRED: u8 = 8;
pub const SSL_VERIFY_ALLOW_NOT_YET_VALID: u8 = 16;
pub const SSL_VERIFY_ALLOW_REVOKED: u8 = 32;

pub const SigningKeyOwned = union(enum) {
    ed25519: Ed25519.KeyPair,
    ecdsa_p256: ecdsa_p256.KeyPair,
    rsa: rsa_pkcs.OwnedPrivateKey,

    pub fn deinit(self: *SigningKeyOwned, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .ed25519 => |*kp| std.crypto.secureZero(u8, &kp.secret_key.bytes),
            .ecdsa_p256 => |*kp| ecdsa_p256.wipeKeyPair(kp),
            .rsa => |*rk| rk.deinit(allocator),
        }
    }
};

/// Parse all PEM blocks with `label` from `pem_text`, returning owned DER slices.
pub fn decodePemChain(allocator: std.mem.Allocator, pem_text: []const u8, label: []const u8) ![][]u8 {
    var list: std.ArrayList([]u8) = .empty;
    errdefer {
        for (list.items) |item| allocator.free(item);
        list.deinit(allocator);
    }

    var rest = pem_text;
    const begin_marker = "-----BEGIN ";
    while (std.mem.indexOf(u8, rest, begin_marker)) |start| {
        const chunk = rest[start..];
        const end_hdr = std.mem.indexOf(u8, chunk, "-----END ") orelse break;
        const end_eol = std.mem.indexOfScalarPos(u8, chunk, end_hdr, '\n') orelse chunk.len;
        const block = chunk[0..end_eol];

        var tmp: [16384]u8 = undefined;
        if (pem.decode(block, label, &tmp)) |der| {
            try list.append(allocator, try allocator.dupe(u8, der));
        } else |_| {}

        rest = if (end_eol < chunk.len) chunk[end_eol..] else &.{};
    }
    return list.toOwnedSlice(allocator);
}

/// Load a PEM private key (Ed25519 PKCS#8, ECDSA P-256 PKCS#8/SEC1, or RSA PKCS#1/PKCS#8).
pub fn loadPrivateKeyPem(allocator: std.mem.Allocator, pem_text: []const u8) !SigningKeyOwned {
    var der_buf: [16384]u8 = undefined;
    defer std.crypto.secureZero(u8, &der_buf);

    const decoded = pem.decodeFirst(pem_text, &der_buf) catch return error.InvalidPrivateKeyPem;
    const der = decoded.der;

    if (ed25519_pkcs8.parse(der)) |seed| {
        var seed_copy = seed;
        defer std.crypto.secureZero(u8, &seed_copy);
        const kp = Ed25519.KeyPair.generateDeterministic(seed_copy) catch return error.InvalidPrivateKey;
        return .{ .ed25519 = kp };
    } else |_| {}

    if (ec_pkcs.parseScalar(der)) |scalar| {
        var scalar_copy = scalar;
        defer std.crypto.secureZero(u8, &scalar_copy);
        const sk = ecdsa_p256.SecretKey.fromBytes(scalar_copy) catch return error.InvalidPrivateKey;
        const kp = ecdsa_p256.keyPairFromSecretKey(sk) catch return error.InvalidPrivateKey;
        return .{ .ecdsa_p256 = kp };
    } else |_| {}

    if (rsa_pkcs.parse(allocator, der)) |owned_rsa| {
        return .{ .rsa = owned_rsa };
    } else |_| {}

    return error.UnsupportedPrivateKey;
}

/// Format certificate fingerprint as uppercase colon-separated hex (`XX:XX:...`)
/// matching `src/tls.c:ssl_getfp`.
pub fn formatCertFpColonHex(der: []const u8, comptime alg: enum { sha1, sha256 }, out: []u8) ![]const u8 {
    var digest_buf: [32]u8 = undefined;
    const digest: []const u8 = switch (alg) {
        .sha1 => blk: {
            std.crypto.hash.Sha1.hash(der, digest_buf[0..20], .{});
            break :blk digest_buf[0..20];
        },
        .sha256 => blk: {
            std.crypto.hash.sha2.Sha256.hash(der, digest_buf[0..32], .{});
            break :blk digest_buf[0..32];
        },
    };

    const hex_chars = "0123456789ABCDEF";
    const needed = digest.len * 3 - 1;
    if (out.len < needed) return error.NoSpaceLeft;
    var pos: usize = 0;
    for (digest, 0..) |b, i| {
        if (i > 0) {
            out[pos] = ':';
            pos += 1;
        }
        out[pos] = hex_chars[(b >> 4) & 0xf];
        out[pos + 1] = hex_chars[b & 0xf];
        pos += 2;
    }
    return out[0..pos];
}

pub fn isCertExpired(der: []const u8, now_unix: i64) !bool {
    const cert = try x509.parse(der);
    return now_unix < cert.not_before.epoch_seconds or now_unix > cert.not_after.epoch_seconds;
}

/// Global Eggdrop TLS context (mirrors `src/tls.c:ssl_ctx` shared across
/// IRC server, botnet, DCC, DoT, and WebUI HTTPS with per-connection policy).
pub const TlsContext = struct {
    allocator: std.mem.Allocator,
    cert_chain: [][]u8 = &.{},
    signing_key: ?SigningKeyOwned = null,
    trust_anchors: [][]u8 = &.{},
    protocols: ProtocolVersion = .tls12_and_tls13,
    verify_mode: VerifyMode = .none,
    verify_flags: u8 = 0,
    max_depth: u8 = 9,
    alpn_protocols: []const []const u8 = &.{},
    ciphers: []u8 = &.{},
    dhparam: []u8 = &.{},

    pub fn init(allocator: std.mem.Allocator) TlsContext {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *TlsContext) void {
        self.clearCertsAndKey();
        self.clearTrustAnchors();
        if (self.ciphers.len > 0) {
            self.allocator.free(self.ciphers);
            self.ciphers = &.{};
        }
        if (self.dhparam.len > 0) {
            self.allocator.free(self.dhparam);
            self.dhparam = &.{};
        }
    }

    pub fn setCiphers(self: *TlsContext, spec: []const u8) !void {
        const dup = if (spec.len > 0) try self.allocator.dupe(u8, spec) else @constCast(&[_]u8{});
        if (self.ciphers.len > 0) self.allocator.free(self.ciphers);
        self.ciphers = dup;
    }

    pub fn setDhparam(self: *TlsContext, path: []const u8) !void {
        const dup = if (path.len > 0) try self.allocator.dupe(u8, path) else @constCast(&[_]u8{});
        if (self.dhparam.len > 0) self.allocator.free(self.dhparam);
        self.dhparam = dup;
    }

    pub fn validateCipherSpec(spec: []const u8) bool {
        var it = std.mem.tokenizeAny(u8, spec, ":, \t");
        while (it.next()) |tok| {
            if (tok.len == 0 or tok[0] == '!') continue;
            if (std.ascii.eqlIgnoreCase(tok, "NULL") or
                std.ascii.eqlIgnoreCase(tok, "aNULL") or
                std.ascii.eqlIgnoreCase(tok, "eNULL") or
                std.ascii.eqlIgnoreCase(tok, "EXP") or
                std.ascii.eqlIgnoreCase(tok, "EXPORT") or
                std.ascii.eqlIgnoreCase(tok, "DES") or
                std.ascii.eqlIgnoreCase(tok, "3DES") or
                std.ascii.eqlIgnoreCase(tok, "RC4") or
                std.ascii.eqlIgnoreCase(tok, "MD5"))
            {
                return false;
            }
        }
        return true;
    }

    fn containsAsciiCI(haystack: []const u8, needle: []const u8) bool {
        if (needle.len == 0) return true;
        if (haystack.len < needle.len) return false;
        var i: usize = 0;
        while (i + needle.len <= haystack.len) : (i += 1) {
            if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
        }
        return false;
    }

    fn openSslAliasMatches(term: []const u8, negotiated: []const u8) bool {
        const pairs = .{
            .{ "ECDHE-ECDSA-AES128-GCM-SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" },
            .{ "ECDHE-ECDSA-AES256-GCM-SHA384", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" },
            .{ "ECDHE-RSA-AES128-GCM-SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" },
            .{ "ECDHE-RSA-AES256-GCM-SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" },
            .{ "ECDHE-RSA-CHACHA20-POLY1305", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" },
            .{ "ECDHE-ECDSA-CHACHA20-POLY1305", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" },
        };
        inline for (pairs) |pair| {
            if (std.ascii.eqlIgnoreCase(term, pair[0]) and std.ascii.eqlIgnoreCase(negotiated, pair[1])) {
                return true;
            }
        }
        return false;
    }

    fn cipherAtomMatches(atom: []const u8, negotiated: []const u8) bool {
        if (atom.len == 0) return false;
        if (std.ascii.eqlIgnoreCase(atom, negotiated)) return true;
        if (openSslAliasMatches(atom, negotiated)) return true;

        const is_tls13 = std.ascii.eqlIgnoreCase(negotiated, "TLS_AES_128_GCM_SHA256") or
            std.ascii.eqlIgnoreCase(negotiated, "TLS_AES_256_GCM_SHA384") or
            std.ascii.eqlIgnoreCase(negotiated, "TLS_CHACHA20_POLY1305_SHA256");

        if (std.ascii.eqlIgnoreCase(atom, "ALL") or
            std.ascii.eqlIgnoreCase(atom, "DEFAULT") or
            std.ascii.eqlIgnoreCase(atom, "HIGH") or
            std.ascii.eqlIgnoreCase(atom, "AEAD") or
            std.ascii.eqlIgnoreCase(atom, "FS") or
            std.ascii.eqlIgnoreCase(atom, "PFS"))
        {
            return true;
        }
        if (std.ascii.eqlIgnoreCase(atom, "TLSv1.3")) return is_tls13;
        if (std.ascii.eqlIgnoreCase(atom, "TLSv1.2")) return !is_tls13;
        if (std.ascii.eqlIgnoreCase(atom, "ECDHE") or
            std.ascii.eqlIgnoreCase(atom, "EECDH") or
            std.ascii.eqlIgnoreCase(atom, "kECDHE"))
        {
            return !is_tls13 and containsAsciiCI(negotiated, "ECDHE");
        }
        if (std.ascii.eqlIgnoreCase(atom, "AESGCM")) {
            return containsAsciiCI(negotiated, "AES") and containsAsciiCI(negotiated, "GCM");
        }
        if (std.ascii.eqlIgnoreCase(atom, "AES")) return containsAsciiCI(negotiated, "AES");
        if (std.ascii.eqlIgnoreCase(atom, "AES128")) return containsAsciiCI(negotiated, "AES_128");
        if (std.ascii.eqlIgnoreCase(atom, "AES256")) return containsAsciiCI(negotiated, "AES_256");
        if (std.ascii.eqlIgnoreCase(atom, "CHACHA20") or
            std.ascii.eqlIgnoreCase(atom, "CHACHA20-POLY1305"))
        {
            return containsAsciiCI(negotiated, "CHACHA20");
        }
        if (std.ascii.eqlIgnoreCase(atom, "GCM")) return containsAsciiCI(negotiated, "GCM");
        if (std.ascii.eqlIgnoreCase(atom, "SHA256")) return containsAsciiCI(negotiated, "SHA256");
        if (std.ascii.eqlIgnoreCase(atom, "SHA384")) return containsAsciiCI(negotiated, "SHA384");
        if (std.ascii.eqlIgnoreCase(atom, "ECDSA") or std.ascii.eqlIgnoreCase(atom, "aECDSA")) {
            return containsAsciiCI(negotiated, "_ECDSA_");
        }
        if (std.ascii.eqlIgnoreCase(atom, "RSA") or std.ascii.eqlIgnoreCase(atom, "aRSA")) {
            return containsAsciiCI(negotiated, "_RSA_");
        }
        return false;
    }

    fn cipherTermMatches(term: []const u8, negotiated: []const u8) bool {
        var sub_it = std.mem.tokenizeScalar(u8, term, '+');
        var saw_any = false;
        while (sub_it.next()) |atom| {
            saw_any = true;
            if (!cipherAtomMatches(atom, negotiated)) return false;
        }
        return saw_any;
    }

    /// Evaluate whether `negotiated` (an IANA suite name) satisfies an OpenSSL-style
    /// `ssl-ciphers` policy string (`:`, `,`, or whitespace separated; `!`/`-` exclusions,
    /// `+` intersections, IANA names, OpenSSL TLS 1.2 names, and family tokens).
    pub fn cipherAllowedBySpec(spec: []const u8, negotiated: []const u8) bool {
        var it = std.mem.tokenizeAny(u8, spec, ":, \t");
        var saw_positive = false;
        var matched_positive = false;
        while (it.next()) |raw_tok| {
            if (raw_tok.len == 0) continue;
            if (raw_tok[0] == '!' or raw_tok[0] == '-') {
                const body = raw_tok[1..];
                if (body.len > 0 and cipherTermMatches(body, negotiated)) return false;
                continue;
            }
            const pos_tok = if (raw_tok[0] == '+') raw_tok[1..] else raw_tok;
            if (pos_tok.len == 0) continue;
            saw_positive = true;
            if (cipherTermMatches(pos_tok, negotiated)) matched_positive = true;
        }
        if (!saw_positive) return true;
        return matched_positive;
    }

    pub fn clearCertsAndKey(self: *TlsContext) void {
        for (self.cert_chain) |c| self.allocator.free(c);
        if (self.cert_chain.len > 0) self.allocator.free(self.cert_chain);
        self.cert_chain = &.{};
        if (self.signing_key) |*sk| sk.deinit(self.allocator);
        self.signing_key = null;
    }

    pub fn clearTrustAnchors(self: *TlsContext) void {
        for (self.trust_anchors) |a| self.allocator.free(a);
        if (self.trust_anchors.len > 0) self.allocator.free(self.trust_anchors);
        self.trust_anchors = &.{};
    }

    /// Reinitialize context (needed by WebUI HTTPS before handshake, `src/dcc.c:1377`).
    pub fn reset(self: *TlsContext) void {
        self.deinit();
        self.* = .{
            .allocator = self.allocator,
            .protocols = self.protocols,
            .verify_mode = self.verify_mode,
            .max_depth = self.max_depth,
            .alpn_protocols = self.alpn_protocols,
        };
    }

    pub fn loadCertAndKeyFromMemory(self: *TlsContext, cert_pem: []const u8, key_pem: []const u8) !void {
        const chain = try decodePemChain(self.allocator, cert_pem, "CERTIFICATE");
        errdefer {
            for (chain) |c| self.allocator.free(c);
            self.allocator.free(chain);
        }
        if (chain.len == 0) return error.EmptyCertificateChain;
        var sk = try loadPrivateKeyPem(self.allocator, key_pem);
        errdefer sk.deinit(self.allocator);

        self.clearCertsAndKey();
        self.cert_chain = chain;
        self.signing_key = sk;
    }

    fn readPathAlloc(allocator: std.mem.Allocator, path: []const u8, max_bytes: usize) ![]u8 {
        const fd = try std.posix.openat(std.posix.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        defer socket.closeFd(fd);
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);
        var tmp: [4096]u8 = undefined;
        while (true) {
            const n = try std.posix.read(fd, &tmp);
            if (n == 0) break;
            if (buf.items.len + n > max_bytes) return error.FileTooBig;
            try buf.appendSlice(allocator, tmp[0..n]);
        }
        return buf.toOwnedSlice(allocator);
    }

    pub fn loadCertAndKeyFiles(self: *TlsContext, cert_path: []const u8, key_path: []const u8) !void {
        const cert_pem = try readPathAlloc(self.allocator, cert_path, 4 * 1024 * 1024);
        defer self.allocator.free(cert_pem);
        const key_pem = try readPathAlloc(self.allocator, key_path, 1024 * 1024);
        defer {
            std.crypto.secureZero(u8, key_pem);
            self.allocator.free(key_pem);
        }
        try self.loadCertAndKeyFromMemory(cert_pem, key_pem);
    }

    pub fn loadCaBundleFromMemory(self: *TlsContext, ca_pem: []const u8) !void {
        const anchors = try decodePemChain(self.allocator, ca_pem, "CERTIFICATE");
        self.clearTrustAnchors();
        self.trust_anchors = anchors;
    }

    pub fn loadCaFile(self: *TlsContext, ca_path: []const u8) !void {
        const ca_pem = try readPathAlloc(self.allocator, ca_path, 16 * 1024 * 1024);
        defer self.allocator.free(ca_pem);
        try self.loadCaBundleFromMemory(ca_pem);
    }

    pub fn loadCaPath(self: *TlsContext, ca_dir_path: []const u8) !void {
        if (ca_dir_path.len == 0) return;
        const dir_fd = std.posix.openat(std.posix.AT.FDCWD, ca_dir_path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0) catch return;
        defer _ = std.posix.system.close(dir_fd);

        var anchors: std.ArrayList([]u8) = .empty;
        errdefer {
            for (anchors.items) |a| self.allocator.free(a);
            anchors.deinit(self.allocator);
        }
        for (self.trust_anchors) |existing| {
            try anchors.append(self.allocator, try self.allocator.dupe(u8, existing));
        }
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
                if (!std.mem.endsWith(u8, name, ".pem") and !std.mem.endsWith(u8, name, ".crt")) continue;
                const full = try std.fs.path.join(self.allocator, &.{ ca_dir_path, name });
                defer self.allocator.free(full);
                const pem_data = readPathAlloc(self.allocator, full, 4 * 1024 * 1024) catch continue;
                defer self.allocator.free(pem_data);
                const decoded = decodePemChain(self.allocator, pem_data, "CERTIFICATE") catch continue;
                defer self.allocator.free(decoded);
                for (decoded) |dc| try anchors.append(self.allocator, dc);
            }
        }
        self.clearTrustAnchors();
        self.trust_anchors = try anchors.toOwnedSlice(self.allocator);
    }

    pub fn isOwnCertExpired(self: *const TlsContext, now_unix: i64) !bool {
        if (self.cert_chain.len == 0) return false;
        return isCertExpired(self.cert_chain[0], now_unix);
    }

    pub fn cipherMask13(spec: []const u8) u8 {
        if (spec.len == 0) return 0b111;
        var mask: u8 = 0;
        if (cipherAllowedBySpec(spec, "TLS_AES_128_GCM_SHA256")) mask |= 0b001;
        if (cipherAllowedBySpec(spec, "TLS_AES_256_GCM_SHA384")) mask |= 0b010;
        if (cipherAllowedBySpec(spec, "TLS_CHACHA20_POLY1305_SHA256")) mask |= 0b100;
        return mask;
    }

    pub fn cipherMask12(spec: []const u8) u8 {
        if (spec.len == 0) return 0b111111;
        var mask: u8 = 0;
        for (tls12.allowed_suites, 0..) |suite, idx| {
            if (cipherAllowedBySpec(spec, suite.name())) mask |= @as(u8, 1) << @intCast(idx);
        }
        return mask;
    }

    pub fn serverConfig13(self: *const TlsContext, request_client_cert: bool) !tls_server.Config {
        if (self.cert_chain.len == 0 or self.signing_key == null) return error.NoCertificateConfigured;
        const mask = cipherMask13(self.ciphers);
        if (self.ciphers.len > 0 and mask == 0) return error.CipherNotAllowed;
        var cfg = tls_server.Config{
            .cert_chain = self.cert_chain,
            .alpn_protocols = self.alpn_protocols,
            .request_client_cert = request_client_cert,
            .allowed_cipher_mask = mask,
        };
        switch (self.signing_key.?) {
            .ed25519 => |kp| cfg.signing_key = kp,
            .ecdsa_p256 => |kp| cfg.ecdsa_p256_signing_key = kp,
            .rsa => |rk| cfg.rsa_signing_key = rk.key,
        }
        return cfg;
    }

    pub fn serverConfig12(self: *const TlsContext, request_client_cert: bool) !tls12_server.Config {
        if (self.cert_chain.len == 0 or self.signing_key == null) return error.NoCertificateConfigured;
        const mask = cipherMask12(self.ciphers);
        if (self.ciphers.len > 0 and mask == 0) return error.CipherNotAllowed;
        var cfg = tls12_server.Config{
            .cert_chain = self.cert_chain,
            .alpn_protocols = self.alpn_protocols,
            .request_client_cert = request_client_cert,
            .allowed_cipher_mask = mask,
        };
        switch (self.signing_key.?) {
            .ecdsa_p256 => |kp| cfg.ecdsa_p256_signing_key = kp,
            .rsa => |rk| cfg.rsa_signing_key = rk.key,
            .ed25519 => return error.Tls12RequiresEcdsaOrRsaKey,
        }
        return cfg;
    }
};

pub const HandshakeStatus = union(enum) {
    established,
    in_progress: struct {
        want_read: bool,
        want_write: bool,
    },
};

pub const ReadResult = union(enum) {
    data: usize,
    would_block,
    eof,
};

pub const ClientConnectOptions = struct {
    server_name: []const u8,
    verify_mode: ?VerifyMode = null,
    verify_flags: ?u8 = null,
    expected_certfp_sha256: ?[]const u8 = null,
    force_version: ?ProtocolVersion = null,
    now_unix_seconds: ?i64 = null,
    alpn_protocols: []const []const u8 = &.{},
    grease: bool = false,
    present_client_cert: bool = true,
};

pub const ServerAcceptOptions = struct {
    force_version: ?ProtocolVersion = null,
    request_client_cert: bool = false,
    verify_flags: ?u8 = null,
    now_unix_seconds: ?i64 = null,
};

fn verifyClientCertDer(
    leaf_der: []const u8,
    anchors: []const []const u8,
    vflags: u8,
    max_depth: u8,
    now_s: i64,
) !void {
    const leaf = try x509.parse(leaf_der);
    if ((vflags & SSL_VERIFY_ALLOW_NOT_YET_VALID) == 0 and now_s < leaf.not_before.epoch_seconds) {
        return error.NotYetValid;
    }
    if ((vflags & SSL_VERIFY_ALLOW_EXPIRED) == 0 and now_s > leaf.not_after.epoch_seconds) {
        return error.Expired;
    }
    const eff_now: ?i64 = if ((vflags & (SSL_VERIFY_ALLOW_EXPIRED | SSL_VERIFY_ALLOW_NOT_YET_VALID)) != 0) null else now_s;
    const allow_ss = (vflags & SSL_VERIFY_ALLOW_SELF_SIGNED) != 0;
    if (anchors.len == 0) {
        if (allow_ss) {
            _ = try x509_verify.verifySelfSignedLeaf(leaf_der);
            return;
        }
        return error.UnknownCa;
    }
    const path = x509_verify.buildServerPath(&.{leaf_der}, anchors, null, eff_now) catch |err| {
        if (allow_ss and err == error.UnknownCa) {
            _ = try x509_verify.verifySelfSignedLeaf(leaf_der);
            return;
        }
        return err;
    };
    if (path.len > @as(usize, max_depth) + 1) return error.BadCertificate;
}

pub const TlsStream = struct {
    const Engine = union(enum) {
        tls13_client: tls_client.Client,
        tls13_server: tls_server.Server,
        tls12_client: tls12_client.Client,
        tls12_server: tls12_server.Server,
    };

    allocator: std.mem.Allocator,
    engine: Engine,
    rx_wire_buf: std.ArrayList(u8) = .empty,
    rx_plain_buf: std.ArrayList(u8) = .empty,
    tx_queue: socket.WriteQueue,
    expected_certfp: ?[]u8 = null,
    certfp_checked: bool = false,
    cipher_spec: ?[]u8 = null,
    cipher_checked: bool = false,
    server_verify_flags: u8 = 0,
    server_verify_checked: bool = false,
    server_trust_anchors: []const []const u8 = &.{},
    server_max_depth: u8 = 9,
    server_now_unix: i64 = 0,
    peer_eof: bool = false,

    pub fn initClient(allocator: std.mem.Allocator, ctx: *const TlsContext, opts: ClientConnectOptions) !TlsStream {
        const ver = opts.force_version orelse ctx.protocols;
        const vmode = opts.verify_mode orelse ctx.verify_mode;
        const now_s = opts.now_unix_seconds orelse @divTrunc(platform.realtimeMillis(), 1000);
        const alpn = if (opts.alpn_protocols.len > 0) opts.alpn_protocols else ctx.alpn_protocols;

        var stream = TlsStream{
            .allocator = allocator,
            .engine = undefined,
            .tx_queue = socket.WriteQueue.init(allocator, 512 * 1024),
        };
        errdefer stream.tx_queue.deinit();

        if (opts.expected_certfp_sha256) |fp| {
            stream.expected_certfp = try allocator.dupe(u8, fp);
        }
        errdefer if (stream.expected_certfp) |fp| allocator.free(fp);

        if (ctx.ciphers.len > 0) {
            stream.cipher_spec = try allocator.dupe(u8, ctx.ciphers);
        }
        errdefer if (stream.cipher_spec) |cs| allocator.free(cs);

        const raw_vflags: u8 = if (opts.verify_flags) |vf|
            vf
        else if (opts.verify_mode) |vm| switch (vm) {
            .verify_peer => SSL_VERIFY_ENABLE,
            .none => 0,
            .certfp_pin => ctx.verify_flags,
        } else if (ctx.verify_flags != 0)
            ctx.verify_flags
        else switch (ctx.verify_mode) {
            .verify_peer => SSL_VERIFY_ENABLE,
            .none, .certfp_pin => 0,
        };
        const skip_verify = (raw_vflags & SSL_VERIFY_ENABLE) == 0 or
            (vmode == .certfp_pin and ctx.trust_anchors.len == 0 and (raw_vflags & SSL_VERIFY_ALLOW_SELF_SIGNED) == 0);

        switch (ver) {
            .tls12_only => {
                const mask12 = TlsContext.cipherMask12(ctx.ciphers);
                if (ctx.ciphers.len > 0 and mask12 == 0) return error.CipherNotAllowed;
                var c = try tls12_client.Client.init(allocator, .{
                    .server_name = opts.server_name,
                    .trust_anchors = ctx.trust_anchors,
                    .alpn_protocols = alpn,
                    .now_unix_seconds = now_s,
                    .allowed_cipher_mask = mask12,
                    .verify_policy = .{
                        .check_hostname = (raw_vflags & SSL_VERIFY_SKIP_HOSTNAME) == 0,
                        .allow_self_signed = (raw_vflags & SSL_VERIFY_ALLOW_SELF_SIGNED) != 0,
                        .allow_expired = (raw_vflags & SSL_VERIFY_ALLOW_EXPIRED) != 0,
                        .allow_not_yet_valid = (raw_vflags & SSL_VERIFY_ALLOW_NOT_YET_VALID) != 0,
                        .allow_revoked = (raw_vflags & SSL_VERIFY_ALLOW_REVOKED) != 0,
                        .max_depth = ctx.max_depth,
                    },
                });
                errdefer c.deinit();
                if (skip_verify) c.disableServerCertVerification();
                if (opts.present_client_cert and ctx.cert_chain.len > 0) {
                    if (ctx.signing_key) |sk| switch (sk) {
                        .ecdsa_p256 => |kp| c.setClientCertEcdsaP256(ctx.cert_chain[0], kp),
                        .rsa => |rk| c.setClientCertRsa(ctx.cert_chain[0], rk.key),
                        .ed25519 => {},
                    };
                }
                const ch = try c.start();
                defer allocator.free(ch);
                try stream.tx_queue.enqueue(ch);
                stream.engine = .{ .tls12_client = c };
            },
            .tls13_only, .tls12_and_tls13 => {
                const mask13 = TlsContext.cipherMask13(ctx.ciphers);
                if (ctx.ciphers.len > 0 and mask13 == 0) return error.CipherNotAllowed;
                var c = try tls_client.Client.init(allocator, .{
                    .server_name = opts.server_name,
                    .trust_anchors = ctx.trust_anchors,
                    .alpn_protocols = alpn,
                    .now_unix_seconds = now_s,
                    .grease = opts.grease,
                    .allowed_cipher_mask = mask13,
                    .verify_policy = .{
                        .check_hostname = (raw_vflags & SSL_VERIFY_SKIP_HOSTNAME) == 0,
                        .allow_self_signed = (raw_vflags & SSL_VERIFY_ALLOW_SELF_SIGNED) != 0,
                        .allow_expired = (raw_vflags & SSL_VERIFY_ALLOW_EXPIRED) != 0,
                        .allow_not_yet_valid = (raw_vflags & SSL_VERIFY_ALLOW_NOT_YET_VALID) != 0,
                        .allow_revoked = (raw_vflags & SSL_VERIFY_ALLOW_REVOKED) != 0,
                        .max_depth = ctx.max_depth,
                    },
                });
                errdefer c.deinit();
                if (skip_verify) c.disableServerCertVerification();
                if (opts.present_client_cert and ctx.cert_chain.len > 0) {
                    if (ctx.signing_key) |sk| switch (sk) {
                        .ed25519 => |kp| c.setClientCertStdEd25519(ctx.cert_chain[0], kp),
                        .ecdsa_p256 => |kp| c.setClientCertEcdsaP256(ctx.cert_chain[0], kp),
                        .rsa => |rk| c.setClientCertRsa(ctx.cert_chain[0], rk.key),
                    };
                }
                const ch = try c.start();
                defer allocator.free(ch);
                try stream.tx_queue.enqueue(ch);
                stream.engine = .{ .tls13_client = c };
            },
        }
        return stream;
    }

    pub fn initServer(allocator: std.mem.Allocator, ctx: *const TlsContext, opts: ServerAcceptOptions) !TlsStream {
        const ver = opts.force_version orelse ctx.protocols;
        const vflags = opts.verify_flags orelse ctx.verify_flags;
        const req_cert = opts.request_client_cert or ((vflags & SSL_VERIFY_ENABLE) != 0);
        var stream = TlsStream{
            .allocator = allocator,
            .engine = undefined,
            .tx_queue = socket.WriteQueue.init(allocator, 512 * 1024),
            .server_verify_flags = vflags,
            .server_trust_anchors = ctx.trust_anchors,
            .server_max_depth = ctx.max_depth,
            .server_now_unix = opts.now_unix_seconds orelse @divTrunc(platform.realtimeMillis(), 1000),
        };
        errdefer stream.tx_queue.deinit();

        if (ctx.ciphers.len > 0) {
            stream.cipher_spec = try allocator.dupe(u8, ctx.ciphers);
        }
        errdefer if (stream.cipher_spec) |cs| allocator.free(cs);

        switch (ver) {
            .tls12_only => {
                const cfg = try ctx.serverConfig12(req_cert);
                stream.engine = .{ .tls12_server = try tls12_server.Server.init(allocator, cfg) };
            },
            .tls13_only, .tls12_and_tls13 => {
                const cfg = try ctx.serverConfig13(req_cert);
                stream.engine = .{ .tls13_server = try tls_server.Server.init(allocator, cfg) };
            },
        }
        return stream;
    }

    pub fn deinit(self: *TlsStream) void {
        switch (self.engine) {
            .tls13_client => |*c| c.deinit(),
            .tls13_server => |*s| s.deinit(),
            .tls12_client => |*c| c.deinit(),
            .tls12_server => |*s| s.deinit(),
        }
        self.rx_wire_buf.deinit(self.allocator);
        self.rx_plain_buf.deinit(self.allocator);
        self.tx_queue.deinit();
        if (self.expected_certfp) |fp| self.allocator.free(fp);
        if (self.cipher_spec) |cs| self.allocator.free(cs);
    }

    pub fn negotiatedCipherName(self: *const TlsStream) ?[]const u8 {
        return switch (self.engine) {
            .tls13_client => |*c| c.cipherName(),
            .tls13_server => |*s| s.cipherName(),
            .tls12_client => |*c| c.cipherName(),
            .tls12_server => |*s| s.cipherName(),
        };
    }

    pub fn handshakeDone(self: *const TlsStream) bool {
        return switch (self.engine) {
            .tls13_client => |*c| c.handshakeDone(),
            .tls13_server => |*s| s.handshakeDone(),
            .tls12_client => |*c| c.handshakeDone(),
            .tls12_server => |*s| s.handshakeDone(),
        };
    }

    pub fn hasPendingWrite(self: *const TlsStream) bool {
        return !self.tx_queue.isEmpty();
    }

    pub fn flush(self: *TlsStream, fd: std.posix.fd_t) !usize {
        return self.tx_queue.flush(fd);
    }

    fn nextWireRecordLen(buf: []const u8) ?usize {
        if (buf.len < 5) return null;
        const payload_len: usize = std.mem.readInt(u16, buf[3..5], .big);
        const total = 5 + payload_len;
        if (buf.len < total) return null;
        return total;
    }

    fn consumeWirePrefix(self: *TlsStream, n: usize) void {
        const rem = self.rx_wire_buf.items.len - n;
        if (rem > 0) {
            std.mem.copyForwards(u8, self.rx_wire_buf.items[0..rem], self.rx_wire_buf.items[n..]);
        }
        self.rx_wire_buf.shrinkRetainingCapacity(rem);
    }

    fn readSocketIntoWireBuf(self: *TlsStream, fd: std.posix.fd_t) !void {
        var tmp: [8192]u8 = undefined;
        while (true) {
            const n_opt = try socket.readNonBlocking(fd, &tmp);
            const n = n_opt orelse break;
            if (n == 0) {
                self.peer_eof = true;
                break;
            }
            try self.rx_wire_buf.appendSlice(self.allocator, tmp[0..n]);
            if (n < tmp.len) break;
        }
    }

    pub fn stepHandshake(self: *TlsStream, fd: std.posix.fd_t) !HandshakeStatus {
        _ = try self.flush(fd);

        if (!self.handshakeDone()) {
            try self.readSocketIntoWireBuf(fd);
            while (!self.handshakeDone()) {
                const rec_len = nextWireRecordLen(self.rx_wire_buf.items) orelse break;
                const rec = try self.allocator.dupe(u8, self.rx_wire_buf.items[0..rec_len]);
                defer self.allocator.free(rec);
                self.consumeWirePrefix(rec_len);

                switch (self.engine) {
                    .tls13_client => |*c| {
                        switch (try c.feed(rec)) {
                            .need_more => {},
                            .bytes_to_send => |bytes| {
                                defer self.allocator.free(bytes);
                                try self.tx_queue.enqueue(bytes);
                            },
                        }
                    },
                    .tls13_server => |*s| {
                        switch (try s.feed(rec)) {
                            .need_more => {},
                            .bytes_to_send => |bytes| {
                                defer self.allocator.free(bytes);
                                try self.tx_queue.enqueue(bytes);
                            },
                        }
                    },
                    .tls12_client => |*c| {
                        switch (try c.feed(rec)) {
                            .need_more => {},
                            .bytes_to_send => |bytes| {
                                defer self.allocator.free(bytes);
                                try self.tx_queue.enqueue(bytes);
                            },
                        }
                    },
                    .tls12_server => |*s| {
                        switch (try s.feed(rec)) {
                            .need_more => {},
                            .bytes_to_send => |bytes| {
                                defer self.allocator.free(bytes);
                                try self.tx_queue.enqueue(bytes);
                            },
                        }
                    },
                }
                _ = try self.flush(fd);
            }
        }

        if (self.handshakeDone()) {
            if (!self.cipher_checked) {
                self.cipher_checked = true;
                if (self.cipher_spec) |cs| {
                    const cn = self.negotiatedCipherName() orelse return error.CipherNotAllowed;
                    if (!TlsContext.cipherAllowedBySpec(cs, cn)) return error.CipherNotAllowed;
                }
            }
            if (!self.server_verify_checked) {
                self.server_verify_checked = true;
                if ((self.server_verify_flags & SSL_VERIFY_ENABLE) != 0) {
                    const cder = self.peerCertDer() orelse return error.NoClientCertificate;
                    try verifyClientCertDer(cder, self.server_trust_anchors, self.server_verify_flags, self.server_max_depth, self.server_now_unix);
                }
            }
            if (!self.certfp_checked) {
                self.certfp_checked = true;
                if (self.expected_certfp) |expected| {
                    var got_buf: [128]u8 = undefined;
                    const got = self.peerCertFpSha256(&got_buf) orelse return error.CertFpMismatch;
                    if (!std.ascii.eqlIgnoreCase(got, expected)) return error.CertFpMismatch;
                }
            }
            if (!self.tx_queue.isEmpty()) {
                return .{ .in_progress = .{ .want_read = false, .want_write = true } };
            }
            return .established;
        }

        if (self.peer_eof) return error.UnexpectedEof;
        return .{ .in_progress = .{
            .want_read = nextWireRecordLen(self.rx_wire_buf.items) == null,
            .want_write = !self.tx_queue.isEmpty(),
        } };
    }

    pub fn writePlaintext(self: *TlsStream, fd: std.posix.fd_t, data: []const u8) !usize {
        if (!self.handshakeDone()) return error.BadState;
        if (data.len > 0) {
            const wire = switch (self.engine) {
                .tls13_client => |*c| try c.encrypt(data),
                .tls13_server => |*s| try s.encrypt(data),
                .tls12_client => |*c| try c.encrypt(data),
                .tls12_server => |*s| try s.encrypt(data),
            };
            defer self.allocator.free(wire);
            try self.tx_queue.enqueue(wire);
        }
        _ = try self.flush(fd);
        return data.len;
    }

    pub fn readPlaintext(self: *TlsStream, fd: std.posix.fd_t, out: []u8) !ReadResult {
        if (!self.handshakeDone()) return error.BadState;

        if (self.rx_plain_buf.items.len == 0) {
            try self.readSocketIntoWireBuf(fd);
            while (nextWireRecordLen(self.rx_wire_buf.items)) |rec_len| {
                const rec = try self.allocator.dupe(u8, self.rx_wire_buf.items[0..rec_len]);
                defer self.allocator.free(rec);
                self.consumeWirePrefix(rec_len);

                switch (self.engine) {
                    .tls13_client => |*c| {
                        const res = c.decryptApp(rec) catch |err| switch (err) {
                            error.EndOfStream => return .eof,
                            else => return err,
                        };
                        switch (res) {
                            .application_data => |plain| {
                                defer self.allocator.free(plain);
                                try self.rx_plain_buf.appendSlice(self.allocator, plain);
                            },
                            .control => {},
                        }
                    },
                    .tls13_server => |*s| {
                        const plain = s.decrypt(rec) catch |err| switch (err) {
                            error.TlsAlert => {
                                if (s.peer_alert) |al| {
                                    if (al.description == .close_notify) return .eof;
                                }
                                return err;
                            },
                            else => return err,
                        };
                        defer self.allocator.free(plain);
                        if (try s.takePendingSend()) |ku_reply| {
                            defer self.allocator.free(ku_reply);
                            try self.tx_queue.enqueue(ku_reply);
                            _ = try self.flush(fd);
                        }
                        if (plain.len > 0) try self.rx_plain_buf.appendSlice(self.allocator, plain);
                    },
                    .tls12_client => |*c| {
                        const plain = c.decrypt(rec) catch |err| switch (err) {
                            error.EndOfStream => return .eof,
                            else => return err,
                        };
                        defer self.allocator.free(plain);
                        if (plain.len > 0) try self.rx_plain_buf.appendSlice(self.allocator, plain);
                    },
                    .tls12_server => |*s| {
                        const plain = s.decrypt(rec) catch |err| switch (err) {
                            error.TlsAlert => {
                                if (s.peer_alert) |al| {
                                    if (al.description == .close_notify) return .eof;
                                }
                                return err;
                            },
                            else => return err,
                        };
                        defer self.allocator.free(plain);
                        if (plain.len > 0) try self.rx_plain_buf.appendSlice(self.allocator, plain);
                    },
                }

                if (self.rx_plain_buf.items.len > 0) break;
            }
        }

        if (self.rx_plain_buf.items.len > 0) {
            const n = @min(out.len, self.rx_plain_buf.items.len);
            @memcpy(out[0..n], self.rx_plain_buf.items[0..n]);
            const rem = self.rx_plain_buf.items.len - n;
            if (rem > 0) {
                std.mem.copyForwards(u8, self.rx_plain_buf.items[0..rem], self.rx_plain_buf.items[n..]);
            }
            self.rx_plain_buf.shrinkRetainingCapacity(rem);
            return .{ .data = n };
        }

        if (self.peer_eof) return .eof;
        return .would_block;
    }

    pub fn closeNotify(self: *TlsStream, fd: std.posix.fd_t) !void {
        if (!self.handshakeDone()) return;
        const alert_rec = switch (self.engine) {
            .tls13_client => |*c| try c.closeNotify(),
            .tls13_server => |*s| try s.closeNotify(),
            .tls12_client => |*c| try c.closeNotify(),
            .tls12_server => |*s| try s.closeNotify(),
        };
        defer self.allocator.free(alert_rec);
        try self.tx_queue.enqueue(alert_rec);
        _ = try self.flush(fd);
    }

    pub fn peerCertDer(self: *const TlsStream) ?[]const u8 {
        return switch (self.engine) {
            .tls13_client => |*c| c.serverCertDer(),
            .tls13_server => |*s| s.clientCertDer(),
            .tls12_client => |*c| c.serverCertDer(),
            .tls12_server => |*s| s.clientCertDer(),
        };
    }

    pub fn peerCertFpSha256(self: *const TlsStream, buf: []u8) ?[]const u8 {
        const der = self.peerCertDer() orelse return null;
        return formatCertFpColonHex(der, .sha256, buf) catch null;
    }

    pub fn peerCertFpSha1(self: *const TlsStream, buf: []u8) ?[]const u8 {
        const der = self.peerCertDer() orelse return null;
        return formatCertFpColonHex(der, .sha1, buf) catch null;
    }
};

// ---------------------------------------------------------------------------
// Live Loopback Reactor + Socket + ArmorTLS Integration Tests
// ---------------------------------------------------------------------------

const reactor_mod = @import("reactor.zig");
const cidr = @import("../core/cidr.zig");
const x509_selfsign = @import("../proto/x509_selfsign.zig");

fn driveLoopbackTls(
    client_stream: *TlsStream,
    client_fd: std.posix.fd_t,
    server_stream: *TlsStream,
    server_fd: std.posix.fd_t,
) !void {
    var r = try reactor_mod.Reactor.init(std.testing.allocator, 16);
    defer r.deinit();

    var evs: [8]reactor_mod.Event = undefined;
    for (0..64) |_| {
        const cs = try client_stream.stepHandshake(client_fd);
        const ss = try server_stream.stepHandshake(server_fd);
        if (cs == .established and ss == .established) return;

        r.unregister(client_fd);
        r.unregister(server_fd);
        if (cs == .in_progress) {
            try r.register(client_fd, 1, .{
                .readable = cs.in_progress.want_read,
                .writable = cs.in_progress.want_write,
            });
        }
        if (ss == .in_progress) {
            try r.register(server_fd, 2, .{
                .readable = ss.in_progress.want_read,
                .writable = ss.in_progress.want_write,
            });
        }
        _ = try r.poll(&evs, 50);
    }
    return error.HandshakeTimeout;
}

test "Live loopback TLS 1.3 handshake, app data, certfp, and close_notify over Reactor" {
    const a = std.testing.allocator;
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x42));
    var cert_buf: [1024]u8 = undefined;
    const cert_der = try x509_selfsign.buildSelfSigned(&cert_buf, .{
        .common_name = "irc.test.local",
        .dns_names = &.{"irc.test.local"},
        .not_before = 1_704_067_200,
        .not_after = 1_924_991_999,
        .serial = &.{ 0x01, 0x02 },
        .key_pair = kp,
        .is_ca = true,
    });
    var cert_pem_buf: [2048]u8 = undefined;
    const cert_pem = try pem.encode(&cert_pem_buf, "CERTIFICATE", cert_der);

    var sk_der_buf: [64]u8 = undefined;
    const sk_der = try ed25519_pkcs8.encode(&sk_der_buf, kp.secret_key.seed());
    var key_pem_buf: [256]u8 = undefined;
    const key_pem = try pem.encode(&key_pem_buf, "PRIVATE KEY", sk_der);

    var srv_ctx = TlsContext.init(a);
    defer srv_ctx.deinit();
    try srv_ctx.loadCertAndKeyFromMemory(cert_pem, key_pem);

    var cli_ctx = TlsContext.init(a);
    defer cli_ctx.deinit();
    try cli_ctx.loadCaBundleFromMemory(cert_pem);

    var listener = try socket.ListenerSocket.bindAndListen(cidr.IpAddr.parse("127.0.0.1").?, 0, 4);
    defer listener.deinit();

    const conn = try socket.connectNonBlocking(cidr.IpAddr.parse("127.0.0.1").?, listener.port, null);
    defer socket.closeFd(conn.fd);

    var srv_fd: std.posix.fd_t = -1;
    for (0..50) |_| {
        if (try listener.accept()) |acc| {
            srv_fd = acc.fd;
            break;
        }
        socket.sleepMs(1);
    }
    try std.testing.expect(srv_fd >= 0);
    defer socket.closeFd(srv_fd);

    var expected_fp_buf: [128]u8 = undefined;
    const expected_fp = try formatCertFpColonHex(cert_der, .sha256, &expected_fp_buf);

    var srv_tls = try TlsStream.initServer(a, &srv_ctx, .{ .force_version = .tls13_only });
    defer srv_tls.deinit();

    var cli_tls = try TlsStream.initClient(a, &cli_ctx, .{
        .server_name = "irc.test.local",
        .verify_mode = .verify_peer,
        .expected_certfp_sha256 = expected_fp,
        .force_version = .tls13_only,
        .now_unix_seconds = 1_750_000_000,
    });
    defer cli_tls.deinit();

    try driveLoopbackTls(&cli_tls, conn.fd, &srv_tls, srv_fd);

    // Bidirectional app data
    _ = try cli_tls.writePlaintext(conn.fd, "NICK Zigdrop\r\n");
    var rbuf: [128]u8 = undefined;
    var got_len: usize = 0;
    for (0..20) |_| {
        switch (try srv_tls.readPlaintext(srv_fd, &rbuf)) {
            .data => |n| {
                got_len = n;
                break;
            },
            .would_block => socket.sleepMs(1),
            .eof => return error.UnexpectedEof,
        }
    }
    try std.testing.expectEqualStrings("NICK Zigdrop\r\n", rbuf[0..got_len]);

    _ = try srv_tls.writePlaintext(srv_fd, ":srv 001 Zigdrop :Welcome\r\n");
    for (0..20) |_| {
        switch (try cli_tls.readPlaintext(conn.fd, &rbuf)) {
            .data => |n| {
                got_len = n;
                break;
            },
            .would_block => socket.sleepMs(1),
            .eof => return error.UnexpectedEof,
        }
    }
    try std.testing.expectEqualStrings(":srv 001 Zigdrop :Welcome\r\n", rbuf[0..got_len]);

    // Close notify -> clean .eof
    try cli_tls.closeNotify(conn.fd);
    var saw_eof = false;
    for (0..20) |_| {
        switch (try srv_tls.readPlaintext(srv_fd, &rbuf)) {
            .eof => {
                saw_eof = true;
                break;
            },
            .would_block => socket.sleepMs(1),
            .data => {},
        }
    }
    try std.testing.expect(saw_eof);
}

test "Live loopback TLS 1.2 handshake and untrusted cert rejection" {
    const a = std.testing.allocator;
    const kp = try ecdsa_p256.generateDeterministic(@splat(0x21));
    var cert_buf: [1024]u8 = undefined;
    const cert_der = try x509_selfsign.buildSelfSignedEcdsaP256(&cert_buf, .{
        .common_name = "tls12.test.local",
        .dns_names = &.{"tls12.test.local"},
        .not_before = 1_704_067_200,
        .not_after = 1_924_991_999,
        .serial = &.{ 0x05, 0x06 },
        .key_pair = kp,
        .is_ca = true,
    });

    var cert_pem_buf: [2048]u8 = undefined;
    const cert_pem = try pem.encode(&cert_pem_buf, "CERTIFICATE", cert_der);

    // PKCS#8 wrapping SEC1/raw scalar via ec_pkcs format? Use SEC1/PKCS8 or direct TlsContext!
    // Build minimal SEC1 ECPrivateKey: SEQUENCE { INTEGER 1, OCTET STRING scalar[32] }
    var sec1_der: [39]u8 = undefined;
    sec1_der[0] = 0x30;
    sec1_der[1] = 37;
    sec1_der[2] = 0x02;
    sec1_der[3] = 0x01;
    sec1_der[4] = 0x01;
    sec1_der[5] = 0x04;
    sec1_der[6] = 32;
    @memcpy(sec1_der[7..39], &kp.secret_key.bytes);
    var key_pem_buf: [256]u8 = undefined;
    const key_pem = try pem.encode(&key_pem_buf, "EC PRIVATE KEY", &sec1_der);

    var srv_ctx = TlsContext.init(a);
    defer srv_ctx.deinit();
    try srv_ctx.loadCertAndKeyFromMemory(cert_pem, key_pem);

    var cli_ctx_trusted = TlsContext.init(a);
    defer cli_ctx_trusted.deinit();
    try cli_ctx_trusted.loadCaBundleFromMemory(cert_pem);

    var cli_ctx_untrusted = TlsContext.init(a);
    defer cli_ctx_untrusted.deinit();

    // 1. Trusted TLS 1.2 loopback succeeds
    {
        var listener = try socket.ListenerSocket.bindAndListen(cidr.IpAddr.parse("127.0.0.1").?, 0, 4);
        defer listener.deinit();
        const conn = try socket.connectNonBlocking(cidr.IpAddr.parse("127.0.0.1").?, listener.port, null);
        defer socket.closeFd(conn.fd);
        var srv_fd: std.posix.fd_t = -1;
        for (0..50) |_| {
            if (try listener.accept()) |acc| {
                srv_fd = acc.fd;
                break;
            }
            socket.sleepMs(1);
        }
        defer socket.closeFd(srv_fd);

        var srv_tls = try TlsStream.initServer(a, &srv_ctx, .{ .force_version = .tls12_only });
        defer srv_tls.deinit();
        var cli_tls = try TlsStream.initClient(a, &cli_ctx_trusted, .{
            .server_name = "tls12.test.local",
            .verify_mode = .verify_peer,
            .force_version = .tls12_only,
            .now_unix_seconds = 1_750_000_000,
        });
        defer cli_tls.deinit();

        try driveLoopbackTls(&cli_tls, conn.fd, &srv_tls, srv_fd);
        _ = try cli_tls.writePlaintext(conn.fd, "TLS12-OK");
        var rbuf: [32]u8 = undefined;
        var got_len: usize = 0;
        for (0..20) |_| {
            switch (try srv_tls.readPlaintext(srv_fd, &rbuf)) {
                .data => |n| {
                    got_len = n;
                    break;
                },
                .would_block => socket.sleepMs(1),
                .eof => return error.UnexpectedEof,
            }
        }
        try std.testing.expectEqualStrings("TLS12-OK", rbuf[0..got_len]);
    }

    // 2. Untrusted server cert fails closed when verify_peer is enabled without matching CA
    {
        var listener = try socket.ListenerSocket.bindAndListen(cidr.IpAddr.parse("127.0.0.1").?, 0, 4);
        defer listener.deinit();
        const conn = try socket.connectNonBlocking(cidr.IpAddr.parse("127.0.0.1").?, listener.port, null);
        defer socket.closeFd(conn.fd);
        var srv_fd: std.posix.fd_t = -1;
        for (0..50) |_| {
            if (try listener.accept()) |acc| {
                srv_fd = acc.fd;
                break;
            }
            socket.sleepMs(1);
        }
        defer socket.closeFd(srv_fd);

        var srv_tls = try TlsStream.initServer(a, &srv_ctx, .{ .force_version = .tls13_only });
        defer srv_tls.deinit();
        var cli_tls = try TlsStream.initClient(a, &cli_ctx_untrusted, .{
            .server_name = "tls12.test.local",
            .verify_mode = .verify_peer,
            .force_version = .tls13_only,
            .now_unix_seconds = 1_750_000_000,
        });
        defer cli_tls.deinit();

        const res = driveLoopbackTls(&cli_tls, conn.fd, &srv_tls, srv_fd);
        try std.testing.expect(std.meta.isError(res));
    }
}

test "TlsContext.validateCipherSpec accepts AEAD suites and rejects weak legacy ciphers" {
    try std.testing.expect(TlsContext.validateCipherSpec("TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:!aNULL:!eNULL"));
    try std.testing.expect(TlsContext.validateCipherSpec("HIGH:!RC4:!3DES:!MD5"));
    try std.testing.expect(!TlsContext.validateCipherSpec("RC4-MD5:RC4"));
    try std.testing.expect(!TlsContext.validateCipherSpec("DEFAULT:NULL"));
    try std.testing.expect(!TlsContext.validateCipherSpec("ECDHE-RSA-AES128-GCM-SHA256,aNULL"));
}

test "TlsContext.cipherAllowedBySpec and TlsStream enforce ssl-ciphers policy at runtime" {
    try std.testing.expect(TlsContext.cipherAllowedBySpec("", "TLS_AES_128_GCM_SHA256"));
    try std.testing.expect(TlsContext.cipherAllowedBySpec("HIGH:!RC4:!MD5", "TLS_AES_128_GCM_SHA256"));
    try std.testing.expect(TlsContext.cipherAllowedBySpec("TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"));
    try std.testing.expect(TlsContext.cipherAllowedBySpec("ECDHE+AESGCM", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"));
    try std.testing.expect(TlsContext.cipherAllowedBySpec("ECDHE-RSA-AES256-GCM-SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"));
    try std.testing.expect(!TlsContext.cipherAllowedBySpec("!AES128", "TLS_AES_128_GCM_SHA256"));
    try std.testing.expect(!TlsContext.cipherAllowedBySpec("TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"));
    try std.testing.expect(!TlsContext.cipherAllowedBySpec("ECDHE+CHACHA20", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"));
    try std.testing.expect(!TlsContext.cipherAllowedBySpec("RC4-MD5", "TLS_AES_128_GCM_SHA256"));

    const a = std.testing.allocator;
    const kp = try ecdsa_p256.generateDeterministic(@splat(0x33));
    var cert_buf: [1024]u8 = undefined;
    const cert_der = try x509_selfsign.buildSelfSignedEcdsaP256(&cert_buf, .{
        .common_name = "cipher.test.local",
        .dns_names = &.{"cipher.test.local"},
        .not_before = 1_704_067_200,
        .not_after = 1_924_991_999,
        .serial = &.{ 0x09, 0x0A },
        .key_pair = kp,
        .is_ca = true,
    });
    var cert_pem_buf: [2048]u8 = undefined;
    const cert_pem = try pem.encode(&cert_pem_buf, "CERTIFICATE", cert_der);

    var sec1_der: [39]u8 = undefined;
    sec1_der[0] = 0x30;
    sec1_der[1] = 37;
    sec1_der[2] = 0x02;
    sec1_der[3] = 0x01;
    sec1_der[4] = 0x01;
    sec1_der[5] = 0x04;
    sec1_der[6] = 32;
    @memcpy(sec1_der[7..39], &kp.secret_key.bytes);
    var key_pem_buf: [256]u8 = undefined;
    const key_pem = try pem.encode(&key_pem_buf, "EC PRIVATE KEY", &sec1_der);

    var srv_ctx = TlsContext.init(a);
    defer srv_ctx.deinit();
    try srv_ctx.loadCertAndKeyFromMemory(cert_pem, key_pem);

    var cli_ctx_allow = TlsContext.init(a);
    defer cli_ctx_allow.deinit();
    try cli_ctx_allow.loadCaBundleFromMemory(cert_pem);
    try cli_ctx_allow.setCiphers("HIGH:!RC4");

    var negotiated_name: []const u8 = "";
    {
        var listener = try socket.ListenerSocket.bindAndListen(cidr.IpAddr.parse("127.0.0.1").?, 0, 4);
        defer listener.deinit();
        const conn = try socket.connectNonBlocking(cidr.IpAddr.parse("127.0.0.1").?, listener.port, null);
        defer socket.closeFd(conn.fd);
        var srv_fd: std.posix.fd_t = -1;
        for (0..50) |_| {
            if (try listener.accept()) |acc| {
                srv_fd = acc.fd;
                break;
            }
            socket.sleepMs(1);
        }
        defer socket.closeFd(srv_fd);

        var srv_tls = try TlsStream.initServer(a, &srv_ctx, .{ .force_version = .tls13_only });
        defer srv_tls.deinit();
        var cli_tls = try TlsStream.initClient(a, &cli_ctx_allow, .{
            .server_name = "cipher.test.local",
            .verify_mode = .verify_peer,
            .force_version = .tls13_only,
            .now_unix_seconds = 1_750_000_000,
        });
        defer cli_tls.deinit();

        try driveLoopbackTls(&cli_tls, conn.fd, &srv_tls, srv_fd);
        negotiated_name = cli_tls.negotiatedCipherName().?;
        try std.testing.expectEqualStrings(negotiated_name, srv_tls.negotiatedCipherName().?);
    }

    var cli_ctx_deny = TlsContext.init(a);
    defer cli_ctx_deny.deinit();
    try cli_ctx_deny.loadCaBundleFromMemory(cert_pem);
    try cli_ctx_deny.setCiphers("!AES128:!AES256:!CHACHA20");

    {
        var listener = try socket.ListenerSocket.bindAndListen(cidr.IpAddr.parse("127.0.0.1").?, 0, 4);
        defer listener.deinit();
        const conn = try socket.connectNonBlocking(cidr.IpAddr.parse("127.0.0.1").?, listener.port, null);
        defer socket.closeFd(conn.fd);
        var srv_fd: std.posix.fd_t = -1;
        for (0..50) |_| {
            if (try listener.accept()) |acc| {
                srv_fd = acc.fd;
                break;
            }
            socket.sleepMs(1);
        }
        defer socket.closeFd(srv_fd);

        var srv_tls = try TlsStream.initServer(a, &srv_ctx, .{ .force_version = .tls13_only });
        defer srv_tls.deinit();
        try std.testing.expectError(error.CipherNotAllowed, TlsStream.initClient(a, &cli_ctx_deny, .{
            .server_name = "cipher.test.local",
            .verify_mode = .verify_peer,
            .force_version = .tls13_only,
            .now_unix_seconds = 1_750_000_000,
        }));
    }
}

test "Pre-handshake cipher negotiation and granular Eggdrop ssl-verify bitmasks" {
    const a = std.testing.allocator;
    const kp = try ecdsa_p256.generateDeterministic(@splat(0x44));
    var cert_buf: [1024]u8 = undefined;
    // Validity window: [1_704_067_200, 1_924_991_999]
    const cert_der = try x509_selfsign.buildSelfSignedEcdsaP256(&cert_buf, .{
        .common_name = "policy.test.local",
        .dns_names = &.{"policy.test.local"},
        .not_before = 1_704_067_200,
        .not_after = 1_924_991_999,
        .serial = &.{ 0x0B, 0x0C },
        .key_pair = kp,
        .is_ca = false,
    });
    var cert_pem_buf: [2048]u8 = undefined;
    const cert_pem = try pem.encode(&cert_pem_buf, "CERTIFICATE", cert_der);

    var sec1_der: [39]u8 = undefined;
    sec1_der[0] = 0x30;
    sec1_der[1] = 37;
    sec1_der[2] = 0x02;
    sec1_der[3] = 0x01;
    sec1_der[4] = 0x01;
    sec1_der[5] = 0x04;
    sec1_der[6] = 32;
    @memcpy(sec1_der[7..39], &kp.secret_key.bytes);
    var key_pem_buf: [256]u8 = undefined;
    const key_pem = try pem.encode(&key_pem_buf, "EC PRIVATE KEY", &sec1_der);

    // 1. Pre-handshake cipher negotiation: force TLS_AES_256_GCM_SHA384 on TLS 1.3 and ChaCha20 on TLS 1.2
    var srv_ctx = TlsContext.init(a);
    defer srv_ctx.deinit();
    try srv_ctx.loadCertAndKeyFromMemory(cert_pem, key_pem);

    const runHandshakeWithOpts = struct {
        fn run(
            alloc: std.mem.Allocator,
            sctx: *const TlsContext,
            ciphers: []const u8,
            ver: ProtocolVersion,
            server_name: []const u8,
            vflags: u8,
            now_s: i64,
        ) ![]const u8 {
            var cli_ctx = TlsContext.init(alloc);
            defer cli_ctx.deinit();
            try cli_ctx.setCiphers(ciphers);

            var listener = try socket.ListenerSocket.bindAndListen(cidr.IpAddr.parse("127.0.0.1").?, 0, 4);
            defer listener.deinit();
            const conn = try socket.connectNonBlocking(cidr.IpAddr.parse("127.0.0.1").?, listener.port, null);
            defer socket.closeFd(conn.fd);
            var srv_fd: std.posix.fd_t = -1;
            for (0..50) |_| {
                if (try listener.accept()) |acc| {
                    srv_fd = acc.fd;
                    break;
                }
                socket.sleepMs(1);
            }
            defer socket.closeFd(srv_fd);

            var srv_tls = try TlsStream.initServer(alloc, sctx, .{ .force_version = ver });
            defer srv_tls.deinit();
            var cli_tls = try TlsStream.initClient(alloc, &cli_ctx, .{
                .server_name = server_name,
                .verify_flags = vflags,
                .force_version = ver,
                .now_unix_seconds = now_s,
            });
            defer cli_tls.deinit();

            try driveLoopbackTls(&cli_tls, conn.fd, &srv_tls, srv_fd);
            return cli_tls.negotiatedCipherName().?;
        }
    }.run;

    // Pre-handshake AES-256-GCM negotiation on TLS 1.3 (even when server prefers AES-128 by default)
    const c13 = try runHandshakeWithOpts(a, &srv_ctx, "TLS_AES_256_GCM_SHA384", .tls13_only, "policy.test.local", SSL_VERIFY_ENABLE | SSL_VERIFY_ALLOW_SELF_SIGNED, 1_750_000_000);
    try std.testing.expectEqualStrings("TLS_AES_256_GCM_SHA384", c13);

    // Pre-handshake ChaCha20 negotiation on TLS 1.2
    const c12 = try runHandshakeWithOpts(a, &srv_ctx, "ECDHE-ECDSA-CHACHA20-POLY1305", .tls12_only, "policy.test.local", SSL_VERIFY_ENABLE | SSL_VERIFY_ALLOW_SELF_SIGNED, 1_750_000_000);
    try std.testing.expectEqualStrings("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", c12);

    // 2. Granular ssl-verify bitmask:
    // Bit 1 without bit 2 rejects self-signed cert (UnknownCa)
    try std.testing.expectError(error.UnknownCa, runHandshakeWithOpts(a, &srv_ctx, "", .tls13_only, "policy.test.local", SSL_VERIFY_ENABLE, 1_750_000_000));
    // Bit 1|2 rejects wrong hostname, bit 1|2|4 skips hostname check
    try std.testing.expectError(error.CertificateNameMismatch, runHandshakeWithOpts(a, &srv_ctx, "", .tls13_only, "wrong.host", SSL_VERIFY_ENABLE | SSL_VERIFY_ALLOW_SELF_SIGNED, 1_750_000_000));
    _ = try runHandshakeWithOpts(a, &srv_ctx, "", .tls13_only, "wrong.host", SSL_VERIFY_ENABLE | SSL_VERIFY_ALLOW_SELF_SIGNED | SSL_VERIFY_SKIP_HOSTNAME, 1_750_000_000);
    // Bit 1|2 rejects expired cert (now > not_after), bit 1|2|8 allows expired
    try std.testing.expectError(error.Expired, runHandshakeWithOpts(a, &srv_ctx, "", .tls13_only, "policy.test.local", SSL_VERIFY_ENABLE | SSL_VERIFY_ALLOW_SELF_SIGNED, 1_950_000_000));
    _ = try runHandshakeWithOpts(a, &srv_ctx, "", .tls13_only, "policy.test.local", SSL_VERIFY_ENABLE | SSL_VERIFY_ALLOW_SELF_SIGNED | SSL_VERIFY_ALLOW_EXPIRED, 1_950_000_000);
    // Bit 1|2 rejects not-yet-valid cert (now < not_before), bit 1|2|16 allows not-yet-valid
    try std.testing.expectError(error.NotYetValid, runHandshakeWithOpts(a, &srv_ctx, "", .tls13_only, "policy.test.local", SSL_VERIFY_ENABLE | SSL_VERIFY_ALLOW_SELF_SIGNED, 1_600_000_000));
    _ = try runHandshakeWithOpts(a, &srv_ctx, "", .tls13_only, "policy.test.local", SSL_VERIFY_ENABLE | SSL_VERIFY_ALLOW_SELF_SIGNED | SSL_VERIFY_ALLOW_NOT_YET_VALID, 1_600_000_000);
}

test "Outbound mTLS client certificate presentation and server-side client cert verification" {
    const a = std.testing.allocator;
    const srv_kp = try ecdsa_p256.generateDeterministic(@splat(0x55));
    var srv_cert_buf: [1024]u8 = undefined;
    const srv_cert_der = try x509_selfsign.buildSelfSignedEcdsaP256(&srv_cert_buf, .{
        .common_name = "mtls-server.local",
        .dns_names = &.{"mtls-server.local"},
        .not_before = 1_704_067_200,
        .not_after = 1_924_991_999,
        .serial = &.{ 0x21 },
        .key_pair = srv_kp,
        .is_ca = false,
    });
    var srv_cert_pem_buf: [2048]u8 = undefined;
    const srv_cert_pem = try pem.encode(&srv_cert_pem_buf, "CERTIFICATE", srv_cert_der);
    var srv_sec1: [39]u8 = undefined;
    srv_sec1[0] = 0x30;
    srv_sec1[1] = 37;
    srv_sec1[2] = 0x02;
    srv_sec1[3] = 0x01;
    srv_sec1[4] = 0x01;
    srv_sec1[5] = 0x04;
    srv_sec1[6] = 32;
    @memcpy(srv_sec1[7..39], &srv_kp.secret_key.bytes);
    var srv_key_pem_buf: [256]u8 = undefined;
    const srv_key_pem = try pem.encode(&srv_key_pem_buf, "EC PRIVATE KEY", &srv_sec1);

    const cli_kp = try ecdsa_p256.generateDeterministic(@splat(0x66));
    var cli_cert_buf: [1024]u8 = undefined;
    const cli_cert_der = try x509_selfsign.buildSelfSignedEcdsaP256(&cli_cert_buf, .{
        .common_name = "mtls-client.local",
        .dns_names = &.{"mtls-client.local"},
        .not_before = 1_704_067_200,
        .not_after = 1_924_991_999,
        .serial = &.{ 0x22 },
        .key_pair = cli_kp,
        .is_ca = true,
    });
    var cli_cert_pem_buf: [2048]u8 = undefined;
    const cli_cert_pem = try pem.encode(&cli_cert_pem_buf, "CERTIFICATE", cli_cert_der);
    var cli_sec1: [39]u8 = undefined;
    cli_sec1[0] = 0x30;
    cli_sec1[1] = 37;
    cli_sec1[2] = 0x02;
    cli_sec1[3] = 0x01;
    cli_sec1[4] = 0x01;
    cli_sec1[5] = 0x04;
    cli_sec1[6] = 32;
    @memcpy(cli_sec1[7..39], &cli_kp.secret_key.bytes);
    var cli_key_pem_buf: [256]u8 = undefined;
    const cli_key_pem = try pem.encode(&cli_key_pem_buf, "EC PRIVATE KEY", &cli_sec1);

    var srv_ctx = TlsContext.init(a);
    defer srv_ctx.deinit();
    try srv_ctx.loadCertAndKeyFromMemory(srv_cert_pem, srv_key_pem);

    var cli_ctx = TlsContext.init(a);
    defer cli_ctx.deinit();
    try cli_ctx.loadCertAndKeyFromMemory(cli_cert_pem, cli_key_pem);

    var cli_ctx_nocert = TlsContext.init(a);
    defer cli_ctx_nocert.deinit();

    const runMtls = struct {
        fn go(alloc: std.mem.Allocator, sctx: *const TlsContext, cctx: *const TlsContext, srv_vflags: u8, now_s: i64, out_fp: *[128]u8) ![]const u8 {
            var listener = try socket.ListenerSocket.bindAndListen(cidr.IpAddr.parse("127.0.0.1").?, 0, 4);
            defer listener.deinit();
            const conn = try socket.connectNonBlocking(cidr.IpAddr.parse("127.0.0.1").?, listener.port, null);
            defer socket.closeFd(conn.fd);
            var srv_fd: std.posix.fd_t = -1;
            for (0..50) |_| {
                if (try listener.accept()) |acc| {
                    srv_fd = acc.fd;
                    break;
                }
                socket.sleepMs(1);
            }
            defer socket.closeFd(srv_fd);

            var srv_tls = try TlsStream.initServer(alloc, sctx, .{
                .force_version = .tls13_only,
                .request_client_cert = true,
                .verify_flags = srv_vflags,
                .now_unix_seconds = now_s,
            });
            defer srv_tls.deinit();
            var cli_tls = try TlsStream.initClient(alloc, cctx, .{
                .server_name = "mtls-server.local",
                .verify_mode = .none,
                .force_version = .tls13_only,
                .now_unix_seconds = now_s,
            });
            defer cli_tls.deinit();

            try driveLoopbackTls(&cli_tls, conn.fd, &srv_tls, srv_fd);
            return srv_tls.peerCertFpSha256(out_fp) orelse "";
        }
    }.go;

    var expected_fp_buf: [128]u8 = undefined;
    const expected_fp = try formatCertFpColonHex(cli_cert_der, .sha256, &expected_fp_buf);

    var got_fp_buf: [128]u8 = undefined;
    // 1. Server verifies self-signed client cert under bit 1|2 and receives matching fingerprint
    const got_fp = try runMtls(a, &srv_ctx, &cli_ctx, SSL_VERIFY_ENABLE | SSL_VERIFY_ALLOW_SELF_SIGNED, 1_750_000_000, &got_fp_buf);
    try std.testing.expectEqualStrings(expected_fp, got_fp);

    // 2. Server with bit 1 only (no allow-self-signed and no matching anchor) rejects untrusted client cert
    try std.testing.expectError(error.UnknownCa, runMtls(a, &srv_ctx, &cli_ctx, SSL_VERIFY_ENABLE, 1_750_000_000, &got_fp_buf));

    // 3. Server with bit 1|2 rejects expired client cert; bit 1|2|8 allows expired
    try std.testing.expectError(error.Expired, runMtls(a, &srv_ctx, &cli_ctx, SSL_VERIFY_ENABLE | SSL_VERIFY_ALLOW_SELF_SIGNED, 1_950_000_000, &got_fp_buf));
    _ = try runMtls(a, &srv_ctx, &cli_ctx, SSL_VERIFY_ENABLE | SSL_VERIFY_ALLOW_SELF_SIGNED | SSL_VERIFY_ALLOW_EXPIRED, 1_950_000_000, &got_fp_buf);

    // 4. Server rejects client presenting no certificate when verification is enabled
    try std.testing.expectError(error.NoClientCertificate, runMtls(a, &srv_ctx, &cli_ctx_nocert, SSL_VERIFY_ENABLE | SSL_VERIFY_ALLOW_SELF_SIGNED, 1_750_000_000, &got_fp_buf));
}
