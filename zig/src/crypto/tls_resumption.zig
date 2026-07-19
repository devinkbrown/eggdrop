// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! TLS 1.3 session-resumption ticket helpers.
//!
//! This module owns only the opaque, local formats used by the clean-room
//! TLS stack:
//!
//! * server tickets are self-contained ChaCha20-Poly1305 sealed blobs carrying
//!   the cipher-suite id, PSK, ticket nonce, and issue time;
//! * client session snapshots are serialized values callers may persist and
//!   later feed to a fresh client.

const std = @import("std");
const aead = @import("aead.zig");

const Allocator = std.mem.Allocator;
const TicketAead = aead.Aead(.chacha20_poly1305);

pub const TicketKey = TicketAead.Key;
pub const ticket_nonce_len: usize = 8;
pub const max_hash_len: usize = 48;
const max_ticket_nonce_len: usize = std.math.maxInt(u8);
const max_ticket_plaintext_len: usize = 1 + 2 + 8 + 4 + 1 + max_ticket_nonce_len + 4 + 1 + max_hash_len;
pub const max_sealed_ticket_len: usize = 1 + TicketAead.nonce_length + max_ticket_plaintext_len + TicketAead.tag_length;

const sealed_magic_v1: u8 = 1;
const sealed_magic_v2: u8 = 2;
/// Current sealed-ticket version: v3 adds `ticket_age_add` so a server (any
/// node holding the ticket key) can un-obfuscate the client's reported
/// `obfuscated_ticket_age` and enforce the RFC 8446 §8.2–8.3 freshness window
/// on 0-RTT. v2/v1 tickets still open (legacy arms) but carry no age_add, so
/// they simply do not get the window check.
const sealed_magic: u8 = 3;
const stored_magic = [_]u8{ 'E', 'T', 'S', '1' };
const sealed_aad = "eggdrop tls13 session ticket v1";

pub const Error = error{
    BadTicket,
    BadSession,
    InvalidPsk,
    PskTooLarge,
    TicketTooLarge,
    NonceTooLarge,
} || Allocator.Error || aead.Error;

pub const OpenedTicket = struct {
    suite: u16,
    issued_unix_ms: i64,
    ticket_nonce: []const u8,
    psk: []const u8,
    max_early_data_size: u32,
    /// The RFC 8446 §4.6.1 `ticket_age_add` sealed into the ticket (v3+), used
    /// server-side to un-obfuscate the client's `obfuscated_ticket_age` for the
    /// §8.2–8.3 freshness window. Null for legacy v1/v2 tickets — those degrade
    /// to no window check, never to a failure.
    ticket_age_add: ?u32,
};

pub const StoredSession = struct {
    suite: u16,
    ticket_lifetime: u32,
    ticket_age_add: u32,
    ticket: []const u8,
    psk: []const u8,
    max_early_data_size: u32 = 0,
};

/// Largest PSK binder this guard retains (SHA-384 digest size).
pub const max_binder_len: usize = max_hash_len;

/// Blocking acquire for Zig's try-lock-only atomic mutex. Callers may share one
/// replay cache across concurrent handshakes without any transport dependency.
fn lockSpin(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.Thread.yield() catch {};
}

/// Bounded single-use guard against 0-RTT early-data replay (RFC 8446 §8): it
/// records the PSK binders of accepted 0-RTT attempts and reports a repeat as a
/// replay. A fixed ring of `capacity` recent binders bounds memory; a binder
/// evicted after `capacity` distinct attempts could be replayed, but the ticket
/// lifetime window bounds that exposure further.
///
/// Internally synchronized with a small spin/yield mutex so one guard may be
/// shared by concurrent client and server handshake drivers.
pub const ReplayGuard = struct {
    pub const capacity: usize = 2048;

    mutex: std.atomic.Mutex = .unlocked,
    entries: [capacity][max_binder_len]u8 = undefined,
    lens: [capacity]u8 = @splat(0),
    next: usize = 0,
    wrapped: bool = false,

    /// Returns true when `binder` is fresh (and records it); false when it was
    /// already seen (a replay) or is malformed.
    pub fn checkAndRecord(self: *ReplayGuard, binder: []const u8) bool {
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        return self.checkAndRecordLocked(binder);
    }

    /// Locked implementation for the bounded ring lookup + insert.
    fn checkAndRecordLocked(self: *ReplayGuard, binder: []const u8) bool {
        if (binder.len == 0 or binder.len > max_binder_len) return false;
        const limit = if (self.wrapped) capacity else self.next;
        var i: usize = 0;
        while (i < limit) : (i += 1) {
            if (self.lens[i] == binder.len and
                std.mem.eql(u8, self.entries[i][0..binder.len], binder))
            {
                return false;
            }
        }
        @memcpy(self.entries[self.next][0..binder.len], binder);
        self.lens[self.next] = @intCast(binder.len);
        self.next += 1;
        if (self.next == capacity) {
            self.next = 0;
            self.wrapped = true;
        }
        return true;
    }
};

test "ReplayGuard reports repeats and bounds memory" {
    var g = ReplayGuard{};
    const a = @as([32]u8, @splat(0xAA));
    const b = @as([48]u8, @splat(0xBB));
    try std.testing.expect(g.checkAndRecord(&a)); // fresh
    try std.testing.expect(!g.checkAndRecord(&a)); // replay
    try std.testing.expect(g.checkAndRecord(&b)); // different
    try std.testing.expect(!g.checkAndRecord(&b)); // replay
    try std.testing.expect(!g.checkAndRecord("")); // malformed
}

/// Seal a server-side ticket blob with a caller-supplied AEAD nonce. The caller
/// must supply a fresh CSPRNG nonce for every ticket under a given key; the TLS
/// server handshake uses the sibling random foundation for that obligation.
pub fn sealTicket(
    allocator: Allocator,
    key: TicketKey,
    aead_nonce: TicketAead.Nonce,
    suite: u16,
    psk: []const u8,
    ticket_nonce: []const u8,
    issued_unix_ms: i64,
    max_early_data_size: u32,
    ticket_age_add: u32,
) Error![]u8 {
    if (psk.len == 0) return error.InvalidPsk;
    if (psk.len > max_hash_len) return error.PskTooLarge;
    if (ticket_nonce.len > max_ticket_nonce_len) return error.NonceTooLarge;

    var plain = try allocator.alloc(u8, 1 + 2 + 8 + 4 + 1 + ticket_nonce.len + 4 + 1 + psk.len);
    defer {
        std.crypto.secureZero(u8, plain);
        allocator.free(plain);
    }

    var off: usize = 0;
    plain[off] = sealed_magic;
    off += 1;
    std.mem.writeInt(u16, plain[off..][0..2], suite, .big);
    off += 2;
    std.mem.writeInt(i64, plain[off..][0..8], issued_unix_ms, .big);
    off += 8;
    std.mem.writeInt(u32, plain[off..][0..4], ticket_age_add, .big);
    off += 4;
    plain[off] = @intCast(ticket_nonce.len);
    off += 1;
    @memcpy(plain[off..][0..ticket_nonce.len], ticket_nonce);
    off += ticket_nonce.len;
    std.mem.writeInt(u32, plain[off..][0..4], max_early_data_size, .big);
    off += 4;
    plain[off] = @intCast(psk.len);
    off += 1;
    @memcpy(plain[off..][0..psk.len], psk);
    off += psk.len;

    var out = try allocator.alloc(u8, 1 + aead_nonce.len + plain.len + TicketAead.tag_length);
    errdefer allocator.free(out);
    out[0] = sealed_magic;
    @memcpy(out[1..][0..aead_nonce.len], &aead_nonce);
    var cipher = TicketAead.initExplicit(key);
    defer cipher.deinit();
    const tag = try cipher.sealExplicit(aead_nonce, sealed_aad, plain, out[1 + aead_nonce.len ..][0..plain.len]);
    @memcpy(out[1 + aead_nonce.len + plain.len ..][0..tag.len], &tag);
    return out;
}

/// Open a server-side ticket blob. Returned slices alias `out_plain`.
/// Result of opening a ticket: the decrypted plaintext (caller frees) plus the
/// parsed session fields.
pub const OpenedTicketResult = struct {
    plain: []u8,
    opened: OpenedTicket,

    /// Wipe the decrypted PSK-bearing plaintext before releasing it.
    pub fn deinit(self: OpenedTicketResult, allocator: Allocator) void {
        std.crypto.secureZero(u8, self.plain);
        allocator.free(self.plain);
    }
};

/// Open a ticket trying the current key first, then an optional previous key.
/// Lets a server rotate its ticket key (install a fresh current, keep the old
/// as `previous`) without invalidating tickets still in flight — the same
/// rotate-with-previous pattern as the host-cloak `previous_secret`. A retired
/// or forged ticket fails AEAD-open under both keys, so nothing is accepted that
/// wasn't sealed by one of them.
pub fn openTicketWithRotation(
    allocator: Allocator,
    current: TicketKey,
    previous: ?TicketKey,
    ticket: []const u8,
) Error!OpenedTicketResult {
    return openTicket(allocator, current, ticket) catch |err| {
        if (previous) |pk| return openTicket(allocator, pk, ticket);
        return err;
    };
}

pub fn openTicket(
    allocator: Allocator,
    key: TicketKey,
    ticket: []const u8,
) Error!OpenedTicketResult {
    if (ticket.len < 1 + TicketAead.nonce_length + TicketAead.tag_length or
        ticket.len > max_sealed_ticket_len)
    {
        return error.BadTicket;
    }
    if (ticket[0] != sealed_magic and ticket[0] != sealed_magic_v2 and ticket[0] != sealed_magic_v1) return error.BadTicket;
    const nonce = ticket[1..][0..TicketAead.nonce_length].*;
    const sealed = ticket[1 + TicketAead.nonce_length ..];
    const clen = sealed.len - TicketAead.tag_length;
    const tag = sealed[clen..][0..TicketAead.tag_length].*;
    var plain = try allocator.alloc(u8, clen);
    errdefer {
        std.crypto.secureZero(u8, plain);
        allocator.free(plain);
    }
    var cipher = TicketAead.initExplicit(key);
    defer cipher.deinit();
    cipher.open(nonce, sealed_aad, sealed[0..clen], tag, plain) catch return error.BadTicket;

    var off: usize = 0;
    if (plain.len - off < 1) return error.BadTicket;
    const version = plain[off];
    if (version != sealed_magic and version != sealed_magic_v2 and version != sealed_magic_v1) return error.BadTicket;
    off += 1;
    if (plain.len - off < 2 + 8 + 1) return error.BadTicket;
    const suite = std.mem.readInt(u16, plain[off..][0..2], .big);
    off += 2;
    const issued = std.mem.readInt(i64, plain[off..][0..8], .big);
    off += 8;
    // v3 only: ticket_age_add sits between the issue time and the nonce. Legacy
    // v1/v2 tickets carry none — they decode as before, with a null age_add.
    const ticket_age_add: ?u32 = if (version == sealed_magic) blk: {
        if (plain.len - off < 4) return error.BadTicket;
        const v = std.mem.readInt(u32, plain[off..][0..4], .big);
        off += 4;
        break :blk v;
    } else null;
    if (plain.len - off < 1) return error.BadTicket;
    const nonce_len: usize = plain[off];
    off += 1;
    if (plain.len - off < nonce_len + 1) return error.BadTicket;
    const ticket_nonce = plain[off .. off + nonce_len];
    off += nonce_len;
    const max_early_data_size = if (version != sealed_magic_v1) blk: {
        if (plain.len - off < 4) return error.BadTicket;
        const limit = std.mem.readInt(u32, plain[off..][0..4], .big);
        off += 4;
        break :blk limit;
    } else 0;
    // Defense-in-depth: `plain` is AEAD-authenticated under the server's own
    // ticket key so only well-formed tickets reach here, but re-bound before the
    // psk_len read so a leaked-key forgery is a typed BadTicket, never OOB/UB.
    if (plain.len - off < 1) return error.BadTicket;
    const psk_len = plain[off];
    off += 1;
    if (psk_len == 0 or psk_len > max_hash_len or plain.len - off != psk_len) return error.BadTicket;
    const psk = plain[off .. off + psk_len];

    return .{
        .plain = plain,
        .opened = .{
            .suite = suite,
            .issued_unix_ms = issued,
            .ticket_nonce = ticket_nonce,
            .psk = psk,
            .max_early_data_size = max_early_data_size,
            .ticket_age_add = ticket_age_add,
        },
    };
}

/// Serialize a client-side resumable session snapshot.
pub fn encodeStoredSession(allocator: Allocator, session: StoredSession) Error![]u8 {
    if (session.ticket.len > std.math.maxInt(u16)) return error.TicketTooLarge;
    if (session.psk.len == 0 or session.psk.len > max_hash_len) return error.PskTooLarge;

    var out = try allocator.alloc(u8, stored_magic.len + 2 + 4 + 4 + 2 + session.ticket.len + 4 + 1 + session.psk.len);
    errdefer allocator.free(out);
    var off: usize = 0;
    @memcpy(out[off..][0..stored_magic.len], &stored_magic);
    off += stored_magic.len;
    std.mem.writeInt(u16, out[off..][0..2], session.suite, .big);
    off += 2;
    std.mem.writeInt(u32, out[off..][0..4], session.ticket_lifetime, .big);
    off += 4;
    std.mem.writeInt(u32, out[off..][0..4], session.ticket_age_add, .big);
    off += 4;
    std.mem.writeInt(u16, out[off..][0..2], @intCast(session.ticket.len), .big);
    off += 2;
    @memcpy(out[off..][0..session.ticket.len], session.ticket);
    off += session.ticket.len;
    std.mem.writeInt(u32, out[off..][0..4], session.max_early_data_size, .big);
    off += 4;
    out[off] = @intCast(session.psk.len);
    off += 1;
    @memcpy(out[off..][0..session.psk.len], session.psk);
    off += session.psk.len;
    return out[0..off];
}

/// Wipe a serialized PSK-bearing session snapshot before releasing it.
pub fn deinitStoredSession(allocator: Allocator, bytes: []u8) void {
    std.crypto.secureZero(u8, bytes);
    allocator.free(bytes);
}

/// Decode a serialized client-side resumable session. Returned slices alias `bytes`.
pub fn decodeStoredSession(bytes: []const u8) Error!StoredSession {
    var off: usize = 0;
    if (bytes.len < stored_magic.len or !std.mem.eql(u8, bytes[0..stored_magic.len], &stored_magic)) {
        return error.BadSession;
    }
    off += stored_magic.len;
    if (bytes.len - off < 2 + 4 + 4 + 2) return error.BadSession;
    const suite = std.mem.readInt(u16, bytes[off..][0..2], .big);
    off += 2;
    const lifetime = std.mem.readInt(u32, bytes[off..][0..4], .big);
    off += 4;
    const age_add = std.mem.readInt(u32, bytes[off..][0..4], .big);
    off += 4;
    const ticket_len: usize = std.mem.readInt(u16, bytes[off..][0..2], .big);
    off += 2;
    if (bytes.len - off < ticket_len + 1) return error.BadSession;
    const ticket = bytes[off .. off + ticket_len];
    off += ticket_len;
    var max_early_data_size: u32 = 0;
    const remaining_after_ticket = bytes.len - off;
    if (remaining_after_ticket >= 4 + 1) {
        const candidate_psk_len = bytes[off + 4];
        if (candidate_psk_len != 0 and candidate_psk_len <= max_hash_len and
            remaining_after_ticket == 4 + 1 + @as(usize, candidate_psk_len))
        {
            max_early_data_size = std.mem.readInt(u32, bytes[off..][0..4], .big);
            off += 4;
        }
    }
    const psk_len = bytes[off];
    off += 1;
    if (psk_len == 0 or psk_len > max_hash_len or bytes.len - off != psk_len) return error.BadSession;
    return .{
        .suite = suite,
        .ticket_lifetime = lifetime,
        .ticket_age_add = age_add,
        .ticket = ticket,
        .psk = bytes[off .. off + psk_len],
        .max_early_data_size = max_early_data_size,
    };
}

test "stored client session round-trips" {
    const allocator = std.testing.allocator;
    const encoded = try encodeStoredSession(allocator, .{
        .suite = 0x1301,
        .ticket_lifetime = 86_400,
        .ticket_age_add = 0x1122_3344,
        .ticket = "opaque-ticket",
        .psk = &(@as([32]u8, @splat(0xaa))),
        .max_early_data_size = 4096,
    });
    defer deinitStoredSession(allocator, encoded);

    const parsed = try decodeStoredSession(encoded);
    try std.testing.expectEqual(@as(u16, 0x1301), parsed.suite);
    try std.testing.expectEqual(@as(u32, 86_400), parsed.ticket_lifetime);
    try std.testing.expectEqual(@as(u32, 0x1122_3344), parsed.ticket_age_add);
    try std.testing.expectEqualSlices(u8, "opaque-ticket", parsed.ticket);
    try std.testing.expectEqualSlices(u8, &(@as([32]u8, @splat(0xaa))), parsed.psk);
    try std.testing.expectEqual(@as(u32, 4096), parsed.max_early_data_size);
}

test "sealed server ticket opens with the same key" {
    const allocator = std.testing.allocator;
    const key = @as(TicketKey, @splat(0x11));
    const nonce = @as(TicketAead.Nonce, @splat(0x22));
    const psk = @as([32]u8, @splat(0x33));
    const ticket = try sealTicket(allocator, key, nonce, 0x1301, &psk, "nonce", 1234, 8192, 0xC0FFEE);
    defer allocator.free(ticket);

    const opened = try openTicket(allocator, key, ticket);
    defer opened.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 0x1301), opened.opened.suite);
    try std.testing.expectEqual(@as(i64, 1234), opened.opened.issued_unix_ms);
    try std.testing.expectEqualSlices(u8, "nonce", opened.opened.ticket_nonce);
    try std.testing.expectEqualSlices(u8, &psk, opened.opened.psk);
    try std.testing.expectEqual(@as(u32, 8192), opened.opened.max_early_data_size);
    // v3 tickets carry the ticket_age_add for the 0-RTT freshness window.
    try std.testing.expectEqual(@as(?u32, 0xC0FFEE), opened.opened.ticket_age_add);
}

/// Seal a legacy v1/v2 ticket blob (no ticket_age_add) so both graceful
/// backward-compat decode arms can be exercised without an older build.
fn sealLegacy(
    allocator: Allocator,
    key: TicketKey,
    aead_nonce: TicketAead.Nonce,
    version: u8,
    suite: u16,
    psk: []const u8,
    ticket_nonce: []const u8,
    issued_unix_ms: i64,
    max_early_data_size: ?u32,
) ![]u8 {
    std.debug.assert(version == sealed_magic_v1 or version == sealed_magic_v2);
    std.debug.assert((version == sealed_magic_v2) == (max_early_data_size != null));
    const early_data_len: usize = if (max_early_data_size != null) 4 else 0;
    var plain = try allocator.alloc(u8, 1 + 2 + 8 + 1 + ticket_nonce.len + early_data_len + 1 + psk.len);
    defer {
        std.crypto.secureZero(u8, plain);
        allocator.free(plain);
    }
    var off: usize = 0;
    plain[off] = version;
    off += 1;
    std.mem.writeInt(u16, plain[off..][0..2], suite, .big);
    off += 2;
    std.mem.writeInt(i64, plain[off..][0..8], issued_unix_ms, .big);
    off += 8;
    plain[off] = @intCast(ticket_nonce.len);
    off += 1;
    @memcpy(plain[off..][0..ticket_nonce.len], ticket_nonce);
    off += ticket_nonce.len;
    if (max_early_data_size) |limit| {
        std.mem.writeInt(u32, plain[off..][0..4], limit, .big);
        off += 4;
    }
    plain[off] = @intCast(psk.len);
    off += 1;
    @memcpy(plain[off..][0..psk.len], psk);
    off += psk.len;

    var out = try allocator.alloc(u8, 1 + aead_nonce.len + plain.len + TicketAead.tag_length);
    errdefer allocator.free(out);
    out[0] = version;
    @memcpy(out[1..][0..aead_nonce.len], &aead_nonce);
    var cipher = TicketAead.initExplicit(key);
    defer cipher.deinit();
    const tag = try cipher.sealExplicit(aead_nonce, sealed_aad, plain, out[1 + aead_nonce.len ..][0..plain.len]);
    @memcpy(out[1 + aead_nonce.len + plain.len ..][0..tag.len], &tag);
    return out;
}

test "legacy v2 ticket opens with a null ticket_age_add (graceful degrade)" {
    const allocator = std.testing.allocator;
    const key = @as(TicketKey, @splat(0x44));
    const nonce = @as(TicketAead.Nonce, @splat(0x55));
    const psk = @as([32]u8, @splat(0x66));
    const ticket = try sealLegacy(allocator, key, nonce, sealed_magic_v2, 0x1301, &psk, "nn", 9999, 4096);
    defer allocator.free(ticket);

    const opened = try openTicket(allocator, key, ticket);
    defer opened.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 0x1301), opened.opened.suite);
    try std.testing.expectEqual(@as(i64, 9999), opened.opened.issued_unix_ms);
    try std.testing.expectEqualSlices(u8, "nn", opened.opened.ticket_nonce);
    try std.testing.expectEqualSlices(u8, &psk, opened.opened.psk);
    try std.testing.expectEqual(@as(u32, 4096), opened.opened.max_early_data_size);
    // The decisive assertion: a legacy ticket carries no age_add, so the server
    // skips the freshness window rather than crashing on a missing field.
    try std.testing.expectEqual(@as(?u32, null), opened.opened.ticket_age_add);
}

test "legacy v1 ticket opens without early data or ticket_age_add" {
    const allocator = std.testing.allocator;
    const key = @as(TicketKey, @splat(0x24));
    const nonce = @as(TicketAead.Nonce, @splat(0x35));
    const psk = @as([32]u8, @splat(0x46));
    const ticket = try sealLegacy(allocator, key, nonce, sealed_magic_v1, 0x1301, &psk, "v1", 7777, null);
    defer allocator.free(ticket);

    const opened = try openTicket(allocator, key, ticket);
    defer opened.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 0x1301), opened.opened.suite);
    try std.testing.expectEqual(@as(i64, 7777), opened.opened.issued_unix_ms);
    try std.testing.expectEqualSlices(u8, "v1", opened.opened.ticket_nonce);
    try std.testing.expectEqualSlices(u8, &psk, opened.opened.psk);
    try std.testing.expectEqual(@as(u32, 0), opened.opened.max_early_data_size);
    try std.testing.expectEqual(@as(?u32, null), opened.opened.ticket_age_add);
}

test "openTicketWithRotation accepts current and previous keys, rejects retired" {
    const allocator = std.testing.allocator;
    const key_a = @as(TicketKey, @splat(0xaa));
    const key_b = @as(TicketKey, @splat(0xbb));
    const nonce = @as(TicketAead.Nonce, @splat(0x22));
    const psk = @as([32]u8, @splat(0x33));

    // A ticket sealed under the OLD key A.
    const ticket_a = try sealTicket(allocator, key_a, nonce, 0x1301, &psk, "n", 1, 0, 0);
    defer allocator.free(ticket_a);

    // After rotation: current = B, previous = A. The A-ticket still opens.
    {
        const opened = try openTicketWithRotation(allocator, key_b, key_a, ticket_a);
        defer opened.deinit(allocator);
        try std.testing.expectEqualSlices(u8, &psk, opened.opened.psk);
    }
    // A ticket sealed under the new current key B also opens.
    {
        const ticket_b = try sealTicket(allocator, key_b, nonce, 0x1301, &psk, "n", 1, 0, 0);
        defer allocator.free(ticket_b);
        const opened = try openTicketWithRotation(allocator, key_b, key_a, ticket_b);
        defer opened.deinit(allocator);
        try std.testing.expectEqualSlices(u8, &psk, opened.opened.psk);
    }
    // After a SECOND rotation A is fully retired (current = B, previous = none):
    // the A-ticket no longer opens.
    try std.testing.expectError(error.BadTicket, openTicketWithRotation(allocator, key_b, null, ticket_a));
}

test "sealed tickets reject truncation, tampering, wrong keys, and oversized input" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const key = @as(TicketKey, @splat(0x11));
    const wrong_key = @as(TicketKey, @splat(0x12));
    const nonce = @as(TicketAead.Nonce, @splat(0x22));
    const psk = @as([32]u8, @splat(0x33));
    try testing.expectError(error.InvalidPsk, sealTicket(allocator, key, nonce, 0x1301, "", "nonce", 1234, 0, 0));
    const ticket = try sealTicket(allocator, key, nonce, 0x1301, &psk, "nonce", 1234, 0, 0);
    defer allocator.free(ticket);

    for (0..ticket.len) |n| {
        try testing.expectError(error.BadTicket, openTicket(allocator, key, ticket[0..n]));
    }
    try testing.expectError(error.BadTicket, openTicket(allocator, wrong_key, ticket));

    const tampered = try allocator.dupe(u8, ticket);
    defer allocator.free(tampered);
    tampered[tampered.len - 1] ^= 0x80;
    try testing.expectError(error.BadTicket, openTicket(allocator, key, tampered));

    const oversized = try allocator.alloc(u8, max_sealed_ticket_len + 1);
    defer allocator.free(oversized);
    @memset(oversized, 0);
    try testing.expectError(error.BadTicket, openTicket(allocator, key, oversized));

    const max_nonce = @as([max_ticket_nonce_len]u8, @splat(0x5a));
    const distinct_aead_nonce = @as(TicketAead.Nonce, @splat(0x23));
    const max_nonce_ticket = try sealTicket(allocator, key, distinct_aead_nonce, 0x1301, &psk, &max_nonce, 1234, 0, 0);
    defer allocator.free(max_nonce_ticket);
    const max_nonce_opened = try openTicket(allocator, key, max_nonce_ticket);
    defer max_nonce_opened.deinit(allocator);
    try testing.expectEqualSlices(u8, &max_nonce, max_nonce_opened.opened.ticket_nonce);
}

test "stored sessions reject every truncated prefix and trailing data" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const encoded = try encodeStoredSession(allocator, .{
        .suite = 0x1301,
        .ticket_lifetime = 60,
        .ticket_age_add = 7,
        .ticket = "ticket",
        .psk = &(@as([32]u8, @splat(0xaa))),
        .max_early_data_size = 1024,
    });
    defer deinitStoredSession(allocator, encoded);

    for (0..encoded.len) |n| {
        try testing.expectError(error.BadSession, decodeStoredSession(encoded[0..n]));
    }
    const with_trailing = try allocator.alloc(u8, encoded.len + 1);
    defer deinitStoredSession(allocator, with_trailing);
    @memcpy(with_trailing[0..encoded.len], encoded);
    with_trailing[encoded.len] = 0;
    try testing.expectError(error.BadSession, decodeStoredSession(with_trailing));

    const max_ticket = try allocator.alloc(u8, std.math.maxInt(u16));
    defer allocator.free(max_ticket);
    @memset(max_ticket, 0x44);
    const max_encoded = try encodeStoredSession(allocator, .{
        .suite = 0x1301,
        .ticket_lifetime = 60,
        .ticket_age_add = 7,
        .ticket = max_ticket,
        .psk = &(@as([32]u8, @splat(0xbb))),
    });
    defer deinitStoredSession(allocator, max_encoded);
    const max_parsed = try decodeStoredSession(max_encoded);
    try testing.expectEqual(@as(usize, std.math.maxInt(u16)), max_parsed.ticket.len);

    var declared_max: [stored_magic.len + 2 + 4 + 4 + 2]u8 = @splat(0);
    @memcpy(declared_max[0..stored_magic.len], &stored_magic);
    std.mem.writeInt(u16, declared_max[stored_magic.len + 2 + 4 + 4 ..][0..2], std.math.maxInt(u16), .big);
    try testing.expectError(error.BadSession, decodeStoredSession(&declared_max));
}

test {
    std.testing.refAllDecls(@This());
}
