// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Pluggable storage backends mirroring `src/egg_store.h`:
//! 1. `FlatFileStore`: atomic save (`<path>.tmp` -> fsync -> rename) + `~bak` backup
//!    for Eggdrop `#4v:` userfile & dynamic chanfile.
//! 2. `WalKvStore`: pure-Zig crash-safe append-only WAL key-value store with CRC32
//!    checksums, transaction framing (`PUT`/`DEL`/`COMMIT`), sub-databases
//!    (`meta`, `users`, `hosts`, `accounts`, `ignores`, `channels`), truncated-tail
//!    crash recovery, compaction, and flat-file export/import (zero C deps,
//!    replacing `liblmdb` / `src/egg_store_lmdb.c`).

const std = @import("std");
const userdb = @import("userdb.zig");
const channels = @import("channels.zig");

pub const BackendKind = enum {
    flat_file,
    wal_kv,
};

// ---------------------------------------------------------------------------
// Low-level POSIX File Helpers (Zig 0.17.0 safe, atomic write/rename)
// ---------------------------------------------------------------------------

pub fn readFileAlloc(allocator: std.mem.Allocator, path: []const u8, max_bytes: usize) ![]u8 {
    const fd = try std.posix.openat(std.posix.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    defer _ = std.posix.system.close(fd);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var buf: [8192]u8 = undefined;
    while (true) {
        const n = try std.posix.read(fd, &buf);
        if (n == 0) break;
        if (out.items.len + n > max_bytes) return error.FileTooBig;
        try out.appendSlice(allocator, buf[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

fn writeAllFd(fd: std.posix.fd_t, data: []const u8) !void {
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
            else => |e| return std.posix.unexpectedErrno(e),
        }
    }
}

fn fsyncFd(fd: std.posix.fd_t) void {
    while (true) {
        const rc = std.posix.system.fsync(fd);
        switch (std.posix.errno(rc)) {
            .INTR => continue,
            else => return,
        }
    }
}

pub fn atomicWriteFile(allocator: std.mem.Allocator, path: []const u8, data: []const u8, mode: std.posix.mode_t) !void {
    const tmp_path = try std.fmt.allocPrint(allocator, "{s}.tmp", .{path});
    defer allocator.free(tmp_path);

    const fd = try std.posix.openat(
        std.posix.AT.FDCWD,
        tmp_path,
        .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true },
        mode,
    );
    var closed = false;
    errdefer {
        if (!closed) _ = std.posix.system.close(fd);
        deleteFileIfExists(allocator, tmp_path);
    }

    try writeAllFd(fd, data);
    fsyncFd(fd);
    _ = std.posix.system.close(fd);
    closed = true;

    try renamePath(allocator, tmp_path, path);
}

fn allocZ(allocator: std.mem.Allocator, slice: []const u8) ![:0]u8 {
    const buf = try allocator.allocSentinel(u8, slice.len, 0);
    @memcpy(buf, slice);
    return buf;
}

pub fn renamePath(allocator: std.mem.Allocator, old_path: []const u8, new_path: []const u8) !void {
    const old_z = try allocZ(allocator, old_path);
    defer allocator.free(old_z);
    const new_z = try allocZ(allocator, new_path);
    defer allocator.free(new_z);

    const rc = std.posix.system.renameat(std.posix.AT.FDCWD, old_z.ptr, std.posix.AT.FDCWD, new_z.ptr);
    switch (std.posix.errno(rc)) {
        .SUCCESS => {},
        else => |e| return std.posix.unexpectedErrno(e),
    }
}

pub fn deleteFileIfExists(allocator: std.mem.Allocator, path: []const u8) void {
    const pz = allocZ(allocator, path) catch return;
    defer allocator.free(pz);
    _ = std.posix.system.unlinkat(std.posix.AT.FDCWD, pz.ptr, 0);
}

pub fn fileExists(path: []const u8) bool {
    const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch return false;
    _ = std.posix.system.close(fd);
    return true;
}

// ---------------------------------------------------------------------------
// FlatFileStore
// ---------------------------------------------------------------------------

pub const FlatFileStore = struct {
    allocator: std.mem.Allocator,
    userfile_path: []u8,
    chanfile_path: []u8,
    file_mode: std.posix.mode_t = 0o600,

    pub fn init(allocator: std.mem.Allocator, userfile_path: []const u8, chanfile_path: []const u8) !FlatFileStore {
        const up = try allocator.dupe(u8, userfile_path);
        errdefer allocator.free(up);
        const cp = try allocator.dupe(u8, chanfile_path);
        return .{
            .allocator = allocator,
            .userfile_path = up,
            .chanfile_path = cp,
        };
    }

    pub fn deinit(self: *FlatFileStore) void {
        self.allocator.free(self.userfile_path);
        self.allocator.free(self.chanfile_path);
    }

    pub fn backupFile(self: *const FlatFileStore, path: []const u8) !void {
        const data = readFileAlloc(self.allocator, path, 64 * 1024 * 1024) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };
        defer self.allocator.free(data);

        const bak_path = try std.fmt.allocPrint(self.allocator, "{s}~bak", .{path});
        defer self.allocator.free(bak_path);
        try atomicWriteFile(self.allocator, bak_path, data, self.file_mode);
    }

    pub fn saveUsers(self: *const FlatFileStore, users: *userdb.UserDb, chans: ?*const channels.ChannelDb, botnetnick: []const u8) !void {
        if (self.userfile_path.len == 0) return;
        const blob = try users.writeUserfileV4(self.allocator, chans, botnetnick);
        defer self.allocator.free(blob);
        try atomicWriteFile(self.allocator, self.userfile_path, blob, self.file_mode);
        users.clearAllDirtyFlags();
    }

    pub fn loadUsers(self: *const FlatFileStore, users: *userdb.UserDb, chans: ?*channels.ChannelDb) !void {
        if (self.userfile_path.len == 0) return;
        const blob = try readFileAlloc(self.allocator, self.userfile_path, 64 * 1024 * 1024);
        defer self.allocator.free(blob);
        try users.readUserfileV4(blob, chans);
    }

    pub fn saveChannels(self: *const FlatFileStore, chans: *const channels.ChannelDb, botnetnick: []const u8) !void {
        if (self.chanfile_path.len == 0) return;
        const blob = try chans.writeChanfile(self.allocator, botnetnick);
        defer self.allocator.free(blob);
        try atomicWriteFile(self.allocator, self.chanfile_path, blob, self.file_mode);
    }

    pub fn loadChannels(self: *const FlatFileStore, chans: *channels.ChannelDb, reload: bool) !void {
        if (self.chanfile_path.len == 0) return;
        const blob = try readFileAlloc(self.allocator, self.chanfile_path, 16 * 1024 * 1024);
        defer self.allocator.free(blob);
        try chans.parseChanfile(blob, reload);
    }
};

// ---------------------------------------------------------------------------
// WalKvStore (pure-Zig crash-safe WAL KV store replacing C LMDB)
// ---------------------------------------------------------------------------
// File format:
//   Header (8 bytes): "ZGDWAL1\x00"
//   Records (framed, little-endian):
//     op:      u8    (1 = put, 2 = del, 3 = commit)
//     sub_id:  u8    (SubDb index)
//     klen:    u32
//     vlen:    u32
//     tx_id:   u64
//     key:     [klen]u8
//     val:     [vlen]u8
//     crc32:   u32   (CRC-32 IEEE over bytes from `op` through end of `val`)
//
// Any trailing records after the last valid `commit` frame (e.g. crash mid-tx)
// are discarded cleanly on open and the WAL is truncated back to the last good
// commit offset!

pub const SubDb = enum(u8) {
    meta = 0,
    users = 1,
    hosts = 2,
    accounts = 3,
    ignores = 4,
    channels = 5,
};

const WAL_MAGIC = "ZGDWAL1\x00";
const RecordOp = enum(u8) {
    put = 1,
    del = 2,
    commit = 3,
};

const PendingMutation = struct {
    op: RecordOp,
    sub: SubDb,
    key: []u8,
    val: []u8,

    fn deinit(self: *PendingMutation, allocator: std.mem.Allocator) void {
        allocator.free(self.key);
        allocator.free(self.val);
    }
};

pub const WalKvStore = struct {
    const Map = std.StringHashMapUnmanaged([]u8);

    allocator: std.mem.Allocator,
    path: []u8,
    maps: [6]Map = .{ .{}, .{}, .{}, .{}, .{}, .{} },
    next_tx_id: u64 = 1,
    file_mode: std.posix.mode_t = 0o600,

    pub fn open(allocator: std.mem.Allocator, path: []const u8) !WalKvStore {
        var store = WalKvStore{
            .allocator = allocator,
            .path = try allocator.dupe(u8, path),
        };
        errdefer store.deinit();

        const raw = readFileAlloc(allocator, path, 256 * 1024 * 1024) catch |err| switch (err) {
            error.FileNotFound => {
                try atomicWriteFile(allocator, path, WAL_MAGIC, store.file_mode);
                return store;
            },
            else => return err,
        };
        defer allocator.free(raw);

        if (raw.len < WAL_MAGIC.len or !std.mem.eql(u8, raw[0..WAL_MAGIC.len], WAL_MAGIC)) {
            return error.CorruptWalHeader;
        }

        const valid_end = try store.replay(raw[WAL_MAGIC.len..]);
        const valid_file_len = WAL_MAGIC.len + valid_end;
        if (valid_file_len < raw.len) {
            // Discard torn trailing tx bytes on disk atomically.
            try atomicWriteFile(allocator, path, raw[0..valid_file_len], store.file_mode);
        }
        return store;
    }

    pub fn deinit(self: *WalKvStore) void {
        for (&self.maps) |*m| {
            var it = m.iterator();
            while (it.next()) |e| {
                self.allocator.free(e.key_ptr.*);
                self.allocator.free(e.value_ptr.*);
            }
            m.deinit(self.allocator);
        }
        self.allocator.free(self.path);
    }

    fn applyMut(self: *WalKvStore, sub: SubDb, op: RecordOp, key: []const u8, val: []const u8) !void {
        const m = &self.maps[@intFromEnum(sub)];
        switch (op) {
            .put => {
                if (m.getPtr(key)) |slot| {
                    const dup = try self.allocator.dupe(u8, val);
                    self.allocator.free(slot.*);
                    slot.* = dup;
                } else {
                    const kdup = try self.allocator.dupe(u8, key);
                    errdefer self.allocator.free(kdup);
                    const vdup = try self.allocator.dupe(u8, val);
                    errdefer self.allocator.free(vdup);
                    try m.put(self.allocator, kdup, vdup);
                }
            },
            .del => {
                if (m.fetchRemove(key)) |kv| {
                    self.allocator.free(kv.key);
                    self.allocator.free(kv.value);
                }
            },
            .commit => {},
        }
    }

    /// Replay frames, committing ONLY complete CRC-verified transactions up to `commit`.
    /// Returns the valid byte offset (relative to `body.ptr`) ending at the last valid commit.
    fn replay(self: *WalKvStore, body: []const u8) !usize {
        var pos: usize = 0;
        var last_commit_end: usize = 0;
        var staged: std.ArrayList(PendingMutation) = .empty;
        defer {
            for (staged.items) |*m| m.deinit(self.allocator);
            staged.deinit(self.allocator);
        }
        var staged_tx_id: ?u64 = null;
        var max_tx_id: u64 = 0;

        const hdr_size = 1 + 1 + 4 + 4 + 8;
        while (pos + hdr_size + 4 <= body.len) {
            const frame_start = pos;
            const op_u8 = body[pos];
            const op: RecordOp = switch (op_u8) {
                1 => .put,
                2 => .del,
                3 => .commit,
                else => break,
            };
            const sub_u8 = body[pos + 1];
            if (sub_u8 >= 6) break;
            const sub: SubDb = @enumFromInt(sub_u8);
            const klen = std.mem.readInt(u32, body[pos + 2 ..][0..4], .little);
            const vlen = std.mem.readInt(u32, body[pos + 6 ..][0..4], .little);
            const tx_id = std.mem.readInt(u64, body[pos + 10 ..][0..8], .little);
            pos += hdr_size;

            const payload_len = @as(usize, klen) + @as(usize, vlen);
            if (pos + payload_len + 4 > body.len) break;

            const key = body[pos .. pos + klen];
            const val = body[pos + klen .. pos + payload_len];
            pos += payload_len;

            const stored_crc = std.mem.readInt(u32, body[pos..][0..4], .little);
            const computed_crc = std.hash.Crc32.hash(body[frame_start..pos]);
            pos += 4;
            if (stored_crc != computed_crc) break;

            if (tx_id > max_tx_id) max_tx_id = tx_id;

            if (op == .commit) {
                if (staged_tx_id == null or staged_tx_id.? == tx_id) {
                    for (staged.items) |*mut| {
                        try self.applyMut(mut.sub, mut.op, mut.key, mut.val);
                        mut.deinit(self.allocator);
                    }
                    staged.clearRetainingCapacity();
                    staged_tx_id = null;
                    last_commit_end = pos;
                } else {
                    break;
                }
            } else {
                if (staged_tx_id != null and staged_tx_id.? != tx_id) {
                    // Interrupted previous tx without commit — drop old staged mutations
                    for (staged.items) |*mut| mut.deinit(self.allocator);
                    staged.clearRetainingCapacity();
                }
                staged_tx_id = tx_id;
                const kdup = try self.allocator.dupe(u8, key);
                errdefer self.allocator.free(kdup);
                const vdup = try self.allocator.dupe(u8, val);
                errdefer self.allocator.free(vdup);
                try staged.append(self.allocator, .{
                    .op = op,
                    .sub = sub,
                    .key = kdup,
                    .val = vdup,
                });
            }
        }
        self.next_tx_id = max_tx_id + 1;
        return last_commit_end;
    }

    pub fn get(self: *const WalKvStore, sub: SubDb, key: []const u8) ?[]const u8 {
        return self.maps[@intFromEnum(sub)].get(key);
    }

    pub const Mutation = struct {
        op: enum { put, del },
        sub: SubDb,
        key: []const u8,
        val: []const u8 = "",
    };

    fn appendFrame(allocator: std.mem.Allocator, out: *std.ArrayList(u8), op: RecordOp, sub: SubDb, tx_id: u64, key: []const u8, val: []const u8) !void {
        const start = out.items.len;
        try out.append(allocator, @intFromEnum(op));
        try out.append(allocator, @intFromEnum(sub));
        var hdr_num: [16]u8 = undefined;
        std.mem.writeInt(u32, hdr_num[0..4], @intCast(key.len), .little);
        std.mem.writeInt(u32, hdr_num[4..8], @intCast(val.len), .little);
        std.mem.writeInt(u64, hdr_num[8..16], tx_id, .little);
        try out.appendSlice(allocator, &hdr_num);
        try out.appendSlice(allocator, key);
        try out.appendSlice(allocator, val);
        const crc = std.hash.Crc32.hash(out.items[start..]);
        var crc_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &crc_buf, crc, .little);
        try out.appendSlice(allocator, &crc_buf);
    }

    pub fn commitBatch(self: *WalKvStore, muts: []const Mutation) !void {
        const tx_id = self.next_tx_id;
        var batch: std.ArrayList(u8) = .empty;
        defer batch.deinit(self.allocator);

        for (muts) |m| {
            const op: RecordOp = switch (m.op) {
                .put => .put,
                .del => .del,
            };
            try appendFrame(self.allocator, &batch, op, m.sub, tx_id, m.key, m.val);
        }
        try appendFrame(self.allocator, &batch, .commit, .meta, tx_id, "", "");

        const fd = try std.posix.openat(std.posix.AT.FDCWD, self.path, .{ .ACCMODE = .WRONLY, .APPEND = true, .CLOEXEC = true }, self.file_mode);
        defer _ = std.posix.system.close(fd);
        try writeAllFd(fd, batch.items);
        fsyncFd(fd);

        for (muts) |m| {
            const op: RecordOp = switch (m.op) {
                .put => .put,
                .del => .del,
            };
            try self.applyMut(m.sub, op, m.key, m.val);
        }
        self.next_tx_id += 1;
    }

    pub fn put(self: *WalKvStore, sub: SubDb, key: []const u8, val: []const u8) !void {
        try self.commitBatch(&.{.{ .op = .put, .sub = sub, .key = key, .val = val }});
    }

    pub fn delete(self: *WalKvStore, sub: SubDb, key: []const u8) !void {
        try self.commitBatch(&.{.{ .op = .del, .sub = sub, .key = key }});
    }

    /// Rewrite WAL atomically from current in-memory snapshots so deleted/overwritten history is reclaimed.
    pub fn compact(self: *WalKvStore) !void {
        var snapshot: std.ArrayList(u8) = .empty;
        defer snapshot.deinit(self.allocator);

        try snapshot.appendSlice(self.allocator, WAL_MAGIC);
        const tx_id = self.next_tx_id;
        for (0..6) |sub_idx| {
            const sub: SubDb = @enumFromInt(sub_idx);
            var it = self.maps[sub_idx].iterator();
            while (it.next()) |e| {
                try appendFrame(self.allocator, &snapshot, .put, sub, tx_id, e.key_ptr.*, e.value_ptr.*);
            }
        }
        try appendFrame(self.allocator, &snapshot, .commit, .meta, tx_id, "", "");
        try atomicWriteFile(self.allocator, self.path, snapshot.items, self.file_mode);
        self.next_tx_id += 1;
    }

    // -----------------------------------------------------------------------
    // High-level Eggdrop store operations (`src/egg_store_lmdb.c` parity)
    // -----------------------------------------------------------------------

    pub fn saveUsers(self: *WalKvStore, users: *userdb.UserDb, chans: ?*const channels.ChannelDb, botnetnick: []const u8) !void {
        const blob = try users.writeUserfileV4(self.allocator, chans, botnetnick);
        defer self.allocator.free(blob);

        var muts: std.ArrayList(Mutation) = .empty;
        var owned_keys: std.ArrayList([]u8) = .empty;
        defer {
            for (owned_keys.items) |k| self.allocator.free(k);
            owned_keys.deinit(self.allocator);
            muts.deinit(self.allocator);
        }

        // Clear existing hosts/accounts/users indexes first in the same atomic tx
        for ([_]SubDb{ .users, .hosts, .accounts }) |sub| {
            var it = self.maps[@intFromEnum(sub)].iterator();
            while (it.next()) |e| {
                try muts.append(self.allocator, .{ .op = .del, .sub = sub, .key = e.key_ptr.* });
            }
        }

        try muts.append(self.allocator, .{ .op = .put, .sub = .meta, .key = "userfile_v4", .val = blob });

        for (users.users.items) |u| {
            const flag_hex = try std.fmt.allocPrint(self.allocator, "{x}:{x}:{x}", .{ u.flags, u.udef_flags, u.bot_flags });
            try owned_keys.append(self.allocator, flag_hex);
            try muts.append(self.allocator, .{ .op = .put, .sub = .users, .key = u.handle, .val = flag_hex });

            for (u.hosts.items) |h| {
                const hk = try std.fmt.allocPrint(self.allocator, "{s}\x00{s}", .{ u.handle, h });
                try owned_keys.append(self.allocator, hk);
                try muts.append(self.allocator, .{ .op = .put, .sub = .hosts, .key = hk, .val = "" });
            }
            for (u.accounts.items) |acc| {
                const ak = try std.fmt.allocPrint(self.allocator, "{s}\x00{s}", .{ u.handle, acc });
                try owned_keys.append(self.allocator, ak);
                try muts.append(self.allocator, .{ .op = .put, .sub = .accounts, .key = ak, .val = "" });
            }
        }

        try self.commitBatch(muts.items);
        users.clearAllDirtyFlags();
    }

    pub fn loadUsers(self: *const WalKvStore, users: *userdb.UserDb, chans: ?*channels.ChannelDb) !void {
        const blob = self.get(.meta, "userfile_v4") orelse return error.NotFound;
        try users.readUserfileV4(blob, chans);
    }

    pub fn saveChannels(self: *WalKvStore, chans: *const channels.ChannelDb, botnetnick: []const u8) !void {
        const blob = try chans.writeChanfile(self.allocator, botnetnick);
        defer self.allocator.free(blob);
        try self.put(.channels, "chanfile", blob);
    }

    pub fn loadChannels(self: *const WalKvStore, chans: *channels.ChannelDb, reload: bool) !void {
        const blob = self.get(.channels, "chanfile") orelse return error.NotFound;
        try chans.parseChanfile(blob, reload);
    }

    pub fn exportFlat(self: *const WalKvStore, flat_path: []const u8) !void {
        const blob = self.get(.meta, "userfile_v4") orelse return error.NotFound;
        try atomicWriteFile(self.allocator, flat_path, blob, self.file_mode);
    }

    pub fn importFlat(self: *WalKvStore, flat_path: []const u8, chans: ?*channels.ChannelDb, botnetnick: []const u8) !void {
        const blob = try readFileAlloc(self.allocator, flat_path, 64 * 1024 * 1024);
        defer self.allocator.free(blob);
        var tmp_users = userdb.UserDb.init(self.allocator);
        defer tmp_users.deinit();
        try tmp_users.readUserfileV4(blob, chans);
        try self.saveUsers(&tmp_users, chans, botnetnick);
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "FlatFileStore atomic save, backup, and reload" {
    const a = std.testing.allocator;
    const u_path = ".zig-cache/zigdrop_test_flat.user";
    const bak_path = ".zig-cache/zigdrop_test_flat.user~bak";
    const c_path = ".zig-cache/zigdrop_test_flat.chan";
    defer deleteFileIfExists(a, u_path);
    defer deleteFileIfExists(a, bak_path);
    defer deleteFileIfExists(a, c_path);

    var store = try FlatFileStore.init(a, u_path, c_path);
    defer store.deinit();

    var db = userdb.UserDb.init(a);
    defer db.deinit();
    var cdb = channels.ChannelDb.init(a);
    defer cdb.deinit();

    _ = try db.addUser("Admin", "*!*@localhost", 0x2000);
    _ = try cdb.addChannel("#lobby");

    try store.saveUsers(&db, &cdb, "ZigBot");
    try store.saveChannels(&cdb, "ZigBot");
    try store.backupFile(u_path);
    try std.testing.expect(fileExists(bak_path));

    var db2 = userdb.UserDb.init(a);
    defer db2.deinit();
    var cdb2 = channels.ChannelDb.init(a);
    defer cdb2.deinit();

    try store.loadChannels(&cdb2, false);
    try store.loadUsers(&db2, &cdb2);
    try std.testing.expect(db2.getByHandle("Admin") != null);
    try std.testing.expect(cdb2.findByDname("#lobby") != null);
}

test "WalKvStore crash recovery (torn tail truncation), compaction, and flat export/import" {
    const a = std.testing.allocator;
    const wal_path = ".zig-cache/zigdrop_test_store.wal";
    const flat_path = ".zig-cache/zigdrop_test_export.user";
    defer deleteFileIfExists(a, wal_path);
    defer deleteFileIfExists(a, flat_path);

    {
        var kv = try WalKvStore.open(a, wal_path);
        defer kv.deinit();

        var db = userdb.UserDb.init(a);
        defer db.deinit();
        const u = try db.addUser("Owner", "own!~o@trusted.net", 0x2000);
        _ = try u.addAccount("own_acct");

        var cdb = channels.ChannelDb.init(a);
        defer cdb.deinit();
        _ = try cdb.addChannel("#test");

        try kv.saveUsers(&db, &cdb, "ZigBot");
        try kv.saveChannels(&cdb, "ZigBot");
        try kv.put(.meta, "temp_key", "temp_val");
        try kv.delete(.meta, "temp_key");

        // Compact WAL cleanly
        try kv.compact();
    }

    // Simulate crash by appending garbage torn transaction bytes to the WAL file
    {
        const fd = try std.posix.openat(std.posix.AT.FDCWD, wal_path, .{ .ACCMODE = .WRONLY, .APPEND = true, .CLOEXEC = true }, 0o600);
        defer _ = std.posix.system.close(fd);
        try writeAllFd(fd, "\x01\x00\x05\x00\x00\x00\x05\x00\x00\x00corrupt_uncommitted_tail");
    }

    // Reopen recovers committed data cleanly and truncates torn tail
    var kv2 = try WalKvStore.open(a, wal_path);
    defer kv2.deinit();
    try std.testing.expect(kv2.get(.meta, "temp_key") == null);
    try std.testing.expect(kv2.get(.hosts, "Owner\x00own!~o@trusted.net") != null);
    try std.testing.expect(kv2.get(.accounts, "Owner\x00own_acct") != null);

    var db2 = userdb.UserDb.init(a);
    defer db2.deinit();
    var cdb2 = channels.ChannelDb.init(a);
    defer cdb2.deinit();
    try kv2.loadChannels(&cdb2, false);
    try kv2.loadUsers(&db2, &cdb2);
    try std.testing.expect(db2.getByHandle("Owner") != null);
    try std.testing.expect(cdb2.findByDname("#test") != null);

    // Export to flat file and import into a second WAL path
    try kv2.exportFlat(flat_path);
    const wal2_path = ".zig-cache/zigdrop_test_store2.wal";
    defer deleteFileIfExists(a, wal2_path);
    var kv3 = try WalKvStore.open(a, wal2_path);
    defer kv3.deinit();
    try kv3.importFlat(flat_path, null, "ZigBot");
    var db3 = userdb.UserDb.init(a);
    defer db3.deinit();
    try kv3.loadUsers(&db3, null);
    try std.testing.expect(db3.getByHandle("Owner") != null);
}
