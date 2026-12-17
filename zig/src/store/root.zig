// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Phase 4 Storage Engine exports: ignores, channels/masks, userdb, and backends.

pub const ignores = @import("ignores.zig");
pub const channels = @import("channels.zig");
pub const userdb = @import("userdb.zig");
pub const backend = @import("backend.zig");

test {
    _ = ignores;
    _ = channels;
    _ = userdb;
    _ = backend;
}
