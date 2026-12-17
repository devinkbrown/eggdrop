// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Root of Eggdrop's Zig-native core algorithms and C-parity subsystems.

pub const rfc1459 = @import("rfc1459.zig");
pub const cidr = @import("cidr.zig");
pub const match = @import("match.zig");
pub const flags = @import("flags.zig");
pub const misc = @import("misc.zig");
pub const password = @import("password.zig");
pub const timers = @import("timers.zig");
pub const logging = @import("logging.zig");

test {
    _ = rfc1459;
    _ = cidr;
    _ = match;
    _ = flags;
    _ = misc;
    _ = password;
    _ = timers;
    _ = logging;
    @import("std").testing.refAllDecls(@This());
}
