// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Module root at zig/src/ for the ArmorTLS crypto module so relative imports
//! into proto/ and substrate/ stay inside the Zig module root boundary.

pub const crypto = @import("crypto/root.zig");
pub const proto = @import("proto/root.zig");
pub const platform = @import("substrate/platform.zig");

test {
    _ = crypto;
    _ = proto;
    _ = platform;
}
