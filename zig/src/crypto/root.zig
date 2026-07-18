// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Public root for Eggdrop's transport-independent Yoroi crypto layer.
//! These Zig-native primitives and key exchanges replace opssl helper state
//! with typed errors, explicit secret cleanup, and KAT-backed bytes-in/bytes-out
//! APIs. Networking and record-layer integration remain outside this module.

pub const secret = @import("secret.zig");
pub const random = @import("random.zig");
pub const hash = @import("hash.zig");
pub const hkdf_tls13 = @import("hkdf_tls13.zig");
pub const aead = @import("aead.zig");
pub const kx = @import("kx.zig");
pub const xwing = @import("xwing.zig");

test {
    _ = @import("hash_kat.zig");
    _ = @import("aead_kat.zig");
    _ = @import("kx_kat.zig");
    @import("std").testing.refAllDecls(@This());
}
