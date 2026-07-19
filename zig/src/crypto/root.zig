// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Public root for Eggdrop's transport-independent Yoroi crypto layer.
//! These Zig-native primitives and key exchanges replace opssl helper state
//! with typed errors, explicit secret cleanup, and KAT-backed bytes-in/bytes-out
//! APIs. The X.509 surface parses and verifies caller-owned DER without socket
//! assumptions; networking and record-layer integration remain outside this
//! module.

pub const secret = @import("secret.zig");
pub const random = @import("random.zig");
pub const hash = @import("hash.zig");
pub const hkdf_tls13 = @import("hkdf_tls13.zig");
pub const aead = @import("aead.zig");
pub const kx = @import("kx.zig");
pub const xwing = @import("xwing.zig");
pub const x509 = @import("x509.zig");
pub const x509_verify = @import("x509_verify.zig");
pub const ocsp = @import("ocsp.zig");
pub const sct = @import("sct.zig");
pub const crl = @import("crl.zig");
pub const tls_record = @import("tls_record.zig");
pub const tls_resumption = @import("tls_resumption.zig");

test {
    _ = @import("hash_kat.zig");
    _ = @import("aead_kat.zig");
    _ = @import("kx_kat.zig");
    _ = @import("x509_props.zig");
    _ = @import("wycheproof_kat.zig");
    _ = ocsp;
    _ = sct;
    _ = crl;
    _ = tls_record;
    _ = tls_resumption;
    @import("std").testing.refAllDecls(@This());
}
