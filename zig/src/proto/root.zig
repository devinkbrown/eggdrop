// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Protocol, wire-encoding, PEM/PKCS#8, TOML, and X.509 fixture helpers
//! adapted from Onyx Server to support ArmorTLS.

pub const cert_compression = @import("cert_compression.zig");
pub const cert_sig_scheme = @import("cert_sig_scheme.zig");
pub const certfp = @import("certfp.zig");
pub const delegated_credential = @import("delegated_credential.zig");
pub const ec_pkcs = @import("ec_pkcs.zig");
pub const ech_config = @import("ech_config.zig");
pub const ed25519_pkcs8 = @import("ed25519_pkcs8.zig");
pub const numeric = @import("numeric.zig");
pub const pem = @import("pem.zig");
pub const rsa_pkcs = @import("rsa_pkcs.zig");
pub const sni = @import("sni.zig");
pub const supported_groups = @import("supported_groups.zig");
pub const tls12_record = @import("tls12_record.zig");
pub const tls_alert = @import("tls_alert.zig");
pub const tls_alpn = @import("tls_alpn.zig");
pub const tls_extension = @import("tls_extension.zig");
pub const tls_finished = @import("tls_finished.zig");
pub const tls_grease = @import("tls_grease.zig");
pub const tls_keyshare = @import("tls_keyshare.zig");
pub const tls_psk = @import("tls_psk.zig");
pub const tls_session_ticket = @import("tls_session_ticket.zig");
pub const tls_signature_scheme = @import("tls_signature_scheme.zig");
pub const tls_supported_versions = @import("tls_supported_versions.zig");
pub const toml = @import("toml.zig");
pub const x509_selfsign = @import("x509_selfsign.zig");

test {
    _ = cert_compression;
    _ = cert_sig_scheme;
    _ = certfp;
    _ = delegated_credential;
    _ = ec_pkcs;
    _ = ech_config;
    _ = ed25519_pkcs8;
    _ = numeric;
    _ = pem;
    _ = rsa_pkcs;
    _ = sni;
    _ = supported_groups;
    _ = tls12_record;
    _ = tls_alert;
    _ = tls_alpn;
    _ = tls_extension;
    _ = tls_finished;
    _ = tls_grease;
    _ = tls_keyshare;
    _ = tls_psk;
    _ = tls_session_ticket;
    _ = tls_signature_scheme;
    _ = tls_supported_versions;
    _ = toml;
    _ = x509_selfsign;
    @import("std").testing.refAllDecls(@This());
}
