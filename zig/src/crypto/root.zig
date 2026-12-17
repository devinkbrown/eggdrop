// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Public root for Eggdrop's transport-independent Armor crypto & TLS layer,
//! adapted from Onyx Server's Armor stack to replace opssl with pure Zig.

pub const secret = @import("secret.zig");
pub const random = @import("random.zig");
pub const hash = @import("hash.zig");
pub const hkdf_tls13 = @import("hkdf_tls13.zig");
pub const aead = @import("aead.zig");
pub const p256_ct = @import("p256_ct.zig");
pub const ecdsa_p256 = @import("ecdsa_p256.zig");
pub const ecdh_p256 = @import("ecdh_p256.zig");
pub const rsa_verify = @import("rsa_verify.zig");
pub const rsa_sign = @import("rsa_sign.zig");
pub const sign = @import("sign.zig");
pub const ml_dsa = @import("ml_dsa.zig");
pub const slh_dsa = @import("slh_dsa.zig");
pub const kx = @import("kx.zig");
pub const xwing = @import("xwing.zig");
pub const hpke = @import("hpke.zig");
pub const ech_seal = @import("ech_seal.zig");
pub const zig_compat = @import("zig_compat.zig");
pub const x509 = @import("x509.zig");
pub const x509_verify = @import("x509_verify.zig");
pub const windows_chain_policy = @import("windows_chain_policy.zig");
pub const ocsp = @import("ocsp.zig");
pub const sct = @import("sct.zig");
pub const crl = @import("crl.zig");
pub const tls_record = @import("tls_record.zig");
pub const tls_resumption = @import("tls_resumption.zig");
pub const tls_handshake_reassembly = @import("tls_handshake_reassembly.zig");
pub const tls = @import("tls.zig");
pub const tls12 = @import("tls12.zig");
pub const tls_client = @import("tls_client.zig");
pub const tls_server = @import("tls_server.zig");
pub const tls12_client = @import("tls12_client.zig");
pub const tls12_server = @import("tls12_server.zig");

pub const Secret = secret.Secret;

test {
    _ = @import("hash_kat.zig");
    _ = @import("aead_kat.zig");
    _ = @import("kx_kat.zig");
    _ = @import("ecdsa_kat.zig");
    _ = @import("ech_kat.zig");
    _ = @import("x25519mlkem768_kat.zig");
    _ = @import("xwing_kat.zig");
    _ = @import("x509_props.zig");
    _ = @import("wycheproof_kat.zig");
    _ = @import("tls_kat.zig");
    _ = @import("tls_props.zig");

    _ = secret;
    _ = random;
    _ = hash;
    _ = hkdf_tls13;
    _ = aead;
    _ = p256_ct;
    _ = ecdsa_p256;
    _ = ecdh_p256;
    _ = rsa_verify;
    _ = rsa_sign;
    _ = sign;
    _ = ml_dsa;
    _ = slh_dsa;
    _ = kx;
    _ = xwing;
    _ = hpke;
    _ = ech_seal;
    _ = zig_compat;
    _ = x509;
    _ = x509_verify;
    _ = windows_chain_policy;
    _ = ocsp;
    _ = sct;
    _ = crl;
    _ = tls_record;
    _ = tls_resumption;
    _ = tls_handshake_reassembly;
    _ = tls;
    _ = tls12;
    _ = tls_client;
    _ = tls_server;
    _ = tls12_client;
    _ = tls12_server;
    @import("std").testing.refAllDecls(@This());
}
