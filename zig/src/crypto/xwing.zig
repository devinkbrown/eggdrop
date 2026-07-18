// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! X-Wing hybrid KEM: ML-KEM-768 + X25519.
//!
//! This ports Yoroi's draft-connolly-cfrg-xwing-kem-10 implementation for
//! Eggdrop's pure-Zig crypto layer:
//!   sk        = 32-byte decapsulation seed
//!   pk        = ML-KEM-768 public key || X25519 public key
//!   ct        = ML-KEM-768 ciphertext || X25519 ephemeral public key
//!   shared    = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
//!
//! The ML-KEM public key and ciphertext are bound through ML-KEM's FIPS 203
//! Fujisaki-Okamoto transform; X-Wing deliberately hashes only the X25519
//! ciphertext and public key in the final combiner. Runtime entropy comes from
//! Eggdrop's fork-aware DRBG rather than a transport or reactor.
const std = @import("std");
const random = @import("random.zig");
const Secret = @import("secret.zig").Secret;

const Sha3_256 = std.crypto.hash.sha3.Sha3_256;
const Shake256 = std.crypto.hash.sha3.Shake256;
const X25519 = std.crypto.dh.X25519;
const MlKem768 = std.crypto.kem.ml_kem.MLKem768;

pub const mlkem_public_len = MlKem768.PublicKey.encoded_length;
pub const mlkem_secret_len = MlKem768.SecretKey.encoded_length;
pub const mlkem_ciphertext_len = MlKem768.ciphertext_length;
pub const mlkem_shared_len = MlKem768.shared_length;

pub const x25519_public_len = X25519.public_length;
pub const x25519_secret_len = X25519.secret_length;
pub const x25519_shared_len = X25519.shared_length;

pub const secret_key_len = 32;
pub const public_key_len = mlkem_public_len + x25519_public_len;
pub const ciphertext_len = mlkem_ciphertext_len + x25519_public_len;
pub const shared_len = 32;
pub const expanded_secret_len = MlKem768.seed_length + x25519_secret_len;
pub const encaps_seed_len = MlKem768.encaps_seed_length + x25519_secret_len;

pub const PublicKey = [public_key_len]u8;
pub const SecretKey = Secret([secret_key_len]u8);
pub const Ciphertext = [ciphertext_len]u8;
pub const SharedSecret = Secret([shared_len]u8);

pub const Error = std.crypto.errors.NonCanonicalError || error{
    LowOrderPoint,
};

const xwing_label = "\x5c\x2e\x2f\x2f\x5e\x5c";

pub const KeyPair = struct {
    public_key: PublicKey,
    secret_key: SecretKey,

    pub fn generate(rng: *random.Drbg) (random.Error || Error)!KeyPair {
        var seed = Secret([secret_key_len]u8).init(@splat(0));
        defer seed.wipe();

        while (true) {
            try rng.fillSecret(&seed);
            return generateDeterministicFromSeed(&seed.value) catch {
                @branchHint(.unlikely);
                continue;
            };
        }
    }

    pub fn generateDeterministic(seed_input: [secret_key_len]u8) Error!KeyPair {
        var seed = seed_input;
        defer secureZero(&seed);
        return generateDeterministicFromSeed(&seed);
    }

    fn generateDeterministicFromSeed(seed: *const [secret_key_len]u8) Error!KeyPair {
        var expanded = try expandDecapsulationKey(seed);
        defer expanded.wipe();
        return .{
            .public_key = publicKeyFromExpanded(&expanded),
            .secret_key = SecretKey.init(seed.*),
        };
    }

    pub fn wipe(self: *KeyPair) void {
        self.secret_key.wipe();
    }
};

pub const Encapsulation = struct {
    ciphertext: Ciphertext,
    shared: SharedSecret,

    pub fn wipe(self: *Encapsulation) void {
        self.shared.wipe();
    }
};

pub fn encapsulate(pk: PublicKey, rng: *random.Drbg) (random.Error || Error)!Encapsulation {
    var seed = Secret([encaps_seed_len]u8).init(@splat(0));
    defer seed.wipe();
    try rng.fillSecret(&seed);
    return encapsulateDeterministicFromSeed(pk, &seed.value);
}

pub fn encapsulateDeterministic(pk: PublicKey, seed_input: [encaps_seed_len]u8) Error!Encapsulation {
    var seed = seed_input;
    defer secureZero(&seed);
    return encapsulateDeterministicFromSeed(pk, &seed);
}

fn encapsulateDeterministicFromSeed(pk: PublicKey, seed: *const [encaps_seed_len]u8) Error!Encapsulation {
    const pk_m = try MlKem768.PublicKey.fromBytes(pk[0..mlkem_public_len]);
    const pk_x = pk[mlkem_public_len..public_key_len].*;

    var pq = pk_m.encapsDeterministic(seed[0..MlKem768.encaps_seed_length]);
    defer secureZero(&pq.shared_secret);

    var ek_x = seed[MlKem768.encaps_seed_length..encaps_seed_len].*;
    defer secureZero(&ek_x);
    const ct_x = X25519.recoverPublicKey(ek_x) catch return error.LowOrderPoint;
    var ss_x = X25519.scalarmult(ek_x, pk_x) catch return error.LowOrderPoint;
    defer secureZero(&ss_x);
    try rejectAllZero(&ss_x);

    var ct: Ciphertext = undefined;
    ct[0..mlkem_ciphertext_len].* = pq.ciphertext;
    ct[mlkem_ciphertext_len..ciphertext_len].* = ct_x;

    return .{
        .ciphertext = ct,
        .shared = combine(&pq.shared_secret, &ss_x, ct_x, pk_x),
    };
}

pub fn decapsulate(sk: *const SecretKey, ct: Ciphertext) Error!SharedSecret {
    var packed_sk = sk.declassify();
    defer secureZero(&packed_sk);
    var expanded = try expandDecapsulationKey(&packed_sk);
    defer expanded.wipe();

    const ct_m = ct[0..mlkem_ciphertext_len].*;
    const ct_x = ct[mlkem_ciphertext_len..ciphertext_len].*;

    var ss_m = try expanded.sk_m.decaps(&ct_m);
    defer secureZero(&ss_m);

    var ss_x = X25519.scalarmult(expanded.sk_x, ct_x) catch return error.LowOrderPoint;
    defer secureZero(&ss_x);
    try rejectAllZero(&ss_x);

    return combine(&ss_m, &ss_x, ct_x, expanded.pk_x);
}

/// The X-Wing combiner's argument order is specification-pinned: the ML-KEM
/// shared secret is first and the X25519 shared secret is second.
pub fn combine(
    ss_m: *const [mlkem_shared_len]u8,
    ss_x: *const [x25519_shared_len]u8,
    ct_x: [x25519_public_len]u8,
    pk_x: [x25519_public_len]u8,
) SharedSecret {
    var hasher = Sha3_256.init(.{});
    defer secureZero(&hasher);
    hasher.update(ss_m);
    hasher.update(ss_x);
    hasher.update(&ct_x);
    hasher.update(&pk_x);
    hasher.update(xwing_label);

    var out: [shared_len]u8 = undefined;
    defer secureZero(&out);
    hasher.final(&out);
    return SharedSecret.init(out);
}

const ExpandedSecret = struct {
    sk_m: MlKem768.SecretKey,
    sk_x: [x25519_secret_len]u8,
    pk_m: [mlkem_public_len]u8,
    pk_x: [x25519_public_len]u8,

    fn wipe(self: *ExpandedSecret) void {
        secureZero(&self.sk_m);
        secureZero(&self.sk_x);
    }
};

fn expandDecapsulationKey(seed: *const [secret_key_len]u8) Error!ExpandedSecret {
    var expanded_bytes: [expanded_secret_len]u8 = undefined;
    defer secureZero(&expanded_bytes);

    var xof = Shake256.init(.{});
    defer secureZero(&xof);
    xof.update(seed);
    xof.squeeze(&expanded_bytes);

    var mlkem_seed = expanded_bytes[0..MlKem768.seed_length].*;
    defer secureZero(&mlkem_seed);
    var kp_m = try MlKem768.KeyPair.generateDeterministic(mlkem_seed);
    defer secureZero(&kp_m.secret_key);

    var sk_x = expanded_bytes[MlKem768.seed_length..expanded_secret_len].*;
    defer secureZero(&sk_x);
    const pk_x = X25519.recoverPublicKey(sk_x) catch return error.LowOrderPoint;

    return .{
        .sk_m = kp_m.secret_key,
        .sk_x = sk_x,
        .pk_m = kp_m.public_key.toBytes(),
        .pk_x = pk_x,
    };
}

fn publicKeyFromExpanded(expanded: *const ExpandedSecret) PublicKey {
    var pk: PublicKey = undefined;
    pk[0..mlkem_public_len].* = expanded.pk_m;
    pk[mlkem_public_len..public_key_len].* = expanded.pk_x;
    return pk;
}

fn rejectAllZero(bytes: *const [x25519_shared_len]u8) Error!void {
    var acc: u8 = 0;
    for (bytes) |byte| acc |= byte;
    if (acc == 0) return error.LowOrderPoint;
}

fn secureZero(value: anytype) void {
    std.crypto.secureZero(u8, std.mem.asBytes(value));
}

fn hex(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

fn expectEqualSecret(a: *const SharedSecret, b: *const SharedSecret) !void {
    try std.testing.expect(a.constantTimeEql(b));
}

fn expectDifferentSecret(a: *const SharedSecret, b: *const SharedSecret) !void {
    try std.testing.expect(!a.constantTimeEql(b));
}

test "draft-connolly-cfrg-xwing-kem-10 Appendix C known-answer vector" {
    var kp = try KeyPair.generateDeterministic(hex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"));
    defer kp.wipe();

    const expected_pk = hex(
        "e2236b35a8c24b39b10aa1323a96a919a2ced88400633a7b07131713fc14b2b5b19cfc3da5fa1a92c49f25513e0fd30d6b1611c9ab9635d7086727a4b7d21d34" ++
            "244e66969cf15b3b2a785329f61b096b277ea037383479a6b556de7231fe4b7fa9c9ac24c0699a0018a5253401bacfa905ca816573e56a2d2e067e9b7287533b" ++
            "a13a937dedb31fa44baced40769923610034ae31e619a170245199b3c5c39864859fe1b4c9717a07c30495bdfb98a0a002ccf56c1286cef5041dede3c44cf16b" ++
            "f562c7448518026b3d8b9940680abd38a1575fd27b58da063bfac32c39c30869374c05c1aeb1898b6b303cc68be455346ee0af699636224a148ca2aea1046311" ++
            "1c709f69b69c70ce8538746698c4c60a9aef0030c7924ceec42a5d36816f545eae13293460b3acb37ea0e13d70e4aa78686da398a8397c08eaf96882113fe4f7" ++
            "bad4da40b0501e1c753efe73053c87014e8661c33099afe8bede414a5b1aa27d8392b3e131e9a70c1055878240cad0f40d5fe3cdf85236ead97e2a97448363b2" ++
            "808caafd516cd25052c5c362543c2517e4acd0e60ec07163009b6425fc32277acee71c24bab53ed9f29e74c66a0a3564955998d76b96a9a8b50d1635a4d7a67e" ++
            "b42df5644d330457293a8042f53cc7a69288f17ed55827e82b28e82665a86a14fbd96645eca8172c044f83bc0d8c0b4c8626985631ca87af829068f1358963cb" ++
            "333664ca482763ba3b3bb208577f9ba6ac62c25f76592743b64be519317714cb4102cb7b2f9a25b2b4f0615de31decd9ca55026d6da0b65111b16fe52feed8a4" ++
            "87e144462a6dba93728f500b6ffc49e515569ef25fed17aff520507368253525860f58be3be61c964604a6ac814e6935596402a520a4670b3d284318866593d1" ++
            "5a4bb01c35e3e587ee0c67d2880d6f2407fb7a70712b838deb96c5d7bf2b44bcf6038ccbe33fbcf51a54a584fe90083c91c7a6d43d4fb15f48c60c2fd66e0a8a" ++
            "ad4ad64e5c42bb8877c0ebec2b5e387c8a988fdc23beb9e16c8757781e0a1499c61e138c21f216c29d076979871caa6942bafc090544bee99b54b16cb9a9a364" ++
            "d6246d9f42cce53c66b59c45c8f9ae9299a75d15180c3c952151a91b7a10772429dc4cbae6fcc622fa8018c63439f890630b9928db6bb7f9438ae4065ed34d73" ++
            "d486f3f52f90f0807dc88dfdd8c728e954f1ac35c06c000ce41a0582580e3bb57b672972890ac5e7988e7850657116f1b57d0809aaedec0bede1ae148148311c" ++
            "6f7e317346e5189fb8cd635b986f8c0bdd27641c584b778b3a911a80be1c9692ab8e1bbb12839573cce19df183b45835bbb55052f9fc66a1678ef2a36dea7841" ++
            "1e6c8d60501b4e60592d13698a943b509185db912e2ea10be06171236b327c71716094c964a68b03377f513a05bcd99c1f346583bb052977a10a12adfc758034" ++
            "e5617da4c1276585e5774e1f3b9978b09d0e9c44d3bc86151c43aad185712717340223ac381d21150a04294e97bb13bbda21b5a182b6da969e19a7fd072737fa" ++
            "8e880a53c2428e3d049b7d2197405296ddb361912a7bcf4827ced611d0c7a7da104dde4322095339f64a61d5bb108ff0bf4d780cae509fb22c256914193ff734" ++
            "9042581237d522828824ee3bdfd07fb03f1f942d2ea179fe722f06cc03de5b69859edb06eff389b27dce59844570216223593d4ba32d9abac8cd049040ef6534",
    );
    try std.testing.expectEqualSlices(u8, &expected_pk, &kp.public_key);

    var enc = try encapsulateDeterministic(kp.public_key, hex(
        "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e" ++
            "235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
    ));
    defer enc.wipe();

    const expected_ct = hex(
        "b83aa828d4d62b9a83ceffe1d3d3bb1ef31264643c070c5798927e41fb07914a273f8f96e7826cd5375a283d7da885304c5de0516a0f0654243dc5b97f8bfeb8" ++
            "31f68251219aabdd723bc6512041acbaef8af44265524942b902e68ffd23221cda70b1b55d776a92d1143ea3a0c475f63ee6890157c7116dae3f62bf72f60acd" ++
            "2bb8cc31ce2ba0de364f52b8ed38c79d719715963a5dd3842d8e8b43ab704e4759b5327bf027c63c8fa857c4908d5a8a7b88ac7f2be394d93c3706ddd4e698cc" ++
            "6ce370101f4d0213254238b4a2e8821b6e414a1cf20f6c1244b699046f5a01caa0a1a55516300b40d2048c77cc73afba79afeea9d2c0118bdf2adb8870dc328c" ++
            "5516cc45b1a2058141039e2c90a110a9e16b318dfb53bd49a126d6b73f215787517b8917cc01cabd107d06859854ee8b4f9861c226d3764c87339ab16c3667d2" ++
            "f49384e55456dd40414b70a6af841585f4c90c68725d57704ee8ee7ce6e2f9be582dbee985e038ffc346ebfb4e22158b6c84374a9ab4a44e1f91de5aac5197f8" ++
            "9bc5e5442f51f9a5937b102ba3beaebf6e1c58380a4a5fedce4a4e5026f88f528f59ffd2db41752b3a3d90efabe463899b7d40870c530c8841e8712b733668ed" ++
            "033adbfafb2d49d37a44d4064e5863eb0af0a08d47b3cc888373bc05f7a33b841bc2587c57eb69554e8a3767b7506917b6b70498727f16eac1a36ec8d8cfaf75" ++
            "1549f2277db277e8a55a9a5106b23a0206b4721fa9b3048552c5bd5b594d6e247f38c18c591aea7f56249c72ce7b117afcc3a8621582f9cf71787e183dee0936" ++
            "7976e98409ad9217a497df888042384d7707a6b78f5f7fb8409e3b535175373461b776002d799cbad62860be70573ecbe13b246e0da7e93a52168e0fb6a9756b" ++
            "895ef7f0147a0dc81bfa644b088a9228160c0f9acf1379a2941cd28c06ebc80e44e17aa2f8177010afd78a97ce0868d1629ebb294c5151812c583daeb8868522" ++
            "0f4da9118112e07041fcc24d5564a99fdbde28869fe0722387d7a9a4d16e1cc8555917e09944aa5ebaaaec2cf62693afad42a3f518fce67d273cc6c9fb5472b3" ++
            "80e8573ec7de06a3ba2fd5f931d725b493026cb0acbd3fe62d00e4c790d965d7a03a3c0b4222ba8c2a9a16e2ac658f572ae0e746eafc4feba023576f08942278" ++
            "a041fb82a70a595d5bacbf297ce2029898a71e5c3b0d1c6228b485b1ade509b35fbca7eca97b2132e7cb6bc465375146b7dceac969308ac0c2ac89e7863eb894" ++
            "3015b24314cafb9c7c0e85fe543d56658c213632599efabfc1ec49dd8c88547bb2cc40c9d38cbd3099b4547840560531d0188cd1e9c23a0ebee0a03d5577d66b" ++
            "1d2bcb4baaf21cc7fef1e03806ca96299df0dfbc56e1b2b43e4fc20c37f834c4af62127e7dae86c3c25a2f696ac8b589dec71d595bfbe94b5ed4bc07d800b330" ++
            "796fda89edb77be0294136139354eb8cd37591578f9c600dd9be8ec6219fdd507adf3397ed4d68707b8d13b24ce4cd8fb22851bfe9d632407f31ed6f7cb1600d" ++
            "e56f17576740ce2a32fc5145030145cfb97e63e0e41d354274a079d3e6fb2e15",
    );
    try std.testing.expectEqualSlices(u8, &expected_ct, &enc.ciphertext);

    const expected = hex("d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384");
    try std.testing.expectEqualSlices(u8, &expected, enc.shared.expose());

    var dec = try decapsulate(&kp.secret_key, enc.ciphertext);
    defer dec.wipe();
    try expectEqualSecret(&enc.shared, &dec);
}

test "X-Wing encapsulate/decapsulate round-trip" {
    var kp = try KeyPair.generateDeterministic(hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"));
    defer kp.wipe();

    var enc = try encapsulateDeterministic(kp.public_key, hex(
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" ++
            "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
    ));
    defer enc.wipe();

    var dec = try decapsulate(&kp.secret_key, enc.ciphertext);
    defer dec.wipe();

    try expectEqualSecret(&enc.shared, &dec);
}

test "X-Wing tampered ML-KEM ciphertext implicitly rejects to a different secret" {
    var kp = try KeyPair.generateDeterministic(@as([secret_key_len]u8, @splat(0x11)));
    defer kp.wipe();

    var enc = try encapsulateDeterministic(kp.public_key, @as([encaps_seed_len]u8, @splat(0x22)));
    defer enc.wipe();

    var tampered = enc.ciphertext;
    tampered[0] ^= 0x01;
    var dec = try decapsulate(&kp.secret_key, tampered);
    defer dec.wipe();

    try expectDifferentSecret(&enc.shared, &dec);
}

test "X-Wing rejects a low-order X25519 ciphertext" {
    var kp = try KeyPair.generateDeterministic(@as([secret_key_len]u8, @splat(0x41)));
    defer kp.wipe();

    var enc = try encapsulateDeterministic(kp.public_key, @as([encaps_seed_len]u8, @splat(0x42)));
    defer enc.wipe();
    @memset(enc.ciphertext[mlkem_ciphertext_len..], 0);

    try std.testing.expectError(error.LowOrderPoint, decapsulate(&kp.secret_key, enc.ciphertext));
}

test "X-Wing combiner is deterministic for fixed inputs" {
    const ss_m: [mlkem_shared_len]u8 = @splat(0x01);
    const ss_x: [x25519_shared_len]u8 = @splat(0x02);
    const ct_x: [x25519_public_len]u8 = @splat(0x03);
    const pk_x: [x25519_public_len]u8 = @splat(0x04);
    var a = combine(&ss_m, &ss_x, ct_x, pk_x);
    defer a.wipe();
    var b = combine(&ss_m, &ss_x, ct_x, pk_x);
    defer b.wipe();

    try expectEqualSecret(&a, &b);
}

test "X-Wing combiner binds X25519 public key and ciphertext" {
    const ss_m: [mlkem_shared_len]u8 = @splat(0x01);
    const ss_x: [x25519_shared_len]u8 = @splat(0x02);
    const ct_x: [x25519_public_len]u8 = @splat(0x03);
    const pk_x: [x25519_public_len]u8 = @splat(0x04);
    var baseline = combine(&ss_m, &ss_x, ct_x, pk_x);
    defer baseline.wipe();

    const different_ct: [x25519_public_len]u8 = @splat(0x7f);
    var changed_ct = combine(&ss_m, &ss_x, different_ct, pk_x);
    defer changed_ct.wipe();

    const different_pk: [x25519_public_len]u8 = @splat(0x80);
    var changed_pk = combine(&ss_m, &ss_x, ct_x, different_pk);
    defer changed_pk.wipe();

    try expectDifferentSecret(&baseline, &changed_ct);
    try expectDifferentSecret(&baseline, &changed_pk);
}

test "X-Wing public key binding changes encapsulated secret" {
    var a = try KeyPair.generateDeterministic(@as([secret_key_len]u8, @splat(0x33)));
    defer a.wipe();
    var b = try KeyPair.generateDeterministic(@as([secret_key_len]u8, @splat(0x34)));
    defer b.wipe();

    var enc_a = try encapsulateDeterministic(a.public_key, @as([encaps_seed_len]u8, @splat(0x35)));
    defer enc_a.wipe();
    var enc_b = try encapsulateDeterministic(b.public_key, @as([encaps_seed_len]u8, @splat(0x35)));
    defer enc_b.wipe();

    try expectDifferentSecret(&enc_a.shared, &enc_b.shared);
}

test {
    std.testing.refAllDecls(@This());
}
