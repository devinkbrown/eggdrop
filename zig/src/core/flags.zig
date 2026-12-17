// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop user, channel, bot, and log-level flag bitmasks and sanity rules.
//! 1:1 port of `src/flags.h`, `src/flags.c`, and `LOG_*` in `src/eggdrop.h`.

const std = @import("std");

// ---------------------------------------------------------------------------
// FlagRecord & match flags (`src/flags.h`)
// ---------------------------------------------------------------------------

pub const FR_GLOBAL: u32 = 0x00000001;
pub const FR_BOT: u32 = 0x00000002;
pub const FR_CHAN: u32 = 0x00000004;
pub const FR_OR: u32 = 0x40000000;
pub const FR_AND: u32 = 0x20000000;
pub const FR_ANYWH: u32 = 0x10000000;
pub const FR_ALL: u32 = 0x0fffffff;

pub const USER_VALID: u32 = 0x003fbfeff;
pub const CHAN_VALID: u32 = 0x003677c79;
pub const BOT_VALID: u32 = 0x07ff6abdf;
pub const UDEF_VALID: u32 = 0x03ffffff;

pub const USER_AUTOOP: u32 = 0x00000001; // a
pub const USER_BOT: u32 = 0x00000002; // b
pub const USER_COMMON: u32 = 0x00000004; // c
pub const USER_DEOP: u32 = 0x00000008; // d
pub const USER_EXEMPT: u32 = 0x00000010; // e
pub const USER_FRIEND: u32 = 0x00000020; // f
pub const USER_GVOICE: u32 = 0x00000040; // g
pub const USER_HIGHLITE: u32 = 0x00000080; // h
pub const USER_I: u32 = 0x00000100; // i
pub const USER_JANITOR: u32 = 0x00000200; // j
pub const USER_KICK: u32 = 0x00000400; // k
pub const USER_HALFOP: u32 = 0x00000800; // l
pub const USER_MASTER: u32 = 0x00001000; // m
pub const USER_OWNER: u32 = 0x00002000; // n
pub const USER_OP: u32 = 0x00004000; // o
pub const USER_PARTY: u32 = 0x00008000; // p
pub const USER_QUIET: u32 = 0x00010000; // q
pub const USER_DEHALFOP: u32 = 0x00020000; // r
pub const USER_S: u32 = 0x00040000; // s
pub const USER_BOTMAST: u32 = 0x00080000; // t
pub const USER_UNSHARED: u32 = 0x00100000; // u
pub const USER_VOICE: u32 = 0x00200000; // v
pub const USER_WASOPTEST: u32 = 0x00400000; // w
pub const USER_XFER: u32 = 0x00800000; // x
pub const USER_AUTOHALFOP: u32 = 0x01000000; // y
pub const USER_WASHALFOPTEST: u32 = 0x02000000; // z
pub const USER_DEFAULT: u32 = 0x40000000;

pub const BOT_ALT: u32 = 0x00000001; // a
pub const BOT_SHBAN: u32 = 0x00000002; // b
pub const BOT_SHCHAN: u32 = 0x00000004; // c
pub const BOT_SHLIMITED: u32 = 0x00000008; // d
pub const BOT_SHEXEMPT: u32 = 0x00000010; // e
pub const BOT_F: u32 = 0x00000020; // f
pub const BOT_GLOBAL: u32 = 0x00000040; // g
pub const BOT_HUB: u32 = 0x00000080; // h
pub const BOT_ISOLATE: u32 = 0x00000100; // i
pub const BOT_SHINV: u32 = 0x00000200; // j
pub const BOT_K: u32 = 0x00000400; // k
pub const BOT_LEAF: u32 = 0x00000800; // l
pub const BOT_M: u32 = 0x00001000; // m
pub const BOT_SHIGN: u32 = 0x00002000; // n
pub const BOT_O: u32 = 0x00004000; // o
pub const BOT_PASSIVE: u32 = 0x00008000; // p
pub const BOT_Q: u32 = 0x00010000; // q
pub const BOT_REJECT: u32 = 0x00020000; // r
pub const BOT_AGGRESSIVE: u32 = 0x00040000; // s
pub const BOT_T: u32 = 0x00080000; // t
pub const BOT_SHUSER: u32 = 0x00100000; // u
pub const BOT_FLAG0: u32 = 0x00200000; // 0
pub const BOT_FLAG1: u32 = 0x00400000; // 1
pub const BOT_FLAG2: u32 = 0x00800000; // 2
pub const BOT_FLAG3: u32 = 0x01000000; // 3
pub const BOT_FLAG4: u32 = 0x02000000; // 4
pub const BOT_FLAG5: u32 = 0x04000000; // 5
pub const BOT_FLAG6: u32 = 0x08000000; // 6
pub const BOT_FLAG7: u32 = 0x10000000; // 7
pub const BOT_FLAG8: u32 = 0x20000000; // 8
pub const BOT_FLAG9: u32 = 0x40000000; // 9
pub const BOT_SHPERMS: u32 = BOT_SHBAN | BOT_SHCHAN | BOT_SHEXEMPT | BOT_SHIGN | BOT_SHINV | BOT_SHUSER | BOT_SHLIMITED;
pub const BOT_SHARE: u32 = BOT_AGGRESSIVE | BOT_PASSIVE | BOT_SHPERMS;

// Bot sanity message IDs
pub const BOT_SANE_ALTOWNSHUB: u32 = 0x00000001;
pub const BOT_SANE_HUBOWNSALT: u32 = 0x00000002;
pub const BOT_SANE_OWNSALTHUB: u32 = 0x00000004;
pub const BOT_SANE_SHPOWNSAGGR: u32 = 0x00000008;
pub const BOT_SANE_AGGROWNSSHP: u32 = 0x00000010;
pub const BOT_SANE_OWNSSHPAGGR: u32 = 0x00000020;
pub const BOT_SANE_SHPOWNSPASS: u32 = 0x00000040;
pub const BOT_SANE_PASSOWNSSHP: u32 = 0x00000080;
pub const BOT_SANE_OWNSSHPPASS: u32 = 0x00000100;
pub const BOT_SANE_SHAREOWNSREJ: u32 = 0x00000200;
pub const BOT_SANE_REJOWNSSHARE: u32 = 0x00000400;
pub const BOT_SANE_OWNSSHAREREJ: u32 = 0x00000800;
pub const BOT_SANE_HUBOWNSREJ: u32 = 0x00001000;
pub const BOT_SANE_REJOWNSHUB: u32 = 0x00002000;
pub const BOT_SANE_OWNSHUBREJ: u32 = 0x00004000;
pub const BOT_SANE_ALTOWNSREJ: u32 = 0x00008000;
pub const BOT_SANE_REJOWNSALT: u32 = 0x00010000;
pub const BOT_SANE_OWNSALTREJ: u32 = 0x00020000;
pub const BOT_SANE_AGGROWNSPASS: u32 = 0x00040000;
pub const BOT_SANE_PASSOWNSAGGR: u32 = 0x00080000;
pub const BOT_SANE_OWNSAGGRPASS: u32 = 0x00100000;
pub const BOT_SANE_NOSHAREOWNSGLOB: u32 = 0x00200000;
pub const BOT_SANE_OWNSGLOB: u32 = 0x00400000;

// User/Chan sanity message IDs
pub const UC_SANE_DEOPOWNSOP: u32 = 0x00000001;
pub const UC_SANE_OPOWNSDEOP: u32 = 0x00000002;
pub const UC_SANE_OWNSDEOPOP: u32 = 0x00000004;
pub const UC_SANE_DEHALFOPOWNSHALFOP: u32 = 0x00000008;
pub const UC_SANE_HALFOPOWNSDEHALFOP: u32 = 0x00000010;
pub const UC_SANE_OWNSDEHALFOPHALFOP: u32 = 0x00000020;
pub const UC_SANE_DEOPOWNSAUTOOP: u32 = 0x00000040;
pub const UC_SANE_AUTOOPOWNSDEOP: u32 = 0x00000080;
pub const UC_SANE_OWNSDEOPAUTOOP: u32 = 0x00000100;
pub const UC_SANE_DEHALFOPOWNSAHALFOP: u32 = 0x00000200;
pub const UC_SANE_AHALFOPOWNSDEHALFOP: u32 = 0x00000400;
pub const UC_SANE_OWNSDEHALFOPAHALFOP: u32 = 0x00000800;
pub const UC_SANE_QUIETOWNSVOICE: u32 = 0x00001000;
pub const UC_SANE_VOICEOWNSQUIET: u32 = 0x00002000;
pub const UC_SANE_OWNSQUIETVOICE: u32 = 0x00004000;
pub const UC_SANE_QUIETOWNSGVOICE: u32 = 0x00008000;
pub const UC_SANE_GVOICEOWNSQUIET: u32 = 0x00010000;
pub const UC_SANE_OWNSQUIETGVOICE: u32 = 0x00020000;
pub const UC_SANE_OWNERADDSMASTER: u32 = 0x00040000;
pub const UC_SANE_MASTERADDSOP: u32 = 0x00080000;
pub const UC_SANE_OPADDSHALFOP: u32 = 0x00100000;
pub const UC_SANE_NOBOTOWNSAGGR: u32 = 0x00200000;
pub const UC_SANE_BOTOWNSPARTY: u32 = 0x00400000;
pub const UC_SANE_BOTOWNSMASTER: u32 = 0x00800000;
pub const UC_SANE_BOTOWNSCOMMON: u32 = 0x01000000;
pub const UC_SANE_BOTOWNSOWNER: u32 = 0x02000000;
pub const UC_SANE_MASTERADDSBOTMOPJAN: u32 = 0x04000000;
pub const UC_SANE_BOTMASTADDSPARTY: u32 = 0x08000000;
pub const UC_SANE_JANADDSXFER: u32 = 0x10000000;
pub const UC_SANE_AUTOOPADDSOP: u32 = 0x20000000;
pub const UC_SANE_AUTOHALFOPADDSHALFOP: u32 = 0x40000000;
pub const UC_SANE_GVOICEADDSVOICE: u32 = 0x80000000;

// Log level bitmasks (`src/eggdrop.h`)
pub const LOG_MSGS: u32 = 0x000001;
pub const LOG_PUBLIC: u32 = 0x000002;
pub const LOG_JOIN: u32 = 0x000004;
pub const LOG_MODES: u32 = 0x000008;
pub const LOG_CMDS: u32 = 0x000010;
pub const LOG_MISC: u32 = 0x000020;
pub const LOG_BOTS: u32 = 0x000040;
pub const LOG_RAW: u32 = 0x000080;
pub const LOG_FILES: u32 = 0x000100;
pub const LOG_LEV1: u32 = 0x000200;
pub const LOG_LEV2: u32 = 0x000400;
pub const LOG_LEV3: u32 = 0x000800;
pub const LOG_LEV4: u32 = 0x001000;
pub const LOG_LEV5: u32 = 0x002000;
pub const LOG_LEV6: u32 = 0x004000;
pub const LOG_LEV7: u32 = 0x008000;
pub const LOG_LEV8: u32 = 0x010000;
pub const LOG_SERV: u32 = 0x020000;
pub const LOG_DEBUG: u32 = 0x040000;
pub const LOG_WALL: u32 = 0x080000;
pub const LOG_SRVOUT: u32 = 0x100000;
pub const LOG_BOTNETIN: u32 = 0x200000;
pub const LOG_BOTSHRIN: u32 = 0x400000;
pub const LOG_BOTNETOUT: u32 = 0x800000;
pub const LOG_BOTSHROUT: u32 = 0x1000000;
pub const LOG_BOTMSG: u32 = 0x2000000;
pub const LOG_ALL: u32 = 0x3ffffff;

pub const FlagRecord = struct {
    match: u32 = 0,
    global: u32 = 0,
    udef_global: u32 = 0,
    bot: u32 = 0,
    chan: u32 = 0,
    udef_chan: u32 = 0,

    pub fn globOp(self: FlagRecord) bool {
        return (self.global & USER_OP) != 0;
    }
    pub fn chanOp(self: FlagRecord) bool {
        return (self.chan & USER_OP) != 0;
    }
    pub fn globHalfop(self: FlagRecord) bool {
        return (self.global & USER_HALFOP) != 0;
    }
    pub fn chanHalfop(self: FlagRecord) bool {
        return (self.chan & USER_HALFOP) != 0;
    }
    pub fn globMaster(self: FlagRecord) bool {
        return (self.global & USER_MASTER) != 0;
    }
    pub fn chanMaster(self: FlagRecord) bool {
        return (self.chan & USER_MASTER) != 0;
    }
    pub fn globOwner(self: FlagRecord) bool {
        return (self.global & USER_OWNER) != 0;
    }
    pub fn chanOwner(self: FlagRecord) bool {
        return (self.chan & USER_OWNER) != 0;
    }
    pub fn globBot(self: FlagRecord) bool {
        return (self.global & USER_BOT) != 0;
    }
    pub fn globBotmast(self: FlagRecord) bool {
        return (self.global & USER_BOTMAST) != 0;
    }
    pub fn globParty(self: FlagRecord) bool {
        return (self.global & USER_PARTY) != 0;
    }
    pub fn globHilite(self: FlagRecord) bool {
        return (self.global & USER_HIGHLITE) != 0;
    }
    pub fn globKick(self: FlagRecord) bool {
        return (self.global & USER_KICK) != 0;
    }
    pub fn chanKick(self: FlagRecord) bool {
        return (self.chan & USER_KICK) != 0;
    }
    pub fn globDeop(self: FlagRecord) bool {
        return (self.global & USER_DEOP) != 0;
    }
    pub fn chanDeop(self: FlagRecord) bool {
        return (self.chan & USER_DEOP) != 0;
    }
    pub fn chanVoice(self: FlagRecord) bool {
        return (self.chan & USER_VOICE) != 0;
    }
    pub fn chanAutoop(self: FlagRecord) bool {
        return (self.chan & USER_AUTOOP) != 0;
    }
};

pub fn sanityCheck(atr_in: u32) u32 {
    var atr = atr_in;
    if ((atr & USER_BOT) != 0 and (atr & (USER_PARTY | USER_MASTER | USER_COMMON | USER_OWNER)) != 0) {
        atr &= ~(USER_PARTY | USER_MASTER | USER_COMMON | USER_OWNER);
    }
    if ((atr & USER_OP) != 0 and (atr & USER_DEOP) != 0) atr &= ~(USER_OP | USER_DEOP);
    if ((atr & USER_HALFOP) != 0 and (atr & USER_DEHALFOP) != 0) atr &= ~(USER_HALFOP | USER_DEHALFOP);
    if ((atr & USER_AUTOOP) != 0 and (atr & USER_DEOP) != 0) atr &= ~(USER_AUTOOP | USER_DEOP);
    if ((atr & USER_AUTOHALFOP) != 0 and (atr & USER_DEHALFOP) != 0) atr &= ~(USER_AUTOHALFOP | USER_DEHALFOP);
    if ((atr & USER_VOICE) != 0 and (atr & USER_QUIET) != 0) atr &= ~(USER_VOICE | USER_QUIET);
    if ((atr & USER_GVOICE) != 0 and (atr & USER_QUIET) != 0) atr &= ~(USER_GVOICE | USER_QUIET);
    if ((atr & USER_OWNER) != 0) atr |= USER_MASTER;
    if ((atr & USER_MASTER) != 0) atr |= USER_BOTMAST | USER_OP | USER_JANITOR;
    if ((atr & USER_BOTMAST) != 0) atr |= USER_PARTY;
    if ((atr & USER_JANITOR) != 0) atr |= USER_XFER;
    if ((atr & USER_OP) != 0) atr |= USER_HALFOP;
    return atr;
}

fn resolveConflict(
    atr: *u32,
    old_atr: u32,
    chg: u32,
    flag_pos: u32,
    flag_neg: u32,
    msg_neg_wins: u32,
    msg_pos_wins: u32,
    msg_both: u32,
) u32 {
    if ((atr.* & flag_pos) == 0 or (atr.* & flag_neg) == 0) return 0;
    if ((chg & flag_pos) != 0 and (chg & flag_neg) != 0) {
        atr.* &= ~(flag_neg | flag_pos);
        if ((old_atr & flag_neg) != 0) {
            atr.* |= flag_neg;
        } else if ((old_atr & flag_pos) != 0) {
            atr.* |= flag_pos;
        }
        return msg_both;
    } else if ((old_atr & flag_pos) != 0) {
        atr.* &= ~flag_pos;
        return msg_neg_wins;
    } else if ((old_atr & flag_neg) != 0) {
        atr.* &= ~flag_neg;
        return msg_pos_wins;
    } else {
        atr.* &= ~(flag_neg | flag_pos);
        return msg_both;
    }
}

pub fn userSanityCheck(atr: *u32, pls_atr: u32, min_atr: u32) u32 {
    var msgids: u32 = 0;
    const old_atr = atr.*;
    const chg = pls_atr & ~min_atr;
    atr.* = (atr.* | pls_atr) & ~min_atr;

    if ((atr.* & USER_BOT) != 0) {
        if ((atr.* & USER_PARTY) != 0) {
            atr.* &= ~USER_PARTY;
            msgids |= UC_SANE_BOTOWNSPARTY;
        }
        if ((atr.* & USER_MASTER) != 0) {
            atr.* &= ~USER_MASTER;
            msgids |= UC_SANE_BOTOWNSMASTER;
        }
        if ((atr.* & USER_COMMON) != 0) {
            atr.* &= ~USER_COMMON;
            msgids |= UC_SANE_BOTOWNSCOMMON;
        }
        if ((atr.* & USER_OWNER) != 0) {
            atr.* &= ~USER_OWNER;
            msgids |= UC_SANE_BOTOWNSOWNER;
        }
    }

    msgids |= resolveConflict(atr, old_atr, chg, USER_OP, USER_DEOP, UC_SANE_DEOPOWNSOP, UC_SANE_OPOWNSDEOP, UC_SANE_OWNSDEOPOP);
    msgids |= resolveConflict(atr, old_atr, chg, USER_HALFOP, USER_DEHALFOP, UC_SANE_DEHALFOPOWNSHALFOP, UC_SANE_HALFOPOWNSDEHALFOP, UC_SANE_OWNSDEHALFOPHALFOP);
    msgids |= resolveConflict(atr, old_atr, chg, USER_AUTOOP, USER_DEOP, UC_SANE_DEOPOWNSAUTOOP, UC_SANE_AUTOOPOWNSDEOP, UC_SANE_OWNSDEOPAUTOOP);
    msgids |= resolveConflict(atr, old_atr, chg, USER_AUTOHALFOP, USER_DEHALFOP, UC_SANE_DEHALFOPOWNSAHALFOP, UC_SANE_AHALFOPOWNSDEHALFOP, UC_SANE_OWNSDEHALFOPAHALFOP);
    msgids |= resolveConflict(atr, old_atr, chg, USER_VOICE, USER_QUIET, UC_SANE_QUIETOWNSVOICE, UC_SANE_VOICEOWNSQUIET, UC_SANE_OWNSQUIETVOICE);
    msgids |= resolveConflict(atr, old_atr, chg, USER_GVOICE, USER_QUIET, UC_SANE_QUIETOWNSGVOICE, UC_SANE_GVOICEOWNSQUIET, UC_SANE_OWNSQUIETGVOICE);

    if ((atr.* & USER_AUTOOP) != 0 and (chg & USER_AUTOOP) != 0 and (old_atr & USER_OP) == 0) {
        atr.* |= USER_OP;
        msgids |= UC_SANE_AUTOOPADDSOP;
    }
    if ((atr.* & USER_AUTOHALFOP) != 0 and (chg & USER_AUTOHALFOP) != 0 and (old_atr & USER_HALFOP) == 0) {
        atr.* |= USER_HALFOP;
        msgids |= UC_SANE_AUTOHALFOPADDSHALFOP;
    }
    if ((atr.* & USER_GVOICE) != 0 and (chg & USER_GVOICE) != 0 and (old_atr & USER_VOICE) == 0) {
        atr.* |= USER_VOICE;
        msgids |= UC_SANE_GVOICEADDSVOICE;
    }
    if ((atr.* & USER_OWNER) != 0 and (atr.* & USER_MASTER) == 0) {
        atr.* |= USER_MASTER;
        msgids |= UC_SANE_OWNERADDSMASTER;
    }
    if ((atr.* & USER_MASTER) != 0 and (atr.* & (USER_BOTMAST | USER_OP | USER_JANITOR)) == 0) {
        atr.* |= USER_BOTMAST | USER_OP | USER_JANITOR;
        msgids |= UC_SANE_MASTERADDSBOTMOPJAN;
    }
    if ((atr.* & USER_BOTMAST) != 0 and (atr.* & USER_PARTY) == 0) {
        atr.* |= USER_PARTY;
        msgids |= UC_SANE_BOTMASTADDSPARTY;
    }
    if ((atr.* & USER_JANITOR) != 0 and (atr.* & USER_XFER) == 0) {
        atr.* |= USER_XFER;
        msgids |= UC_SANE_JANADDSXFER;
    }
    if ((atr.* & USER_OP) != 0 and (atr.* & USER_HALFOP) == 0) {
        atr.* |= USER_HALFOP;
        msgids |= UC_SANE_OPADDSHALFOP;
    }
    return msgids;
}

pub fn chanSanityCheck(atr: *u32, pls_atr: u32, min_atr: u32, usr_atr: u32) u32 {
    var msgids: u32 = 0;
    const old_atr = atr.*;
    const chg = pls_atr & ~min_atr;
    atr.* = (atr.* | pls_atr) & ~min_atr;

    msgids |= resolveConflict(atr, old_atr, chg, USER_OP, USER_DEOP, UC_SANE_DEOPOWNSOP, UC_SANE_OPOWNSDEOP, UC_SANE_OWNSDEOPOP);
    msgids |= resolveConflict(atr, old_atr, chg, USER_HALFOP, USER_DEHALFOP, UC_SANE_DEHALFOPOWNSHALFOP, UC_SANE_HALFOPOWNSDEHALFOP, UC_SANE_OWNSDEHALFOPHALFOP);
    msgids |= resolveConflict(atr, old_atr, chg, USER_AUTOOP, USER_DEOP, UC_SANE_DEOPOWNSAUTOOP, UC_SANE_AUTOOPOWNSDEOP, UC_SANE_OWNSDEOPAUTOOP);
    msgids |= resolveConflict(atr, old_atr, chg, USER_AUTOHALFOP, USER_DEHALFOP, UC_SANE_DEHALFOPOWNSAHALFOP, UC_SANE_AHALFOPOWNSDEHALFOP, UC_SANE_OWNSDEHALFOPAHALFOP);
    msgids |= resolveConflict(atr, old_atr, chg, USER_VOICE, USER_QUIET, UC_SANE_QUIETOWNSVOICE, UC_SANE_VOICEOWNSQUIET, UC_SANE_OWNSQUIETVOICE);
    msgids |= resolveConflict(atr, old_atr, chg, USER_GVOICE, USER_QUIET, UC_SANE_QUIETOWNSGVOICE, UC_SANE_GVOICEOWNSQUIET, UC_SANE_OWNSQUIETGVOICE);

    if ((atr.* & USER_AUTOOP) != 0 and (chg & USER_AUTOOP) != 0 and (old_atr & USER_OP) == 0) {
        atr.* |= USER_OP;
        msgids |= UC_SANE_AUTOOPADDSOP;
    }
    if ((atr.* & USER_AUTOHALFOP) != 0 and (chg & USER_AUTOHALFOP) != 0 and (old_atr & USER_HALFOP) == 0) {
        atr.* |= USER_HALFOP;
        msgids |= UC_SANE_AUTOHALFOPADDSHALFOP;
    }
    if ((atr.* & USER_GVOICE) != 0 and (chg & USER_GVOICE) != 0 and (old_atr & USER_VOICE) == 0) {
        atr.* |= USER_VOICE;
        msgids |= UC_SANE_GVOICEADDSVOICE;
    }
    if ((atr.* & USER_OWNER) != 0 and (atr.* & USER_MASTER) == 0) {
        atr.* |= USER_MASTER;
        msgids |= UC_SANE_OWNERADDSMASTER;
    }
    if ((atr.* & USER_MASTER) != 0 and (atr.* & USER_OP) == 0) {
        atr.* |= USER_OP;
        msgids |= UC_SANE_MASTERADDSOP;
    }
    if ((atr.* & USER_OP) != 0 and (atr.* & USER_HALFOP) == 0) {
        atr.* |= USER_HALFOP;
        msgids |= UC_SANE_OPADDSHALFOP;
    }
    if ((usr_atr & USER_BOT) == 0 and (atr.* & BOT_AGGRESSIVE) != 0) {
        atr.* &= ~BOT_AGGRESSIVE;
        msgids |= UC_SANE_NOBOTOWNSAGGR;
    }
    return msgids;
}

pub fn botSanityCheck(atr: *u32, pls_atr: u32, min_atr: u32) u32 {
    var msgids: u32 = 0;
    const old_atr = atr.*;
    const chg = pls_atr & ~min_atr;
    atr.* = (atr.* | pls_atr) & ~min_atr;

    msgids |= resolveConflict(atr, old_atr, chg, BOT_HUB, BOT_ALT, BOT_SANE_ALTOWNSHUB, BOT_SANE_HUBOWNSALT, BOT_SANE_OWNSALTHUB);
    if ((atr.* & BOT_SHPERMS) != 0) {
        msgids |= resolveConflict(atr, old_atr, chg, BOT_SHPERMS, BOT_AGGRESSIVE, BOT_SANE_AGGROWNSSHP, BOT_SANE_SHPOWNSAGGR, BOT_SANE_OWNSSHPAGGR);
        msgids |= resolveConflict(atr, old_atr, chg, BOT_SHPERMS, BOT_PASSIVE, BOT_SANE_PASSOWNSSHP, BOT_SANE_SHPOWNSPASS, BOT_SANE_OWNSSHPPASS);
    }
    if ((atr.* & BOT_REJECT) != 0) {
        msgids |= resolveConflict(atr, old_atr, chg, BOT_SHARE, BOT_REJECT, BOT_SANE_SHAREOWNSREJ, BOT_SANE_REJOWNSSHARE, BOT_SANE_OWNSSHAREREJ);
        msgids |= resolveConflict(atr, old_atr, chg, BOT_HUB, BOT_REJECT, BOT_SANE_HUBOWNSREJ, BOT_SANE_REJOWNSHUB, BOT_SANE_OWNSHUBREJ);
        msgids |= resolveConflict(atr, old_atr, chg, BOT_ALT, BOT_REJECT, BOT_SANE_ALTOWNSREJ, BOT_SANE_REJOWNSALT, BOT_SANE_OWNSALTREJ);
    }
    msgids |= resolveConflict(atr, old_atr, chg, BOT_PASSIVE, BOT_AGGRESSIVE, BOT_SANE_AGGROWNSPASS, BOT_SANE_PASSOWNSAGGR, BOT_SANE_OWNSAGGRPASS);

    if ((atr.* & BOT_SHARE) == 0 and (atr.* & BOT_GLOBAL) != 0) {
        if ((old_atr & BOT_GLOBAL) != 0) {
            atr.* &= ~BOT_GLOBAL;
            msgids |= BOT_SANE_NOSHAREOWNSGLOB;
        } else if ((old_atr & BOT_SHARE) == 0) {
            atr.* &= ~BOT_GLOBAL;
            msgids |= BOT_SANE_OWNSGLOB;
        }
    }
    return msgids;
}

pub fn breakDownFlags(string: []const u8, plus: *FlagRecord, minus: ?*FlagRecord) void {
    var mode: u8 = 0; // 0 = glob, 1 = chan, 2 = bot
    const match_flags = plus.match;
    if ((match_flags & FR_GLOBAL) == 0) {
        if ((match_flags & FR_BOT) != 0) {
            mode = 2;
        } else if ((match_flags & FR_CHAN) != 0) {
            mode = 1;
        } else {
            return;
        }
    }
    plus.* = .{ .match = FR_OR };
    if (minus) |m| m.* = .{};

    var which: *FlagRecord = plus;
    for (string) |c| {
        switch (c) {
            '+' => which = plus,
            '-' => which = minus orelse plus,
            '|', '&' => {
                if (mode == 0) {
                    plus.match = if (c == '|') FR_OR else FR_AND;
                }
                which = plus;
                mode += 1;
                if (mode == 2 and (match_flags & (FR_CHAN | FR_BOT)) == 0) break;
                if (mode == 3) mode = 1;
            },
            'a'...'z' => {
                const bit: u32 = @as(u32, 1) << @intCast(c - 'a');
                switch (mode) {
                    0 => which.global |= bit,
                    1 => which.chan |= bit,
                    2 => if (c <= 'u') {
                        which.bot |= bit;
                    },
                    else => {},
                }
            },
            'A'...'Z' => {
                const bit: u32 = @as(u32, 1) << @intCast(c - 'A');
                switch (mode) {
                    0 => which.udef_global |= bit,
                    1 => which.udef_chan |= bit,
                    else => {},
                }
            },
            '0'...'9' => {
                const shift: u5 = @intCast(c - '0');
                switch (mode) {
                    0 => which.udef_global |= @as(u32, 1) << shift,
                    1 => which.udef_chan |= @as(u32, 1) << shift,
                    2 => which.bot |= BOT_FLAG0 << shift,
                    else => {},
                }
            },
            else => {},
        }
    }

    plus.global &= USER_VALID;
    plus.udef_global &= UDEF_VALID;
    plus.chan &= CHAN_VALID;
    plus.udef_chan &= UDEF_VALID;
    plus.bot &= BOT_VALID;
    plus.match |= match_flags;
    if (minus) |m| {
        m.global &= USER_VALID;
        m.udef_global &= UDEF_VALID;
        m.chan &= CHAN_VALID;
        m.udef_chan &= UDEF_VALID;
        m.bot &= BOT_VALID;
        m.match |= match_flags;
        if ((plus.match & (FR_AND | FR_OR)) == 0) plus.match |= FR_OR;
    }
}

fn flag2str(buf: []u8, pos: *usize, base: u32, udef: u32) void {
    const start = pos.*;
    var b = base;
    var ch: u8 = 'a';
    while (b != 0 and ch <= 'z') : (ch += 1) {
        if ((b & 1) != 0 and pos.* < buf.len) {
            buf[pos.*] = ch;
            pos.* += 1;
        }
        b >>= 1;
    }
    var u = udef;
    ch = 'A';
    while (u != 0 and ch <= 'Z') : (ch += 1) {
        if ((u & 1) != 0 and pos.* < buf.len) {
            buf[pos.*] = ch;
            pos.* += 1;
        }
        u >>= 1;
    }
    if (pos.* == start and pos.* < buf.len) {
        buf[pos.*] = '-';
        pos.* += 1;
    }
}

fn bot2str(buf: []u8, pos: *usize, bot_in: u32) void {
    const start = pos.*;
    var bot = bot_in;
    var ch: u8 = 'a';
    while (ch <= 'u') : (ch += 1) {
        if ((bot & 1) != 0 and pos.* < buf.len) {
            buf[pos.*] = ch;
            pos.* += 1;
        }
        bot >>= 1;
    }
    ch = '0';
    while (ch <= '9') : (ch += 1) {
        if ((bot & 1) != 0 and pos.* < buf.len) {
            buf[pos.*] = ch;
            pos.* += 1;
        }
        bot >>= 1;
    }
    if (pos.* == start and pos.* < buf.len) {
        buf[pos.*] = '-';
        pos.* += 1;
    }
}

pub fn buildFlags(buf: []u8, plus: *const FlagRecord, minus: ?*const FlagRecord) []const u8 {
    var pos: usize = 0;
    if ((plus.match & FR_GLOBAL) != 0) {
        if (minus != null and (plus.global != 0 or plus.udef_global != 0) and pos < buf.len) {
            buf[pos] = '+';
            pos += 1;
        }
        flag2str(buf, &pos, plus.global, plus.udef_global);
        if (minus) |m| {
            if ((m.global != 0 or m.udef_global != 0) and pos < buf.len) {
                buf[pos] = '-';
                pos += 1;
                flag2str(buf, &pos, m.global, m.udef_global);
            }
        }
    } else if ((plus.match & FR_BOT) != 0) {
        if (minus != null and plus.bot != 0 and pos < buf.len) {
            buf[pos] = '+';
            pos += 1;
        }
        bot2str(buf, &pos, plus.bot);
        if (minus) |m| {
            if (m.bot != 0 and pos < buf.len) {
                buf[pos] = '-';
                pos += 1;
                bot2str(buf, &pos, m.bot);
            }
        }
    }
    if ((plus.match & FR_CHAN) != 0) {
        if ((plus.match & (FR_GLOBAL | FR_BOT)) != 0 and pos < buf.len) {
            buf[pos] = if ((plus.match & FR_AND) != 0) '&' else '|';
            pos += 1;
        }
        if (minus != null and (plus.chan != 0 or plus.udef_chan != 0) and pos < buf.len) {
            buf[pos] = '+';
            pos += 1;
        }
        flag2str(buf, &pos, plus.chan, plus.udef_chan);
        if (minus) |m| {
            if ((m.chan != 0 or m.udef_chan != 0) and pos < buf.len) {
                buf[pos] = '-';
                pos += 1;
                flag2str(buf, &pos, m.chan, m.udef_chan);
            }
        }
    }
    if (pos == 0 and pos < buf.len) {
        buf[0] = '-';
        return buf[0..1];
    }
    return buf[0..pos];
}

pub fn flagrecEq(req: *const FlagRecord, have: *const FlagRecord) bool {
    if ((req.match & FR_AND) != 0) {
        if ((req.match & FR_GLOBAL) != 0) {
            if ((req.global & have.global) != req.global) return false;
            if ((req.udef_global & have.udef_global) != req.udef_global) return false;
        }
        if ((req.match & FR_BOT) != 0) {
            if ((req.bot & have.bot) != req.bot) return false;
        }
        if ((req.match & FR_CHAN) != 0) {
            if ((req.chan & have.chan) != req.chan) return false;
            if ((req.udef_chan & have.udef_chan) != req.udef_chan) return false;
        }
        return true;
    } else if ((req.match & FR_OR) != 0) {
        if (req.chan == 0 and req.global == 0 and req.udef_chan == 0 and req.udef_global == 0 and req.bot == 0) {
            return true;
        }
        if ((req.match & FR_GLOBAL) != 0) {
            if ((have.global & req.global) != 0) return true;
            if ((have.udef_global & req.udef_global) != 0) return true;
        }
        if ((req.match & FR_BOT) != 0) {
            if ((have.bot & req.bot) != 0) return true;
        }
        if ((req.match & FR_CHAN) != 0) {
            if ((have.chan & req.chan) != 0) return true;
            if ((have.udef_chan & req.udef_chan) != 0) return true;
        }
        return false;
    }
    return false;
}

pub const FlagCheckOpts = struct {
    require_p: bool = false,
    allow_dk_cmds: bool = false,
};

pub fn flagrecOk(req: *const FlagRecord, have: *const FlagRecord, opts: FlagCheckOpts) bool {
    if ((req.match & FR_AND) != 0) {
        if (!opts.require_p and ((have.global & USER_OP) != 0 or (have.chan & USER_OWNER) != 0)) {
            var have_with_p = have.*;
            have_with_p.global |= USER_PARTY;
            return flagrecEq(req, &have_with_p);
        }
        return flagrecEq(req, have);
    } else if ((req.match & FR_OR) != 0) {
        var hav = have.global;
        if (req.chan == 0 and req.global == 0 and req.udef_global == 0 and req.udef_chan == 0) {
            if (!opts.allow_dk_cmds) {
                if (have.globParty()) return true;
                if (have.globKick() or have.chanKick()) return false;
                if (have.globDeop() or have.chanDeop()) return false;
            }
            return true;
        }
        if (!opts.require_p and ((hav & USER_OP) != 0 or (have.chan & USER_OWNER) != 0)) {
            hav |= USER_PARTY;
        }
        if ((hav & req.global) != 0) return true;
        if ((have.chan & req.chan) != 0) return true;
        if ((have.udef_global & req.udef_global) != 0) return true;
        if ((have.udef_chan & req.udef_chan) != 0) return true;
        return false;
    }
    return false;
}

pub fn logModes(s: []const u8, raw_log: bool) u32 {
    var res: u32 = 0;
    for (s) |c| {
        switch (std.ascii.toLower(c)) {
            'm' => res |= LOG_MSGS,
            'p' => res |= LOG_PUBLIC,
            'j' => res |= LOG_JOIN,
            'k' => res |= LOG_MODES,
            'c' => res |= LOG_CMDS,
            'o' => res |= LOG_MISC,
            'b' => res |= LOG_BOTS,
            'l' => res |= LOG_BOTMSG,
            'r' => if (raw_log) {
                res |= LOG_RAW;
            },
            'w' => res |= LOG_WALL,
            'x' => res |= LOG_FILES,
            's' => res |= LOG_SERV,
            'd' => res |= LOG_DEBUG,
            'v' => if (raw_log) {
                res |= LOG_SRVOUT;
            },
            't' => if (raw_log) {
                res |= LOG_BOTNETIN;
            },
            'u' => if (raw_log) {
                res |= LOG_BOTNETOUT;
            },
            'h' => if (raw_log) {
                res |= LOG_BOTSHRIN;
            },
            'g' => if (raw_log) {
                res |= LOG_BOTSHROUT;
            },
            '1' => res |= LOG_LEV1,
            '2' => res |= LOG_LEV2,
            '3' => res |= LOG_LEV3,
            '4' => res |= LOG_LEV4,
            '5' => res |= LOG_LEV5,
            '6' => res |= LOG_LEV6,
            '7' => res |= LOG_LEV7,
            '8' => res |= LOG_LEV8,
            '*' => res |= LOG_ALL,
            else => {},
        }
    }
    return res;
}

pub fn maskType(buf: []u8, mask: u32, raw_log: bool) []const u8 {
    var pos: usize = 0;
    const entries = [_]struct { flag: u32, ch: u8, raw_only: bool }{
        .{ .flag = LOG_MSGS, .ch = 'm', .raw_only = false },
        .{ .flag = LOG_PUBLIC, .ch = 'p', .raw_only = false },
        .{ .flag = LOG_JOIN, .ch = 'j', .raw_only = false },
        .{ .flag = LOG_MODES, .ch = 'k', .raw_only = false },
        .{ .flag = LOG_CMDS, .ch = 'c', .raw_only = false },
        .{ .flag = LOG_MISC, .ch = 'o', .raw_only = false },
        .{ .flag = LOG_BOTS, .ch = 'b', .raw_only = false },
        .{ .flag = LOG_BOTMSG, .ch = 'l', .raw_only = false },
        .{ .flag = LOG_RAW, .ch = 'r', .raw_only = true },
        .{ .flag = LOG_FILES, .ch = 'x', .raw_only = false },
        .{ .flag = LOG_SERV, .ch = 's', .raw_only = false },
        .{ .flag = LOG_DEBUG, .ch = 'd', .raw_only = false },
        .{ .flag = LOG_WALL, .ch = 'w', .raw_only = false },
        .{ .flag = LOG_SRVOUT, .ch = 'v', .raw_only = true },
        .{ .flag = LOG_BOTNETIN, .ch = 't', .raw_only = true },
        .{ .flag = LOG_BOTNETOUT, .ch = 'u', .raw_only = true },
        .{ .flag = LOG_BOTSHRIN, .ch = 'h', .raw_only = true },
        .{ .flag = LOG_BOTSHROUT, .ch = 'g', .raw_only = true },
        .{ .flag = LOG_LEV1, .ch = '1', .raw_only = false },
        .{ .flag = LOG_LEV2, .ch = '2', .raw_only = false },
        .{ .flag = LOG_LEV3, .ch = '3', .raw_only = false },
        .{ .flag = LOG_LEV4, .ch = '4', .raw_only = false },
        .{ .flag = LOG_LEV5, .ch = '5', .raw_only = false },
        .{ .flag = LOG_LEV6, .ch = '6', .raw_only = false },
        .{ .flag = LOG_LEV7, .ch = '7', .raw_only = false },
        .{ .flag = LOG_LEV8, .ch = '8', .raw_only = false },
    };
    for (entries) |e| {
        if ((mask & e.flag) != 0 and (!e.raw_only or raw_log) and pos < buf.len) {
            buf[pos] = e.ch;
            pos += 1;
        }
    }
    if (pos == 0 and buf.len > 0) {
        buf[0] = '-';
        return buf[0..1];
    }
    return buf[0..pos];
}

pub fn maskName(allocator: std.mem.Allocator, mask: u32, raw_log: bool) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    const entries = [_]struct { flag: u32, name: []const u8, raw_only: bool }{
        .{ .flag = LOG_MSGS, .name = "msgs, ", .raw_only = false },
        .{ .flag = LOG_PUBLIC, .name = "public, ", .raw_only = false },
        .{ .flag = LOG_JOIN, .name = "joins, ", .raw_only = false },
        .{ .flag = LOG_MODES, .name = "kicks/modes, ", .raw_only = false },
        .{ .flag = LOG_CMDS, .name = "cmds, ", .raw_only = false },
        .{ .flag = LOG_MISC, .name = "misc, ", .raw_only = false },
        .{ .flag = LOG_BOTS, .name = "bots, ", .raw_only = false },
        .{ .flag = LOG_BOTMSG, .name = "linked bot msgs, ", .raw_only = false },
        .{ .flag = LOG_RAW, .name = "raw, ", .raw_only = true },
        .{ .flag = LOG_FILES, .name = "files, ", .raw_only = false },
        .{ .flag = LOG_SERV, .name = "server input, ", .raw_only = false },
        .{ .flag = LOG_DEBUG, .name = "debug, ", .raw_only = false },
        .{ .flag = LOG_WALL, .name = "wallops, ", .raw_only = false },
        .{ .flag = LOG_SRVOUT, .name = "server output, ", .raw_only = true },
        .{ .flag = LOG_BOTNETIN, .name = "botnet incoming, ", .raw_only = true },
        .{ .flag = LOG_BOTNETOUT, .name = "botnet outgoing, ", .raw_only = true },
        .{ .flag = LOG_BOTSHRIN, .name = "incoming share traffic, ", .raw_only = true },
        .{ .flag = LOG_BOTSHROUT, .name = "outgoing share traffic, ", .raw_only = true },
        .{ .flag = LOG_LEV1, .name = "level 1, ", .raw_only = false },
        .{ .flag = LOG_LEV2, .name = "level 2, ", .raw_only = false },
        .{ .flag = LOG_LEV3, .name = "level 3, ", .raw_only = false },
        .{ .flag = LOG_LEV4, .name = "level 4, ", .raw_only = false },
        .{ .flag = LOG_LEV5, .name = "level 5, ", .raw_only = false },
        .{ .flag = LOG_LEV6, .name = "level 6, ", .raw_only = false },
        .{ .flag = LOG_LEV7, .name = "level 7, ", .raw_only = false },
        .{ .flag = LOG_LEV8, .name = "level 8, ", .raw_only = false },
    };
    for (entries) |e| {
        if ((mask & e.flag) != 0 and (!e.raw_only or raw_log)) {
            try out.appendSlice(allocator, e.name);
        }
    }
    if (out.items.len >= 2) {
        out.shrinkRetainingCapacity(out.items.len - 2);
    } else {
        try out.appendSlice(allocator, "none");
    }
    return out.toOwnedSlice(allocator);
}

// ---------------------------------------------------------------------------
// Tests (mirrors tests/test_flags.c)
// ---------------------------------------------------------------------------

test "flag constants match C definitions" {
    try std.testing.expectEqual(@as(u32, 0x00000001), USER_AUTOOP);
    try std.testing.expectEqual(@as(u32, 0x00000002), USER_BOT);
    try std.testing.expectEqual(@as(u32, 0x00001000), USER_MASTER);
    try std.testing.expectEqual(@as(u32, 0x00002000), USER_OWNER);
    try std.testing.expectEqual(@as(u32, 0x00004000), USER_OP);
    try std.testing.expectEqual(@as(u32, 0x00000001), BOT_ALT);
    try std.testing.expectEqual(@as(u32, 0x00000002), BOT_SHBAN);
    try std.testing.expectEqual(@as(u32, 0x00000080), BOT_HUB);
    try std.testing.expectEqual(@as(u32, 0x00000800), BOT_LEAF);
    try std.testing.expectEqual(@as(u32, 0x00040000), BOT_AGGRESSIVE);
}

test "sanityCheck conflicts and implied flags" {
    try std.testing.expectEqual(@as(u32, 0), sanityCheck(0));
    try std.testing.expectEqual(USER_FRIEND, sanityCheck(USER_FRIEND));

    const bot_master = sanityCheck(USER_BOT | USER_MASTER | USER_OWNER | USER_PARTY | USER_COMMON);
    try std.testing.expectEqual(USER_BOT, bot_master & (USER_BOT | USER_MASTER | USER_OWNER | USER_PARTY | USER_COMMON));

    try std.testing.expectEqual(@as(u32, 0), sanityCheck(USER_OP | USER_DEOP));
    try std.testing.expectEqual(@as(u32, 0), sanityCheck(USER_HALFOP | USER_DEHALFOP));
    try std.testing.expectEqual(@as(u32, 0), sanityCheck(USER_AUTOOP | USER_DEOP));
    try std.testing.expectEqual(@as(u32, 0), sanityCheck(USER_AUTOHALFOP | USER_DEHALFOP));
    try std.testing.expectEqual(@as(u32, 0), sanityCheck(USER_VOICE | USER_QUIET));
    try std.testing.expectEqual(@as(u32, 0), sanityCheck(USER_GVOICE | USER_QUIET));

    const owner_res = sanityCheck(USER_OWNER);
    try std.testing.expect((owner_res & USER_MASTER) != 0);
    try std.testing.expect((owner_res & USER_BOTMAST) != 0);
    try std.testing.expect((owner_res & USER_OP) != 0);
    try std.testing.expect((owner_res & USER_JANITOR) != 0);
    try std.testing.expect((owner_res & USER_PARTY) != 0);
    try std.testing.expect((owner_res & USER_XFER) != 0);
    try std.testing.expect((owner_res & USER_HALFOP) != 0);
}

test "userSanityCheck, chanSanityCheck, and botSanityCheck" {
    var atr: u32 = USER_OP;
    const msg = userSanityCheck(&atr, USER_DEOP, 0);
    try std.testing.expectEqual(@as(u32, 0), atr & USER_OP);
    try std.testing.expect((atr & USER_DEOP) != 0);
    try std.testing.expect((msg & UC_SANE_DEOPOWNSOP) != 0);

    var catr: u32 = 0;
    const cmsg = chanSanityCheck(&catr, BOT_AGGRESSIVE, 0, 0);
    try std.testing.expectEqual(@as(u32, 0), catr & BOT_AGGRESSIVE);
    try std.testing.expect((cmsg & UC_SANE_NOBOTOWNSAGGR) != 0);

    var batr: u32 = BOT_HUB;
    const bmsg = botSanityCheck(&batr, BOT_ALT, 0);
    try std.testing.expect((batr & BOT_ALT) != 0);
    try std.testing.expectEqual(@as(u32, 0), batr & BOT_HUB);
    try std.testing.expect((bmsg & BOT_SANE_ALTOWNSHUB) != 0);
}

test "breakDownFlags and buildFlags roundtrip" {
    var plus = FlagRecord{ .match = FR_GLOBAL | FR_CHAN };
    var minus = FlagRecord{};
    breakDownFlags("+m|+o-d", &plus, &minus);
    try std.testing.expect((plus.global & USER_MASTER) != 0);
    try std.testing.expect((plus.chan & USER_OP) != 0);
    try std.testing.expect((minus.chan & USER_DEOP) != 0);

    var buf: [128]u8 = undefined;
    try std.testing.expectEqualStrings("+m|+o-d", buildFlags(&buf, &plus, &minus));

    var and_fr = FlagRecord{ .match = FR_GLOBAL | FR_CHAN };
    breakDownFlags("+o&+m", &and_fr, null);
    try std.testing.expect((and_fr.match & FR_AND) != 0);
    try std.testing.expect((and_fr.global & USER_OP) != 0);
    try std.testing.expect((and_fr.chan & USER_MASTER) != 0);

    var bot_fr = FlagRecord{ .match = FR_BOT };
    breakDownFlags("+hs0", &bot_fr, null);
    try std.testing.expect((bot_fr.bot & BOT_HUB) != 0);
    try std.testing.expect((bot_fr.bot & BOT_AGGRESSIVE) != 0);
    try std.testing.expect((bot_fr.bot & BOT_FLAG0) != 0);
    try std.testing.expectEqualStrings("hs0", buildFlags(&buf, &bot_fr, null));
}

test "flagrecEq and flagrecOk" {
    const req_or = FlagRecord{ .match = FR_GLOBAL | FR_CHAN | FR_OR, .global = USER_OP, .chan = USER_MASTER };
    const have_chan = FlagRecord{ .match = FR_GLOBAL | FR_CHAN | FR_OR, .chan = USER_MASTER };
    try std.testing.expect(flagrecEq(&req_or, &have_chan));

    const req_and = FlagRecord{ .match = FR_GLOBAL | FR_AND, .global = USER_OP | USER_PARTY };
    const have_op = FlagRecord{ .match = FR_GLOBAL | FR_AND, .global = USER_OP };
    try std.testing.expect(!flagrecEq(&req_and, &have_op));
    try std.testing.expect(flagrecOk(&req_and, &have_op, .{ .require_p = false }));
    try std.testing.expect(!flagrecOk(&req_and, &have_op, .{ .require_p = true }));

    const req_none = FlagRecord{ .match = FR_GLOBAL | FR_OR };
    const have_deop = FlagRecord{ .match = FR_GLOBAL | FR_OR, .global = USER_DEOP };
    try std.testing.expect(!flagrecOk(&req_none, &have_deop, .{ .allow_dk_cmds = false }));
    try std.testing.expect(flagrecOk(&req_none, &have_deop, .{ .allow_dk_cmds = true }));
}

test "logModes, maskType, and maskName" {
    const m = logModes("mpjko", false);
    try std.testing.expectEqual(LOG_MSGS | LOG_PUBLIC | LOG_JOIN | LOG_MODES | LOG_MISC, m);
    try std.testing.expectEqual(@as(u32, 0), logModes("rv", false));
    try std.testing.expectEqual(LOG_RAW | LOG_SRVOUT, logModes("rv", true));

    var tbuf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("mpjko", maskType(&tbuf, m, false));
    const name = try maskName(std.testing.allocator, LOG_MSGS | LOG_MISC, false);
    defer std.testing.allocator.free(name);
    try std.testing.expectEqualStrings("msgs, misc", name);
}
