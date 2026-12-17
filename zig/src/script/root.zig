// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Phase 5 Scripting Exports: BindRegistry, unified BotState (`egg_api`),
//! pure-Zig Tcl 8.6 interpreter + Eggdrop Tcl API, embedded CPython 3.14 +
//! `eggdrop.tcl` / `tclpython` cross-bridge.

pub const binds = @import("binds.zig");
pub const egg_api = @import("egg_api.zig");
pub const tcl = @import("tcl.zig");
pub const tcl_egg = @import("tcl_egg.zig");
pub const python = @import("python.zig");

test {
    _ = binds;
    _ = egg_api;
    _ = tcl;
    _ = tcl_egg;
    _ = python;
}
