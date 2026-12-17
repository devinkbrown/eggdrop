// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Phase 4 Configuration exports: TOML & legacy `.conf` loader + `.conf` -> `.toml` converter.

pub const conf2toml = @import("conf2toml.zig");
pub const config = @import("config.zig");

test {
    _ = conf2toml;
    _ = config;
}
