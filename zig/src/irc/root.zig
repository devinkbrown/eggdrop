// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Eggdrop Phase 6 IRC / IRCv3 / IRCX / SASL / Twitch Engine (`zig/src/irc/`).

pub const parser = @import("parser.zig");
pub const sasl = @import("sasl.zig");
pub const queue = @import("queue.zig");
pub const client = @import("client.zig");

test {
    _ = parser;
    _ = sasl;
    _ = queue;
    _ = client;
}
