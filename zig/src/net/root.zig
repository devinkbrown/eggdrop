// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Root of Eggdrop's modern Zig networking, reactor, ArmorTLS stream, and async DNS layer.

pub const reactor = @import("reactor.zig");
pub const socket = @import("socket.zig");
pub const tls_stream = @import("tls_stream.zig");
pub const dns = @import("dns.zig");

test {
    _ = reactor;
    _ = socket;
    _ = tls_stream;
    _ = dns;
    @import("std").testing.refAllDecls(@This());
}
