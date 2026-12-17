//! Root of the eggdrop-zig / Zigdrop modules. Re-exports primitives, core
//! algorithms, modern reactor/networking, ArmorTLS, and protocol helpers.

pub const strbuf = @import("strbuf.zig");
pub const event_arena = @import("event_arena.zig");
pub const core = @import("core/root.zig");
pub const net = @import("net/root.zig");
pub const store = @import("store/root.zig");
pub const config = @import("config/root.zig");
pub const script = @import("script/root.zig");
pub const irc = @import("irc/root.zig");
pub const dcc = @import("dcc/root.zig");
pub const botnet = @import("botnet/root.zig");
pub const webui = @import("webui/root.zig");
pub const mod = @import("mod/root.zig");
pub const runtime = @import("runtime.zig");
pub const crypto = @import("crypto/root.zig");
pub const proto = @import("proto/root.zig");
pub const platform = @import("substrate/platform.zig");

test {
    _ = strbuf;
    _ = event_arena;
    _ = core;
    _ = net;
    _ = store;
    _ = config;
    _ = script;
    _ = irc;
    _ = dcc;
    _ = botnet;
    _ = webui;
    _ = mod;
    _ = runtime;
}
