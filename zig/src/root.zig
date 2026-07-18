//! Root of the eggdrop-zig primitives module. Re-exports each Zig-native
//! primitive as it's ported (see MIGRATION.md step 1). `zig build test`
//! discovers tests transitively through these imports.

pub const strbuf = @import("strbuf.zig");
pub const event_arena = @import("event_arena.zig");
pub const crypto = @import("crypto/root.zig");

test {
    @import("std").testing.refAllDecls(@This());
}
