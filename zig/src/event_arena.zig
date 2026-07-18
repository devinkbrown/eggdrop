//! Zig-native replacement for libop's op_arena_t (see libop/include/op_arena.h).
//! Not a transliteration: Zig's std.heap.ArenaAllocator already provides the
//! bump-allocate / reset-in-O(1) / fall-through-to-heap-on-overflow behavior
//! op_arena.h hand-rolls in C, so this is a thin wrapper that adds eggdrop's
//! per-tick usage pattern: reset() at the start of each event loop iteration,
//! and a process-wide event arena singleton mirroring op_event_arena().

const std = @import("std");

pub const EventArena = struct {
    arena: std.heap.ArenaAllocator,

    pub fn init(backing_allocator: std.mem.Allocator) EventArena {
        return .{ .arena = std.heap.ArenaAllocator.init(backing_allocator) };
    }

    pub fn deinit(self: *EventArena) void {
        self.arena.deinit();
    }

    pub fn allocator(self: *EventArena) std.mem.Allocator {
        return self.arena.allocator();
    }

    /// Call at the start of each event-loop tick. Frees every allocation
    /// made during the previous tick in O(1) but keeps the backing capacity,
    /// matching op_arena_reset()'s "no malloc on the common path" intent.
    pub fn reset(self: *EventArena) void {
        _ = self.arena.reset(.retain_capacity);
    }
};

var global_event_arena: ?EventArena = null;

/// Zig equivalent of op_event_arena(): the process-global per-tick arena,
/// reset once per event loop iteration by the reactor core (not yet ported —
/// see MIGRATION.md step 2). Must be initialized once via initEventArena()
/// before first use.
pub fn eventArena() *EventArena {
    return &(global_event_arena orelse @panic("eventArena() used before initEventArena()"));
}

pub fn initEventArena(backing_allocator: std.mem.Allocator) void {
    global_event_arena = EventArena.init(backing_allocator);
}

pub fn deinitEventArena() void {
    if (global_event_arena) |*a| a.deinit();
    global_event_arena = null;
}

test "reset frees allocations but keeps arena usable" {
    var ea = EventArena.init(std.testing.allocator);
    defer ea.deinit();

    const a = ea.allocator();
    const first = try a.alloc(u8, 128);
    @memset(first, 0xAA);

    ea.reset();

    const second = try a.alloc(u8, 256);
    @memset(second, 0xBB);
    try std.testing.expectEqual(@as(usize, 256), second.len);
}

test "global event arena singleton lifecycle" {
    initEventArena(std.testing.allocator);
    defer deinitEventArena();

    const a = eventArena().allocator();
    const buf = try a.alloc(u32, 4);
    try std.testing.expectEqual(@as(usize, 4), buf.len);

    eventArena().reset();
}
