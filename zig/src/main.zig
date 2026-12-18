// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! `zigdrop` Executable Entry Point & CLI
//! Supports all Eggdrop CLI modes (`-n`, `-c`, `-t`, `-m`, `-v`, `-h`, `-w` / `--web-setup`)
//! plus modern `--convert-conf <in.conf> [out.toml]` and `--check-config <path>`.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const zigdrop = @import("root.zig");

var signal_shutdown = std.atomic.Value(bool).init(false);
var signal_rehash = std.atomic.Value(bool).init(false);

fn onTermSignal(_: std.posix.SIG) callconv(.c) void {
    signal_shutdown.store(true, .release);
}

fn onHupSignal(_: std.posix.SIG) callconv(.c) void {
    signal_rehash.store(true, .release);
}

fn installSignals() void {
    if (comptime builtin.os.tag == .windows) return;
    const mask = std.posix.sigemptyset();
    std.posix.sigaction(std.posix.SIG.INT, &.{
        .handler = .{ .handler = onTermSignal },
        .mask = mask,
        .flags = 0,
    }, null);
    std.posix.sigaction(std.posix.SIG.TERM, &.{
        .handler = .{ .handler = onTermSignal },
        .mask = mask,
        .flags = 0,
    }, null);
    std.posix.sigaction(std.posix.SIG.HUP, &.{
        .handler = .{ .handler = onHupSignal },
        .mask = mask,
        .flags = 0,
    }, null);
    std.posix.sigaction(std.posix.SIG.PIPE, &.{
        .handler = .{ .handler = std.posix.SIG.IGN },
        .mask = mask,
        .flags = 0,
    }, null);
}

fn writeFd(fd: std.posix.fd_t, msg: []const u8) void {
    var off: usize = 0;
    while (off < msg.len) {
        const rc = std.posix.system.write(fd, msg[off..].ptr, msg.len - off);
        switch (std.posix.errno(rc)) {
            .SUCCESS => {
                const n: usize = @intCast(rc);
                if (n == 0) return;
                off += n;
            },
            .INTR => continue,
            else => return,
        }
    }
}

fn printOut(comptime fmt: []const u8, args: anytype) void {
    var buf: [4096]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
    writeFd(std.posix.STDOUT_FILENO, s);
}

fn printErr(comptime fmt: []const u8, args: anytype) void {
    var buf: [4096]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
    writeFd(std.posix.STDERR_FILENO, s);
}

fn printUsage() void {
    printOut(
        \\Zigdrop 1.10.1 (Pure-Zig Eggdrop Rewrite w/ ArmorTLS 1.2/1.3 & Tcl/Python Parity)
        \\
        \\Usage: zigdrop [options] [config-file]
        \\
        \\Options:
        \\  -h, --help                     Show this help message and exit
        \\  -v, --version                  Show version and compiled feature flags
        \\  -n                             Don't background (stay in foreground)
        \\  -c                             Display channel statistics every 10s
        \\  -t                             Use terminal instead of backgrounding
        \\  -m                             Create userfile on first startup
        \\  -w, --web-setup [port] [out]   Launch HTTP setup wizard (default 8080, eggdrop.toml)
        \\  --convert-conf <in> [out]      Convert legacy Eggdrop .conf to modern .toml
        \\  --check-config <path>          Validate .toml or .conf config and print summary
        \\
    , .{});
}

fn printVersion() void {
    printOut(
        "Zigdrop 1.10.1 (Eggdrop 1.10.1 Zig rewrite, ArmorTLS 1.2/1.3, Pure-Zig Tcl 9.1 + Tcl 8.x compat, CPython 3.14={s}, C-ABI Module Compat={s})\n",
        .{
            if (build_options.enable_python) "yes" else "no",
            if (builtin.link_libc) "yes" else "no",
        },
    );
}

fn runConvertConf(allocator: std.mem.Allocator, in_path: []const u8, out_path_opt: ?[]const u8) u8 {
    const raw = zigdrop.store.backend.readFileAlloc(allocator, in_path, 16 * 1024 * 1024) catch |err| {
        printErr("error reading '{s}': {s}\n", .{ in_path, @errorName(err) });
        return 1;
    };
    defer allocator.free(raw);

    var res = zigdrop.config.conf2toml.convert(allocator, raw, .{}) catch |err| {
        printErr("error converting '{s}': {s}\n", .{ in_path, @errorName(err) });
        return 1;
    };
    defer res.deinit();

    if (out_path_opt) |outp| {
        zigdrop.store.backend.atomicWriteFile(allocator, outp, res.toml, 0o644) catch |err| {
            printErr("error writing '{s}': {s}\n", .{ outp, @errorName(err) });
            return 1;
        };
        printOut("Converted '{s}' -> '{s}' ({d} bytes)\n", .{ in_path, outp, res.toml.len });
    } else {
        writeFd(std.posix.STDOUT_FILENO, res.toml);
    }
    return 0;
}

fn runCheckConfig(allocator: std.mem.Allocator, path: []const u8) u8 {
    var cfg = zigdrop.config.config.loadFile(allocator, path) catch |err| {
        printErr("config error in '{s}': {s}\n", .{ path, @errorName(err) });
        return 1;
    };
    defer cfg.deinit();

    cfg.validate() catch |err| {
        printErr("validation failed for '{s}': {s}\n", .{ path, @errorName(err) });
        return 1;
    };

    printOut(
        "OK: {s}\n  nick={s} username={s} servers={d} modules={d} channels={d} backend={s} tcl_compat={s}\n",
        .{
            path,
            cfg.bot.nick,
            cfg.bot.username,
            cfg.servers.items.len,
            cfg.modules.items.len,
            cfg.channels_list.items.len,
            @tagName(cfg.paths.store_backend),
            cfg.tcl.compat_mode,
        },
    );
    return 0;
}

fn runWebSetup(allocator: std.mem.Allocator, port: u16, out_path: []const u8) u8 {
    var listener = zigdrop.net.socket.ListenerSocket.bindAndListen(
        zigdrop.core.cidr.IpAddr.parse("127.0.0.1").?,
        port,
        8,
    ) catch |err| {
        printErr("failed to bind setup listener on port {d}: {s}\n", .{ port, @errorName(err) });
        return 1;
    };
    defer listener.deinit();

    printOut("Zigdrop web setup listening on http://127.0.0.1:{d}/ (output: {s})\n", .{ listener.port, out_path });
    installSignals();

    var rbuf: [16384]u8 = undefined;
    while (!signal_shutdown.load(.acquire)) {
        if (listener.accept() catch null) |acc| {
            defer zigdrop.net.socket.closeFd(acc.fd);
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(allocator);
            for (0..40) |_| {
                if (zigdrop.net.socket.readNonBlocking(acc.fd, &rbuf) catch null) |n| {
                    if (n == 0) break;
                    req.appendSlice(allocator, rbuf[0..n]) catch break;
                    if (std.mem.indexOf(u8, req.items, "\r\n\r\n") != null) break;
                } else zigdrop.net.socket.sleepMs(2);
            }
            if (zigdrop.webui.websetup.handleSetupHttpRequest(allocator, req.items) catch null) |res| {
                defer allocator.free(res.response);
                defer if (res.toml_out) |t| allocator.free(t);
                writeFd(acc.fd, res.response);
                if (res.toml_out) |toml| {
                    zigdrop.store.backend.atomicWriteFile(allocator, out_path, toml, 0o600) catch return 1;
                    printOut("Wrote configuration to {s}\n", .{out_path});
                    return 0;
                }
            }
        }
        zigdrop.net.socket.sleepMs(10);
    }
    return 0;
}

pub fn main(init: std.process.Init.Minimal) u8 {
    var gpa_state = std.heap.DebugAllocator(.{}){};
    defer _ = gpa_state.deinit();
    const allocator = gpa_state.allocator();

    var args_list: std.ArrayList([]const u8) = .empty;
    defer args_list.deinit(allocator);
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    while (it.next()) |arg| {
        args_list.append(allocator, arg) catch return 1;
    }

    var opts = zigdrop.runtime.RuntimeOptions{ .foreground = false };
    var cfg_path_opt: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args_list.items.len) : (i += 1) {
        const a = args_list.items[i];
        if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            printUsage();
            return 0;
        } else if (std.mem.eql(u8, a, "-v") or std.mem.eql(u8, a, "--version")) {
            printVersion();
            return 0;
        } else if (std.mem.eql(u8, a, "-n")) {
            opts.foreground = true;
        } else if (std.mem.eql(u8, a, "-c")) {
            opts.foreground = true;
            opts.show_chan_stats = true;
        } else if (std.mem.eql(u8, a, "-t")) {
            opts.foreground = true;
            opts.terminal_mode = true;
        } else if (std.mem.eql(u8, a, "-m")) {
            opts.create_userfile = true;
        } else if (std.mem.eql(u8, a, "--convert-conf")) {
            if (i + 1 >= args_list.items.len) {
                printErr("usage: --convert-conf <in.conf> [out.toml]\n", .{});
                return 2;
            }
            const inp = args_list.items[i + 1];
            const outp: ?[]const u8 = if (i + 2 < args_list.items.len) args_list.items[i + 2] else null;
            return runConvertConf(allocator, inp, outp);
        } else if (std.mem.eql(u8, a, "--check-config")) {
            if (i + 1 >= args_list.items.len) {
                printErr("usage: --check-config <path>\n", .{});
                return 2;
            }
            return runCheckConfig(allocator, args_list.items[i + 1]);
        } else if (std.mem.eql(u8, a, "-w") or std.mem.eql(u8, a, "--web-setup")) {
            var wport: u16 = 8080;
            var wout: []const u8 = "eggdrop.toml";
            if (i + 1 < args_list.items.len) {
                wport = std.fmt.parseUnsigned(u16, args_list.items[i + 1], 10) catch 8080;
            }
            if (i + 2 < args_list.items.len) {
                wout = args_list.items[i + 2];
            }
            return runWebSetup(allocator, wport, wout);
        } else if (!std.mem.startsWith(u8, a, "-")) {
            cfg_path_opt = a;
        } else {
            printErr("unknown option: {s}\n", .{a});
            return 2;
        }
    }

    const cfg_path = cfg_path_opt orelse "eggdrop.toml";
    opts.config_path = cfg_path;
    var cfg = zigdrop.config.config.loadFile(allocator, cfg_path) catch |err| {
        printErr("failed to load '{s}': {s}\n", .{ cfg_path, @errorName(err) });
        return 1;
    };
    cfg.validate() catch |err| {
        cfg.deinit();
        printErr("invalid configuration in '{s}': {s}\n", .{ cfg_path, @errorName(err) });
        return 1;
    };

    if (!opts.foreground and builtin.os.tag != .windows) {
        const pid = std.c.fork();
        if (pid < 0) {
            cfg.deinit();
            printErr("failed to fork background daemon\n", .{});
            return 1;
        }
        if (pid > 0) {
            printOut("Launched into the background  (pid: {d})\n", .{pid});
            cfg.deinit();
            return 0;
        }
        _ = std.c.setsid();
        const null_fd = std.posix.openat(std.posix.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0) catch -1;
        if (null_fd >= 0) {
            _ = std.c.dup2(null_fd, std.posix.STDIN_FILENO);
            _ = std.c.dup2(null_fd, std.posix.STDOUT_FILENO);
            _ = std.c.dup2(null_fd, std.posix.STDERR_FILENO);
            if (null_fd > 2) _ = std.posix.system.close(null_fd);
        }
    }

    installSignals();

    const rt = zigdrop.runtime.ZigdropRuntime.init(allocator, cfg, opts) catch |err| {
        cfg.deinit();
        printErr("failed to initialize Zigdrop runtime: {s}\n", .{@errorName(err) });
        return 1;
    };
    defer rt.deinit();

    // Write PID file if configured.
    if (rt.cfg.bot.pidfile.len > 0) {
        var pid_buf: [32]u8 = undefined;
        const pid_s = std.fmt.bufPrint(&pid_buf, "{d}\n", .{zigdrop.platform.currentPid()}) catch "";
        zigdrop.store.backend.atomicWriteFile(allocator, rt.cfg.bot.pidfile, pid_s, 0o644) catch {};
    }
    defer if (rt.cfg.bot.pidfile.len > 0) zigdrop.store.backend.deleteFileIfExists(allocator, rt.cfg.bot.pidfile);

    if (opts.foreground) {
        printOut("Zigdrop 1.10.1 started ({s}, reactor={s}, workers={d}).\n", .{
            rt.bot.botnick,
            rt.reactor.backendName(),
            rt.worker_pool.workerCount(),
        });
    }

    var term_sess: ?*zigdrop.dcc.dcc.DccEntry = null;
    var stdin_lb = zigdrop.net.socket.LineBuffer.init(allocator, 4096);
    defer stdin_lb.deinit();
    if (opts.terminal_mode) {
        const owner_name = if (rt.cfg.bot.owner.len > 0) rt.cfg.bot.owner else "Terminal";
        term_sess = rt.dcc_mgr.addVirtualSession(owner_name, "console", 0) catch null;
        if (builtin.os.tag != .windows) {
            const fl = std.c.fcntl(std.posix.STDIN_FILENO, std.posix.F.GETFL, @as(c_int, 0));
            if (fl >= 0) {
                const o_nb: c_int = @bitCast(std.posix.O{ .NONBLOCK = true });
                _ = std.c.fcntl(std.posix.STDIN_FILENO, std.posix.F.SETFL, fl | o_nb);
            }
        }
        printOut("Terminal partyline mode active (-t). Type .quit to exit.\n", .{});
    }

    var last_stats_s: i64 = @divTrunc(zigdrop.platform.realtimeMillis(), 1000);
    var stdin_buf: [1024]u8 = undefined;
    while (!signal_shutdown.load(.acquire) and rt.bot.die_reason == null) {
        if (signal_rehash.swap(false, .acq_rel)) {
            rt.bot.rehash_requested = true;
        }
        const now_ms = zigdrop.platform.realtimeMillis();
        const now_s = @divTrunc(now_ms, 1000);

        if (opts.terminal_mode) {
            if (term_sess) |ts| {
                while (zigdrop.net.socket.readNonBlocking(std.posix.STDIN_FILENO, &stdin_buf) catch null) |n| {
                    if (n == 0) break;
                    stdin_lb.push(stdin_buf[0..n]) catch break;
                }
                while (stdin_lb.nextLine() catch null) |tline| {
                    defer allocator.free(tline);
                    rt.dcc_mgr.handleInputLine(ts, tline, &rt.reactor) catch {};
                    if (rt.dcc_mgr.findByIdx(ts.idx) == null) {
                        term_sess = null;
                        signal_shutdown.store(true, .release);
                        break;
                    }
                }
                if (term_sess != null and ts.out_capture.items.len > 0) {
                    writeFd(std.posix.STDOUT_FILENO, ts.out_capture.items);
                    ts.out_capture.clearRetainingCapacity();
                }
            }
        }

        if (opts.show_chan_stats and (now_s - last_stats_s) >= 10) {
            last_stats_s = now_s;
            for (rt.chans.channels.items) |ch| {
                const live_n: usize = if (rt.irc_client.findChannel(ch.dname)) |lc| lc.members.items.len else 0;
                printOut("[chan-stats] {s}: members={d} modes={s}\n", .{ ch.dname, live_n, ch.chanmode });
            }
        }

        rt.tickWithTimeout(now_ms, 25) catch {};
    }

    return 0;
}
