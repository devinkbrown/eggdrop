# tcl8_compat.tcl
#   Optional global Tcl 8.x compatibility helper for Zigdrop.
#
#   Zigdrop's pure-Zig Tcl engine targets Tcl 9.1 ("9.1.0") by default with
#   `[tcl] compat_mode = "auto"`, which automatically activates scoped Tcl 8.x
#   compatibility when a script runs `package require Tcl 8.x` or is listed in
#   `[tcl] legacy_scripts = [...]`.
#
#   Source this script (or set `[tcl] compat_mode = "tcl8"`) only if you want
#   global Tcl 8.6 emulation across the entire interpreter (`$tcl_version == 8.6`,
#   leading-zero octal literals `010 == 8`, tilde expansion, permissive I/O).

if {[llength [info commands ::tcl::compat]] > 0} {
  tcl::compat mode tcl8
}
