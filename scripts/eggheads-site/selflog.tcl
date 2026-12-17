# Selflog.tcl
# Log eggdrops public messages to channels to file (assume the server never denies a message)
# 2010,2011 (c) Thomas "thommey" Sader
#
# Changelog
# 2011/04/10 - fixed a variable name bug, thanks milki
#
# ----------------------------------------------------------------------------
# "THE BEER-WARE LICENSE" (Revision 42):
# <thommey@gmail.com> wrote this file. As long as you retain this notice you
# can do whatever you want with this stuff. If we meet some day, and you think
# this stuff is worth it, you can buy me a beer in return. Thomas Sader
# ----------------------------------------------------------------------------
#

# No settings.
# If you touch anything below these lines without having a clue what
# you're doing and then ask me for help claiming my script is broken,
# I'll tickle you to death.

if {![catch {package require eggdrop 1.6.20}]} {
# 1.6.20 or higher has bind out
  bind out - "% sent" logmsgtrace
  proc logmsgtrace {queue text status} {
    logmsg $text
  }
} else {
# 1.6.19 and lower need traces and can only catch script output
  if {![info exists ::selflog]} {
    set ::selflog 1
    trace add execution putserv leave logmsgtrace
    trace add execution puthelp leave logmsgtrace
    trace add execution putquick leave logmsgtrace
  }
  proc logmsgtrace {cmd rescode resstr op} {
    if {$rescode} { return }
    set text [lindex $cmd 1]
    logmsg $text
  }
}
proc logmsg {text} {
  foreach {key chan} [split $text] break
  set text [join [lrange [split $text] 2 end]]
  if {![string equal -nocase $key "PRIVMSG"] || ![validchan $chan] || ![botonchan $chan]} {
    return
  }
  if {[string index $text 0] == ":"} {
    set text [string range $text 1 end]
  } else {
    set text [lindex [split $text] end]
  }
  putloglev p $chan "<$::botnick> $text"
  return 0
}
