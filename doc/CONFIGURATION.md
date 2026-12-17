# Configuration Reference

Zigdrop supports **TOML** (primary) and **legacy `.conf` (Tcl)** formats out of the box, auto-detected by extension and file contents.

- Starter template: [`eggdrop-basic.toml`](../eggdrop-basic.toml)
- Complete reference: [`eggdrop.toml`](../eggdrop.toml)
- Performance bench preset: [`eggdrop-libera-perf.toml`](../eggdrop-libera-perf.toml)
- Legacy Tcl equivalents: [`eggdrop-basic.conf`](../eggdrop-basic.conf), [`eggdrop.conf`](../eggdrop.conf)

## CLI Tools

```sh
./zig/zig-out/bin/zigdrop --check-config mybot.toml
./zig/zig-out/bin/zigdrop --convert-conf oldbot.conf mybot.toml
./zig/zig-out/bin/zigdrop -w 8080 mybot.toml
```

## TOML Schema (`zig/src/config/config.zig`)

### `[modules]`
- `load = ["pbkdf2", "blowfish", "channels", "server", "ctcp", "irc", "notes", "console", "webui"]`
- Built-in Zig modules load directly by bare name; custom `.so` C modules load either by `"name.so"` or full/relative path (`mod_path` fallback checks `<mod_path>/<name>.so`, `<mod_path>/lib<name>.so`, `zig-out/modules/<name>.so`, and `modules/<name>.so`).

### `[bot]`
`nick`, `altnick`, `realname`, `username`, `admin`, `network`, `owner`, `botnet_nick`, `pidfile`, `timezone`, `offset`, `default_flags`, `whois_fields`, `notify_newusers`.

### `[servers]`
- `list = ["irc.example.net:6667", "ssl.example.net:+6697", "ssl.example.net:+6697:serverpass"]`
- A `+` prefix on the port enables ArmorTLS.

### `[channels]` and `[[chanset]]`
- `[channels]` `list = ["#channel"]`
- Per-channel blocks:
  ```toml
  [[chanset]]
  channel = "#channel"
  options = "+bitch chanmode +nt idle-kick 15"
  # Optional IRCX settings:
  # ircx_ownerkey = "secret"
  # ircx_create = true
  # ircx_modes = "+nt"
  ```

### `[paths]`
- `store_backend`: `"wal_kv"` (crash-safe CRC32 WAL KV store; also accepts `"lmdb"` alias) or `"flat_file"` / `"flat"` (`#4v:` text userfile + chanfile).
- `wal_path`: WAL file path (default `zigdrop.wal`).
- `userfile`, `chanfile`, `notefile`, `help_path`, `text_path`, `motd`, `telnet_banner`, `mod_path`, `userfile_perm`.

### `[logging]`
`entries` (list of `"flags channel file"` triples), `max_logs`, `max_logsize`, `raw_log`, `log_time`, `timestamp_format`, `keep_all_logs`, `logfile_suffix`, `switch_logfiles_at`, `quiet_save`, `log_forever`.

### `[network]` and `[ssl]`
- `[network]`: `vhost4`, `vhost6`, `nat_ip`, `prefer_ipv6`, `default_port`, `connect_timeout`, `resolve_timeout`, `reserved_portrange`, `listen` (e.g. `["3333 all", "+3343 all"]`), plus DoT (`dns_dot_server`, `dns_dot_port`, `dns_dot_servername`).
- `[ssl]`: `ssl_certificate`, `ssl_privatekey`, `ssl_capath`, `ssl_cafile`, `ssl_ciphers`, `ssl_dhparam`, `ssl_protocols` (`"TLSv1.2 TLSv1.3"`, `"TLSv1.3"`, or `"TLSv1.2"`), `ssl_verify_depth`, `ssl_cert_auth`, `ssl_verify_server`, `ssl_verify_dcc`, `ssl_verify_bots`, `ssl_verify_clients`.

### `[security]` and `[behaviour]`
- `[security]`: `must_be_owner`, `stealth`, `stealth_telnets`, `stealth_prompt`, `require_p`, `open_telnets`, `protect_telnet`, `dcc_sanitycheck`, `dcc_flood_thr`, `telnet_flood`, `paranoid_telnet_flood`, `password_timeout`, `cidr_support`, `show_uname`.
- `[behaviour]`: `max_socks`, `allow_dk_cmds`, `dupwait_timeout`, `check_stoned`, `serverror_quit`, `max_queue_msg`, `trigger_on_ignore`, `exclusive_binds`, `double_mode`, `double_server`, `double_help`, `optimize_kicks`, `stack_limit`, `hourly_updates`, `ignore_time`, `remote_boots`, `share_unlinks`, `wait_split`, `wait_info`, `ident_timeout`, `console_flags`.

### `[irc]` and `[server]`
- `[irc]`: `net_type`, `nick_len`, `ctcp_mode`, `bounce_bans`, `bounce_exempts`, `bounce_invites`, `bounce_modes`, `use_exempts`, `use_invites`, `learn_users`, `mode_buf_length`, `opchars`, `no_chanrec_info`, `prevent_mixing`, `kick_method`, `include_lk`, `rfc_compliant`, `check_mode_r`.
- `[server]`: `msg_rate`, `keep_nick`, `server_cycle_wait`, `server_timeout`, `flood_msg`, `flood_ctcp`.

### `[webui]`, `[crypto]`, `[scripts]`, `[tcl]`, `[help]`
- `[webui]`: `enabled`, `listen`, `port`, `tls`, `user`, `password` (see [WEBUI.md](WEBUI.md)).
- `[crypto]`: `pbkdf2_method`, `pbkdf2_rounds`, `blowfish_use_mode`, `remove_pass`.
- `[scripts]`: `load = ["scripts/alltools.tcl", "scripts/action.fix.tcl"]` (`.tcl` and `.py` files auto-detected).
- `[tcl]`: `compat_mode` (`"auto"`, `"tcl9_strict"`, or `"tcl8"`), `legacy_scripts` (paths forced into a scoped Tcl 8.x compatibility block), `commands = [...]` (one-line startup commands executed after config parse), and `code = """..."""` (multi-line startup Tcl block). Legacy `.conf` files can also use `set tcl-compat-mode auto|tcl9_strict|tcl8`.
- `[help]`: `load = ["userinfo.help"]`.
