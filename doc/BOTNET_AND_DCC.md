# Botnet & DCC Partyline

## DCC Partyline & Telnet (`zig/src/dcc/`)

- Open Telnet/DCC listeners via `[network] listen = ["3333 all"]` or `[tcl] commands = ["listen 3333 all"]` (prefix port with `+` for TLS, append `users` or `bots` to restrict connection types).
- Handles Telnet IAC negotiation, password echo suppression, flood throttling (`dcc_flood_thr`, `telnet_flood`), and partyline commands (`.who`, `.whom`, `.status`, `.console`, `.chat`, `.say`, `.act`, `.quit`, `.chpass`, `.chattr`, `.+user`, `.-user`, `.+host`, `.-host`, `.+chan`, `.-chan`, `.chanset`, `.rehash`, `.save`, `.restart`, `.die`, `.tcl`, `.set`, `.python`, etc.).

## Botnet & Userfile Sharing (`zig/src/botnet/`)

- Implements Eggdrop's tandem botnet wire protocol (`protocol.zig`): base64 numeric codecs (`base64ToInt`/`intToBase64`), `nlinked`/`unlinked`/`upd`/`chat`/`chan`/`actchan`/`priv`/`zapf`/`away`/`who` routing, hub/leaf/isolate enforcement.
- Userfile sharing (`share.zig`): resync handshakes and incremental user/host/flag/ban/exempt/invite/ignore replication over linked +s/+g bots.
- Legacy module hooks (`H_bot`, `H_link`, `H_disc`, `H_chat`, `H_act`, `H_bcst`, `H_away`, `H_nkch`) dispatch identically across pure-Zig and C-ABI modules.
