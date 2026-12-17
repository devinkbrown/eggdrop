# WebUI & Browser Setup Wizard

Zigdrop embeds an HTTP/HTTPS and WebSocket administration server (`zig/src/webui/webui.zig`) plus an interactive browser setup wizard (`zig/src/webui/websetup.zig`).

## Enabling WebUI in Config

```toml
[modules]
load = ["server", "channels", "irc", "webui"]

[webui]
enabled  = true
listen   = "127.0.0.1"
port     = 8443
tls      = false         # set true and configure [ssl] for HTTPS
user     = "admin"
password = "changeme"    # Bearer token or HTTP Basic credentials
```

## REST & WebSocket Endpoints

All `/api/*` endpoints (except `POST /api/auth`) and `/ws` require authentication (`Authorization: Basic ...` or `Authorization: Bearer <token>`):

- `GET /api/status`, `/api/channels`, `/api/users`, `/api/users/<handle>`
- `GET /api/traffic`, `/api/traffic/history`, `/api/perf`, `/api/logs`, `/api/logs/search`
- `GET /api/ignores`, `/api/modules`, `/api/modules/hooks`, `/api/botnet`, `/api/server/isupport`
- `POST /api/auth`, `/api/say`, `/api/msg`, `/api/notice`, `/api/act`, `/api/raw`, `/api/chpass`
- Channel/IRC actions (`POST`): `/api/join`, `/api/part`, `/api/nick`, `/api/topic`, `/api/mode`, `/api/kick`, `/api/ban`, `/api/unban`, `/api/op`, `/api/deop`, `/api/voice`, `/api/devoice`, `/api/kickban`, `/api/invite`, `/api/ctcp`
- `WS /ws`: Live log and bot status streaming frames

## First-Run Web Setup Wizard

Generate a ready-to-run `.toml` config from a browser:

```sh
./zig/zig-out/bin/zigdrop -w 8080 mybot.toml
```
