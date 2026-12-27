# Configuration and Diagnostics

`netrunner` works zero-config with its built-in defaults. To customize behavior, copy `netrunner.example.toml` to `netrunner.toml` in `SnowRunner/Sources/Bin/` (next to `version.dll`).

Any invalid or oversized (`> 64 KiB`) `netrunner.toml` fails open: `netrunner` logs a warning and falls back to built-in defaults rather than crashing the game.

## Top-Level Options

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | `bool` | `true` | Set to `false` to pass through `version.dll` without probing or hooking. |
| `log_file` | `string` | `"netrunner.log"` | Plain filename (no path separators) written in `SnowRunner/Sources/Bin/`. |
| `max_log_bytes` | `usize` | `2097152` | Per-session log size cap in bytes (clamped to `65536..=16777216`, or `0` to disable writing a log file completely). |
| `probe_redstone_surfaces` | `bool` | `true` | Log resolved Redstone `.rdata`/`.text` xref sites at startup. |
| `apply_cvar_overrides` | `bool` | `true` | Apply built-in and `[cvars]` Redstone overrides and re-verify at `bind`/`GetAdaptersInfo`. |
| `mirror_game_logs` | `bool` | `true` | Mirror Redstone, networking, matchmaking, and `L4+` engine logs into `netrunner.log`. |
| `mirror_all_categories` | `bool` | `false` | Mirror every game log category regardless of severity (noisy; for deep debugging). |
| `log_udp_telemetry` | `bool` | `true` | Hook `WS2_32` UDP calls to log bind address, peer summaries, MTU risk, RX gaps, and packet storms. |
| `prefer_virtual_lan` | `bool` | `false` | Reorder `GetAdaptersInfo` to prioritize `preferred_cidrs`, Tailscale (`100.64.0.0/10`), and virtual LAN interfaces. |
| `preferred_cidrs` | `string[]` | `[]` | Explicit IPv4 CIDRs (e.g. `["100.64.0.0/10", "10.20.0.0/16"]`) promoted to rank 0 when `prefer_virtual_lan = true`. |
| `unpack_timeout_ms` | `u64` | `15000` | Max milliseconds to wait for SteamStub `.text` unpack (clamped to `100..=60000`). |

## `[cvars]` Section

Any scalar (`bool`, `i32`, `f32`) key starting with `Redstone` (matching `Redstone<Group>.<Name>`) can be overridden under `[cvars]` (runtime string CVar overrides are not supported and are skipped with an info log). Entries merge on top of the built-in defaults:

```toml
[cvars]
"RedstoneChannelManager.ConnectionDropReceiveTimeout" = 30000
"RedstoneChannelManager.ConnectionDropMinActiveTime" = 30000
"RedstoneChannelManager.DeathRecoveryTime" = 30000
"RedstoneChannelManager.ConnectAttempts" = 6
"RedstoneChannelManager.ReconnectAttempts" = 10
"RedstoneDeliveryChannel.ConnectRequestTimeoutMs" = 30000
"RedstoneDeliveryChannel.EstablishTimeoutMs" = 30000
"RedstoneDeliveryConnection.MaxPacketsToSendPerFrame" = 4
"RedstoneDeliveryConnection.RetainLostPacketsMs" = 15000
"RedstoneGlobals.EnableIceKeepAlives" = true
"RedstoneGlobals.PacketPayloadSize" = 1100
```

### Tuning Tips

- **3-4 player driving feels slightly stuttery:** Raise `RedstoneDeliveryConnection.MaxPacketsToSendPerFrame` from `4` to `6` or `8`. Keep it well below stock `32` so 3-player joins do not re-trigger the ~5,000 pkt/s overflow storm.
- **Very small VPN/tunnel MTU:** Lower `RedstoneGlobals.PacketPayloadSize` to `1000` or `1024`.
- **Virtual LAN / Tailscale / WireGuard sessions:** When every player in the lobby shares the same Tailnet or virtual LAN subnet, set `prefer_virtual_lan = true` (and optionally `preferred_cidrs`) on all peers so ICE prefers direct virtual LAN candidates over TURN relays. Leave it `false` for mixed lobbies where some friends are not on your Tailnet.

## Reading `netrunner.log`

Log writes are buffered in memory (16 KiB buffer), flushed at most once every 15 seconds while active (plus once after startup and on process exit), deduplicate consecutive identical lines, and stop writing cleanly once `max_log_bytes` (default 2 MiB) is reached for the session. Set `max_log_bytes = 0` to run with zero log disk writes. Note that `netrunner.log` records local/peer IP addresses and game paths, so redact them before sharing logs publicly.

Key log lines to confirm a healthy install:

- `netrunner v<version> attached` -> `version.dll` loaded.
- `unpack: .text ready after <N>ms` -> SteamStub decryption finished cleanly.
- `cvar.summary: discovered=44 applied=11` -> Redstone CVars located and patched.
- `hook.installed: game log_v ...` and `hook.installed: game log_b ...` -> Engine log sinks hooked.
- `iat.installed: WS2_32.dll!bind` (and `sendto`/`recvfrom`/`WSASendTo`/`WSARecvFrom`) -> UDP telemetry active.
- `cvar.reapply_summary: trigger=bind reapplied=10` -> Startup reset detected and overrides restored right before co-op traffic begins.
- `udp.max_payload: dir=tx bytes=1105 proxy_mtu_risk=false` -> Wire payloads stayed under proxy/VPN MTU limits.
- `udp.summary: port=... active=[addr(+tx/+rx), ...]` -> Periodic per-peer packet flow every 15 seconds.
- `udp.storm:` / `udp.rx_gap:` -> Flags burst floods (`>= 250 pps` to one peer) or prolonged silence (`>= 2.5 s` without RX from an active peer).
