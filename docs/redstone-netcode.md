# SnowRunner Redstone Netcode Analysis

Technical reference for `SnowRunner.exe` (Steam x64, AppID `1465360`, verified on build `1.907887.SNOW_DLC_19`) and Saber's internal **Redstone** P2P networking stack.

## Network Profile

SnowRunner does not use dedicated game servers or Valve Steam Datagram Relay for gameplay. All co-op state runs peer-to-peer through Redstone over a single UDP socket bound to `0.0.0.0:<port>` (typically in `UDP 48800-48900`):

| Layer | Protocol / Port | Role |
|---|---|---|
| Signaling / PROS / Hydra | TCP `11701-11706` (`*.prismray.io`) | Matchmaking, presence, party state, TURN server allocation |
| STUN / ICE | UDP `3478` (`stun.hydrapi.net` + session TURN) | NAT mapping, ICE connectivity checks, relay fallback |
| Valve SDR | UDP `27016-27138` | Probed briefly on startup only; not used for gameplay traffic |
| Gameplay P2P mesh | Single local UDP socket (`0.0.0.0:488xx`) | World-state replication, physics updates, keepalives |

## Root Causes of Co-op Instability

### 1. Multi-Peer Join Kick ("2nd Friend Joins, 1st Friend Kicked")

Live 3-player telemetry across host and both peers captured the exact mechanism:

1. During normal 2-player play, host and Player 1 exchange ~11-15 pkt/s steadily.
2. The instant Player 2 finishes ICE negotiation and the host sends `JoinClient notification`, Redstone emits a burst of tiny (~62-82 byte) packets toward **Player 1** and hits an in-flight window overflow (`marking packet lost ... retired due potential overflow`).
3. With the stock `RedstoneDeliveryConnection.MaxPacketsToSendPerFrame = 32` at ~155 host FPS, Redstone blasts **~5,000 pkt/s** (`32 * FPS`, ~160,000 tiny packets over ~45 seconds) into Player 1 until Player 1's channel times out and drops. The instant Player 1 is kicked, host TX immediately drops back to ~14 pkt/s.
4. This directly explains why community workarounds (capping FPS, sitting in the garage, or Alt-Tabbing the host window to throttle frame rate) reduced kicks.

**Verified fix (`v0.1.1`):** Capping `RedstoneDeliveryConnection.MaxPacketsToSendPerFrame` from `32` to `4` (combined with `RetainLostPacketsMs = 15000`, `PacketPayloadSize = 1100`, and 30 s channel timeouts) limits the `JoinClient` burst to ~250 pps for under a second (~445 packets total). The queue drains cleanly in the next window and all 3 players remain connected with zero drops.

### 2. Proxy Tunnel and VPN Fragmentation

- **QUIC-datagram proxies (e.g. Hysteria2):** Stock `RedstoneGlobals.PacketPayloadSize = 1264` exceeds ~1180-byte QUIC datagram limits, forcing proxy-level UDP fragmentation. Standard single-slot defraggers drop interleaved fragments when 2+ peers share one local UDP socket. Lowering `PacketPayloadSize` to `1100` keeps wire payloads at `<= 1105 B` (including 4-byte TURN framing).
- **TCP-tunneled UDP (e.g. VLESS REALITY):** Any single packet loss stalls all tunneled UDP behind a TCP retransmit cycle, tripping Redstone's stock 12 s receive drop / 5 s lost-packet retention timers. Raising drop/establish timeouts to 30 s and lost-packet retention to 15 s on both ends absorbs transient stalls.
- **Port-Restricted Cone NAT & shared exit IPs:** Peers behind Port-Restricted NATs or CGNAT often fall back to Saber's TURN relay. Two peers sharing the same VPN exit IP collide during P2P handshakes unless they connect via distinct exits or a shared virtual LAN subnet.

## Binary Layout and SteamStub Handling

- **Format:** PE32+ x86-64 executable, 8 sections, `ImageBase = 0x140000000`.
- **No anti-cheat or obfuscation:** Full MSVC C++ RTTI class names, source paths, assert messages, and CVar names are plaintext in `.rdata`.
- **SteamStub (`.bind`):** `AddressOfEntryPoint` enters `.bind` (`0x02dcd310`). On disk, `.text` (`va=0x1000`, `size=0x21be17f`) has entropy `7.997` and is decrypted in memory by SteamStub after statically imported DLLs finish `DllMain`. `.rdata` (`va=0x21c0000`) is plaintext on disk.
- **Unpack detection:** `version.dll` spawns a worker thread outside the loader lock and polls until a RIP-relative `LEA` xref from `.text` resolves to a known `.rdata` Redstone anchor (`~370-400 ms`, `.text` entropy drops to `6.370`). A single linear scan over `.text` resolves all anchors in `~140 ms` without hardcoded offsets.

## Redstone `apCFG_VAR` Registry (CVars)

Every `Redstone*` config variable is a global C++ object in `.data` registered during CRT dynamic initialization via a uniform 38-byte sequence:

```asm
lea    rax, [rip + str_disp]       ; 48 8d 05 <disp32>  cvar name in .rdata
xor    r8d, r8d                    ; 45 33 c0
movdqa [rsp+0x30], xmm0            ; 66 0f 7f 44 24 30
lea    rdx, [rsp+0x20]             ; 48 8d 54 24 20
mov    [rsp+0x20], rax             ; 48 89 44 24 20
lea    rcx, [rip + cvar_obj_disp]  ; 48 8d 0d <disp32>  apCFG_VAR object in .data
mov    dword ptr [rsp+0x28], -1    ; c7 44 24 28 ff ff ff ff
call   apCFG_VAR_register          ; e8 <rel32>
```

### Live Object Layout and RTTI Classification

Following `*(vtable - 8)` (`RTTICompleteObjectLocator`) -> `TypeDescriptor` (`+12` RVA, name at `+16`) identifies each CVar's exact type, and verifying the embedded `dsTSTRING` name at `+0x08`/`+0x10` confirms live integrity before writing:

| MSVC RTTI Name | Type | Layout from `+0x28` |
|---|---|---|
| `.?AV?$apCFG_VAR_IMPL@_N$03@@` | `bool` | `+0x28`: `u8` current, `+0x29`: `u8` default |
| `.?AV?$apCFG_VAR_IMPL@H$04@@` | `i32` | `+0x28`: `i32` current, `+0x2c`: `i32` default |
| `.?AV?$apCFG_VAR_IMPL@M$05@@` | `f32` | `+0x28`: `f32` current, `+0x2c`: `f32` default |
| `.?AVapCFG_VAR_STRING_IMPL@@` | `string` | `+0x28`: `u64` len, `+0x30`: `char*`, `+0x38`: `u64` cap, `+0x40`: default `dsTSTRING` |

**Startup reset behavior:** Engine initialization after early DLL attach resets `+0x28` back to stock defaults before a co-op session starts. `netrunner` writes both `+0x28` and `+0x2c` (`+0x29` for `bool`) and re-verifies/re-applies all configured overrides inside its `WS2_32!bind` and `IPHLPAPI!GetAdaptersInfo` hooks right before Redstone reads them.

### Verified Stock Defaults (44 Live CVars)

| CVar | Type | Stock | `netrunner` Default | Notes |
|---|---|---|---|---|
| `RedstoneChannelManager.ConnectionDropReceiveTimeout` | `i32` | `12000` | `30000` | Silence drop timeout (ms) |
| `RedstoneChannelManager.ConnectionDropMinActiveTime` | `i32` | `12000` | `30000` | Minimum active drop window (ms) |
| `RedstoneChannelManager.ConnectionActiveSendTimeout` | `i32` | `2000` | stock | Active send timeout (ms) |
| `RedstoneChannelManager.InitialTimeout` | `i32` | `1000` | stock | Initial handshake timer (ms) |
| `RedstoneChannelManager.DeathRecoveryTime` | `i32` | `15000` | `30000` | Recovery grace period (ms) |
| `RedstoneChannelManager.HeartbeatSendTimeout` | `i32` | `100` | stock | Heartbeat interval (ms) |
| `RedstoneChannelManager.ConnectAttempts` | `i32` | `3` | `6` | Initial connect retries |
| `RedstoneChannelManager.ReconnectAttempts` | `i32` | `4` | `10` | Reconnect retries |
| `RedstoneChannelManager.SecureConnectAttempts` | `i32` | `1` | stock | Secure connect retries |
| `RedstoneChannelManager.MaxChannelCount` | `i32` | `8` | stock | Channels per session |
| `RedstoneChannelManager.BandwidthInterval` | `i32` | `2000` | stock | Bandwidth measurement window (ms) |
| `RedstoneChannelManager.CongestionPingMs` | `i32` | `400` | stock | Congestion ping threshold (ms) |
| `RedstoneChannelManager.CongestionPacketRate` | `i32` | `11` | stock | Congestion rate floor |
| `RedstoneChannelManager.LossDetectionWindowSize` | `i32` | `30` | stock | Packet loss window |
| `RedstoneChannelManager.StreamRttAverageGainFraction` | `f32` | `0.125` | stock | RTT EWMA gain |
| `RedstoneDeliveryChannel.ConnectRequestCount` | `i32` | `3` | stock | Connect request count |
| `RedstoneDeliveryChannel.ConnectRequestIntervalMs` | `i32` | `3000` | stock | Connect request interval (ms) |
| `RedstoneDeliveryChannel.ConnectRequestTimeoutMs` | `i32` | `16000` | `30000` | Connect request timeout (ms) |
| `RedstoneDeliveryChannel.EstablishTimeoutMs` | `i32` | `16000` | `30000` | Channel establish timeout (ms) |
| `RedstoneDeliveryConnection.RetainLostPacketsMs` | `i32` | `5000` | `15000` | Lost-packet retention window (ms) |
| `RedstoneDeliveryConnection.TimeoutMinMs` | `i32` | `150` | stock | RTO floor (do not raise to seconds) |
| `RedstoneDeliveryConnection.TimeoutMinToleranceMs` | `i32` | `80` | stock | RTO tolerance (ms) |
| `RedstoneDeliveryConnection.TimeoutDeviations` | `i32` | `10` | stock | RTT variance multiplier |
| `RedstoneDeliveryConnection.InitialLatencyVarianceMs` | `i32` | `0` | stock | Initial latency variance (ms) |
| `RedstoneDeliveryConnection.LatencyVarianceGain` | `f32` | `0.25` | stock | Variance EWMA gain |
| `RedstoneDeliveryConnection.MaxPacketsToSendPerFrame` | `i32` | `32` | `4` | Prevents 5,000 pkt/s join storm |
| `RedstoneDeliveryConnection.PacketSkippedOutoforderThreshold` | `i32` | `10` | stock | Out-of-order skip threshold |
| `RedstoneDeliveryConnection.DiscardAncientReplySeqThreshold` | `i32` | `3` | stock | Stale reply threshold |
| `RedstoneDeliveryConnection.SeqAdvanceRate` | `i32` | `20` | stock | Sequence advance rate |
| `RedstoneGlobals.DebugDisableTimeout` | `bool` | `false` | stock | Debug timeout bypass |
| `RedstoneGlobals.DesiredPacketRate` | `i32` | `180` | stock | Target packet rate |
| `RedstoneGlobals.EnableIceKeepAlives` | `bool` | `true` | `true` | ICE NAT keepalives |
| `RedstoneGlobals.EnableAutoPortForwarding` | `bool` | `false` | stock | UPnP/NAT-PMP toggle |
| `RedstoneGlobals.IceConnectionTimeoutMs` | `i32` | `180000` | stock | ICE timeout (3 min, already generous) |
| `RedstoneGlobals.PacketPayloadSize` | `i32` | `1264` | `1100` | Keeps UDP safely under proxy/VPN MTUs |
| `RedstoneGlobals.PacketMaxLabelsSize` | `i32` | `64000` | stock | Label table cap (bytes) |
| `RedstoneGlobals.StunServerUri` | `string` | `"ipv4://stun.hydrapi.net:3478"` | stock | Saber STUN endpoint |
| `RedstoneEndpoints.StunDisableNonRelayed` | `bool` | `false` | stock | Direct ICE candidate toggle |
| `RedstoneEndpoints.StunDisableSemiRelay` | `bool` | `false` | stock | Semi-relay toggle |
| `RedstoneEndpoints.StunDisableFullRelay` | `bool` | `false` | stock | Full-relay toggle |
| `RedstoneReliableQueue.HighPriorityEstimateBandwidth` | `i32` | `1024` | stock | High-priority bandwidth estimate |
| `RedstoneReliableQueue.LowPriorityEstimateBandwidth` | `i32` | `0` | stock | Low-priority bandwidth estimate |
| `RedstoneSanitizing.DisconnectClientDataErrorCount` | `i32` | `100` | stock | Client data error kick threshold |
| `Hydra5.EnableVerboseLogging` | `bool` | `false` | stock | Hydra backend verbosity |

## Internal Logging Hooks (`log_v` and `log_b`)

Every Saber `LOG(...)` macro site branches on `is_binary_logger_enabled()` (RVA `0x177e090` in build `1.907887.SNOW_DLC_19`):

1. **`log_printf` -> `log_v`** (`0x177ead0` -> `0x177eb10`): Win64 ABI `log_v(ctx, level, category, tag, fmt, va_list*)`. Clean 16-byte non-RIP-relative prologue (`48 89 5c 24 08 48 89 6c 24 10 48 89 74 24 18 57`). Skipped in release builds when the binary logger is active.
2. **`log_b`** (`0x177bed0`): Active release binary logger, called on every live `LOG(...)` statement with Win64 ABI `log_b(logger, level, category, tag, fmt, out_record)`. Clean 15-byte non-RIP-relative prologue (`48 89 5c 24 08 48 89 74 24 18 57 48 83 ec 20`), dynamically resolved from diagnostic string xrefs (`Session DisconnectPeer() called`, `MR2/LegacyLog`, `NatInfo: type %d`).

Observed severity levels: `L1`/`L2` = Trace/Debug, `L3` = Info, `L4` = Warning, `L5` = Error. By default `netrunner` mirrors all networking/Redstone/matchmaking/PROS/EOS/Hydra categories at any level, plus `L4+` from other subsystems.

## Import Hook Surface (`VERSION`, `IPHLPAPI`, `WS2_32`)

- **`VERSION.dll` proxy:** Exports all 17 standard `VERSION.dll` symbols cleanly via `.def`, forwarding straight to `%SystemRoot%\System32\version.dll`. `SnowRunner.exe` imports `GetFileVersionInfoSizeW`, `GetFileVersionInfoW`, `VerQueryValueA`, and `VerQueryValueW`.
- **`IPHLPAPI.DLL!GetAdaptersInfo` (IAT hook):** The only `IPHLPAPI` function imported by `SnowRunner.exe`. When `prefer_virtual_lan = true`, `netrunner` reorders the caller-owned `IP_ADAPTER_INFO` linked list in place so matching `preferred_cidrs`, Tailscale (`100.64.0.0/10`), or virtual LAN interfaces appear first.
- **`WS2_32.dll` (IAT hooks):** `WSASendTo` and `WSARecvFrom` are imported by name; `bind`, `sendto`, and `recvfrom` are imported **by ordinal** and matched dynamically via `GetProcAddress` against live IAT slot targets. These hooks trigger CVar re-verification on `bind` and collect per-peer packet counts, max payload sizes, receive-gap warnings, and packet-storm samples.
