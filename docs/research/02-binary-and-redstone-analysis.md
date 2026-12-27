# Binary and Redstone Netcode Analysis

Target inspected: `SnowRunner.exe` (Steam build `1.907887.SNOW_DLC_19`, AppID `1465360`).

## Binary Characteristics

- **Format:** PE32+ executable (Windows x86-64, GUI, 8 sections), `ImageBase = 0x140000000`.
- **Anti-cheat / obfuscation:** None (no EAC, no BattlEye, no Denuvo). Full C++ MSVC RTTI class names, source file paths, assert messages, and config variable names are present in plaintext in `.rdata`.
- **SteamStub DRM (`.bind`):**
  - `AddressOfEntryPoint` points into `.bind` (`0x02dcd310`).
  - `.text` (`va=0x00001000`, `size=0x021be17f`) has entropy `7.997` on disk, meaning `.text` is **encrypted on disk** and decrypted in memory by SteamStub before the game's original entry point runs.
  - `.rdata` (`va=0x021c0000`, `size=0x007e6a30`) is **unencrypted on disk**.

### Critical Implication for a Native Mod

Because SteamStub decrypts `.text` at process startup *after* statically imported DLLs execute `DllMain`:
- A proxy DLL **cannot** pattern-scan or patch `.text` synchronously inside `DllMain`.
- Initialization must be deferred until after SteamStub hands control to the unpacked original entry point (for example, by hooking an early post-unpack Win32 API call such as `GetStartupInfoW`, `GetCommandLineW`, or `WSAStartup`, or waiting until `.text` is readable/decrypted).
- Static reverse engineering of `.text` requires dumping the decrypted module from a live process (kept local/ignored, never committed).

## Imported DLLs and Proxy Candidates

Notable static imports of `SnowRunner.exe`:
- **Best proxy DLL candidates:**
  - `VERSION.dll` (tiny, stable Win32 API surface; minimal forwarding stubs; works on Windows and Wine/Proton via `WINEDLLOVERRIDES="version=n,b"`).
  - `DINPUT8.dll` (even smaller export surface, widely used for game mods, though controller/wheel setups interact with DirectInput so `VERSION.dll` is safer and less invasive).
- **Network-relevant imports:**
  - `WS2_32.dll` (Winsock2 sockets, `sendto`/`recvfrom`/`WSASendTo`/`WSARecvFrom`, `bind`)
  - `IPHLPAPI.DLL` (network adapter/interface enumeration, relevant for ICE candidate discovery and virtual LAN filtering)
  - `EOSSDK-Win64-Shipping.dll` (Epic Online Services SDK)
  - `pros.sdk.x64.dll` (Prism Ray Online Services SDK)

## Saber's Redstone Netcode Architecture

RTTI and source-path strings in `.rdata` reveal the internal layout of SnowRunner's custom P2P networking stack (**Redstone**):

- **Core delivery & connection (`common/code/network/redstone/redstone_dev/`):**
  - `delivery/redstone_connection.cpp`
  - `delivery/redstone_channel.cpp`
  - `messages/redstone_message_gateway.cpp`
  - `messages/redstone_message_queue.cpp`
  - `netREDSTONE_CHANNEL_SESSION`, `netREDSTONE_SESSION`
- **Transport & discovery (`common/code/network/redstone_dust/`):**
  - `redstone_discovery_service.cpp`
  - `netREDSTONE_TRANSPORT_INTERNAL::UpdateFromThread`
  - `netSSL_ICE_ADDRESS` (ICE candidate structures)
- **Replication, QoS & handshake (`common/code/network/redstone_repeater/`):**
  - `redstone_replication.cpp`
  - `redstone_handshake.cpp`
  - `redstone_qos.cpp` (`netREDSTONE_QOS_PROTO`, `netREDSTONE_QOS_INFO`)
- **Serialization (`common/code/network/redstone_torch/`):**
  - `redstone_ssl_pack.cpp`
- **Mesh & game protocol:**
  - `netREDSTONE_MESH_NODE_PROTOCOL`
  - `netREDSTONE_MESH_CONNECTION_STATUS_PROTOCOL`
  - `netREDSTONE_CONTRACT_OF_INVOCATION_PROTOCOL`
  - `NetProtocolGameClient`, `NetProtocolReplication`

## Discovered `Redstone*` Config Variables

All 62 named `Redstone*` variables discovered in `.rdata`:

### Timeouts, Keepalives, and Reconnects (`RedstoneChannelManager.*` / `RedstoneDelivery*`)
- `RedstoneChannelManager.ConnectionDropReceiveTimeout`
- `RedstoneChannelManager.ConnectionDropMinActiveTime`
- `RedstoneChannelManager.ConnectionActiveSendTimeout`
- `RedstoneChannelManager.InitialTimeout`
- `RedstoneChannelManager.DeathRecoveryTime`
- `RedstoneChannelManager.HeartbeatSendTimeout`
- `RedstoneChannelManager.ConnectAttempts`
- `RedstoneChannelManager.ConnectIntervals`
- `RedstoneChannelManager.ReconnectAttempts`
- `RedstoneChannelManager.ReconnectIntervals`
- `RedstoneChannelManager.SecureConnectAttempts`
- `RedstoneChannelManager.MaxUndesiredConnectionTimeoutMs`
- `RedstoneChannelManager.MinUndesiredConnectionTimeoutMs`
- `RedstoneChannelManager.MaxChannelCount`
- `RedstoneChannelManager.BandwidthInterval`
- `RedstoneChannelManager.CongestionMinTimeMs`
- `RedstoneChannelManager.CongestionPacketRate`
- `RedstoneChannelManager.CongestionPingMs`
- `RedstoneChannelManager.LossDetectionWindowSize`
- `RedstoneChannelManager.StreamRttAverageGainFraction`
- `RedstoneDeliveryChannel.ConnectRequestCount`
- `RedstoneDeliveryChannel.ConnectRequestIntervalMs`
- `RedstoneDeliveryChannel.ConnectRequestTimeoutMs`
- `RedstoneDeliveryChannel.EstablishTimeoutMs`
- `RedstoneDeliveryConnection.TimeoutMinMs`
- `RedstoneDeliveryConnection.TimeoutMinToleranceMs`
- `RedstoneDeliveryConnection.TimeoutDeviations`
- `RedstoneDeliveryConnection.RetainLostPacketsMs`
- `RedstoneDeliveryConnection.InitialLatencyVarianceMs`
- `RedstoneDeliveryConnection.LatencyVarianceGain`
- `RedstoneDeliveryConnection.MaxPacketsToSendPerFrame`
- `RedstoneDeliveryConnection.PacketSkippedOutoforderThreshold`
- `RedstoneDeliveryConnection.DiscardAncientReplySeqThreshold`
- `RedstoneDeliveryConnection.SeqAdvanceRate`

### ICE, STUN, NAT, and Relay (`RedstoneGlobals.*` / `RedstoneEndpoints.*`)
- `RedstoneGlobals.IceConnectionTimeoutMs`
- `RedstoneGlobals.EnableIceKeepAlives`
- `RedstoneGlobals.EnableAutoPortForwarding`
- `RedstoneGlobals.StunServerUri`
- `RedstoneEndpoints.StunDisableNonRelayed`
- `RedstoneEndpoints.StunDisableSemiRelay`
- `RedstoneEndpoints.StunDisableFullRelay`

### Payload, Framing, QoS, and Sanitizing
- `RedstoneGlobals.PacketPayloadSize`
- `RedstoneGlobals.DesiredPacketRate`
- `RedstoneGlobals.DebugDisableTimeout`
- `RedstoneGlobals.PacketDebugMode`
- `RedstoneGlobals.PacketMaxLabelsSize`
- `RedstoneGlobals.compressionType`
- `RedstoneGlobals.compressionLz4Dict`
- `RedstoneGlobals.decompressionLz4Dict`
- `RedstoneGlobals.deltaCompressionEnable`
- `RedstoneEncryption.IsEnabled`
- `RedstoneEncryption.EnableDefaultKey`
- `RedstoneQos.QosInterval`
- `RedstoneSanitizing.DisconnectClientDataErrorCount`
- `RedstoneSanitizing.IsCorruptionTestEnabled`

### Error Reporting
- `RedstoneErrorLogging.ErrorChannelInactivityTime`
- `RedstoneErrorLogging.ErrorCodeIndicationTime`
- `RedstoneErrorLogging.ErrorCodeReportMinPeriod`
- `RedstoneErrorLogging.ErrorUpdateSpikeNackModeTime`
- `RedstoneErrorLogging.ErrorUpdateSpikeTime`

## Key Disconnect & Diagnostic Strings

Strings directly tied to join kicks and silent drops:
- `OnNodeDisconnected: idx/nonce=[%u/%u], status=%s, joinCounter=%u, joinCap=%u`
- `JIP node [%d/%d] has been disconnected: decrease join cap (now: %u).`
- `Peer [%d/%d] disconnected but node is registered: network is inconsistent.`
- `Disconnect client '%u' from mesh network by reason "%s"`
- `Session DisconnectPeer() called for peer %s, reason %s`
- `Session DisconnectChannel() called for channel %d, reason %s`
- `Replication time wrapped. Something goes wrong. Disconnecting. replicationTime = %d, prevReplicationTime = %d`
- `Disconnecting peer %i. Data errors limit reached`
- `NatInfo: type %d, local addr '%s' mapped addr '%s'.`
- `Time difference for NAT traversal is %.3f seconds.`
- Disconnect reason codes: `KICKED_OUT`, `DISCONNECTED_FROM_LEADER`, `CONNECT_TIMEOUT`, `CONNECT_TIMEOUT_CLIENT`, `CONNECT_TIMEOUT_HOST`, `CHANNEL_TIMEOUT`, `REMOTE_CHANNEL_TIMEOUT`, `DESTINATION_UNREACHABLE`.
- Log channel reference: `MR2/LegacyLog` (and `game.cfg` referenced via `sandbox.json`).

## Live Runtime Verification (Build `1.907887.SNOW_DLC_19`)

Verified directly in-process via the `version.dll` proxy after normal SteamStub startup:

### SteamStub Unpack Timing and Detection

- On process attach (`DllMain` -> worker thread), `.text` (`rva=0x1000`, `size=0x21be200`) starts with Shannon entropy `7.997` and zero RIP-relative `LEA` xrefs to `.rdata` Redstone anchors.
- SteamStub completes `.text` decryption in ~`370-395 ms`, dropping `.text` entropy to `6.370`.
- Waiting for at least one RIP-relative `LEA` xref from `.text` to a known `.rdata` Redstone string (`RedstoneGlobals.DebugDisableTimeout`, `RedstoneChannelManager.ConnectionDropReceiveTimeout`, `RedstoneGlobals.PacketPayloadSize`, `MR2/LegacyLog`) detects unpack deterministically with zero hardcoded delays.
- A single linear pass over the full 35 MB `.text` section resolves all 39 probed anchors in ~`140 ms`.

### Saber `apCFG_VAR_IMPL<T>` Architecture (CVars)

Every `Redstone*` variable is a statically allocated global C++ object in `.data`, initialized during CRT dynamic initialization (`0x47cc40..0x47ef80` in build `1.907887.SNOW_DLC_19`).

#### Dynamic Resolution Chain (Zero Hardcoded Offsets)

1. Find the exact NUL-terminated cvar name string in `.rdata`.
2. Locate its RIP-relative `lea rax, [rip + str_disp]` xref in unpacked `.text`.
3. Every scalar/string initializer follows the identical 38-byte sequence:
   ```asm
   lea    rax, [rip + str_disp]       ; 48 8d 05 <disp32>  cvar name
   xor    r8d, r8d                    ; 45 33 c0
   movdqa [rsp+0x30], xmm0            ; 66 0f 7f 44 24 30
   lea    rdx, [rsp+0x20]             ; 48 8d 54 24 20
   mov    [rsp+0x20], rax             ; 48 89 44 24 20
   lea    rcx, [rip + cvar_obj_disp]  ; 48 8d 0d <disp32>  global apCFG_VAR object in .data
   mov    dword ptr [rsp+0x28], -1    ; c7 44 24 28 ff ff ff ff
   call   apCFG_VAR_register          ; e8 <rel32>         (0x1786bc0 in this build)
   ```
4. Decode `cvar_obj_rva` directly from `lea rcx, [rip + cvar_obj_disp]`.

#### MSVC x64 RTTI Type Classification

Reading the vtable pointer at `obj + 0x00` and following MSVC x64 `RTTICompleteObjectLocator` at `*(vtable - 8)` -> `TypeDescriptor` (`+12` RVA, name at `+16`) identifies the exact C++ type:

| MSVC RTTI Name | Engine Type | Value Layout at `+0x28` |
|---|---|---|
| `.?AV?$apCFG_VAR_IMPL@_N$03@@` | `bool` | `+0x28`: `u8` current, `+0x29`: `u8` default |
| `.?AV?$apCFG_VAR_IMPL@H$04@@` | `i32` | `+0x28`: `i32` current, `+0x2c`: `i32` default |
| `.?AV?$apCFG_VAR_IMPL@M$05@@` | `f32` | `+0x28`: `f32` current, `+0x2c`: `f32` default |
| `.?AVapCFG_VAR_STRING_IMPL@@` | `dsTSTRING<char>` | `+0x28`: `u64` len, `+0x30`: `char*` ptr, `+0x38`: `u64` cap, `+0x40`: default `dsTSTRING` |

Common header shared by all `apCFG_VAR_BASE` instances (used as a live integrity check before writing):
- `+0x00`: `void* vtable`
- `+0x08`: `u64 name_len`
- `+0x10`: `const char* name_ptr` (heap-allocated copy of the cvar name)
- `+0x18`: `u64 name_cap`
- `+0x20`: `u64 flags` (`0x0b` once registered)

#### Verified Stock Defaults for Priority `Redstone*` CVars

All 25 resolved directly from live `.data` objects on build `1.907887.SNOW_DLC_19`:

| CVar | Type | Object RVA | Stock Default | Notes |
|---|---|---|---|---|
| `RedstoneChannelManager.ConnectionDropReceiveTimeout` | `i32` | `0x2aa9080` | `12000` | Milliseconds (12 s silence drop) |
| `RedstoneChannelManager.ConnectionDropMinActiveTime` | `i32` | `0x2ab2400` | `12000` | Milliseconds |
| `RedstoneChannelManager.ConnectionActiveSendTimeout` | `i32` | `0x2ab22b8` | `2000` | Milliseconds |
| `RedstoneChannelManager.InitialTimeout` | `i32` | `0x2ab23c8` | `1000` | Milliseconds; leave near stock (initial handshake timer) |
| `RedstoneChannelManager.DeathRecoveryTime` | `i32` | `0x2ab1fa0` | `15000` | Milliseconds |
| `RedstoneChannelManager.HeartbeatSendTimeout` | `i32` | `0x2aa91b0` | `100` | Milliseconds |
| `RedstoneChannelManager.ConnectAttempts` | `i32` | `0x2aa8f60` | `3` | Retry count |
| `RedstoneChannelManager.ReconnectAttempts` | `i32` | `0x2aa9568` | `4` | Retry count |
| `RedstoneChannelManager.CongestionPingMs` | `i32` | `0x2ab2168` | `400` | Milliseconds |
| `RedstoneDeliveryChannel.ConnectRequestTimeoutMs` | `i32` | `0x2ab2048` | `16000` | Milliseconds |
| `RedstoneDeliveryChannel.EstablishTimeoutMs` | `i32` | `0x2ab2080` | `16000` | Milliseconds |
| `RedstoneDeliveryConnection.RetainLostPacketsMs` | `i32` | `0x2aa9378` | `5000` | Milliseconds (5 s lost-packet buffer) |
| `RedstoneDeliveryConnection.TimeoutMinMs` | `i32` | `0x2aa90b8` | `150` | Milliseconds (RTO floor; do NOT raise to seconds) |
| `RedstoneDeliveryConnection.TimeoutMinToleranceMs` | `i32` | `0x2aa9300` | `80` | Milliseconds |
| `RedstoneDeliveryConnection.TimeoutDeviations` | `i32` | `0x2ab21d8` | `10` | RTT variance multiplier |
| `RedstoneGlobals.DebugDisableTimeout` | `bool` | `0x2aa9018` | `false` | Debug timeout bypass |
| `RedstoneGlobals.EnableIceKeepAlives` | `bool` | `0x2aa93b0` | `true` | Already enabled by default |
| `RedstoneGlobals.EnableAutoPortForwarding` | `bool` | `0x2aa91e8` | `false` | UPnP/NAT-PMP disabled by default |
| `RedstoneGlobals.IceConnectionTimeoutMs` | `i32` | `0x2aa8158` | `180000` | Milliseconds (3 minutes; already generous) |
| `RedstoneGlobals.PacketPayloadSize` | `i32` | `0x2ab22f0` | `1264` | Bytes; **84 B over Hysteria2 ~1180 B QUIC datagram cap** |
| `RedstoneGlobals.StunServerUri` | `string` | `0x2aa90f0` | `"ipv4://stun.hydrapi.net:3478"` | Saber Hydra STUN endpoint |
| `RedstoneEndpoints.StunDisableNonRelayed` | `bool` | `0x2aa8ec0` | `false` | Direct ICE candidate toggle |
| `RedstoneEndpoints.StunDisableSemiRelay` | `bool` | `0x2ab2360` | `false` | Semi-relay toggle |
| `RedstoneEndpoints.StunDisableFullRelay` | `bool` | `0x2aa8e10` | `false` | Full-relay toggle |
| `RedstoneSanitizing.DisconnectClientDataErrorCount` | `i32` | `0x2aa94f8` | `100` | Error threshold before kicking peer |

Key insight from live defaults: `RedstoneGlobals.PacketPayloadSize = 1264` directly explains why QUIC-based UDP proxies (like Hysteria2 at ~1180 B payload cap) fragment full-size SnowRunner UDP packets and drop peers under multi-peer load. Lowering `PacketPayloadSize` to `1100` eliminates proxy-layer fragmentation completely.

### Internal Logging Subsystem

Every Saber `LOG(...)` macro site (such as `Session DisconnectPeer() called`, `OnNodeDisconnected:`, `NatInfo:`, `MR2/LegacyLog`) compiles to two paired call sites:

1. **Primary printf logger wrapper (`log_printf`, RVA `0x177ead0` in this build):**
   - Win64 ABI: `log_printf(void* ctx /*rcx=0*/, u32 level /*edx*/, const char* category /*r8*/, const char* tag /*r9*/, const char* fmt /*[rsp+0x20]*/, ...)`.
   - Observed categories in `.rdata`: `"MR2/LegacyLog"`, `"network/mesh_host"`, etc.
   - `log_printf` is a 44-byte wrapper that packs `va_list` onto the stack and calls **`log_v` (RVA `0x177eb10`)**:
     ```c
     void log_v(void* ctx, u32 level, const char* category, const char* tag, const char* fmt, va_list* args);
     ```
   - `log_v` starts with a clean 16-byte non-RIP-relative prologue (`48 89 5c 24 08 48 89 6c 24 10 48 89 74 24 18 57`), allowing direct 14-byte `FF 25` inline hooking resolved dynamically from any `Session DisconnectPeer()` / `MR2/LegacyLog` / `NatInfo:` xref.
   - Note: `args` is a pointer to `va_list` (`*va_ptr` is passed by value to `_vsnprintf`, leaving `*va_ptr` intact for the original trampoline).
2. **Secondary structured logger (`log_b`, RVA `0x177bed0` in this build):**
   - Paired behind a per-site or global severity gate (`mov eax, [global_level]; cmp eax, 2`) right after the `log_printf` branch.
   - Open follow-up for live co-op testing: confirm during an active co-op session whether release builds gate `log_printf` at the call site (and if so, map and lift the global log-level threshold or also hook `log_b`).

### Verified Network Import Surface (`IPHLPAPI` / `WS2_32`)

- `VERSION.dll` static imports used by `SnowRunner.exe`: `GetFileVersionInfoSizeW`, `GetFileVersionInfoW`, `VerQueryValueA`, `VerQueryValueW` (the proxy exports all 17 standard `VERSION.dll` symbols cleanly via `.def`).
- `IPHLPAPI.DLL` static imports: **only `GetAdaptersInfo`** (named import, hint 64). Verified IAT hook attaches cleanly at runtime and can reorder the `IP_ADAPTER_INFO` linked list in-place (preserving caller-owned buffer layout and secondary `IP_ADDR_STRING` chains) to promote Tailnet (`100.64.0.0/10`), virtual LAN adapters, or user-configured `preferred_cidrs` to slot 0.
- `WS2_32.dll` static imports:
  - Named imports include `WSASendTo`, `WSARecvFrom`, `WSASend`, `WSARecv`, `WSASocketA`, `WSASocketW`, `getaddrinfo`, `inet_pton`, `inet_ntop`.
  - Classic Berkeley socket functions (`bind`, `sendto`, `recvfrom`) are imported **by ordinal**, not by name. Matching IAT thunk pointers against `GetProcAddress(GetModuleHandleA("WS2_32.dll"), name)` resolves and patches all 5 UDP telemetry hooks (`bind`, `sendto`, `recvfrom`, `WSASendTo`, `WSARecvFrom`) cleanly without hardcoding ordinals.

## Next Steps

1. Run a real co-op session with `version.dll` installed on host and peers to verify the tuned `Redstone*` defaults (`PacketPayloadSize = 1100`, 30 s drop/establish timeouts, 15 s lost-packet retention), observe `adapter.seen`/`adapter.reordered` and `udp.*` wire telemetry, and capture live `game[L...]` logs during multi-peer joins.
2. If release builds gate `log_printf` before calling `log_v` during co-op, inspect the call-site gate (`cmp eax, 2`) and hook/raise the verbosity gate or secondary sink `log_b` (`0x177bed0`).
3. If multi-peer join kicks persist with Phase 1 + Phase 3 active, use the captured `netrunner.log` (`udp.*` + `game[L...]`) to build the targeted Phase 2 root-cause patch.
