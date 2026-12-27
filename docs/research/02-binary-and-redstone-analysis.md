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

## Next Reverse-Engineering Steps

1. Dump decrypted `.text` from a running instance (local scratch only) and trace xrefs to:
   - `Redstone*` cvar registration/lookup functions and their default values.
   - `MR2/LegacyLog` / internal logging sink (how to enable verbose Redstone logging).
   - `Session DisconnectPeer` / `OnNodeDisconnected` / `NatInfo` / `netREDSTONE_TRANSPORT_INTERNAL`.
2. Capture a real reproduction log of the "second player joins, first player gets kicked" event with Redstone logging enabled so every patch is driven by observed root cause rather than guesswork.
