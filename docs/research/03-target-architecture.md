# Target Architecture and Open Decisions

## Scope

Build a single native Windows x64 DLL (`version.dll` proxy) that drops into `SnowRunner/Sources/Bin/` and works identically on:
- **Windows** (standard DLL search order loads `version.dll` from the executable directory automatically).
- **Linux via Steam Proton** (same Windows DLL, loaded via `WINEDLLOVERRIDES="version=n,b" %command%` in Steam launch options).

Because Proton runs the Windows `SnowRunner.exe` binary directly, targeting Windows x64 once covers both platforms cleanly with no separate Linux native binary to maintain.

## Phased Roadmap

### Phase 1: Instrumentation, Logging, and Runtime CVar Tuning
- Minimal `version.dll` proxy that forwards all real `version.dll` exports to `System32\version.dll`.
- Deferred post-SteamStub initialization hook (waits until `.text` is decrypted before scanning patterns).
- Signature/xref-based discovery (survives game patches without hardcoded offsets).
- Enable or hook Redstone's internal logger to write structured diagnostics to a local log file (disconnect reasons, NAT type, ICE candidates, RTT/loss, JIP/mesh transitions).
- Load a simple local config file (e.g., `netrunner.toml` next to the DLL) to override `Redstone*` cvars at runtime:
  - Relaxed receive/establish/ICE timeouts and reconnect attempts.
  - ICE keepalives enabled.
  - Tunable `PacketPayloadSize` (for example ~1100 bytes to stay comfortably under proxy/WireGuard/QUIC MTUs without triggering Hysteria2 fragmentation).

### Phase 2: Root-Cause Fix for Multi-Peer Join Kicks
- Use Phase 1 logs from a live 3-player repro to identify the exact trigger when Player 2 joins (timeout, mesh state race in `OnNodeDisconnected`, JIP burst congestion, replication time wrap, or ICE failure).
- Apply the minimal targeted hook/patch to fix the root cause rather than masking symptoms.
- Surface clear disconnect reasons in the log (and optionally a minimal overlay/toast if useful) so silent drops never go unexplained.

### Phase 3: Clean Proxy Tunnel & Virtual LAN (Tailnet / Mesh) Support
- **Interface & ICE candidate control:** Intercept adapter enumeration (`IPHLPAPI` / Redstone's `NatInfo` / `netSSL_ICE_ADDRESS` gathering) so virtual LAN adapters (such as Tailscale `100.64.0.0/10`, WireGuard, ZeroTier) can be explicitly prioritized or pinned as preferred local/direct peer addresses, bypassing public NAT traversal when peers share a tailnet or virtual LAN.
- **Optional peer relay / custom STUN-TURN support:** Allow overriding `RedstoneGlobals.StunServerUri` and/or routing Redstone UDP cleanly through a user-configured relay or direct peer map when players are behind restrictive proxies or CGNAT.

## Build & Distribution Goals

- **Cross-compiled from Linux** (`x86_64-pc-windows-gnu` or `x86_64-pc-windows-msvc` via `cargo-xwin` / MinGW / Zig) so development, CI, and releases run natively on Linux without needing a Windows VM.
- **Single-file drop-in install** for friends: copy `version.dll` + optional `netrunner.toml` into `SnowRunner/Sources/Bin/` (plus one Steam launch option on Linux/Proton).
- **Safe failure mode:** If a future SnowRunner patch breaks a signature, log a clear warning and skip that hook instead of crashing the game.

## Open Decisions to Align On

1. **Implementation language:** Rust (`cdylib` targeting `x86_64-pc-windows-msvc` via `xwin`, or `x86_64-pc-windows-gnu`) vs. C++20/23 (`clang`/`mingw-w64` + MinHook/SafetyHook) vs. Zig.
2. **Proxy DLL choice:** `version.dll` (recommended: tiny surface, zero input/graphics side effects) vs. `dinput8.dll` vs. an ASI loader.
3. **Configuration UX:** Zero-config sensible defaults with optional `netrunner.toml` override, and how friends configure Tailnet/LAN peer mode (auto-detect shared `100.64.0.0/10` / RFC1918 interface vs. explicit config flag).
4. **Telemetry/diagnostics UX:** File log only (`netrunner.log`) vs. optional live console/HUD indicator for connection state and disconnect reasons.
