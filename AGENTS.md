# netrunner

`netrunner` is a community bug-fix and networking mod for **SnowRunner** (Steam x64, Windows and Linux via Proton), built as a Rust `cdylib` (`version.dll` proxy). SnowRunner is a non-competitive PvE co-op game with no anti-cheat; this mod exists solely to fix years-long P2P co-op netcode defects (silent disconnects, multi-peer join kicks, proxy/VPN MTU sensitivity, and virtual LAN discovery) in private player-hosted sessions.

Read `docs/` before designing hooks, touching Redstone cvars, or changing transport behaviour.

## What we never compromise on

1. **Strictly co-op stability and diagnostics.** Confine all instrumentation and hooks to networking diagnostics, exposed Redstone configuration, P2P stability fixes, and virtual LAN/proxy transport compatibility. Leave licensing, entitlements, DRM, and gameplay mechanics untouched.
2. **Preserve SteamStub as-is.** The legitimate Steam executable decrypts its own `.text` section during standard launch. Wait until normal startup finishes unpacking `.text` before resolving signatures or installing hooks; never modify, bypass, or strip SteamStub.
3. **Zero game data in git.** Never commit game binaries, memory dumps, extracted assets, or proprietary symbols.
4. **Fail open on game updates.** Resolve targets dynamically via string xrefs and signatures. When a patch breaks a signature, log a clear warning and skip that hook instead of crashing.
5. **Single Windows x64 artifact.** Cross-compile one Rust `version.dll` proxy from Linux so native Windows and Linux/Proton players run the exact same drop-in build.

## The ways to hurt yourself

1. **Scanning `.text` in `DllMain`.** On disk, `.text` is still packed by SteamStub and Windows holds the loader lock during `DllMain`. Always defer scanning and hooking until after `.text` is unpacked and initialization is outside the loader lock.
2. **Switching proxy DLLs to input or graphics libraries.** `dinput8.dll` and `dxgi.dll` conflict with steering wheels, controllers, overlays, and Proton translation layers. Keep `version.dll` as the proxy surface.
3. **Testing timeout fixes on the host alone.** Redstone enforces channel timeouts on both ends (`REMOTE_CHANNEL_TIMEOUT`); validate timeout and MTU changes with the mod active on host and peers.

## Where code lives

- `crates/netrunner-core`: pure, platform-independent config, PE header parsing, Redstone anchor catalog, and scanner logic (`#![forbid(unsafe_code)]`).
- `crates/netrunner-dll`: Windows x64 `cdylib` adapter producing `version.dll` (Win32 export forwarding, deferred post-SteamStub initialization, runtime probing, and x64 inline detours).
- `crates/netrunner-test-host`: Windows x64 test executable linking `version.dll` to exercise the built proxy DLL end-to-end under Wine.
- `docs`: Redstone netcode analysis and user configuration reference.
- `tools`: build, check, release packaging, and end-to-end test scripts wired into `mise tasks`.

## Verifying

Run `mise run check` before handoff (`mise tasks` lists narrower tasks including `build-dll`, `e2e`, `fix`, `release`, and `vulncheck`).

## Project status

Verified end-to-end on live 3-player SnowRunner co-op (`v1.0.0`): `version.dll` proxy, post-SteamStub unpack detection, RTTI-verified `apCFG_VAR` overrides with `bind`/`GetAdaptersInfo` re-application, `MaxPacketsToSendPerFrame` (`32 -> 4`) join-storm cap, `PacketPayloadSize` (`1264 -> 1100`) proxy MTU cap, `log_v` + `log_b` engine log mirroring, buffered/bounded logging, `IPHLPAPI!GetAdaptersInfo` virtual LAN reordering, and `WS2_32` per-peer/storm UDP telemetry are live and verified.
