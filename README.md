# netrunner

**Multiplayer netcode stabilization and diagnostics mod for SnowRunner (Steam x64, Windows and Linux via Proton).**

Fixes the chronic 3-to-4-player "second friend joins, first friend gets kicked" bug, proxy/VPN UDP fragmentation drops, and silent co-op disconnects with a single drop-in `version.dll`.

## What It Fixes

- **Multi-peer join kicks.** Caps `RedstoneDeliveryConnection.MaxPacketsToSendPerFrame` (`32 -> 4`) to stop the ~5,000 pkt/s Host-to-Player-1 packet flood triggered when a second friend joins, removing the need for join-order rituals, garage lockdowns, or host Alt-Tab workarounds.
- **Proxy and VPN fragmentation.** Caps `RedstoneGlobals.PacketPayloadSize` (`1264 -> 1100` bytes) so game datagrams fit cleanly inside QUIC/WireGuard/proxy MTUs without fragment drops.
- **Hair-trigger disconnects.** Raises Redstone drop/establish timeouts (`12-16 s -> 30 s`), lost-packet retention (`5 s -> 15 s`), and connect/reconnect retry counts, and automatically re-applies them at socket bind after SnowRunner's startup config reset.
- **Optional virtual LAN / Tailscale mode.** Can prioritize Tailnet (`100.64.0.0/10`), WireGuard, or custom CIDRs in `IPHLPAPI!GetAdaptersInfo` when all players share a virtual LAN.
- **Readable diagnostics.** Mirrors Redstone/networking engine logs and per-peer UDP telemetry (bind address, payload max, silence gaps, and packet storms) into `netrunner.log`.

Strictly scoped to co-op networking stability and diagnostics: no gameplay changes, no DRM/SteamStub stripping, and fails open if a future SnowRunner patch changes a signature.

## Install

Install on **both the host and every joining friend** (Redstone enforces channel timeouts and MTU on both ends).

1. Download `version.dll` (or `netrunner-v<version>-windows-x64.zip`) from the [Releases](https://github.com/readeem/netrunner/releases/latest) page.
2. Copy `version.dll` into your SnowRunner binary folder:
   - **Windows:** `<SteamLibrary>\steamapps\common\SnowRunner\Sources\Bin\version.dll`
   - **Linux / Steam Deck (Proton):** `~/.local/share/Steam/steamapps/common/SnowRunner/Sources/Bin/version.dll`
3. **Linux / Steam Deck only:** In Steam, open **SnowRunner -> Properties -> Launch Options** and set:
   ```
   WINEDLLOVERRIDES="version=n,b" %command%
   ```
4. Launch SnowRunner normally. Verify `netrunner.log` appears in `Sources/Bin/` with `netrunner: initialization complete`.

To uninstall, delete `version.dll` (plus `netrunner.log` and optional `netrunner.toml`) from `Sources/Bin/` and remove the Steam launch option on Linux.

## Configuration

`netrunner` works zero-config. To customize timeouts, packet pacing, or enable virtual LAN prioritization, copy [netrunner.example.toml](netrunner.example.toml) to `netrunner.toml` next to `version.dll`:

```toml
# Enable only when all players in the lobby share a Tailnet or virtual LAN.
prefer_virtual_lan = false
preferred_cidrs = []

[cvars]
"RedstoneDeliveryConnection.MaxPacketsToSendPerFrame" = 4
"RedstoneGlobals.PacketPayloadSize" = 1100
```

See [docs/configuration.md](docs/configuration.md) for all options and log diagnostics.

## Building From Source

One Windows x64 `version.dll` serves both native Windows and Linux/Proton. The repository uses [mise](https://mise.jdx.dev/) to pin the exact Rust, Zig, `cargo-zigbuild`, and `osv-scanner` toolchain:

```bash
mise install
mise run check      # format, clippy (host + Windows x64), DLL build/verify, integration + Wine E2E tests
mise run release    # build dist/version.dll, release zip, and dist/SHA256SUMS
mise run vulncheck  # dependency advisory scan
```

## Documentation

- [Configuration and Diagnostics](docs/configuration.md)
- [SnowRunner Redstone Netcode Analysis](docs/redstone-netcode.md)

## License

[MIT](LICENSE)
