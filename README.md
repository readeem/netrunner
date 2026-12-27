# netrunner

A native multiplayer stabilization and networking mod for **SnowRunner** (Steam x64, Windows and Linux via Proton).

## Goals

- Eliminate silent co-op disconnects and the "second friend joins, first friend gets kicked" failure mode.
- Remove the need for superstitious workarounds (strict join order, garage lockdown, host Alt-Tab).
- Make co-op resilient over normal proxy tunnels and VPNs (higher jitter, smaller MTU, Port-Restricted Cone NAT).
- Support clean virtual LAN play (such as Tailscale/tailnets, WireGuard, or ZeroTier) without fighting public NAT punchthrough.
- Provide clear, actionable connection diagnostics instead of silent kicks back to the main menu.

## Install

Build `dist/version.dll` with `mise run build-dll` (or grab a built `version.dll`), then copy `version.dll` into `SnowRunner/Sources/Bin/` on both host and joining peers:

- **Windows:** Drop `version.dll` into `SnowRunner/Sources/Bin/` and launch normally.
- **Linux (Steam Proton):** Drop `version.dll` into `SnowRunner/Sources/Bin/` and set Steam launch options to:
  ```
  WINEDLLOVERRIDES="version=n,b" %command%
  ```

All defaults work zero-config. Optional overrides can be placed in `netrunner.toml` next to `version.dll` (for example `prefer_virtual_lan`, `preferred_cidrs`, `mirror_all_categories`, `log_udp_telemetry`, or `[cvars]` entries). Diagnostics write to `netrunner.log` in the same folder.

## Research Notes

- [Problem and Network Anatomy](docs/research/01-problem-and-network-anatomy.md)
- [Binary and Redstone Netcode Analysis](docs/research/02-binary-and-redstone-analysis.md)
- [Target Architecture and Open Decisions](docs/research/03-target-architecture.md)
