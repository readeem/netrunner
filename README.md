# netrunner

A native multiplayer stabilization and networking mod for **SnowRunner** (Steam x64, Windows and Linux via Proton).

## Goals

- Eliminate silent co-op disconnects and the "second friend joins, first friend gets kicked" failure mode.
- Remove the need for superstitious workarounds (strict join order, garage lockdown, host Alt-Tab).
- Make co-op resilient over normal proxy tunnels and VPNs (higher jitter, smaller MTU, Port-Restricted Cone NAT).
- Support clean virtual LAN play (such as Tailscale/tailnets, WireGuard, or ZeroTier) without fighting public NAT punchthrough.
- Provide clear, actionable connection diagnostics instead of silent kicks back to the main menu.

## Research Notes

- [Problem and Network Anatomy](docs/research/01-problem-and-network-anatomy.md)
- [Binary and Redstone Netcode Analysis](docs/research/02-binary-and-redstone-analysis.md)
- [Target Architecture and Open Decisions](docs/research/03-target-architecture.md)
