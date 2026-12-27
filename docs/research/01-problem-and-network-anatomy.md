# Problem and Network Anatomy

## Observed Co-op Failure Modes

SnowRunner co-op (Steam, 3 to 4 players) exhibits several chronic failure modes that have persisted across game updates since at least 2022:

1. **Multi-peer join kick:** Host + Player 1 connect and play normally. As soon as Player 2 joins, Player 1 is silently dropped back to the main menu with no useful error message (or a generic "kicked by host" / connection lost notice).
2. **Hair-trigger disconnect on any network hiccup:** Brief jitter, packet loss, or MTU fragmentation causes an immediate drop with no meaningful reconnect grace period.
3. **Workaround dependency:** Groups routinely have to enforce a specific join order (worst-NAT peer first), keep all players parked inside the garage until everyone has loaded in (to avoid live physics updates colliding with initial world-state sync), cap FPS in menus/garages, or keep the host window unfocused (Alt-Tab) during joins.
4. **Hostility to proxy tunnels and restrictive NATs:** Players who must route through proxy tunnels or live behind CGNAT/Symmetric/Port-Restricted NAT cannot maintain stable 3+ player lobbies.

## Live Network Profile (Steam Version, AppID 1465360)

Observed traffic of a running SnowRunner host session:

| Layer | Protocol / Port | Remote Endpoints | Role |
|---|---|---|---|
| Signaling / PROS / KSIVA | TCP `11701-11706` | `pphpush.prismray.io`, `pphpres.prismray.io`, `ppsvc.prismray.io`, `prodphdr.prismray.io`, `prod-diag.prismray.io` | Session signaling, presence, push notifications, diagnostics |
| Mod.io | TCP `443` | `g-306.modapi.io` | Mod metadata/auth |
| Valve SDR relays | UDP `27016-27138` | Valve relay pool | Probed briefly on startup only; **not** used for gameplay traffic |
| Gameplay P2P mesh | UDP `48880` (local, multi-destination) | Peers / ICE endpoints | All actual co-op replication, physics sync, and keepalives |

Key takeaways:
- SnowRunner does **not** use dedicated game servers or Steam Datagram Relay for gameplay. All co-op state runs peer-to-peer through Saber's **Redstone** mesh stack on a single UDP socket (typically local port `48880`, within Saber's documented `UDP 48800-48810` / `48800-48900` range).
- During a 2-player session, the host's single UDP socket carries heavily asymmetric upload (host world state to clients, ~10:1 to 17:1 upload-to-download ratio).

## Why Proxy Tunnels and NATs Trigger Drops

### 1. Port-Restricted Cone NAT vs. P2P Mesh Hole-Punching
Most proxy tunnels (Xray/VLESS, Hysteria2, commercial VPNs without port forwarding) preserve Endpoint-Independent Mapping across destinations, but RFC 5780 STUN probes show **Port-Restricted Cone** filtering: unsolicited inbound UDP from a peer that the host has not sent a packet to is dropped.

In a 3+ player mesh, when Peer B joins while Peer A is active, NAT punchthrough and ICE negotiation must succeed across multiple pairs while active gameplay traffic is running. If one peer sits behind Strict/Symmetric NAT or CGNAT and the host is Port-Restricted, hole-punching becomes order-dependent and brittle.

### 2. Shared Exit IP Collisions
When two or more players in the same lobby exit through the same VPN server or share a public IP without working hairpinning/LAN candidate selection, SnowRunner's P2P handshake collides and drops one of the peers.

### 3. Transport-Specific Failure Modes on Proxy Tunnels
- **TCP-tunneled UDP (e.g., VLESS REALITY):** Encapsulating game UDP inside TCP causes head-of-line blocking on any single packet loss between client and proxy server. All SnowRunner UDP packets stall for a full TCP retransmit RTT, which easily trips Redstone's tight receive timeout.
- **QUIC-datagram UDP proxies (e.g., Hysteria2):** QUIC datagrams have a reduced effective payload (~1180 bytes). Larger UDP packets are fragmented by the proxy protocol, and standard Hysteria2 defraggers track only **one `PacketID` at a time**. Interleaved fragmented packets from two peers on the same local UDP socket (`48880`) discard each other's fragments, starving the existing peer during a new player's state-sync burst.
- **No direct virtual LAN preference:** Even when all players share a direct Layer-3 mesh (such as Tailscale or WireGuard), SnowRunner's ICE/STUN flow prefers public reflexive endpoints or fails to prioritize clean private mesh interfaces.
