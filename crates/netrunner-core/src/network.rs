use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

/// IPv4 CIDR prefix used for matching virtual LAN / Tailnet interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
}

impl Ipv4Cidr {
    /// Parses `"a.b.c.d/prefix"` where `prefix` is in `0..=32`.
    #[must_use]
    pub fn parse(input: &str) -> Option<Self> {
        let (ip_str, prefix_str) = input.split_once('/')?;
        let ip: Ipv4Addr = ip_str.parse().ok()?;
        let prefix: u32 = prefix_str.parse().ok()?;
        if prefix > 32 {
            return None;
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX.checked_shl(32 - prefix).unwrap_or(0)
        };
        Some(Self {
            network: u32::from(ip) & mask,
            mask,
        })
    }

    #[must_use]
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }
}

/// Ranks an IPv4 adapter for virtual LAN / Tailnet prioritization (lower rank = higher priority).
///
/// Priority order:
/// 0: Matches user-configured `preferred_cidrs`
/// 1: Tailscale / CGNAT mesh (`100.64.0.0/10`)
/// 2: Known virtual LAN / tunnel adapter description on private RFC1918 IP
/// 3: Standard RFC1918 private LAN IP
/// 4: Other routable IPv4
/// 5: Unassigned (`0.0.0.0`), loopback (`127.0.0.0/8`), or link-local (`169.254.0.0/16`)
#[must_use]
pub fn rank_adapter(ip_str: &str, description: &str, preferred_cidrs: &[Ipv4Cidr]) -> u8 {
    let Ok(ip) = ip_str.trim().parse::<Ipv4Addr>() else {
        return 5;
    };
    if ip.is_unspecified() || ip.is_loopback() || ip.is_link_local() {
        return 5;
    }
    if preferred_cidrs.iter().any(|cidr| cidr.contains(ip)) {
        return 0;
    }
    if is_cgnat_tailnet(ip) {
        return 1;
    }
    if ip.is_private() {
        if is_virtual_lan_adapter(description) {
            return 2;
        }
        return 3;
    }
    4
}

fn is_cgnat_tailnet(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (64..=127).contains(&b)
}

fn is_virtual_lan_adapter(description: &str) -> bool {
    let lower = description.to_ascii_lowercase();
    lower.contains("tailscale")
        || lower.contains("wireguard")
        || lower.contains("wintun")
        || lower.contains("zerotier")
        || lower.contains("radmin")
        || lower.contains("hamachi")
        || lower.contains("tap-windows")
        || lower.contains("amnezia")
        || lower.contains("nebula")
}

/// Proxy/QUIC datagram payload threshold above which proxies like Hysteria2 fragment UDP packets.
pub const PROXY_MTU_WARN_BYTES: usize = 1_180;
const MAX_TRACKED_PEERS: usize = 32;
const SUMMARY_INTERVAL_MS: u64 = 15_000;
const RX_GAP_WARN_MS: u64 = 2_500;
const STORM_WINDOW_MS: u64 = 1_000;
const STORM_PPS_THRESHOLD: u64 = 250;
const STORM_SAMPLE_COOLDOWN_MS: u64 = 5_000;
const STUN_PORT: u16 = 3_478;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelemetryEvent {
    Bound {
        addr: SocketAddrV4,
    },
    NewPeer {
        peer: SocketAddrV4,
        direction: &'static str,
    },
    NewMaxPayload {
        direction: &'static str,
        bytes: usize,
        exceeds_proxy_mtu: bool,
    },
    PeerRxGap {
        peer: SocketAddrV4,
        gap_ms: u64,
    },
    PacketStorm {
        direction: &'static str,
        peer: SocketAddrV4,
        packets_in_window: u64,
        packet_bytes: usize,
        sample: Vec<u8>,
    },
    Summary {
        local_port: Option<u16>,
        peers: usize,
        tx_packets: u64,
        rx_packets: u64,
        tx_bytes: u64,
        rx_bytes: u64,
        max_tx_payload: usize,
        max_rx_payload: usize,
        top_peers: String,
    },
}

impl fmt::Display for TelemetryEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bound { addr } => write!(f, "udp.bind: local_addr={addr}"),
            Self::NewPeer { peer, direction } => {
                write!(f, "udp.peer: addr={peer} first_seen={direction}")
            }
            Self::NewMaxPayload {
                direction,
                bytes,
                exceeds_proxy_mtu,
            } => write!(
                f,
                "udp.max_payload: dir={direction} bytes={bytes} proxy_mtu_risk={exceeds_proxy_mtu}"
            ),
            Self::PeerRxGap { peer, gap_ms } => {
                write!(f, "udp.rx_gap: peer={peer} silence_ms={gap_ms}")
            }
            Self::PacketStorm {
                direction,
                peer,
                packets_in_window,
                packet_bytes,
                sample,
            } => {
                write!(
                    f,
                    "udp.storm: dir={direction} peer={peer} pps={packets_in_window} len={packet_bytes} head="
                )?;
                for byte in sample {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
            Self::Summary {
                local_port,
                peers,
                tx_packets,
                rx_packets,
                tx_bytes,
                rx_bytes,
                max_tx_payload,
                max_rx_payload,
                top_peers,
            } => write!(
                f,
                "udp.summary: port={} peers={peers} tx={tx_packets}pkt/{tx_bytes}B(max={max_tx_payload}B) rx={rx_packets}pkt/{rx_bytes}B(max={max_rx_payload}B) active=[{top_peers}]",
                local_port.map_or_else(|| "?".to_owned(), |p| p.to_string())
            ),
        }
    }
}

#[derive(Debug, Default)]
struct PeerStats {
    tx_packets: u64,
    rx_packets: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    interval_tx: u64,
    interval_rx: u64,
    last_seen_ms: u64,
    last_rx_ms: Option<u64>,
    gap_warned: bool,
    tx_window_start_ms: u64,
    tx_window_count: u64,
    last_storm_log_ms: Option<u64>,
}

#[derive(Debug, Default)]
pub struct UdpTelemetry {
    local_port: Option<u16>,
    peers: BTreeMap<SocketAddrV4, PeerStats>,
    tx_packets: u64,
    rx_packets: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    max_tx_payload: usize,
    max_rx_payload: usize,
    last_summary_ms: u64,
}

impl UdpTelemetry {
    pub fn record_bind(&mut self, addr: SocketAddrV4) -> Option<TelemetryEvent> {
        if addr.port() == 0 {
            return None;
        }
        if self.local_port == Some(addr.port()) {
            return None;
        }
        self.local_port = Some(addr.port());
        Some(TelemetryEvent::Bound { addr })
    }

    pub fn record_send(
        &mut self,
        peer: SocketAddrV4,
        bytes: usize,
        sample: &[u8],
        now_ms: u64,
    ) -> Vec<TelemetryEvent> {
        let mut events = Vec::new();
        self.tx_packets = self.tx_packets.saturating_add(1);
        self.tx_bytes = self.tx_bytes.saturating_add(bytes as u64);

        if bytes > self.max_tx_payload {
            self.max_tx_payload = bytes;
            events.push(TelemetryEvent::NewMaxPayload {
                direction: "tx",
                bytes,
                exceeds_proxy_mtu: bytes > PROXY_MTU_WARN_BYTES,
            });
        }

        self.touch_peer(peer, "tx", bytes, sample, now_ms, &mut events);
        self.maybe_emit_summary(now_ms, &mut events);
        events
    }

    pub fn record_recv(
        &mut self,
        peer: SocketAddrV4,
        bytes: usize,
        sample: &[u8],
        now_ms: u64,
    ) -> Vec<TelemetryEvent> {
        let mut events = Vec::new();
        self.rx_packets = self.rx_packets.saturating_add(1);
        self.rx_bytes = self.rx_bytes.saturating_add(bytes as u64);

        if bytes > self.max_rx_payload {
            self.max_rx_payload = bytes;
            events.push(TelemetryEvent::NewMaxPayload {
                direction: "rx",
                bytes,
                exceeds_proxy_mtu: bytes > PROXY_MTU_WARN_BYTES,
            });
        }

        self.touch_peer(peer, "rx", bytes, sample, now_ms, &mut events);
        self.maybe_emit_summary(now_ms, &mut events);
        events
    }

    fn touch_peer(
        &mut self,
        peer: SocketAddrV4,
        direction: &'static str,
        bytes: usize,
        sample: &[u8],
        now_ms: u64,
        events: &mut Vec<TelemetryEvent>,
    ) {
        let is_new = !self.peers.contains_key(&peer);
        if is_new && self.peers.len() >= MAX_TRACKED_PEERS {
            // Evict the least-recently-active peer so long multi-session play keeps tracking new peers.
            if let Some(oldest) = self
                .peers
                .iter()
                .min_by_key(|(_, stats)| stats.last_seen_ms)
                .map(|(&addr, _)| addr)
            {
                self.peers.remove(&oldest);
            }
        }
        let stats = self.peers.entry(peer).or_default();
        stats.last_seen_ms = now_ms;
        if is_new {
            stats.tx_window_start_ms = now_ms;
            events.push(TelemetryEvent::NewPeer { peer, direction });
        }
        if direction == "tx" {
            stats.tx_packets = stats.tx_packets.saturating_add(1);
            stats.tx_bytes = stats.tx_bytes.saturating_add(bytes as u64);
            stats.interval_tx = stats.interval_tx.saturating_add(1);
            if now_ms.saturating_sub(stats.tx_window_start_ms) >= STORM_WINDOW_MS {
                stats.tx_window_start_ms = now_ms;
                stats.tx_window_count = 1;
            } else {
                stats.tx_window_count = stats.tx_window_count.saturating_add(1);
                let cooled_down = stats
                    .last_storm_log_ms
                    .is_none_or(|prev| now_ms.saturating_sub(prev) >= STORM_SAMPLE_COOLDOWN_MS);
                if stats.tx_window_count >= STORM_PPS_THRESHOLD && cooled_down {
                    stats.last_storm_log_ms = Some(now_ms);
                    events.push(TelemetryEvent::PacketStorm {
                        direction: "tx",
                        peer,
                        packets_in_window: stats.tx_window_count,
                        packet_bytes: bytes,
                        sample: sample[..sample.len().min(32)].to_vec(),
                    });
                }
            }
            if peer.port() != STUN_PORT
                && let Some(last_rx) = stats.last_rx_ms
            {
                let gap = now_ms.saturating_sub(last_rx);
                if gap >= RX_GAP_WARN_MS && !stats.gap_warned {
                    stats.gap_warned = true;
                    events.push(TelemetryEvent::PeerRxGap { peer, gap_ms: gap });
                }
            }
        } else {
            stats.rx_packets = stats.rx_packets.saturating_add(1);
            stats.rx_bytes = stats.rx_bytes.saturating_add(bytes as u64);
            stats.interval_rx = stats.interval_rx.saturating_add(1);
            stats.last_rx_ms = Some(now_ms);
            stats.gap_warned = false;
        }
    }

    fn maybe_emit_summary(&mut self, now_ms: u64, events: &mut Vec<TelemetryEvent>) {
        if now_ms.saturating_sub(self.last_summary_ms) >= SUMMARY_INTERVAL_MS {
            self.last_summary_ms = now_ms;
            let mut active: Vec<(SocketAddrV4, u64, u64)> = self
                .peers
                .iter_mut()
                .filter_map(|(&addr, stats)| {
                    let tx = stats.interval_tx;
                    let rx = stats.interval_rx;
                    stats.interval_tx = 0;
                    stats.interval_rx = 0;
                    (tx > 0 || rx > 0).then_some((addr, tx, rx))
                })
                .collect();
            active.sort_by_key(|a| std::cmp::Reverse(a.1 + a.2));
            let top_peers = active
                .into_iter()
                .take(4)
                .map(|(addr, tx, rx)| format!("{addr}(+{tx}tx/+{rx}rx)"))
                .collect::<Vec<_>>()
                .join(", ");
            events.push(TelemetryEvent::Summary {
                local_port: self.local_port,
                peers: self.peers.len(),
                tx_packets: self.tx_packets,
                rx_packets: self.rx_packets,
                tx_bytes: self.tx_bytes,
                rx_bytes: self.rx_bytes,
                max_tx_payload: self.max_tx_payload,
                max_rx_payload: self.max_rx_payload,
                top_peers,
            });
        }
    }
}
