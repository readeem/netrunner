#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CvarKind {
    Bool,
    Int32,
    Float32,
    String,
}

impl CvarKind {
    /// Classifies a Saber `apCFG_VAR*` MSVC RTTI descriptor name.
    #[must_use]
    pub fn from_rtti_name(rtti: &str) -> Option<Self> {
        if rtti.contains("apCFG_VAR_IMPL@_N") {
            Some(Self::Bool)
        } else if rtti.contains("apCFG_VAR_IMPL@H") {
            Some(Self::Int32)
        } else if rtti.contains("apCFG_VAR_IMPL@M") {
            Some(Self::Float32)
        } else if rtti.contains("apCFG_VAR_STRING_IMPL") {
            Some(Self::String)
        } else {
            None
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::Int32 => "i32",
            Self::Float32 => "f32",
            Self::String => "string",
        }
    }
}

/// Returns true if a game log category/severity should be mirrored when filtering is enabled.
/// Zero-allocation for hot game-thread detours; suppresses per-packet L1/L2 trace spam,
/// entity spawn chatter, and non-network engine warnings unless `mirror_all` is set.
#[must_use]
pub fn should_mirror_log(level: u32, category: impl AsRef<[u8]>, mirror_all: bool) -> bool {
    let category = category.as_ref();
    if mirror_all {
        return true;
    }
    if level <= 1 {
        return false;
    }
    if level == 2 {
        return is_lifecycle_l2_category(category);
    }
    if level == 3 {
        if contains_ascii_ignore_case(category, b"binlog")
            || category.eq_ignore_ascii_case(b"network/replication/spawn")
            || category.eq_ignore_ascii_case(b"network/stun/send")
        {
            return false;
        }
        return is_coop_category(category);
    }
    // L4/L5 (Warning/Error): keep networking, Redstone, matchmaking, Hydra, PROS, EOS,
    // cross-save, and mod.io errors while dropping noisy asset/localization warnings
    // (such as thousands of `game/strings` duplicate-id warnings on startup).
    is_coop_category(category)
        || contains_ascii_ignore_case(category, b"cross_save")
        || contains_ascii_ignore_case(category, b"modio")
}

fn is_coop_category(category: &[u8]) -> bool {
    const COOP_KEYWORDS: &[&[u8]] = &[
        b"net",
        b"redstone",
        b"coop",
        b"p2p",
        b"session",
        b"match",
        b"pros",
        b"eos",
        b"hydra",
        b"legacylog",
    ];
    COOP_KEYWORDS
        .iter()
        .any(|needle| contains_ascii_ignore_case(category, needle))
}

fn is_lifecycle_l2_category(category: &[u8]) -> bool {
    const LIFECYCLE_L2: &[&[u8]] = &[
        b"network/game_client",
        b"network/game_master",
        b"network/handshake",
        b"network/mesh_host",
    ];
    LIFECYCLE_L2
        .iter()
        .any(|expected| category.eq_ignore_ascii_case(expected))
}

fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

/// High-signal `.rdata` anchors whose `.text` RIP-relative xrefs only appear after `.text` unpacks.
pub const UNPACK_PROBES: &[(&str, bool)] = &[
    ("RedstoneGlobals.DebugDisableTimeout", true),
    ("RedstoneChannelManager.ConnectionDropReceiveTimeout", true),
    ("RedstoneGlobals.PacketPayloadSize", true),
    ("MR2/LegacyLog", true),
];

/// Priority Redstone configuration variables targeted for runtime inspection and tuning.
pub const PRIORITY_CVARS: &[(&str, bool)] = &[
    ("RedstoneChannelManager.ConnectionDropReceiveTimeout", true),
    ("RedstoneChannelManager.ConnectionDropMinActiveTime", true),
    ("RedstoneChannelManager.ConnectionActiveSendTimeout", true),
    ("RedstoneChannelManager.InitialTimeout", true),
    ("RedstoneChannelManager.DeathRecoveryTime", true),
    ("RedstoneChannelManager.HeartbeatSendTimeout", true),
    ("RedstoneChannelManager.ConnectAttempts", true),
    ("RedstoneChannelManager.ConnectIntervals", true),
    ("RedstoneChannelManager.ReconnectAttempts", true),
    ("RedstoneChannelManager.ReconnectIntervals", true),
    ("RedstoneChannelManager.SecureConnectAttempts", true),
    ("RedstoneChannelManager.MaxChannelCount", true),
    (
        "RedstoneChannelManager.MinUndesiredConnectionTimeoutMs",
        true,
    ),
    (
        "RedstoneChannelManager.MaxUndesiredConnectionTimeoutMs",
        true,
    ),
    ("RedstoneChannelManager.BandwidthInterval", true),
    ("RedstoneChannelManager.CongestionPingMs", true),
    ("RedstoneChannelManager.CongestionMinTimeMs", true),
    ("RedstoneChannelManager.CongestionPacketRate", true),
    ("RedstoneChannelManager.LossDetectionWindowSize", true),
    ("RedstoneChannelManager.StreamRttAverageGainFraction", true),
    ("RedstoneDeliveryChannel.ConnectRequestCount", true),
    ("RedstoneDeliveryChannel.ConnectRequestIntervalMs", true),
    ("RedstoneDeliveryChannel.ConnectRequestTimeoutMs", true),
    ("RedstoneDeliveryChannel.EstablishTimeoutMs", true),
    ("RedstoneDeliveryConnection.RetainLostPacketsMs", true),
    ("RedstoneDeliveryConnection.TimeoutMinMs", true),
    ("RedstoneDeliveryConnection.TimeoutMinToleranceMs", true),
    ("RedstoneDeliveryConnection.TimeoutDeviations", true),
    ("RedstoneDeliveryConnection.InitialLatencyVarianceMs", true),
    ("RedstoneDeliveryConnection.LatencyVarianceGain", true),
    ("RedstoneDeliveryConnection.MaxPacketsToSendPerFrame", true),
    (
        "RedstoneDeliveryConnection.PacketSkippedOutoforderThreshold",
        true,
    ),
    (
        "RedstoneDeliveryConnection.DiscardAncientReplySeqThreshold",
        true,
    ),
    ("RedstoneDeliveryConnection.SeqAdvanceRate", true),
    ("RedstoneErrorLogging.ErrorChannelInactivityTime", true),
    ("RedstoneErrorLogging.ErrorCodeIndicationTime", true),
    ("RedstoneErrorLogging.ErrorCodeReportMinPeriod", true),
    ("RedstoneErrorLogging.ErrorUpdateSpikeTime", true),
    ("RedstoneErrorLogging.ErrorUpdateSpikeNackModeTime", true),
    ("RedstoneGlobals.DebugDisableTimeout", true),
    ("RedstoneGlobals.DesiredPacketRate", true),
    ("RedstoneGlobals.EnableIceKeepAlives", true),
    ("RedstoneGlobals.EnableAutoPortForwarding", true),
    ("RedstoneGlobals.IceConnectionTimeoutMs", true),
    ("RedstoneGlobals.PacketPayloadSize", true),
    ("RedstoneGlobals.PacketMaxLabelsSize", true),
    ("RedstoneGlobals.StunServerUri", true),
    ("RedstoneEndpoints.StunDisableNonRelayed", true),
    ("RedstoneEndpoints.StunDisableSemiRelay", true),
    ("RedstoneEndpoints.StunDisableFullRelay", true),
    ("RedstoneQos.QosInterval", true),
    ("RedstoneReliableQueue.HighPriorityEstimateBandwidth", true),
    ("RedstoneReliableQueue.LowPriorityEstimateBandwidth", true),
    ("RedstoneSanitizing.DisconnectClientDataErrorCount", true),
    ("Replication.EventLifetimePackets", true),
    ("Hydra5.EnableVerboseLogging", true),
];

/// Diagnostic, logging, NAT, and disconnect strings used to locate Redstone's runtime hooks.
pub const DIAGNOSTIC_ANCHORS: &[(&str, bool)] = &[
    ("MR2/LegacyLog", true),
    ("OnNodeDisconnected:", false),
    ("JIP node [%d/%d] has been disconnected", false),
    ("disconnected but node is registered", false),
    ("Disconnect client '%u' from mesh network", false),
    ("Session DisconnectPeer() called", false),
    ("Session DisconnectChannel() called", false),
    ("Replication time wrapped.", false),
    ("Data errors limit reached", false),
    ("NatInfo: type %d", false),
    ("REMOTE_CHANNEL_TIMEOUT", true),
    ("CHANNEL_TIMEOUT", true),
];

#[must_use]
pub fn all_probe_anchors() -> Vec<(&'static str, bool)> {
    let mut all = Vec::with_capacity(PRIORITY_CVARS.len() + DIAGNOSTIC_ANCHORS.len());
    all.extend_from_slice(PRIORITY_CVARS);
    all.extend_from_slice(DIAGNOSTIC_ANCHORS);
    all
}
