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
/// Saber's log levels use L3 for Info and L4/L5 for Warning/Error.
#[must_use]
pub fn should_mirror_log(level: u32, category: &str, mirror_all: bool) -> bool {
    if mirror_all || level >= 4 {
        return true;
    }
    let lower = category.to_ascii_lowercase();
    lower.contains("net")
        || lower.contains("redstone")
        || lower.contains("coop")
        || lower.contains("p2p")
        || lower.contains("session")
        || lower.contains("match")
        || lower.contains("pros")
        || lower.contains("eos")
        || lower.contains("hydra")
        || lower.contains("legacylog")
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
    ("RedstoneChannelManager.ReconnectAttempts", true),
    ("RedstoneChannelManager.ReconnectIntervals", true),
    ("RedstoneChannelManager.SecureConnectAttempts", true),
    ("RedstoneChannelManager.MaxChannelCount", true),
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
    ("RedstoneReliableQueue.HighPriorityEstimateBandwidth", true),
    ("RedstoneReliableQueue.LowPriorityEstimateBandwidth", true),
    ("RedstoneSanitizing.DisconnectClientDataErrorCount", true),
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
