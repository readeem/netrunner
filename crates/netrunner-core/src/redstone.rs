/// High-signal `.rdata` anchors whose `.text` RIP-relative xrefs only appear after `.text` unpacks.
pub const UNPACK_PROBES: &[(&str, bool)] = &[
    ("RedstoneGlobals.DebugDisableTimeout", true),
    ("RedstoneChannelManager.ConnectionDropReceiveTimeout", true),
    ("RedstoneGlobals.PacketPayloadSize", true),
    ("MR2/LegacyLog", true),
];

/// Priority Redstone configuration variables targeted for Phase 1 runtime inspection and tuning.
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
    ("RedstoneChannelManager.CongestionPingMs", true),
    ("RedstoneChannelManager.CongestionMinTimeMs", true),
    ("RedstoneDeliveryChannel.ConnectRequestTimeoutMs", true),
    ("RedstoneDeliveryChannel.EstablishTimeoutMs", true),
    ("RedstoneDeliveryConnection.RetainLostPacketsMs", true),
    ("RedstoneDeliveryConnection.TimeoutMinMs", true),
    ("RedstoneDeliveryConnection.TimeoutMinToleranceMs", true),
    ("RedstoneDeliveryConnection.TimeoutDeviations", true),
    ("RedstoneGlobals.DebugDisableTimeout", true),
    ("RedstoneGlobals.EnableIceKeepAlives", true),
    ("RedstoneGlobals.EnableAutoPortForwarding", true),
    ("RedstoneGlobals.IceConnectionTimeoutMs", true),
    ("RedstoneGlobals.PacketPayloadSize", true),
    ("RedstoneGlobals.StunServerUri", true),
    ("RedstoneEndpoints.StunDisableNonRelayed", true),
    ("RedstoneEndpoints.StunDisableSemiRelay", true),
    ("RedstoneEndpoints.StunDisableFullRelay", true),
    ("RedstoneSanitizing.DisconnectClientDataErrorCount", true),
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
