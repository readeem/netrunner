use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::logging::{DEFAULT_MAX_LOG_BYTES, MAX_MAX_LOG_BYTES, MIN_MAX_LOG_BYTES};
use crate::network::Ipv4Cidr;

pub const MAX_CONFIG_BYTES: usize = 64 * 1024;
const MIN_UNPACK_TIMEOUT_MS: u64 = 100;
const MAX_UNPACK_TIMEOUT_MS: u64 = 60_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CvarValue {
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
}

impl fmt::Display for CvarValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool(v) => write!(f, "{v}"),
            Self::Int(v) => write!(f, "{v}"),
            Self::Float(v) => write!(f, "{v}"),
            Self::String(v) => write!(f, "{v:?}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Config {
    pub enabled: bool,
    pub log_file: String,
    pub max_log_bytes: usize,
    pub probe_redstone_surfaces: bool,
    pub apply_cvar_overrides: bool,
    pub mirror_game_logs: bool,
    pub mirror_all_categories: bool,
    pub log_udp_telemetry: bool,
    pub prefer_virtual_lan: bool,
    pub preferred_cidrs: Vec<Ipv4Cidr>,
    pub unpack_timeout_ms: u64,
    pub cvars: BTreeMap<String, CvarValue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    TooLarge { bytes: usize, limit: usize },
    InvalidUtf8,
    Parse(String),
    InvalidLogFile(String),
    InvalidCvarName(String),
    InvalidCidr(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { bytes, limit } => {
                write!(
                    f,
                    "config size {bytes} bytes exceeds limit of {limit} bytes"
                )
            }
            Self::InvalidUtf8 => write!(f, "config is not valid UTF-8"),
            Self::Parse(msg) => write!(f, "failed to parse config TOML: {msg}"),
            Self::InvalidLogFile(name) => {
                write!(
                    f,
                    "log_file {name:?} must be a plain filename without path separators"
                )
            }
            Self::InvalidCvarName(name) => {
                write!(
                    f,
                    "cvar name {name:?} must be an ASCII Redstone.* identifier"
                )
            }
            Self::InvalidCidr(cidr) => {
                write!(f, "preferred_cidrs entry {cidr:?} is not a valid IPv4 CIDR")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    enabled: Option<bool>,
    log_file: Option<String>,
    max_log_bytes: Option<usize>,
    probe_redstone_surfaces: Option<bool>,
    apply_cvar_overrides: Option<bool>,
    mirror_game_logs: Option<bool>,
    mirror_all_categories: Option<bool>,
    log_udp_telemetry: Option<bool>,
    prefer_virtual_lan: Option<bool>,
    preferred_cidrs: Option<Vec<String>>,
    unpack_timeout_ms: Option<u64>,
    #[serde(default)]
    cvars: BTreeMap<String, CvarValue>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            log_file: "netrunner.log".to_owned(),
            max_log_bytes: DEFAULT_MAX_LOG_BYTES,
            probe_redstone_surfaces: true,
            apply_cvar_overrides: true,
            mirror_game_logs: true,
            mirror_all_categories: false,
            log_udp_telemetry: true,
            // Opt-in so mixed virtual-LAN and regular Steam co-op lobbies keep standard ICE ordering.
            prefer_virtual_lan: false,
            preferred_cidrs: Vec::new(),
            unpack_timeout_ms: 15_000,
            cvars: default_cvar_overrides(),
        }
    }
}

impl Config {
    /// Parses a UTF-8 TOML byte slice, enforcing size limits and merging overrides onto defaults.
    ///
    /// # Errors
    /// Returns [`ConfigError`] if the input exceeds [`MAX_CONFIG_BYTES`], is invalid UTF-8/TOML,
    /// contains unknown fields, or specifies an unsafe `log_file` or invalid Redstone cvar name.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ConfigError> {
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge {
                bytes: bytes.len(),
                limit: MAX_CONFIG_BYTES,
            });
        }
        let text = std::str::from_utf8(bytes).map_err(|_| ConfigError::InvalidUtf8)?;
        Self::parse(text)
    }

    /// Parses a TOML configuration string and merges overrides onto defaults.
    ///
    /// # Errors
    /// Returns [`ConfigError`] on malformed TOML, unknown keys, or invalid field values.
    pub fn parse(input: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig =
            toml::from_str(input).map_err(|err| ConfigError::Parse(err.to_string()))?;

        let mut config = Self::default();
        if let Some(enabled) = raw.enabled {
            config.enabled = enabled;
        }
        if let Some(log_file) = raw.log_file {
            validate_log_filename(&log_file)?;
            config.log_file = log_file;
        }
        if let Some(max_log_bytes) = raw.max_log_bytes {
            config.max_log_bytes = if max_log_bytes == 0 {
                0
            } else {
                max_log_bytes.clamp(MIN_MAX_LOG_BYTES, MAX_MAX_LOG_BYTES)
            };
        }
        if let Some(probe) = raw.probe_redstone_surfaces {
            config.probe_redstone_surfaces = probe;
        }
        if let Some(apply) = raw.apply_cvar_overrides {
            config.apply_cvar_overrides = apply;
        }
        if let Some(mirror) = raw.mirror_game_logs {
            config.mirror_game_logs = mirror;
        }
        if let Some(mirror_all) = raw.mirror_all_categories {
            config.mirror_all_categories = mirror_all;
        }
        if let Some(udp_telemetry) = raw.log_udp_telemetry {
            config.log_udp_telemetry = udp_telemetry;
        }
        if let Some(prefer) = raw.prefer_virtual_lan {
            config.prefer_virtual_lan = prefer;
        }
        if let Some(cidrs) = raw.preferred_cidrs {
            let mut parsed = Vec::with_capacity(cidrs.len());
            for entry in cidrs {
                let cidr = Ipv4Cidr::parse(&entry).ok_or(ConfigError::InvalidCidr(entry))?;
                parsed.push(cidr);
            }
            config.preferred_cidrs = parsed;
        }
        if let Some(timeout_ms) = raw.unpack_timeout_ms {
            config.unpack_timeout_ms =
                timeout_ms.clamp(MIN_UNPACK_TIMEOUT_MS, MAX_UNPACK_TIMEOUT_MS);
        }
        for (key, value) in raw.cvars {
            validate_cvar_name(&key)?;
            config.cvars.insert(key, value);
        }
        Ok(config)
    }
}

fn validate_log_filename(name: &str) -> Result<(), ConfigError> {
    let invalid = name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > 128
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.contains('\0');
    if invalid {
        return Err(ConfigError::InvalidLogFile(name.to_owned()));
    }
    Ok(())
}

fn validate_cvar_name(name: &str) -> Result<(), ConfigError> {
    let valid = name.starts_with("Redstone")
        && name.contains('.')
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_');
    if !valid {
        return Err(ConfigError::InvalidCvarName(name.to_owned()));
    }
    Ok(())
}

fn default_cvar_overrides() -> BTreeMap<String, CvarValue> {
    // Stock defaults verified against live SnowRunner memory (build 1.907887.SNOW_DLC_19):
    // - ConnectionDropReceiveTimeout: 12000 ms
    // - ConnectionDropMinActiveTime: 12000 ms
    // - DeathRecoveryTime: 15000 ms
    // - ConnectAttempts: 3, ReconnectAttempts: 4
    // - ConnectRequestTimeoutMs / EstablishTimeoutMs: 16000 ms
    // - RetainLostPacketsMs: 5000 ms
    // - PacketPayloadSize: 1264 B (exceeds ~1180 B QUIC/proxy datagram MTUs)
    // Intentionally NOT overridden: TimeoutMinMs (150 ms RTO floor), InitialTimeout (1000 ms),
    // and IceConnectionTimeoutMs (already 180000 ms).
    BTreeMap::from([
        (
            "RedstoneChannelManager.CongestionPacketRate".to_owned(),
            CvarValue::Int(30),
        ),
        (
            "RedstoneChannelManager.CongestionPingMs".to_owned(),
            CvarValue::Int(800),
        ),
        (
            "RedstoneChannelManager.ConnectionDropReceiveTimeout".to_owned(),
            CvarValue::Int(30_000),
        ),
        (
            "RedstoneChannelManager.ConnectionDropMinActiveTime".to_owned(),
            CvarValue::Int(30_000),
        ),
        (
            "RedstoneChannelManager.DeathRecoveryTime".to_owned(),
            CvarValue::Int(30_000),
        ),
        (
            "RedstoneChannelManager.ConnectAttempts".to_owned(),
            CvarValue::Int(6),
        ),
        (
            "RedstoneChannelManager.ReconnectAttempts".to_owned(),
            CvarValue::Int(10),
        ),
        (
            "RedstoneDeliveryChannel.ConnectRequestTimeoutMs".to_owned(),
            CvarValue::Int(30_000),
        ),
        (
            "RedstoneDeliveryChannel.EstablishTimeoutMs".to_owned(),
            CvarValue::Int(30_000),
        ),
        // Stock 32 pkts/frame allows ~5000 pkt/s runaway storms at ~155 FPS during 3-player joins.
        // Capping to 4 pkts/frame keeps JIP transfers fast while stopping the Host-to-Player-1
        // packet flood that kicks Player 1.
        (
            "RedstoneDeliveryConnection.MaxPacketsToSendPerFrame".to_owned(),
            CvarValue::Int(4),
        ),
        // Stock 10 marks packets lost after only ~62 ms of reordering at high FPS; 20 stays
        // safely within a 32-bit ACK window while covering ~333 ms of reordering at 60 Hz.
        (
            "RedstoneDeliveryConnection.PacketSkippedOutoforderThreshold".to_owned(),
            CvarValue::Int(20),
        ),
        (
            "RedstoneDeliveryConnection.RetainLostPacketsMs".to_owned(),
            CvarValue::Int(15_000),
        ),
        // Stock 100 ms fires false-positive "Channel receive spike" HUD warnings on normal WAN links.
        (
            "RedstoneErrorLogging.ErrorChannelInactivityTime".to_owned(),
            CvarValue::Int(350),
        ),
        // Stock 180 sends one packet per frame per peer (~160 pkt/s each at 160 FPS); 60 Hz
        // matches console/60 FPS smoothness while cutting WAN/TURN packet pressure by ~65%.
        (
            "RedstoneGlobals.DesiredPacketRate".to_owned(),
            CvarValue::Int(60),
        ),
        (
            "RedstoneGlobals.EnableIceKeepAlives".to_owned(),
            CvarValue::Bool(true),
        ),
        (
            "RedstoneGlobals.PacketPayloadSize".to_owned(),
            CvarValue::Int(1_100),
        ),
    ])
}
