use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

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
pub struct Config {
    pub enabled: bool,
    pub log_file: String,
    pub probe_redstone_surfaces: bool,
    pub prefer_virtual_lan: bool,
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
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    enabled: Option<bool>,
    log_file: Option<String>,
    probe_redstone_surfaces: Option<bool>,
    prefer_virtual_lan: Option<bool>,
    unpack_timeout_ms: Option<u64>,
    #[serde(default)]
    cvars: BTreeMap<String, CvarValue>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            log_file: "netrunner.log".to_owned(),
            probe_redstone_surfaces: true,
            prefer_virtual_lan: true,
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
        if let Some(probe) = raw.probe_redstone_surfaces {
            config.probe_redstone_surfaces = probe;
        }
        if let Some(prefer) = raw.prefer_virtual_lan {
            config.prefer_virtual_lan = prefer;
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
    BTreeMap::from([
        (
            "RedstoneChannelManager.ConnectionDropReceiveTimeout".to_owned(),
            CvarValue::Float(30.0),
        ),
        (
            "RedstoneChannelManager.InitialTimeout".to_owned(),
            CvarValue::Float(30.0),
        ),
        (
            "RedstoneChannelManager.ReconnectAttempts".to_owned(),
            CvarValue::Int(10),
        ),
        (
            "RedstoneDeliveryChannel.EstablishTimeoutMs".to_owned(),
            CvarValue::Int(30_000),
        ),
        (
            "RedstoneDeliveryConnection.RetainLostPacketsMs".to_owned(),
            CvarValue::Int(15_000),
        ),
        (
            "RedstoneDeliveryConnection.TimeoutMinMs".to_owned(),
            CvarValue::Int(5_000),
        ),
        (
            "RedstoneGlobals.EnableIceKeepAlives".to_owned(),
            CvarValue::Bool(true),
        ),
        (
            "RedstoneGlobals.IceConnectionTimeoutMs".to_owned(),
            CvarValue::Int(30_000),
        ),
        // Stay below ~1180 B QUIC/proxy datagram and VPN tunnel MTUs to avoid fragmentation.
        (
            "RedstoneGlobals.PacketPayloadSize".to_owned(),
            CvarValue::Int(1_100),
        ),
    ])
}
