//! Reading a network's `config.yaml` into a [`Config`].
//!
//! The file is the flat `KEY: value` list every consensus client reads, with two keys whose
//! value is a list of small maps (`BLOB_SCHEDULE`, `GAS_LIMIT_SCHEDULE`). Only that subset of
//! YAML is read. A key this build does not know is skipped, as the specification asks of a
//! client reading a newer file; a known key with a value that does not parse is an error.

use verity_ssz::{ByteVector, U256};

use crate::config::{BlobScheduleEntry, Config, GasLimitScheduleEntry};

/// Why a configuration file was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The value of `key` is not of the field's type.
    Value { key: String, value: String },
    /// A line that is neither `KEY: value` nor part of a schedule.
    Line(String),
    /// The file is for another preset than the one this build was compiled for.
    Preset { file: String, build: &'static str },
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Value { key, value } => write!(f, "config: {key} cannot be {value:?}"),
            Self::Line(line) => write!(f, "config: cannot read line {line:?}"),
            Self::Preset { file, build } => {
                write!(
                    f,
                    "config: file is for preset {file:?}, this build is {build:?}"
                )
            }
        }
    }
}

impl std::error::Error for ConfigError {}

fn bad(key: &str, raw: &str) -> ConfigError {
    ConfigError::Value {
        key: key.to_owned(),
        value: raw.to_owned(),
    }
}

fn unquote(raw: &str) -> &str {
    let raw = raw.trim();
    raw.strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
        .or_else(|| raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')))
        .unwrap_or(raw)
}

pub(crate) fn parse_u64(key: &str, raw: &str) -> Result<u64, ConfigError> {
    unquote(raw).parse().map_err(|_| bad(key, raw))
}

pub(crate) fn parse_bytes<const N: usize>(
    key: &str,
    raw: &str,
) -> Result<ByteVector<N>, ConfigError> {
    let hex = unquote(raw)
        .strip_prefix("0x")
        .ok_or_else(|| bad(key, raw))?;
    if hex.len() != N * 2 || !hex.is_ascii() {
        return Err(bad(key, raw));
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| bad(key, raw))?;
    }
    Ok(ByteVector(out))
}

/// A decimal integer below 2^256, as its 32 little-endian bytes.
pub(crate) fn parse_u256(key: &str, raw: &str) -> Result<U256, ConfigError> {
    let digits = unquote(raw);
    if digits.is_empty() {
        return Err(bad(key, raw));
    }
    let mut out = [0u8; 32];
    for digit in digits.bytes() {
        if !digit.is_ascii_digit() {
            return Err(bad(key, raw));
        }
        let mut carry = u16::from(digit - b'0');
        for byte in &mut out {
            let next = u16::from(*byte) * 10 + carry;
            *byte = (next & 0xff) as u8;
            carry = next >> 8;
        }
        if carry != 0 {
            return Err(bad(key, raw));
        }
    }
    Ok(U256(out))
}

impl Config {
    /// The configuration `yaml` describes, starting from `self` for the keys it leaves out.
    pub fn with_yaml(mut self, yaml: &str) -> Result<Self, ConfigError> {
        let mut lines = yaml.lines().peekable();
        while let Some(line) = lines.next() {
            let line = line.split(" #").next().unwrap_or(line).trim_end();
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let (key, raw) = line
                .split_once(':')
                .ok_or_else(|| ConfigError::Line(line.into()))?;
            if key.starts_with([' ', '-']) {
                return Err(ConfigError::Line(line.into()));
            }
            let raw = raw.trim();
            if key == "PRESET_BASE" {
                if unquote(raw) != self.preset_base {
                    return Err(ConfigError::Preset {
                        file: unquote(raw).to_owned(),
                        build: self.preset_base,
                    });
                }
                continue;
            }
            if key == "BLOB_SCHEDULE" || key == "GAS_LIMIT_SCHEDULE" {
                // `[]`, or one `- A: x` / `  B: y` pair of lines for each entry.
                let mut entries: Vec<[(String, u64); 2]> = Vec::new();
                if raw != "[]" {
                    if !raw.is_empty() {
                        return Err(bad(key, raw));
                    }
                    while let Some(first) = lines.next_if(|l| l.trim_start().starts_with('-')) {
                        let second = lines
                            .next()
                            .ok_or_else(|| ConfigError::Line(first.into()))?;
                        let mut pair = Vec::with_capacity(2);
                        for item in [first.trim_start().trim_start_matches('-'), second] {
                            let (name, value) = item
                                .split_once(':')
                                .ok_or_else(|| ConfigError::Line(item.into()))?;
                            pair.push((name.trim().to_owned(), parse_u64(key, value)?));
                        }
                        let second = pair.pop().ok_or_else(|| bad(key, raw))?;
                        let first = pair.pop().ok_or_else(|| bad(key, raw))?;
                        entries.push([first, second]);
                    }
                }
                let field = |entry: &[(String, u64); 2], name: &str| {
                    entry
                        .iter()
                        .find(|(n, _)| n == name)
                        .map(|(_, v)| *v)
                        .ok_or_else(|| bad(key, name))
                };
                if key == "BLOB_SCHEDULE" {
                    self.blob_schedule = entries
                        .iter()
                        .map(|e| {
                            Ok(BlobScheduleEntry {
                                epoch: field(e, "EPOCH")?,
                                max_blobs_per_block: field(e, "MAX_BLOBS_PER_BLOCK")?,
                            })
                        })
                        .collect::<Result<_, ConfigError>>()?;
                } else {
                    self.gas_limit_schedule = entries
                        .iter()
                        .map(|e| {
                            Ok(GasLimitScheduleEntry {
                                epoch: field(e, "EPOCH")?,
                                gas_limit: field(e, "GAS_LIMIT")?,
                            })
                        })
                        .collect::<Result<_, ConfigError>>()?;
                }
                continue;
            }
            self.set_scalar(key, raw)?;
        }
        Ok(self)
    }

    /// The configuration of this build's preset: `configs/mainnet.yaml` or
    /// `configs/minimal.yaml`.
    pub fn preset() -> Self {
        #[cfg(not(feature = "minimal"))]
        return Self::mainnet();
        #[cfg(feature = "minimal")]
        return Self::minimal();
    }
}
