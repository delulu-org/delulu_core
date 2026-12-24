use crate::error::AppError;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Fundamental add-on namespace type.
/// Delulu partitions add-ons into local (native process RPC), http (remote service), js (sandboxed QuickJS), and stremio (bridged Stremio addons).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AddonType {
    #[serde(rename = "local")]
    Local,
    #[serde(rename = "http")]
    Http,
    #[serde(rename = "js")]
    Js,
    #[serde(rename = "stremio")]
    Stremio,
}

impl AddonType {
    /// Return the canonical string identifier for the add-on type.
    pub const fn as_str(&self) -> &'static str {
        match self {
            AddonType::Local => "local",
            AddonType::Http => "http",
            AddonType::Js => "js",
            AddonType::Stremio => "stremio",
        }
    }
}

impl fmt::Display for AddonType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl FromStr for AddonType {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(AddonType::Local),
            "http" => Ok(AddonType::Http),
            "js" => Ok(AddonType::Js),
            "stremio" => Ok(AddonType::Stremio),
            other => Err(AppError::InvalidAddonType(other.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_addon_type_parsing_and_formatting() {
        assert_eq!("local".parse::<AddonType>().unwrap(), AddonType::Local);
        assert_eq!("HTTP".parse::<AddonType>().unwrap(), AddonType::Http);
        assert_eq!("js".parse::<AddonType>().unwrap(), AddonType::Js);
        assert_eq!("JS".parse::<AddonType>().unwrap(), AddonType::Js);
        assert_eq!("stremio".parse::<AddonType>().unwrap(), AddonType::Stremio);
        assert_eq!("STREMIO".parse::<AddonType>().unwrap(), AddonType::Stremio);
        assert!("invalid".parse::<AddonType>().is_err());

        assert_eq!(AddonType::Local.to_string(), "local");
        assert_eq!(AddonType::Http.to_string(), "http");
        assert_eq!(AddonType::Js.to_string(), "js");
        assert_eq!(AddonType::Stremio.to_string(), "stremio");
    }

    #[test]
    fn test_addon_type_serde_roundtrip() {
        let serialized = serde_json::to_string(&AddonType::Local).unwrap();
        assert_eq!(serialized, "\"local\"");
        let deserialized: AddonType = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized, AddonType::Local);

        let serialized_js = serde_json::to_string(&AddonType::Js).unwrap();
        assert_eq!(serialized_js, "\"js\"");
        let deserialized_js: AddonType = serde_json::from_str(&serialized_js).unwrap();
        assert_eq!(deserialized_js, AddonType::Js);
    }
}
