use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

/// Minimal request metadata extracted from the XML preamble before full body buffering.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestMetadata {
    pub raw_alias: String,
    pub alias: String,
    pub method: Option<String>,
    pub platform_version: Option<String>,
}

/// Full normalized request context passed to validators.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestContext {
    pub raw_alias: String,
    pub alias: String,
    pub method: String,
    pub platform_version: Option<String>,
    pub user: Option<String>,
    pub comment: String,
    pub old_comment: Option<String>,
    pub config_version: Option<String>,
    pub label: Option<String>,
    pub label_comment: Option<String>,
}

impl RequestContext {
    /// Normalizes a comment-like text field using 1C `СокрЛП` semantics (Unicode whitespace trim).
    pub fn normalize_text(value: &str) -> String {
        value.trim().to_string()
    }

    /// Normalizes a repository alias to lowercase for rule matching.
    pub fn normalize_alias(raw_alias: &str) -> String {
        raw_alias.to_lowercase()
    }

    /// Applies canonical normalization in-place (`alias` lowercased, `comment`/`old_comment`/`label_comment` trimmed; `label` kept untrimmed).
    pub fn normalize_in_place(&mut self) {
        self.alias = Self::normalize_alias(&self.raw_alias);
        self.comment = Self::normalize_text(&self.comment);
        self.old_comment = self.old_comment.as_deref().map(Self::normalize_text);
        self.label_comment = self.label_comment.as_deref().map(Self::normalize_text);
    }
}

/// Result of evaluating a validator or rule pipeline against a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationOutcome {
    Allow,
    Reject { rule_id: String, message: String },
}

/// Errors produced by individual validators during evaluation or loading.
#[derive(Debug, thiserror::Error)]
pub enum ValidatorError {
    #[error("validator I/O error: {0}")]
    Io(String),
    #[error("validator config error: {0}")]
    Config(String),
    #[error("validator timeout: {0}")]
    Timeout(String),
}

/// Resolved upstream crserver target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTarget {
    pub name: String,
    pub addr: SocketAddr,
}

/// 4-component 1C platform version `(M, m, p, b)`.
///
/// Incomplete version strings such as `"8.3"` are right-padded with zeros (`(8, 3, 0, 0)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformVersion(pub u32, pub u32, pub u32, pub u32);

impl PlatformVersion {
    /// Parses a 1..4 component decimal version string and also returns the number of explicit segments.
    pub fn parse_with_segment_count(s: &str) -> Result<(Self, usize), String> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err("empty platform version".to_string());
        }
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.is_empty() || parts.len() > 4 {
            return Err(format!(
                "invalid platform version '{trimmed}': expected 1 to 4 segments"
            ));
        }
        let mut nums = [0u32; 4];
        for (idx, part) in parts.iter().enumerate() {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!(
                    "invalid platform version '{trimmed}': non-numeric or empty segment '{part}'"
                ));
            }
            nums[idx] = part.parse::<u32>().map_err(|e| {
                format!("invalid platform version '{trimmed}': segment '{part}' overflow ({e})")
            })?;
        }
        Ok((
            PlatformVersion(nums[0], nums[1], nums[2], nums[3]),
            parts.len(),
        ))
    }
}

impl FromStr for PlatformVersion {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_with_segment_count(s).map(|(v, _)| v)
    }
}

impl fmt::Display for PlatformVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0, self.1, self.2, self.3)
    }
}

/// Failure handling policy for validators and rule errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FailMode {
    #[default]
    FailClosed,
    FailOpen,
}

/// Policy when no route matches or `platform_version` is missing/invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UnknownVersionPolicy {
    #[default]
    Fallback,
    Reject,
}

/// Route matching strategy for `[[routing.routes]]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchType {
    Exact,
    Prefix,
    #[serde(alias = "semver")]
    Range,
}

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Pretty,
    Json,
}

/// Log file rotation policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LogRotation {
    #[default]
    Daily,
    Never,
}

/// Stop-file text encoding policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StopFileEncoding {
    #[default]
    Auto,
    Utf8,
    Cp1251,
}

/// Declarative rule kind in `rules.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleType {
    StopFile,
    CommentRegex,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_version_parses_and_pads_segments() {
        assert_eq!(
            PlatformVersion::parse_with_segment_count("8").unwrap(),
            (PlatformVersion(8, 0, 0, 0), 1)
        );
        assert_eq!(
            PlatformVersion::parse_with_segment_count("8.3").unwrap(),
            (PlatformVersion(8, 3, 0, 0), 2)
        );
        assert_eq!(
            PlatformVersion::parse_with_segment_count("8.3.22").unwrap(),
            (PlatformVersion(8, 3, 22, 0), 3)
        );
        assert_eq!(
            PlatformVersion::parse_with_segment_count("8.3.22.2143").unwrap(),
            (PlatformVersion(8, 3, 22, 2143), 4)
        );
        assert!(PlatformVersion(8, 3, 22, 0) < PlatformVersion(8, 3, 22, 2143));
    }

    #[test]
    fn platform_version_rejects_invalid_inputs() {
        for bad in ["", "8.3.22.1.0", "8..22", "8.3a.22", "+8.3", "4294967296.0"] {
            assert!(bad.parse::<PlatformVersion>().is_err(), "expected err for {bad}");
        }
    }

    #[test]
    fn request_context_normalization_preserves_label_whitespace() {
        let mut ctx = RequestContext {
            raw_alias: "Разработка/ERP".to_string(),
            alias: String::new(),
            method: "DevDepot_changeVersion".to_string(),
            platform_version: Some("8.3.22.2143".to_string()),
            user: Some("ivanov".to_string()),
            comment: "  ONE-1\n  ".to_string(),
            old_comment: Some(" old \r\n".to_string()),
            config_version: Some("1.0.0.1".to_string()),
            label: Some("  Метка  ".to_string()),
            label_comment: Some("  коммент  ".to_string()),
        };
        ctx.normalize_in_place();
        assert_eq!(ctx.alias, "разработка/erp");
        assert_eq!(ctx.comment, "ONE-1");
        assert_eq!(ctx.old_comment.as_deref(), Some("old"));
        assert_eq!(ctx.label.as_deref(), Some("  Метка  "));
        assert_eq!(ctx.label_comment.as_deref(), Some("коммент"));
    }
}
