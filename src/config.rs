use crate::types::{
    FailMode, LogFormat, LogRotation, MatchType, PlatformVersion, RuleType, StopFileEncoding,
    UnknownVersionPolicy,
};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

const REGEX_SIZE_LIMIT_BYTES: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML in '{path}': {source}")]
    Toml {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error("invalid configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Default)]
pub struct ConfigValidationReport {
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

impl ConfigValidationReport {
    pub fn is_ok(&self, strict: bool) -> bool {
        self.errors.is_empty() && (!strict || self.warnings.is_empty())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub max_connections: usize,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
    pub upstream_read_timeout_ms: u64,
    pub write_timeout_ms: u64,
    pub idle_timeout_ms: u64,
    pub storage_idle_timeout_ms: u64,
    pub client_probe_interval_ms: u64,
    pub half_close_grace_ms: u64,
    pub shutdown_grace_ms: u64,
    pub max_header_bytes: usize,
    pub max_memory_body_bytes: usize,
    pub max_total_body_memory_bytes: usize,
    pub max_request_body_bytes: u64,
    pub max_total_spool_bytes: usize,
    pub quota_wait_timeout_ms: u64,
    pub max_xml_preamble_bytes: usize,
    pub max_xml_field_bytes: usize,
    pub max_xml_depth: usize,
    pub temp_dir: PathBuf,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:2555".parse().expect("valid default listen addr"),
            max_connections: 256,
            connect_timeout_ms: 5_000,
            read_timeout_ms: 30_000,
            upstream_read_timeout_ms: 1_800_000,
            write_timeout_ms: 30_000,
            idle_timeout_ms: 600_000,
            storage_idle_timeout_ms: 60_000,
            client_probe_interval_ms: 300_000,
            half_close_grace_ms: 30_000,
            shutdown_grace_ms: 10_000,
            max_header_bytes: 65_536,
            max_memory_body_bytes: 67_108_864,
            max_total_body_memory_bytes: 536_870_912,
            max_request_body_bytes: 2_147_483_648,
            max_total_spool_bytes: 4_294_967_296,
            quota_wait_timeout_ms: 1_000,
            max_xml_preamble_bytes: 65_536,
            max_xml_field_bytes: 65_536,
            max_xml_depth: 32,
            temp_dir: PathBuf::from("temp"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceConfig {
    pub name: String,
    pub display_name: String,
    pub description: String,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            name: "OproxyService".to_string(),
            display_name: "1C Storage Proxy (oproxy-rs)".to_string(),
            description: "TCP-прокси и диспетчер сервера хранилища конфигураций 1С".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: String,
    pub format: LogFormat,
    pub file: Option<PathBuf>,
    pub rotation: LogRotation,
    pub max_files: usize,
    #[serde(skip)]
    pub format_configured: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            format: LogFormat::Pretty,
            file: None,
            rotation: LogRotation::Daily,
            max_files: 14,
            format_configured: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub health_path: String,
    pub ready_path: String,
    pub metrics_path: String,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "127.0.0.1:9090"
                .parse()
                .expect("valid default telemetry addr"),
            health_path: "/healthz".to_string(),
            ready_path: "/readyz".to_string(),
            metrics_path: "/metrics".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ValidatorsConfig {
    pub rules_file: PathBuf,
    pub hot_reload: bool,
    pub strict_reload: bool,
    pub reload_debounce_ms: u64,
    pub on_error: FailMode,
}

impl Default for ValidatorsConfig {
    fn default() -> Self {
        Self {
            rules_file: PathBuf::from("rules.toml"),
            hot_reload: true,
            strict_reload: false,
            reload_debounce_ms: 300,
            on_error: FailMode::FailClosed,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    pub name: String,
    pub match_type: MatchType,
    pub pattern: String,
    pub upstream: SocketAddr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingConfig {
    pub unknown_version_policy: UnknownVersionPolicy,
    pub fallback_upstream: Option<SocketAddr>,
    pub routes: Vec<RouteConfig>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            unknown_version_policy: UnknownVersionPolicy::Fallback,
            fallback_upstream: None,
            routes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub service: ServiceConfig,
    pub logging: LoggingConfig,
    pub telemetry: TelemetryConfig,
    pub validators: ValidatorsConfig,
    pub routing: RoutingConfig,
    #[serde(skip)]
    pub config_dir: PathBuf,
}

impl AppConfig {
    pub fn server(&self) -> &ServerConfig {
        &self.server
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let (cfg, _) = Self::load_with_warnings(path)?;
        Ok(cfg)
    }

    pub fn load_with_warnings(path: &Path) -> Result<(Self, Vec<String>), ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        Self::from_toml_str(&raw, &base_dir, path)
    }

    pub fn from_toml_str(
        raw: &str,
        config_dir: &Path,
        source_path: &Path,
    ) -> Result<(Self, Vec<String>), ConfigError> {
        let value: toml::Value = toml::from_str(raw).map_err(|source| ConfigError::Toml {
            path: source_path.to_path_buf(),
            source: Box::new(source),
        })?;
        let warnings = detect_unknown_app_keys(&value);
        let mut cfg: AppConfig = toml::from_str(raw).map_err(|source| ConfigError::Toml {
            path: source_path.to_path_buf(),
            source: Box::new(source),
        })?;
        cfg.config_dir = config_dir.to_path_buf();
        cfg.logging.format_configured = value
            .get("logging")
            .and_then(|v| v.as_table())
            .is_some_and(|t| t.contains_key("format"));
        cfg.resolve_paths();
        Ok((cfg, warnings))
    }

    /// Resolves relative paths inside `config.toml` against `self.config_dir`.
    pub fn resolve_paths(&mut self) {
        self.server.temp_dir = resolve_relative_path(&self.config_dir, &self.server.temp_dir);
        self.validators.rules_file =
            resolve_relative_path(&self.config_dir, &self.validators.rules_file);
        if let Some(ref log_file) = self.logging.file {
            self.logging.file = Some(resolve_relative_path(&self.config_dir, log_file));
        }
    }

    /// Resolves an overridden `rules_file` path relative to the current working directory if relative.
    pub fn set_rules_override(&mut self, rules_path: PathBuf) {
        self.validators.rules_file = rules_path;
    }

    /// Validates semantic invariants of `AppConfig` and (optionally) `RulesConfig`.
    pub fn validate(&self, rules: Option<&RulesConfig>) -> ConfigValidationReport {
        let mut report = ConfigValidationReport::default();

        if self.server.max_connections == 0 {
            report
                .errors
                .push("server.max_connections must be > 0".to_string());
        } else if self.server.max_connections > tokio::sync::Semaphore::MAX_PERMITS {
            report.errors.push(format!(
                "server.max_connections ({}) exceeds Semaphore::MAX_PERMITS ({})",
                self.server.max_connections,
                tokio::sync::Semaphore::MAX_PERMITS
            ));
        }
        if self.server.max_header_bytes == 0 {
            report
                .errors
                .push("server.max_header_bytes must be > 0".to_string());
        }
        if self.server.max_memory_body_bytes == 0 {
            report
                .errors
                .push("server.max_memory_body_bytes must be > 0".to_string());
        }
        if self.server.max_total_body_memory_bytes == 0 {
            report
                .errors
                .push("server.max_total_body_memory_bytes must be > 0".to_string());
        } else if self
            .server
            .max_total_body_memory_bytes
            .div_ceil(1024 * 1024)
            > tokio::sync::Semaphore::MAX_PERMITS
        {
            report.errors.push(
                "server.max_total_body_memory_bytes exceeds Semaphore::MAX_PERMITS MiB quanta"
                    .to_string(),
            );
        }
        if self.server.max_request_body_bytes == 0 {
            report
                .errors
                .push("server.max_request_body_bytes must be > 0".to_string());
        }
        if self.server.max_total_spool_bytes == 0 {
            report
                .errors
                .push("server.max_total_spool_bytes must be > 0".to_string());
        } else if self.server.max_total_spool_bytes.div_ceil(1024 * 1024)
            > tokio::sync::Semaphore::MAX_PERMITS
        {
            report.errors.push(
                "server.max_total_spool_bytes exceeds Semaphore::MAX_PERMITS MiB quanta"
                    .to_string(),
            );
        }
        if self.server.max_xml_preamble_bytes == 0 {
            report
                .errors
                .push("server.max_xml_preamble_bytes must be > 0".to_string());
        }
        if self.server.max_xml_field_bytes == 0 {
            report
                .errors
                .push("server.max_xml_field_bytes must be > 0".to_string());
        }
        if self.server.max_xml_depth == 0 {
            report
                .errors
                .push("server.max_xml_depth must be > 0".to_string());
        }
        if self.server.shutdown_grace_ms == 0 {
            report
                .errors
                .push("server.shutdown_grace_ms must be > 0".to_string());
        } else if self.server.shutdown_grace_ms.saturating_add(2000) > u32::MAX as u64 {
            report.errors.push(format!(
                "server.shutdown_grace_ms ({}) + 2000 exceeds u32::MAX ms for Windows SCM wait_hint",
                self.server.shutdown_grace_ms
            ));
        }

        if self.telemetry.enabled {
            let mut tel_paths = HashSet::new();
            for (field, raw, default_p) in [
                ("telemetry.health_path", &self.telemetry.health_path, "/healthz"),
                ("telemetry.ready_path", &self.telemetry.ready_path, "/readyz"),
                ("telemetry.metrics_path", &self.telemetry.metrics_path, "/metrics"),
            ] {
                let norm = normalize_telemetry_path(raw, default_p);
                if let Err(err) = validate_telemetry_route_syntax(&norm) {
                    report.errors.push(format!("{field} '{norm}' is invalid: {err}"));
                }
                if !tel_paths.insert(norm.clone()) {
                    report.errors.push(format!(
                        "{field} resolves to duplicate telemetry route '{norm}'"
                    ));
                }
            }
        }

        if !matches!(
            self.logging.level.to_ascii_lowercase().as_str(),
            "error" | "warn" | "info" | "debug" | "trace"
        ) {
            report.errors.push(format!(
                "logging.level '{}' is invalid (expected error|warn|info|debug|trace)",
                self.logging.level
            ));
        }

        if self.routing.unknown_version_policy == UnknownVersionPolicy::Fallback
            && self.routing.fallback_upstream.is_none()
        {
            report.errors.push(
                "routing.fallback_upstream is required when unknown_version_policy = \"fallback\""
                    .to_string(),
            );
        }

        let mut seen_routes = HashSet::new();
        for (idx, route) in self.routing.routes.iter().enumerate() {
            if route.name.trim().is_empty() {
                report
                    .errors
                    .push(format!("routing.routes[{idx}].name must not be empty"));
            }
            let norm_pattern = normalize_route_key(route.match_type, &route.pattern);
            let route_key = (
                format!("{:?}", route.match_type),
                norm_pattern.clone(),
            );
            if !seen_routes.insert(route_key) {
                report.errors.push(format!(
                    "duplicate route in routing.routes[{idx}] ('{}': {:?} '{}')",
                    route.name, route.match_type, route.pattern
                ));
            }
            if let Err(err) = validate_route_pattern(route.match_type, &route.pattern) {
                report.errors.push(format!(
                    "routing.routes[{idx}] ('{}') invalid pattern '{}': {err}",
                    route.name, route.pattern
                ));
            }
        }

        if !self.validators.rules_file.exists() {
            report.errors.push(format!(
                "validators.rules_file '{}' does not exist",
                self.validators.rules_file.display()
            ));
        } else if let Err(err) = std::fs::File::open(&self.validators.rules_file) {
            report.errors.push(format!(
                "validators.rules_file '{}' is not readable: {err}",
                self.validators.rules_file.display()
            ));
        }

        if let Err(err) = check_dir_writable(&self.server.temp_dir) {
            report.errors.push(format!(
                "server.temp_dir '{}' is not writable: {err}",
                self.server.temp_dir.display()
            ));
        }

        if let Some(ref log_file) = self.logging.file {
            if log_file.is_dir() || log_file.file_name().is_none() {
                report.errors.push(format!(
                    "logging.file '{}' must be a file path, not a directory",
                    log_file.display()
                ));
            } else if let Some(parent) = log_file.parent().filter(|p| !p.as_os_str().is_empty()) {
                if let Err(err) = check_dir_writable(parent) {
                    report.errors.push(format!(
                        "logging.file parent directory '{}' is not writable: {err}",
                        parent.display()
                    ));
                }
            }
        }

        if let Some(rules_cfg) = rules {
            rules_cfg.validate_into(&mut report);
        }

        report
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RulesDefaults {
    pub stop_dir: PathBuf,
    pub stop_file_encoding: StopFileEncoding,
    pub default_stop_message: String,
    pub fail_mode: Option<FailMode>,
    pub case_insensitive: bool,
}

impl Default for RulesDefaults {
    fn default() -> Self {
        Self {
            stop_dir: PathBuf::from("stop-files"),
            stop_file_encoding: StopFileEncoding::Auto,
            default_stop_message: "Администратор запретил помещать объекты в хранилище"
                .to_string(),
            fail_mode: None,
            case_insensitive: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleConfig {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(rename = "type")]
    pub rule_type: RuleType,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default = "default_all_aliases")]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub users: Vec<String>,
    #[serde(default)]
    pub exclude_users: Vec<String>,
    #[serde(default)]
    pub platform_versions: Vec<String>,
    #[serde(default)]
    pub fail_mode: Option<FailMode>,

    // stop_file fields
    #[serde(default)]
    pub stop_dir: Option<PathBuf>,
    #[serde(default)]
    pub stop_file_encoding: Option<StopFileEncoding>,
    #[serde(default)]
    pub default_stop_message: Option<String>,
    #[serde(default)]
    pub case_insensitive: Option<bool>,

    // comment_regex fields
    #[serde(default)]
    pub prefixes_file: Option<PathBuf>,
    #[serde(default)]
    pub prefixes: Vec<String>,
    #[serde(default)]
    pub pattern_template: Option<String>,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub negate: bool,
    #[serde(default = "default_true")]
    pub allow_empty_prefixes: bool,
    #[serde(default)]
    pub error_message: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_all_aliases() -> Vec<String> {
    vec!["*".to_string()]
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RulesConfig {
    pub defaults: RulesDefaults,
    pub rules: Vec<RuleConfig>,
    #[serde(skip)]
    pub base_dir: PathBuf,
}

impl RulesConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let (cfg, _) = Self::load_with_warnings(path)?;
        Ok(cfg)
    }

    pub fn load_with_warnings(path: &Path) -> Result<(Self, Vec<String>), ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        Self::from_toml_str(&raw, &base_dir, path)
    }

    pub fn from_toml_str(
        raw: &str,
        base_dir: &Path,
        source_path: &Path,
    ) -> Result<(Self, Vec<String>), ConfigError> {
        let value: toml::Value = toml::from_str(raw).map_err(|source| ConfigError::Toml {
            path: source_path.to_path_buf(),
            source: Box::new(source),
        })?;
        let warnings = detect_unknown_rules_keys(&value);
        let mut cfg: RulesConfig = toml::from_str(raw).map_err(|source| ConfigError::Toml {
            path: source_path.to_path_buf(),
            source: Box::new(source),
        })?;
        cfg.base_dir = base_dir.to_path_buf();
        cfg.resolve_paths();
        Ok((cfg, warnings))
    }

    pub fn resolve_paths(&mut self) {
        self.defaults.stop_dir = resolve_relative_path(&self.base_dir, &self.defaults.stop_dir);
        for rule in &mut self.rules {
            if let Some(ref sd) = rule.stop_dir {
                rule.stop_dir = Some(resolve_relative_path(&self.base_dir, sd));
            }
            if let Some(ref pf) = rule.prefixes_file {
                rule.prefixes_file = Some(resolve_relative_path(&self.base_dir, pf));
            }
        }
    }

    pub fn validate(&self) -> ConfigValidationReport {
        let mut report = ConfigValidationReport::default();
        self.validate_into(&mut report);
        report
    }

    pub fn validate_into(&self, report: &mut ConfigValidationReport) {
        let mut seen_ids = HashSet::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.id.trim().is_empty() {
                report
                    .errors
                    .push(format!("rules[{idx}].id must not be empty"));
            } else if !seen_ids.insert(rule.id.clone()) {
                report
                    .errors
                    .push(format!("duplicate rule id '{}' at rules[{idx}]", rule.id));
            }

            match rule.rule_type {
                RuleType::StopFile => {
                    let stop_dir = rule
                        .stop_dir
                        .as_deref()
                        .unwrap_or(&self.defaults.stop_dir);
                    if !stop_dir.exists() {
                        report.warnings.push(format!(
                            "rule '{}' stop_dir '{}' does not exist",
                            rule.id,
                            stop_dir.display()
                        ));
                    } else if let Err(err) = std::fs::read_dir(stop_dir) {
                        report.errors.push(format!(
                            "rule '{}' stop_dir '{}' is not readable: {err}",
                            rule.id,
                            stop_dir.display()
                        ));
                    }
                }
                RuleType::CommentRegex => {
                    if rule.pattern.is_none() && rule.pattern_template.is_none() {
                        report.errors.push(format!(
                            "rule '{}' (comment_regex) must specify either 'pattern' or 'pattern_template'",
                            rule.id
                        ));
                    }
                    if let Some(ref pattern) = rule.pattern {
                        if let Err(err) = RegexBuilder::new(pattern)
                            .size_limit(REGEX_SIZE_LIMIT_BYTES)
                            .build()
                        {
                            report.errors.push(format!(
                                "rule '{}' invalid regex pattern: {err}",
                                rule.id
                            ));
                        }
                    }
                    let mut resolved_prefixes: Vec<String> = rule
                        .prefixes
                        .iter()
                        .map(|p| p.trim().to_string())
                        .filter(|p| !p.is_empty())
                        .collect();
                    if let Some(ref pf) = rule.prefixes_file {
                        if !pf.exists() {
                            report.errors.push(format!(
                                "rule '{}' prefixes_file '{}' does not exist",
                                rule.id,
                                pf.display()
                            ));
                        } else {
                            match std::fs::read_to_string(pf) {
                                Ok(content) => {
                                    let stripped =
                                        content.strip_prefix('\u{FEFF}').unwrap_or(&content);
                                    for line in stripped.lines() {
                                        let t = line.trim();
                                        if t.is_empty() || t.starts_with('#') {
                                            continue;
                                        }
                                        resolved_prefixes.push(t.to_string());
                                    }
                                }
                                Err(err) => {
                                    report.errors.push(format!(
                                        "rule '{}' prefixes_file '{}' is not readable/valid UTF-8: {err}",
                                        rule.id,
                                        pf.display()
                                    ));
                                }
                            }
                        }
                    }
                    if resolved_prefixes.len() > 256 {
                        report.errors.push(format!(
                            "rule '{}' has {} prefixes (max 256)",
                            rule.id,
                            resolved_prefixes.len()
                        ));
                    }
                    if let Some(ref tpl) = rule.pattern_template {
                        let expanded = if resolved_prefixes.is_empty() {
                            tpl.replace("{prefix}", "SAMPLE")
                        } else {
                            let group = format!(
                                "(?:{})",
                                resolved_prefixes
                                    .iter()
                                    .map(|p| regex::escape(p))
                                    .collect::<Vec<_>>()
                                    .join("|")
                            );
                            tpl.replace("{prefix}", &group)
                        };
                        if let Err(err) = RegexBuilder::new(&expanded)
                            .size_limit(REGEX_SIZE_LIMIT_BYTES)
                            .build()
                        {
                            report.errors.push(format!(
                                "rule '{}' invalid regex pattern_template: {err}",
                                rule.id
                            ));
                        }
                    }
                }
            }
        }
    }
}

pub fn resolve_relative_path(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

fn check_dir_writable(dir: &Path) -> std::io::Result<()> {
    if dir.exists() {
        if !dir.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path exists but is not a directory",
            ));
        }
        let probe = tempfile::NamedTempFile::new_in(dir)?;
        drop(probe);
        Ok(())
    } else {
        let parent = dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("parent directory '{}' does not exist", parent.display()),
            ));
        }
        let probe = tempfile::NamedTempFile::new_in(parent)?;
        drop(probe);
        Ok(())
    }
}

fn validate_telemetry_route_syntax(path: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err("route must start with '/'".to_string());
    }
    if path.contains("//") {
        return Err("route must not contain '//'".to_string());
    }
    if path
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ':' | '{' | '}' | '*' | '?' | '#'))
    {
        return Err(
            "route must be a static path without ':', '{', '}', '*', '?', '#' or whitespace"
                .to_string(),
        );
    }
    Ok(())
}

fn normalize_telemetry_path(path: &str, default_path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        default_path.to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn normalize_route_key(match_type: MatchType, pattern: &str) -> String {
    let trimmed = pattern.trim();
    match match_type {
        MatchType::Exact => trimmed
            .parse::<PlatformVersion>()
            .map(|v| v.to_string())
            .unwrap_or_else(|_| trimmed.to_string()),
        MatchType::Prefix => trimmed
            .strip_suffix(".*")
            .or_else(|| trimmed.strip_suffix('.'))
            .unwrap_or(trimmed)
            .to_string(),
        MatchType::Range => trimmed.to_string(),
    }
}

pub fn validate_route_pattern(match_type: MatchType, pattern: &str) -> Result<(), String> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err("empty pattern".to_string());
    }
    match match_type {
        MatchType::Exact => {
            trimmed.parse::<PlatformVersion>()?;
            Ok(())
        }
        MatchType::Prefix => {
            let base = trimmed
                .strip_suffix(".*")
                .or_else(|| trimmed.strip_suffix('.'))
                .unwrap_or(trimmed);
            PlatformVersion::parse_with_segment_count(base)?;
            Ok(())
        }
        MatchType::Range => validate_range_expression(trimmed),
    }
}

fn validate_range_expression(expr: &str) -> Result<(), String> {
    let clauses: Vec<&str> = expr.split(',').map(|s| s.trim()).collect();
    if clauses.is_empty() || clauses.iter().any(|c| c.is_empty()) {
        return Err("empty clause in range expression".to_string());
    }
    for clause in clauses {
        if let Some(rest) = clause.strip_prefix("~") {
            let (ver, segs) = PlatformVersion::parse_with_segment_count(rest.trim())?;
            let overflow = match segs {
                1 => ver.0.checked_add(1).is_none(),
                2 => ver.1.checked_add(1).is_none(),
                3 | 4 => ver.2.checked_add(1).is_none(),
                _ => true,
            };
            if overflow {
                return Err(format!("tilde range '{clause}' overflows u32"));
            }
        } else {
            let ver_str = clause
                .strip_prefix(">=")
                .or_else(|| clause.strip_prefix("<="))
                .or_else(|| clause.strip_prefix('>'))
                .or_else(|| clause.strip_prefix('<'))
                .or_else(|| clause.strip_prefix('='))
                .unwrap_or(clause)
                .trim();
            ver_str.parse::<PlatformVersion>()?;
        }
    }
    Ok(())
}

fn detect_unknown_app_keys(val: &toml::Value) -> Vec<String> {
    let mut warnings = Vec::new();
    let Some(root) = val.as_table() else {
        return warnings;
    };
    check_unknown_keys(
        root,
        &[
            "server",
            "service",
            "logging",
            "telemetry",
            "validators",
            "routing",
        ],
        "config",
        &mut warnings,
    );
    if let Some(toml::Value::Table(t)) = root.get("server") {
        check_unknown_keys(
            t,
            &[
                "listen",
                "max_connections",
                "connect_timeout_ms",
                "read_timeout_ms",
                "upstream_read_timeout_ms",
                "write_timeout_ms",
                "idle_timeout_ms",
                "storage_idle_timeout_ms",
                "client_probe_interval_ms",
                "half_close_grace_ms",
                "shutdown_grace_ms",
                "max_header_bytes",
                "max_memory_body_bytes",
                "max_total_body_memory_bytes",
                "max_request_body_bytes",
                "max_total_spool_bytes",
                "quota_wait_timeout_ms",
                "max_xml_preamble_bytes",
                "max_xml_field_bytes",
                "max_xml_depth",
                "temp_dir",
            ],
            "server",
            &mut warnings,
        );
    }
    if let Some(toml::Value::Table(t)) = root.get("service") {
        check_unknown_keys(t, &["name", "display_name", "description"], "service", &mut warnings);
    }
    if let Some(toml::Value::Table(t)) = root.get("logging") {
        check_unknown_keys(
            t,
            &["level", "format", "file", "rotation", "max_files"],
            "logging",
            &mut warnings,
        );
    }
    if let Some(toml::Value::Table(t)) = root.get("telemetry") {
        check_unknown_keys(
            t,
            &["enabled", "listen", "health_path", "ready_path", "metrics_path"],
            "telemetry",
            &mut warnings,
        );
    }
    if let Some(toml::Value::Table(t)) = root.get("validators") {
        check_unknown_keys(
            t,
            &[
                "rules_file",
                "hot_reload",
                "strict_reload",
                "reload_debounce_ms",
                "on_error",
            ],
            "validators",
            &mut warnings,
        );
    }
    if let Some(toml::Value::Table(t)) = root.get("routing") {
        check_unknown_keys(
            t,
            &["unknown_version_policy", "fallback_upstream", "routes"],
            "routing",
            &mut warnings,
        );
        if let Some(toml::Value::Array(routes)) = t.get("routes") {
            for (idx, r) in routes.iter().enumerate() {
                if let Some(rt) = r.as_table() {
                    check_unknown_keys(
                        rt,
                        &["name", "match_type", "pattern", "upstream"],
                        &format!("routing.routes[{idx}]"),
                        &mut warnings,
                    );
                }
            }
        }
    }
    warnings
}

fn detect_unknown_rules_keys(val: &toml::Value) -> Vec<String> {
    let mut warnings = Vec::new();
    let Some(root) = val.as_table() else {
        return warnings;
    };
    check_unknown_keys(root, &["defaults", "rules"], "rules", &mut warnings);
    if let Some(toml::Value::Table(t)) = root.get("defaults") {
        check_unknown_keys(
            t,
            &[
                "stop_dir",
                "stop_file_encoding",
                "default_stop_message",
                "fail_mode",
                "case_insensitive",
            ],
            "defaults",
            &mut warnings,
        );
    }
    if let Some(toml::Value::Array(rules)) = root.get("rules") {
        for (idx, r) in rules.iter().enumerate() {
            if let Some(rt) = r.as_table() {
                check_unknown_keys(
                    rt,
                    &[
                        "id",
                        "description",
                        "enabled",
                        "type",
                        "methods",
                        "aliases",
                        "users",
                        "exclude_users",
                        "platform_versions",
                        "fail_mode",
                        "stop_dir",
                        "stop_file_encoding",
                        "default_stop_message",
                        "case_insensitive",
                        "prefixes_file",
                        "prefixes",
                        "pattern_template",
                        "pattern",
                        "negate",
                        "allow_empty_prefixes",
                        "error_message",
                    ],
                    &format!("rules[{idx}]"),
                    &mut warnings,
                );
            }
        }
    }
    warnings
}

fn check_unknown_keys(
    table: &toml::map::Map<String, toml::Value>,
    known: &[&str],
    section: &str,
    warnings: &mut Vec<String>,
) {
    for key in table.keys() {
        if !known.contains(&key.as_str()) {
            warnings.push(format!("unknown key '{section}.{key}'"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_example_config_and_rules() {
        let example_cfg = Path::new("../examples/config.example.toml");
        if example_cfg.exists() {
            let (cfg, warnings) = AppConfig::load_with_warnings(example_cfg).unwrap();
            assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
            let (rules, r_warnings) =
                RulesConfig::load_with_warnings(&cfg.validators.rules_file).unwrap();
            assert!(r_warnings.is_empty(), "unexpected warnings: {r_warnings:?}");
            let report = cfg.validate(Some(&rules));
            assert!(
                report.errors.is_empty(),
                "unexpected errors: {:?}",
                report.errors
            );
        }
    }

    #[test]
    fn detects_unknown_keys_and_strict_mode() {
        let raw = r#"
extra_top = 1
[server]
listen = "127.0.0.1:2555"
unknown_srv = true
[routing]
unknown_version_policy = "reject"
"#;
        let (cfg, warnings) =
            AppConfig::from_toml_str(raw, Path::new("."), Path::new("config.toml")).unwrap();
        assert_eq!(warnings.len(), 2);
        assert_eq!(cfg.routing.unknown_version_policy, UnknownVersionPolicy::Reject);
        let report = ConfigValidationReport {
            warnings,
            ..Default::default()
        };
        assert!(report.is_ok(false));
        assert!(!report.is_ok(true));
    }

    #[test]
    fn rejects_tilde_overflow_and_duplicate_routes() {
        assert!(validate_route_pattern(MatchType::Range, "~4294967295").is_err());
        assert!(validate_route_pattern(MatchType::Range, "~8.4294967295").is_err());
        assert!(validate_route_pattern(MatchType::Range, "~4294967295.0").is_ok());
        assert!(validate_route_pattern(MatchType::Range, "~8.3.22").is_ok());

        let raw = r#"
[routing]
unknown_version_policy = "fallback"
fallback_upstream = "127.0.0.1:2542"
[[routing.routes]]
name = "r1"
match_type = "prefix"
pattern = "8.3.22.*"
upstream = "127.0.0.1:2543"
[[routing.routes]]
name = "r2"
match_type = "prefix"
pattern = "8.3.22."
upstream = "127.0.0.1:2544"
"#;
        let (cfg, _) =
            AppConfig::from_toml_str(raw, Path::new("."), Path::new("config.toml")).unwrap();
        let report = cfg.validate(None);
        assert!(report.errors.iter().any(|e| e.contains("duplicate route")));
    }

    #[test]
    fn distinguishes_omitted_and_explicit_defaults_fail_mode() {
        let omitted = "[defaults]\nstop_dir = \"stop-files\"\n";
        let (r1, _) =
            RulesConfig::from_toml_str(omitted, Path::new("."), Path::new("rules.toml")).unwrap();
        assert_eq!(r1.defaults.fail_mode, None);

        let explicit = "[defaults]\nfail_mode = \"fail_closed\"\n";
        let (r2, _) =
            RulesConfig::from_toml_str(explicit, Path::new("."), Path::new("rules.toml")).unwrap();
        assert_eq!(r2.defaults.fail_mode, Some(FailMode::FailClosed));
    }

    #[test]
    fn rejects_semantic_duplicate_exact_routes_and_bounds() {
        let raw = r#"
[server]
max_connections = 3000000000000000000
shutdown_grace_ms = 4294967295
[telemetry]
enabled = true
health_path = "/same"
ready_path = "same"
metrics_path = "/metrics"
[routing]
unknown_version_policy = "reject"
[[routing.routes]]
name = "e1"
match_type = "exact"
pattern = "8.3"
upstream = "127.0.0.1:2543"
[[routing.routes]]
name = "e2"
match_type = "exact"
pattern = "8.3.0.0"
upstream = "127.0.0.1:2544"
"#;
        let (cfg, _) =
            AppConfig::from_toml_str(raw, Path::new("."), Path::new("config.toml")).unwrap();
        let report = cfg.validate(None);
        assert!(report.errors.iter().any(|e| e.contains("Semaphore::MAX_PERMITS")));
        assert!(report.errors.iter().any(|e| e.contains("u32::MAX")));
        assert!(report.errors.iter().any(|e| e.contains("duplicate telemetry route")));
        assert!(report.errors.iter().any(|e| e.contains("duplicate route")));
    }

    #[test]
    fn rejects_invalid_telemetry_route_syntax() {
        let raw = r#"
[telemetry]
enabled = true
health_path = "/:health"
ready_path = "/{ready}"
metrics_path = "/metrics/*"
[routing]
unknown_version_policy = "reject"
"#;
        let (cfg, _) =
            AppConfig::from_toml_str(raw, Path::new("."), Path::new("config.toml")).unwrap();
        let report = cfg.validate(None);
        assert!(report.errors.iter().any(|e| e.contains("telemetry.health_path")));
        assert!(report.errors.iter().any(|e| e.contains("telemetry.ready_path")));
        assert!(report.errors.iter().any(|e| e.contains("telemetry.metrics_path")));
    }
}
