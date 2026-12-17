pub mod comment_regex;
pub mod stop_file;

use crate::config::{RuleConfig, RulesConfig, RulesDefaults, ValidatorsConfig};
use crate::observability::MetricsRegistry;
use crate::types::{FailMode, RequestContext, RuleType, ValidationOutcome, ValidatorError};
use arc_swap::ArcSwap;
use comment_regex::CommentRegexValidator;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};
use stop_file::StopFileValidator;
use tokio_util::sync::CancellationToken;

static ERROR_CORRELATION_SEQ: AtomicU64 = AtomicU64::new(1);

#[async_trait::async_trait]
pub trait Validator: Send + Sync {
    fn id(&self) -> &str;
    async fn validate(&self, ctx: &RequestContext) -> Result<ValidationOutcome, ValidatorError>;
}

struct CompiledRule {
    id: String,
    enabled: bool,
    methods: Vec<String>,
    aliases: Vec<String>,
    users: Vec<String>,
    exclude_users: Vec<String>,
    platform_versions: Vec<String>,
    fail_mode: FailMode,
    validator: Box<dyn Validator>,
}

impl CompiledRule {
    fn from_config(
        rule: &RuleConfig,
        defaults: &RulesDefaults,
        config_on_error: FailMode,
        hot_reload: bool,
    ) -> Result<Self, ValidatorError> {
        let fail_mode = rule
            .fail_mode
            .or(defaults.fail_mode)
            .unwrap_or(config_on_error);

        let validator: Box<dyn Validator> = match rule.rule_type {
            RuleType::StopFile => Box::new(StopFileValidator::new(
                rule.id.clone(),
                rule.stop_dir
                    .clone()
                    .unwrap_or_else(|| defaults.stop_dir.clone()),
                rule.stop_file_encoding
                    .unwrap_or(defaults.stop_file_encoding),
                rule.default_stop_message
                    .clone()
                    .unwrap_or_else(|| defaults.default_stop_message.clone()),
                rule.case_insensitive.unwrap_or(defaults.case_insensitive),
            )),
            RuleType::CommentRegex => Box::new(CommentRegexValidator::new(
                rule.id.clone(),
                rule.prefixes_file.clone(),
                rule.prefixes.clone(),
                rule.pattern_template.clone(),
                rule.pattern.clone(),
                rule.negate,
                rule.allow_empty_prefixes,
                rule.error_message.clone(),
                hot_reload,
            )?),
        };

        Ok(Self {
            id: rule.id.clone(),
            enabled: rule.enabled,
            methods: rule.methods.clone(),
            aliases: rule.aliases.clone(),
            users: rule.users.clone(),
            exclude_users: rule.exclude_users.clone(),
            platform_versions: rule.platform_versions.clone(),
            fail_mode,
            validator,
        })
    }

    fn matches_scope(&self, ctx: &RequestContext) -> bool {
        if !self.methods.is_empty()
            && !self
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&ctx.method))
        {
            return false;
        }

        if !self.aliases.is_empty()
            && !self
                .aliases
                .iter()
                .any(|pat| glob_match_ci(pat, &ctx.raw_alias) || glob_match_ci(pat, &ctx.alias))
        {
            return false;
        }

        if !self.users.is_empty() {
            let Some(ref user) = ctx.user else {
                return false;
            };
            if !self.users.iter().any(|pat| glob_match_ci(pat, user)) {
                return false;
            }
        }

        if !self.exclude_users.is_empty() {
            if let Some(ref user) = ctx.user {
                if self
                    .exclude_users
                    .iter()
                    .any(|pat| glob_match_ci(pat, user))
                {
                    return false;
                }
            }
        }

        if !self.platform_versions.is_empty() {
            let Some(ref pv) = ctx.platform_version else {
                return false;
            };
            if !self
                .platform_versions
                .iter()
                .any(|pat| glob_match_ci(pat, pv))
            {
                return false;
            }
        }

        true
    }
}

struct RuleSetGeneration {
    rules: Vec<CompiledRule>,
    degraded_blocked: bool,
}

pub struct RuleEngine {
    generation: Arc<ArcSwap<RuleSetGeneration>>,
    config_on_error: FailMode,
    strict_reload: bool,
    hot_reload: bool,
    reload_debounce_ms: u64,
    rules_path: Option<PathBuf>,
    initial_rules_stamp: Option<(Option<SystemTime>, u64)>,
    last_reload_error: Arc<RwLock<Option<String>>>,
    metrics: Option<Arc<MetricsRegistry>>,
}

impl RuleEngine {
    pub fn empty() -> Self {
        Self {
            generation: Arc::new(ArcSwap::from_pointee(RuleSetGeneration {
                rules: Vec::new(),
                degraded_blocked: false,
            })),
            config_on_error: FailMode::FailClosed,
            strict_reload: false,
            hot_reload: false,
            reload_debounce_ms: 300,
            rules_path: None,
            initial_rules_stamp: None,
            last_reload_error: Arc::new(RwLock::new(None)),
            metrics: None,
        }
    }

    pub fn with_metrics(mut self, metrics: Arc<MetricsRegistry>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    pub fn read_file_stamp(path: &Path) -> Option<(Option<SystemTime>, u64)> {
        std::fs::metadata(path)
            .ok()
            .map(|m| (m.modified().ok(), m.len()))
    }

    pub fn with_initial_rules_stamp(mut self, stamp: Option<(Option<SystemTime>, u64)>) -> Self {
        self.initial_rules_stamp = stamp;
        self
    }

    pub fn from_rules_config(
        rules_cfg: &RulesConfig,
        validators_cfg: &ValidatorsConfig,
    ) -> Result<Self, ValidatorError> {
        let report = rules_cfg.validate();
        if !report.errors.is_empty() {
            return Err(ValidatorError::Config(report.errors.join("; ")));
        }

        let gen = Self::compile_generation(
            rules_cfg,
            validators_cfg.on_error,
            validators_cfg.hot_reload,
        )?;

        Ok(Self {
            generation: Arc::new(ArcSwap::from_pointee(gen)),
            config_on_error: validators_cfg.on_error,
            strict_reload: validators_cfg.strict_reload,
            hot_reload: validators_cfg.hot_reload,
            reload_debounce_ms: validators_cfg.reload_debounce_ms,
            rules_path: Some(validators_cfg.rules_file.clone()),
            initial_rules_stamp: std::fs::metadata(&validators_cfg.rules_file)
                .ok()
                .map(|m| (m.modified().ok(), m.len())),
            last_reload_error: Arc::new(RwLock::new(None)),
            metrics: None,
        })
    }

    pub fn from_file(
        path: &Path,
        validators_cfg: &ValidatorsConfig,
    ) -> Result<Self, ValidatorError> {
        // Capture file stamp BEFORE loading/compiling so edits made between compile and watcher start are never missed.
        let pre_load_stamp = std::fs::metadata(path)
            .ok()
            .map(|m| (m.modified().ok(), m.len()));
        let rules_cfg = RulesConfig::load(path)
            .map_err(|e| ValidatorError::Config(format!("failed to load rules '{}': {e}", path.display())))?;
        let mut engine = Self::from_rules_config(&rules_cfg, validators_cfg)?;
        engine.rules_path = Some(path.to_path_buf());
        engine.initial_rules_stamp = pre_load_stamp;
        Ok(engine)
    }

    fn compile_generation(
        rules_cfg: &RulesConfig,
        config_on_error: FailMode,
        hot_reload: bool,
    ) -> Result<RuleSetGeneration, ValidatorError> {
        let mut compiled = Vec::with_capacity(rules_cfg.rules.len());
        for rule in &rules_cfg.rules {
            compiled.push(CompiledRule::from_config(
                rule,
                &rules_cfg.defaults,
                config_on_error,
                hot_reload,
            )?);
        }
        Ok(RuleSetGeneration {
            rules: compiled,
            degraded_blocked: false,
        })
    }

    pub fn reload_from_file(&self, path: &Path) -> Result<(), String> {
        let result = (|| -> Result<RuleSetGeneration, String> {
            let rules_cfg = RulesConfig::load(path)
                .map_err(|e| format!("failed to load '{}': {e}", path.display()))?;
            let report = rules_cfg.validate();
            if !report.errors.is_empty() {
                return Err(report.errors.join("; "));
            }
            Self::compile_generation(&rules_cfg, self.config_on_error, self.hot_reload)
                .map_err(|e| e.to_string())
        })();

        match result {
            Ok(new_gen) => {
                self.generation.store(Arc::new(new_gen));
                if let Ok(mut err_guard) = self.last_reload_error.write() {
                    *err_guard = None;
                }
                if let Some(ref m) = self.metrics {
                    m.record_rules_reload(true);
                }
                tracing::info!(path = %path.display(), "reloaded validation rules");
                Ok(())
            }
            Err(err) => {
                tracing::error!(path = %path.display(), error = %err, "hot-reload failed");
                if let Ok(mut err_guard) = self.last_reload_error.write() {
                    *err_guard = Some(err.clone());
                }
                if let Some(ref m) = self.metrics {
                    m.record_rules_reload(false);
                }
                if self.strict_reload {
                    self.generation.store(Arc::new(RuleSetGeneration {
                        rules: Vec::new(),
                        degraded_blocked: true,
                    }));
                }
                Err(err)
            }
        }
    }

    pub fn spawn_hot_reload_watcher(self: &Arc<Self>, cancel: CancellationToken) {
        if !self.hot_reload {
            return;
        }
        let Some(rules_path) = self.rules_path.clone() else {
            return;
        };
        let engine = Arc::clone(self);
        let interval_ms = self.reload_debounce_ms.max(50);
        let mut last_stamp: Option<(Option<SystemTime>, u64)> = self.initial_rules_stamp;

        tokio::spawn(async move {
            let mut last_reload_ok = true;

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(interval_ms)) => {}
                }

                let eng = Arc::clone(&engine);
                let rp = rules_path.clone();
                let prev_stamp = last_stamp;
                let prev_ok = last_reload_ok;

                let step = tokio::task::spawn_blocking(move || {
                    let current_stamp = Self::read_file_stamp(&rp);
                    if current_stamp != prev_stamp || !prev_ok {
                        match eng.reload_from_file(&rp) {
                            Ok(()) => (current_stamp, true),
                            Err(_) => (prev_stamp, false),
                        }
                    } else {
                        (prev_stamp, true)
                    }
                })
                .await;

                if let Ok((next_stamp, next_ok)) = step {
                    last_stamp = next_stamp;
                    last_reload_ok = next_ok;
                }
            }
        });
    }

    pub async fn evaluate(&self, ctx: &RequestContext) -> ValidationOutcome {
        let gen = self.generation.load();
        if gen.degraded_blocked {
            if is_validated_method(&ctx.method) {
                let rule_id = "reload-error".to_string();
                if let Some(ref m) = self.metrics {
                    m.record_validator_deny(&rule_id);
                }
                return ValidationOutcome::Reject {
                    rule_id,
                    message: "Конфигурация правил валидации повреждена (strict_reload). Обратитесь к администратору."
                        .to_string(),
                };
            }
            return ValidationOutcome::Allow;
        }

        for rule in &gen.rules {
            if !rule.enabled || !rule.matches_scope(ctx) {
                continue;
            }
            match rule.validator.validate(ctx).await {
                Ok(ValidationOutcome::Allow) => continue,
                Ok(reject @ ValidationOutcome::Reject { .. }) => {
                    if let (Some(ref m), ValidationOutcome::Reject { ref rule_id, .. }) =
                        (&self.metrics, &reject)
                    {
                        m.record_validator_deny(rule_id);
                    }
                    return reject;
                }
                Err(err) => match rule.fail_mode {
                    FailMode::FailClosed => {
                        let corr_id = tracing::Span::current()
                            .id()
                            .map(|id| format!("span-{:08x}", id.into_u64()))
                            .unwrap_or_else(|| {
                                let seq = ERROR_CORRELATION_SEQ.fetch_add(1, Ordering::Relaxed);
                                format!("val-{seq:08x}")
                            });
                        tracing::error!(
                            correlation_id = %corr_id,
                            rule_id = %rule.id,
                            method = %ctx.method,
                            alias = %ctx.alias,
                            user = ?ctx.user,
                            error = %err,
                            "validator error in fail_closed mode"
                        );
                        if let Some(ref m) = self.metrics {
                            m.record_validator_deny(&rule.id);
                        }
                        return ValidationOutcome::Reject {
                            rule_id: rule.id.clone(),
                            message: format!(
                                "Внутренняя ошибка проверки правил прокси-сервера (правило '{}', код: {corr_id}).\r\nПомещение в хранилище заблокировано политикой безопасности. Обратитесь к администратору.",
                                rule.id
                            ),
                        };
                    }
                    FailMode::FailOpen => {
                        tracing::warn!(
                            rule_id = %rule.id,
                            error = %err,
                            "validator error ignored due to fail_open; continuing to next rule"
                        );
                        continue;
                    }
                },
            }
        }

        ValidationOutcome::Allow
    }

    pub fn is_degraded_blocked(&self) -> bool {
        self.generation.load().degraded_blocked
    }

    pub fn last_reload_error(&self) -> Option<String> {
        self.last_reload_error
            .read()
            .ok()
            .and_then(|g| g.clone())
    }
}

fn is_validated_method(method: &str) -> bool {
    method == "DevDepot_commitObjects" || method == "DevDepot_changeVersion"
}

fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}
