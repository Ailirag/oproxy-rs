use crate::types::{RequestContext, ValidationOutcome, ValidatorError};
use crate::validators::Validator;
use regex::{Regex, RegexBuilder};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

pub const MAX_PREFIXES: usize = 256;
pub const REGEX_SIZE_LIMIT_BYTES: usize = 1024 * 1024;
pub const MAX_COMMENT_BYTES: usize = 65_536;
pub const MAX_ERROR_MESSAGE_BYTES: usize = 65_536;

#[derive(Debug, Clone)]
struct CompiledState {
    prefixes: Vec<String>,
    regex: Option<Regex>,
    file_stamp: Option<(Option<SystemTime>, u64)>,
}

#[derive(Debug)]
pub struct CommentRegexValidator {
    id: String,
    prefixes_file: Option<PathBuf>,
    static_prefixes: Vec<String>,
    pattern_template: Option<String>,
    pattern: Option<String>,
    negate: bool,
    allow_empty_prefixes: bool,
    error_message: Option<String>,
    hot_reload: bool,
    state: Arc<RwLock<CompiledState>>,
}

impl CommentRegexValidator {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        prefixes_file: Option<PathBuf>,
        static_prefixes: Vec<String>,
        pattern_template: Option<String>,
        pattern: Option<String>,
        negate: bool,
        allow_empty_prefixes: bool,
        error_message: Option<String>,
        hot_reload: bool,
    ) -> Result<Self, ValidatorError> {
        if pattern_template.is_none() && pattern.is_none() {
            return Err(ValidatorError::Config(format!(
                "rule '{id}' (comment_regex) must specify 'pattern' or 'pattern_template'"
            )));
        }

        let initial_state = Self::build_state(
            &id,
            prefixes_file.as_deref(),
            &static_prefixes,
            pattern_template.as_deref(),
            pattern.as_deref(),
        )?;

        Ok(Self {
            id,
            prefixes_file,
            static_prefixes,
            pattern_template,
            pattern,
            negate,
            allow_empty_prefixes,
            error_message,
            hot_reload,
            state: Arc::new(RwLock::new(initial_state)),
        })
    }

    fn read_prefixes_file(
        id: &str,
        path: &Path,
    ) -> Result<(Vec<String>, Option<SystemTime>, u64), ValidatorError> {
        let meta = std::fs::metadata(path).map_err(|e| {
            ValidatorError::Io(format!(
                "rule '{id}' failed to stat prefixes_file '{}': {e}",
                path.display()
            ))
        })?;
        let modified = meta.modified().ok();
        let len = meta.len();

        let raw = std::fs::read_to_string(path).map_err(|e| {
            ValidatorError::Io(format!(
                "rule '{id}' failed to read prefixes_file '{}': {e}",
                path.display()
            ))
        })?;
        let content = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
        let mut prefixes = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                prefixes.push(trimmed.to_string());
            }
        }
        Ok((prefixes, modified, len))
    }

    fn build_state(
        id: &str,
        prefixes_file: Option<&Path>,
        static_prefixes: &[String],
        pattern_template: Option<&str>,
        pattern: Option<&str>,
    ) -> Result<CompiledState, ValidatorError> {
        let mut prefixes = Vec::new();
        let mut file_stamp = None;

        if let Some(pf) = prefixes_file {
            let (file_prefixes, modified, len) = Self::read_prefixes_file(id, pf)?;
            file_stamp = Some((modified, len));
            for p in file_prefixes {
                if !prefixes.contains(&p) {
                    prefixes.push(p);
                }
            }
        }

        for p in static_prefixes {
            let trimmed = p.trim();
            if !trimmed.is_empty() && !prefixes.iter().any(|existing| existing == trimmed) {
                prefixes.push(trimmed.to_string());
            }
        }

        if prefixes.len() > MAX_PREFIXES {
            return Err(ValidatorError::Config(format!(
                "rule '{id}' has {} prefixes, exceeding max_prefixes={MAX_PREFIXES}",
                prefixes.len()
            )));
        }

        let regex = if let Some(tpl) = pattern_template {
            if prefixes.is_empty() {
                None
            } else {
                let escaped: Vec<String> = prefixes.iter().map(|p| regex::escape(p)).collect();
                let group = format!("(?:{})", escaped.join("|"));
                let expanded = tpl.replace("{prefix}", &group);
                let re = RegexBuilder::new(&expanded)
                    .size_limit(REGEX_SIZE_LIMIT_BYTES)
                    .build()
                    .map_err(|e| {
                        ValidatorError::Config(format!(
                            "rule '{id}' failed to compile pattern_template: {e}"
                        ))
                    })?;
                Some(re)
            }
        } else if let Some(pat) = pattern {
            let re = RegexBuilder::new(pat)
                .size_limit(REGEX_SIZE_LIMIT_BYTES)
                .build()
                .map_err(|e| {
                    ValidatorError::Config(format!("rule '{id}' failed to compile pattern: {e}"))
                })?;
            Some(re)
        } else {
            return Err(ValidatorError::Config(format!(
                "rule '{id}' has neither pattern nor pattern_template"
            )));
        };

        Ok(CompiledState {
            prefixes,
            regex,
            file_stamp,
        })
    }

    fn refresh_if_needed_sync(
        id: &str,
        prefixes_file: Option<&Path>,
        static_prefixes: &[String],
        pattern_template: Option<&str>,
        pattern: Option<&str>,
        state: &RwLock<CompiledState>,
    ) -> Result<CompiledState, ValidatorError> {
        let Some(pf) = prefixes_file else {
            return Ok(state.read().expect("state lock").clone());
        };

        let meta = match std::fs::metadata(pf) {
            Ok(m) => m,
            Err(e) => {
                // Invalidate stamp so that restoring the file triggers a clean reload.
                if let Ok(mut guard) = state.write() {
                    guard.file_stamp = None;
                }
                return Err(ValidatorError::Io(format!(
                    "rule '{id}' prefixes_file '{}' unavailable: {e}",
                    pf.display()
                )));
            }
        };

        let current_stamp = (meta.modified().ok(), meta.len());
        {
            let guard = state.read().expect("state lock");
            if guard.file_stamp.as_ref() == Some(&current_stamp) {
                // Verify read access is still intact even when metadata hasn't changed.
                drop(guard);
                if let Err(e) = std::fs::File::open(pf) {
                    if let Ok(mut wguard) = state.write() {
                        wguard.file_stamp = None;
                    }
                    return Err(ValidatorError::Io(format!(
                        "rule '{id}' prefixes_file '{}' is not readable: {e}",
                        pf.display()
                    )));
                }
                return Ok(state.read().expect("state lock").clone());
            }
        }

        let new_state = Self::build_state(
            id,
            Some(pf),
            static_prefixes,
            pattern_template,
            pattern,
        )?;
        let mut guard = state.write().expect("state lock");
        *guard = new_state.clone();
        Ok(new_state)
    }

    fn format_error_message(
        &self,
        prefixes: &[String],
        comment: &str,
        ctx: &RequestContext,
    ) -> String {
        let template = self.error_message.as_deref().unwrap_or(
            "Отказано в помещении в хранилище! Комментарий не соответствует требованиям правила.",
        );
        let joined_prefixes = prefixes.join(";");
        let example_prefix = prefixes.first().map(|s| s.as_str()).unwrap_or("TASK");
        let alias = if ctx.raw_alias.is_empty() {
            ctx.alias.as_str()
        } else {
            ctx.raw_alias.as_str()
        };
        let user = ctx.user.as_deref().unwrap_or("");

        // Single-pass template rendering so substituted values are never re-scanned as placeholders.
        let mut out = String::with_capacity(template.len().min(MAX_ERROR_MESSAGE_BYTES));
        let mut rest = template;
        while !rest.is_empty() && out.len() < MAX_ERROR_MESSAGE_BYTES {
            if let Some(open) = rest.find('{') {
                push_bounded(&mut out, &rest[..open], MAX_ERROR_MESSAGE_BYTES);
                if out.len() >= MAX_ERROR_MESSAGE_BYTES {
                    break;
                }
                let after_open = &rest[open..];
                if let Some(after) = after_open.strip_prefix("{prefixes}") {
                    push_bounded(&mut out, &joined_prefixes, MAX_ERROR_MESSAGE_BYTES);
                    rest = after;
                } else if let Some(after) = after_open.strip_prefix("{example_prefix}") {
                    push_bounded(&mut out, example_prefix, MAX_ERROR_MESSAGE_BYTES);
                    rest = after;
                } else if let Some(after) = after_open.strip_prefix("{comment}") {
                    push_bounded(&mut out, comment, MAX_ERROR_MESSAGE_BYTES);
                    rest = after;
                } else if let Some(after) = after_open.strip_prefix("{alias}") {
                    push_bounded(&mut out, alias, MAX_ERROR_MESSAGE_BYTES);
                    rest = after;
                } else if let Some(after) = after_open.strip_prefix("{user}") {
                    push_bounded(&mut out, user, MAX_ERROR_MESSAGE_BYTES);
                    rest = after;
                } else {
                    push_bounded(&mut out, "{", MAX_ERROR_MESSAGE_BYTES);
                    rest = &after_open[1..];
                }
            } else {
                push_bounded(&mut out, rest, MAX_ERROR_MESSAGE_BYTES);
                break;
            }
        }
        out
    }
}

fn push_bounded(out: &mut String, s: &str, max_bytes: usize) {
    let remaining = max_bytes.saturating_sub(out.len());
    if remaining == 0 {
        return;
    }
    if s.len() <= remaining {
        out.push_str(s);
    } else {
        let mut end = remaining;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&s[..end]);
    }
}

#[async_trait::async_trait]
impl Validator for CommentRegexValidator {
    fn id(&self) -> &str {
        &self.id
    }

    async fn validate(&self, ctx: &RequestContext) -> Result<ValidationOutcome, ValidatorError> {
        if ctx.comment.len() > MAX_COMMENT_BYTES {
            return Err(ValidatorError::Config(format!(
                "rule '{}' comment length {} exceeds max_comment_bytes={MAX_COMMENT_BYTES}",
                self.id,
                ctx.comment.len()
            )));
        }

        let state = if self.hot_reload && self.prefixes_file.is_some() {
            let id = self.id.clone();
            let pf = self.prefixes_file.clone();
            let static_prefixes = self.static_prefixes.clone();
            let pattern_template = self.pattern_template.clone();
            let pattern = self.pattern.clone();
            let state_arc = Arc::clone(&self.state);
            tokio::task::spawn_blocking(move || {
                Self::refresh_if_needed_sync(
                    &id,
                    pf.as_deref(),
                    &static_prefixes,
                    pattern_template.as_deref(),
                    pattern.as_deref(),
                    &state_arc,
                )
            })
            .await
            .map_err(|e| ValidatorError::Io(format!("comment_regex task join error: {e}")))??
        } else {
            self.state.read().expect("state lock").clone()
        };
        let comment = RequestContext::normalize_text(&ctx.comment);

        if self.pattern_template.is_some() && state.prefixes.is_empty() {
            if self.allow_empty_prefixes {
                return Ok(ValidationOutcome::Allow);
            }
            return Ok(ValidationOutcome::Reject {
                rule_id: self.id.clone(),
                message: self.format_error_message(&state.prefixes, &comment, ctx),
            });
        }

        let Some(ref re) = state.regex else {
            return Err(ValidatorError::Config(format!(
                "rule '{}' missing compiled regex",
                self.id
            )));
        };

        let matched = re.is_match(&comment);
        let allowed = if self.negate { !matched } else { matched };

        if allowed {
            Ok(ValidationOutcome::Allow)
        } else {
            Ok(ValidationOutcome::Reject {
                rule_id: self.id.clone(),
                message: self.format_error_message(&state.prefixes, &comment, ctx),
            })
        }
    }
}
