use crate::types::{RequestContext, StopFileEncoding, ValidationOutcome, ValidatorError};
use crate::validators::Validator;
use encoding_rs::WINDOWS_1251;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read};
use std::path::PathBuf;

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

#[cfg(target_os = "linux")]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(target_os = "macos")]
const O_NONBLOCK: i32 = 0x0004;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
const O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
const O_NONBLOCK: i32 = 0x0004;

pub const MAX_STOP_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct StopFileValidator {
    id: String,
    stop_dir: PathBuf,
    encoding: StopFileEncoding,
    default_message: String,
    case_insensitive: bool,
}

impl StopFileValidator {
    pub fn new(
        id: String,
        stop_dir: PathBuf,
        encoding: StopFileEncoding,
        default_message: String,
        case_insensitive: bool,
    ) -> Self {
        Self {
            id,
            stop_dir,
            encoding,
            default_message,
            case_insensitive,
        }
    }

    pub fn normalize_stop_filename(
        raw_alias: &str,
        case_insensitive: bool,
    ) -> Result<String, ValidatorError> {
        if raw_alias.is_empty() {
            return Err(ValidatorError::Io(
                "empty repository alias is not allowed for stop_file lookup".to_string(),
            ));
        }

        if raw_alias.starts_with('/')
            || raw_alias.starts_with('\\')
            || std::path::Path::new(raw_alias).is_absolute()
        {
            return Err(ValidatorError::Io(format!(
                "absolute repository alias '{raw_alias}' is not allowed"
            )));
        }

        let mut normalized = raw_alias.replace(['\\', '/'], "^");
        if normalized.contains('\0')
            || normalized.contains(':')
            || normalized.contains("..")
            || normalized.contains('/')
            || normalized.contains('\\')
        {
            return Err(ValidatorError::Io(format!(
                "unsafe characters in repository alias '{raw_alias}'"
            )));
        }

        if case_insensitive {
            normalized = normalized.to_lowercase();
        }

        Ok(format!("{normalized}.стоп"))
    }

    fn decode_bytes(&self, bytes: &[u8]) -> Result<String, ValidatorError> {
        match self.encoding {
            StopFileEncoding::Utf8 => {
                let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
                std::str::from_utf8(stripped)
                    .map(|s| s.to_string())
                    .map_err(|e| {
                        ValidatorError::Io(format!(
                            "stop_file '{}' is not valid UTF-8: {e}",
                            self.id
                        ))
                    })
            }
            StopFileEncoding::Cp1251 => {
                let (decoded, _, had_errors) = WINDOWS_1251.decode(bytes);
                if had_errors {
                    return Err(ValidatorError::Io(format!(
                        "stop_file '{}' contains invalid CP1251 bytes",
                        self.id
                    )));
                }
                Ok(decoded.into_owned())
            }
            StopFileEncoding::Auto => {
                let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
                match std::str::from_utf8(stripped) {
                    Ok(s) => Ok(s.to_string()),
                    Err(_) => {
                        let (decoded, _) = WINDOWS_1251.decode_without_bom_handling(bytes);
                        Ok(decoded.into_owned())
                    }
                }
            }
        }
    }

    fn check_sync(&self, filename: &str) -> Result<ValidationOutcome, ValidatorError> {
        match std::fs::symlink_metadata(&self.stop_dir) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                tracing::warn!(
                    rule_id = %self.id,
                    stop_dir = %self.stop_dir.display(),
                    "stop_dir does not exist; allowing request"
                );
                return Ok(ValidationOutcome::Allow);
            }
            Err(e) => {
                return Err(ValidatorError::Io(format!(
                    "failed to stat stop_dir '{}': {e}",
                    self.stop_dir.display()
                )));
            }
        }

        let path = self.stop_dir.join(filename);

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
        }

        let file = match opts.open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(ValidationOutcome::Allow),
            Err(e) => {
                return Err(ValidatorError::Io(format!(
                    "failed to open stop_file '{}': {e}",
                    path.display()
                )));
            }
        };

        let meta = match file.metadata() {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(ValidationOutcome::Allow),
            Err(e) => {
                return Err(ValidatorError::Io(format!(
                    "failed to read metadata for stop_file '{}': {e}",
                    path.display()
                )));
            }
        };

        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(ValidatorError::Io(format!(
                    "stop_file '{}' is a symlink or reparse point (rejected)",
                    path.display()
                )));
            }
        }

        if !meta.is_file() {
            return Err(ValidatorError::Io(format!(
                "stop_file '{}' is not a regular file",
                path.display()
            )));
        }

        if meta.len() > MAX_STOP_FILE_BYTES {
            return Err(ValidatorError::Io(format!(
                "stop_file '{}' exceeds max size of {MAX_STOP_FILE_BYTES} bytes",
                path.display()
            )));
        }

        let mut bytes = Vec::new();
        if let Err(e) = file.take(MAX_STOP_FILE_BYTES + 1).read_to_end(&mut bytes) {
            if e.kind() == ErrorKind::NotFound {
                return Ok(ValidationOutcome::Allow);
            }
            return Err(ValidatorError::Io(format!(
                "failed to read stop_file '{}': {e}",
                path.display()
            )));
        }

        if bytes.len() as u64 > MAX_STOP_FILE_BYTES {
            return Err(ValidatorError::Io(format!(
                "stop_file '{}' exceeds max size of {MAX_STOP_FILE_BYTES} bytes",
                path.display()
            )));
        }

        let text = self.decode_bytes(&bytes)?;
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();

        let message = if lines.is_empty() {
            self.default_message.clone()
        } else {
            lines.join("\r\n")
        };

        Ok(ValidationOutcome::Reject {
            rule_id: self.id.clone(),
            message,
        })
    }
}

#[async_trait::async_trait]
impl Validator for StopFileValidator {
    fn id(&self) -> &str {
        &self.id
    }

    async fn validate(&self, ctx: &RequestContext) -> Result<ValidationOutcome, ValidatorError> {
        let filename = Self::normalize_stop_filename(&ctx.raw_alias, self.case_insensitive)?;
        let validator = self.clone();
        tokio::task::spawn_blocking(move || validator.check_sync(&filename))
            .await
            .map_err(|e| ValidatorError::Io(format!("stop_file task join error: {e}")))?
    }
}
