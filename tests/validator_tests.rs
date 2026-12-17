use encoding_rs::WINDOWS_1251;
use oproxy::config::{RulesConfig, ValidatorsConfig};
use oproxy::observability::MetricsRegistry;
use oproxy::types::{FailMode, RequestContext, StopFileEncoding, ValidationOutcome, ValidatorError};
use oproxy::validators::comment_regex::CommentRegexValidator;
use oproxy::validators::stop_file::StopFileValidator;
use oproxy::validators::{RuleEngine, Validator};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::TempDir;

fn make_temp_dir() -> TempDir {
    match TempDir::new() {
        Ok(d) => d,
        Err(_) => {
            let base = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join("test-tmp");
            std::fs::create_dir_all(&base).unwrap();
            TempDir::new_in(&base).unwrap()
        }
    }
}

fn make_ctx(alias: &str, method: &str, comment: &str) -> RequestContext {
    let mut ctx = RequestContext {
        raw_alias: alias.to_string(),
        alias: String::new(),
        method: method.to_string(),
        platform_version: Some("8.3.22.2143".to_string()),
        user: Some("ivanov".to_string()),
        comment: comment.to_string(),
        old_comment: None,
        config_version: None,
        label: None,
        label_comment: None,
    };
    ctx.normalize_in_place();
    ctx
}

// ============================================================================
// 1. stop_file tests
// ============================================================================

#[tokio::test]
async fn stop_file_utf8_comments_bom_and_empty_default_msg() {
    let dir = make_temp_dir();
    let stop_dir = dir.path().join("stops");
    std::fs::create_dir_all(&stop_dir).unwrap();

    // UTF-8 with BOM, # comments, blank lines, and multiple lines
    let mut content = vec![0xEF, 0xBB, 0xBF];
    content.extend_from_slice(
        "# comment line\n\n  Первая строка  \r\n# another\nВторая строка\n".as_bytes(),
    );
    std::fs::write(stop_dir.join("dev^repo.стоп"), &content).unwrap();

    let v = StopFileValidator::new(
        "stop-1".to_string(),
        stop_dir.clone(),
        StopFileEncoding::Utf8,
        "Default stop".to_string(),
        true,
    );

    let ctx = make_ctx("Dev/Repo", "DevDepot_commitObjects", "ONE-1\nValid comment");
    match v.validate(&ctx).await.unwrap() {
        ValidationOutcome::Reject { rule_id, message } => {
            assert_eq!(rule_id, "stop-1");
            assert_eq!(message, "Первая строка\r\nВторая строка");
        }
        other => panic!("expected Reject, got {other:?}"),
    }

    // Comments-only stop file -> default_stop_message
    std::fs::write(stop_dir.join("dev^empty.стоп"), "# only comment\n   \n").unwrap();
    let ctx_empty = make_ctx("Dev\\Empty", "DevDepot_commitObjects", "ONE-1\nValid");
    match v.validate(&ctx_empty).await.unwrap() {
        ValidationOutcome::Reject { rule_id, message } => {
            assert_eq!(rule_id, "stop-1");
            assert_eq!(message, "Default stop");
        }
        other => panic!("expected Reject with default msg, got {other:?}"),
    }
}

#[tokio::test]
async fn stop_file_cp1251_and_auto_encoding() {
    let dir = make_temp_dir();
    let stop_dir = dir.path().join("stops");
    std::fs::create_dir_all(&stop_dir).unwrap();

    let text = "Мораторий на помещение в хранилище";
    let (cp1251_bytes, _, had_errors) = WINDOWS_1251.encode(text);
    assert!(!had_errors);
    std::fs::write(stop_dir.join("repo1.стоп"), cp1251_bytes.as_ref()).unwrap();

    // Explicit cp1251
    let v_cp = StopFileValidator::new(
        "stop-cp".to_string(),
        stop_dir.clone(),
        StopFileEncoding::Cp1251,
        "Default".to_string(),
        true,
    );
    let ctx = make_ctx("Repo1", "DevDepot_commitObjects", "ONE-1\nValid");
    match v_cp.validate(&ctx).await.unwrap() {
        ValidationOutcome::Reject { message, .. } => assert_eq!(message, text),
        other => panic!("expected Reject, got {other:?}"),
    }

    // Auto encoding falls back to CP1251 when invalid UTF-8
    let v_auto = StopFileValidator::new(
        "stop-auto".to_string(),
        stop_dir.clone(),
        StopFileEncoding::Auto,
        "Default".to_string(),
        true,
    );
    match v_auto.validate(&ctx).await.unwrap() {
        ValidationOutcome::Reject { message, .. } => assert_eq!(message, text),
        other => panic!("expected Reject, got {other:?}"),
    }

    // Explicit utf8 rejects invalid UTF-8 bytes as ValidatorError::Io
    let v_utf8 = StopFileValidator::new(
        "stop-utf8".to_string(),
        stop_dir,
        StopFileEncoding::Utf8,
        "Default".to_string(),
        true,
    );
    let err = v_utf8.validate(&ctx).await.unwrap_err();
    assert!(matches!(err, ValidatorError::Io(_)), "got {err:?}");
}

#[tokio::test]
async fn stop_file_reference_fixture_utf8() {
    let dir = make_temp_dir();
    std::fs::write(
        dir.path().join("разработка^demo_repo.стоп"),
        "# comment\nХранилище закрыто на обновление 15/12/2025\n",
    )
    .unwrap();
    let v = StopFileValidator::new(
        "stop-ref".to_string(),
        dir.path().to_path_buf(),
        StopFileEncoding::Auto,
        "Default".to_string(),
        true,
    );
    let ctx = make_ctx(
        "Разработка/demo_repo",
        "DevDepot_commitObjects",
        "TASK-1\nValid",
    );
    match v.validate(&ctx).await.unwrap() {
        ValidationOutcome::Reject { message, .. } => {
            assert!(message.contains("15/12/2025"), "msg={message}");
        }
        other => panic!("expected Reject for reference stop file, got {other:?}"),
    }
}

#[tokio::test]
async fn stop_file_not_found_and_missing_stop_dir() {
    let dir = make_temp_dir();
    let missing_dir = dir.path().join("does_not_exist");

    // Missing stop_dir -> Allow (+ WARN)
    let v_missing_dir = StopFileValidator::new(
        "stop-missing-dir".to_string(),
        missing_dir,
        StopFileEncoding::Auto,
        "Default".to_string(),
        true,
    );
    let ctx = make_ctx("Dev/Repo", "DevDepot_commitObjects", "ONE-1\nValid");
    assert_eq!(
        v_missing_dir.validate(&ctx).await.unwrap(),
        ValidationOutcome::Allow
    );

    // Existing stop_dir, non-existent stop file -> Allow
    let stop_dir = dir.path().join("stops");
    std::fs::create_dir_all(&stop_dir).unwrap();
    let v_no_file = StopFileValidator::new(
        "stop-no-file".to_string(),
        stop_dir,
        StopFileEncoding::Auto,
        "Default".to_string(),
        true,
    );
    assert_eq!(
        v_no_file.validate(&ctx).await.unwrap(),
        ValidationOutcome::Allow
    );
}

#[tokio::test]
async fn stop_file_path_traversal_and_ads_rejected() {
    let dir = make_temp_dir();
    let stop_dir = dir.path().join("stops");
    std::fs::create_dir_all(&stop_dir).unwrap();

    let v = StopFileValidator::new(
        "stop-sec".to_string(),
        stop_dir,
        StopFileEncoding::Auto,
        "Default".to_string(),
        true,
    );

    for bad_alias in [
        "",
        "..",
        "../secret",
        "repo/../secret",
        "repo:stream",
        "C:foo",
        "repo\0name",
    ] {
        let mut ctx = make_ctx("placeholder", "DevDepot_commitObjects", "ONE-1\nValid");
        ctx.raw_alias = bad_alias.to_string();
        ctx.alias = bad_alias.to_lowercase();
        let res = v.validate(&ctx).await;
        assert!(
            matches!(res, Err(ValidatorError::Io(_))),
            "bad_alias={bad_alias:?} should return ValidatorError::Io, got {res:?}"
        );
    }
}

#[tokio::test]
async fn stop_file_rejects_symlink_or_reparse_point() {
    let dir = make_temp_dir();
    let stop_dir = dir.path().join("stops");
    let outside_dir = dir.path().join("outside");
    std::fs::create_dir_all(&stop_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();
    let outside_file = outside_dir.join("secret.txt");
    std::fs::write(&outside_file, "secret").unwrap();

    let link_path = stop_dir.join("evil.стоп");

    #[cfg(windows)]
    {
        // Try file symlink first; if unprivileged Windows denies symlink_file, use directory junction
        // which also sets FILE_ATTRIBUTE_REPARSE_POINT and requires no elevation.
        if std::os::windows::fs::symlink_file(&outside_file, &link_path).is_err() {
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link_path.to_string_lossy(),
                    &outside_dir.to_string_lossy(),
                ])
                .status()
                .unwrap();
            assert!(status.success(), "mklink /J failed");
        }
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_file, &link_path).unwrap();
    }

    let v = StopFileValidator::new(
        "stop-reparse".to_string(),
        stop_dir,
        StopFileEncoding::Auto,
        "Default".to_string(),
        true,
    );
    let ctx = make_ctx("evil", "DevDepot_commitObjects", "ONE-1\nValid");
    let res = v.validate(&ctx).await;
    assert!(
        matches!(res, Err(ValidatorError::Io(_))),
        "reparse point / symlink must return ValidatorError::Io, got {res:?}"
    );
}

struct PermissionCleanupGuard {
    path: PathBuf,
}

impl Drop for PermissionCleanupGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            let _ = std::process::Command::new("icacls")
                .args([
                    self.path.to_string_lossy().as_ref(),
                    "/remove:d",
                    "*S-1-1-0",
                ])
                .output();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o644));
        }
    }
}

#[tokio::test]
async fn stop_file_permission_denied_fail_closed_and_fail_open() {
    let dir = make_temp_dir();
    let stop_dir = dir.path().join("stops");
    std::fs::create_dir_all(&stop_dir).unwrap();
    let stop_file = stop_dir.join("locked.стоп");
    std::fs::write(&stop_file, "Blocked").unwrap();

    let _guard = PermissionCleanupGuard {
        path: stop_file.clone(),
    };

    #[cfg(windows)]
    {
        let out = std::process::Command::new("icacls")
            .args([
                stop_file.to_string_lossy().as_ref(),
                "/deny",
                "*S-1-1-0:(R)",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "icacls deny failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stop_file, std::fs::Permissions::from_mode(0o000)).unwrap();
    }

    // Direct validator returns ValidatorError::Io
    let v = StopFileValidator::new(
        "stop-perm".to_string(),
        stop_dir.clone(),
        StopFileEncoding::Auto,
        "Default".to_string(),
        true,
    );
    let ctx = make_ctx("locked", "DevDepot_commitObjects", "ONE-1\nValid");
    assert!(matches!(v.validate(&ctx).await, Err(ValidatorError::Io(_))));

    // RuleEngine with fail_closed -> Reject
    let toml_closed = format!(
        r#"
[defaults]
stop_dir = "{}"
fail_mode = "fail_closed"

[[rules]]
id = "stop-perm"
type = "stop_file"
methods = ["DevDepot_commitObjects"]
"#,
        stop_dir.to_string_lossy().replace('\\', "\\\\")
    );
    let (rules_closed, _) =
        RulesConfig::from_toml_str(&toml_closed, dir.path(), Path::new("rules.toml")).unwrap();
    let engine_closed =
        RuleEngine::from_rules_config(&rules_closed, &ValidatorsConfig::default()).unwrap();
    match engine_closed.evaluate(&ctx).await {
        ValidationOutcome::Reject { rule_id, .. } => assert_eq!(rule_id, "stop-perm"),
        other => panic!("expected Reject in fail_closed, got {other:?}"),
    }

    // RuleEngine with fail_open -> continues to next rule (not early Allow!)
    let toml_open = format!(
        r#"
[defaults]
stop_dir = "{}"

[[rules]]
id = "stop-perm"
type = "stop_file"
methods = ["DevDepot_commitObjects"]
fail_mode = "fail_open"

[[rules]]
id = "next-comment-rule"
type = "comment_regex"
methods = ["DevDepot_commitObjects"]
pattern = "^MUST_MATCH$"
error_message = "Reached second rule"
"#,
        stop_dir.to_string_lossy().replace('\\', "\\\\")
    );
    let (rules_open, _) =
        RulesConfig::from_toml_str(&toml_open, dir.path(), Path::new("rules.toml")).unwrap();
    let engine_open =
        RuleEngine::from_rules_config(&rules_open, &ValidatorsConfig::default()).unwrap();

    // Invalid comment must be rejected by the second rule!
    match engine_open.evaluate(&ctx).await {
        ValidationOutcome::Reject { rule_id, message } => {
            assert_eq!(rule_id, "next-comment-rule");
            assert_eq!(message, "Reached second rule");
        }
        other => panic!("expected Reject from second rule, got {other:?}"),
    }

    // Valid comment for second rule -> Allow
    let ctx_ok = make_ctx("locked", "DevDepot_commitObjects", "MUST_MATCH");
    assert_eq!(engine_open.evaluate(&ctx_ok).await, ValidationOutcome::Allow);
}

// ============================================================================
// 2. comment_regex tests
// ============================================================================

#[tokio::test]
async fn comment_regex_prefixes_repeated_placeholder_escape_and_substitutions() {
    let dir = make_temp_dir();
    let pf = dir.path().join("prefixes.txt");
    std::fs::write(&pf, "# comment\nONE\nC++\nA.B\n").unwrap();

    let v = CommentRegexValidator::new(
        "c-regex".to_string(),
        Some(pf),
        vec![],
        Some(r"(?i)\A{prefix}-[0-9]+\r?\n.{6,}\s+{prefix}\z".to_string()),
        None,
        false,
        true,
        Some("Bad '{comment}' by {user} in {alias}; ex={example_prefix}; list={prefixes}".to_string()),
        true,
    )
    .unwrap();

    // Escaped prefix `C++` and `A.B` match literally, repeated `{prefix}` works
    let ctx_ok = make_ctx("Dev/Repo", "DevDepot_commitObjects", "C++-42\nFixed bug A.B");
    assert_eq!(v.validate(&ctx_ok).await.unwrap(), ValidationOutcome::Allow);

    // `A.B` must NOT match `AXB` (regex::escape verified)
    let ctx_bad_escape = make_ctx("Dev/Repo", "DevDepot_commitObjects", "AXB-42\nFixed bug ONE");
    match v.validate(&ctx_bad_escape).await.unwrap() {
        ValidationOutcome::Reject { rule_id, message } => {
            assert_eq!(rule_id, "c-regex");
            assert!(message.contains("ex=ONE;"), "msg={message}");
            assert!(message.contains("list=ONE;C++;A.B"), "msg={message}");
            assert!(message.contains("by ivanov in Dev/Repo"), "msg={message}");
        }
        other => panic!("expected Reject, got {other:?}"),
    }
}

#[tokio::test]
async fn comment_regex_sokrlp_trim_and_missing_vs_empty_comment() {
    let v = CommentRegexValidator::new(
        "c-trim".to_string(),
        None,
        vec!["ONE".to_string()],
        Some(r"(?i)\A{prefix}-[0-9]+\r?\n.{6,}".to_string()),
        None,
        false,
        true,
        Some("Rejected".to_string()),
        false,
    )
    .unwrap();

    // `ONE-1\n      ` trims to `ONE-1`, which has no second line >= 6 chars -> Reject!
    let mut ctx_spaces = make_ctx("repo", "DevDepot_commitObjects", "ONE-1\n      ");
    // Explicitly test even without calling normalize_in_place, as well as with it
    ctx_spaces.comment = "ONE-1\n      ".to_string();
    assert!(matches!(
        v.validate(&ctx_spaces).await.unwrap(),
        ValidationOutcome::Reject { .. }
    ));

    // Empty comment -> Reject
    let ctx_empty = make_ctx("repo", "DevDepot_commitObjects", "");
    assert!(matches!(
        v.validate(&ctx_empty).await.unwrap(),
        ValidationOutcome::Reject { .. }
    ));
}

#[tokio::test]
async fn comment_regex_negate() {
    let v = CommentRegexValidator::new(
        "c-negate".to_string(),
        None,
        vec![],
        None,
        Some(r"(?i)\bWIP\b".to_string()),
        true,
        true,
        Some("WIP is forbidden".to_string()),
        false,
    )
    .unwrap();

    let ctx_wip = make_ctx("repo", "DevDepot_commitObjects", "WIP: test");
    assert!(matches!(
        v.validate(&ctx_wip).await.unwrap(),
        ValidationOutcome::Reject { .. }
    ));

    let ctx_ok = make_ctx("repo", "DevDepot_commitObjects", "ONE-123\nReady for review");
    assert_eq!(v.validate(&ctx_ok).await.unwrap(), ValidationOutcome::Allow);
}

#[tokio::test]
async fn comment_regex_empty_vs_missing_prefixes_file_and_no_hot_reload() {
    let dir = make_temp_dir();
    let pf = dir.path().join("prefixes.txt");

    // 1. Empty (comments-only) prefixes_file with allow_empty_prefixes = true -> Allow
    std::fs::write(&pf, "# only comments\n\n").unwrap();
    let v_empty_allow = CommentRegexValidator::new(
        "c-empty-allow".to_string(),
        Some(pf.clone()),
        vec![],
        Some(r"(?i)\A{prefix}-[0-9]+".to_string()),
        None,
        false,
        true,
        None,
        true,
    )
    .unwrap();
    let ctx = make_ctx("repo", "DevDepot_commitObjects", "anything");
    assert_eq!(
        v_empty_allow.validate(&ctx).await.unwrap(),
        ValidationOutcome::Allow
    );

    // 2. Empty prefixes_file with allow_empty_prefixes = false -> Reject
    let v_empty_deny = CommentRegexValidator::new(
        "c-empty-deny".to_string(),
        Some(pf.clone()),
        vec![],
        Some(r"(?i)\A{prefix}-[0-9]+".to_string()),
        None,
        false,
        false,
        Some("No prefixes".to_string()),
        true,
    )
    .unwrap();
    assert!(matches!(
        v_empty_deny.validate(&ctx).await.unwrap(),
        ValidationOutcome::Reject { .. }
    ));

    // 3. hot_reload = true: delete prefixes_file -> Err(ValidatorError::Io), restore -> Allow
    std::fs::write(&pf, "ONE\n").unwrap();
    let v_hot = CommentRegexValidator::new(
        "c-hot".to_string(),
        Some(pf.clone()),
        vec![],
        Some(r"(?i)\A{prefix}-[0-9]+".to_string()),
        None,
        false,
        true,
        Some("Bad".to_string()),
        true,
    )
    .unwrap();
    let ctx_one = make_ctx("repo", "DevDepot_commitObjects", "ONE-123");
    assert_eq!(v_hot.validate(&ctx_one).await.unwrap(), ValidationOutcome::Allow);

    std::fs::remove_file(&pf).unwrap();
    assert!(matches!(
        v_hot.validate(&ctx_one).await,
        Err(ValidatorError::Io(_))
    ));

    std::fs::write(&pf, "TWO\n").unwrap();
    // ONE-123 now rejected, TWO-123 allowed
    assert!(matches!(
        v_hot.validate(&ctx_one).await.unwrap(),
        ValidationOutcome::Reject { .. }
    ));
    let ctx_two = make_ctx("repo", "DevDepot_commitObjects", "TWO-123");
    assert_eq!(v_hot.validate(&ctx_two).await.unwrap(), ValidationOutcome::Allow);

    // 4. --no-hot-reload (hot_reload = false): delete prefixes_file -> still uses startup snapshot!
    let v_no_hot = CommentRegexValidator::new(
        "c-no-hot".to_string(),
        Some(pf.clone()),
        vec![],
        Some(r"(?i)\A{prefix}-[0-9]+".to_string()),
        None,
        false,
        true,
        Some("Bad".to_string()),
        false,
    )
    .unwrap();
    std::fs::remove_file(&pf).unwrap();
    assert_eq!(
        v_no_hot.validate(&ctx_two).await.unwrap(),
        ValidationOutcome::Allow
    );
}

// ============================================================================
// 3. RuleEngine: strict_reload, BrokenReloadState, and ArcSwap hot-reload
// ============================================================================

#[tokio::test]
async fn rule_engine_strict_reload_and_non_strict_reload() {
    let dir = make_temp_dir();
    let rules_path = dir.path().join("rules.toml");
    let valid_toml = r#"
[[rules]]
id = "r1"
type = "comment_regex"
methods = ["DevDepot_commitObjects", "DevDepot_changeVersion"]
pattern = "^ONE-[0-9]+$"
error_message = "Need ONE-N"
"#;
    std::fs::write(&rules_path, valid_toml).unwrap();

    // Non-strict reload: keeps previous valid generation on error
    let cfg_lenient = ValidatorsConfig {
        rules_file: rules_path.clone(),
        hot_reload: true,
        strict_reload: false,
        reload_debounce_ms: 50,
        on_error: FailMode::FailClosed,
    };
    let engine_lenient = RuleEngine::from_file(&rules_path, &cfg_lenient).unwrap();
    assert!(!engine_lenient.is_degraded_blocked());
    assert!(engine_lenient.last_reload_error().is_none());

    std::fs::write(&rules_path, "this is not valid toml [[[").unwrap();
    assert!(engine_lenient.reload_from_file(&rules_path).is_err());
    assert!(!engine_lenient.is_degraded_blocked());
    assert!(engine_lenient.last_reload_error().is_some());

    // Previous generation still works!
    let ctx_ok = make_ctx("repo", "DevDepot_commitObjects", "ONE-1");
    assert_eq!(
        engine_lenient.evaluate(&ctx_ok).await,
        ValidationOutcome::Allow
    );

    // Strict reload: enters BrokenReloadState on error
    std::fs::write(&rules_path, valid_toml).unwrap();
    let cfg_strict = ValidatorsConfig {
        rules_file: rules_path.clone(),
        hot_reload: true,
        strict_reload: true,
        reload_debounce_ms: 50,
        on_error: FailMode::FailClosed,
    };
    let engine_strict = RuleEngine::from_file(&rules_path, &cfg_strict).unwrap();
    std::fs::write(&rules_path, "invalid = [").unwrap();
    assert!(engine_strict.reload_from_file(&rules_path).is_err());
    assert!(engine_strict.is_degraded_blocked());
    assert!(engine_strict.last_reload_error().is_some());

    // Blocks validated methods
    assert!(matches!(
        engine_strict.evaluate(&ctx_ok).await,
        ValidationOutcome::Reject { .. }
    ));
    let ctx_cv = make_ctx("repo", "DevDepot_changeVersion", "ONE-1");
    assert!(matches!(
        engine_strict.evaluate(&ctx_cv).await,
        ValidationOutcome::Reject { .. }
    ));
    // Pass-through for non-validated methods
    let ctx_other = make_ctx("repo", "DevDepot_getObject", "");
    assert_eq!(
        engine_strict.evaluate(&ctx_other).await,
        ValidationOutcome::Allow
    );

    // Recover when valid rules.toml is restored
    std::fs::write(&rules_path, valid_toml).unwrap();
    engine_strict.reload_from_file(&rules_path).unwrap();
    assert!(!engine_strict.is_degraded_blocked());
    assert!(engine_strict.last_reload_error().is_none());
    assert_eq!(
        engine_strict.evaluate(&ctx_ok).await,
        ValidationOutcome::Allow
    );
}

#[tokio::test]
async fn rule_engine_arcswap_hot_reload_race_safety() {
    let dir = make_temp_dir();
    let rules_path = dir.path().join("rules.toml");
    let toml_a = r#"
[[rules]]
id = "r1"
type = "comment_regex"
methods = ["DevDepot_commitObjects"]
pattern = "^(ONE|TWO)-[0-9]+$"
"#;
    let toml_b = r#"
[[rules]]
id = "r1"
type = "comment_regex"
methods = ["DevDepot_commitObjects"]
pattern = "^(ONE|THREE)-[0-9]+$"
"#;
    std::fs::write(&rules_path, toml_a).unwrap();

    let cfg = ValidatorsConfig {
        rules_file: rules_path.clone(),
        hot_reload: true,
        strict_reload: false,
        reload_debounce_ms: 50,
        on_error: FailMode::FailClosed,
    };
    let engine = Arc::new(RuleEngine::from_file(&rules_path, &cfg).unwrap());

    let mut handles = Vec::new();
    for _ in 0..8 {
        let eng = Arc::clone(&engine);
        handles.push(tokio::spawn(async move {
            let ctx = make_ctx("repo", "DevDepot_commitObjects", "ONE-42");
            for _ in 0..200 {
                let res = eng.evaluate(&ctx).await;
                assert_eq!(res, ValidationOutcome::Allow);
            }
        }));
    }

    let eng_reload = Arc::clone(&engine);
    let rp = rules_path.clone();
    let reloader = tokio::spawn(async move {
        for i in 0..30 {
            let content = if i % 2 == 0 { toml_b } else { toml_a };
            std::fs::write(&rp, content).unwrap();
            eng_reload.reload_from_file(&rp).unwrap();
            tokio::task::yield_now().await;
        }
    });

    reloader.await.unwrap();
    for h in handles {
        h.await.unwrap();
    }
}

#[tokio::test]
async fn rule_engine_with_metrics_records_denies_and_reloads() {
    let dir = make_temp_dir();
    let rules_path = dir.path().join("rules.toml");
    let valid_toml = r#"
[[rules]]
id = "r-metrics"
type = "comment_regex"
methods = ["DevDepot_commitObjects"]
pattern = "^ONE-[0-9]+$"
"#;
    std::fs::write(&rules_path, valid_toml).unwrap();

    let cfg = ValidatorsConfig {
        rules_file: rules_path.clone(),
        hot_reload: true,
        strict_reload: false,
        reload_debounce_ms: 50,
        on_error: FailMode::FailClosed,
    };
    let metrics = MetricsRegistry::new();
    let engine = RuleEngine::from_file(&rules_path, &cfg)
        .unwrap()
        .with_metrics(Arc::clone(&metrics));

    let ctx_bad = make_ctx("repo", "DevDepot_commitObjects", "bad");
    assert!(matches!(
        engine.evaluate(&ctx_bad).await,
        ValidationOutcome::Reject { .. }
    ));

    engine.reload_from_file(&rules_path).unwrap();
    std::fs::write(&rules_path, "invalid = [").unwrap();
    assert!(engine.reload_from_file(&rules_path).is_err());

    let prom = metrics.render_prometheus();
    assert!(prom.contains("oproxy_validator_denies_total{rule_id=\"r-metrics\"} 1"), "prom={prom}");
    assert!(prom.contains("oproxy_rules_reload_total{status=\"ok\"} 1"), "prom={prom}");
    assert!(prom.contains("oproxy_rules_reload_total{status=\"error\"} 1"), "prom={prom}");
}

// ============================================================================
// 4. Gate 2 Astra regression tests (B-01, M-01, M-09, M-15, m-02, m-05, m-10)
// ============================================================================

#[tokio::test]
async fn b01_wildcard_input_in_alias_user_platform_cannot_bypass_rules() {
    let dir = make_temp_dir();
    let toml = r#"
[[rules]]
id = "r-alias-star"
type = "comment_regex"
methods = ["DevDepot_commitObjects"]
aliases = ["*"]
users = ["*"]
platform_versions = ["8.3.*"]
pattern = "^ONE-[0-9]+$"
"#;
    let (rules, _) = RulesConfig::from_toml_str(toml, dir.path(), Path::new("rules.toml")).unwrap();
    let engine = RuleEngine::from_rules_config(&rules, &ValidatorsConfig::default()).unwrap();

    for (alias, user, pv) in [
        ("*repo", "ivanov", "8.3.22.2143"),
        ("a*b", "*admin", "8.3.22.2143"),
        ("?repo", "user?1", "8.3.*"),
        ("**", "**", "8.3.25.0"),
    ] {
        let mut ctx = make_ctx(alias, "DevDepot_commitObjects", "invalid");
        ctx.user = Some(user.to_string());
        ctx.platform_version = Some(pv.to_string());
        assert!(
            matches!(engine.evaluate(&ctx).await, ValidationOutcome::Reject { .. }),
            "alias={alias:?} user={user:?} pv={pv:?} must NOT bypass rule"
        );
    }
}

#[tokio::test]
async fn m01_explicit_defaults_fail_closed_overrides_config_on_error() {
    let dir = make_temp_dir();
    let stop_dir = dir.path().join("stops");
    std::fs::create_dir_all(&stop_dir).unwrap();

    // Explicit defaults.fail_mode = "fail_closed" must NOT fall through to validators.on_error = "fail_open"
    let toml_explicit_closed = format!(
        r#"
[defaults]
stop_dir = "{}"
fail_mode = "fail_closed"

[[rules]]
id = "stop-sec"
type = "stop_file"
methods = ["DevDepot_commitObjects"]
"#,
        stop_dir.to_string_lossy().replace('\\', "\\\\")
    );
    let (rules_closed, _) =
        RulesConfig::from_toml_str(&toml_explicit_closed, dir.path(), Path::new("rules.toml"))
            .unwrap();
    let v_cfg_open = ValidatorsConfig {
        on_error: FailMode::FailOpen,
        ..ValidatorsConfig::default()
    };
    let engine = RuleEngine::from_rules_config(&rules_closed, &v_cfg_open).unwrap();
    // "/repo" triggers ValidatorError::Io
    let ctx_bad = make_ctx("/repo", "DevDepot_commitObjects", "ONE-1");
    assert!(matches!(
        engine.evaluate(&ctx_bad).await,
        ValidationOutcome::Reject { .. }
    ));

    // Omitted defaults.fail_mode falls through to validators.on_error = "fail_open"
    let toml_omitted = format!(
        r#"
[defaults]
stop_dir = "{}"

[[rules]]
id = "stop-sec"
type = "stop_file"
methods = ["DevDepot_commitObjects"]
"#,
        stop_dir.to_string_lossy().replace('\\', "\\\\")
    );
    let (rules_omitted, _) =
        RulesConfig::from_toml_str(&toml_omitted, dir.path(), Path::new("rules.toml")).unwrap();
    let engine_open = RuleEngine::from_rules_config(&rules_omitted, &v_cfg_open).unwrap();
    assert_eq!(engine_open.evaluate(&ctx_bad).await, ValidationOutcome::Allow);
}

#[tokio::test]
async fn m09_watcher_recovers_without_editing_rules_and_revoked_prefixes_not_cached() {
    let dir = make_temp_dir();
    let pf = dir.path().join("prefixes.txt");
    let rules_path = dir.path().join("rules.toml");
    std::fs::write(&pf, "ONE\n").unwrap();

    let toml_str = format!(
        r#"
[[rules]]
id = "c-watch"
type = "comment_regex"
methods = ["DevDepot_commitObjects"]
prefixes_file = "{}"
pattern_template = "^\\{{prefix\\}}-[0-9]+$"
"#,
        pf.to_string_lossy().replace('\\', "\\\\")
    )
    .replace("\\{{prefix\\}}", "{prefix}");

    std::fs::write(&rules_path, &toml_str).unwrap();

    let cfg = ValidatorsConfig {
        rules_file: rules_path.clone(),
        hot_reload: true,
        strict_reload: true,
        reload_debounce_ms: 50,
        on_error: FailMode::FailClosed,
    };
    let engine = Arc::new(RuleEngine::from_file(&rules_path, &cfg).unwrap());
    let cancel = tokio_util::sync::CancellationToken::new();
    engine.spawn_hot_reload_watcher(cancel.clone());

    // Delete prefixes_file and trigger a rules.toml mtime/len change so reload fails into BrokenReloadState
    std::fs::remove_file(&pf).unwrap();
    std::fs::write(&rules_path, format!("{toml_str}\n# trigger\n")).unwrap();

    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while !engine.is_degraded_blocked() {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("watcher should enter degraded_blocked");

    // Restore prefixes_file WITHOUT editing rules.toml again -> watcher must retry and recover!
    std::fs::write(&pf, "ONE\n").unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while engine.is_degraded_blocked() {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("watcher should recover automatically when prefixes_file is restored");
    cancel.cancel();

    // Now test revoked read permission on prefixes_file with unchanged metadata
    let _guard = PermissionCleanupGuard { path: pf.clone() };
    #[cfg(windows)]
    {
        let out = std::process::Command::new("icacls")
            .args([pf.to_string_lossy().as_ref(), "/deny", "*S-1-1-0:(R)"])
            .output()
            .unwrap();
        assert!(out.status.success());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pf, std::fs::Permissions::from_mode(0o000)).unwrap();
    }

    let ctx_one = make_ctx("repo", "DevDepot_commitObjects", "ONE-1");
    assert!(
        matches!(engine.evaluate(&ctx_one).await, ValidationOutcome::Reject { .. }),
        "revoked read access on prefixes_file must not serve cached prefixes"
    );
}

#[tokio::test]
async fn m15_single_pass_error_message_and_bounded_size() {
    let v = CommentRegexValidator::new(
        "c-m15".to_string(),
        None,
        vec!["ONE".to_string()],
        Some(r"^{prefix}-[0-9]+$".to_string()),
        None,
        false,
        true,
        Some("comment={comment} alias={alias} user={user} prefixes={prefixes}".to_string()),
        false,
    )
    .unwrap();

    // Comment containing `{prefixes}` and `{alias}` must NOT be re-expanded!
    let mut ctx = make_ctx("my_alias", "DevDepot_commitObjects", "literal {prefixes} {alias}");
    ctx.user = Some("u1".to_string());
    match v.validate(&ctx).await.unwrap() {
        ValidationOutcome::Reject { message, .. } => {
            assert_eq!(
                message,
                "comment=literal {prefixes} {alias} alias=my_alias user=u1 prefixes=ONE"
            );
        }
        other => panic!("expected Reject, got {other:?}"),
    }

    // Large comment repeated in template is bounded to MAX_ERROR_MESSAGE_BYTES (65536)
    let big_tpl = "{comment}{comment}".to_string();
    let v_big = CommentRegexValidator::new(
        "c-m15-big".to_string(),
        None,
        vec!["ONE".to_string()],
        Some(r"^{prefix}-[0-9]+$".to_string()),
        None,
        false,
        true,
        Some(big_tpl),
        false,
    )
    .unwrap();
    let big_comment = "x".repeat(50_000);
    let ctx_big = make_ctx("repo", "DevDepot_commitObjects", &big_comment);
    match v_big.validate(&ctx_big).await.unwrap() {
        ValidationOutcome::Reject { message, .. } => {
            assert!(message.len() <= oproxy::validators::comment_regex::MAX_ERROR_MESSAGE_BYTES);
        }
        other => panic!("expected Reject, got {other:?}"),
    }
}

#[tokio::test]
async fn m02_m05_m10_stop_file_absolute_alias_safe_error_and_size_limit() {
    let dir = make_temp_dir();
    let stop_dir = dir.path().join("stops");
    std::fs::create_dir_all(&stop_dir).unwrap();

    // m-02: absolute aliases rejected
    let v = StopFileValidator::new(
        "stop-m02".to_string(),
        stop_dir.clone(),
        StopFileEncoding::Auto,
        "Default".to_string(),
        true,
    );
    for abs in ["/repo", "\\repo", r"C:\repo"] {
        let ctx = make_ctx(abs, "DevDepot_commitObjects", "ONE-1");
        assert!(
            matches!(v.validate(&ctx).await, Err(ValidatorError::Io(_))),
            "absolute alias {abs:?} must be rejected"
        );
    }

    // m-10: oversized stop file (> MAX_STOP_FILE_BYTES) rejected as ValidatorError::Io
    let big_stop = stop_dir.join("big.стоп");
    std::fs::write(
        &big_stop,
        vec![b'a'; (oproxy::validators::stop_file::MAX_STOP_FILE_BYTES as usize) + 10],
    )
    .unwrap();
    let ctx_big = make_ctx("big", "DevDepot_commitObjects", "ONE-1");
    assert!(matches!(v.validate(&ctx_big).await, Err(ValidatorError::Io(_))));

    // m-05: FailClosed client message does not leak internal filesystem paths
    let toml_str = format!(
        r#"
[defaults]
stop_dir = "{}"

[[rules]]
id = "stop-safe"
type = "stop_file"
methods = ["DevDepot_commitObjects"]
"#,
        stop_dir.to_string_lossy().replace('\\', "\\\\")
    );
    let (rules, _) = RulesConfig::from_toml_str(&toml_str, dir.path(), Path::new("rules.toml")).unwrap();
    let engine = RuleEngine::from_rules_config(&rules, &ValidatorsConfig::default()).unwrap();
    match engine.evaluate(&ctx_big).await {
        ValidationOutcome::Reject { rule_id, message } => {
            assert_eq!(rule_id, "stop-safe");
            assert!(
                !message.contains(&stop_dir.to_string_lossy().to_string()),
                "client message leaked internal path: {message}"
            );
            assert!(!message.contains("big.стоп"), "client message leaked filename: {message}");
        }
        other => panic!("expected Reject, got {other:?}"),
    }
}

#[tokio::test]
async fn m09_m16_watcher_detects_edit_between_compile_and_start_and_concurrent_generations() {
    let dir = make_temp_dir();
    let rules_path = dir.path().join("rules.toml");
    let gen_a = r#"
[[rules]]
id = "gen-a"
type = "comment_regex"
methods = ["DevDepot_commitObjects"]
pattern = "^ALPHA-[0-9]+$"
"#;
    let gen_b = r#"
[[rules]]
id = "gen-b"
type = "comment_regex"
methods = ["DevDepot_commitObjects"]
pattern = "^BETA-[0-9]+$"
"#;
    std::fs::write(&rules_path, gen_a).unwrap();

    let cfg = ValidatorsConfig {
        rules_file: rules_path.clone(),
        hot_reload: true,
        strict_reload: false,
        reload_debounce_ms: 50,
        on_error: FailMode::FailClosed,
    };
    let engine = Arc::new(RuleEngine::from_file(&rules_path, &cfg).unwrap());

    // Edit rules.toml BEFORE spawn_hot_reload_watcher is called!
    std::fs::write(&rules_path, format!("{gen_b}\n# changed before watcher start\n")).unwrap();

    let cancel = tokio_util::sync::CancellationToken::new();
    engine.spawn_hot_reload_watcher(cancel.clone());

    // Watcher must detect the pre-start change and switch to gen-b!
    let ctx_beta = make_ctx("repo", "DevDepot_commitObjects", "BETA-1");
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            if engine.evaluate(&ctx_beta).await == ValidationOutcome::Allow {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("watcher should detect rules.toml edit made between compile and watcher start");

    // Concurrent readers while watcher reloads distinct generations (gen-b <-> gen-a)
    let mut readers = Vec::new();
    for _ in 0..4 {
        let eng = Arc::clone(&engine);
        readers.push(tokio::spawn(async move {
            let ctx_alpha = make_ctx("repo", "DevDepot_commitObjects", "ALPHA-7");
            let ctx_beta = make_ctx("repo", "DevDepot_commitObjects", "BETA-7");
            for _ in 0..60 {
                let a = eng.evaluate(&ctx_alpha).await;
                let b = eng.evaluate(&ctx_beta).await;
                // Under any single valid generation, ALPHA and BETA are mutually exclusive!
                assert_ne!(
                    a == ValidationOutcome::Allow,
                    b == ValidationOutcome::Allow,
                    "torn generation observed: alpha={a:?}, beta={b:?}"
                );
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }));
    }

    for i in 0..4 {
        tokio::time::sleep(std::time::Duration::from_millis(70)).await;
        let content = if i % 2 == 0 {
            format!("{gen_a}\n# toggle {i}\n")
        } else {
            format!("{gen_b}\n# toggle {i}\n")
        };
        std::fs::write(&rules_path, content).unwrap();
    }

    for r in readers {
        r.await.unwrap();
    }
    cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m16_multithread_concurrent_watcher_generation_safety() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let dir = make_temp_dir();
    let rules_path = dir.path().join("rules.toml");
    let gen_a = r#"
[[rules]]
id = "mt-a"
type = "comment_regex"
methods = ["DevDepot_commitObjects"]
pattern = "^MTA-[0-9]+$"
"#;
    let gen_b = r#"
[[rules]]
id = "mt-b"
type = "comment_regex"
methods = ["DevDepot_commitObjects"]
pattern = "^MTB-[0-9]+$"
"#;
    std::fs::write(&rules_path, gen_a).unwrap();
    let pre_stamp = RuleEngine::read_file_stamp(&rules_path);
    let rules_cfg = RulesConfig::load(&rules_path).unwrap();
    let cfg = ValidatorsConfig {
        rules_file: rules_path.clone(),
        hot_reload: true,
        strict_reload: false,
        reload_debounce_ms: 30,
        on_error: FailMode::FailClosed,
    };
    let engine = Arc::new(
        RuleEngine::from_rules_config(&rules_cfg, &cfg)
            .unwrap()
            .with_initial_rules_stamp(pre_stamp),
    );
    let cancel = tokio_util::sync::CancellationToken::new();
    engine.spawn_hot_reload_watcher(cancel.clone());

    let stop = Arc::new(AtomicBool::new(false));
    let saw_gen_a = Arc::new(AtomicBool::new(false));
    let saw_gen_b = Arc::new(AtomicBool::new(false));
    let total_evals = Arc::new(AtomicUsize::new(0));

    let mut workers = Vec::new();
    for _ in 0..8 {
        let eng = Arc::clone(&engine);
        let stop_flag = Arc::clone(&stop);
        let sa = Arc::clone(&saw_gen_a);
        let sb = Arc::clone(&saw_gen_b);
        let evals = Arc::clone(&total_evals);
        workers.push(tokio::spawn(async move {
            let ctx_a = make_ctx("repo", "DevDepot_commitObjects", "MTA-1");
            let ctx_b = make_ctx("repo", "DevDepot_commitObjects", "MTB-1");
            while !stop_flag.load(Ordering::Relaxed) {
                match eng.evaluate(&ctx_a).await {
                    ValidationOutcome::Allow => {
                        sa.store(true, Ordering::Release);
                    }
                    ValidationOutcome::Reject { rule_id, .. } => {
                        assert_eq!(rule_id, "mt-b", "ctx_a may only be rejected by gen-b");
                    }
                }
                match eng.evaluate(&ctx_b).await {
                    ValidationOutcome::Allow => {
                        sb.store(true, Ordering::Release);
                    }
                    ValidationOutcome::Reject { rule_id, .. } => {
                        assert_eq!(rule_id, "mt-a", "ctx_b may only be rejected by gen-a");
                    }
                }
                evals.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        }));
    }

    // Wait until workers actively observe gen-a
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while !saw_gen_a.load(Ordering::Acquire) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("workers should observe gen-a");

    // Toggle to gen-b and wait until workers actively observe gen-b while running
    std::fs::write(&rules_path, format!("{gen_b}\n# mt-1\n")).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while !saw_gen_b.load(Ordering::Acquire) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("workers should observe gen-b during concurrent reload");

    // Toggle back to gen-a and verify workers observe it again
    saw_gen_a.store(false, Ordering::Release);
    std::fs::write(&rules_path, format!("{gen_a}\n# mt-2\n")).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while !saw_gen_a.load(Ordering::Acquire) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("workers should observe gen-a again during concurrent reload");

    stop.store(true, Ordering::Release);
    for w in workers {
        w.await.unwrap();
    }
    assert!(total_evals.load(Ordering::Relaxed) >= 50);
    cancel.cancel();
}
