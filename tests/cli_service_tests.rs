use oproxy::config::TelemetryConfig;
use oproxy::observability::{build_telemetry_router, MetricsRegistry, TelemetryState};
use oproxy::service::{
    build_service_launch_args, format_scm_connect_error, is_scm_not_connected_error,
    resolve_service_name, run_service_lifecycle, ScmControl, ScmControlState, ScmState,
    ScmStatusSink, ScmStatusUpdate, ServiceLifecycleHooks,
};
use oproxy::types::RequestContext;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;

#[derive(Default, Clone)]
struct RecordingScmSink {
    updates: Arc<Mutex<Vec<ScmStatusUpdate>>>,
}

impl RecordingScmSink {
    fn snapshot(&self) -> Vec<ScmStatusUpdate> {
        self.updates.lock().unwrap().clone()
    }
}

impl ScmStatusSink for RecordingScmSink {
    fn set_status(&self, status: ScmStatusUpdate) -> Result<(), String> {
        self.updates.lock().unwrap().push(status);
        Ok(())
    }
}

fn test_tempdir() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(base).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

fn spawn_mock_crserver_hello(accept_count: usize) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock crserver");
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        for _ in 0..accept_count {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(&[0x53, 0xF5, 0xC6, 0x1A, 0x7B]);
                let _ = stream.flush();
            }
        }
    });
    (addr, handle)
}

fn spawn_mock_bad_upstream() -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock bad upstream");
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.write_all(b"NOPE!");
            let _ = stream.flush();
        }
    });
    (addr, handle)
}

fn write_test_rules(dir: &Path) -> PathBuf {
    let prefixes_path = dir.join("prefixes.txt");
    fs::write(&prefixes_path, "# allowed prefixes\nONE\nERP\n").unwrap();

    let rules_path = dir.join("rules.toml");
    fs::write(
        &rules_path,
        format!(
            r#"[defaults]
stop_dir = "stop-files"
fail_mode = "fail_closed"

[[rules]]
id = "commit-comment-prefix"
enabled = true
type = "comment_regex"
methods = ["DevDepot_commitObjects", "DevDepot_changeVersion"]
aliases = ["*"]
prefixes_file = "{}"
pattern_template = "(?i)\\A{{prefix}}-[0-9]+\\r?\\n.{{6,}}"
allow_empty_prefixes = true
error_message = "Bad comment for {{alias}}: {{prefixes}} (example {{example_prefix}}-1234)"
"#,
            prefixes_path.display().to_string().replace('\\', "\\\\")
        ),
    )
    .unwrap();
    rules_path
}

fn write_test_config(
    dir: &Path,
    rules_path: &Path,
    upstream: SocketAddr,
    extra_unknown_key: bool,
) -> PathBuf {
    let temp_dir = dir.join("temp");
    fs::create_dir_all(&temp_dir).unwrap();
    let cfg_path = dir.join("config.toml");
    let extra = if extra_unknown_key {
        "unknown_top_field = true\n"
    } else {
        ""
    };
    fs::write(
        &cfg_path,
        format!(
            r#"{extra}[server]
listen = "127.0.0.1:0"
temp_dir = "{}"

[service]
name = "CustomOproxySvc"

[telemetry]
enabled = false

[validators]
rules_file = "{}"
hot_reload = false
on_error = "fail_closed"

[routing]
unknown_version_policy = "fallback"
fallback_upstream = "{upstream}"
"#,
            temp_dir.display().to_string().replace('\\', "\\\\"),
            rules_path.display().to_string().replace('\\', "\\\\"),
        ),
    )
    .unwrap();
    cfg_path
}

// ---------------------------------------------------------------------------
// 1. CLI: validate-config --check-upstreams --strict
// ---------------------------------------------------------------------------

#[test]
fn test_cli_validate_config_check_upstreams_and_strict() {
    let tmp = test_tempdir();
    let rules = write_test_rules(tmp.path());
    let (upstream, handle) = spawn_mock_crserver_hello(2);
    let cfg_ok = write_test_config(tmp.path(), &rules, upstream, false);

    let bin = env!("CARGO_BIN_EXE_oproxy");
    let out = Command::new(bin)
        .args(["validate-config", "--config"])
        .arg(&cfg_ok)
        .args(["--check-upstreams", "--strict"])
        .output()
        .expect("run validate-config");
    assert_eq!(
        out.status.code(),
        Some(0),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Unknown key: allowed without --strict (exit 0), rejected with --strict (exit 2)
    let cfg_warn = write_test_config(tmp.path(), &rules, upstream, true);
    let out_no_strict = Command::new(bin)
        .args(["validate-config", "--config"])
        .arg(&cfg_warn)
        .arg("--check-upstreams")
        .output()
        .unwrap();
    assert_eq!(
        out_no_strict.status.code(),
        Some(0),
        "warning without --strict should exit 0, stderr: {}",
        String::from_utf8_lossy(&out_no_strict.stderr)
    );

    let out_strict = Command::new(bin)
        .args(["validate-config", "--config"])
        .arg(&cfg_warn)
        .arg("--strict")
        .output()
        .unwrap();
    assert_eq!(
        out_strict.status.code(),
        Some(2),
        "warning with --strict must exit 2"
    );

    let _ = handle.join();

    // Bad upstream greeting -> --check-upstreams must exit 2
    let (bad_upstream, bad_handle) = spawn_mock_bad_upstream();
    let cfg_bad_up = write_test_config(tmp.path(), &rules, bad_upstream, false);
    let out_bad = Command::new(bin)
        .args(["validate-config", "--config"])
        .arg(&cfg_bad_up)
        .arg("--check-upstreams")
        .output()
        .unwrap();
    assert_eq!(
        out_bad.status.code(),
        Some(2),
        "bad upstream greeting must exit 2"
    );
    let _ = bad_handle.join();
}

// ---------------------------------------------------------------------------
// 2. CLI: test-rules (exit codes 0/1/2, --json stdout vs stderr, TCP parity)
// ---------------------------------------------------------------------------

#[test]
fn test_cli_test_rules_exit_codes_json_and_tcp_parity() {
    let tmp = test_tempdir();
    let rules = write_test_rules(tmp.path());
    let bin = env!("CARGO_BIN_EXE_oproxy");

    // Exit 0 (ALLOW) + trailing whitespace trimmed like TCP СокрЛП
    let out_allow = Command::new(bin)
        .args(["test-rules", "--rules"])
        .arg(&rules)
        .env("OPROXY_CONFIG", tmp.path().join("nonexistent-config.toml"))
        .args([
            "--alias",
            "Разработка/Demo",
            "--method",
            "commit",
            "--comment",
            "  ONE-42\nFixed bug  ",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_allow.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_allow.stderr)
    );
    let json_allow: serde_json::Value =
        serde_json::from_slice(&out_allow.stdout).expect("valid JSON on stdout for ALLOW");
    let obj_allow = json_allow.as_object().expect("ALLOW JSON object");
    assert_eq!(obj_allow.get("verdict").and_then(|v| v.as_str()), Some("ALLOW"));
    assert_eq!(obj_allow.get("rule_id"), Some(&serde_json::Value::Null));
    assert_eq!(obj_allow.get("message"), Some(&serde_json::Value::Null));
    assert_eq!(obj_allow.get("exit_code").and_then(|v| v.as_i64()), Some(0));

    // Exit 1 (REJECT) -> stdout JSON
    let out_reject = Command::new(bin)
        .args(["test-rules", "--rules"])
        .arg(&rules)
        .args([
            "--alias",
            "Разработка/Demo",
            "--method",
            "commit",
            "--comment",
            "bad comment",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_reject.status.code(), Some(1));
    let json_reject: serde_json::Value =
        serde_json::from_slice(&out_reject.stdout).expect("valid JSON on stdout for REJECT");
    assert_eq!(json_reject["verdict"], "REJECT");
    assert_eq!(json_reject["rule_id"], "commit-comment-prefix");
    assert!(json_reject["message"].as_str().unwrap().contains("ONE;ERP"));
    assert_eq!(json_reject["exit_code"], 1);

    // Exit 2 (ERROR: missing rules file) -> stderr JSON
    let missing_rules = tmp.path().join("missing-rules.toml");
    let out_err = Command::new(bin)
        .args(["test-rules", "--rules"])
        .arg(&missing_rules)
        .args(["--alias", "demo", "--comment", "ONE-1\nhello", "--json"])
        .output()
        .unwrap();
    assert_eq!(out_err.status.code(), Some(2));
    assert!(
        out_err.stdout.is_empty(),
        "ERROR with --json must write to stderr, not stdout"
    );
    let json_err: serde_json::Value =
        serde_json::from_slice(&out_err.stderr).expect("valid JSON on stderr for ERROR");
    assert_eq!(json_err["verdict"], "ERROR");
    assert!(json_err["error"].as_str().is_some());
    assert_eq!(json_err["exit_code"], 2);

    // Parity check: RequestContext::normalize_in_place matches SPEC §3.3
    let mut ctx = RequestContext {
        raw_alias: "Разработка/Demo".to_string(),
        alias: "Разработка/Demo".to_string(),
        method: "DevDepot_changeVersion".to_string(),
        platform_version: Some("8.3.22.2143".to_string()),
        user: Some("ivanov".to_string()),
        comment: "  ONE-42\nFixed bug  ".to_string(),
        old_comment: Some("  old  ".to_string()),
        config_version: Some("1.0".to_string()),
        label: Some("  Метка  ".to_string()),
        label_comment: Some("  lbl  ".to_string()),
    };
    ctx.normalize_in_place();
    assert_eq!(ctx.alias, "разработка/demo");
    assert_eq!(ctx.comment, "ONE-42\nFixed bug");
    assert_eq!(ctx.old_comment.as_deref(), Some("old"));
    assert_eq!(ctx.label.as_deref(), Some("  Метка  "));
    assert_eq!(ctx.label_comment.as_deref(), Some("lbl"));
}

// ---------------------------------------------------------------------------
// 3. Telemetry: /healthz, /readyz (200/503), /metrics (no comment/password leaks)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_telemetry_healthz_readyz_and_metrics_no_leaks() {
    let ready_flag = Arc::new(AtomicBool::new(true));
    let ready_clone = Arc::clone(&ready_flag);

    let metrics = MetricsRegistry::new();
    metrics.inc_connections_active();
    metrics.record_request("DevDepot_commitObjects", "deny", "127.0.0.1:2542");
    metrics.record_validator_deny("commit-comment-prefix");
    metrics.observe_request_duration("DevDepot_commitObjects", 0.042);
    metrics.record_upstream_error("127.0.0.1:2542", "timeout");
    metrics.record_rules_reload(true);
    metrics.record_rules_reload(false);

    let state = TelemetryState {
        started_at: Instant::now(),
        metrics,
        readiness: Arc::new(move || {
            if ready_clone.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err("rules.toml reload failed".to_string())
            }
        }),
    };

    let cfg = TelemetryConfig::default();
    let app = build_telemetry_router(&cfg, state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http_get = move |path: &str| -> (u16, String) {
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        let status_line = resp.lines().next().unwrap_or("");
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        (code, body)
    };

    // /healthz -> 200
    let (code, body) = tokio::task::spawn_blocking(move || http_get("/healthz"))
        .await
        .unwrap();
    assert_eq!(code, 200);
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(health["status"], "ok");

    // /readyz -> 200 when ready, 503 when degraded
    let (code, _) = tokio::task::spawn_blocking(move || http_get("/readyz"))
        .await
        .unwrap();
    assert_eq!(code, 200);

    ready_flag.store(false, Ordering::SeqCst);
    let (code, body) = tokio::task::spawn_blocking(move || http_get("/readyz"))
        .await
        .unwrap();
    assert_eq!(code, 503);
    assert!(body.contains("not_ready"));

    // /metrics -> 200, Prometheus format, no sensitive comment/password fields
    let (code, body) = tokio::task::spawn_blocking(move || http_get("/metrics"))
        .await
        .unwrap();
    assert_eq!(code, 200);
    assert!(body.contains("oproxy_connections_active 1"));
    assert!(body.contains("oproxy_connections_total 1"));
    assert!(body.contains("oproxy_requests_total"));
    assert!(body.contains("oproxy_validator_denies_total"));
    assert!(body.contains("oproxy_request_duration_seconds"));
    assert!(body.contains("oproxy_upstream_errors_total"));
    assert!(body.contains("oproxy_rules_reload_total"));
    assert!(!body.contains("password"));
    assert!(!body.contains("comment="));
    assert!(!body.contains("auth="));

    server_task.abort();
}

// ---------------------------------------------------------------------------
// 4. Windows SCM lifecycle state-machine, handler & dunce::canonicalize tests
// ---------------------------------------------------------------------------

#[test]
fn test_service_install_dunce_canonicalize_and_custom_name() {
    let tmp = test_tempdir();
    let rules = write_test_rules(tmp.path());
    let (upstream, handle) = spawn_mock_crserver_hello(0);
    drop(handle);
    let cfg = write_test_config(tmp.path(), &rules, upstream, false);

    // Custom name from CLI overrides config, config overrides default
    assert_eq!(
        resolve_service_name(Some("MyCustomSvc"), Some(&cfg)).unwrap(),
        "MyCustomSvc"
    );
    assert_eq!(
        resolve_service_name(None, Some(&cfg)).unwrap(),
        "CustomOproxySvc"
    );
    // M-11: explicit missing/bad config must fail instead of falling back to OproxyService
    assert!(resolve_service_name(None, Some(&tmp.path().join("missing.toml"))).is_err());
    let bad_cfg = tmp.path().join("bad-config.toml");
    fs::write(&bad_cfg, "not valid toml [[[").unwrap();
    assert!(resolve_service_name(None, Some(&bad_cfg)).is_err());

    let args = build_service_launch_args(Some("MyCustomSvc"), &cfg, Some(&rules)).unwrap();
    let args_str: Vec<String> = args
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert_eq!(args_str[0], "service");
    assert_eq!(args_str[1], "run");
    assert!(args_str.windows(2).any(|w| w == ["--name", "MyCustomSvc"]));

    let cfg_arg = args_str
        .windows(2)
        .find(|w| w[0] == "--config")
        .map(|w| &w[1])
        .expect("--config in launch args");
    let rules_arg = args_str
        .windows(2)
        .find(|w| w[0] == "--rules")
        .map(|w| &w[1])
        .expect("--rules in launch args");

    assert!(
        !cfg_arg.starts_with(r"\\?\"),
        "dunce::canonicalize must strip \\\\?\\ prefix: {cfg_arg}"
    );
    assert!(
        !rules_arg.starts_with(r"\\?\"),
        "dunce::canonicalize must strip \\\\?\\ prefix: {rules_arg}"
    );
    assert!(Path::new(cfg_arg).is_absolute());
    assert!(Path::new(rules_arg).is_absolute());
}

#[test]
fn test_scm_control_handler_idempotent_stop_and_shutdown() {
    let intake_cancel = CancellationToken::new();
    let ctrl = ScmControlState::new(intake_cancel.clone());

    assert!(ctrl.handle_control(ScmControl::Interrogate).is_ok());
    assert!(!intake_cancel.is_cancelled());

    // First STOP triggers shutdown
    assert!(ctrl.handle_control(ScmControl::Stop).unwrap());
    assert!(intake_cancel.is_cancelled());

    // Repeated STOP and SHUTDOWN are idempotent (ignored)
    assert!(!ctrl.handle_control(ScmControl::Stop).unwrap());
    assert!(!ctrl.handle_control(ScmControl::Shutdown).unwrap());
}

#[test]
fn test_scm_error_1063_message() {
    assert!(is_scm_not_connected_error(1063));
    assert!(!is_scm_not_connected_error(5));
    let msg = format_scm_connect_error("OproxyService");
    assert!(msg.contains("oproxy run"));
    assert!(msg.contains("1063"));
}

#[tokio::test]
async fn test_scm_lifecycle_startup_failure_reports_stopped_nonzero() {
    let sink = RecordingScmSink::default();
    let intake_cancel = CancellationToken::new();
    let session_cancel = CancellationToken::new();
    let active_sessions = Arc::new(AtomicUsize::new(0));
    let session_notify = Arc::new(Notify::new());

    let hooks = ServiceLifecycleHooks {
        shutdown_grace_ms: 500,
        dynamic_grace_ms: None,
        intake_cancel,
        session_cancel,
        active_sessions,
        detached_work: None,
        include_global_detached_tasks: false,
        session_notify,
        stop_rx: tokio::sync::oneshot::channel::<()>().1,
    };

    let res = run_service_lifecycle(
        &sink,
        hooks,
        || Err("simulated config load failure".to_string()),
        || Ok(()),
        || async { Err::<(), String>("should not bind".to_string()) },
        |_intake, _session| async {},
    )
    .await;

    assert!(res.is_err());
    let updates = sink.snapshot();
    assert_eq!(updates[0].state, ScmState::StartPending);
    assert_eq!(updates[0].checkpoint, 1);
    let last = updates.last().unwrap();
    assert_eq!(last.state, ScmState::Stopped);
    assert_ne!(last.exit_code, 0);
}

#[tokio::test]
async fn test_scm_lifecycle_stop_while_accept_blocked_and_semaphore_saturated() {
    // 1) Stop while listener.accept() is blocked
    {
        let sink = RecordingScmSink::default();
        let intake_cancel = CancellationToken::new();
        let session_cancel = CancellationToken::new();
        let active_sessions = Arc::new(AtomicUsize::new(0));
        let session_notify = Arc::new(Notify::new());
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hooks = ServiceLifecycleHooks {
            shutdown_grace_ms: 500,
            dynamic_grace_ms: None,
            intake_cancel: intake_cancel.clone(),
            session_cancel,
            active_sessions,
            detached_work: None,
            include_global_detached_tasks: false,
            session_notify,
            stop_rx,
        };

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            intake_cancel.cancel();
            let _ = stop_tx.send(());
        });

        let res = run_service_lifecycle(
            &sink,
            hooks,
            || Ok(()),
            || Ok(()),
            || async { Ok(listener) },
            |listener, intake| async move {
                tokio::select! {
                    _ = intake.cancelled() => {}
                    _ = listener.accept() => {}
                }
            },
        )
        .await;

        assert!(res.is_ok());
        let updates = sink.snapshot();
        assert!(updates.iter().any(|u| u.state == ScmState::Running));
        assert!(updates.iter().any(|u| u.state == ScmState::StopPending));
        let last = updates.last().unwrap();
        assert_eq!(last.state, ScmState::Stopped);
        assert_eq!(last.exit_code, 0);
    }

    // 2) Stop while Semaphore::acquire() is saturated (max_connections full)
    {
        let sink = RecordingScmSink::default();
        let intake_cancel = CancellationToken::new();
        let session_cancel = CancellationToken::new();
        let active_sessions = Arc::new(AtomicUsize::new(0));
        let session_notify = Arc::new(Notify::new());
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let sem = Arc::new(Semaphore::new(1));
        let _held_permit = sem.clone().acquire_owned().await.unwrap();

        let hooks = ServiceLifecycleHooks {
            shutdown_grace_ms: 500,
            dynamic_grace_ms: None,
            intake_cancel: intake_cancel.clone(),
            session_cancel,
            active_sessions,
            detached_work: None,
            include_global_detached_tasks: false,
            session_notify,
            stop_rx,
        };

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            intake_cancel.cancel();
            let _ = stop_tx.send(());
        });

        let res = run_service_lifecycle(
            &sink,
            hooks,
            || Ok(()),
            || Ok(()),
            || async { Ok(()) },
            move |_unit, intake| async move {
                tokio::select! {
                    _ = intake.cancelled() => {}
                    _ = sem.acquire() => {}
                }
            },
        )
        .await;

        assert!(res.is_ok());
        let last = sink.snapshot().last().unwrap().clone();
        assert_eq!(last.state, ScmState::Stopped);
        assert_eq!(last.exit_code, 0);
    }
}

#[tokio::test]
async fn test_scm_lifecycle_active_transfer_completes_within_grace() {
    let sink = RecordingScmSink::default();
    let intake_cancel = CancellationToken::new();
    let session_cancel = CancellationToken::new();
    let active_sessions = Arc::new(AtomicUsize::new(1));
    let session_notify = Arc::new(Notify::new());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

    let active_clone = Arc::clone(&active_sessions);
    let notify_clone = Arc::clone(&session_notify);
    let session_cancel_clone = session_cancel.clone();
    let intake_clone = intake_cancel.clone();

    let hooks = ServiceLifecycleHooks {
        shutdown_grace_ms: 1000,
        dynamic_grace_ms: None,
        intake_cancel,
        session_cancel,
        active_sessions,
        detached_work: None,
        include_global_detached_tasks: false,
        session_notify,
        stop_rx,
    };

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        intake_clone.cancel();
        let _ = stop_tx.send(());
        tokio::time::sleep(Duration::from_millis(80)).await;
        active_clone.store(0, Ordering::SeqCst);
        notify_clone.notify_waiters();
    });

    let res = run_service_lifecycle(
        &sink,
        hooks,
        || Ok(()),
        || Ok(()),
        || async { Ok(()) },
        |_unit, intake| async move {
            intake.cancelled().await;
        },
    )
    .await;

    assert!(res.is_ok());
    assert!(
        !session_cancel_clone.is_cancelled(),
        "session_cancel must NOT fire when active transfer completes within shutdown_grace_ms"
    );
    let updates = sink.snapshot();
    let stop_pending_checkpoints: Vec<u32> = updates
        .iter()
        .filter(|u| u.state == ScmState::StopPending)
        .map(|u| u.checkpoint)
        .collect();
    assert!(stop_pending_checkpoints.len() >= 2);
    assert_eq!(updates.last().unwrap().state, ScmState::Stopped);
    assert_eq!(updates.last().unwrap().exit_code, 0);
}

#[tokio::test]
async fn test_scm_lifecycle_forced_cancel_after_grace_and_cleanup_deadline_exceeded() {
    // 1) Forced cancel after shutdown_grace_ms, cleanup succeeds within +2000ms -> exit_code 0
    {
        let sink = RecordingScmSink::default();
        let intake_cancel = CancellationToken::new();
        let session_cancel = CancellationToken::new();
        let active_sessions = Arc::new(AtomicUsize::new(1));
        let session_notify = Arc::new(Notify::new());
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let active_clone = Arc::clone(&active_sessions);
        let notify_clone = Arc::clone(&session_notify);
        let sc_clone = session_cancel.clone();
        let intake_clone = intake_cancel.clone();

        tokio::spawn(async move {
            sc_clone.cancelled().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            active_clone.store(0, Ordering::SeqCst);
            notify_clone.notify_waiters();
        });

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            intake_clone.cancel();
            let _ = stop_tx.send(());
        });

        let hooks = ServiceLifecycleHooks {
            shutdown_grace_ms: 80,
            dynamic_grace_ms: None,
            intake_cancel,
            session_cancel: session_cancel.clone(),
            active_sessions,
            detached_work: None,
            include_global_detached_tasks: false,
            session_notify,
            stop_rx,
        };

        let res = run_service_lifecycle(
            &sink,
            hooks,
            || Ok(()),
            || Ok(()),
            || async { Ok(()) },
            |_unit, intake| async move {
                intake.cancelled().await;
            },
        )
        .await;

        assert!(res.is_ok());
        assert!(session_cancel.is_cancelled());
        let last = sink.snapshot().last().unwrap().clone();
        assert_eq!(last.state, ScmState::Stopped);
        assert_eq!(last.exit_code, 0);
    }

    // 2) Cleanup deadline exceeded (shutdown_grace_ms + 2000) -> non-zero ServiceExitCode
    {
        let sink = RecordingScmSink::default();
        let intake_cancel = CancellationToken::new();
        let session_cancel = CancellationToken::new();
        let active_sessions = Arc::new(AtomicUsize::new(1));
        let session_notify = Arc::new(Notify::new());
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let intake_clone = intake_cancel.clone();

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            intake_clone.cancel();
            let _ = stop_tx.send(());
        });

        let hooks = ServiceLifecycleHooks {
            shutdown_grace_ms: 50,
            dynamic_grace_ms: None,
            intake_cancel,
            session_cancel,
            active_sessions, // never drops to 0 -> exceeds 50 + 2000 ms
            detached_work: None,
            include_global_detached_tasks: false,
            session_notify,
            stop_rx,
        };

        let res = run_service_lifecycle(
            &sink,
            hooks,
            || Ok(()),
            || Ok(()),
            || async { Ok(()) },
            |_unit, intake| async move {
                intake.cancelled().await;
            },
        )
        .await;

        assert!(res.is_err());
        let last = sink.snapshot().last().unwrap().clone();
        assert_eq!(last.state, ScmState::Stopped);
        assert_ne!(last.exit_code, 0);
    }
}

// ---------------------------------------------------------------------------
// 5. M-16 / B-04 Integration tests: real TCP parity, reload+readiness, SCM+listener drain
// ---------------------------------------------------------------------------

static REAL_PROXY_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn build_commit_frame(alias: &str, comment: &str) -> Vec<u8> {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <crs:call xmlns:crs=\"http://v8.1c.ru/8.2/crs\" alias=\"{alias}\" name=\"DevDepot_commitObjects\" version=\"8.3.22.2143\">\
         <crs:auth user=\"ivanov\" password=\"SuperSecret123\"/>\
         <crs:params><crs:comment>{comment}</crs:comment></crs:params>\
         </crs:call>"
    );
    let mut frame = Vec::new();
    frame.extend_from_slice(
        format!(
            "POST / HTTP/1.1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n",
            xml.len()
        )
        .as_bytes(),
    );
    frame.extend_from_slice(xml.as_bytes());
    frame.extend_from_slice(&[0x66, 0x53, 0xB2, 0xA6]); // END_MARKER
    frame
}

fn read_until_end_marker(stream: &mut std::net::TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let marker = [0x66u8, 0x53, 0xB2, 0xA6];
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    loop {
        let n = stream.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.windows(4).any(|w| w == marker) {
            break;
        }
    }
    out
}

#[tokio::test]
async fn test_cli_test_rules_tcp_parity_real_proxy() {
    let _proxy_lock = REAL_PROXY_LOCK.lock().await;
    use oproxy::config::{AppConfig, ValidatorsConfig};
    use oproxy::dispatcher::{ConfigRouteDispatcher, RouteDispatcher};
    use oproxy::proxy::{run_listener_with_hooks, ListenerHooks, ResourceQuotas, ShutdownTokens};
    use oproxy::validators::RuleEngine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = test_tempdir();
    let rules_path = write_test_rules(tmp.path());

    // Mock crserver that echoes a valid HTTP response + END_MARKER
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = up_listener.accept().await {
            sock.write_all(&[0x53, 0xF5, 0xC6, 0x1A, 0x7B])
                .await
                .unwrap();
            let mut req_buf = [0u8; 4096];
            let _ = sock.read(&mut req_buf).await;
            let body = b"OK_UPSTREAM";
            let mut resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            resp.extend_from_slice(body);
            resp.extend_from_slice(&[0x66, 0x53, 0xB2, 0xA6]);
            let _ = sock.write_all(&resp).await;
        }
    });

    let cfg_path = write_test_config(tmp.path(), &rules_path, up_addr, false);
    let cfg = Arc::new(AppConfig::load(&cfg_path).unwrap());
    let dispatcher: Arc<dyn RouteDispatcher> =
        Arc::new(ConfigRouteDispatcher::from_config(&cfg.routing).unwrap());
    let rules = Arc::new(RuleEngine::from_file(&rules_path, &ValidatorsConfig::default()).unwrap());
    let quotas = Arc::new(ResourceQuotas::new(
        cfg.server.max_total_body_memory_bytes,
        cfg.server.max_total_spool_bytes,
        Duration::from_millis(cfg.server.quota_wait_timeout_ms),
    ));

    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let intake = CancellationToken::new();
    let session = CancellationToken::new();
    let intake_clone = intake.clone();
    let session_clone = session.clone();

    let server_task = tokio::spawn(async move {
        let _ = run_listener_with_hooks(
            proxy_listener,
            cfg,
            dispatcher,
            rules,
            quotas,
            ShutdownTokens {
                intake_cancel: intake_clone,
                session_cancel: session_clone,
            },
            ListenerHooks::default(),
        )
        .await;
    });

    let (allow_resp, reject_resp) = tokio::task::spawn_blocking(move || {
        let mut client = std::net::TcpStream::connect(proxy_addr).unwrap();
        let mut hello = [0u8; 5];
        client.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [0x53, 0xF5, 0xC6, 0x1A, 0x7B]);

        // 1) Valid comment with leading/trailing spaces (must ALLOW)
        client
            .write_all(&build_commit_frame("Разработка/Demo", "  ONE-42\nFixed bug  "))
            .unwrap();
        let r1 = read_until_end_marker(&mut client);

        // 2) Invalid comment (must REJECT with crs:call_exception)
        client
            .write_all(&build_commit_frame("Разработка/Demo", "bad comment"))
            .unwrap();
        let r2 = read_until_end_marker(&mut client);
        (r1, r2)
    })
    .await
    .unwrap();

    assert!(String::from_utf8_lossy(&allow_resp).contains("OK_UPSTREAM"));
    assert!(String::from_utf8_lossy(&reject_resp).contains("call_exception"));

    // Verify CLI test-rules matches TCP verdict for both
    let bin = env!("CARGO_BIN_EXE_oproxy");
    let cli_allow = Command::new(bin)
        .args(["test-rules", "--rules"])
        .arg(&rules_path)
        .args([
            "--alias",
            "Разработка/Demo",
            "--method",
            "commit",
            "--comment",
            "  ONE-42\nFixed bug  ",
        ])
        .output()
        .unwrap();
    assert_eq!(cli_allow.status.code(), Some(0));

    let cli_reject = Command::new(bin)
        .args(["test-rules", "--rules"])
        .arg(&rules_path)
        .args([
            "--alias",
            "Разработка/Demo",
            "--method",
            "commit",
            "--comment",
            "bad comment",
        ])
        .output()
        .unwrap();
    assert_eq!(cli_reject.status.code(), Some(1));

    intake.cancel();
    session.cancel();
    let _ = server_task.await;
    let _ = up_task.await;
}

#[tokio::test]
async fn test_telemetry_real_reload_readiness_and_traffic_metrics() {
    let _proxy_lock = REAL_PROXY_LOCK.lock().await;
    use oproxy::config::{AppConfig, ValidatorsConfig};
    use oproxy::dispatcher::{ConfigRouteDispatcher, RouteDispatcher};
    use oproxy::proxy::{run_listener_with_hooks, ListenerHooks, ResourceQuotas, ShutdownTokens};
    use oproxy::validators::RuleEngine;

    let tmp = test_tempdir();
    let rules_path = write_test_rules(tmp.path());
    let valid_rules = fs::read_to_string(&rules_path).unwrap();

    let (upstream_addr, up_handle) = spawn_mock_crserver_hello(0);
    drop(up_handle);
    let cfg_path = write_test_config(tmp.path(), &rules_path, upstream_addr, false);
    let cfg = Arc::new(AppConfig::load(&cfg_path).unwrap());
    let dispatcher: Arc<dyn RouteDispatcher> =
        Arc::new(ConfigRouteDispatcher::from_config(&cfg.routing).unwrap());
    let metrics = MetricsRegistry::new();
    let v_cfg = ValidatorsConfig {
        hot_reload: true,
        reload_debounce_ms: 50,
        ..Default::default()
    };
    let rules = Arc::new(
        RuleEngine::from_file(&rules_path, &v_cfg)
            .unwrap()
            .with_metrics(Arc::clone(&metrics)),
    );
    let quotas = Arc::new(ResourceQuotas::new(
        cfg.server.max_total_body_memory_bytes,
        cfg.server.max_total_spool_bytes,
        Duration::from_millis(cfg.server.quota_wait_timeout_ms),
    ));

    let intake = CancellationToken::new();
    let session = CancellationToken::new();
    rules.spawn_hot_reload_watcher(intake.clone());

    let rules_for_ready = Arc::clone(&rules);
    let t_state = TelemetryState {
        started_at: Instant::now(),
        metrics: Arc::clone(&metrics),
        readiness: Arc::new(move || match rules_for_ready.last_reload_error() {
            Some(err) => Err(err),
            None => Ok(()),
        }),
    };
    let t_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let t_addr = t_listener.local_addr().unwrap();
    let t_app = build_telemetry_router(&TelemetryConfig::default(), t_state);
    let t_task = tokio::spawn(async move {
        let _ = axum::serve(t_listener, t_app).await;
    });

    let p_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p_addr = p_listener.local_addr().unwrap();
    let intake_clone = intake.clone();
    let session_clone = session.clone();
    let p_task = tokio::spawn(async move {
        let _ = run_listener_with_hooks(
            p_listener,
            cfg,
            dispatcher,
            rules,
            quotas,
            ShutdownTokens {
                intake_cancel: intake_clone,
                session_cancel: session_clone,
            },
            ListenerHooks {
                metrics: Some(metrics),
                active_sessions: None,
                session_notify: None,
            },
        )
        .await;
    });

    // Send a rejected TCP commit with secret password & comment
    tokio::task::spawn_blocking(move || {
        let mut client = std::net::TcpStream::connect(p_addr).unwrap();
        let mut hello = [0u8; 5];
        client.read_exact(&mut hello).unwrap();
        client
            .write_all(&build_commit_frame(
                "Разработка/Demo",
                "SecretCommitCommentShouldNotLeak",
            ))
            .unwrap();
        let resp = read_until_end_marker(&mut client);
        assert!(String::from_utf8_lossy(&resp).contains("call_exception"));
    })
    .await
    .unwrap();

    let http_get = move |path: &str| -> (u16, String) {
        let mut stream = std::net::TcpStream::connect(t_addr).unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: {t_addr}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        let code: u16 = resp
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        (code, body)
    };

    let (code, _) = tokio::task::spawn_blocking(move || http_get("/readyz"))
        .await
        .unwrap();
    assert_eq!(code, 200);

    let (code, metrics_body) = tokio::task::spawn_blocking(move || http_get("/metrics"))
        .await
        .unwrap();
    assert_eq!(code, 200);
    assert!(metrics_body.contains("oproxy_connections_total 1"));
    assert!(metrics_body.contains("oproxy_validator_denies_total{rule_id=\"commit-comment-prefix\"} 1"));
    assert!(!metrics_body.contains("SuperSecret123"));
    assert!(!metrics_body.contains("SecretCommitCommentShouldNotLeak"));

    // Break rules.toml -> watcher detects -> /readyz becomes 503
    tokio::time::sleep(Duration::from_millis(80)).await;
    fs::write(&rules_path, "invalid toml [[[").unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (code, _) = tokio::task::spawn_blocking(move || http_get("/readyz"))
            .await
            .unwrap();
        if code == 503 {
            break;
        }
        assert!(Instant::now() < deadline, "/readyz did not turn 503 after broken reload");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Restore rules.toml -> watcher recovers -> /readyz becomes 200
    tokio::time::sleep(Duration::from_millis(80)).await;
    fs::write(&rules_path, valid_rules).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (code, _) = tokio::task::spawn_blocking(move || http_get("/readyz"))
            .await
            .unwrap();
        if code == 200 {
            break;
        }
        assert!(Instant::now() < deadline, "/readyz did not recover to 200");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    intake.cancel();
    session.cancel();
    let _ = p_task.await;
    t_task.abort();
}

#[tokio::test]
async fn test_scm_lifecycle_real_tcp_transfer_drains_past_500ms() {
    let _proxy_lock = REAL_PROXY_LOCK.lock().await;
    use oproxy::config::{AppConfig, ValidatorsConfig};
    use oproxy::dispatcher::{ConfigRouteDispatcher, RouteDispatcher};
    use oproxy::proxy::{run_listener_with_hooks, ListenerHooks, ResourceQuotas, ShutdownTokens};
    use oproxy::validators::RuleEngine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = test_tempdir();
    let rules_path = write_test_rules(tmp.path());

    // Upstream delays 700ms (> old 500ms bug!) before replying
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = up_listener.accept().await {
            sock.write_all(&[0x53, 0xF5, 0xC6, 0x1A, 0x7B])
                .await
                .unwrap();
            let mut req_buf = [0u8; 4096];
            let _ = sock.read(&mut req_buf).await;
            tokio::time::sleep(Duration::from_millis(700)).await;
            let body = b"SLOW_OK";
            let mut resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            resp.extend_from_slice(body);
            resp.extend_from_slice(&[0x66, 0x53, 0xB2, 0xA6]);
            let _ = sock.write_all(&resp).await;
        }
    });

    let cfg_path = write_test_config(tmp.path(), &rules_path, up_addr, false);
    let cfg = Arc::new(AppConfig::load(&cfg_path).unwrap());
    let dispatcher: Arc<dyn RouteDispatcher> =
        Arc::new(ConfigRouteDispatcher::from_config(&cfg.routing).unwrap());
    let rules = Arc::new(RuleEngine::from_file(&rules_path, &ValidatorsConfig::default()).unwrap());
    let quotas = Arc::new(ResourceQuotas::new(
        cfg.server.max_total_body_memory_bytes,
        cfg.server.max_total_spool_bytes,
        Duration::from_millis(cfg.server.quota_wait_timeout_ms),
    ));

    let sink = RecordingScmSink::default();
    let intake_cancel = CancellationToken::new();
    let session_cancel = CancellationToken::new();
    let active_sessions = Arc::new(AtomicUsize::new(0));
    let session_notify = Arc::new(Notify::new());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let ctrl = Arc::new(ScmControlState::with_stop_sender(
        intake_cancel.clone(),
        stop_tx,
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();

    let client_handle = tokio::task::spawn_blocking(move || {
        // Wait briefly for listener to enter Running
        std::thread::sleep(Duration::from_millis(50));
        let mut client = std::net::TcpStream::connect(proxy_addr).unwrap();
        let mut hello = [0u8; 5];
        client.read_exact(&mut hello).unwrap();
        client
            .write_all(&build_commit_frame("Разработка/Demo", "ONE-42\nFixed bug"))
            .unwrap();
        read_until_end_marker(&mut client)
    });

    let ctrl_clone = Arc::clone(&ctrl);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert!(ctrl_clone.handle_control(ScmControl::Stop).unwrap());
    });

    let active_clone = Arc::clone(&active_sessions);
    let notify_clone = Arc::clone(&session_notify);
    let sc_clone = session_cancel.clone();

    let hooks = ServiceLifecycleHooks {
        shutdown_grace_ms: 2000,
        dynamic_grace_ms: None,
        intake_cancel,
        session_cancel: session_cancel.clone(),
        active_sessions,
        detached_work: None,
        include_global_detached_tasks: false,
        session_notify,
        stop_rx,
    };

    let res = run_service_lifecycle(
        &sink,
        hooks,
        || Ok(()),
        || Ok(()),
        || async { Ok(listener) },
        move |l, intake| async move {
            let _ = run_listener_with_hooks(
                l,
                cfg,
                dispatcher,
                rules,
                quotas,
                ShutdownTokens {
                    intake_cancel: intake,
                    session_cancel: sc_clone,
                },
                ListenerHooks {
                    metrics: None,
                    active_sessions: Some(active_clone),
                    session_notify: Some(notify_clone),
                },
            )
            .await;
        },
    )
    .await;

    assert!(res.is_ok(), "lifecycle failed: {res:?}");
    assert!(
        !session_cancel.is_cancelled(),
        "700ms transfer must drain within 2000ms grace without forced cancel"
    );
    let client_resp = client_handle.await.unwrap();
    assert!(String::from_utf8_lossy(&client_resp).contains("SLOW_OK"));
    let last = sink.snapshot().last().unwrap().clone();
    assert_eq!(last.state, ScmState::Stopped);
    assert_eq!(last.exit_code, 0);
    let _ = up_task.await;
}

#[tokio::test]
async fn test_scm_lifecycle_real_tcp_forced_cancel_after_grace() {
    let _proxy_lock = REAL_PROXY_LOCK.lock().await;
    use oproxy::config::{AppConfig, ValidatorsConfig};
    use oproxy::dispatcher::{ConfigRouteDispatcher, RouteDispatcher};
    use oproxy::proxy::{run_listener_with_hooks, ListenerHooks, ResourceQuotas, ShutdownTokens};
    use oproxy::validators::RuleEngine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = test_tempdir();
    let rules_path = write_test_rules(tmp.path());

    // Upstream accepts, sends HELLO, reads request, and stalls indefinitely
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_hold = CancellationToken::new();
    let up_hold_clone = up_hold.clone();
    let up_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = up_listener.accept().await {
            let _ = sock.write_all(&[0x53, 0xF5, 0xC6, 0x1A, 0x7B]).await;
            let mut req_buf = [0u8; 4096];
            let _ = sock.read(&mut req_buf).await;
            up_hold_clone.cancelled().await;
        }
    });

    let cfg_path = write_test_config(tmp.path(), &rules_path, up_addr, false);
    let cfg = Arc::new(AppConfig::load(&cfg_path).unwrap());
    let dispatcher: Arc<dyn RouteDispatcher> =
        Arc::new(ConfigRouteDispatcher::from_config(&cfg.routing).unwrap());
    let rules = Arc::new(RuleEngine::from_file(&rules_path, &ValidatorsConfig::default()).unwrap());
    let quotas = Arc::new(ResourceQuotas::new(
        cfg.server.max_total_body_memory_bytes,
        cfg.server.max_total_spool_bytes,
        Duration::from_millis(cfg.server.quota_wait_timeout_ms),
    ));

    let sink = RecordingScmSink::default();
    let intake_cancel = CancellationToken::new();
    let session_cancel = CancellationToken::new();
    let active_sessions = Arc::new(AtomicUsize::new(0));
    let session_notify = Arc::new(Notify::new());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let ctrl = Arc::new(ScmControlState::with_stop_sender(
        intake_cancel.clone(),
        stop_tx,
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();

    let client_handle = tokio::task::spawn_blocking(move || {
        std::thread::sleep(Duration::from_millis(40));
        let mut client = std::net::TcpStream::connect(proxy_addr).unwrap();
        let mut hello = [0u8; 5];
        client.read_exact(&mut hello).unwrap();
        client
            .write_all(&build_commit_frame("Разработка/Demo", "ONE-42\nFixed bug"))
            .unwrap();
        let mut buf = [0u8; 256];
        let _ = client.read(&mut buf);
    });

    let ctrl_clone = Arc::clone(&ctrl);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(ctrl_clone.handle_control(ScmControl::Stop).unwrap());
    });

    let active_clone = Arc::clone(&active_sessions);
    let notify_clone = Arc::clone(&session_notify);
    let sc_clone = session_cancel.clone();

    let hooks = ServiceLifecycleHooks {
        shutdown_grace_ms: 150,
        dynamic_grace_ms: None,
        intake_cancel,
        session_cancel: session_cancel.clone(),
        active_sessions,
        detached_work: None,
        include_global_detached_tasks: false,
        session_notify,
        stop_rx,
    };

    let res = run_service_lifecycle(
        &sink,
        hooks,
        || Ok(()),
        || Ok(()),
        || async { Ok(listener) },
        move |l, intake| async move {
            let _ = run_listener_with_hooks(
                l,
                cfg,
                dispatcher,
                rules,
                quotas,
                ShutdownTokens {
                    intake_cancel: intake,
                    session_cancel: sc_clone,
                },
                ListenerHooks {
                    metrics: None,
                    active_sessions: Some(active_clone),
                    session_notify: Some(notify_clone),
                },
            )
            .await;
        },
    )
    .await;

    assert!(res.is_ok(), "forced cancel should complete within +2000ms: {res:?}");
    assert!(session_cancel.is_cancelled());
    let last = sink.snapshot().last().unwrap().clone();
    assert_eq!(last.state, ScmState::Stopped);
    assert_eq!(last.exit_code, 0);

    up_hold.cancel();
    let _ = client_handle.await;
    let _ = up_task.await;
}

#[tokio::test]
async fn test_scm_lifecycle_real_listener_cleanup_deadline_exceeded() {
    use oproxy::config::{AppConfig, ValidatorsConfig};
    use oproxy::dispatcher::{ConfigRouteDispatcher, RouteDispatcher};
    use oproxy::proxy::{run_listener_with_hooks, ListenerHooks, ResourceQuotas, ShutdownTokens};
    use oproxy::validators::RuleEngine;

    let tmp = test_tempdir();
    let rules_path = write_test_rules(tmp.path());
    let (up_addr, up_handle) = spawn_mock_crserver_hello(0);
    drop(up_handle);
    let cfg_path = write_test_config(tmp.path(), &rules_path, up_addr, false);
    let cfg = Arc::new(AppConfig::load(&cfg_path).unwrap());
    let dispatcher: Arc<dyn RouteDispatcher> =
        Arc::new(ConfigRouteDispatcher::from_config(&cfg.routing).unwrap());
    let rules = Arc::new(RuleEngine::from_file(&rules_path, &ValidatorsConfig::default()).unwrap());
    let quotas = Arc::new(ResourceQuotas::new(
        cfg.server.max_total_body_memory_bytes,
        cfg.server.max_total_spool_bytes,
        Duration::from_millis(cfg.server.quota_wait_timeout_ms),
    ));

    let sink = RecordingScmSink::default();
    let intake_cancel = CancellationToken::new();
    let session_cancel = CancellationToken::new();
    let active_sessions = Arc::new(AtomicUsize::new(0));
    let session_notify = Arc::new(Notify::new());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let ctrl = Arc::new(ScmControlState::with_stop_sender(
        intake_cancel.clone(),
        stop_tx,
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();

    let ctrl_clone = Arc::clone(&ctrl);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(ctrl_clone.handle_control(ScmControl::Stop).unwrap());
    });

    let active_clone = Arc::clone(&active_sessions);
    let notify_clone = Arc::clone(&session_notify);
    let sc_clone = session_cancel.clone();

    let hooks = ServiceLifecycleHooks {
        shutdown_grace_ms: 50,
        dynamic_grace_ms: None,
        intake_cancel,
        session_cancel,
        active_sessions,
        detached_work: None,
        include_global_detached_tasks: true,
        session_notify,
        stop_rx,
    };

    let res = run_service_lifecycle(
        &sink,
        hooks,
        || Ok(()),
        || Ok(()),
        || async { Ok(listener) },
        move |l, intake| async move {
            let _ = run_listener_with_hooks(
                l,
                cfg,
                dispatcher,
                rules,
                quotas,
                ShutdownTokens {
                    intake_cancel: intake,
                    session_cancel: sc_clone,
                },
                ListenerHooks {
                    metrics: None,
                    active_sessions: Some(active_clone),
                    session_notify: Some(notify_clone),
                },
            )
            .await;
            // Simulate post-listener cleanup hanging beyond shutdown_grace_ms + 2000ms
            tokio::time::sleep(Duration::from_millis(2500)).await;
        },
    )
    .await;

    assert!(res.is_err());
    let last = sink.snapshot().last().unwrap().clone();
    assert_eq!(last.state, ScmState::Stopped);
    assert_ne!(last.exit_code, 0);
}

#[tokio::test]
async fn test_scm_lifecycle_cleanup_deadline_with_active_spool_and_parser_work() {
    let _proxy_lock = REAL_PROXY_LOCK.lock().await;
    use oproxy::config::{AppConfig, ValidatorsConfig};
    use oproxy::dispatcher::{ConfigRouteDispatcher, RouteDispatcher};
    use oproxy::protocol::FramedBody;
    use oproxy::proxy::{
        active_detached_tasks, run_listener_with_hooks, ListenerHooks, ResourceQuotas,
        ShutdownTokens,
    };
    use oproxy::validators::RuleEngine;
    use oproxy::protocol::TestHold;
    use oproxy::xml_parser::{extract_request_context_cancellable, set_test_parser_hold};
    use std::io::Seek;

    struct ParserHoldResetGuard {
        hold: Arc<TestHold>,
    }
    impl Drop for ParserHoldResetGuard {
        fn drop(&mut self) {
            set_test_parser_hold(None);
            self.hold.release();
        }
    }

    let tmp = test_tempdir();
    let rules_path = write_test_rules(tmp.path());
    let (up_addr, up_handle) = spawn_mock_crserver_hello(0);
    drop(up_handle);

    let cfg_path = write_test_config(tmp.path(), &rules_path, up_addr, false);
    let mut cfg_val = AppConfig::load(&cfg_path).unwrap();
    cfg_val.server.max_memory_body_bytes = 64 * 1024;
    let temp_dir = cfg_val.server.temp_dir.clone();
    let cfg = Arc::new(cfg_val);

    let dispatcher: Arc<dyn RouteDispatcher> =
        Arc::new(ConfigRouteDispatcher::from_config(&cfg.routing).unwrap());
    let rules = Arc::new(RuleEngine::from_file(&rules_path, &ValidatorsConfig::default()).unwrap());
    let quotas = Arc::new(ResourceQuotas::new(
        cfg.server.max_total_body_memory_bytes,
        cfg.server.max_total_spool_bytes,
        Duration::from_millis(cfg.server.quota_wait_timeout_ms),
    ));

    let sink = RecordingScmSink::default();
    let intake_cancel = CancellationToken::new();
    let session_cancel = CancellationToken::new();
    let active_sessions = Arc::new(AtomicUsize::new(0));
    let session_notify = Arc::new(Notify::new());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let ctrl = Arc::new(ScmControlState::with_stop_sender(
        intake_cancel.clone(),
        stop_tx,
    ));

    // Build a real 128 KiB spooled FramedBody and synchronize deterministically via
    // `set_test_parser_barrier` inside `extract_request_context_cancellable`.
    let mut guard = quotas
        .create_spool(&temp_dir, &CancellationToken::new())
        .await
        .unwrap();
    let header = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <crs:call xmlns:crs=\"http://v8.1c.ru/8.2/crs\" alias=\"demo\" name=\"DevDepot_commitObjects\" version=\"8.3.22.2143\">\
         <crs:auth user=\"ivanov\" password=\"Secret\"/>\
         <crs:params><crs:comment>ONE-42\nFixed bug</crs:comment><crs:data>";
    let footer = b"</crs:data></crs:params></crs:call>";
    let payload = vec![b'A'; 128 * 1024];
    let total_len = (header.len() + payload.len() + footer.len()) as u64;
    {
        let f = guard.file.as_file_mut();
        f.write_all(header).unwrap();
        f.write_all(&payload).unwrap();
        f.write_all(footer).unwrap();
        f.flush().unwrap();
        f.seek(std::io::SeekFrom::Start(0)).unwrap();
    }
    let spooled_body = Arc::new(FramedBody::Spilled {
        guard,
        len: total_len,
    });
    assert_eq!(
        fs::read_dir(&temp_dir).unwrap().count(),
        1,
        "spool file must exist on disk during active parser work"
    );

    let hold = Arc::new(TestHold::new());
    set_test_parser_hold(Some(Arc::clone(&hold)));
    let _reset_guard = ParserHoldResetGuard {
        hold: Arc::clone(&hold),
    };

    // Run production `extract_request_context_cancellable` (increments `active_parser_tasks()`).
    let parser_cancel = CancellationToken::new();
    let parser_handle = tokio::spawn({
        let body = Arc::clone(&spooled_body);
        let cancel = parser_cancel.clone();
        async move { extract_request_context_cancellable(body, 65536, 32, &cancel).await }
    });
    drop(spooled_body);

    // Wait until production `active_detached_tasks()` and `hold.entered` confirm parser entry.
    let wait_start = Instant::now();
    while active_detached_tasks() == 0 || !hold.entered.load(Ordering::Acquire) {
        assert!(
            wait_start.elapsed() < Duration::from_secs(2),
            "blocking parser did not enter TestHold"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_clone = Arc::clone(&ctrl);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(ctrl_clone.handle_control(ScmControl::Stop).unwrap());
    });

    let active_clone = Arc::clone(&active_sessions);
    let notify_clone = Arc::clone(&session_notify);
    let sc_clone = session_cancel.clone();

    let hooks = ServiceLifecycleHooks {
        shutdown_grace_ms: 50,
        dynamic_grace_ms: None,
        intake_cancel,
        session_cancel,
        active_sessions,
        detached_work: None,
        include_global_detached_tasks: true,
        session_notify,
        stop_rx,
    };

    let res = run_service_lifecycle(
        &sink,
        hooks,
        || Ok(()),
        || Ok(()),
        || async { Ok(listener) },
        move |l, intake| async move {
            let _ = run_listener_with_hooks(
                l,
                cfg,
                dispatcher,
                rules,
                quotas,
                ShutdownTokens {
                    intake_cancel: intake,
                    session_cancel: sc_clone,
                },
                ListenerHooks {
                    metrics: None,
                    active_sessions: Some(active_clone),
                    session_notify: Some(notify_clone),
                },
            )
            .await;
        },
    )
    .await;

    assert!(res.is_err(), "expected cleanup deadline exceeded error");
    let last = sink.snapshot().last().unwrap().clone();
    assert_eq!(last.state, ScmState::Stopped);
    assert_ne!(last.exit_code, 0);

    // Release the bounded TestHold so the blocking parser finishes and drops TempSpoolGuard.
    set_test_parser_hold(None);
    hold.release();
    let ctx = parser_handle.await.unwrap().unwrap();
    assert_eq!(ctx.method, "DevDepot_commitObjects");
    let cleanup_wait = Instant::now();
    while fs::read_dir(&temp_dir).unwrap().count() > 0 {
        assert!(
            cleanup_wait.elapsed() < Duration::from_secs(5),
            "spool file was not cleaned up after blocking parser exited"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn test_scm_lifecycle_cleanup_deadline_with_pending_spool_write_flush() {
    let _proxy_lock = REAL_PROXY_LOCK.lock().await;
    use oproxy::config::{AppConfig, ValidatorsConfig};
    use oproxy::dispatcher::{ConfigRouteDispatcher, RouteDispatcher};
    use oproxy::protocol::{
        active_spool_write_tasks, set_test_spool_write_hold, BodyFraming, Frame, FrameReader,
        TestHold,
    };
    use oproxy::proxy::{
        active_detached_tasks, run_listener_with_hooks, ListenerHooks, ResourceQuotas,
        ShutdownTokens,
    };
    use oproxy::validators::RuleEngine;

    struct SpoolHoldResetGuard {
        hold: Arc<TestHold>,
    }
    impl Drop for SpoolHoldResetGuard {
        fn drop(&mut self) {
            set_test_spool_write_hold(None);
            self.hold.release();
        }
    }

    let tmp = test_tempdir();
    let rules_path = write_test_rules(tmp.path());
    let (up_addr, up_handle) = spawn_mock_crserver_hello(0);
    drop(up_handle);

    let cfg_path = write_test_config(tmp.path(), &rules_path, up_addr, false);
    let mut cfg_val = AppConfig::load(&cfg_path).unwrap();
    cfg_val.server.max_memory_body_bytes = 64 * 1024;
    let temp_dir = cfg_val.server.temp_dir.clone();
    let cfg = Arc::new(cfg_val);

    let dispatcher: Arc<dyn RouteDispatcher> =
        Arc::new(ConfigRouteDispatcher::from_config(&cfg.routing).unwrap());
    let rules = Arc::new(RuleEngine::from_file(&rules_path, &ValidatorsConfig::default()).unwrap());
    let quotas = Arc::new(ResourceQuotas::new(
        cfg.server.max_total_body_memory_bytes,
        cfg.server.max_total_spool_bytes,
        Duration::from_millis(cfg.server.quota_wait_timeout_ms),
    ));

    let payload = "A".repeat(96 * 1024);
    let big_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <crs:call xmlns:crs=\"http://v8.1c.ru/8.2/crs\" alias=\"demo\" name=\"DevDepot_commitObjects\" version=\"8.3.22.2143\">\
         <crs:auth user=\"ivanov\" password=\"Secret\"/>\
         <crs:params><crs:comment>ONE-42\nFixed bug</crs:comment><crs:data>{payload}</crs:data></crs:params>\
         </crs:call>"
    );
    let mut full_frame = format!(
        "POST / HTTP/1.1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n",
        big_xml.len()
    )
    .into_bytes();
    full_frame.extend_from_slice(big_xml.as_bytes());
    full_frame.extend_from_slice(&[0x66, 0x53, 0xB2, 0xA6]);

    let (client_io, mut server_io) = tokio::io::duplex(256 * 1024);
    let writer_task = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        server_io.write_all(&full_frame).await.unwrap();
        server_io.shutdown().await.unwrap();
    });

    let hold = Arc::new(TestHold::new());
    set_test_spool_write_hold(Some(Arc::clone(&hold)));
    let _reset_guard = SpoolHoldResetGuard {
        hold: Arc::clone(&hold),
    };

    let buffer_cancel = CancellationToken::new();
    let buffer_cancel_clone = buffer_cancel.clone();
    let temp_dir_clone = temp_dir.clone();
    let quotas_clone = Arc::clone(&quotas);
    let max_mem = cfg.server.max_memory_body_bytes;
    let buffer_task = tokio::spawn(async move {
        let mut frame_reader = FrameReader::new(client_io, 65536);
        let framing = match frame_reader.next_frame().await.unwrap().unwrap() {
            Frame::MessageHeader { framing, .. } => framing,
            _ => panic!("expected MessageHeader"),
        };
        assert!(matches!(framing, BodyFraming::XmlCandidate));
        tokio::select! {
            res = frame_reader.buffer_body(
                &[],
                framing,
                10 * 1024 * 1024,
                max_mem,
                &temp_dir_clone,
                &quotas_clone,
                &buffer_cancel_clone,
            ) => Some(res),
            _ = buffer_cancel_clone.cancelled() => None,
        }
    });

    // Wait until `write_spool_blocking` is actively holding `SpoolWriteGuard` inside `TestHold`.
    let wait_start = Instant::now();
    while active_spool_write_tasks() == 0 || !hold.entered.load(Ordering::Acquire) {
        assert!(
            wait_start.elapsed() < Duration::from_secs(3),
            "active_spool_write_tasks() did not enter TestHold during spool write/flush"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Cancel outer buffer_body future (simulating session_cancel drop) while blocking write/flush is held!
    buffer_cancel.cancel();
    assert!(buffer_task.await.unwrap().is_none());
    assert!(
        active_spool_write_tasks() > 0 && active_detached_tasks() > 0,
        "SpoolWriteGuard must remain active after outer future drop until blocking write/flush finishes"
    );

    let sink = RecordingScmSink::default();
    let intake_cancel = CancellationToken::new();
    let session_cancel = CancellationToken::new();
    let active_sessions = Arc::new(AtomicUsize::new(0));
    let session_notify = Arc::new(Notify::new());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let ctrl = Arc::new(ScmControlState::with_stop_sender(
        intake_cancel.clone(),
        stop_tx,
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_clone = Arc::clone(&ctrl);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(ctrl_clone.handle_control(ScmControl::Stop).unwrap());
    });

    let active_clone = Arc::clone(&active_sessions);
    let notify_clone = Arc::clone(&session_notify);
    let sc_clone = session_cancel.clone();

    let hooks = ServiceLifecycleHooks {
        shutdown_grace_ms: 50,
        dynamic_grace_ms: None,
        intake_cancel,
        session_cancel,
        active_sessions,
        detached_work: None,
        include_global_detached_tasks: true,
        session_notify,
        stop_rx,
    };

    let stop_started = Instant::now();
    let res = run_service_lifecycle(
        &sink,
        hooks,
        || Ok(()),
        || Ok(()),
        || async { Ok(listener) },
        move |l, intake| async move {
            let _ = run_listener_with_hooks(
                l,
                cfg,
                dispatcher,
                rules,
                quotas,
                ShutdownTokens {
                    intake_cancel: intake,
                    session_cancel: sc_clone,
                },
                ListenerHooks {
                    metrics: None,
                    active_sessions: Some(active_clone),
                    session_notify: Some(notify_clone),
                },
            )
            .await;
        },
    )
    .await;

    let elapsed = stop_started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1950),
        "SCM cleanup must wait until shutdown_grace_ms (50ms) + 2000ms deadline, elapsed: {elapsed:?}"
    );
    assert!(res.is_err(), "expected cleanup deadline exceeded error");
    let last = sink.snapshot().last().unwrap().clone();
    assert_eq!(last.state, ScmState::Stopped);
    assert_ne!(last.exit_code, 0);

    // Release the spool write/flush TestHold and verify clean teardown of TempSpoolGuard.
    set_test_spool_write_hold(None);
    hold.release();
    let _ = writer_task.await;
    let cleanup_wait = Instant::now();
    while fs::read_dir(&temp_dir).unwrap().count() > 0 || active_detached_tasks() > 0 {
        assert!(
            cleanup_wait.elapsed() < Duration::from_secs(5),
            "spool file or detached write task did not drain after barrier release"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
