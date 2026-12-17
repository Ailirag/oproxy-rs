use crate::config::AppConfig;
use crate::types::LogFormat;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, Notify};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub struct ServiceInstallOptions {
    pub name: Option<String>,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub start_type: String,
    pub user: Option<String>,
    pub password_env: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ServiceCliCommand {
    Install(ServiceInstallOptions),
    Uninstall { name: Option<String> },
    Start { name: Option<String> },
    Stop { name: Option<String> },
    Status { name: Option<String> },
    Run { name: Option<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScmState {
    StartPending,
    Running,
    StopPending,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScmStatusUpdate {
    pub state: ScmState,
    pub exit_code: u32,
    pub checkpoint: u32,
    pub wait_hint_ms: u64,
    pub accept_stop: bool,
    pub accept_shutdown: bool,
}

pub trait ScmStatusSink: Send + Sync {
    fn set_status(&self, status: ScmStatusUpdate) -> Result<(), String>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScmControl {
    Stop,
    Shutdown,
    Interrogate,
}

/// Thread-safe, idempotent SCM control handler state.
pub struct ScmControlState {
    stopping: AtomicBool,
    intake_cancel: CancellationToken,
    stop_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl ScmControlState {
    pub fn new(intake_cancel: CancellationToken) -> Self {
        Self {
            stopping: AtomicBool::new(false),
            intake_cancel,
            stop_tx: Mutex::new(None),
        }
    }

    pub fn with_stop_sender(
        intake_cancel: CancellationToken,
        stop_tx: oneshot::Sender<()>,
    ) -> Self {
        Self {
            stopping: AtomicBool::new(false),
            intake_cancel,
            stop_tx: Mutex::new(Some(stop_tx)),
        }
    }

    /// Handles an SCM control event. Returns `Ok(true)` if this call initiated shutdown,
    /// `Ok(false)` if it was a duplicate `STOP`/`SHUTDOWN` or `Interrogate`.
    pub fn handle_control(&self, ctrl: ScmControl) -> Result<bool, String> {
        match ctrl {
            ScmControl::Interrogate => Ok(false),
            ScmControl::Stop | ScmControl::Shutdown => {
                if self
                    .stopping
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    self.intake_cancel.cancel();
                    if let Ok(mut guard) = self.stop_tx.lock() {
                        if let Some(tx) = guard.take() {
                            let _ = tx.send(());
                        }
                    }
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        }
    }
}

pub struct ServiceLifecycleHooks {
    pub shutdown_grace_ms: u64,
    pub dynamic_grace_ms: Option<Arc<AtomicU64>>,
    pub intake_cancel: CancellationToken,
    pub session_cancel: CancellationToken,
    pub active_sessions: Arc<AtomicUsize>,
    pub detached_work: Option<Arc<AtomicUsize>>,
    pub include_global_detached_tasks: bool,
    pub session_notify: Arc<Notify>,
    pub stop_rx: oneshot::Receiver<()>,
}

/// Resolves the Windows service name from CLI override, config.toml `[service].name`, or default `"OproxyService"`.
///
/// Fails if an explicit `config_path` is unreadable/malformed, or if default `config.toml` exists
/// on disk and fails to parse/load (M-11: never silently fall back to `"OproxyService"` on bad config).
pub fn resolve_service_name(
    cli_name: Option<&str>,
    config_path: Option<&Path>,
) -> Result<String, String> {
    if let Some(name) = cli_name {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    if let Some(explicit_cfg) = config_path {
        let cfg = AppConfig::load(explicit_cfg)
            .map_err(|e| format!("failed to load config '{}': {e}", explicit_cfg.display()))?;
        return Ok(if cfg.service.name.trim().is_empty() {
            "OproxyService".to_string()
        } else {
            cfg.service.name
        });
    }

    let default_cfg = Path::new("config.toml");
    if default_cfg.exists() {
        let cfg = AppConfig::load(default_cfg)
            .map_err(|e| format!("failed to load config '{}': {e}", default_cfg.display()))?;
        return Ok(if cfg.service.name.trim().is_empty() {
            "OproxyService".to_string()
        } else {
            cfg.service.name
        });
    }

    Ok("OproxyService".to_string())
}

/// Canonicalizes `--config` and optional `--rules` via `dunce::canonicalize` (no `\\?\` prefix)
/// and builds launch arguments for `oproxy service run`.
pub fn build_service_launch_args(
    service_name: Option<&str>,
    config_path: &Path,
    rules_path: Option<&Path>,
) -> Result<Vec<OsString>, String> {
    let abs_config = dunce::canonicalize(config_path).map_err(|e| {
        format!(
            "failed to canonicalize config path '{}': {e}",
            config_path.display()
        )
    })?;

    let mut args = vec![OsString::from("service"), OsString::from("run")];
    if let Some(name) = service_name {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            args.push(OsString::from("--name"));
            args.push(OsString::from(trimmed));
        }
    }
    args.push(OsString::from("--config"));
    args.push(abs_config.into_os_string());

    if let Some(rules) = rules_path {
        let abs_rules = dunce::canonicalize(rules).map_err(|e| {
            format!(
                "failed to canonicalize rules path '{}': {e}",
                rules.display()
            )
        })?;
        args.push(OsString::from("--rules"));
        args.push(abs_rules.into_os_string());
    }

    Ok(args)
}

pub fn is_scm_not_connected_error(code: i32) -> bool {
    code == 1063
}

pub fn format_scm_connect_error(service_name: &str) -> String {
    format!(
        "Failed to connect to Windows Service Control Manager for '{service_name}' (error 1063 / ERROR_FAILED_SERVICE_CONTROLLER_CONNECT). \
         `oproxy service run` is only meant to be started by Windows SCM; use `oproxy run` for interactive console execution."
    )
}

fn report_stopped(sink: &dyn ScmStatusSink, exit_code: u32) {
    let _ = sink.set_status(ScmStatusUpdate {
        state: ScmState::Stopped,
        exit_code,
        checkpoint: 0,
        wait_hint_ms: 0,
        accept_stop: false,
        accept_shutdown: false,
    });
}

fn report_pending(
    sink: &dyn ScmStatusSink,
    state: ScmState,
    checkpoint: u32,
    wait_hint_ms: u64,
) {
    let _ = sink.set_status(ScmStatusUpdate {
        state,
        exit_code: 0,
        checkpoint,
        wait_hint_ms,
        accept_stop: false,
        accept_shutdown: false,
    });
}

/// Platform-independent SCM lifecycle state machine, testable without Admin elevation.
pub async fn run_service_lifecycle<L, B, BFut, R, RFut>(
    sink: &dyn ScmStatusSink,
    hooks: ServiceLifecycleHooks,
    load_config: impl FnOnce() -> Result<(), String>,
    init_runtime: impl FnOnce() -> Result<(), String>,
    bind_listener: B,
    run_server: R,
) -> Result<(), String>
where
    B: FnOnce() -> BFut,
    BFut: std::future::Future<Output = Result<L, String>>,
    R: FnOnce(L, CancellationToken) -> RFut,
    RFut: std::future::Future<Output = ()>,
{
    report_pending(sink, ScmState::StartPending, 1, 15_000);
    if let Err(err) = load_config() {
        report_stopped(sink, 1);
        return Err(err);
    }

    report_pending(sink, ScmState::StartPending, 2, 15_000);
    if let Err(err) = init_runtime() {
        report_stopped(sink, 1);
        return Err(err);
    }

    report_pending(sink, ScmState::StartPending, 3, 15_000);
    let listener = match bind_listener().await {
        Ok(l) => l,
        Err(err) => {
            report_stopped(sink, 1);
            return Err(err);
        }
    };

    let _ = sink.set_status(ScmStatusUpdate {
        state: ScmState::Running,
        exit_code: 0,
        checkpoint: 0,
        wait_hint_ms: 0,
        accept_stop: true,
        accept_shutdown: true,
    });

    let ServiceLifecycleHooks {
        shutdown_grace_ms,
        dynamic_grace_ms,
        intake_cancel,
        session_cancel,
        active_sessions,
        detached_work,
        include_global_detached_tasks,
        session_notify,
        mut stop_rx,
    } = hooks;

    let has_detached_work = || -> usize {
        let local = detached_work
            .as_ref()
            .map(|c| c.load(Ordering::SeqCst))
            .unwrap_or(0);
        if include_global_detached_tasks {
            local + crate::proxy::active_detached_tasks()
        } else {
            local
        }
    };

    let effective_grace_ms = dynamic_grace_ms
        .as_ref()
        .map(|g| g.load(Ordering::SeqCst))
        .unwrap_or(shutdown_grace_ms);

    let server_fut = run_server(listener, intake_cancel.clone());
    tokio::pin!(server_fut);

    let mut server_done = false;
    let stopped_by_scm = tokio::select! {
        biased;
        res = &mut stop_rx => res.is_ok() || intake_cancel.is_cancelled(),
        _ = &mut server_fut => {
            server_done = true;
            intake_cancel.is_cancelled() || stop_rx.try_recv().is_ok()
        }
    };

    if !stopped_by_scm {
        report_stopped(sink, 0);
        return Ok(());
    }

    let stop_started = Instant::now();
    let total_wait_hint_ms = effective_grace_ms
        .saturating_add(2_000)
        .min(u64::from(u32::MAX));
    let mut checkpoint = 1u32;
    report_pending(sink, ScmState::StopPending, checkpoint, total_wait_hint_ms);

    // Phase 1: immediately cancel intake (accept() & Semaphore::acquire()).
    intake_cancel.cancel();
    checkpoint += 1;
    report_pending(sink, ScmState::StopPending, checkpoint, total_wait_hint_ms);

    // Wait for active sessions, detached parser/spool work, and listener JoinSet to drain within shutdown_grace_ms.
    let grace_deadline = stop_started + Duration::from_millis(effective_grace_ms);
    let mut last_seen = active_sessions.load(Ordering::SeqCst);
    while !server_done || last_seen > 0 || has_detached_work() > 0 {
        let now = Instant::now();
        if now >= grace_deadline {
            break;
        }
        let remaining = grace_deadline.saturating_duration_since(now);
        let wait_step = if has_detached_work() > 0 {
            remaining.min(Duration::from_millis(25))
        } else {
            remaining
        };
        if !server_done {
            tokio::select! {
                _ = &mut server_fut => {
                    server_done = true;
                }
                _ = tokio::time::timeout(wait_step, session_notify.notified()) => {}
            }
        } else {
            let _ = tokio::time::timeout(wait_step, session_notify.notified()).await;
        }
        let current = active_sessions.load(Ordering::SeqCst);
        if current < last_seen {
            last_seen = current;
            checkpoint += 1;
            report_pending(sink, ScmState::StopPending, checkpoint, total_wait_hint_ms);
        }
    }

    // Phase 2: force-cancel remaining sessions if grace period elapsed with active sessions, detached work, or server still running.
    if !server_done || active_sessions.load(Ordering::SeqCst) > 0 || has_detached_work() > 0 {
        session_cancel.cancel();
        checkpoint += 1;
        report_pending(sink, ScmState::StopPending, checkpoint, total_wait_hint_ms);

        let hard_deadline = stop_started + Duration::from_millis(total_wait_hint_ms);
        while !server_done || active_sessions.load(Ordering::SeqCst) > 0 || has_detached_work() > 0 {
            let now = Instant::now();
            if now >= hard_deadline {
                break;
            }
            let remaining = hard_deadline.saturating_duration_since(now);
            let wait_step = if has_detached_work() > 0 {
                remaining.min(Duration::from_millis(25))
            } else {
                remaining
            };
            if !server_done {
                tokio::select! {
                    _ = &mut server_fut => {
                        server_done = true;
                    }
                    _ = tokio::time::timeout(wait_step, session_notify.notified()) => {}
                }
            } else {
                let _ = tokio::time::timeout(wait_step, session_notify.notified()).await;
            }
        }
    }

    let remaining_detached = has_detached_work();
    if !server_done || active_sessions.load(Ordering::SeqCst) > 0 || remaining_detached > 0 {
        tracing::error!(
            remaining_sessions = active_sessions.load(Ordering::SeqCst),
            remaining_detached,
            server_done,
            "service cleanup exceeded shutdown_grace_ms + 2000ms deadline"
        );
        report_stopped(sink, 1);
        Err("service cleanup deadline exceeded".to_string())
    } else {
        report_stopped(sink, 0);
        Ok(())
    }
}

/// Entry point for `oproxy service ...` CLI subcommands.
/// Returns process exit code (`0`, `2`, or `3`).
pub fn run_service_cli(
    cmd: ServiceCliCommand,
    config_path: Option<&Path>,
    rules_path: Option<&Path>,
) -> u8 {
    run_service_cli_with_logging(cmd, config_path, rules_path, None, None)
}

/// Entry point for `oproxy service ...` CLI subcommands with optional global logging overrides.
pub fn run_service_cli_with_overrides(
    cmd: ServiceCliCommand,
    config_path: Option<&Path>,
    rules_path: Option<&Path>,
    log_level: Option<&str>,
    log_format: Option<LogFormat>,
) -> u8 {
    run_service_cli_with_logging(cmd, config_path, rules_path, log_level, log_format)
}

/// Entry point for `oproxy service ...` CLI subcommands with optional global logging overrides.
pub fn run_service_cli_with_logging(
    cmd: ServiceCliCommand,
    config_path: Option<&Path>,
    rules_path: Option<&Path>,
    log_level: Option<&str>,
    log_format: Option<LogFormat>,
) -> u8 {
    #[cfg(windows)]
    {
        windows_impl::run_service_cli_win(cmd, config_path, rules_path, log_level, log_format)
    }
    #[cfg(not(windows))]
    {
        let _ = (cmd, config_path, rules_path, log_level, log_format);
        eprintln!("Windows service commands are only supported on Windows.");
        2
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use crate::dispatcher::{ConfigRouteDispatcher, RouteDispatcher};
    use crate::observability::{
        build_telemetry_router, init_tracing, report_event_log_error, MetricsRegistry,
        TelemetryState,
    };
    use crate::proxy::{self, ListenerHooks, ResourceQuotas, ShutdownTokens};
    use crate::validators::RuleEngine;
    use std::ffi::OsStr;
    use std::sync::OnceLock;
    use windows_service::service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    #[derive(Clone)]
    struct LaunchContext {
        service_name: String,
        config_path: PathBuf,
        rules_path: Option<PathBuf>,
        log_level: Option<String>,
        log_format: Option<LogFormat>,
    }

    static LAUNCH_CONTEXT: OnceLock<LaunchContext> = OnceLock::new();

    struct WindowsScmSink(service_control_handler::ServiceStatusHandle);

    impl ScmStatusSink for WindowsScmSink {
        fn set_status(&self, status: ScmStatusUpdate) -> Result<(), String> {
            let current_state = match status.state {
                ScmState::StartPending => ServiceState::StartPending,
                ScmState::Running => ServiceState::Running,
                ScmState::StopPending => ServiceState::StopPending,
                ScmState::Stopped => ServiceState::Stopped,
            };
            let mut controls = ServiceControlAccept::empty();
            if status.accept_stop {
                controls |= ServiceControlAccept::STOP;
            }
            if status.accept_shutdown {
                controls |= ServiceControlAccept::SHUTDOWN;
            }
            let exit_code = if status.exit_code == 0 {
                ServiceExitCode::Win32(0)
            } else {
                ServiceExitCode::ServiceSpecific(status.exit_code)
            };
            let clamped_wait_hint_ms = status.wait_hint_ms.min(u64::from(u32::MAX));
            self.0
                .set_service_status(ServiceStatus {
                    service_type: ServiceType::OWN_PROCESS,
                    current_state,
                    controls_accepted: controls,
                    exit_code,
                    checkpoint: status.checkpoint,
                    wait_hint: Duration::from_millis(clamped_wait_hint_ms),
                    process_id: None,
                })
                .map_err(|e| format!("SetServiceStatus failed: {e}"))
        }
    }

    define_windows_service!(ffi_service_main, windows_service_main);

    fn windows_service_main(_arguments: Vec<OsString>) {
        let ctx = LAUNCH_CONTEXT.get().cloned().unwrap_or(LaunchContext {
            service_name: "OproxyService".to_string(),
            config_path: PathBuf::from("config.toml"),
            rules_path: None,
            log_level: None,
            log_format: None,
        });

        let intake_cancel = CancellationToken::new();
        let session_cancel = CancellationToken::new();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let ctrl_state = Arc::new(ScmControlState::with_stop_sender(
            intake_cancel.clone(),
            stop_tx,
        ));
        let ctrl_for_handler = Arc::clone(&ctrl_state);

        let status_handle = match service_control_handler::register(
            &ctx.service_name,
            move |control_event| match control_event {
                ServiceControl::Stop => {
                    let _ = ctrl_for_handler.handle_control(ScmControl::Stop);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Shutdown => {
                    let _ = ctrl_for_handler.handle_control(ScmControl::Shutdown);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            },
        ) {
            Ok(h) => h,
            Err(e) => {
                report_event_log_error(
                    &ctx.service_name,
                    &format!("failed to register SCM control handler: {e}"),
                );
                return;
            }
        };

        let sink = WindowsScmSink(status_handle);
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                report_event_log_error(
                    &ctx.service_name,
                    &format!("failed to build tokio runtime: {e}"),
                );
                report_stopped(&sink, 1);
                return;
            }
        };

        let mut _log_guard = None;
        let active_sessions = Arc::new(AtomicUsize::new(0));
        let session_notify = Arc::new(Notify::new());

        let cfg_path = ctx.config_path.clone();
        let rules_override = ctx.rules_path.clone();
        let log_level_override = ctx.log_level.clone();
        let log_format_override = ctx.log_format;
        let svc_name = ctx.service_name.clone();

        let res = rt.block_on(async {
            let load_res = || -> Result<AppConfig, String> {
                let mut cfg = AppConfig::load(&cfg_path).map_err(|e| e.to_string())?;
                if let Some(ref r) = rules_override {
                    cfg.set_rules_override(r.clone());
                }
                if let Some(ref lvl) = log_level_override {
                    cfg.logging.level = lvl.clone();
                }
                if let Some(fmt) = log_format_override {
                    cfg.logging.format = fmt;
                    cfg.logging.format_configured = true;
                }
                let report = cfg.validate(None);
                if !report.is_ok(false) {
                    return Err(report.errors.join("; "));
                }
                Ok(cfg)
            };

            let dynamic_grace_ms = Arc::new(AtomicU64::new(10_000));
            let cfg_slot: Arc<Mutex<Option<AppConfig>>> = Arc::new(Mutex::new(None));
            let rules_slot: Arc<Mutex<Option<Arc<RuleEngine>>>> = Arc::new(Mutex::new(None));
            let disp_slot: Arc<Mutex<Option<Arc<dyn RouteDispatcher>>>> =
                Arc::new(Mutex::new(None));
            let metrics = MetricsRegistry::new();
            let grace_slot_load = Arc::clone(&dynamic_grace_ms);
            let cfg_slot_load = Arc::clone(&cfg_slot);
            let cfg_slot_init = Arc::clone(&cfg_slot);
            let cfg_slot_bind = Arc::clone(&cfg_slot);
            let cfg_slot_run = Arc::clone(&cfg_slot);
            let rules_slot_init = Arc::clone(&rules_slot);
            let rules_slot_run = Arc::clone(&rules_slot);
            let disp_slot_init = Arc::clone(&disp_slot);
            let disp_slot_run = Arc::clone(&disp_slot);
            let metrics_init = Arc::clone(&metrics);
            let metrics_run = Arc::clone(&metrics);
            let active_sessions_run = Arc::clone(&active_sessions);
            let session_notify_run = Arc::clone(&session_notify);

            let hooks = ServiceLifecycleHooks {
                shutdown_grace_ms: 10_000,
                dynamic_grace_ms: Some(dynamic_grace_ms),
                intake_cancel: intake_cancel.clone(),
                session_cancel: session_cancel.clone(),
                active_sessions: Arc::clone(&active_sessions),
                detached_work: None,
                include_global_detached_tasks: true,
                session_notify: Arc::clone(&session_notify),
                stop_rx,
            };

            run_service_lifecycle(
                &sink,
                hooks,
                || {
                    let cfg = load_res()?;
                    grace_slot_load.store(cfg.server.shutdown_grace_ms, Ordering::SeqCst);
                    *cfg_slot_load.lock().unwrap() = Some(cfg);
                    Ok(())
                },
                || {
                    let cfg = cfg_slot_init
                        .lock()
                        .unwrap()
                        .clone()
                        .ok_or_else(|| "missing config".to_string())?;
                    _log_guard = init_tracing(&cfg.logging, &cfg.config_dir, true)?;
                    let dispatcher: Arc<dyn RouteDispatcher> =
                        Arc::new(ConfigRouteDispatcher::from_config(&cfg.routing)?);
                    *disp_slot_init.lock().unwrap() = Some(dispatcher);
                    let engine = Arc::new(
                        RuleEngine::from_file(&cfg.validators.rules_file, &cfg.validators)
                            .map_err(|e| e.to_string())?
                            .with_metrics(Arc::clone(&metrics_init)),
                    );
                    *rules_slot_init.lock().unwrap() = Some(engine);
                    Ok(())
                },
                || async {
                    let cfg = cfg_slot_bind
                        .lock()
                        .unwrap()
                        .clone()
                        .ok_or_else(|| "missing config".to_string())?;
                    let proxy_listener = tokio::net::TcpListener::bind(cfg.server.listen)
                        .await
                        .map_err(|e| format!("failed to bind {}: {e}", cfg.server.listen))?;
                    let telemetry_listener = if cfg.telemetry.enabled {
                        Some(
                            tokio::net::TcpListener::bind(cfg.telemetry.listen)
                                .await
                                .map_err(|e| {
                                    format!("failed to bind telemetry {}: {e}", cfg.telemetry.listen)
                                })?,
                        )
                    } else {
                        None
                    };
                    // B-05: reconcile only proxy-owned dead-PID spool files after successful bind.
                    proxy::cleanup_orphaned_spool_files(&cfg.server.temp_dir);
                    Ok((proxy_listener, telemetry_listener))
                },
                move |(listener, telemetry_listener), intake| async move {
                    let cfg = Arc::new(
                        cfg_slot_run
                            .lock()
                            .unwrap()
                            .clone()
                            .expect("config loaded"),
                    );
                    let dispatcher = disp_slot_run
                        .lock()
                        .unwrap()
                        .clone()
                        .expect("dispatcher initialized");
                    let rules = rules_slot_run
                        .lock()
                        .unwrap()
                        .clone()
                        .unwrap_or_else(|| Arc::new(RuleEngine::empty()));
                    if cfg.validators.hot_reload {
                        rules.spawn_hot_reload_watcher(intake.clone());
                    }
                    let quotas = Arc::new(ResourceQuotas::new(
                        cfg.server.max_total_body_memory_bytes,
                        cfg.server.max_total_spool_bytes,
                        Duration::from_millis(cfg.server.quota_wait_timeout_ms),
                    ));
                    if let Some(t_listener) = telemetry_listener {
                        let rules_for_ready = Arc::clone(&rules);
                        let t_state = TelemetryState {
                            started_at: Instant::now(),
                            metrics: Arc::clone(&metrics_run),
                            readiness: Arc::new(move || match rules_for_ready.last_reload_error() {
                                Some(err) => Err(err),
                                None => Ok(()),
                            }),
                        };
                        let t_cfg = cfg.telemetry.clone();
                        let t_cancel = intake.clone();
                        tokio::spawn(async move {
                            let _ = axum::serve(
                                t_listener,
                                build_telemetry_router(&t_cfg, t_state),
                            )
                            .with_graceful_shutdown(t_cancel.cancelled_owned())
                            .await;
                        });
                    }
                    let _ = proxy::run_listener_with_hooks(
                        listener,
                        cfg,
                        dispatcher,
                        rules,
                        quotas,
                        ShutdownTokens {
                            intake_cancel: intake,
                            session_cancel,
                        },
                        ListenerHooks {
                            metrics: Some(metrics_run),
                            active_sessions: Some(active_sessions_run),
                            session_notify: Some(session_notify_run),
                        },
                    )
                    .await;
                },
            )
            .await
        });

        if let Err(err) = res {
            report_event_log_error(&svc_name, &err);
        }
        // M-14: bound blocking-task teardown so implicit `drop(rt)` cannot hang past shutdown_grace_ms + 2000.
        rt.shutdown_timeout(Duration::from_millis(250));
    }

    pub fn run_service_cli_win(
        cmd: ServiceCliCommand,
        config_path: Option<&Path>,
        rules_path: Option<&Path>,
        log_level: Option<&str>,
        log_format: Option<LogFormat>,
    ) -> u8 {
        match cmd {
            ServiceCliCommand::Install(opts) => install_service(opts, config_path, rules_path),
            ServiceCliCommand::Uninstall { name } => uninstall_service(name.as_deref(), config_path),
            ServiceCliCommand::Start { name } => start_service(name.as_deref(), config_path),
            ServiceCliCommand::Stop { name } => stop_service(name.as_deref(), config_path),
            ServiceCliCommand::Status { name } => status_service(name.as_deref(), config_path),
            ServiceCliCommand::Run { name } => {
                run_service(name.as_deref(), config_path, rules_path, log_level, log_format)
            }
        }
    }

    fn parse_start_type(s: &str) -> Result<ServiceStartType, String> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(ServiceStartType::AutoStart),
            "manual" | "demand" => Ok(ServiceStartType::OnDemand),
            "disabled" => Ok(ServiceStartType::Disabled),
            other => Err(format!(
                "invalid --start-type '{other}' (expected auto|manual|demand|disabled)"
            )),
        }
    }

    fn install_service(
        opts: ServiceInstallOptions,
        config_path: Option<&Path>,
        rules_path: Option<&Path>,
    ) -> u8 {
        let cfg_path = config_path.unwrap_or_else(|| Path::new("config.toml"));
        let svc_name = match resolve_service_name(opts.name.as_deref(), config_path) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        };
        let loaded_cfg = if config_path.is_some() || cfg_path.exists() {
            match AppConfig::load(cfg_path) {
                Ok(c) => Some(c),
                Err(e) => {
                    eprintln!("failed to load config '{}': {e}", cfg_path.display());
                    return 2;
                }
            }
        } else {
            None
        };

        let display_name = opts
            .display_name
            .or_else(|| loaded_cfg.as_ref().map(|c| c.service.display_name.clone()))
            .unwrap_or_else(|| "1C Storage Proxy (oproxy-rs)".to_string());
        let description = opts
            .description
            .or_else(|| loaded_cfg.as_ref().map(|c| c.service.description.clone()))
            .unwrap_or_else(|| "TCP proxy for 1C Configuration Repository".to_string());

        let start_type = match parse_start_type(&opts.start_type) {
            Ok(st) => st,
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        };

        let exe_path = match std::env::current_exe().and_then(dunce::canonicalize) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("failed to resolve current executable path: {e}");
                return 2;
            }
        };

        let launch_arguments =
            match build_service_launch_args(Some(&svc_name), cfg_path, rules_path) {
                Ok(args) => args,
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            };

        let (account_name, account_password) = match opts.user.as_deref() {
            None | Some("LocalSystem") => (None, None),
            Some("LocalService") | Some("NT AUTHORITY\\LocalService") => {
                (Some(OsString::from("NT AUTHORITY\\LocalService")), None)
            }
            Some("NetworkService") | Some("NT AUTHORITY\\NetworkService") => {
                (Some(OsString::from("NT AUTHORITY\\NetworkService")), None)
            }
            Some(acc) if acc.ends_with('$') => (Some(OsString::from(acc)), None),
            Some(acc) => {
                let Some(ref env_var) = opts.password_env else {
                    eprintln!(
                        "account '{acc}' requires --password-env <ENV_VAR> to supply the password safely"
                    );
                    return 2;
                };
                match std::env::var(env_var) {
                    Ok(pwd) => (Some(OsString::from(acc)), Some(OsString::from(pwd))),
                    Err(e) => {
                        eprintln!("failed to read password from env var '{env_var}': {e}");
                        return 2;
                    }
                }
            }
        };

        let manager = match ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        ) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("failed to open Service Control Manager: {e}");
                return 2;
            }
        };

        let service_info = ServiceInfo {
            name: OsString::from(&svc_name),
            display_name: OsString::from(&display_name),
            service_type: ServiceType::OWN_PROCESS,
            start_type,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe_path,
            launch_arguments,
            dependencies: vec![],
            account_name,
            account_password,
        };

        let service = match manager.create_service(
            &service_info,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS,
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("failed to install service '{svc_name}': {e}");
                return 2;
            }
        };

        if let Err(e) = service.set_description(&description) {
            eprintln!("warning: service '{svc_name}' installed, but set_description failed: {e}");
        }

        println!("Service '{svc_name}' installed successfully.");
        0
    }

    fn uninstall_service(cli_name: Option<&str>, config_path: Option<&Path>) -> u8 {
        let svc_name = match resolve_service_name(cli_name, config_path) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        };
        let manager =
            match ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("failed to open Service Control Manager: {e}");
                    return 2;
                }
            };
        let service = match manager.open_service(
            &svc_name,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("failed to open service '{svc_name}': {e}");
                return 2;
            }
        };
        let status = match service.query_status() {
            Ok(st) => st,
            Err(e) => {
                eprintln!("failed to query service '{svc_name}' before uninstall: {e}");
                return 2;
            }
        };
        if status.current_state != ServiceState::Stopped {
            if status.current_state != ServiceState::StopPending {
                if let Err(e) = service.stop() {
                    eprintln!("failed to stop running service '{svc_name}' before uninstall: {e}");
                    return 2;
                }
            }
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                match service.query_status() {
                    Ok(st) if st.current_state == ServiceState::Stopped => break,
                    Ok(_) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    Ok(st) => {
                        eprintln!(
                            "timed out waiting for service '{svc_name}' to stop (state: {:?})",
                            st.current_state
                        );
                        return 2;
                    }
                    Err(e) => {
                        eprintln!("failed to poll service '{svc_name}' status during uninstall: {e}");
                        return 2;
                    }
                }
            }
        }
        if let Err(e) = service.delete() {
            eprintln!("failed to delete service '{svc_name}': {e}");
            return 2;
        }
        println!("Service '{svc_name}' uninstalled.");
        0
    }

    fn start_service(cli_name: Option<&str>, config_path: Option<&Path>) -> u8 {
        let svc_name = match resolve_service_name(cli_name, config_path) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        };
        let manager =
            match ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("failed to open Service Control Manager: {e}");
                    return 2;
                }
            };
        let service = match manager.open_service(&svc_name, ServiceAccess::START) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("failed to open service '{svc_name}': {e}");
                return 2;
            }
        };
        if let Err(e) = service.start(&[] as &[&OsStr]) {
            eprintln!("failed to start service '{svc_name}': {e}");
            return 2;
        }
        println!("Service '{svc_name}' started.");
        0
    }

    fn stop_service(cli_name: Option<&str>, config_path: Option<&Path>) -> u8 {
        let svc_name = match resolve_service_name(cli_name, config_path) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        };
        let manager =
            match ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("failed to open Service Control Manager: {e}");
                    return 2;
                }
            };
        let service = match manager.open_service(
            &svc_name,
            ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("failed to open service '{svc_name}': {e}");
                return 2;
            }
        };
        let installed_cfg_path = service
            .query_config()
            .ok()
            .and_then(|cfg| {
                let cmdline = cfg.executable_path.to_string_lossy();
                let extracted = extract_config_arg_from_cmdline(&cmdline);
                (extracted != "-").then(|| PathBuf::from(extracted))
            });
        let grace_ms = config_path
            .map(Path::to_path_buf)
            .or(installed_cfg_path)
            .or_else(|| {
                let p = Path::new("config.toml");
                p.exists().then(|| p.to_path_buf())
            })
            .and_then(|p| AppConfig::load(&p).ok())
            .map(|c| c.server.shutdown_grace_ms)
            .unwrap_or(10_000);

        if let Err(e) = service.stop() {
            eprintln!("failed to stop service '{svc_name}': {e}");
            return 2;
        }
        let mut wait_timeout = Duration::from_millis(grace_ms.saturating_add(5_000))
            .max(Duration::from_secs(30));
        let mut deadline = Instant::now() + wait_timeout;
        let mut last_checkpoint: Option<u32> = None;
        while Instant::now() < deadline {
            if let Ok(st) = service.query_status() {
                if st.current_state == ServiceState::Stopped {
                    return match st.exit_code {
                        ServiceExitCode::Win32(0) | ServiceExitCode::ServiceSpecific(0) => {
                            println!("Service '{svc_name}' stopped.");
                            0
                        }
                        other => {
                            eprintln!(
                                "Service '{svc_name}' stopped with non-zero exit code: {other:?}"
                            );
                            2
                        }
                    };
                }
                if st.current_state == ServiceState::StopPending {
                    if !st.wait_hint.is_zero() {
                        wait_timeout = wait_timeout.max(st.wait_hint);
                    }
                    if last_checkpoint != Some(st.checkpoint) {
                        last_checkpoint = Some(st.checkpoint);
                        let extended = Instant::now() + wait_timeout;
                        if extended > deadline {
                            deadline = extended;
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        eprintln!("timed out waiting for service '{svc_name}' to stop");
        2
    }

    fn extract_config_arg_from_cmdline(cmdline: &str) -> &str {
        if let Some(idx) = cmdline.find("--config") {
            let after = cmdline[idx + "--config".len()..].trim_start();
            if let Some(rest) = after.strip_prefix('"') {
                return rest.split('"').next().unwrap_or("-");
            }
            return after.split_whitespace().next().unwrap_or("-");
        }
        "-"
    }

    fn status_service(cli_name: Option<&str>, config_path: Option<&Path>) -> u8 {
        let svc_name = match resolve_service_name(cli_name, config_path) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        };
        let manager =
            match ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("failed to open Service Control Manager: {e}");
                    return 2;
                }
            };
        let service = match manager.open_service(
            &svc_name,
            ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
        ) {
            Ok(s) => s,
            Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => {
                println!("Service '{svc_name}': NOT_FOUND");
                return 3;
            }
            Err(e) => {
                eprintln!("failed to query service '{svc_name}': {e}");
                return 2;
            }
        };
        let cfg_info = service.query_config().ok();
        match service.query_status() {
            Ok(st) => {
                let pid_str = st
                    .process_id
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".to_string());
                if let Some(ref cfg) = cfg_info {
                    let cmdline = cfg.executable_path.to_string_lossy();
                    let cfg_arg = extract_config_arg_from_cmdline(&cmdline);
                    println!(
                        "Service '{svc_name}': {:?} (pid={pid_str}, bin={}, config={cfg_arg})",
                        st.current_state,
                        cfg.executable_path.display()
                    );
                } else {
                    println!("Service '{svc_name}': {:?} (pid={pid_str})", st.current_state);
                }
                if st.current_state == ServiceState::Running {
                    0
                } else {
                    3
                }
            }
            Err(e) => {
                eprintln!("failed to query status for '{svc_name}': {e}");
                2
            }
        }
    }

    fn run_service(
        cli_name: Option<&str>,
        config_path: Option<&Path>,
        rules_path: Option<&Path>,
        log_level: Option<&str>,
        log_format: Option<LogFormat>,
    ) -> u8 {
        let cfg_path = config_path
            .unwrap_or_else(|| Path::new("config.toml"))
            .to_path_buf();
        let svc_name = match resolve_service_name(cli_name, config_path) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        };
        let _ = LAUNCH_CONTEXT.set(LaunchContext {
            service_name: svc_name.clone(),
            config_path: cfg_path,
            rules_path: rules_path.map(Path::to_path_buf),
            log_level: log_level.map(str::to_string),
            log_format,
        });

        match service_dispatcher::start(&svc_name, ffi_service_main) {
            Ok(()) => 0,
            Err(windows_service::Error::Winapi(e))
                if e.raw_os_error().is_some_and(is_scm_not_connected_error) =>
            {
                eprintln!("{}", format_scm_connect_error(&svc_name));
                2
            }
            Err(e) => {
                eprintln!("service dispatcher failed for '{svc_name}': {e}");
                2
            }
        }
    }
}
