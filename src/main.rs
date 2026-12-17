use clap::{Args, Parser, Subcommand, ValueEnum};
use oproxy::config::{AppConfig, RulesConfig, ValidatorsConfig};
use oproxy::dispatcher::{ConfigRouteDispatcher, RouteDispatcher};
use oproxy::observability::{
    init_tracing, run_telemetry_server, MetricsRegistry, TelemetryState,
};
use oproxy::proxy::{
    cleanup_orphaned_spool_files, run_listener_with_metrics, ResourceQuotas, ShutdownTokens,
};
use oproxy::service::{run_service_cli_with_logging, ServiceCliCommand, ServiceInstallOptions};
use oproxy::types::{
    FailMode, LogFormat, RequestContext, UnknownVersionPolicy, ValidationOutcome,
};
use oproxy::validators::RuleEngine;
use serde::Serialize;
use std::collections::BTreeSet;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

const CRSERVER_HELLO: [u8; 5] = [0x53, 0xF5, 0xC6, 0x1A, 0x7B];

#[derive(Parser, Debug)]
#[command(
    name = "oproxy",
    version,
    about = "1C Configuration Repository (crserver) TCP proxy, version dispatcher, and commit validator"
)]
struct Cli {
    /// Path to main configuration file (default: config.toml, env: OPROXY_CONFIG)
    #[arg(short = 'c', long = "config", global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Override path to rules.toml (env: OPROXY_RULES)
    #[arg(
        short = 'r',
        long = "rules",
        global = true,
        env = "OPROXY_RULES",
        value_name = "PATH"
    )]
    rules: Option<PathBuf>,

    /// Log level: error | warn | info | debug | trace
    #[arg(long = "log-level", global = true, value_name = "LEVEL")]
    log_level: Option<String>,

    /// Log format: pretty | json
    #[arg(long = "log-format", global = true, value_enum, value_name = "FORMAT")]
    log_format: Option<CliLogFormat>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliLogFormat {
    Pretty,
    Json,
}

impl From<CliLogFormat> for LogFormat {
    fn from(v: CliLogFormat) -> Self {
        match v {
            CliLogFormat::Pretty => LogFormat::Pretty,
            CliLogFormat::Json => LogFormat::Json,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run proxy in foreground console mode
    Run(RunArgs),
    /// Manage or run as a Windows Service (SCM)
    Service(ServiceArgs),
    /// Validate config.toml and rules.toml
    ValidateConfig(ValidateConfigArgs),
    /// Test declarative rules locally without 1C Configurator
    TestRules(TestRulesArgs),
}

#[derive(Args, Debug)]
struct RunArgs {
    /// Override [server].listen address
    #[arg(long = "listen", value_name = "HOST:PORT")]
    listen: Option<SocketAddr>,

    /// Disable automatic hot-reload of rules.toml and prefixes files
    #[arg(long = "no-hot-reload")]
    no_hot_reload: bool,
}

#[derive(Args, Debug)]
struct ServiceArgs {
    #[command(subcommand)]
    action: ServiceAction,
}

#[derive(Subcommand, Debug)]
enum ServiceAction {
    /// Register Windows Service in SCM
    Install(ServiceInstallArgs),
    /// Stop and unregister Windows Service
    Uninstall(ServiceNameArgs),
    /// Start registered Windows Service
    Start(ServiceNameArgs),
    /// Stop running Windows Service
    Stop(ServiceNameArgs),
    /// Query Windows Service status
    Status(ServiceNameArgs),
    /// Internal entrypoint invoked by Windows SCM
    Run(ServiceNameArgs),
}

#[derive(Args, Debug)]
struct ServiceNameArgs {
    /// Windows service name
    #[arg(long = "name", value_name = "NAME")]
    name: Option<String>,
}

#[derive(Args, Debug)]
struct ServiceInstallArgs {
    /// Windows service name
    #[arg(long = "name", value_name = "NAME")]
    name: Option<String>,
    /// Display name in services.msc
    #[arg(long = "display-name", value_name = "STR")]
    display_name: Option<String>,
    /// Service description
    #[arg(long = "description", value_name = "STR")]
    description: Option<String>,
    /// Start type: auto | manual | disabled (demand is alias for manual)
    #[arg(long = "start-type", default_value = "auto", value_name = "TYPE")]
    start_type: String,
    /// Service account (LocalSystem, NT AUTHORITY\LocalService, NT AUTHORITY\NetworkService, or domain account)
    #[arg(long = "user", value_name = "ACCOUNT")]
    user: Option<String>,
    /// Environment variable containing the password for --user
    #[arg(long = "password-env", value_name = "ENV_VAR")]
    password_env: Option<String>,
}

#[derive(Args, Debug)]
struct ValidateConfigArgs {
    /// Connect to each configured upstream and verify CRServer HELLO greeting
    #[arg(long = "check-upstreams")]
    check_upstreams: bool,

    /// Treat unknown keys and warnings as validation errors
    #[arg(long = "strict")]
    strict: bool,
}

#[derive(Args, Debug)]
struct TestRulesArgs {
    /// Repository alias (as received in crs:call/@alias)
    #[arg(long = "alias", value_name = "REPO")]
    alias: String,

    /// Method: commit | change-version | change_version | DevDepot_commitObjects | DevDepot_changeVersion
    #[arg(long = "method", default_value = "commit", value_name = "METHOD")]
    method: String,

    /// Repository user
    #[arg(long = "user", default_value = "test-user", value_name = "USER")]
    user: String,

    /// 1C platform version (e.g. 8.3.22.2143)
    #[arg(
        long = "platform-version",
        default_value = "8.3.22.2143",
        value_name = "VERSION"
    )]
    platform_version: String,

    /// Commit comment text
    #[arg(long = "comment", conflicts_with = "comment_file", value_name = "TEXT")]
    comment: Option<String>,

    /// Read commit comment from file (use '-' for stdin)
    #[arg(long = "comment-file", value_name = "PATH")]
    comment_file: Option<PathBuf>,

    /// Old version comment (for change-version)
    #[arg(long = "old-comment", value_name = "TEXT")]
    old_comment: Option<String>,

    /// Label name (for change-version)
    #[arg(long = "label", value_name = "TEXT")]
    label: Option<String>,

    /// Label comment (for change-version)
    #[arg(long = "label-comment", value_name = "TEXT")]
    label_comment: Option<String>,

    /// Configuration version string
    #[arg(long = "config-version", value_name = "STR")]
    config_version: Option<String>,

    /// Output machine-readable JSON
    #[arg(long = "json")]
    json: bool,
}

#[derive(Serialize)]
struct TestRulesJsonOutput {
    verdict: &'static str,
    rule_id: Option<String>,
    message: Option<String>,
    exit_code: u8,
}

#[derive(Serialize)]
struct TestRulesErrorJsonOutput {
    verdict: &'static str,
    error: String,
    exit_code: u8,
}

fn raw_args_want_test_rules_json() -> bool {
    let args: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    args.iter().any(|a| a == "test-rules") && args.iter().any(|a| a == "--json")
}

fn main() -> ExitCode {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: failed to initialize Tokio runtime: {e}");
            return ExitCode::from(2);
        }
    };
    let code = rt.block_on(async_main());
    rt.shutdown_timeout(Duration::from_millis(250));
    code
}

async fn async_main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let is_help_or_version = matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            );
            if !is_help_or_version && raw_args_want_test_rules_json() {
                return emit_test_rules_error(true, &err.to_string());
            }
            let _ = err.print();
            return if is_help_or_version {
                ExitCode::from(0)
            } else {
                ExitCode::from(2)
            };
        }
    };

    match cli.command {
        Commands::Run(ref args) => run_foreground(&cli, args).await,
        Commands::Service(ref args) => run_service_command(&cli, args).await,
        Commands::ValidateConfig(ref args) => run_validate_config(&cli, args).await,
        Commands::TestRules(ref args) => run_test_rules(&cli, args).await,
    }
}

fn resolve_config_path(cli_config: Option<&Path>) -> PathBuf {
    if let Some(p) = cli_config {
        return p.to_path_buf();
    }
    if let Some(env_p) = std::env::var_os("OPROXY_CONFIG") {
        if !env_p.is_empty() {
            return PathBuf::from(env_p);
        }
    }
    PathBuf::from("config.toml")
}

fn apply_logging_overrides(cli: &Cli, cfg: &mut AppConfig) {
    if let Ok(env_lvl) = std::env::var("OPROXY_LOG_LEVEL") {
        if !env_lvl.trim().is_empty() {
            cfg.logging.level = env_lvl;
        }
    } else if let Ok(env_lvl) = std::env::var("OPROXY_LOG") {
        if !env_lvl.trim().is_empty() {
            cfg.logging.level = env_lvl;
        }
    }
    if let Some(ref lvl) = cli.log_level {
        cfg.logging.level = lvl.clone();
    }

    if let Ok(env_fmt) = std::env::var("OPROXY_LOG_FORMAT") {
        match env_fmt.trim().to_ascii_lowercase().as_str() {
            "pretty" => {
                cfg.logging.format = LogFormat::Pretty;
                cfg.logging.format_configured = true;
            }
            "json" => {
                cfg.logging.format = LogFormat::Json;
                cfg.logging.format_configured = true;
            }
            _ => {}
        }
    }
    if let Some(fmt) = cli.log_format {
        cfg.logging.format = fmt.into();
        cfg.logging.format_configured = true;
    }
}

async fn run_foreground(cli: &Cli, args: &RunArgs) -> ExitCode {
    let config_path = resolve_config_path(cli.config.as_deref());
    let mut cfg = match AppConfig::load(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    if let Some(ref rules_override) = cli.rules {
        cfg.set_rules_override(rules_override.clone());
    }
    if let Some(listen) = args.listen {
        cfg.server.listen = listen;
    }
    if args.no_hot_reload {
        cfg.validators.hot_reload = false;
    }
    apply_logging_overrides(cli, &mut cfg);

    let rules_stamp = RuleEngine::read_file_stamp(&cfg.validators.rules_file);
    let rules = match RulesConfig::load(&cfg.validators.rules_file) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let report = cfg.validate(Some(&rules));
    for w in &report.warnings {
        eprintln!("warning: {w}");
    }
    if !report.is_ok(false) {
        for err in &report.errors {
            eprintln!("error: {err}");
        }
        return ExitCode::from(2);
    }

    let _guard = match init_tracing(&cfg.logging, &cfg.config_dir, false) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let metrics = if cfg.telemetry.enabled {
        Some(MetricsRegistry::new())
    } else {
        None
    };
    let rules_engine = match RuleEngine::from_rules_config(&rules, &cfg.validators) {
        Ok(engine) => {
            let engine = engine.with_initial_rules_stamp(rules_stamp);
            Arc::new(match metrics {
                Some(ref m) => engine.with_metrics(Arc::clone(m)),
                None => engine,
            })
        }
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let cfg = Arc::new(cfg);
    let cancel = CancellationToken::new();

    if cfg.validators.hot_reload {
        rules_engine.spawn_hot_reload_watcher(cancel.clone());
    }

    if let Some(ref metrics_ref) = metrics {
        let tel_listener = match tokio::net::TcpListener::bind(cfg.telemetry.listen).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(addr = %cfg.telemetry.listen, "failed to bind telemetry listener: {e}");
                return ExitCode::from(2);
            }
        };
        let tel_cfg = cfg.telemetry.clone();
        let ready_rules = Arc::clone(&rules_engine);
        let tel_state = TelemetryState {
            started_at: Instant::now(),
            metrics: Arc::clone(metrics_ref),
            readiness: Arc::new(move || {
                if let Some(err) = ready_rules.last_reload_error() {
                    return Err(err);
                }
                if ready_rules.is_degraded_blocked() {
                    return Err("rules engine is in degraded blocked state".to_string());
                }
                Ok(())
            }),
        };
        let tel_cancel = cancel.clone();
        tokio::spawn(async move {
            if let Err(e) = run_telemetry_server(tel_listener, tel_cfg, tel_state, tel_cancel).await
            {
                tracing::error!("telemetry server exited with error: {e}");
            }
        });
    }

    if let Err(e) = std::fs::create_dir_all(&cfg.server.temp_dir) {
        tracing::error!(temp_dir = %cfg.server.temp_dir.display(), "failed to create temp_dir: {e}");
        return ExitCode::from(2);
    }

    let dispatcher: Arc<dyn RouteDispatcher> =
        match ConfigRouteDispatcher::from_config(&cfg.routing) {
            Ok(d) => Arc::new(d),
            Err(e) => {
                tracing::error!("invalid routing configuration: {e}");
                return ExitCode::from(2);
            }
        };

    let quotas = Arc::new(ResourceQuotas::new(
        cfg.server.max_total_body_memory_bytes,
        cfg.server.max_total_spool_bytes,
        Duration::from_millis(cfg.server.quota_wait_timeout_ms),
    ));

    let proxy_listener = match tokio::net::TcpListener::bind(cfg.server.listen).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(addr = %cfg.server.listen, "failed to bind proxy listener: {e}");
            return ExitCode::from(2);
        }
    };
    cleanup_orphaned_spool_files(&cfg.server.temp_dir);

    let intake_cancel = CancellationToken::new();
    let session_cancel = CancellationToken::new();
    let listener_cfg = Arc::clone(&cfg);
    let listener_rules = Arc::clone(&rules_engine);
    let listener_shutdown = ShutdownTokens {
        intake_cancel: intake_cancel.clone(),
        session_cancel: session_cancel.clone(),
    };
    let listener_metrics = metrics;
    let mut proxy_task = tokio::spawn(async move {
        run_listener_with_metrics(
            proxy_listener,
            listener_cfg,
            dispatcher,
            listener_rules,
            quotas,
            listener_shutdown,
            listener_metrics,
        )
        .await
    });

    tracing::info!(listen = %cfg.server.listen, "oproxy starting in foreground mode");

    tokio::select! {
        _ = wait_for_shutdown_signal() => {
            tracing::info!("shutdown signal received, draining active sessions");
            intake_cancel.cancel();
            let grace = Duration::from_millis(cfg.server.shutdown_grace_ms);
            let mut exit_code = 0u8;
            if tokio::time::timeout(grace, &mut proxy_task).await.is_err() {
                tracing::warn!("shutdown grace period elapsed, cancelling active sessions");
                session_cancel.cancel();
                if tokio::time::timeout(Duration::from_millis(2000), &mut proxy_task)
                    .await
                    .is_err()
                {
                    tracing::error!(
                        "proxy tasks did not finish within shutdown cleanup deadline (shutdown_grace_ms + 2000ms)"
                    );
                    exit_code = 2;
                }
            }
            cancel.cancel();
            ExitCode::from(exit_code)
        }
        res = &mut proxy_task => {
            cancel.cancel();
            match res {
                Ok(Ok(())) => ExitCode::from(0),
                Ok(Err(e)) => {
                    tracing::error!("proxy listener exited with error: {e}");
                    ExitCode::from(2)
                }
                Err(e) => {
                    tracing::error!("proxy listener task panicked: {e}");
                    ExitCode::from(2)
                }
            }
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn resolve_explicit_config_path(cli_config: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = cli_config {
        return Some(p.to_path_buf());
    }
    if let Some(env_p) = std::env::var_os("OPROXY_CONFIG") {
        if !env_p.is_empty() {
            return Some(PathBuf::from(env_p));
        }
    }
    None
}

fn resolve_effective_log_level(cli_level: Option<&str>) -> Option<String> {
    if let Some(lvl) = cli_level {
        return Some(lvl.to_string());
    }
    if let Ok(env_lvl) = std::env::var("OPROXY_LOG_LEVEL") {
        if !env_lvl.trim().is_empty() {
            return Some(env_lvl);
        }
    }
    if let Ok(env_lvl) = std::env::var("OPROXY_LOG") {
        if !env_lvl.trim().is_empty() {
            return Some(env_lvl);
        }
    }
    None
}

fn resolve_effective_log_format(cli_fmt: Option<CliLogFormat>) -> Option<LogFormat> {
    if let Some(fmt) = cli_fmt {
        return Some(fmt.into());
    }
    if let Ok(env_fmt) = std::env::var("OPROXY_LOG_FORMAT") {
        match env_fmt.trim().to_ascii_lowercase().as_str() {
            "pretty" => return Some(LogFormat::Pretty),
            "json" => return Some(LogFormat::Json),
            _ => {}
        }
    }
    None
}

async fn run_service_command(cli: &Cli, args: &ServiceArgs) -> ExitCode {
    let explicit_cfg = resolve_explicit_config_path(cli.config.as_deref());
    let log_level = resolve_effective_log_level(cli.log_level.as_deref());
    let log_format = resolve_effective_log_format(cli.log_format);
    let cmd = match &args.action {
        ServiceAction::Install(install) => ServiceCliCommand::Install(ServiceInstallOptions {
            name: install.name.clone(),
            display_name: install.display_name.clone(),
            description: install.description.clone(),
            start_type: install.start_type.clone(),
            user: install.user.clone(),
            password_env: install.password_env.clone(),
        }),
        ServiceAction::Uninstall(n) => ServiceCliCommand::Uninstall {
            name: n.name.clone(),
        },
        ServiceAction::Start(n) => ServiceCliCommand::Start {
            name: n.name.clone(),
        },
        ServiceAction::Stop(n) => ServiceCliCommand::Stop {
            name: n.name.clone(),
        },
        ServiceAction::Status(n) => ServiceCliCommand::Status {
            name: n.name.clone(),
        },
        ServiceAction::Run(n) => ServiceCliCommand::Run {
            name: n.name.clone(),
        },
    };
    let code = run_service_cli_with_logging(
        cmd,
        explicit_cfg.as_deref(),
        cli.rules.as_deref(),
        log_level.as_deref(),
        log_format,
    );
    ExitCode::from(code)
}

async fn run_validate_config(cli: &Cli, args: &ValidateConfigArgs) -> ExitCode {
    let config_path = resolve_config_path(cli.config.as_deref());
    let (mut cfg, mut warnings) = match AppConfig::load_with_warnings(&config_path) {
        Ok(res) => res,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    if let Some(ref rules_override) = cli.rules {
        cfg.set_rules_override(rules_override.clone());
    }
    apply_logging_overrides(cli, &mut cfg);

    let rules = match RulesConfig::load_with_warnings(&cfg.validators.rules_file) {
        Ok((r, r_warn)) => {
            warnings.extend(r_warn);
            Some(r)
        }
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let mut report = cfg.validate(rules.as_ref());
    report.warnings.extend(warnings);
    if let Some(ref r) = rules {
        if let Err(err) = RuleEngine::from_rules_config(r, &cfg.validators) {
            report
                .errors
                .push(format!("rules engine compilation failed: {err}"));
        }
    }

    if args.check_upstreams {
        let mut addrs = BTreeSet::new();
        for route in &cfg.routing.routes {
            addrs.insert(route.upstream);
        }
        if cfg.routing.unknown_version_policy == UnknownVersionPolicy::Fallback {
            if let Some(fb) = cfg.routing.fallback_upstream {
                addrs.insert(fb);
            }
        }
        let timeout = Duration::from_millis(
            cfg.server
                .connect_timeout_ms
                .saturating_add(cfg.server.read_timeout_ms),
        );
        for addr in addrs {
            if let Err(err) = check_upstream_hello(addr, timeout).await {
                report
                    .errors
                    .push(format!("upstream check failed for {addr}: {err}"));
            }
        }
    }

    for w in &report.warnings {
        eprintln!("warning: {w}");
    }
    for e in &report.errors {
        eprintln!("error: {e}");
    }

    if report.is_ok(args.strict) {
        println!("Configuration is valid.");
        ExitCode::from(0)
    } else {
        ExitCode::from(2)
    }
}

async fn check_upstream_hello(addr: SocketAddr, timeout: Duration) -> Result<(), String> {
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect error: {e}"))?;
        let mut buf = [0u8; 5];
        stream
            .read_exact(&mut buf)
            .await
            .map_err(|e| format!("failed to read HELLO: {e}"))?;
        if buf != CRSERVER_HELLO {
            return Err(format!(
                "unexpected HELLO bytes {:02X?} (expected {:02X?})",
                buf, CRSERVER_HELLO
            ));
        }
        Ok(())
    })
    .await
    .map_err(|_| format!("timed out after {} ms", timeout.as_millis()))?
}

async fn run_test_rules(cli: &Cli, args: &TestRulesArgs) -> ExitCode {
    let method = match normalize_cli_method(&args.method) {
        Ok(m) => m,
        Err(msg) => return emit_test_rules_error(args.json, &msg),
    };

    let comment = match read_test_comment(args) {
        Ok(c) => c,
        Err(msg) => return emit_test_rules_error(args.json, &msg),
    };

    // Autonomous test-rules rule (SPEC §5.1):
    // If --rules / OPROXY_RULES is set and --config is NOT passed on CLI,
    // ignore OPROXY_CONFIG and default on_error to fail_closed.
    let (on_error, rules_path) = if let Some(ref rules_path) = cli.rules {
        if let Some(ref cfg_path) = cli.config {
            match AppConfig::load(cfg_path) {
                Ok(cfg) => (cfg.validators.on_error, rules_path.clone()),
                Err(e) => return emit_test_rules_error(args.json, &e.to_string()),
            }
        } else {
            (FailMode::FailClosed, rules_path.clone())
        }
    } else {
        let cfg_path = resolve_config_path(cli.config.as_deref());
        match AppConfig::load(&cfg_path) {
            Ok(cfg) => (cfg.validators.on_error, cfg.validators.rules_file),
            Err(e) => return emit_test_rules_error(args.json, &e.to_string()),
        }
    };

    let rules_cfg = match RulesConfig::load(&rules_path) {
        Ok(r) => r,
        Err(e) => return emit_test_rules_error(args.json, &e.to_string()),
    };
    let report = rules_cfg.validate();
    if !report.is_ok(false) {
        return emit_test_rules_error(args.json, &report.errors.join("; "));
    }

    let validators_cfg = ValidatorsConfig {
        rules_file: rules_path,
        hot_reload: false,
        strict_reload: false,
        reload_debounce_ms: 0,
        on_error,
    };
    let engine = match RuleEngine::from_rules_config(&rules_cfg, &validators_cfg) {
        Ok(e) => e,
        Err(e) => return emit_test_rules_error(args.json, &e.to_string()),
    };

    let mut ctx = RequestContext {
        raw_alias: args.alias.clone(),
        alias: String::new(),
        method,
        platform_version: Some(args.platform_version.clone()),
        user: Some(args.user.clone()),
        comment,
        old_comment: args.old_comment.clone(),
        config_version: args.config_version.clone(),
        label: args.label.clone(),
        label_comment: args.label_comment.clone(),
    };
    ctx.normalize_in_place();

    match engine.evaluate(&ctx).await {
        ValidationOutcome::Allow => {
            if args.json {
                let out = TestRulesJsonOutput {
                    verdict: "ALLOW",
                    rule_id: None,
                    message: None,
                    exit_code: 0,
                };
                if let Ok(json_str) = serde_json::to_string(&out) {
                    println!("{json_str}");
                }
            } else {
                println!("ALLOW");
            }
            ExitCode::from(0)
        }
        ValidationOutcome::Reject { rule_id, message } => {
            if args.json {
                let out = TestRulesJsonOutput {
                    verdict: "REJECT",
                    rule_id: Some(rule_id),
                    message: Some(message),
                    exit_code: 1,
                };
                if let Ok(json_str) = serde_json::to_string(&out) {
                    println!("{json_str}");
                }
            } else {
                println!("REJECT [{rule_id}]: {message}");
            }
            ExitCode::from(1)
        }
    }
}

fn normalize_cli_method(raw: &str) -> Result<String, String> {
    match raw.trim() {
        "commit" | "DevDepot_commitObjects" => Ok("DevDepot_commitObjects".to_string()),
        "change-version" | "change_version" | "DevDepot_changeVersion" => {
            Ok("DevDepot_changeVersion".to_string())
        }
        other => Err(format!(
            "invalid --method '{other}' (expected commit|change-version|change_version|DevDepot_commitObjects|DevDepot_changeVersion)"
        )),
    }
}

fn read_test_comment(args: &TestRulesArgs) -> Result<String, String> {
    if let Some(ref c) = args.comment {
        return Ok(c.clone());
    }
    if let Some(ref path) = args.comment_file {
        if path == Path::new("-") {
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("failed to read comment from stdin: {e}"))?;
            return Ok(buf);
        }
        return std::fs::read_to_string(path).map_err(|e| {
            format!(
                "failed to read --comment-file '{}': {e}",
                path.display()
            )
        });
    }
    Ok(String::new())
}

fn emit_test_rules_error(json: bool, msg: &str) -> ExitCode {
    if json {
        let out = TestRulesErrorJsonOutput {
            verdict: "ERROR",
            error: msg.to_string(),
            exit_code: 2,
        };
        if let Ok(json_str) = serde_json::to_string(&out) {
            eprintln!("{json_str}");
        } else {
            eprintln!("{msg}");
        }
    } else {
        eprintln!("error: {msg}");
    }
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rules_json_serializes_null_fields_explicitly() {
        let allow = TestRulesJsonOutput {
            verdict: "ALLOW",
            rule_id: None,
            message: None,
            exit_code: 0,
        };
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&allow).unwrap()).unwrap();
        assert_eq!(v["verdict"], "ALLOW");
        assert!(v.get("rule_id").is_some_and(|x| x.is_null()));
        assert!(v.get("message").is_some_and(|x| x.is_null()));
        assert!(v.get("error").is_none());
        assert_eq!(v["exit_code"], 0);
    }

    #[test]
    fn test_rules_json_error_omits_rule_id_and_message() {
        let err = TestRulesErrorJsonOutput {
            verdict: "ERROR",
            error: "missing --alias".to_string(),
            exit_code: 2,
        };
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&err).unwrap()).unwrap();
        assert_eq!(v["verdict"], "ERROR");
        assert_eq!(v["error"], "missing --alias");
        assert_eq!(v["exit_code"], 2);
        assert!(v.get("rule_id").is_none());
        assert!(v.get("message").is_none());
    }
}
