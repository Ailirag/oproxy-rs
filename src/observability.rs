use crate::config::{LoggingConfig, TelemetryConfig};
use crate::types::{LogFormat, LogRotation};
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::fmt::writer::MakeWriterExt;
use tracing_subscriber::EnvFilter;

const DURATION_BUCKETS: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// Initializes global `tracing` subscriber with pretty/json formatting and optional file rotation.
///
/// In Windows service mode (`is_service = true`), if `logging.file` is unset, falls back to
/// `<config_dir>/logs/oproxy.log` (or `%ProgramData%/oproxy/logs/oproxy.log` if `config_dir` is empty).
pub fn init_tracing(
    logging: &LoggingConfig,
    config_dir: &Path,
    is_service: bool,
) -> Result<Option<WorkerGuard>, String> {
    let filter = EnvFilter::try_new(logging.level.as_str())
        .map_err(|e| format!("invalid log level '{}': {e}", logging.level))?;

    let effective_file = resolve_effective_log_file(logging.file.as_deref(), config_dir, is_service);

    let (non_blocking, guard) = if let Some(ref log_path) = effective_file {
        if log_path.is_dir() {
            return Err(format!(
                "logging.file '{}' is a directory, expected a file path",
                log_path.display()
            ));
        }
        let dir = log_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("failed to create log directory '{}': {e}", dir.display()))?;
        let file_name = log_path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!(
                    "logging.file '{}' has no valid UTF-8 file name",
                    log_path.display()
                )
            })?;

        let rotation = match logging.rotation {
            LogRotation::Daily => tracing_appender::rolling::Rotation::DAILY,
            LogRotation::Never => tracing_appender::rolling::Rotation::NEVER,
        };
        let mut builder = tracing_appender::rolling::RollingFileAppender::builder()
            .rotation(rotation)
            .filename_prefix(file_name);
        if logging.max_files > 0 && matches!(logging.rotation, LogRotation::Daily) {
            builder = builder.max_log_files(logging.max_files);
        }
        let appender = builder.build(dir).map_err(|e| {
            format!(
                "failed to initialize log appender in '{}': {e}",
                dir.display()
            )
        })?;
        let (nb, guard) = tracing_appender::non_blocking(appender);
        (Some(nb), Some(guard))
    } else {
        (None, None)
    };

    let effective_format = if is_service && !logging.format_configured {
        LogFormat::Json
    } else {
        logging.format
    };

    match (effective_format, non_blocking) {
        (LogFormat::Pretty, Some(file_writer)) => {
            if is_service {
                let _ = tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .with_ansi(false)
                    .with_writer(file_writer)
                    .try_init();
            } else {
                let _ = tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .with_writer(std::io::stderr.and(file_writer))
                    .try_init();
            }
        }
        (LogFormat::Pretty, None) => {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .try_init();
        }
        (LogFormat::Json, Some(file_writer)) => {
            if is_service {
                let _ = tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .json()
                    .with_writer(file_writer)
                    .try_init();
            } else {
                let _ = tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .json()
                    .with_writer(std::io::stderr.and(file_writer))
                    .try_init();
            }
        }
        (LogFormat::Json, None) => {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .with_writer(std::io::stderr)
                .try_init();
        }
    }

    Ok(guard)
}

pub fn resolve_effective_log_file(
    configured: Option<&Path>,
    config_dir: &Path,
    is_service: bool,
) -> Option<PathBuf> {
    if let Some(p) = configured {
        return Some(p.to_path_buf());
    }
    if !is_service {
        return None;
    }
    if !config_dir.as_os_str().is_empty() {
        return Some(config_dir.join("logs").join("oproxy.log"));
    }
    let program_data = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    Some(program_data.join("oproxy").join("logs").join("oproxy.log"))
}

/// Best-effort reporting of fatal service startup errors to Windows Event Log.
pub fn report_event_log_error(source_name: &str, message: &str) {
    tracing::error!(service = %source_name, "{}", message);
    #[cfg(windows)]
    {
        let sanitized: String = message
            .chars()
            .take(500)
            .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
            .collect();
        let _ = std::process::Command::new("eventcreate")
            .args([
                "/T",
                "ERROR",
                "/ID",
                "1000",
                "/L",
                "APPLICATION",
                "/SO",
                source_name,
                "/D",
                &sanitized,
            ])
            .output();
    }
}

#[derive(Debug, Default)]
struct HistogramData {
    buckets: Vec<u64>,
    count: u64,
    sum: f64,
}

impl HistogramData {
    fn new() -> Self {
        Self {
            buckets: vec![0; DURATION_BUCKETS.len()],
            count: 0,
            sum: 0.0,
        }
    }

    fn observe(&mut self, value: f64) {
        self.count += 1;
        self.sum += value;
        for (idx, &bound) in DURATION_BUCKETS.iter().enumerate() {
            if value <= bound {
                self.buckets[idx] += 1;
            }
        }
    }
}

/// Thread-safe Prometheus metrics registry for `oproxy`.
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    connections_active: AtomicI64,
    connections_total: AtomicU64,
    requests_total: RwLock<HashMap<(String, String, String), u64>>,
    validator_denies_total: RwLock<HashMap<String, u64>>,
    upstream_errors_total: RwLock<HashMap<(String, String), u64>>,
    rules_reload_total: RwLock<BTreeMap<String, u64>>,
    request_duration_seconds: RwLock<HashMap<String, HistogramData>>,
}

impl MetricsRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn inc_connections_active(&self) {
        self.connections_active.fetch_add(1, Ordering::Relaxed);
        self.connections_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_connections_active(&self) {
        self.connections_active.fetch_sub(1, Ordering::Relaxed);
    }

    /// Bounds method label cardinality so arbitrary XML methods cannot cause unbounded memory growth.
    pub fn normalize_method_label(method: &str) -> &'static str {
        match method {
            "DevDepot_commitObjects" => "DevDepot_commitObjects",
            "DevDepot_changeVersion" => "DevDepot_changeVersion",
            "non_xml" => "non_xml",
            "empty" => "empty",
            "opaque" => "opaque",
            _ => "other",
        }
    }

    pub fn record_request(&self, method: &str, verdict: &str, upstream: &str) {
        let norm_method = Self::normalize_method_label(method);
        if let Ok(mut map) = self.requests_total.write() {
            let key = (
                norm_method.to_string(),
                verdict.to_string(),
                upstream.to_string(),
            );
            *map.entry(key).or_insert(0) += 1;
        }
    }

    pub fn record_validator_deny(&self, rule_id: &str) {
        if let Ok(mut map) = self.validator_denies_total.write() {
            *map.entry(rule_id.to_string()).or_insert(0) += 1;
        }
    }

    pub fn record_upstream_error(&self, upstream: &str, kind: &str) {
        if let Ok(mut map) = self.upstream_errors_total.write() {
            let key = (upstream.to_string(), kind.to_string());
            *map.entry(key).or_insert(0) += 1;
        }
    }

    pub fn record_rules_reload(&self, ok: bool) {
        let status = if ok { "ok" } else { "error" };
        if let Ok(mut map) = self.rules_reload_total.write() {
            *map.entry(status.to_string()).or_insert(0) += 1;
        }
    }

    pub fn observe_request_duration(&self, method: &str, duration_secs: f64) {
        let norm_method = Self::normalize_method_label(method);
        if let Ok(mut map) = self.request_duration_seconds.write() {
            let entry = map
                .entry(norm_method.to_string())
                .or_insert_with(HistogramData::new);
            entry.observe(duration_secs);
        }
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);

        out.push_str("# HELP oproxy_connections_active Current active TCP sessions.\n");
        out.push_str("# TYPE oproxy_connections_active gauge\n");
        out.push_str(&format!(
            "oproxy_connections_active {}\n",
            self.connections_active.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP oproxy_connections_total Total accepted TCP connections.\n");
        out.push_str("# TYPE oproxy_connections_total counter\n");
        out.push_str(&format!(
            "oproxy_connections_total {}\n",
            self.connections_total.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP oproxy_requests_total Total processed requests.\n");
        out.push_str("# TYPE oproxy_requests_total counter\n");
        if let Ok(map) = self.requests_total.read() {
            for ((method, verdict, upstream), count) in map.iter() {
                out.push_str(&format!(
                    "oproxy_requests_total{{method=\"{}\",verdict=\"{}\",upstream=\"{}\"}} {}\n",
                    escape_label(method),
                    escape_label(verdict),
                    escape_label(upstream),
                    count
                ));
            }
        }

        out.push_str("# HELP oproxy_validator_denies_total Total requests rejected by validators.\n");
        out.push_str("# TYPE oproxy_validator_denies_total counter\n");
        if let Ok(map) = self.validator_denies_total.read() {
            for (rule_id, count) in map.iter() {
                out.push_str(&format!(
                    "oproxy_validator_denies_total{{rule_id=\"{}\"}} {}\n",
                    escape_label(rule_id),
                    count
                ));
            }
        }

        out.push_str("# HELP oproxy_request_duration_seconds Request processing duration in seconds.\n");
        out.push_str("# TYPE oproxy_request_duration_seconds histogram\n");
        if let Ok(map) = self.request_duration_seconds.read() {
            for (method, hist) in map.iter() {
                let m = escape_label(method);
                for (idx, &bound) in DURATION_BUCKETS.iter().enumerate() {
                    out.push_str(&format!(
                        "oproxy_request_duration_seconds_bucket{{method=\"{m}\",le=\"{bound}\"}} {}\n",
                        hist.buckets[idx]
                    ));
                }
                out.push_str(&format!(
                    "oproxy_request_duration_seconds_bucket{{method=\"{m}\",le=\"+Inf\"}} {}\n",
                    hist.count
                ));
                out.push_str(&format!(
                    "oproxy_request_duration_seconds_sum{{method=\"{m}\"}} {}\n",
                    hist.sum
                ));
                out.push_str(&format!(
                    "oproxy_request_duration_seconds_count{{method=\"{m}\"}} {}\n",
                    hist.count
                ));
            }
        }

        out.push_str("# HELP oproxy_upstream_errors_total Upstream connection and I/O errors.\n");
        out.push_str("# TYPE oproxy_upstream_errors_total counter\n");
        if let Ok(map) = self.upstream_errors_total.read() {
            for ((upstream, kind), count) in map.iter() {
                out.push_str(&format!(
                    "oproxy_upstream_errors_total{{upstream=\"{}\",kind=\"{}\"}} {}\n",
                    escape_label(upstream),
                    escape_label(kind),
                    count
                ));
            }
        }

        out.push_str("# HELP oproxy_rules_reload_total Rules hot-reload attempts by status.\n");
        out.push_str("# TYPE oproxy_rules_reload_total counter\n");
        if let Ok(map) = self.rules_reload_total.read() {
            for (status, count) in map.iter() {
                out.push_str(&format!(
                    "oproxy_rules_reload_total{{status=\"{}\"}} {}\n",
                    escape_label(status),
                    count
                ));
            }
        }

        out
    }
}

fn escape_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

pub type ReadinessCheck = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

#[derive(Clone)]
pub struct TelemetryState {
    pub started_at: Instant,
    pub metrics: Arc<MetricsRegistry>,
    pub readiness: ReadinessCheck,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    uptime_sec: u64,
}

#[derive(Serialize)]
struct ReadyResponse {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

pub fn build_telemetry_router(cfg: &TelemetryConfig, state: TelemetryState) -> Router {
    let health_path = sanitize_static_route(&cfg.health_path, "/healthz");
    let ready_path = sanitize_static_route(&cfg.ready_path, "/readyz");
    let metrics_path = sanitize_static_route(&cfg.metrics_path, "/metrics");

    let mut router = Router::new().route(&health_path, get(healthz_handler));
    if ready_path != health_path {
        router = router.route(&ready_path, get(readyz_handler));
    }
    if metrics_path != health_path && metrics_path != ready_path {
        router = router.route(&metrics_path, get(metrics_handler));
    }
    router.with_state(state)
}

fn sanitize_static_route(path: &str, default_path: &str) -> String {
    let norm = normalize_http_path(path, default_path);
    if norm.contains("//")
        || norm
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ':' | '{' | '}' | '*' | '?' | '#'))
    {
        default_path.to_string()
    } else {
        norm
    }
}

fn normalize_http_path(path: &str, default_path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        default_path.to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

async fn healthz_handler(State(state): State<TelemetryState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        uptime_sec: state.started_at.elapsed().as_secs(),
    })
}

async fn readyz_handler(State(state): State<TelemetryState>) -> impl IntoResponse {
    match (state.readiness)() {
        Ok(()) => (
            StatusCode::OK,
            Json(ReadyResponse {
                status: "ready",
                reason: None,
            }),
        ),
        Err(reason) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ReadyResponse {
                status: "not_ready",
                reason: Some(reason),
            }),
        ),
    }
}

async fn metrics_handler(State(state): State<TelemetryState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.render_prometheus(),
    )
}

/// Runs the axum telemetry HTTP server until `cancel` is triggered.
pub async fn run_telemetry_server(
    listener: TcpListener,
    cfg: TelemetryConfig,
    state: TelemetryState,
    cancel: CancellationToken,
) -> std::io::Result<()> {
    let app = build_telemetry_router(&cfg, state);
    axum::serve(listener, app)
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn service_log_file_fallback() {
        assert_eq!(
            resolve_effective_log_file(None, Path::new("C:/oproxy"), false),
            None
        );
        assert_eq!(
            resolve_effective_log_file(None, Path::new("C:/oproxy"), true),
            Some(PathBuf::from("C:/oproxy/logs/oproxy.log"))
        );
        assert_eq!(
            resolve_effective_log_file(
                Some(Path::new("D:/custom.log")),
                Path::new("C:/oproxy"),
                true
            ),
            Some(PathBuf::from("D:/custom.log"))
        );
    }

    async fn http_get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let raw = String::from_utf8_lossy(&buf).to_string();
        let status = raw
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let body = raw
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    }

    #[tokio::test]
    async fn telemetry_endpoints_health_ready_and_metrics() {
        let ready = Arc::new(AtomicBool::new(true));
        let ready_clone = Arc::clone(&ready);
        let metrics = MetricsRegistry::new();
        metrics.inc_connections_active();
        metrics.record_request("DevDepot_commitObjects", "allow", "10.0.0.1:2542");
        metrics.record_validator_deny("stop-file-block");
        metrics.record_rules_reload(true);

        let state = TelemetryState {
            started_at: Instant::now(),
            metrics,
            readiness: Arc::new(move || {
                if ready_clone.load(Ordering::Relaxed) {
                    Ok(())
                } else {
                    Err("reload failed".to_string())
                }
            }),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let server_task = tokio::spawn(run_telemetry_server(
            listener,
            TelemetryConfig::default(),
            state,
            cancel.clone(),
        ));

        let (st, body) = http_get(addr, "/healthz").await;
        assert_eq!(st, 200);
        assert!(body.contains("\"status\":\"ok\""));

        let (st, _) = http_get(addr, "/readyz").await;
        assert_eq!(st, 200);

        ready.store(false, Ordering::Relaxed);
        let (st, _) = http_get(addr, "/readyz").await;
        assert_eq!(st, 503);

        let (st, body) = http_get(addr, "/metrics").await;
        assert_eq!(st, 200);
        assert!(body.contains("oproxy_connections_active 1"));
        assert!(body.contains("oproxy_validator_denies_total{rule_id=\"stop-file-block\"} 1"));
        assert!(body.contains("oproxy_rules_reload_total{status=\"ok\"} 1"));

        cancel.cancel();
        let _ = server_task.await;
    }

    #[test]
    fn metrics_bounds_arbitrary_method_labels_and_dedups_routes() {
        let metrics = MetricsRegistry::new();
        metrics.record_request("DevDepot_commitObjects", "allow", "127.0.0.1:2542");
        metrics.record_request("EvilArbitraryMethod_9999", "allow", "127.0.0.1:2542");
        metrics.observe_request_duration("EvilArbitraryMethod_9999", 0.05);
        let text = metrics.render_prometheus();
        assert!(text.contains("method=\"DevDepot_commitObjects\""));
        assert!(text.contains("method=\"other\""));
        assert!(!text.contains("EvilArbitraryMethod_9999"));

        let dup_cfg = TelemetryConfig {
            health_path: "/dup".to_string(),
            ready_path: "/dup".to_string(),
            metrics_path: "/dup".to_string(),
            ..TelemetryConfig::default()
        };
        let state = TelemetryState {
            started_at: Instant::now(),
            metrics,
            readiness: Arc::new(|| Ok(())),
        };
        let _ = build_telemetry_router(&dup_cfg, state);
    }
}
